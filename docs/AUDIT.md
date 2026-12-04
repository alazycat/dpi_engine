# 流审计（Flow Audit）

> 状态：✅ 已实现（2026-12-04）。模块：`src/audit/`，配置节 `[audit]`。
> 定位：**合规/取证用的连接台账**，与检测结论（metadata / scan 事件）相互独立。

## 1. 它回答什么问题

| 问题 | 审计记录里的字段 |
|---|---|
| 谁和谁通信 | `src`/`dst`/`src_port`/`dst_port`/`proto`/`vlan`（IPv4 与 IPv6 同一格式） |
| 什么时候、持续多久 | `first_seen`/`last_seen`（ISO8601）+ `duration_s` |
| 传了多少 | `bytes_c2s`/`bytes_s2c`/`pkts_c2s`/`pkts_s2c`（按发起方/响应方区分） |
| 是什么应用 | `app`（nDPI 协议名）+ `app_id` |
| 是否伴随文件传输 | `file`（该流上是否检出过文件传输） |
| 如何与其它事件关联 | `flow_id`（与 metadata 事件、file_id 同源） |

**不回答**：内容是什么（不做 payload 留存）、用户是谁（DPI 看不到身份）、结论是好是坏（那是检测通道的职责）。
这条边界是刻意的：审计通道要能长期开启，就不能变成内容归档。

## 2. 记录样例

```json
{"ts":"2026-12-04T13:52:13","event":"flow","flow_id":1,
 "src":"10.0.0.1","src_port":40000,"dst":"10.9.9.9","dst_port":80,
 "proto":6,"vlan":0,"app":"HTTP","app_id":7,"tcp_state":0,
 "first_seen":"2026-12-04T13:52:13","last_seen":"2026-12-04T13:52:13",
 "duration_s":0,"bytes_c2s":129,"bytes_s2c":122,
 "pkts_c2s":1,"pkts_s2c":1,"file":false}
```

- `event=flow` 与检测通道的 `event=scan` / `event=verdict` 不冲突，读侧按 `event` 分派。
- IPv6 直接写 `"src":"2001:db8::1"`，无需区分字段。
- `app` 为空表示未识别协议（`app_id` 仍会写出，便于按端口/直方图分析）。

## 3. 何时写、由谁写

| 时机 | 行为 |
|---|---|
| 流超时 | 拥有该流的 worker 在超时回调里写一条（`dpi_main` 的 `worker_on_flow_timeout`） |
| 进程退出 | 关闭前把所有存活流「过期」一遍（审计专用回调，**不触发 IPC 副作用**），保证不丢尾部 |
| 通道写失败 | 该 worker 通道降级为停用 + warn once，**不影响数据面** |

写入发生在 worker 自己的通道上（每 worker 一个文件），因此**无锁**；每个流只属于一个 shard/worker。

## 4. 配置

```ini
[audit]
enabled = true
# 空 = 停用；一个 worker 一个文件
output_dir = /var/log/dpi/audit
# 单文件上限（MB，0 = 不轮转）；轮转名 flow_audit_w<N>_<ts>.rNNNN.jsonl
rotate_mb = 100
# gzip 已轮转文件（该通道无 tail 消费者，年龄门可设为 0）
compress = false
compress_min_age_s = 300
```

文件命名：`flow_audit_w<worker>_<YYYYmmdd_HHMMSS>.jsonl`，轮转追加 `.rNNNN`。

## 5. 与其它通道的关系

```
flow 生命周期 ──┬─→ [audit]        一条/流：五元组、时长、字节数、应用、文件标志
                ├─→ [metadata]     协议字段（URL/SNI/DNS…），逐流按需
                ├─→ [file_restore] 文件还原终态 JSONL
                └─→ [file_scan]    还原后检测（L0–L4）结果
```

- 审计**只读流表**，不依赖 IPC / 文件还原 / 检测链是否可用：IPC 挂了、检测关掉，审计照常。
- 与检测通道共享 `flow_id`，可按 `flow_id` 关联出「这条连接上发生了什么」。

## 6. 容量与运维

| 项 | 值 |
|---|---|
| 单条记录 | 约 250–300 字节（IPv6 略长） |
| 100 万流/天 | 约 250–300 MB/天（未压缩，gzip 通常压到 1/8–1/10） |
| 轮转 | `rotate_mb`（默认 100MB），零填充序号保证字典序正确 |
| 压缩 | 复用 `common/file_compress` 的后台线程，不阻塞 worker |

**目前没有保留期/总配额管理**：清理旧审计文件仍由外部（logrotate/cron）负责。这是已知缺口，已列入后续方向。

## 7. 已知限制

- 只在流**结束**时写（超时或进程退出）：长连接（小时级）期间没有中间记录。需要对长连接留痕时，应另加周期性快照（未实现）。
- 采样：暂无采样策略，全量写入。大流量环境靠轮转 + 压缩，若仍需降量应在上层按 `flow_id` 采样。
- 不做内容留存、不做用户身份归一、不做威胁结论——见 §1 的边界。
- 审计通道本身写失败会静默降级（warn once），**不阻塞业务**，但也没有反向告警通道；建议监控审计目录增长率。

## 8. 验证

| 层 | 覆盖 |
|---|---|
| 单元测试 `test_audit_output`（6 例） | 默认停用、IPv4/IPv6 记录布局、`app` 为空、轮转序号、worker 下标越界与 NULL 参数 |
| 集成 `test_pcap_replay.sh`（+6 项） | 真抓包 → `pcap_replay` 带 `[audit]` → 断言 `event=flow`、`app":"HTTP"`、端口/方向计数、单一流一条记录 |
| 手工 | `pcap_replay --pcap tiny.pcap -c audit.conf` 输出 `[replay] audit: N flow record(s) written` |
