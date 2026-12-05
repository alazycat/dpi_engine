# 输出后端（可插拔事件出口）

## 1. 问题

引擎有三条事件通道，各自实现"写 JSONL 文件"：

| 通道 | 模块 | 内容 |
|------|------|------|
| metadata | `src/metadata/metadata_output.c` | 协议元数据（HTTP/TLS/DNS/... 各一条） |
| audit | `src/audit/audit_output.c` | 流台账（每流结束一行） |
| scan | `src/scan/scan_output.c` | 还原后扫描结论 |

每份实现都带着自己的 per-worker 文件、64 KiB 缓冲、按大小轮转、可选 gzip
（`audit`/`metadata` 两份几乎逐行相同）。要接 Syslog / Kafka / gRPC，
按当时的写法就得改三处、写三遍。

## 2. 方案

`src/common/output_sink.{c,h}`：**一个事件出口 + 后端实现**。通道模块只负责
生成 JSON 行，然后 `output_sink_write(sink, worker, line, len)`。

```
metadata_output / audit_output / (scan_output)   <- 通道：只生成 JSON 行
                    |
             common/output_sink                  <- 传输：路由/统计/永不阻塞
                    |
        +------------+-------------+
        |                          |
   file 后端                  syslog 后端
   per-worker JSONL           RFC 5424 over
   轮转 + 背景 gzip           unix / UDP / TCP
```

### 2.1 三条硬规则

| 规则 | 理由 |
|------|------|
| **绝不阻塞调用方** | 写操作发生在拥有该流的 worker 线程上；socket 队列满或对端挂了只能是"丢弃 + 计数"，不能等 |
| **写路径不分配、不加锁** | 每 worker 一个槽位（独立 FILE\*、独立 socket），天然无共享 |
| **后端故障不波及检测** | 文件打不开在 create 阶段就失败（通道整体禁用）；syslog 收集器不在线只是丢事件并计数 |

### 2.2 file 后端

- 路径：`<dir>/<prefix>_w<i>_<YYYYmmdd_HHMMSS>.jsonl`
- 轮转：写之前判断，超过阈值先轮转再写（单条超大记录整条落新文件，不切分）
- 轮转名：`<base>.r0001.jsonl`（**零填充**，保证 `ls` 顺序 == 时间顺序；
  此前 metadata 通道是 `.r1.jsonl`，本次统一）
- gzip：轮转后交给 `common/file_compress` 的后台线程，带最小年龄保护
- 打开失败：该通道禁用并只告警一次（不是每个事件重试一次失败的路径）

### 2.3 syslog 后端

RFC 5424：`<PRI>1 <RFC3339毫秒> <host> <APP-NAME> <PID> <MSGID> - <MSG>`

| 字段 | 取值 |
|------|------|
| PRI | `facility * 8 + 6`（severity=info）；facility 默认 16 = LOG_LOCAL0 |
| APP-NAME | `<syslog_tag>-<channel>`，如 `dpi_engine-audit` |
| MSGID | 通道名（`audit` / `metadata` / `scan`） |
| MSG | JSON 事件原文（不含行尾换行） |

传输由 `syslog_target` 决定：

| 值 | 传输 | 说明 |
|----|------|------|
| `""`（默认） | unix datagram | 本地 `/dev/log` |
| `unix:<path>` | unix datagram | 指定 socket（容器里换挂载点时用） |
| `udp:<host>:<port>` | UDP | 端口默认 514 |
| `tcp:<host>:<port>` | TCP + octet-counting | `<len> <msg>` 分帧；失败后下次写重连 |

错误处理：
- `EAGAIN`/`ENOBUFS` → 丢弃 + `dropped++`，返回成功（调用方无需关心）
- `EPIPE`/`ECONNRESET`/部分发送 → 丢弃 + 关连接，下次写重连
- 收集器不在线 → 每次写尝试一次连接，失败计一次 `dropped`（不阻塞、不刷日志）
- 单条事件上限 `OUTPUT_SINK_MAX_LINE`（8 KiB），超长直接丢弃并计数 ——
  UDP 单包上限与收集器缓冲都在这个量级，静默截断会造成对端解析错误

## 3. 接线

| 通道 | 配置键 | 状态 |
|------|--------|------|
| audit | `[audit] backend / output_dir / syslog_target / syslog_tag / syslog_facility` | ✅ 已迁移 |
| metadata | `[metadata] output_backend / output_dir / syslog_target / syslog_tag / syslog_facility` | ✅ 已迁移 |
| scan | `[scan] output_*` | ⏳ 未迁移（仍是自实现文件通道） |
| file_restore | `[file_restore] structured_output_*` | ⏳ 不迁移：它是给 scan 消费的 IPC 通道，不是运维出口 |

`backend` 未显式配置时的自动选择：有 `output_dir` → file；只有
`syslog_target` → syslog；都没有 → 通道禁用。这与迁移前的行为一致
（只配 `output_dir` 的部署不需要改配置）。

## 4. Kafka 为什么没有做

`librdkafka` 在参考构建环境里不存在（`pkg-config --exists rdkafka` 失败），
即无法编译、也无法用真实 broker 验证。本项目不提交"编译不过/没跑过"的代码，
因此这一轮不包含 Kafka 后端。接入时它必须满足同一组契约：

1. **不能内联写**：`rd_kafka_produce()` 虽是异步的，但 `poll()` 必须有人调；
   正确形状是「每 worker 一个有界队列 + 一个生产者线程」，写路径只做入队
   （队满即丢 + 计数），与 syslog 的"绝不阻塞"规则一致。
2. **投递语义要写清楚**：默认 `acks=1`、本地队列上限、`message.timeout.ms`；
   丢弃计数必须进 `output_sink_stats.dropped`，不能静默。
3. **key 的选择**：建议用 `flow_id`（同一条流的事件保序），不要用随机值。
4. **配置**：`backend = kafka` + `kafka_brokers` / `kafka_topic` /
   `kafka_conf.<k>=<v>` 透传；构建期用 `dependency('rdkafka', required: false)`，
   缺失时该后端编译为空并在 `output_sink_backend_parse` 返回 NONE（配置了但
   构建不支持时必须 WARN，不能静默降级到文件）。

## 5. 测试

| 组 | 覆盖 |
|----|------|
| `test_output_sink`（9 例） | 后端名解析、非法参数、per-worker 文件与行终止、按大小轮转（含"单条超大记录整条落新文件"）、超长行丢弃计数、**真实 unix 收集器**验证 RFC 5424 字段、收集器不在线只计丢弃、**真实 TCP 监听器**验证 octet-counting 分帧 |
| `test_audit_output`（6 例，改造后全绿） | 通道语义未变（禁用、worker 越界、文件命名、轮转序号） |
| `test_metadata_output`（13 例，改造后全绿） | 同上，轮转序号改为零填充 |
| `integration_output_syslog`（8 项） | 真跑 `pcap_replay`：`[audit] backend=syslog` → unix 收集器收到 3 条流事件，断言 PRI/APP-NAME/MSGID/JSON/协议名/字节数，且**没有**生成文件通道 |

## 6. 后续

1. `scan_output` 迁移到 sink（接口已就绪，改动约 60 行）。
2. Kafka 后端（按 §4 契约），以及可选的 Elasticsearch/gRPC。
3. 若通道数量继续增长，再考虑把 `channel` 元数据（schema 版本、字段枚举）
   统一到一处，避免各通道 JSON 漂移。
