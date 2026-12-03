# L4 外置沙箱检测设计（file_scan stage）

> 状态：✅ **已实现**（2026-12-04；`tests/unit/test_scan_sandbox.c` 8 例 + `tests/integration/test_file_scan_sandbox.sh` 8 项端到端）
> 前置：`docs/FILE_SCAN_PIPELINE_DESIGN.md` §12（L0/L1 已实现）、`FILE_SCAN_L2_UNPACK_DESIGN.md`（L2 已实现）、`FILE_SCAN_L3_DLP_DESIGN.md`（L3 已实现）
> 范围：检测链最后一层——把样本提交给外置沙箱，**结果异步回灌**；不含沙箱本身

## 1. 背景与目标

### 1.1 现状

- L0（魔数/熵/哈希信誉）、L1（YARA）、L2（解包递归）、L3（DLP）都是**本地、无状态、同步**判断。它们给不出「跑起来会做什么」。
- 沙箱是唯一能看到**动态行为**的一层，但它是外部服务：延迟秒级到分钟级，可能不可达，响应格式不受我们控制。

### 1.2 目标

| 目标 | 说明 |
|---|---|
| 不阻塞主流水线 | 提交与轮询在**独立线程**里做；本地检测链照常前进（设计原则同 pipeline §12） |
| 结果可关联 | 延迟到达的 `event=verdict` 带 `file_id`/`sub_id`/`sha256`/`correlation_id`，可与还原/L2 子事件 join |
| 不重复提交 | 按 sha256 做进程内 TTL 去重（at-least-once 重扫、同一文件多层投递都只提交一次） |
| 失败可观测 | 不可达/超时各写一条事件，**不重试到天荒地老**，也不丢账 |
| 配置可关 | 未配置 `sandbox_url` 时 stage 不注册，进程行为与之前完全一致 |

### 1.3 收益边界（诚实评估）

- **真收益**：把「本地判不了」的样本交给能跑起来的环境，结果回到同一条事件流；`sha256` 去重让重复投递成本可控。
- **不解的问题（v1 明确不做）**：
  - 不做沙箱协议适配层（各家 API 不同）。v1 约定一个极简 HTTP 契约（§4），换厂商只需改 `scan_sandbox.c` 的两个函数。
  - 不做结果入库/重放：进程退出时在途任务丢失（计数 `inflight_dropped`），不写盘。
  - 不做优先级队列/限速；只有定长队列 + 满则丢弃（计数）。
  - 不做证书固定/双向 TLS（`https://` 走系统 CA 校验）。

## 2. 决策记录

| # | 决策 | 结论 | 理由 |
|---|---|---|---|
| D1 | HTTP 客户端 | **libcurl**（硬依赖，`dependency('libcurl')`） | 手写 socket 只能覆盖明文 HTTP，TLS/重定向/超时全要自己写；curl 是唯一合理选择。构建环境已具备（8.5.0 + headers） |
| D2 | 并发模型 | **1 个 worker 线程 + 两个有界队列**：提交队列（主→worker）、结果队列（worker→主） | 主循环继续保持单线程语义（`scan_output` 只被主线程写）；不引入线程池，因为瓶颈是沙箱而不是我们 |
| D3 | 线程安全边界 | 主线程只碰 `scan_output`/统计/缓存；worker 只碰 HTTP 与结果队列；共享数据一律持锁 | 避免「异步」变成数据竞争；队列满时**丢弃而不是阻塞**，主流水线永不因沙箱停顿 |
| D4 | 去重键 | `sha256`（子文件由 L2 流式计算，顶层来自还原 JSONL） | 与 L3/沙箱自身都以哈希为身份；TTL 默认 1h，覆盖 at-least-once 重扫窗口 |
| D5 | 结果形态 | **延迟 `event=verdict`**，不修改已写出的父事件 | 父事件可能早已落盘（异步本质），回填需要重写文件；append-only 事件流才是正确模型 |
| D6 | 提交内容 | 默认 **multipart 上传文件**；`sandbox_upload_files=false` 时只发元数据（哈希/大小/file_id） | 沙箱要样本才能跑；但纯哈希查询模式对带宽/合规更友好，值得保留 |
| D7 | 失败语义 | 每个 HTTP 操作重试 `sandbox_retries`（默认 2）次；仍失败 → 一条 `event=sandbox_unreachable`；整任务超过 `sandbox_verdict_timeout_ms` → `event=sandbox_timeout` | 沙箱故障是常态，不能每条都无限重试；但必须能在事件流里看到「这个文件没查成」 |
| D8 | 提交是否影响父 verdict | **不影响**（不写 reason、不改 verdict） | 提交成功不代表任何判断；让它改 verdict 会制造「因为提交了所以可疑」的假信号。延迟 verdict 事件自行携带结论 |

## 3. 架构

```
file_scan_main 主循环（单线程）
  tail → queue → process_one()
                   └─ stage 链 l0 → l1 → l2 → l3 → l4
                                                  │
                            l4 = 入队（sha256 去重）│  不阻塞
                                                  ▼
                                        [submit queue, 有界]
                                                  │
                                    worker 线程 ──┴──> HTTP POST /submit
                                                   <── {"id": "<correlation>"}
                                        poll 每 poll_ms: GET /result/<id>
                                                   │
                                        [result queue, 有界]
                                                  ▼
    主循环每轮 drain ──> 写 event=verdict / sandbox_unreachable / sandbox_timeout
```

### 3.1 状态机（worker 视角）

```
job: {file_id, sub_id, sha256, size, path}
  ├─ POST /submit → 解析 id → 记 correlation_id
  ├─ 每 poll_ms: GET /result/<id>
  │    ├─ 200 + {"verdict":..}         → 结果队列 {kind=VERDICT}
  │    ├─ 404/202（排队中）            → 继续等到 verdict_timeout
  │    └─ 连接失败                     → 重试后 {kind=UNREACHABLE}
  └─ 超过 verdict_timeout              → {kind=TIMEOUT}
```

### 3.2 HTTP 契约（v1，换厂商只改两个函数）

| 请求 | 说明 |
|---|---|
| `POST <base_url>/submit` | `multipart/form-data`：`file` = 样本（`upload_files=true` 时）+ 表单字段 `sha256`、`size`；可选头 `X-Api-Key`。响应 `{"id": "<correlation>"}`（也接受 `{"correlation_id": ...}`） |
| `GET <base_url>/result/<id>` | 响应 `{"verdict":"clean|suspicious|malicious","label":"..."}`；`202` 或 `404` 视为「排队中」 |

## 4. 结果与事件

```json
{"ts":"...","event":"verdict","file_id":42,"sub_id":3,"sha256":"...",
 "sandbox":"<correlation>","verdict":"malicious","label":"emotet",
 "reason":"sandbox"}
```

- `event=verdict`：`sandbox` 字段是沙箱侧 correlation id；`verdict` 用与 scan 事件相同的三值；`label` 截断到 63 字节。
- 侧事件：`{"event":"sandbox_unreachable","file_id":..,"sha256":".."}`、`{"event":"sandbox_timeout",...}`。
- 事件字段与 scan 事件不冲突，读侧按 `event` 分派即可。

## 5. 资源预算

| 项 | 默认 | 说明 |
|---|---|---|
| 提交队列 | `sandbox_queue_depth=256` | 满则丢弃并计数（主链不停） |
| 结果队列 | 256（固定） | 满则丢弃最旧？——不：**满则丢弃新结果并计数**，避免主链滞后时内存无界 |
| HTTP 超时 | `sandbox_timeout_ms=5000` | 单次请求 |
| 整任务超时 | `sandbox_verdict_timeout_ms=60000` | 提交+轮询总预算 |
| 轮询间隔 | `sandbox_poll_ms=2000` | |
| 重试 | `sandbox_retries=2` | 每次 HTTP 操作 |
| 去重缓存 | `sandbox_cache_entries=4096` / `sandbox_cache_ttl_s=3600` | 定长哈希表，open addressing |
| 线程 | 1（`pthread`） | 退出时 join，2s 内收不掉则 detach 并计数 |

## 6. 配置（`[file_scan]` 增量）

```ini
# 未配置 = L4 stage 不注册（行为与之前完全一致）
# sandbox_url = http://127.0.0.1:8080
# sandbox_api_key = secret
sandbox_upload_files = true
sandbox_queue_depth = 256
sandbox_timeout_ms = 5000
sandbox_verdict_timeout_ms = 60000
sandbox_poll_ms = 2000
sandbox_retries = 2
sandbox_cache_entries = 4096
sandbox_cache_ttl_s = 3600
```

## 7. 失败策略

| 场景 | 行为 |
|---|---|
| `sandbox_url` 未配置 | stage 不注册，`scan_sandbox_run` 也不会被调用 |
| 样本无 sha256 | 跳过（无法去重 -> 重复提交成本不可控），计数 `skipped_no_hash` |
| 提交队列满 | 丢弃 + `dropped` 计数（不写事件，避免事件风暴） |
| 连接失败/5xx（重试后） | `event=sandbox_unreachable`，缓存条目标记失败但保留（TTL 内不重复提交） |
| 整任务超时 | `event=sandbox_timeout`（同样保留缓存条目） |
| 结果队列满 | 丢弃结果 + `results_dropped`（主链优先） |
| 进程退出 | 停 worker（cond 唤醒）、join；在途任务计数 `inflight_dropped`，不写盘 |

## 8. 实现备注（落地后补充）

- **libcurl** 用 easy API，每次请求独立 handle（提交走 `curl_mime` multipart，轮询走 GET）；`CURLOPT_NOSIGNAL=1` 保证多线程下不用信号。
- **线程**：`pthread` + `mutex`/`cond`；worker 在 `pthread_cond_timedwait`（1s）上等待，`scan_sandbox_cleanup()` 置 `shutdown` 后 `join`，在途任务只计数不写盘（设计 §7）。
- **去重表**：定长 open-addressing 哈希表（FNV-1a → 桶号，线性探测），容量向上取 2 的幂；表满时覆盖探测起点（重复提交只是成本问题，不影响正确性）。
- **实测**：假沙箱（先 202 后 malicious）端到端 ~1s 出 `event=verdict`；不可达（127.0.0.1:1）在 `timeout_ms` 内产生 `sandbox_unreachable`；同一 sha256 连续三次入队只提交一次（`cache_hits=2`）。

## 9. 测试计划

| 组 | 覆盖 |
|---|---|
| `test_scan_sandbox`（单测，无网络） | 未配置 → idle；无 sha256 → 跳过；去重缓存（插入/命中/过期/容量满）；队列满丢弃；结果队列 push/poll；JSON 提取（`id`/`correlation_id`/`verdict`/`label`，含转义与缺字段）；URL 拼接；不可达（指向 127.0.0.1:1）产生 `unreachable` 事件并计数；`cleanup` 幂等且能 join |
| `tests/integration/test_file_scan_sandbox.sh` | 起一个 python3 假沙箱（`/submit` 返回 id，`/result/<id>` 先 202 后返回 malicious）→ 跑 `file_scan_main` → 断言 `event=verdict` 带 `sandbox`/`label`/`sha256`，且父 scan 事件 verdict 未变 |
| 既有集成 | `test_file_scan.sh` 不配 `sandbox_url` → 断言事件数不变（回归「不配置即不改变行为」） |

## 10. 与既有层的关系

- 输入是**所有 stage 的综合产物**：任何文件（含 L2 子文件）都进 L4，因此归档内样本也会被送沙子。
- 与 L3 正交：DLP 说「泄露了什么」，沙箱说「跑起来会做什么」；两者都写事件，读侧按 `event` 分派。
- 未来可加：以 `dlp_hits > 0` 提升沙箱优先级（设计里留了 job 结构，不实现）。
