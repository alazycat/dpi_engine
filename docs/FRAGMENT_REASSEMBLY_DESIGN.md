# IP 分片重组设计（阶段 4）

> 状态：✅ 已实现完成（2026-12-01，提交 `efac20c`/`a3bdd22`/`15f2137`）
> 实现与设计的差异见文末「10. 实现更正」；前置：阶段 2 分片识别与守卫（`4f9953d`）已就绪

## 1. 背景与目标

### 1.1 现存缺陷（重组要解决的两个问题）

| 缺陷 | 机制 | 证据 |
|---|---|---|
| A. 非首片创建假流 | 非 v4/v6 首片不解析 L4、端口保持 0，flow key 端口为 0，流表入口无条件 `create=true` → 每个 `(src,dst,0,0,proto)` 假流占用流表容量、污染统计；首片带真实端口 → 同一数据报的片被拆进两条流 | `src/dpdk/dpdk_mbuf.c:165-178, 417-433, 613-618`；`src/dpi/dpi_flow.c:320` |
| B. 分片流量检测盲区 | 非首片守卫直接返回，nDPI 无 IP 重组能力 → 被分片的 UDP 元数据（DNS 大响应、NFS/TFTP/Syslog）与 UDP 文件还原（逐片误检）全部漏检 | `src/dpi/dpi_engine.c:186-191`；`src/filexfer/file_detector.c:702` |

### 1.2 收益边界（诚实评估）

- TCP 因 MSS<MTU 几乎不被 IP 分片；IPv6 仅源端可分片（RFC 8201），量更小。
- 分片流量占比通常 <1%，但漏检的恰是「大 payload」场景（UDP 元数据/文件）与主动逃逸流量。
- 防御价值：消除假流污染、恢复大包检测能力、暴露分片型攻击。

### 1.3 前置事实

- `dpi_process_raw_packet` 当前无任何调用者（仅声明+定义：`src/dpi/dpi_engine.h:121`、`src/dpi/dpi_engine.c:239`），且只支持 IPv4（`c_address.v4`）——合成数据报注入需新路径。
- 分片相关统计现为零（仅 `is_fragment`/`is_first_fragment` 布尔：`src/dpdk/dpdk_mbuf.h:93-94`），重组自带计数器组。

## 2. 决策记录（2026-12-01 用户确认）

| # | 决策 | 结论 |
|---|---|---|
| D1 | 处理范围 | **L3 统一重组**：重组在 IP 层完成，协议无关，TCP 分片包照常进流表检测，无协议分支 |
| D2 | IPv4 重叠策略 | **修剪重叠保留先到**（先到数据不可覆盖，重叠部分裁掉后入表并计数）；**IPv6 固定 RFC 5722：出现重叠即丢弃整个重组任务**，无选项 |
| D3 | 注入模型 | **全旁路 + 完成后注入**：分片（含首片）只进重组表不进流表；完成时以首片缓存端口建流，nDPI/元数据/文件检测一次性处理完整数据报；假流消失 |
| D4 | 默认开关与预算 | **默认启用 + 保守预算**；禁用时行为与现状完全一致（假流+守卫不变），零回归风险 |

统计口径变化（已批准）：分片数据报完成时计 1 包/全长字节（此前每片各建假流）。

## 3. 威胁模型与对策

| 攻击手法 | 对策 |
|---|---|
| 首片洪水（只发 offset=0 片占满表） | 仅首片可建表项 + `max_pending` 上限 + 表满丢弃计数 + 超时回收 |
| 孤儿片（非首片先到/无首片） | 无表项直接丢弃计数，不做「等首片」（真实片间乱序窗口毫秒级，损失可忽略；标注：IPv4 极端乱序时本来也无法重组） |
| 片数炸弹（单报文千片） | `max_fragments_per_datagram`（默认 64；65535/1280B IPv6 最小 MTU≈52，留裕量） |
| 偏移回绕（offset×8+len>65535） | 校验拒绝并弃整任务 |
| total_length 谎报 | 预算按**实际收到字节**计，声明值只用于完成判定 |
| 重叠片逃逸 | IPv4 修剪保留先到 + 计数；IPv6 RFC 5722 弃整任务（D2） |
| 键碰撞（同 ID 不同协议） | v4 键 = (src, dst, id, protocol)；v6 键 = (src, dst, id, fragment 头 next_header)；ID 空间按族独立 |

## 4. 架构

### 4.1 数据流（新增路径）

```
数据包 RX → dpi_mbuf_parse → 是 IP 分片？
                                ├─ 否 → 流表 → nDPI（现状，不变）
                                └─ 是 → 分片重组表（per-shard，独立于流表）
                                          ├─ 完成 → 完整数据报注入：
                                          │    首片端口补全 5 元组 → flow_shard_find_or_create
                                          │    → dpi_process_assembled（nDPI）
                                          │    → 元数据（缓冲变体）→ 文件检测（合成 payload）
                                          └─ 超时/溢出/重叠 → 丢弃 + 计数
```

### 4.2 新模块 `src/dpdk/dpdk_reasm.[ch]`

- **归属**：dpdk 层（L3 网络功能，与 `dpdk_mbuf` 同层；依赖 `dpi_pkt_info`、rte 分配器、common/log，不依赖 dpi 层）。
- **表结构**：per-shard 独立实例，owner-core 独占无锁访问（与 `flow_table_shard` 同构模式，`src/dpi/dpi_flow_shard.h:171-204`）。内部用 `rte_hash`（键 → pending 索引）+ 定长 pending 数组 + free list。
- **pending 项**：键、首片缓存（src/dst port、vlan_id、时间戳、total_length/payload_len）、按 offset 有序的片链表（片节点存 `[offset, len, data copy]`，data 用 `rte_pktmbuf_read` 拷出，天然支持 multi-segment）、covered_bytes（修剪后）、received_bytes（预算口径，未修剪）、片数。
- **API**：
  ```c
  struct dpdk_reasm_config { uint32_t max_pending; uint32_t byte_budget;
                             uint32_t max_fragments; uint32_t timeout_seconds; };
  struct dpdk_reasm_table *dpdk_reasm_create(const struct dpdk_reasm_config *cfg);
  void dpdk_reasm_destroy(...);
  /* 返回 PENDING / COMPLETED / REJECTED；COMPLETED 时组装结果写入调用者缓冲 */
  int dpdk_reasm_submit(struct dpdk_reasm_table *t, const struct dpi_pkt_info *info,
                        const struct rte_mbuf *mbuf,
                        uint8_t *out_buf, uint32_t out_cap, uint32_t *out_len);
  uint32_t dpdk_reasm_check_timeouts(struct dpdk_reasm_table *t, time_t now);
  void dpdk_reasm_get_stats(const struct dpdk_reasm_table *t, struct dpdk_reasm_stats *out);
  ```
- **完成判定**：IPv4：covered_bytes == `total_length - ip_hdr_len`（各片 payload 覆盖字节数，修剪后无重叠无空洞）。IPv6：covered == `payload_len`（IPv6 头声明）且首片 M 链闭合由覆盖数隐式保证；末片 M=0 时才可能判完成（M=1 且覆盖已满 = 声明不一致，弃任务防谎报）。
- **组装输出**：写入调用者（worker）提供的常驻复用缓冲 64KB（`rte_malloc` 一次/worker），不每表项预分配。

### 4.3 接线点（改动面复述）

| 文件 | 改动 |
|---|---|
| `src/dpi/dpi_flow.c` | `flow_table_process_packet` 开头：parse 一次 → `info.is_fragment` 且重组启用 → 提交重组表；PENDING/REJECTED 直接 return（不进流表）；COMPLETED → 首片端口补全 key → 原有建流路径 → 检测/元数据走合成数据报。新增 `_ex` 变体带出参（assembled payload 指针+长度），旧签名包装调用（生产调用者仅 `dpi_main.c:202`，测试未直接调用） |
| `src/dpi/dpi_engine.c` | 新增 `dpi_process_assembled(ctx, entry_ndpi_flow, family, ip_hdr, total_len, ts, result)`：v4/v6 统一，`ndpi_detection_process_packet` 输入从 IP 头开始（与 `dpi_process_packet` 喂法一致，`dpi_engine.c:246-253`） |
| `src/dpi/dpi_flow.c` | `flow_entry_extract_metadata` 增加缓冲区变体（payload 指针代替 mbuf re-parse，`dpi_flow.c:228-283`） |
| `src/apps/dpi_main.c` | worker_loop：`file_detector_check` 分支——assembled 出参非 NULL 时用合成 payload（避免二次 parse 首片 mbuf 误检）；周期清理处（`dpi_main.c:229-242`）追加 `dpdk_reasm_check_timeouts`；启动时按配置创建 per-worker 重组表、注册统计 |
| `src/common/config.*` + `config/dpi_engine.conf` | `[reasm]` 节：`enabled=true`、`timeout_seconds=30`、`max_pending=256`、`byte_budget_mb=2`、`max_fragments=64`（`config_get_*` API，参照 `dpi_main.c:363` 用法） |
| 重组禁用路径 | 行为与现状完全一致：非首片照旧进流表（假流）+ `dpi_engine.c:186` 守卫，零回归 |

### 4.4 统计（per-shard，聚合同 `flow_table_stats` 模式）

`fragments_recv`、`pending_created`、`completed`、`timed_out`、`dropped_orphan`、`dropped_overflow`（表满/预算满）、`dropped_overlap`（v4 修剪计数 / v6 弃任务计数）、`dropped_malformed`（回绕/片数超限/谎报）。

## 5. 内存预算（D4 保守默认）

| 项 | 默认 | 最坏占用 |
|---|---|---|
| `max_pending`/shard | 256 | 固定开销 ~100B/项 ≈ 25KB |
| 字节预算/shard | 2MB（按收到字节） | 先触顶者生效（丢新首片） |
| 组装缓冲/worker | 64KB × 1 | 常驻 |
| 4 worker 合计 | — | <10MB，与流表同量级 |

## 6. 重组规则细节

- **仅首片建表项**（D3 防首片洪水）；atomic fragment（offset=0 且 M=0）不是分片，不进重组（阶段 2 语义不变）。
- **IPv4 插入算法**：解析 offset（×8 字节单位）与片长；片数 > max_fragments → 弃任务；与已有区间重叠 → 修剪重叠部分，保留先到数据（修剪事件计 `dropped_overlap`）；插入后维护有序链表与 covered_bytes。
- **IPv6 插入算法**：同上，但任何重叠（含边界相接以外的交叠）→ **直接弃整个任务**（RFC 5722）并计 `dropped_overlap`。fragment 头 next_header 作为键的 protocol 字段。
- **超时**：默认 30s 无新片即弃任务并回收（挂 worker 周期清理）。超时/弃任务后同键新首片可重新建表项。
- **多线程**：每 worker 仅访问自己的重组表实例（RSS 保证同一 5 元组同队列；同键分片必然同 worker，无需跨核协调）。

## 7. 测试计划

`tests/test_dpdk_reasm.c` 新组（伪包构造复用 test_dpdk_mbuf 手法，EAL `--no-huge -m N --file-prefix` 照旧）：

| 用例 | 断言 |
|---|---|
| v4 两片顺序/乱序重组 | COMPLETED，输出字节 == 手工拼接，长度/偏移正确 |
| 孤儿非首片 | REJECTED，`dropped_orphan` 计数 |
| 首片洪水触 max_pending | 新首片 REJECTED，`dropped_overflow` 计数 |
| 超时回收 | 30s（测试可配置短超时）后 check_timeouts 回收，槽位可复用 |
| v4 重叠修剪 | 保留先到数据，重叠计入 `dropped_overlap`，完成后字节正确 |
| v4 偏移回绕 | offset×8+len>65535 → 弃任务 `dropped_malformed` |
| 片数超限 | >max_fragments → 弃任务 |
| total_length 谎报 | 预算按收到字节；M=0 但覆盖不足 → 弃任务 |
| v6 fragment 重组 | 扩展头链 + fragment 重组正确，键含 next_header |
| v6 重叠 | RFC 5722 弃整任务 |
| atomic 片 | 不进重组表（直通流表路径） |
| 集成：分片 UDP→注入 | flow_table 层完成注入：流建成（真实端口）、nDPI 识别、元数据 raw 变体触发、file_detector 拿到合成 payload、流统计 1 包/全长 |

## 8. 实现步骤（每步：实现+单测+WSL 回归+本地提交，不推送）

1. ✅ **IPv4 重组表**：`dpdk_reasm.[ch]` 骨架 + v4 键/插入/完成判定/超时/统计 + `test_dpdk_reasm` v4 用例（`efac20c`）。
2. ✅ **IPv6**：v6 键 + RFC 5722 重叠语义 + v6 用例（`a3bdd22`）。
3. ✅ **注入路径**：`dpi_flow.c` 旁路接线 + `_ex` 出参 + `dpi_process_assembled` + 元数据缓冲变体 + worker 文件检测分支 + 配置项 + 集成用例（`15f2137`）。
4. ✅ **文档回写**：`DEVELOPMENT_PLAN.md` 阶段 4 进展、`ARCHITECTURE.md` 数据流图、项目记忆更新。

## 9. 风险与开放问题

- 无未决开放问题（四项决策已定）。
- 已知取舍：IPv4 孤儿片不等待首片（极端乱序丢弃）；统计口径变为「每数据报一条」。
- 存量问题不变：ASan 下 `test_get_protocol_category_unknown` 与本项目无关。

## 10. 实现更正（实现后回写）

1. **offset 回绕防护**：设计的「`offset×8 + len > 65535` → 弃任务（`dropped_malformed`）」未按字面实现——提交时以
   `frag_len = min(captured, claimed_payload - off)` 钳位（`dpdk_reasm.c` reasm_submit_common），超出声明跨度的字节从不入库，回绕（off + len 越过 16 位边界）结构性不可能发生。`dropped_malformed` 实际覆盖：首片不可用捕获、l3_len 超限、片数炸弹。
2. **IPv4 重叠计数口径**：`dropped_overlap` 记修剪命中的重叠区间数（一次提交可多次累加）；IPv6 记任务弃置次数（一次弃整任务计 1，即使命中多个已存片）。
3. **提交入口签名**：设计的 `out_len` 出参改为 `struct dpdk_reasm_result`（首片地址/端口/vlan/l3_len/total_len），供注入路径合成流键与 nDPI 输入，避免二次解析首部。
4. **IPv6 完成判定**：与 IPv4 完全统一（`covered >= claimed_payload && seen_last`），claimed 载荷 = `payload_len` 域 − 扩展链长；设计 4.2 的「M=1 且覆盖已满弃任务防谎报」未单列——依赖同一判等条件自然拒绝（覆盖满但 M=1 时 seen_last 不成立，任务继续等待，超时回收）。
