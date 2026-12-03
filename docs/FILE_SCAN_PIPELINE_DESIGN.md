# 还原后检测流水线设计（file_scan）

> 状态：✅ 已实现（2026-12-03，L0 + L1 YARA；DEVELOPMENT_PLAN.md §1.12/§1.13 有提交级明细）
> 前置：文件还原 Secondary 进程与 JSONL 结构化输出已就绪（`fr_output.{c,h}`）
> 范围：还原完成后对落盘文件执行独立检测的流水线架构；首版实现 L0 轻量层，L1–L4 预留挂载位

## 1. 背景与目标

### 1.1 现状

- Primary（`dpi_main`）在传输过程中做流内文件检测（`src/filexfer/file_detector.c`），产出 file_id/flow_id 与声明的 content_type。
- Secondary（`file_restore_main`）重组落盘，完成时经 `handle_file_end`（`src/file_restore/fr_main.c:279-353`）计算 MD5/SHA256 并写 JSONL 终态事件（`src/file_restore/fr_output.c:141-166`，字段：ts/event/reason/file_id/flow_id/path/size/integrity_ok/md5/sha256）。
- **缺口**：文件落盘后没有任何"以完整文件为对象"的检测。流内检测只见字节片段，无法做整文件熵分析、整文件哈希信誉、魔数交叉复核（声明类型 vs 实际内容）。

### 1.2 目标

| 目标 | 说明 |
|---|---|
| 完整文件检测 | 以还原产物为对象：魔数复核 + 熵分析 + 本地哈希信誉（L0） |
| 与还原解耦 | 独立进程消费还原完成事件；检测崩溃/升级不影响还原 |
| 结果可关联 | 结果事件携带 file_id/flow_id/md5/sha256，与还原 JSONL 可 join |
| 演进留位 | L1 YARA / L2 递归解包 / L3 DLP / L4 外置沙箱以统一 stage 接口预留（四层均已落地） |

### 1.3 收益边界（诚实评估）

- L0 无第三方依赖（`file_magic.c` 仅依赖 `common/log.h`，`src/filexfer/file_magic.c:7-11`），零供应链风险，但对已知恶意样本只覆盖"本地信誉名单内"的部分——名单质量决定上限。
- 失败半截文件（timeout/flow_expire）首版不扫描：内容不完整，哈希与熵均不可信，误报成本高于收益。
- 检测结果只写 JSONL，不做阻断/告警联动——消费方（SIEM/告警管道）不在本设计范围。

## 2. 决策记录（2026-12-03 用户确认）

| # | 决策 | 结论 |
|---|---|---|
| D1 | 进程边界 | **独立检测进程** `file_scan_main`：故障隔离、依赖隔离、可独立扩展；还原进程保持仅依赖 {ipc, common} |
| D2 | 事件分发 | **JSONL tail**：复用 `fr_output` 现有通道，检测进程 tail `file_restore_*.jsonl`，断点用 offset 状态文件；不新增 IPC ring、不观察还原目录 |
| D3 | 首版能力 | **L0 轻量级**：魔数复核 + 熵分析 + 本地 hash 信誉；YARA/解包/沙箱仅在架构上预留 stage 挂载位 |

### 2.1 推论（由 D1/D2 直接得出）

- `file_scan_main` **不挂 DPDK**：tail JSONL + 读文件只需文件系统，无需 hugepage/共享内存/rte_eal，无 `--file-prefix` 运维负担——比照 `file_restore_main` 的 DPDK secondary 模式显著简化。
- tail 对象是 `structured_output_dir`（`[file_restore] structured_output_dir`，`config/dpi_engine.conf:78`）。该目录未配置 = 还原 JSONL 禁用 = 检测流水线无输入源，`[file_scan]` 必须前置校验并 fail-fast。
- 还原 JSONL 为每进程启动一个文件（`fr_output_init` 以时间戳命名、`fopen "w"`，`fr_output.c:81-84`），**轮转仅发生在还原进程重启时**——tail 状态机按"出现更新的时间戳文件 = 旧文件封口"处理，无需写方协作。

## 3. 威胁模型与对策

| 攻击手法 | 对策 |
|---|---|
| 网络侧文件名路径逃逸 | 还原侧已有 `sanitize_filename`（`fr_file.c:124,258`）；扫描侧再加纵深：打开前 realpath 前缀校验必须位于还原 `output_dir` 下 + `O_NOFOLLOW` |
| JSONL 被篡改注入恶意 path | 同上——tail 只信"行格式合法 + path 归属还原目录"，不信行内容语义 |
| 还原进程崩溃留下半行 | tail 只处理以 `\n` 结尾的完整行；offset 停在最后完整行尾，半行随下次写入补全或被截断逻辑丢弃 |
| 扫描风暴（事件突发） | 内存 FIFO 上限 `max_queue_depth`；队满停止读 tail（背压），事件留在磁盘 JSONL 不丢，先消化队列再继续读 |
| 重复扫描（scan 崩溃于"已处理未写 state"窗口） | at-least-once 语义：接受重复扫描，结果事件幂等（同 file_id 重复记录无害）；不引入去重表 |
| TI 名单文件过大 | `max_ti_entries` 装载上限，超限截断 + warn |
| 病态文件系统/巨型文件 | per-file 扫描预算 `scan_timeout_ms`；熵/魔数按采样上限读取，不全量读大文件 |
| 磁盘写满 | 结果 JSONL 按大小轮转（复用 metadata `output_rotate_mb` 先例）；写失败降级为停用 + warn（同 `fr_output.c:172-179` 模式） |

## 4. 架构

### 4.1 进程拓扑与数据流

```
Primary dpi_main ──IPC ring──> file_restore_main (Secondary, DPDK)
                                   │  handle_file_end 成功
                                   │  fr_output_file_event()
                                   ▼
                    <structured_output_dir>/file_restore_<ts>.jsonl
                                   │  tail（poll 轮询 + offset 状态）
                                   ▼
                    file_scan_main（独立进程，非 DPDK）
                        │ parse 完整行 → 校验 path → 入队（FIFO，上限背压）
                        ▼
                    L0 检测 stage（顺序执行）
                        ├─ magic 复核   （file_magic + content_type/扩展名比对）
                        ├─ 熵分析       （分段采样 Shannon 熵）
                        └─ hash 信誉    （本地 TI 黑/白名单查表）
                        ▼
                    <output_dir>/scan_result_<ts>.jsonl（结果事件，轮转）
```

### 4.2 事件通道协议（tail 状态机）

```
启动:
  读 state 文件 {last_file, last_offset}
  枚举 <input_dir>/file_restore_*.jsonl 按文件名排序（时间戳名天然有序）
  ├─ state 有效且文件存在 → 从 last_file 的 last_offset 继续
  ├─ state 无效/文件缺失   → 从最新文件开头开始（warn，接受重复扫描）
  └─ state 落后多个文件     → 依次扫完中间文件再跟进最新（不丢事件）

每轮（input_poll_ms，默认 500ms）:
  read 至 EOF → 按 '\n' 切完整行 → 逐行 parse：
    event=complete → 校验 path 存在且 realpath 前缀 ∈ 还原 output_dir → 入队
    event=failed   → 跳过并计数（见 1.3）
    解析失败       → tail_parse_errors++，跳过该行
  offset 推进到最后完整行尾 → 批量后原子写 state（tmp+rename）
  EOF 后若发现更新的 file_restore_*.jsonl → 切换（旧文件视为封口）
  当前文件 size 变小（外部截断）→ 按 size=0 重开对齐，warn
  队列满 → 本轮不读（背压，见 §3）
```

关键约束：**offset 只停在完整行尾**。`fr_output` 全缓冲写（`fr_output.c:93`）+ 周期 flush（`fr_main.c:621`）保证通常行完整；崩溃窗口的半行由该约束天然容忍。

### 4.3 新模块 `src/scan/`（前缀 `scan_`）

| 文件 | 职责 | 依赖 |
|---|---|---|
| `scan_tail.c/h` | JSONL tail 状态机 + offset 状态文件 | common |
| `scan_queue.c/h` | 有界 FIFO + 背压 | common |
| `scan_stage.c` | stage 注册表实现（API 声明于 `scan.h`） | common |
| `scan_repute.c/h` | TI 名单装载（启动 + SIGHUP 热重载）与 md5/sha256 查表 | common（dpi_hash） |
| `scan_l0.c/h` | L0 三检查 + verdict 聚合 | common, file_magic |
| `scan_output.c/h` | 结果 JSONL 写入 + 大小轮转 | common |
| `scan_yara.c/h` | L1 YARA 规则匹配（libyara 4.x，yara_dep 硬依赖） | yara |
| `scan.h` | 事件结构、stage 注册 API（L1–L4 预留） | — |

**stage 预留接口**（首版仅注册 l0 一个 stage）：

```c
struct scan_file_ctx {           /* 贯穿所有 stage 的单文件上下文 */
    uint64_t file_id, flow_id;
    char path[];                 /* 已校验的还原路径 */
    char declared_type[];        /* content_type（来自还原 JSONL 新字段） */
    const uint8_t *md5, *sha256; /* hex，复用还原侧流式计算结果，不重算 */
    uint32_t size;
    /* stage 间传递：magic 识别结果、熵值、verdict/reasons 由各 stage 填写 */
};
typedef int (*scan_stage_fn)(struct scan_file_ctx *ctx);
/* L2 递归解包实现时：stage 可向队列回注子文件（深度/预算由 ctx 限额） */
```

 verdict 聚合规则：TI 命中 blacklist → `malicious`；任一可疑 reason → `suspicious`；否则 `clean`。

**L0 检查细节**

1. **magic 复核**：读文件头 `magic_sample_kb`（默认 64KB）→ `file_magic` 识别实际类型 → 与事件 `content_type` 映射的预期类别（application/zip→ARCHIVE、image/*→IMAGE…）及文件扩展名三方比对；不一致记 `type_mismatch`（伪装检测）。
2. **熵分析**：Shannon 熵 H=-Σp·log₂p（256 字节值域，归一化 /8）。采样：文件 ≤3MB 全量；否则头/中/尾各 1MB 分段（防高熵段藏尾部规避头部采样）。`> entropy_high`（默认 7.5/8）且实际类型非已知压缩/加密类 → `high_entropy`；`< 0.5` 且声明为二进制类 → `low_entropy`（填充可疑）。
3. **hash 信誉**：md5 与 sha256 分别查 TI 表（key 为 hex 字符串）。TI 文件格式：每行 `<hex> <label>`，`#` 注释；label 含 `black`/`malicious` 记黑，`white`/`benign`/`clean` 记白，其余忽略。命中 blacklist → `malicious`；命中 whitelist 不短路（仍执行 1/2，reasons 照记，但 verdict 不降级为 suspicious）。

### 4.4 结果事件 schema（`scan_result_<ts>.jsonl`）

```json
{"ts":"2026-12-03T12:00:00","event":"scan","file_id":42,"flow_id":7,
 "path":"/var/dpi/files/xxx.bin","size":102400,
 "md5":"...","sha256":"...","declared_type":"application/zip",
 "magic_type":"PE executable","entropy":7.82,
 "verdict":"suspicious","reasons":["type_mismatch","high_entropy"],
 "scanner":"l0","scan_us":1830}
{"ts":"...","event":"scan_error","file_id":43,"reason":"enoent","scan_us":95}
{"ts":"...","event":"scan_timeout","file_id":44,"reason":"budget_exceeded"}
```

- `event=scan` 携带全部上下文；异常事件只带 file_id/reason。
- 命中 blacklist 时额外携带 `"ti_label":"<名单标签>"`。
- path/md5/sha256 与还原 JSONL 直接可 join（file_id/flow_id 冗余携带方便单条溯源）。

## 5. 持久化与恢复

| 项 | 设计 |
|---|---|
| state 文件 | `<state_file>`（默认 `<output_dir>/scan_state.json`）：`{"last_file":"file_restore_20261203_120000.jsonl","last_offset":84213}` |
| 写入时机 | 每轮读完 EOF 后、每处理 N 行（默认 1000）各一次；tmp+rename 原子替换 |
| 崩溃恢复 | at-least-once：最多重复扫描最近一轮窗口内文件，结果幂等 |
| 多 scan 实例 | 不支持（state 文件无锁语义）；文档层面约束单实例部署 |

## 6. 资源预算

| 项 | 默认 | 说明 |
|---|---|---|
| 队列内存 | `max_queue_depth=4096` × 条目 ~200B | <1MB 常驻 |
| 单文件读上限 | 魔数 64KB + 熵采样 ≤3MB | 不随文件大小增长 |
| TI 表 | `max_ti_entries=100000` | dpi_hash 两张（md5/sha256 各一） |
| CPU | 单线程顺序扫描 | L0 每文件毫秒级；吞吐瓶颈在磁盘读，风暴时背压兜底 |

## 7. 配置设计（`[file_scan]` 节，`config/dpi_engine.conf`）

```ini
[file_scan]
# 总开关；enabled 但 input_dir 未配置或目录不存在 → 启动失败（fail-fast）
enabled = true
# 还原 JSONL 目录（必须与 [file_restore] structured_output_dir 一致）
input_dir = /var/log/dpi/file_restore
# 结果输出目录（自动创建）
output_dir = /var/log/dpi/file_scan
# 结果 JSONL 单文件大小上限（复用 metadata output_rotate_mb 语义）
output_rotate_mb = 100
# tail 状态文件（断点续扫）
# state_file = /var/log/dpi/file_scan/scan_state.json
# 轮询间隔（毫秒）
input_poll_ms = 500
# 本地信誉名单（每行 "<hex> <label>"；空 = 不启用该项查表）
# ti_blacklist = config/ti_blacklist.txt
# ti_whitelist = config/ti_whitelist.txt
# TI 装载上限（每表）
max_ti_entries = 100000
# 熵阈值（0-8，高于此值且类型非压缩/加密 → high_entropy）
entropy_high = 7.5
# 魔数采样大小（KB）
magic_sample_kb = 64
# 单文件扫描预算（毫秒）
scan_timeout_ms = 10000
# 队列深度上限（满则背压暂停 tail）
max_queue_depth = 4096
stats_interval = 60
log_file = /var/log/dpi/file_scan.log
log_level = INFO
```

加载方式照抄 `file_restore_main.c:216-267` 的 `[file_restore]` 节模式（`config_has_section` + `config_get_string/uint`）。

## 8. 失败与超时策略

| 场景 | 行为 |
|---|---|
| 目标文件消失/不可读（EACCES/ENOENT） | 写 `scan_error` 事件，**不重试**（还原目录信任域内文件不会自行消失；消失=运维干预，属异常记录对象） |
| 单文件超预算 | 终止该文件扫描，写 `scan_timeout`；魔数结果若已得则保留在事件中（实现：协作式预算检查——`scan_l0` 在 magic 读取后与熵读取每 64KB 块后检查时钟，超限返回 `-DPI_ETIMEOUT`，`scan_output_timeout_event` 携带已识别的 `magic_type`；无硬看门狗，病态 FS 卡死在单次 read 内的情形仍需工作线程方案） |
| TI 名单装载失败/超限 | 黑名单失败 → 仅跳过信誉检查（warn，其余 L0 检查照常）；白名单失败 → 同理；两者不阻断进程 |
| state 写失败 | warn + 继续内存态运行；下次启动从头扫（重复扫描可容忍） |
| 结果 JSONL 写失败 | 降级停用结果通道（同 `fr_output.c:172-179` 的 warn-once 模式），tail 继续消费（检测不因输出通道故障停摆） |
| input 目录下无任何 JSONL | 正常空转轮询（还原侧可能尚未启用 structured_output_dir） |

## 9. 统计

SIGUSR1 + 周期输出（照 `file_restore_main.c:350-371` 模式）：`tail_lag_bytes`（距 EOF 滞后字节）、`queue_depth`、`files_scanned`、`verdict_clean/suspicious/malicious`、`events_failed_skipped`、`tail_parse_errors`、`scan_errors/timeouts`、`ti_entries_{md5,sha256}`。

## 10. 测试计划

| 新组 | 覆盖 |
|---|---|
| `test_scan_tail` | 完整行解析 / 半行容忍 / offset 断点恢复 / 轮转切换（新时间戳文件）/ 截断对齐 / state 原子写 |
| `test_scan_repute` | TI 装载 / label 归类 / 查表命中 / 上限截断 / SIGHUP 重载 |
| `test_scan_l0` | magic 与 content_type 比对矩阵 / 扩展名不一致 / 熵分桶（全量与分段采样）/ verdict 聚合规则 / whitelist 不短路 |
| `test_scan_output` | JSON 转义（网络来源 path）/ 轮转 / 异常事件 |
| `tests/integration/test_file_scan.sh` | 造还原 JSONL + 落盘样本文件 → 启动 `file_scan_main` → 断言结果 JSONL 字段与 verdict（照 `test_file_restore.sh` 手法） |

WSL 验证：`grep '^Ok:|^Fail:'` 全绿 + `~/dpi_build_asan` 无新增失败。

## 11. 实现接线点（行号级）

| 文件 | 改动 |
|---|---|
| `src/file_restore/fr_file.h/.c` | 新增 `fr_file_get_content_type()`（content_type 已存于 ctx，`fr_file.c:252-254`） |
| `src/file_restore/fr_output.h/.c` | `fr_output_file_event()` 增加 `content_type` 参数；JSONL 行追加 `,"content_type":"..."` 字段（转义同 path，`fr_output.c:124-128`） |
| `src/file_restore/fr_main.c:331-335, 377-381, 424-428` | 三处调用点传入 `fr_file_get_content_type()`；失败事件也携带（FILE_START 即有，帮助扫描侧溯源半截文件） |
| `src/scan/*` | 全新模块（见 §4.3），依赖仅 common + file_magic |
| `src/apps/file_scan_main.c` | 新入口：**不调 `rte_eal_init`**；信号（QUIT/USR1/SIGHUP-TI 重载）；主循环 poll→dequeue→scan→output |
| `src/apps/meson.build` | `executable('file_scan_main', ...)`：deps 用 `common_deps` + 单独编译 `file_magic.c`（不引入整个 filexfer——`filexfer_sources` 含 detector/handlers 且拉入 dpi 层） |
| `config/dpi_engine.conf` | 新增 `[file_scan]` 节（§7） |
| `tests/unit/meson.build` + 新测试 | §10 四组单测 |
| `docs/DEVELOPMENT_PLAN.md` | 追加阶段条目与提交记录 |

顺序建议：① fr_output/fr_file 扩展（连带单测更新）→ ② scan_tail + state（tail 单测）→ ③ scan_repute + scan_l0（单测）→ ④ scan_output + file_scan_main 组装 → ⑤ 集成脚本 + 文档回写。

## 12. 未来演进（L1–L4 挂载方式，首版不实现）

| 层 | 挂载方式 | 关键约束 |
|---|---|---|
| L1 YARA | ✅ 已实现（2026-12-03，见 DEVELOPMENT_PLAN §1.13）：`yara_dep` 硬依赖 stage；`yara_rules_dir` 未配置或装载失败 → stage 不注册（运行期降级为纯 L0） | 规则目录字典序装载，fail-closed |
| L2 递归解包 | stage 识别 ARCHIVE → 解包到临时区 → 子文件构造 `scan_file_ctx` 回注队列 | 深度上限（默认 3）、解包字节预算、单包超时；防 zip 炸弹沿用 §3 背压与超时。**详细设计：`docs/FILE_SCAN_L2_UNPACK_DESIGN.md`** |
| L3 DLP | ✅ 已实现（2026-12-04）：9 条手写扫描器 + 校验算法 + 自定义关键词，`dlp_hits` 进事件。详细设计：`docs/FILE_SCAN_L3_DLP_DESIGN.md` | 依赖 L2 解包产出；归档内文本自动被扫 |
| L4 外置沙箱 | ✅ 已实现（2026-12-04）：libcurl + 单 worker 线程提交/轮询，`event=verdict` 延迟到达。详细设计：`docs/FILE_SCAN_L4_SANDBOX_DESIGN.md` | 沙箱不可达 → `sandbox_unreachable`；不阻塞本地流水线 |

所有新增层只改 `scan.h` 的 stage 注册点与 `scan_file_ctx` 扩展字段，tail/queue/output 通道与 schema 兼容（JSON 新增字段向后无害）。
