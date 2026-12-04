# L3 敏感数据检测（DLP）设计（file_scan stage）

> 状态：✅ **已实现**（2026-12-04，设计 §4 规则集 + §6 测试全部落地；`tests/fuzz/fuzz_scan_dlp.c` 覆盖扫描器边 界）
> 前置：`docs/FILE_SCAN_PIPELINE_DESIGN.md`（L0/L1 已实现）、`docs/FILE_SCAN_L2_UNPACK_DESIGN.md`（L2 递归解包已实现，子文件走完整链）
> 范围：检测链的 **L3 stage**——对（已解包的）文件做文本侧敏感数据识别；不含 L4 沙箱
> 相关：`docs/METADATA_EXTENSION_PLAN.md` §6 已给出敏感类型枚举与正则草案，本设计沿用其类型划分

## 1. 背景与目标

### 1.1 现状

- L2 把归档内文件变成了独立检测对象（`e00001_payload.exe` 之类），但整条链只回答「这个文件**危险吗**」（malware），不回答「这个文件**泄露了什么**」（data loss）。
- 元数据层（`src/metadata/`）只覆盖协议首部字段，不碰文件正文。
- 现状能命中的只有：TI 名单（已知恶意哈希）、YARA（字节规则）、熵/魔数。三者对「一份正常导出但含 5 万个身份证号的 CSV」完全无感。

### 1.2 目标

| 目标 | 说明 |
|---|---|
| 文本侧敏感数据识别 | 邮箱、中国身份证、手机号、银行卡、云凭据（AWS/GCP）、JWT、PEM 私钥、口令字面量、自定义关键词 |
| 降低误报 | 能校验的一律校验：身份证 GB 11643 mod-11-2 校验位、银行卡 Luhn、日期合法性、手机号边界；不靠「正则看起来像」 |
| 与 L2 组合 | 归档内文件（子事件）自动获得 DLP 结论，无需额外接线 |
| 可运维 | 规则按需开关（`dlp_rules`）、自定义关键词表、字节/命中数预算、命中计数进事件 |

### 1.3 收益边界（诚实评估）

- **真收益**：把「文件内容泄露」变成可检索的事件（`reasons:["dlp:cn_id","dlp:aws_key"]` + `dlp_hits`），归档投递内部也能看到；这是合规审计（GDPR/PIPL）最小的可用面。
- **不解的问题（v1 明确不做）**：
  - **不做文档流解码**：PDF 压缩流、Office/OLE、docx（zip 内的 XML 已由 L2 解出，可被扫到；但 PDF 正文扫不到）。这是 v1 最大的盲区。
  - **不做 UTF-16 / GBK**：只按 ASCII/UTF-8 处理；UTF-16LE 文本在文本度判定处即被跳过。多字节识别留 v2。
  - **不做上下文置信度**（无 NLP/邻域打分），命中即计数；误报靠校验算法压，不靠模型。
  - **不做脱敏输出**：不把匹配值写进事件（避免把泄露物再落一份日志）。只给类型与计数。
  - 识别不到 `meta_*` 那种协议语义，只看字节。

## 2. 决策记录（待评审）

| # | 决策 | 结论 | 理由 |
|---|---|---|---|
| D1 | 匹配引擎 | **形状类用手写扫描器；字面量类走一台 Aho-Corasick 自动机**，不用 POSIX regex | 目标模式分两类：有界定长/半定长结构（18 位身份证、16–19 位卡号、JWT）用手写状态机，更短更快且**无回溯风险**；而关键词/凭据前缀这类纯字面量集合是「多模式一次扫描」问题，逐条 BMH 的成本是 O(模式数×字节)，实测 1000 条关键词扫 4MB 要 1172ms（§8），自动机把同样的集合压成单遍 3.5ms |
| D2 | 误报控制 | **能校验必须校验**：身份证 mod-11-2 + 日期合法、银行卡 Luhn、手机号前缀与数字边界、每个匹配要求两侧非同类字符 | 宁可漏掉畸形号码，也不要让运营关掉这个功能；DLP 的信噪比比恶意检测更依赖精度 |
| D3 | 文本度判定 | 先按 magic 类别短路（ARCHIVE/IMAGE/VIDEO/AUDIO/EXECUTABLE 直接跳过），再按「可打印字符 ≥ 95% 且首 4KB 无 NUL」放行 | 避免在二进制里跑一遍全扫描器；同时挡住「随机字节恰好包含 AKIAxxxx」这类噪音 |
| D4 | 结果表达 | **每规则最多一条 reason**（`dlp:<rule>`），命中总数进 `dlp_hits` 字段；verdict 由 `dlp_flag` 决定是否升 SUSPICIOUS | reason 有 8 条上限（`SCAN_REASON_MAX`），「一条规则一个 reason」既省额度又可聚合；具体匹配值不落日志（D5 反向要求） |
| D5 | 不落匹配值 | 事件里只有类型与计数，没有匹配文本 | 检测日志本身不能成为新的泄露源 |
| D6 | 规则来源 | 内置规则集 + 可选**自定义关键词**文件（每行一个，大小写不敏感） | 内置覆盖通用 PII/凭据；组织特有名词（项目代号、客户名）只能靠配置，且不需要教用户写正则 |
| D7 | stage 顺序 | `l0 → l1 → l2 → l3` | L3 最贵且只在文件可读时才有意义；L2 的子文件也会走完整链，因此归档内文本自动被扫（这是把 DLP 放在 stage 链而不是单独模块的唯一理由） |

## 3. 资源与威胁模型

| 项 | 设计 |
|---|---|
| 读入上限 | `dlp_max_bytes`（默认 4MB），超出部分不扫（记 stats，不记 reason） |
| 时长预算 | 复用 `scan_timeout_ms`：读循环每 64KB、自动机扫描每 `SCAN_AC_POLL_STEP`（64KB）、每条规则前各检查一次时钟，超限停止并保留已有命中（2026-12-04 整改：此前只在读阶段检查，匹配阶段可无限超时） |
| 命中上限 | `dlp_max_hits`（默认 64）：达到后停止计数（防「大 CSV 每行一个身份证」把 CPU 烧满）；字面量自动机在回调里直接按此预算停止扫描 |
| 病态输入 | 无回溯、无递归，单遍线性扫描；字面量规则**一次遍历**覆盖全部模式（模式数只影响启动期建表，不影响扫描成本） |
| 日志泄露 | 事件不含匹配值（D5）；只记录类型与计数 |
| 内存 | 读缓冲 ≤ `dlp_max_bytes`（默认 4MB）；自动机 ≈ 28B/节点 + 8B/边，节点数 ≤ 模式总字节数（1000 条 × 22B ≈ 0.6MB），启动期一次性分配、不随扫描增长 |

## 4. 规则集（v1）

| rule id | reason | 校验 |
|---|---|---|
| `email` | `dlp:email` | 本地部分 + `@` + 域名含 `.` 且 TLD ≥ 2 位字母 |
| `cn_id` | `dlp:cn_id` | 18 位、出生日期合法（1900–2099）、**mod-11-2 校验位** |
| `phone_cn` | `dlp:phone_cn` | 11 位、`1[3-9]` 开头、两侧非数字 |
| `card` | `dlp:card` | 16–19 位、两侧非数字、**Luhn 校验** |
| `aws_key` | `dlp:aws_key` | `AKIA`/`ASIA` + 16 位大写字母数字 |
| `gcp_key` | `dlp:gcp_key` | 同缓冲内同时出现 `service_account` 与 `"private_key"` |
| `jwt` | `dlp:jwt` | 两段 `eyJ` 开头的 base64url，中间以 `.` 分隔 |
| `private_key` | `dlp:private_key` | `-----BEGIN ` 后 64 字节内出现 `PRIVATE KEY-----` |
| `password` | `dlp:password` | 行内 `password`/`passwd`/`pwd`（不分大小写）+ `=`/`:` + ≥6 位非空白值 |
| `keyword` | `dlp:kw:<term>`（term 截断 40 字节） | 关键词表逐条 `memmem`（ASCII 大小写不敏感） |

`dlp_rules` 配置为逗号分隔的 rule id 列表（空 = 全部内置；`keyword` 需 `dlp_keywords` 非空）。

实现备注（与设计一致，记录实测细节）：

- 身份证校验用 GB 11643 经典样例 `11010519491231002X` 做基准（校验位 `X`），单元测试同时覆盖「改动校验位」「月份 13」两种近邻。
- 银行卡只在 16–19 位与两侧非数字同时满足时才做 Luhn，避免把时间戳/订单号算成卡号。
- `gcp_key` 以「同缓冲内同时出现 `service_account` 与 `"private_key"`」判定，比单一正则更能压 FP。
- 关键词命中会产生**每条一个 reason**（`dlp:kw:<term>`），因此 `SCAN_REASON_MAX=8` 时建议关键词表不超过 4 条或与内置规则搭配使用。

## 5. 接口与接线

```c
/* src/scan/scan_dlp.h */
struct scan_dlp_config {
    const char *rules;          /* "email,cn_id,..." 或 NULL = 全部 */
    const char *keywords_path;  /* 每行一个关键词，可空 */
    uint32_t max_bytes;         /* 默认 4MB */
    uint32_t max_hits;          /* 默认 64 */
    bool flag_suspicious;       /* 命中是否升 SUSPICIOUS（默认 true） */
    uint32_t scan_timeout_ms;   /* 复用全局单文件预算 */
};

int  scan_dlp_init(const struct scan_dlp_config *cfg);
void scan_dlp_cleanup(void);
int  scan_dlp_run(const struct scan_file_ctx *ctx, struct scan_file_result *result);
void scan_dlp_get_stats(struct scan_dlp_stats *out);   /* 每规则命中数、文件数 */
```

| 接线点 | 改动 |
|---|---|
| `src/scan/scan.h` | `scan_file_result` 增 `uint32_t dlp_hits;` |
| `src/scan/scan_output.c` | `dlp_hits > 0` 时追加 `,"dlp_hits":N`（其余字段与顶层 schema 不变） |
| `src/apps/file_scan_main.c` | 读 `dlp_*` 配置 → `scan_dlp_init` → `scan_stage_register("l3", scan_dlp_run)`；统计增一行；退出清理 |
| `config/dpi_engine.conf` | 新增 `dlp_*` 键 |
| `tests/unit/test_scan_dlp.c` | 规则矩阵/校验算法/预算/开关/关键词表（新增测试组） |
| `tests/integration/test_file_scan.sh` | 造含 AWS key + 邮箱的样本（含 zip 内样本）→ 断言 reasons/`dlp_hits` |

## 6. 测试计划

| 组 | 覆盖 |
|---|---|
| `test_scan_dlp` | 每条规则的「正命中 / 近邻不命中」对：邮箱 TLD、身份证校验位改动、日期非法、卡号 Luhn 失败的近邻、手机号嵌在长数字串、AKIA 长度不足、GCP 只有单个标记、PEM 截断、口令值过短；`dlp_rules` 关闭单条；`dlp_max_hits` 截断；`max_bytes` 截断；二进制/NUL 跳过；magic 类别短路；NULL 参数；verdict 升/不升 |
| `test_scan_output` | `dlp_hits` 字段出现/不出现（0 时不写） |
| `tests/integration/test_file_scan.sh` | 明文样本 + zip 内同名样本，断言 `dlp:aws_key`、`dlp:email`、`dlp_hits` 计数与父/子事件都带 |

## 7. 与 L4 的衔接

L4 沙箱只关心「能不能跑起来」，与 DLP 正交；但 DLP 的 `dlp_hits` 可以作为沙箱结果的优先级因子（高 PII 泄露样本优先深挖），后续可加。

---

## 8. 匹配引擎整改：Aho-Corasick（2026-12-04，smell W1）

### 8.1 起因：先实测，再决定

smell 报告 W1 指出 `scan_dlp` 的子串匹配是 CPU 热点。当时按「最小改动」
换成了 Boyer-Moore-Horspool（`f4fdd55`），复杂度从 O(n·m) 降到 O(n/模式长)
**单条模式**，但规则循环仍是「每条模式全缓冲扫一遍」= O(模式数 × 字节)。
为了不再靠直觉决定要不要上自动机，先落了一个只测吞吐、不测功能的基准：
`tests/perf/test_perf_dlp.c`（`scripts/run_perf_tests.sh` 已接入）。

方法：同一份 4 MiB 可打印文本（不含任何敏感数据——DLP 的最坏情况就是
「永不命中」，没有任何规则能提前短路），分别测

- `read`：与 `scan_dlp_run` 相同的 64 KiB `read(2)` 循环（I/O 底线）
- `stage`：完整 `scan_dlp_run()`（malloc + 读 + 文本门 + 全部匹配器）

`stage − read` 即匹配成本。整改前（BMH 逐条扫）实测：

| case（4 MiB） | 整改前 ms | 整改后 ms | 倍数 |
|---|---:|---:|---:|
| read-only（I/O 底线） | 0.40 | 0.36 | — |
| rules=password | 12.30 | 4.01 | 3.1× |
| rules=private_key | 5.87 | 2.79 | 2.1× |
| rules=aws_key | 4.21 | 5.38 | 0.8×（见下） |
| rules=gcp_key | 2.24 | 5.03 | 0.4×（见下） |
| **rules=all-builtin** | **42.02** | **23.09** | **1.8×** |
| keywords=1 | 2.06 | 3.38 | 1.6× 慢 |
| keywords=10 | 13.15 | 3.31 | 4.0× |
| keywords=100 | 127.9 | 3.45 | 37× |
| **keywords=1000** | **1172.2** | **3.46** | **339×** |
| all+rules+kw=1000 | 1186.6 | 23.39 | 51× |

结论（当时的数据）：

1. keyword 规则严格线性于模式数，斜率恒为 1.17 ms/关键词/4 MiB（单次全缓冲
   BMH ≈ 3.4 GB/s，已贴着内存带宽），**只能把 k 次扫描压成 1 次**；
2. 内置字面量（PEM 6 + password 3 + aws 2 + gcp 2 = 13 条）占 all-builtin
   的 58%，同一个自动机可以顺带吃掉；
3. `scan_timeout_ms` 只在读阶段生效，1000 关键词配置可以跑满 1.17 s/文件
   **完全不受预算约束** —— 顺带修掉。

### 8.2 实现

`src/scan/scan_ac.{c,h}`（新模块，只依赖 `<stdint.h>`/`<stdlib.h>`）：

| 设计点 | 做法 | 理由 |
|---|---|---|
| 一次遍历 | 全部字面量编进**一台**自动机：关键词 + PEM 头 + 口令键 + 云凭据前缀 | 扫描成本与模式数无关 |
| 字母表压缩 | 只有模式里出现过的字节才有符号，其余映射到唯一的 "other"（无任何转移，直接回根） | 未知字节 O(1) 回根，不碰节点数组 |
| 转移 | 根用 256 项 byte→child 稠密表；非根用「每节点连续边切片 + 线性扫」（长关键词的 trie 每节点 1–2 个子节点） | 内存 28B/节点 + 8B/边，且精确按模式总字节预分配（无 realloc） |
| 失败链 | 词典后缀链 `olink`，只在真正有输出时走 | 每字节只有一次「有输出吗」判断 |
| 大小写 | ASCII 折叠（建表与扫描都折叠） | 与原行为一致 |
| 预算 | `on_poll` 每 64 KiB 调一次，`on_match` 返回 false 即停 | 时长/命中预算在扫描内部生效 |
| 建表 | 先 first-child/next-sibling 建 trie，再按节点连续铺边，最后 BFS 算 fail/olink | 不需要两套节点结构 |

`scan_dlp.c` 相应简化：删除 BMH 表（`keyword_shift[1000][256]` = 256KB 静态
内存）、`bmh_make_table/bmh_find_ci/find_ci/contains`、以及 `scan_keywords/
scan_private_key/scan_password/scan_aws_key/scan_gcp_key` 五个逐条扫描函数
（约 -120 行）。字面量命中在**一次 pass** 里收集到 `struct dlp_lit_hits`，
主循环按原顺序消费它，所以 reason 顺序、每关键词一条 reason、`dlp_hits`
语义都与整改前一致。

### 8.3 代价（诚实记录）

- **单条模式反而慢了**：keywords=1 从 2.06ms → 3.38ms（1.6×）。BMH 能按
  模式长跳字节，自动机必须逐字节走状态；交叉点实测在 **~8 条模式**
  （8×1.17ms ≈ 9.4ms vs 单遍 3.4ms）。内置规则集最少也有 2 条（gcp），
  典型配置 13 条起，且在 1000 条时收益是 339×，所以不保留 BMH 分支——
  两套引擎的维护成本高于这条单车道的 1.3ms。
- **aws_key / gcp_key 单开时变慢**（5.4/5.0ms vs 4.2/2.2ms）：这两条规则
  各自只有 2 条模式，落在交叉点左侧；all-builtin（13 条）与任何带关键词
  的配置都远在右侧。
- 自动机内存与「模式总字节」成正比，与文件大小无关；1000 条 = ~0.6MB。

### 8.4 验证

| 项 | 结果 |
|---|---|
| `test_scan_ac`（新测试组，12 例） | 建表拒绝非法输入（NULL/0/空串/内含 NULL）、偏移正确、失败链（"he" 出现在 "she"/"hers" 内部）、大小写、重叠命中、共享前缀与根多分支、非 ASCII 字节、200 字节长模式、match 回调中止、poll 中止（3 个 poll 步）、300 条模式全命中各一次 |
| `test_scan_dlp` | 24/24 全绿（对外行为未变） |
| 全量 | 普通构建 48/48 测试组、零警告（`-Werror`）；ASan+UBSan 下 `test_scan_ac`/`test_scan_dlp` 全绿 |
| fuzz | 新增 `tests/fuzz/fuzz_scan_ac.c`：输入拆成「NUL 分隔模式表 + 干草堆」，除崩溃外还断言**语义不变量**——每个上报命中必须在原位真的是该模式（大小写不敏感），失败链写错会变成假阳性而不是线上误报；20000 输入 0 crash / 0 failure |
