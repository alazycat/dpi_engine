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

---

## 9. 形状类扫描器合并（2026-12-04）

### 9.1 起因

§8 的整改把字面量规则压成一遍之后，四个「形状类」规则成了新的热点
（4 MiB 实测：email 1.35 + cn_id 2.23 + phone_cn 2.33 + card 6.58 ≈
12.5 ms，占 all-builtin 的一半以上）。它们各自是**一次全缓冲遍历**，
而且三条数字规则的实现是「每个字节位置都做一次最长 18/11/20 字节的
前瞻」——文本里数字稀疏，绝大多数前瞻在第一个字节就失败，纯属浪费。

### 9.2 等价性论证

四条规则只依赖两种形状：`@`（邮箱）和**极长数字串**（身份证/手机/卡号）。
旧实现「每个起点都要试一遍，且要求两侧边界都是非数字」等价于：

> 长度 L 的数字串只有在 L 恰等于规则所需长度时才能同时满足左右边界。

于是一遍「找出极大数字串，再按长度分类」与旧实现等价，已逐条核对：

| 规则 | 需要的长度 | 校验 |
|---|---|---|
| `cn_id` | 18 位数字，或 17 位 + `X`/`x` | GB 11643 mod-11-2 + 日期 + 边界 |
| `phone_cn` | 11 位，`1` + `[3-9]` | 前后非数字 |
| `card` | 16–19 位 | Luhn + 前后非数字 |

邮箱保留原算法（左扩本地部分、右扩域名、TLD ≥2 且全字母）。合并时
**不跳过域名**（旧的四条规则各自独立扫描，域名里的手机号/卡号也会被
报），正则的「连续 '@' 导致二次方扫描」不会发生：域名扩展区间在不同
`'@'` 之间必然不相交。

### 9.3 实现

`scan_dlp.c` 新增一次 `dlp_shape_pass()`：

| 设计点 | 做法 |
|---|---|
| 字节分类 | 256 项 `s_shape_class[]`（OTHER/DIGIT/AT），热循环 1 次查表 + 2 次比较 |
| 数字串 | 找出极大串后一次分类，串内不再逐位置前瞻 |
| 邮箱 | 两种路径：只有 email 规则启用时用 `memchr()` 找 `'@'`（向量化）；否则在同一循环里处理 |
| 未启用 | 四个规则都没开时直接返回，不做任何遍历（keywords-only / jwt-only 配置零成本） |
| 预算 | 每 64 KiB 检查一次时限；命中上限按规则截断，公共预算在主循环里 clamp |

`scan_email/scan_cn_id/scan_phone_cn/scan_card` 四个函数删除（约 -150 行）。

### 9.4 期间发现并修复的真实缺陷

旧 `scan_cn_id()` 的前瞻索引初始化写成了 `size_t j = i;`（应为 `0`），
导致内层循环只检查窗口尾部、且 `j == 18` 几乎不可能成立——**只有起始
偏移 < 18 字节的身份证才可能被匹配**。也就是说这条规则在真实文件里
（身份证通常出现在正文中间）基本失效。这个问题自 DLP 首次落地
（`4c9cfc4`）就存在，单元测试没抓到是因为用例把号码放在缓冲区开头
（`"id=11010519491231002X"`）。合并实现按长度分类后自然修复，并补了
回归用例 `test_cn_id_found_beyond_first_window`。

### 9.5 实测

用固定内容、同一份静态库、只替换 `scan_dlp.o` 的两个 micro-benchmark
交错跑（每档 40 次取最小值，避免宿主抖动），4 MiB：

| case | 旧（四趟独立扫描） | 新（单遍） | 倍数 |
|---|---:|---:|---:|
| `rules=email` | 1.79 ms | 0.28 ms | 6.3× |
| `rules=cn_id` | 3.95 ms | 2.74 ms | 1.4× |
| `rules=phone_cn` | 3.89 ms | 2.74 ms | 1.4× |
| `rules=card` | 7.40 ms | 2.71 ms | 2.7× |
| 九条内置规则全开 | 25.75 ms | 12.98 ms | **2.0×** |
| `rules=keyword`（回归对照） | 3.86 ms | 3.96 ms | 持平 |
| `rules=jwt`（回归对照） | 2.75 ms | 2.71 ms | 持平 |

`test_perf_dlp`（§8 的基准，含 JSON 数字）同向：all-builtin
23.5 → 16.1 ms，email 2.40 → 0.25 ms，card 4.84 → 2.55 ms。

### 9.6 代价

`rules=phone_cn` 单开时新旧基本持平（2.74 vs 3.89→实际是略好），但
**任何一条数字规则单开都要付「数字串分类」这一遍**（原来只付自己那条），
所以 card/phone/cn_id 的单开成本被拉平到 ~2.7 ms。合并的价值在于
组合配置：全开时从 25.8 降到 13.0 ms。

### 9.7 JWT 预筛（同批完成，见 §10）

`jwt` 保持独立一趟（折叠进形状遍会改变「命中后跳过整个 token」的语义），
但换掉了逐字节 `memcmp`：见 §10。

---

## 10. JWT 扫描的预筛字节（2026-12-04）

### 10.1 问题

`scan_jwt()` 原先对每个字节做一次 `memcmp(buf + i, "eyJ", 3)`，4 MiB 文本
实测 2.3–2.6 ms（约 3 cycles/byte），是合并之后单规则里最贵的一个。

### 10.2 选择判别字节

候选起点 `i` 必须满足 `i < len - 16`（原循环的前瞻下界），且
`buf[i+2] == 'J'`。所以可以用 `memchr()` 反查 `'J'`，再回退两个字节确认
`"ey"`：

| 预筛字节 | 文本中的频率 | 结果 |
|---|---|---|
| `'e'` | ~12% | 每 7–8 字节命中一次，memchr 调用开销抵消收益，实测 2.4 ms（**等于没优化**） |
| `'J'` | ~0.01%（正文里几乎没有大写 J） | 通常整块只调用一次 memchr，实测 **0.25 ms** |

失败后的前进量取 `i = start + 1`（不是 `start + 2`）：下一个候选的 `'J'`
正好落在上一个 `'J'` 之后第一个未检查字节，因此不会漏掉任何候选——已由
`test_jwt_prefilter_edges` 覆盖（`"e" + jwt` 的候选在偏移 1、连续两个
token、小写 `eyj` 不命中、尾部截断不命中）。

### 10.3 实测

固定内容、同库、仅替换 `scan_dlp.o`，交错跑、40/60 次取最小，4 MiB：

| case | 旧 | 新 | 倍数 |
|---|---:|---:|---:|
| `rules=jwt` | 2.32–2.56 ms | 0.250 ms | **~10×** |
| 九条内置全开 | 11.59–11.63 ms | 9.91–9.93 ms | 1.17× |

`test_perf_dlp` 同向：jwt 2.42 → 0.27 ms，all-builtin 16.3 → 14.2 ms。
内容相关：整篇几乎都是大写 `J` 的病态文件会退化到逐字节比较（仍然是
线性、有预算保护的）。
