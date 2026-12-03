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
| D1 | 匹配引擎 | **手写扫描器 + `memmem` 预筛，不用 POSIX regex** | 目标模式都是有界的定长/半定长结构（18 位身份证、16–19 位卡号、`AKIA`+16、PEM 头），手写更短更快且**无回溯风险**；正则还要额外做边界与校验，收益为负。`docs/METADATA_EXTENSION_PLAN.md` 的正则草案在此实现中换成等价扫描器 |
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
| 时长预算 | 复用 `scan_timeout_ms`：每读完 1MB 检查一次时钟，超限停止扫描并保留已有命中 |
| 命中上限 | `dlp_max_hits`（默认 64）：达到后停止计数（防「大 CSV 每行一个身份证」把 CPU 烧满） |
| 病态输入 | 无回溯、无递归、无内存分配（除关键词表），单遍线性扫描；`memmem` 预筛把数字类规则的启动成本压到 O(n) 的几次扫描 |
| 日志泄露 | 事件不含匹配值（D5）；只记录类型与计数 |
| 内存 | 读缓冲 64KB 栈上 + 关键词表（启动时加载，上限 1000 条） |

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
