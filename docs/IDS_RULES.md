# Snort / Suricata 规则支持

## 1. 目标与边界

**目标**：让引擎能直接吃 Snort 2 / Suricata 规则文件，而不是要求用户改写。

**边界（重要，先说清楚）**：这不是一个 IDS。本项目没有 TCP 流重组、
没有协议解析缓冲（`http_uri`/`tls_sni`/`file_data` 等），也不引入 PCRE。
因此实现的是**规则格式的子集**，并且：

- 不能支持的选项 → **整条规则跳过**（不是部分生效——半条规则会命中它
  本来不该命中的流量），跳过数量在加载统计里可查；
- 没有流重组 → 跨 TCP 段的 content 不会命中。这一点决定了两种消费场景的
  精度差异，见 §5。

## 2. 支持的子集

### 2.1 规则头

```
action proto src_addr src_port -> dst_addr dst_port (options)
```

| 语法 | 支持情况 |
|------|----------|
| action | `alert` / `drop` / `reject` / `pass`（全部按 alert 上报；引擎不阻断） |
| proto | `tcp` / `udp` / `icmp` / `ip` / `any` |
| 地址 | `any`、`A.B.C.D`、`A.B.C.D/len`、逗号列表、`!` 取反。**不支持** `$VAR`、域名、IPv6 字面量 |
| 端口 | `any`、`N`、`N:M`、`:M`、`N:`、逗号列表、`!` 取反 |
| 方向 | `->`、`<>`（`<>` 会尝试反向匹配） |

### 2.2 规则选项

| 选项 | 语义 |
|------|------|
| `msg` / `sid` / `rev` / `classtype` / `priority` | 完整支持（classtype 映射到 severity 1–4，`priority` 覆盖） |
| `content` | 完整支持，含 `\|hex\|` 转义、`!` 取反 |
| `nocase` / `startswith` / `endswith` | 支持（粘性修饰符，作用于前一个 content） |
| `offset` / `depth` | 支持（绝对窗口，相对 payload 起点） |
| `distance` / `within` | 支持（相对上一个 content 的结束位置） |
| `flow:to_server/from_server` | 支持；`established/stateless/not_established` 接受但不强制（引擎看到的是包，不是 TCP 状态机） |
| `dsize` | 支持 `N`、`>N`、`<N`、`N<>M` |
| `reference` / `metadata` / `fast_pattern` / `service` / `target` / `gid` | 接受并忽略（计入 `options_ignored`） |

**导致规则被跳过**（计入 `rules_skipped`）：`uricontent`、消息体类
（`http_client_body`/`http_server_body`/`http_raw_body`/`file_data`/
`filename`/`fileext`/`filemagic`/`filesize`）、`base64*`、`ja3_*`/`ja4_*`、
`tls.certs`/`tls_cert_serial`/`tls_cert_fingerprint`/`tls.version`、
`http_stat_msg`/`http_cookie`（已支持读取但规则侧另有别名差异时）、
`byte_test`/`byte_jump`/`byte_extract`、`isdataat`、`threshold`/
`detection_filter`、`replace`、以及任何未知的选项名。

`pcre` 已支持（可选 PCRE2 依赖，见 §15）：构建时缺少 PCRE2 则退回"跳过并
计数"，不会静默永不命中。

> 未知选项一律跳过规则，而不是忽略：规则文本表达的是语义，看不懂的语义
> 静默丢弃比不加载更危险。`options_ignored` 与 `rules_skipped` 两个计数
> 让这份规则集的**实际覆盖率可测量**。

## 3. 匹配实现

和 Snort/Suricata 同形：**多模式预筛 + 逐条校验**。

1. 规则集装载时，为每条规则选「锚」= 第一个非取反 content（`nocase` 的
   进大小写无关自动机，其余进敏感自动机；这正是本轮给
   `scan_ac_build_ex()` 加大小写模式的原因）。
2. 每个 payload 只跑**两趟** Aho-Corasick（敏感 + 不敏感），得到候选规则。
3. 每个候选逐条校验：header（proto/端口/地址/方向）→ `flow` → `dsize` →
   取反 content 必须不出现 → 锚的修饰符 → 其余 content 按顺序（含
   `distance`/`within`）。
4. 每条规则对每个 payload 只报一次；重复锚命中在匹配阶段去重。

没有锚的规则（只有 header/dsize 约束，或只有取反 content）不走自动机，
直接逐条评估——这类规则很少。

## 4. 接线

```
dpi_flow.c  (direction/五元组已知)         pcap_replay / dpi_main
        │                                        │
        └─→ ids_engine_inspect(worker, flow, …)  │ ids_engine_init(cfg)
                     │                           │
              ids_ruleset_match()                │
                     │                           │
              common/output_sink  ("ids" 通道) ←─┘
                     │
              file (JSONL + 轮转 + gzip) 或 syslog (RFC 5424)
```

| 位置 | 说明 |
|------|------|
| `src/rules/ids_rule.{c,h}` | 纯规则解析 + 匹配（无 I/O、无日志，可独立 fuzz） |
| `src/rules/ids_engine.{c,h}` | 运行时：装载规则、每 worker 去重环、告警 JSON、出口 |
| `src/dpi/dpi_flow.c` | 在元数据提取旁调用（方向、五元组、payload 都在手边） |
| `src/apps/dpi_main.c` / `pcap_replay.c` | `[ids]` 配置装载 |
| `common/output_sink` | 告警出口（与 audit/metadata 同一套后端：file/syslog） |

告警 JSON（每条 `sid` 每个流一次）：

```json
{"ts":"…","event":"ids_alert","flow_id":1,"sid":9000001,"rev":1,
 "msg":"ET TEST HTTP GET index","severity":3,"proto":6,
 "src":"0.0.0.10","src_port":1024,"dst":"9.9.9.10","dst_port":80,
 "dir":"c2s","app":"HTTP"}
```

`flow_id` 与 metadata / audit / scan 事件同源，可以直接在收集端 join。

### 4.1 配置

```ini
[ids]
enabled = true
rules_file = /etc/dpi_engine/ids.rules
backend = file            # file | syslog
output_dir = /var/log/dpi/ids
file_prefix = ids_alerts
rotate_mb = 100
compress = false
# syslog_target = udp:127.0.0.1:514
# syslog_tag = dpi_engine
# syslog_facility = 16
```

## 5. 精度：为什么这也给了文件扫描一条路

按包匹配的硬限制是**没有 TCP 流重组**：一个 content 如果被拆到两个段里，
不会命中（这对文件下载类规则影响很大）。因此有两种消费方式：

| 消费点 | 状态 | 精度 |
|--------|------|------|
| 数据面（包级） | ✅ | 单段内精确；跨段漏报 |
| **文件扫描（`l1r` stage）** | ✅ | 内容完整，无漏报；规则头用还原事件里的五元组/方向评估 |

文件扫描这条路的落地方式（阶段 30）：

- `FILE_START`（IPC）本就带 `struct flow_key` 与 `direction`；`fr_main` 现在把
  它们存进 `struct active_file`，`fr_output` 写进事件
  （`src/src_port/dst/dst_port/proto/vlan/dir`）；
- `file_scan_main` 把这些字段解析进 `scan_file_ctx`（缺字段的旧事件仍可用，
  此时地址/端口约束不评估）；
- `src/scan/scan_ids.c` 注册为 stage `l1r`（L1 YARA 之后、L2 解包之前），
  读文件（默认上限 4 MB）后调用一次 `ids_ruleset_match()`，每条命中产出
  `ids:<sid>` reason 并计入 `ids_hits`。

注意方向语义：`dir=download` 表示文件从服务端流向客户端，因此规则的
`->` 方向按 `to_server = false` 评估。

## 6. 与其它规则引擎的分工

| 引擎 | 作用对象 | 用途 |
|------|----------|------|
| nDPI | 流 | 协议识别 |
| YARA（L1） | 还原文件 | 恶意文件特征 |
| DLP（L3） | 还原文件 | PII/凭据 |
| **IDS 规则（本模块）** | 包 payload（数据面） | 网络行为特征（Snort/Suricata 生态） |
| 沙箱（L4） | 还原文件 | 动态行为 |

## 7. 测试与实测

| 项 | 结果 |
|----|------|
| `test_ids_rule`（22 例） | 解析（十六进制 content、修饰符、classtype/priority、`!` 地址/端口取反、未知/不支持选项必须整条跳过、注释与续行）、匹配（大小写敏感 vs nocase、`offset`/`depth`、`distance`/`within` 边界、`startswith`/`endswith`、取反 content、`flow`、`dsize`、`<>` 反向、无 content 规则、每规则每 payload 只报一次、多规则）、装载器（文件、跳过计数、错误路径） |
| `fuzz_ids_rule` | 输入切成「规则行 + payload」，断言：接受的规则必须可匹配、拒绝的规则不得进目录、命中必须有 sid；6000 输入 0 crash / 0 timeout / 0 failure |
| 集成 | `[ids]` + `pcap_replay`：3 条流 → sid 9000001 命中 3 次（每流一次）、不应命中的规则 0 次、PCRE 规则被记为 skipped |
| `integration_ids_coverage`（11 项） | `ids_rulecheck` 的计数、每类拦截原因命名、`-v` 原文示例、多文件汇总、不可读输入退出码 |
| `test_ids_stream`（7 例） | 顺序/重传/部分重叠/空洞持有与放弃/双向独立/窗口回卷/槽位回收有界/参数守卫 |
| `test_ids_engine`（4 例） | 含跨段匹配：同一对报文在关流重组时漏报、开时命中 sid 1001；每流去重；告警 JSON |
| `test_scan_ids`（5 例） | 文件级 stage：命中/端口与网段受限规则不得误命中/字节上限/开关/变量文件 |
| `test_ids_vars`（4 例） | 表读写、展开与嵌套/环引用、snort.conf 与 suricata.yaml 解析、无定义即报错 |
| `integration_ids_coverage`（14 项） | 含 `--vars` 前后对比：变量消失、可用规则从 3 增到 4 |
| 全量 | 见提交说明（测试组 52） |

## 7.1 实测覆盖率（ET Open, suricata-6.0）

用 `ids_rulecheck`（见 §7.2）对 **Emerging Threats Open（suricata-6.0，
51,841 条）** 的实测结果——这就是决定后续优先级的数字：

| 拦截原因 | 条数 | 占比 |
|---|---:|---:|
| **app-proto**（`alert http/tls/dns/...` + sticky buffer） | 47,693 | **92.0%** |
| **variable**（`$HOME_NET` / `$EXTERNAL_NET` …） | 3,993 | **7.7%** |
| byte_test | 20 | 0.04% |
| flow（未识别的 flow 子项） | 14 | 0.03% |
| pcre | 9 | 0.02% |
| threshold | 8 | 0.02% |
| isdataat / itype / icode | 5 | 0.01% |
| 其他语法 | 3 | 0.01% |
| **可用（loaded）** | **96** | **0.2%** |

解析 5.2 万条规则耗时 ~30 ms。结论与直觉相反的部分值得强调：

1. **92% 的规则是应用层规则**，`content` 本身不是瓶颈；不做协议事务引擎，
   覆盖率就到不了两位数。
2. **`pcre` 只有 9 条**——之前"PCRE 是最大的坑"的假设是错的（它们大多被
   `alert http ...` 包着，所以先撞在 app-proto 上）。接入 Hyperscan 的收益
   远小于协议事务。
3. **`$VAR` 是唯一的小投入大产出**：7.7% 的规则只因变量被跳过，解析
   `suricata.yaml`/`snort.conf` 的 vars 段即可。

因此后续顺序（用数字而不是感觉排的）：

| 优先级 | 工作 | 预期覆盖率 |
|---|---|---|
| P1 | `$VAR` 变量（+ 分类/规则源） | 0.2% → ~8% |
| P2 | 应用层事务 + sticky buffer（HTTP/TLS/DNS 先行） | ~8% → 50%+ |
| P3 | `flowbits`/`threshold`/`byte_*`/`isdataat` | 剩余零头 |
| P4 | PCRE（Hyperscan） | 再 +0.02%（ET Open），但自研规则集可能不同 |

## 7.2 覆盖率测量工具

`ids_rulecheck`（`build/src/apps/ids_rulecheck`，不需要 DPDK/EAL）：

```
$ ./build/src/apps/ids_rulecheck -v /path/to/emerging-all.rules
IDS ruleset coverage
  /path/to/emerging-all.rules
    loaded 96 / 51841 rules (0.2%), 51745 skipped, 257 option(s) accepted-but-not-enforced
      skipped by app-proto         47693
      skipped by variable           3993
      ...
      [variable        ] alert tcp $HOME_NET any -> ... (msg:"..."; ...)
```

- 用的是**和运行时同一套解析器与计数器**（`ids_load_stats`），所以报告不会
  和引擎实际行为漂移；
- 只解析、不建自动机，因此可以量整个生产规则集（远超单实例上限
  `IDS_MAX_RULES`）；超限时报告会提示"实例只装得下前 N 条"；
- `-v` 打印前 N 条被拒规则原文及原因，直接可行动；
- 退出码：能读到至少一个文件就 0（这是报告），全部读不到才 1。

## 9. 变量（$HOME_NET 等）

规则头部里的变量按**文本**保存、按**文本**展开，然后交给与字面量完全相同的
地址/端口解析器处理——所以 `[10.0.0.0/8, !10.1.0.0/16]` 的含义与写在规则里
一模一样。支持：

| 来源 | 支持范围 |
|------|----------|
| snort.conf 风格 | `var NAME VALUE`、`ipvar NAME VALUE`、`portvar NAME VALUE`；`#` 注释；其余指令计为 ignored |
| suricata.yaml | 只读 `address-groups:` 与 `port-groups:` 两个 map 的一行标量（不实现完整 YAML 解析，零依赖）；同一或更浅缩进的键结束该块 |
| 规则用法 | `$NAME`、`!$NAME`、`${NAME}`，以及嵌套（`$EXTERNAL_NET: "!$HOME_NET"`），深度上限 4，环引用按错误终止 |

**未定义变量不会被当成 `any`**：规则整条跳过并计入 `variable` 原因——把地址
约束静默丢掉会让规则命中它本不该命中的流量。

运行时接线：`[ids] vars_file` / `[scan] ids_vars_file`；变量表缺失或读不了
只告警并继续（规则里用变量的会被跳过，报告里看得见）。示例文件：
`config/ids_vars.conf.example`。

### 9.1 实测：变量带来的覆盖率变化（ET Open, suricata-6.0）

| | 无变量 | 有变量 |
|---|---:|---:|
| 可用规则 | 95（0.2%） | **2,254（4.3%）** |
| `variable` 拦截 | 3,994 | **0** |
| `syntax` 拦截 | 268 | **0** |
| 下一个瓶颈 | — | `app-proto` 47,693（92%） |

同一份规则集，加上 25 条变量定义后可用规则 **×24**。变量清零后，原本被
头部挡住的规则进入选项阶段，暴露出下一层瓶颈（这也是"测量驱动"的意义）：

| 选项 | 条数 |
|---|---:|
| pcre | 621 |
| byte_test | 298 |
| threshold | 285 |
| byte_jump | 99 |
| isdataat | 82 |
| itype | 40 |
| flags / content / 其他（计数表溢出） | 26 / 14 / 405 |

顺带修掉的三个真实缺口（都在 ET 实测中暴露）：

1. **`flow:...,to_client` / `from_client`**（Suricata 别名）此前被拒 → 现在
   映射到 from_server / to_server；
2. **`IDS_MAX_PORTS` 4 → 96**：`$HTTP_PORTS` 有 87 项，原来一展开就整条跳过
   （超限现在报 `ports` 原因，不再混进 `syntax`）；
3. `token_copy` 静默截断 → 现在返回源长度，地址/端口列表被截断时**拒绝**规则
   （静默截断会改变规则语义）。

## 10. 数据面流重组（P0）

包级匹配的硬伤是跨 TCP 段漏报。这一节把数据面接上**有界的**流重组。

### 10.1 为什么"有界"是设计的中心

每流一个 2×4 KB 窗口，在 100 万流上就是 8 GB——不可接受。所以状态放在
**固定槽位池**里（默认 4096 槽 × 2 方向 × 4 KB ≈ 32 MiB），槽位按 LRU
回收；抢不到槽位的流退回包级匹配，**永远不会因为内存失败**。这条约束决定了
所有其他取舍。

### 10.2 语义

| 情况 | 行为 |
|------|------|
| 顺序到达 | 追加到窗口，交给匹配器 |
| 重传 / 部分重叠 | 跳过重复前缀（计数） |
| 空洞（丢序） | 先持有 1 个乱序段；**再遇到空洞**就放弃缺失字节、从持有的段继续（`gap_skips` 计数，跨空洞的 pattern 按设计漏报） |
| 窗口回卷 | 丢掉最老字节（`rolls` 计数）；`offset:` 这类绝对偏移在字节被回卷后不再评估 |
| 双向 | 每个方向独立窗口与序列空间 |
| IP 分片重组后的报文 | 没有 TCP 序号，按单包匹配 |

**交给匹配器的不是整个窗口**，而是"新连续字节 + 一段 overlap"。overlap 取
规则集里**最长锚**（`ids_ruleset_max_anchor_len()`）——短于它的模式不可能
跨边界，重扫更多纯属浪费。绝对偏移通过 `struct ids_packet.stream_offset`
传入，`offset`/`depth`/`startswith` 的语义保持不变。

### 10.3 代价（实测）

200 条 content 规则、20 万包 × 1 KB：

| 模式 | 吞吐 |
|---|---|
| 包级匹配 | 1.11–1.14 Mpps（1138–1169 MB/s） |
| 流级匹配 | 0.99–1.00 Mpps（1017–1023 MB/s） |

**+12–14%**。第一版把 overlap 固定成 1536 B，实测 **+137%**——每包重扫
2.5 KB。改成"最长锚"后回到 13%：这就是先测量再定参数的价值。

### 10.4 已知限制（下一步）

- 只有 1 个乱序段槽位；窗口级乱序（多段乱序）会走"放弃空洞"路径；
- 多 content 的 `distance`/`within` 链如果跨两次回调（超出 overlap），
  可能漏报——这是把匹配器做成"有状态流扫描器"才能彻底解决；
- 流表满时的 LRU 回收会让长连接中途丢状态（计数可见）；
- 与 IP 分片重组的交互只做了"退化为包级"。

## 11. 应用层事务 + sticky buffer（P2，最短闭环）

变量清零后，92% 的 ET Open 规则卡在 `app-proto`。这一节把最小闭环打通：
**HTTP 事务 + 5 个 sticky buffer**，并复用 P0 的流重组（跨段的 URI 也能拼齐）。

### 11.1 sticky buffer 的语义

Suricata 用 sticky 选项选择缓冲，后续 `content` 都作用于它：

```
alert http any any -> any any (msg:"..."; http_uri; content:"/evil.php"; sid:1;)
```

实现方式：`struct ids_content.buffer`（`enum ids_buffer`），rule 解析时记录当前
sticky buffer，content 继承它。**每种缓冲一组自动机**（大小写敏感 + nocase），
所以扫描 raw 流时不会误命中 URI 规则，扫描 URI 时也不会重报 raw 规则 ——
一次 `ids_ruleset_match()` 只评估"本次 pass 提供了缓冲"的规则。

| sticky 选项 | 缓冲内容 |
|---|---|
| `http_uri` / `http_raw_uri` | 请求行里的 target（不含方法/版本） |
| `http_host` | `Host:` 值（请求与响应都暴露） |
| `http_user_agent` | `User-Agent:` 值 |
| `http_method` | 方法（GET/POST/...） |
| `http_header` / `http_raw_header` | 整个头部块（含 CRLF） |
| `http_stat_code` / `http.stat_code` | 响应码（3 位文本） |
| `http_cookie` / `http.cookie` | `Cookie:` 值 |
| `http_content_type` / `http.content_type` | `Content-Type:` 值 |
| `http_request_line` / `http.request_line` | 起始行（不含 CRLF） |
| `http_header_names` / `http.header_names` | 头部名列表（每项后跟 CRLF，不含冒号与值） |

| `dns_query` / `dns.query` | DNS 问题名（解码后，点分隔） |
| `tls_sni` / `tls.sni` | ClientHello 的 server_name |
| `tls_cert_subject` / `tls.cert_subject` | 叶证书 subject（DN 字符串） |
| `tls_cert_issuer` / `tls.cert_issuer` | 叶证书 issuer |

另外两个"作用于当前缓冲"的检查项：`urilen`（URI 长度）与 `bsize`（锚所在
缓冲的长度），操作符与 `dsize` 相同（`N`/`>N`/`<N`/`N<>M`）。

规则头里的应用层协议（`http` / `tls` / `dns` / `smtp` / `ftp` / `smb` / `ssh` /
`dcerpc`）被接受并记为 `IDS_RULE_APP_*`：这类规则**只在流被识别为该协议时**
评估（`pkt.app_proto`），因此 `alert tls (...content:"x")` 表示"在 TLS 流上
匹配这些字节"，而不是"在任意 TCP 流上"。规则若选了本 pass 没有提供的缓冲，
则整条不评估（不会退回裸字节）。
仍未支持、继续整条跳过的：`http_client_body`/`http_server_body`/`file_data`/
`http_cookie`/`pcre`/`tls_*` 等（§2.2 的表）。

### 11.2 HTTP 事务解析

`src/rules/ids_http.{c,h}`：每方向一个增量状态机。

- 累积到 `\r\n\r\n` 即完成一条消息（上限 8 KB，超限丢弃并计数 —— 攻击者
  可以发永不结束的头部）；
- 解析起始行（请求：METHOD SP target SP VERSION；响应：VERSION SP code ...）
  与两个规则可寻址的头部字段（Host / User-Agent）；
- 用 `Content-Length` **跳过消息体**：body 不作为缓冲提供，因此不做
  chunked/multipart 解码（那是文件传输链路的职责，这里重复实现没有收益）；
- 输入是流重组交出的**新增连续字节**（`new_len`），overlap 只给匹配器 ——
  否则解析器会把重复字节当成新消息。

### 11.3 接线与统计

`dpi_flow` 把 nDPI 的协议 id 映射成 `enum ids_app_proto`（目前只有
`IDS_APP_HTTP`），引擎在流回调里先喂 HTTP 解析器、再对其缓冲做一次匹配
（只评估缓冲规则）。统计新增 `http_messages`（解析出的消息数）与
`http_truncated`。

### 11.4 测试

| 组 | 覆盖 |
|---|---|
| `test_ids_tls`（5 例） | SNI 单次喂入/逐字节分片、证书链（复用 fixture）、非 TLS 与截断、守卫 |
| `test_ids_dns`（3 例） | 问题名解码（多点/单标签）、QDCOUNT=0、问题内压缩指针、标签越界、缺 QTYPE/QCLASS、名字缓冲过小 |
| `test_ids_http`（6 例） | 请求/响应字段（含 Content-Type / 起始行 / 头部名列表）、逐字节分片、消息体跳过（体内含 CRLFCRLF 不会误判）、超长头部丢弃后可恢复、参数守卫 |
| `test_ids_rule`（28 例） | `test_sticky_buffers`：raw pass 只命中 raw 规则、message pass 只命中 5 条缓冲规则；`alert http` 只在应用层 pass 评估 |
| `test_ids_engine`（4 → 5 例） | `http_uri` 跨两段拼齐后命中 sid 2000、`http_host` 命中 sid 2001，`http_messages >= 1` |
| `test_ids_stream`（7 例） | 回调新增 `new_len`，测试断言"调用方必须能区分新增字节与 overlap" |

验证：普通构建 **57/57** 测试组、零警告。

### 11.5 下一步

1. TLS / DNS 事务（`tls_sni`、`dns_query`；证书链与 JA3 已在 `parser/` 就绪）；
2. 请求/响应配对（`http_request_line` + 事务 ID），为 `file_data` 与
   `http_stat_code` 铺路；
3. 把匹配器做成**有状态流扫描器**，解决 §10.4 里 `distance`/`within` 跨回调
   漏报；
4. `pcre`（Hyperscan）、`byte_*`、`threshold` 等零头（§9.1 的实测顺序）。

## 12. P2 之后的实测（ET Open, suricata-6.0）

P2 闭环（§11）落地后重测，并顺带修了报告本身的可用性（拒绝原因表 16 → 64 项，
之前 2.3 万条被折叠进 `other`，掩盖了真实分布）：

| | P1 后 | P2 后 | **P3a 后** |
|---|---:|---:|---:|
| 可用规则 | 2,254（4.3%） | 11,219（21.6%） | **12,822（24.7%）** |

**关键发现**：ET Open 用的是 **Suricata 6 的点号写法**（`http.method`
7,678、`http.uri` 5,201、`http.host` 3,268、`http.user_agent` 1,002、
`http.header` 282），而我第一版只实现了 Snort 的下划线写法。补上别名 +
`http.stat_code` + `http.cookie` + `urilen` 之后，可用规则从 2,559 → 11,219。
如果没有这一步重测，这 1.7 万条会一直"看起来像 app-proto 的锅"。

当前分布（`ids_rulecheck --vars config/ids_vars.conf.example`）：

| 拦截原因 | 条数 | 说明 |
|---|---:|---|
| **app-proto** | 24,208 | `alert tls`/`dns`/`smtp`/`ftp`/`smb`/`dcerpc`… —— 下一个大块 |
| pcre | 4,785 | 应用层规则通了之后才露出来 |
| http.request_body | 3,540 | 需要消息体缓冲 |
| file_data / file.data | 2,426 | 需要消息体缓冲 |
| syntax | 1,101 | 待查（下一步抓样例） |
| threshold | 686 | 告警降噪 |
| http.response_body | 510 | 消息体 |
| byte_test / isdataat / stream_size / byte_jump | 842 | 零头 |
| http.content_len | 103 | 另一个头部字段 |

### 12.1 由此确定的顺序

| 优先级 | 工作 | 预期 |
|---|---|---|
| ~~P3a~~ | ~~`bsize` + `http.content_type` + `http.request_line` + `http.header_names`~~ | ✅ 实测 +1,603（24.7%）：四项目标合计 3.4k，但其中约一半还带别的未支持选项 |
| P3b | 消息体缓冲（`http.request_body`/`response_body`/`file_data`）：需要保留 body + chunked 解码 | +4.8k |
| P3c | `pcre`（Hyperscan 或 PCRE2） | +4.5k |
| P2b | **TLS / DNS 事务**（`tls_sni`、`dns_query`；证书链与 JA3 已就绪） | +24k（最大单块） |
| P4 | `threshold`/`isdataat`/`byte_*`/`stream_size` | +1.5k |

数字说明一件事：**继续做协议事务（TLS/DNS）比补零头的收益大一个数量级**，
而 P3a 是几乎白送的 3.4k。

## 13. P2b：应用层协议头 + DNS query（实测 51.3%）

先量了 ET Open 里应用层规则到底用什么：`alert dns` 14,027 条、`alert tls`
9,891 条，而 `dns.query` 出现 18,461 次、`tls_sni` 只有 57 次 —— 也就是说
**TLS 规则绝大多数是裸 content**（不需要缓冲），**DNS 才是缓冲大户**。
据此先做"接受应用层协议头 + DNS query 缓冲"，再顺手补 `dotprefix`。

| 内容 | 说明 |
|------|------|
| 应用层协议头 | `http`/`tls`/`dns`/`smtp`/`ftp`/`smb`/`ssh`/`dcerpc` 被接受，映射到 `IDS_RULE_APP_*`；`dpi_flow` 把 nDPI 协议 id 映射成引擎的 `ids_app_proto`（`TLS/DNS/MAIL_SMTP/FTP_CONTROL/SMBV23/SSH/DCERPC`），规则头约束按协议匹配 |
| `dns.query` 缓冲 | 新模块 `src/rules/ids_dns.{c,h}`：解析 DNS 头部 + 第一个问题的标签解码成点分隔名（问题里的压缩指针视为非法，不去跟随——那正是放大/环的经典 bug）；UDP 每个报文就是一整条消息，无需重组；TCP DNS（长度前缀）不在本轮范围 |
| `dotprefix` | ET 写成 `tls.sni; dotprefix; content:".packet.com"`，即修饰符**可以出现在 content 之前**。实现为"匹配必须落在标签边界"（前一字节是 `.` 或缓冲起点），并且锚与后续 content 都检查 |
| 严格缓冲隔离 | 包 pass（无 `buffers`）时应用层缓冲一律不可用；此前会静默退回裸 payload，导致应用层规则误匹配 |

**实测（ET Open，51,841 条）**：

| | P1 | P2 | P3a | **P2b（本轮）** |
|---|---:|---:|---:|---:|
| 可用规则 | 2,254 | 2,559 | 12,822 | **26,618（51.3%）** |

本轮 +13,796（24.7% → 51.3%）。

剩余分布：

| 拦截原因 | 条数 |
|---|---:|
| **tls.sni** | **8,417** |
| pcre | 4,926 |
| http.request_body | 3,541 |
| file_data / file.data | 2,433 |
| syntax | 1,139 |
| threshold | 810 |
| tls.cert_subject | 751 |
| http.response_body | 510 |
| tls.certs | 441 |

### 13.1 下一步

1. **`tls.sni`（8,417）**：一个 ClientHello 解析器（SNI 扩展）即可，且证书链
   （`parser/tls_cert.c`）与 JA3（`metadata/meta_tls.c`）都已就绪，可顺带把
   `tls.cert_subject`/`cert_issuer`/`ja3.hash` 一起补上（约 +1.2k）。
2. `pcre`（4,926）：应用层规则通了之后它一直是第二大项，需要 PCRE2/Hyperscan。
3. 消息体（4k）：request/response body、`file_data`，需要 chunked 解码。
4. `syntax` 1,139：抓样例定位（下一轮第一件事）。

## 14. P2c：TLS 缓冲（实测 68.7%）

上一轮实测里 `tls.sni` 8,417 条是最大单项，因此本轮补 ClientHello 与证书
缓冲。

| 内容 | 说明 |
|------|------|
| `src/rules/ids_tls.{c,h}` | 客户端方向：累积一条 TLS 记录、若是 ClientHello 就遍历扩展取 `server_name`（扩展 0），边界全检查（ClientHello 是攻击者可控输入）；每流只处理一次 |
| 证书方向 | **直接复用 `parser/tls_cert.h` 的增量链解析**（记录框架、跨记录握手、DER 前缀都已实现），只把叶证书的 subject/issuer 拷进稳定缓冲 |
| TLS 1.3 | 证书是加密的，`tls_cert_subject/issuer` 自然不可用（链解析在 ChangeCipherSpec 处报 ABSENT）；SNI 仍在 ClientHello 里可见 |
| 接线 | 引擎为每个流槽位×方向分配 `struct ids_tls_stream`（与 HTTP 解析器同一套槽位），流回调只喂**新增字节**；命中后按该方向的取向构造匹配上下文 |
| 统计 | 新增 `tls_messages` |

**实测（ET Open，51,841 条）**：

| | P1 | P2 | P3a | P2b | **P2c** |
|---|---:|---:|---:|---:|---:|
| 可用规则 | 2,254 | 2,559 | 12,822 | 26,618 | **35,618（68.7%）** |

本轮 **+9,000**。

剩余分布：

| 拦截原因 | 条数 |
|---|---:|
| pcre | 5,011 |
| http.request_body | 3,541 |
| file_data / file.data | 2,433 |
| syntax | 1,139 |
| threshold | 899 |
| http.response_body | 510 |
| tls.certs | 441 |
| isdataat | 437 |
| byte_test | 306 |

### 14.1 下一步

1. **`pcre`（5,011）**：已是第一大项，需要 PCRE2 或 Hyperscan（新增依赖，
   建议 PCRE2：更易打包、JIT 可选）。
2. 消息体（request/response body、`file_data`，约 4k）：需要保留 body +
   chunked 解码，且与文件传输链路的解码器有重叠，宜复用而不是重写。
3. `syntax` 1,139：抓样例。
4. `threshold`/`isdataat`/`byte_test` 等零头（约 1.6k）。

## 15. P3c：PCRE 支持（实测 77.1%）

上一轮实测里 `pcre` 5,011 条是第一大项，本轮接 **PCRE2**（可选依赖）。

| 内容 | 说明 |
|------|------|
| 依赖形态 | `dependency('libpcre2-8', required: false)`；找到则定义 `HAVE_PCRE` 并链接，缺失时 `ids_pcre_*.c` 全部退化为 no-op，规则侧的 `pcre` 继续"跳过并计数"（报告可见），**不会静默永不命中** |
| `src/rules/ids_pcre.{c,h}` | 编译句柄（不可变，多 worker 共享）+ 每 worker 的 match scratch（PCRE2 match data 不能跨线程），匹配路径零分配 |
| 规则解析 | `pcre:"/regex/flags"`：按首尾 `/` 取模式，尾部字母映射 `i`/`s`/`m`/`x`/`U`；`R`（相对上一处 content 匹配）单独处理；**其他标志（`P`/`O`…）整条拒绝**——忽略会改变语义 |
| 匹配 | 正则作用于书写时选中的 sticky buffer（默认裸 payload）；`R` 通过**切出剩余部分**实现（这样 `^` 落在剩余部分开头，与 Suricata 语义一致）。pcre 在其他条件之后评估，因此 pcre-only 规则也能工作 |
| 每 worker scratch | 引擎为每个 worker 预分配，缺失时退回"每次调用临时分配"（慢但正确） |

**实测（ET Open，51,841 条）**：

| | P1 | P2 | P3a | P2b | P2c | **P3c** |
|---|---:|---:|---:|---:|---:|---:|
| 可用规则 | 2,254 | 2,559 | 12,822 | 26,618 | 35,618 | **39,947（77.1%）** |

本轮 **+4,329**，`pcre` 从跳过列表消失。

剩余分布：

| 拦截原因 | 条数 |
|---|---:|
| http.request_body | 3,767 |
| file.data / file_data | 2,442 |
| syntax | 1,139 |
| threshold | 982 |
| http.response_body | 513 |
| byte_test | 453 |
| isdataat | 443 |

### 15.1 已知成本

没有 content 锚的 `pcre`-only 规则**没有预筛**，每个 inspected payload 都会跑
正则；content+pcre 规则仍由自动机预筛。若规则集以 pcre-only 为主，需要用
基准测一次（`tests/perf` 的框架可直接复用）。

### 15.2 下一步

1. 消息体（request/response body、`file_data`，约 6.7k）：需要保留 body +
   chunked 解码，宜复用文件传输链路的解码器。
2. `syntax` 1,139：抓样例定位。
3. `threshold` 982、`byte_test` 453、`isdataat` 443（零头，合计约 1.9k）。

## 16. 架构：应用层缓冲提供者接缝（进行中）

规则能看到的每个"应用层缓冲"（`http_uri`、`dns.query`、`tls.sni`…）都由某个
协议模块从字节流里解出来。历史上这条链路没有接缝：引擎在流回调里按协议名分支，
三个模块各自维护槽位池与回调结构，`struct ids_buffers` 是 15 对"指针+长度"的
扁平结构，每加一个选项就要加宽它。

### 16.1 接缝

```
字节 ──▶ provider->feed() ──▶ emit(ids_buffer_set) ──▶ 匹配器
```

| 类型 | 位置 | 说明 |
|------|------|------|
| `struct ids_buffer_set` | `ids_rule.h` | `buf[IDS_BUF_COUNT]` + `len[]` + `mask`；由 `ids_buffer_at()` 读取 |
| `struct ids_app_provider` | `ids_app.h` | `name` / `proto` / `owns_mask` / `slot_size` / `feed` / `reset` |
| `ids_app_provider_for(proto)` | `ids_app.c` | 封闭表，按枚举 O(1) 查找；无提供者的协议返回 NULL |
| `ids_buffer_put()` | `ids_app.h` | 提供者写缓冲的唯一入口；拒绝 `IDS_BUF_RAW` 与越界 id |

### 16.2 不变量（由类型与访问器强制）

- **raw 不属于缓冲集**：引擎拥有 raw，每个切片恰好跑一次 raw pass。
- **应用层缓冲永不回退到 raw**：`buffer_bytes()` 在"有缓冲集"时对 raw 直接返回
  不可用，因此一次匹配不可能同时命中 raw 规则与应用层规则（不会重复告警）。
- **提供者不分配内存**：槽位由引擎按 `slot_size` 预分配（每流槽位 × 2 方向），
  无状态提供者（DNS）拿到 `NULL`。
- **槽位回收必须重置提供者状态**（阶段 2 实现）。

### 16.3 分期

| 阶段 | 内容 | 状态 |
|------|------|------|
| 1 | 接缝骨架 + DNS 提供者（无状态）+ raw pass 统一 | ✅ |
| 2 | TLS 提供者（`slot_size`/`owns_mask`/回收重置）+ 按需分配 | ✅ |
| 3 | HTTP 提供者 | ✅ |
| 4 | 清理残留（统计字段、命名、注释）+ 接缝复查 | ✅ |

每阶段结束时 ET Open 覆盖率必须保持不变（**39,947 / 51,841 = 77.1%**）——
接缝重构不改变"规则集能评估什么"。

### 16.3.1 阶段 2：槽位所有权（TLS）

TLS 是第一个**有状态**的提供者，这一阶段把"谁分配、谁重置、谁受限"定下来。

**按需分配。** `ids_ruleset_used_buffers()` 报告已加载规则实际会用到的缓冲位，
引擎对每个提供者求交集：`(prov->owns_mask & used) != 0` 才分配
`slots × 2 × slot_size`。因此：

| 规则集 | 应用层槽位内存 |
|--------|----------------|
| 仅 raw（无应用层选项） | **0** |
| 含 `tls.*` | `slots × 2 × sizeof(ids_tls_stream)` |

旧代码无条件分配 `4096 × 2 × 10,280 B`（HTTP）+ `4096 × 2 × 5,928 B`（TLS）
≈ **127 MiB**，且启动日志只报 ≈32 MiB（少报 4 倍）。现在真实占用通过
`ids_engine_get_stats()->app_pool_bytes` 可测，并写进启动日志。

**重置归引擎。** `ids_stream` 新增槽位观察者：槽位被创建或回收时回调，
引擎据此丢弃该槽位索引上所有提供者的状态（`reset`），HTTP 自己的表也在同一处
清理（阶段 3 合并）。没有这一步，复用槽位的新流会继承上一条流半解析的
ClientHello —— 实测会**产生一条不存在的告警**（`test_slot_reuse_drops_provider_state`
在去掉监听器时从 0 变 1，钉住该缺陷）。

**方向只算一次。** `stream_emit` 在入口按 `from_client` 交换一次身份
（src/dst/port/`to_server`），提供者回调与随后的 raw pass 共用同一个
"已定向"的 job；提供者只拿 `from_client` 做协议语义（请求/响应、
ClientHello/Certificate），不再各自交换。

**统计收敛。** `tls_messages` 随解析从引擎移走而消失，改用通用 `app_sets`；
`app_pool_bytes` 新增（`dns_messages` 在阶段 1 已替换）。

### 16.3.2 阶段 3：HTTP 也进接缝

`ids_engine.c` 里最后一段协议相关代码（`g_http` 表、`match_http_message`、
`http_ctx`/`http_message_cb`、`http_truncated`）全部删除，HTTP 变成
`ids_app.c` 表里的第三个适配器：

| 内容 | 说明 |
|------|------|
| `ids_http_provider` | `slot_size = sizeof(ids_http_stream)`，`owns_mask` 覆盖 10 个 HTTP 缓冲 |
| 只喂新尾巴 | 解析器自己保留状态，因此只吃 `new_len`；overlap 只服务于匹配器 |
| 截断信号 | 头块超限时 `feed` 返回 `IDS_APP_TRUNCATED`，引擎记 `app_truncated`，不再是 HTTP 专用计数器 |
| 回收重置 | `slot_reused` 里 HTTP 特例删除，由 `reset` 回调统一处理 |

结果：`ids_engine.c` 626 行，**不再出现任何协议名**（只依赖 `ids_app.h` 的
`IDS_APP_TRUNCATED`）。三个提供者的实现全部在各自模块里，引擎只剩
"按枚举找提供者 → 喂字节 → 匹配 → 告警"。

`test_need_driven_allocation` 现在精确断言每个规则集的槽位内存：

| 规则集 | `app_pool_bytes` |
|--------|------------------|
| 仅 raw | 0 |
| 仅 `http_uri` | `slots × 2 × sizeof(ids_http_stream)` |
| 仅 `tls.sni` | `slots × 2 × sizeof(ids_tls_stream)` |

### 16.3.3 阶段 4：收尾与复查

| 内容 | 说明 |
|------|------|
| 统计字段 | 删除遗留的 `tls_messages`；应用层统计只剩 `app_sets` / `app_pool_bytes` / `app_truncated` |
| 命名 | `match_job.http_slot` → `stream_slot`（它一直是通用的流槽位索引，TLS 也用它） |
| 类型一致 | `enum ids_app_proto` 与 `IDS_RULE_APP_*` 用 9 条 `_Static_assert` 钉住相等，避免两套编号漂移 |
| 配置 | `stream_slots` 的内存注释改成两段（重组 + 应用层解析器），并说明真实总量可测 |
| 复查发现的真实缺陷 | `urilen` 读取 URI 但**不需要** content 锚定；按需分配会因此不分配 HTTP 槽位，规则"加载成功却永不命中"。`ids_ruleset_used_buffers()` 现在对 `has_urilen` 补上 `IDS_BUF_HTTP_URI`，`test_used_buffers` 钉住 |

最终形状：三个提供者（http / tls / dns）全部通过同一个接缝，
`ids_engine.c`（626 行）只做"按枚举找提供者 → 喂字节 → 匹配 → 告警"，
不再出现任何协议名；`struct ids_buffers`、三个翻译函数、`g_http`/`g_tls`
全部消失。

### 16.4 阶段 1 顺带修掉的缺陷

`ids_engine_inspect()` 对 DNS 提前返回，而那条路径给 raw 传的是 `NULL, 0`，
于是**任何纯 `content:` 规则在 nDPI 判定为 DNS 的流上永远不会命中**（ET 里大量
UDP/53 规则属于这一类）。现在 DNS 走同一条"提供者 → 应用层 pass → raw pass"，
`test_raw_rules_on_dns_flow` 钉住它（raw 规则与 `dns_query` 规则各命中一次，
不重复）。

## 17. 二进制算子与证书缓冲（实测 78.8%）

P3c 之后的第二大零头：`byte_test` 453、`isdataat` 443、`tls.certs` 441。

| 选项 | 语义 | 实现要点 |
|------|------|----------|
| `isdataat:<N>[,relative][,rawbytes]` | 还剩至少 N 字节（`!N` = 少于 N） | `relative` 以**上一个 content 匹配的末尾**为基准；`rawbytes` 需要"原始报文坐标"，应用层 pass 里没有，因此**整条拒绝**而不是按错字节评估 |
| `byte_test:<bytes>,<op>,<value>,<offset>[,…]` | 在偏移处读 1–4 字节并比较 | 支持 `= ! < > <= >= & ^`（`!` 前缀取反）、十进制/`0x`/`hex` 值、`big`/`little`、负偏移、`string` 字面比较；`oct`/`dce` 未实现 → 整条拒绝 |
| `tls.certs` | 证书字节（DER）作为缓冲 | `tls_cert_stream` 新增 `leaf_der[TLS_CERT_LEAF_MAX=2048]`，只保留**叶证书前 2048 字节**；超出置 `leaf_truncated`（显式标记，不静默） |

三者都在 content 链之后评估（`relative` 需要 `prev_end`），与 `pcre` 同一位置；
`isdataat` 在没有任何 content 的规则里从缓冲区起点计算。

**实测（ET Open，51,841 条）**：

| | P3c | 接缝 | **本轮** |
|---|---:|---:|---:|
| 可用规则 | 39,947（77.1%） | 39,947（77.1%） | **40,866（78.8%）** |

本轮 **+919**：`tls.certs` 从跳过列表消失，`byte_test`/`isdataat` 降到 0。

新增/暴露的跳过项（原先被上面三项挡住，现在可见）：`byte_jump` 419、
`stream_size` 193、`content` 181（content 本身解析失败，待查）、
`http.content_len` 124。

### 17.1 已知边界

- `tls.certs` 只有叶证书**头部 2 KiB**：ASN.1 头、OID、CN 等在前部的内容可匹配，
  靠后的扩展不行。完整证书缓冲会让每个 TLS 槽位再涨 2 KiB（默认 4096 槽位 ×
  2 方向 ≈ +16 MiB），按需分配只在有 `tls.certs` 规则时才付。
- TLS 1.3 证书加密，`tls.certs` 同样不可用（与 `tls_cert_subject` 一致）。

## 18. 二进制锚、byte_jump 与 stream_size（实测 80.0%）

三项一起清掉，覆盖率第一次过 80%。

### 18.1 内容数量上限（+159）

`IDS_MAX_CONTENTS` 是 **8**，而 ET 有 774 条规则超过 8 个 content（最多 **25**）。
固定数组还意味着"每条规则都按最坏情况付费"（40k 条 × 32 × ~44 B ≈ 39 MiB）。
改成**按需分配**：`struct ids_rule.content` 是 `realloc` 出来的指针，`IDS_MAX_CONTENTS`
提到 32——上限提高而内存反而下降。

### 18.2 `stream_size`（+84）

`stream_size:<client|server|both>,<op>,<N>` 是**流统计**而非模式：`ids_stream`
新增 `struct ids_stream_view`，在每次 emit 之前把两个方向的累计字节数写进去
（含当前这段），引擎放进 packet 后由规则比较。没有重组流（UDP/无 slot）时该选项
不可评估 → 规则不匹配，语义上是"没有流"。

### 18.3 `byte_jump`（+361，剩 126）

`byte_jump:<bytes>,<offset>[,relative][,big|little][,align][,multiplier N][,from_beginning]`
读一个长度并**移动游标**，因此它必须与 content 链**按书写顺序**交错执行，
而不是像 isdataat/pcre 那样放在链尾。实现：每个 jump 记录"写入时已解析多少个
content"（`after`），走链时在处理 content *i* 之前应用所有 `after == i` 的 jump。
游标落在"读到的字节末尾 + 值"，`align` 向上取 4 字节对齐，`multiplier` 缩放。
`from_end`/`string`/`oct`/`dce` 未实现 → 整条拒绝（剩 126 条属于这类）。

### 18.4 顺带修掉的**阻断级缺陷**

`scan_ac` 是 `strlen` 接口，二进制锚（`content:"|00 01 86 A0|"`，RPC 规则全这种）
会被当成**空模式**：`scan_ac_build_ex` 返回 NULL，而 `ids_ruleset_build` 把这个
NULL 当成内存不足 —— **整个规则集加载失败**。这正是"支持 byte_jump 后 RPC 规则
进入 build"才暴露的。

修法：`scan_ac` 增加长度感知的 `scan_ac_build_bin(patterns, lens, ...)`，
`ids_ruleset_build` 保留锚长度并用它构建；`scan_ac_build_ex` 保留（扫描 DLP 关键词
仍在用）。顺带把 `ret = -DPI_ENOMEM`（`DPI_ENOMEM` 本身是负数，取负变成 **+1001**）
改成 `ret = DPI_ENOMEM`。

### 18.5 实测

| 项目 | 前 | 后 |
|------|----|----|
| 可用规则 | 39,947（77.1%） | **41,470（80.0%）** |
| `content` 拒绝 | 181 | 0 |
| `stream_size` | 193 | 0 |
| `byte_jump` | 419→522 | 126 |

本轮 **+1,523**。剩余：`http.request_body` 3,801、`file.data`+`file_data` 2,443、
`syntax` 1,139、`threshold` 1,019、`http.response_body` 513、`byte_jump` 126、
`http.content_len` 124。

## 19. 零头清理：变量列表、threshold、HTTP 头缓冲（实测 83.6%）

一轮清掉四类"零头"，共 **+1,848**。

### 19.1 度量工具本身的 bug（先修）

`ids_rulecheck -v` 为每条规则单独建临时 ruleset 复跑，却**没有传入变量表**，
于是 51,636 行都被记成 `[variable]`——采样完全失真。修好后才能看出真实原因。

### 19.2 变量列表展开的内存上限（+587）

`IDS_MAX_ADDRS` 是 **4**，而 `[$HOME_NET,$HTTP_SERVERS]` 展开成 **6** 个前缀
（`HOME_NET` 本身是 3 项的通配列表）。提到 24（8 个列表变量）。
同时支持列表内**逐项取反**：`[!224.0.0.1,$EXTERNAL_NET]` 与
`[$EXTERNAL_NET,!255.255.255.255]` 都是"在正项里、且不在负项里"的语义，
`[$HOME_NET,...]` 的嵌套方括号在解析时摊平。

### 19.3 `threshold` / `detection_filter`（+1,016）

`type <limit|threshold|both>` × `track <by_src|by_dst|by_both|by_rule>` ×
`count N, seconds S`。计数在**引擎**（跨流的告警速率），不在匹配器：
命中的 `ids_match_hit` 带 `const struct ids_threshold *`（多数规则是 NULL），
引擎用 2048 条固定表按 `(sid, track key)` 计数，新统计项
`alerts_thresholded`。未知的 `type`/`track`/键名 → 整条拒绝。

### 19.4 HTTP 扩展头缓冲（+245）

`http.accept` / `http.accept_lang` / `http.referer` / `http.connection` /
`http.content_len` 五个缓冲：解析器在遍历头块时直接记录指针+长度
（头块本身已保留，零拷贝），provider 按 `owns_mask` 输出。

### 19.5 实测

| 项目 | 前 | 后 |
|------|----|----|
| 可用规则 | 41,470（80.0%） | **43,318（83.6%）** |
| `syntax` | 1,139 | 0 |
| `threshold` | 1,019 | 0 |
| `http.accept`/`referer`/… | ~500 | 0 |

剩余：`http.request_body` 4,319、`file.data`+`file_data` 2,473、
`http.response_body` 571、`byte_test` 134、`byte_jump` 130、`sid` 103（规则内
变量出现在 sid 位置等极端写法）——**除消息体外只剩零头**。

### 19.6 顺带发现的债务（未处理）

`struct ids_rule` 里的定长数组按最坏情况付费：`sport[96]`+`dport[96]` ≈
**1,152 B/规则**，`src[24]`+`dst[24]` ≈ 384 B/规则。43,318 条规则约
**66 MiB**，而绝大多数规则只用 1–2 个端口范围。把它们改成和 `content`
一样的按需分配，可以省下大部分；这是独立的一轮工作。

## 20. 消息体：保留、chunked 解码（实测 97.6%）

这是唯一的大工程：`http.request_body` 4,319 + `file.data`/`file_data` 2,473 +
`http.response_body` 571 = **7,363 条**。

### 20.1 做法

| 内容 | 说明 |
|------|------|
| 保留 | `struct ids_http_stream` 新增 `body[IDS_HTTP_BODY_MAX=4096]`；解析器在头块结束后把 body 收进来，消息**完整后**才 emit（头 + body 一次进匹配） |
| 两种分帧 | Content-Length（按剩余字节计数）与 `Transfer-Encoding: chunked`（读十六进制长度、去掉分帧、数据进缓冲） |
| 截断 | body 超限 → 只保留前 4 KiB 并置 `body_truncated`，**其余字节照旧解析**（不丢弃分帧，否则后续消息会错位）——`ids_match_hit` 与 provider 都显式报告 |
| 三个名字 | 同一份字节按方向暴露为 `IDS_BUF_HTTP_REQUEST_BODY` 或 `RESPONSE_BODY`，同时以 `IDS_BUF_FILE_DATA` 暴露给 `file_data`/`file.data` |
| 零体消息 | GET/HEAD 等没有 body 的消息不提供 body 缓冲（规则不会误匹配空体） |

**分帧必须能耐受任意切分**：`chunked` 的 `size

` 里那个 `
` 若在 `
` 到达前就被消费，
整条流会错位一字节 —— 逐字节喂入的测试抓到了这个 bug，现在 `IDS_CHUNK_SIZE` 只吃十六进制，
`

` 由独立的 `IDS_CHUNK_SIZE_CRLF` 状态消费。

### 20.2 实测

| 项目 | 前 | 后 |
|------|----|----|
| 可用规则 | 43,318（83.6%） | **50,605（97.6%）** |
| `http.request_body` | 4,319 | 0 |
| `file.data`+`file_data` | 2,473 | 0 |
| `http.response_body` | 571 | 0 |

本轮 **+7,287**（含 `http.start` 108、`http.accept_enc` 80 两个零头）。

剩余 1,236：`byte_test` 164 / `byte_jump` 136（冷门 flag 组合）、`sid` 107、
`pcre` 100（与其它未支持项叠加）、`ja3_hash` 83、`distance` 81、
`tls.cert_serial` 68。

### 20.3 代价（必须说清）

`struct ids_http_stream` 从 10,280 B 涨到 **14,680 B**（body 缓冲 4 KiB）：

```
4096 槽位 × 2 方向 × 14,680 B ≈ 114.7 MiB   （含 body 的 HTTP 槽位池）
```

而"按需分配"目前只到**提供者粒度**：只要有任意 `http.*` 规则，body 缓冲就一起分配，
即使规则只看 `http_uri`。要做细就得让 `slot_size` 依赖规则集用到的缓冲
（provider 声明 `slot_size_for(used_mask)`），这是下一步该做的优化，和
`struct ids_rule` 的定长端口/地址数组（≈66 MiB）一起处理。

## 21. 内存：规则容量与按需分配（实测量化）

### 21.1 先发现的问题：引擎只能装 8,192 条

覆盖率数字来自 `ids_ruleset_check_vars()`（**只解析、不装载**）。而引擎侧
`ids_ruleset_add()` 有 `IDS_MAX_RULES = 8192` 的上限，超出的规则直接被丢弃，
只有 `load_stats.capped` 标记，没人看。也就是说：

> ET Open 能解析 50,605 条，但引擎实际只用了前 8,192 条。

这是"度量指标与真实能力脱节"的典型案例。上限提到 262,144（单块 `realloc`
数组，上限只用于挡住失控文件），并在装载后按 `app_pool_bytes` 同样思路暴露。

### 21.2 规则结构的定长数组改为按需

| 字段 | 之前（每条规则） | 现在 |
|------|------------------|------|
| `src[24]` + `dst[24]` | 384 B | 指针 + 实际条目（通常 1–2 个，8 B/条） |
| `sport[96]` + `dport[96]` | 1,152 B | 指针 + 实际条目（6 B/条） |
| 合计 | **1,536 B** | ≈ 40 B + 少量小分配（≈112 B） |

省下约 **1,384 B/规则**；按 50,605 条计算约 **68 MiB**（这一项是计算值，
不是实测）。

实测（装载 ET Open 全量）：**50,605 条规则常驻 39.4 MiB**。

### 21.3 提供者槽位按需（HTTP body）

`struct ids_app_provider` 增加两个可选钩子：

```c
size_t (*slot_size_for)(uint32_t used_mask);   /* 按规则集需要收缩状态 */
void   (*slot_init)(void *slot, size_t total); /* 把内部缓冲指向尾部 */
```

HTTP 的 body 缓冲从结构体里搬到尾部，只有规则集真的用到
`http.request_body`/`response_body`/`file.data` 时才分配：

| 规则集 | HTTP 槽位/方向 | 4096 槽位 ×2 |
|--------|----------------|--------------|
| 仅 `http_uri` 等头部规则 | 10,584 B | 82.7 MiB |
| 含 body 规则 | 14,680 B | 114.7 MiB |

### 21.4 顺带修掉的**死循环**

body 缓冲满（或规则集根本没分配 body 缓冲，如文件级 stage）时，采集循环的
`take` 变成 0 而 `off` 不前进 —— **数据面直接卡死**。现在"先推进、后拷贝"：
拷贝受容量限制，`off`/`body_left` 无条件前进。`test_body_is_skipped`
（无 body 缓冲时解析两条消息）既是覆盖也是这个回归。

## 22. 装载链条：报告数 == 装载数

第 21 节暴露的根因不是内存，而是**度量与装载走了不同路径**：

| 路径 | 用途 | 上限 |
|------|------|------|
| `ids_ruleset_check_vars()` | 覆盖率报告（只解析） | 无 |
| `ids_ruleset_load_vars()` | 引擎真正装载 | 曾为 8,192 |

现在把这条链钉死：

**1) 装载器工具化。** `ids_rulecheck --load` 走**引擎同一个装载函数**，并自己做一致性
检查——上报条数必须等于 `ids_ruleset_count()`，否则打印 `MISMATCH` 并非零退出：

```
engine load
  /tmp/et.rules
    loaded 50605, skipped 1236
```

**2) 上限不再沉默。** `ids_engine_stats` 新增 `rules_capped`；命中上限时
`ids_engine_init()` 打 `LOG_ERROR`（"the rest of the file was dropped"），
而不是只报一个看起来正常的已装载数。

**3) 回归测试。**

- `test_ids_engine::test_rule_capacity`：生成 8,300 条规则装载，断言
  `rules_loaded == 8300`、`rules_capped == false`，并让**文件最后一条**规则
  实际命中。把上限改回 8,192 时该测试报 `0x2000 != 0x206c`（8,192 vs 8,300），
  即当年的真实缺陷。
- `tests/integration/test_ids_rule_load.sh`（新增）：解析数与装载数必须一致、
  8,500 条必须全部装载且不报 `CAPPED`、一致性检查不得报 `MISMATCH`。
- 顺带修好两个**已经过期的集成脚本**：`test_ids_coverage.sh` 里
  `byte_test`/`threshold`/`pcre` 早已支持、`test_ids_rules.sh` 的 pcre 规则
  也已支持——它们一直在描述两轮之前的现实（默认构建未开启集成测试，所以没人发现）。

## 23. 能力面：规则热重载（SIGHUP）

覆盖率到 97.6% 之后转能力面。第一项是**不重启换规则**——威胁情报每天更新，
重启传感器意味着丢流量。

### 23.1 一次指针交换，延迟释放

运行时状态被打包成一个不可变的 **generation**：

```c
struct ids_engine_gen {
    struct ids_ruleset   *rules;
    struct ids_stream_table *stream;   /* overlap 依赖锚长度 */
    struct ids_app_pool  *pools;       /* 按需分配的槽位池 */
    uint32_t pool_count;
    uint64_t epoch;
};
static struct ids_engine_gen *g_gen;   /* 只有一个指针 */
```

重载时**先在后台建好整个新 generation**（读文件、建自动机、分配槽位池），
再一次指针交换。这样 worker 永远不可能看到"新规则 + 旧槽位池"的混合状态——
这是把 `g_rules`/`g_pools`/`g_stream` 三个全局合成一个指针的全部理由。

释放是延迟的：worker 在 `ids_engine_inspect()` 入口确认 epoch，等**所有** worker
都确认后，旧 generation 才被释放。确认发生在下一次调用开始时，而那时上一次调用
已经返回，所以"所有人都确认"蕴含"没有人还在用旧规则集匹配"。
**热路径上没有原子操作**（一次比较 + 罕见分支），也没有锁。

### 23.2 槽位池与重组表跟着规则走

两个容易被忽略的耦合，重载时必须一起重建：

| 依赖 | 不重建的后果 |
|------|--------------|
| provider 槽位池按 `used_mask` 分配 | 新规则用到 `tls.*` 但没有 TLS 池 → **加载成功却永不命中** |
| `ids_stream` 的 overlap = 规则集最长锚 | 新规则锚更长 → 跨段匹配漏报 |

两者都在 `build_generation()` 里按新规则集重新计算，`test_reload_pool_follows_rules`
钉住了前者（重载前 `app_pool_bytes==0`，重载后 >0）。

### 23.3 入口与安全边界

| 进程 | 位置 | 说明 |
|------|------|------|
| `dpi_main` | SIGHUP → 主 lcore 在两个 sleep 之间调用 `ids_engine_reload()` | 主 lcore 是唯一 reload 点；worker 只做 epoch 确认 |
| `file_scan_main` | 已有 SIGHUP 分支增加 `scan_ids_reload()` | 单线程，两个文件之间交换，无需延迟释放 |
| `pcap_replay` | SIGHUP → 包循环内调用同一 API | 离线回放也能验证；顺带新增 `--pps` 限速（否则回放 3 ms 就跑完，没机会发信号） |

失败安全：新文件不可用（语法、空集、读不到）时**保留当前规则集**并返回错误，
`dpi_main` 打 `LOG_WARN`。规则数上限命中时同样按错误处理。

### 23.4 测试

| 测试 | 内容 |
|------|------|
| `test_ids_engine::test_reload` | 旧规则失效、新规则生效、损坏文件保留旧集 |
| `test_ids_engine::test_reload_pool_follows_rules` | 重载后按新规则集重建槽位池 |
| `integration_ids_reload` | 活进程 + SIGHUP：进程确实收到信号并装载了新文件（日志），新规则的语义由单元测试保证 |

> 说明：集成脚本只断言"信号→重载"这条管道；重载后是否还有可匹配流量取决于
> 抓包内容与节奏，所以告警里出现的 sid 以 `[INFO]` 报告而不做断言。

## 24. 流内匹配：窗口越界与跨段链

能力面第二项：让 content 链在 TCP 分段边界上继续，而不是"每段重新开始"。

### 24.1 先测量

同一段载荷在**每一个字节位置**切开，统计规则是否还能命中：

| 规则链 | 切分后漏报 |
|--------|-----------|
| `content:"AAAA"; content:"BBBB"; distance:0;`（12 B） | 0 / 11 |
| `content:"AAAA"; content:"BBBB"; within:64;`（44 B 间隔） | **51 / 51** |
| 同上，间隔 4 B | 0 / 11 |

结论：短链靠"重叠重发"就够了；**窗口（`within`/`depth`）比当前缓冲区更远时全灭**。

### 24.2 找到的真缺陷：窗口越界被当成"不匹配"

`find_in_buf()` 开头是：

```c
if (... || end > len || ...) return -1;
```

`within:64` 在 52 字节缓冲上算出 `end=68 > len` → **整段搜索被拒绝**。
连"整块缓冲区"都命中不了，与分段无关。窗口超出当前缓冲区应当是**开区间**（截断到 `buf_len`），
不是失败。修好后同一规则在整块与 11/11 切分上都命中。

### 24.3 跨段链的续接（部分完成）

重叠重发只覆盖"最长锚"那么多字节（这里 32 B）。间隔 44 B 时，锚已经在缓冲区里滑走，
只能靠**记住位置**：每条流、每个方向保留一张小表（`IDS_CHAIN_PENDING = 16`）：

```c
struct ids_chain_pending {
    uint32_t rule_idx;
    uint8_t  content_idx;   /* 下一个要找的 content */
    uint8_t  buffer;
    uint64_t cursor_abs;    /* 续接搜索的绝对偏移 */
    uint64_t end_abs;       /* 窗口的绝对终点，0 = 无界 */
};
```

记录用**绝对偏移**而不是缓冲区偏移——这是唯一能在滑动窗口里对得上号的东西。
`ids_ruleset_match()` 在跑自动机之前先续接这些链；槽位回收时整表清零（沿用槽位监听器），
所以上一条流的链不会延续到下一条流。

**验证**：间隔 44 B、在 51 个切分点全部命中；去掉续接表则 **15/51 漏报**。
顺带修掉一个真 bug：`stream_emit` 在 feed *之前* 拷贝 job，导致原始 pass 拿不到流槽位、
续接表根本没被填过——把 `stream_slot` 在 raw pass 前刷新。

### 24.4 整链状态：本来就是整链，之前的"限制"是量具问题

上一节曾记录"间隔 200 B 时仍有 142/207 切分漏报，续接只能覆盖锚后一步"。
复查后结论相反：**续接本来就是整链的**——每次续接若取得进展，就把同一个条目
改写为"下一个 content + 新的绝对游标 + 新的绝对窗口终点"，所以三步链
（`A …100B… B …100B… C`）同样成立。

那 142 个漏报来自**测试自身的 `stream_slots = 64`**：每个切分点用一条新流，
207 条流超过了槽位表，槽位被回收时（正确地）丢弃该流的续接状态与重组缓冲。
这与生产行为一致：槽位被回收的流本来就没有重组数据可匹配。

修正后实测（`stream_slots = 512`）：

| 用例 | 切分点 | 漏报 |
|------|--------|------|
| `A` + 44 B + `B`（within:64） | 51 | 0 |
| `A` + 200 B + `B`（within:256） | 206 | 0 |
| `A` + 100 B + `B` + 96 B + `C`（两个 within:256） | 210 | 0 |
| 同上 200 B 用例，`stream_slots = 4`（持续回收） | 206 | >0（预期） |

最后一行现在是**断言**而不是缺陷：槽位回收 ⇒ 该流的续接必须一起丢弃，
否则上一条流的链会延续到下一条流（`test_chain_survives_without_eviction`）。

## 25. 能力面：告警富化

告警原先只有 sid/msg/五元组 + app。回溯一个事件时，最需要的是"这条流当时在干什么"。

### 25.1 两类 pass，两种取数

| pass | 手上有什么 | 告警上下文来源 |
|------|-----------|----------------|
| 应用层（provider emit） | 本条消息的缓冲集 | 直接从缓冲集读 |
| 原始（raw） | 只有字节 | 回退到**消息解析时抓下来的流事实** |

绝大多数 ET 规则是 raw content，落在第二类。所以引擎在 `emit_match()`
（provider 把缓冲集交回来时）把 HTTP 事实拷进一个每槽位每方向的小结构：

```c
struct ids_flow_facts {          /* 有界：告警是记录，不是抓包 */
    bool valid;
    char method[16], uri[128], host[64], user_agent[64],
         status[8], content_type[64];
};
```

槽位回收时清零（与续接表同一处），上一条流的上下文不会挂到下一条流上。

### 25.2 输出

新增字段都**只在有值时出现**（采集端不需要过滤空值）：

```json
{"ts":"...","event":"ids_alert","flow_id":21,"sid":1000,...,"app":"HTTP",
 "pkt_size":6,"stream_offset":34,
 "http":{"method":"GET","uri":"/evil.php?id=1","host":"evil.example",
         "user_agent":"curl/8.0","status":0,"content_type":""}}
```

`pkt_size` / `stream_offset` 是**这条告警对应的切片**大小与其在流中的绝对偏移——
配合 `sid` 与 `flow_id`，可以定位到具体位置而不必存包。

所有字符串走 `dpi_json_escape`；上下文块整体超出缓冲时**整块丢弃**，不产生
半截 JSON。

### 25.3 测试

| 测试 | 内容 |
|------|------|
| `test_ids_engine::test_alert_enrichment` | 先用 HTTP 消息让引擎抓到事实，再让一条 **raw** 规则命中，断言告警里带 host/uri/method/user_agent 和 pkt_size/stream_offset |
| `integration_ids_rules`（增强） | 每一行告警都必须能被 `json.loads` 解析，且含 `event`/`sid`/`pkt_size`/`stream_offset` |

## 26. 告警富化：DNS 与 TLS

沿用同一套 `ids_flow_facts`，把另外两个应用层的上下文也带给告警。

### 26.1 三种键

| 层 | 事实来源 | 存在哪 |
|----|----------|--------|
| HTTP | 消息缓冲集 | 每槽位 × 方向 |
| TLS | ClientHello / 证书解析结果（SNI、叶证书 subject） | 每槽位 × 方向 |
| DNS | `dns.query`（一问一报） | **每 worker 一条**——UDP 数据报没有流槽位 |

DNS 那一行是关键：`ids_engine_inspect()` 对数据报走的是"provider → 原始 pass"，
两步在同一个包、同一个 worker 上顺序执行，所以一条每 worker 的记录就够；
`g_workers` 必须在构建 generation **之前**确定，否则无重组的配置下这条记录不会被分配
（第一版就踩了这个坑，DNS 告警里没有 `dns` 块）。

### 26.2 输出分层

```json
"...","pkt_size":22,"stream_offset":0,
"dns":{"query":"evil"}
```

三层各自独立出现：HTTP 规则不会带 `tls` 块，DNS 规则不会带 `http` 块，
没有应用层上下文时三者都不出现。上下文块整体超出缓冲时整块丢弃。

### 26.3 测试

`test_ids_engine::test_alert_enrichment_dns_tls`：一条 **raw** 规则匹配 DNS 数据报，
断言告警带 `"dns":{"query":"evil"}` 且**不含** `http` / `tls` 块。

## 27. IPS 第 1 步：判决通道（不做内联转发）

IPS 立项。第一版**只做判决**，不接线、不改转发：先把"引擎对每个载荷决定什么"讲清楚，
再谈"拿这个决定怎么办"。理由在 §27.3。

### 27.1 规则动作不再被折叠

`alert` / `pass` / `drop` / `reject` 四个动作原先都被当成 alert 处理。现在：

| 动作 | 含义 | 备注 |
|------|------|------|
| `alert` | 报告，转发 | 探测模式 |
| `pass` | 转发并停止关心该流 | 白名单 |
| `drop` | 阻断 | |
| `reject` | 阻断 | 需要发 RST，被动引擎做不到 → **保守当作 drop** |

### 27.2 判决的取值与优先级

```c
enum ids_verdict { IDS_VERDICT_NONE = 0, IDS_VERDICT_PASS, IDS_VERDICT_DROP };
```

- 没有任何规则命中 → `NONE`（**fail-open**：转发）
- 只有 alert 命中 → `NONE`（探测模式不改行为）
- 有 `pass` 命中 → `PASS`；同时有 `drop` → `DROP`（按枚举大小取最大）
- 引擎未启用（无规则文件）→ 永远 `NONE`

关键实现细节：判决在**告警策略之前**累加——`dedup` 与 `threshold` 可以抑制一条告警，
但**不能吞掉一个 drop**。`ids_engine_inspect_v()` 多一个 `enum ids_verdict *` 出参，
旧的 `ids_engine_inspect()` 转调它并传 NULL，所以现有调用点（`dpi_flow.c`）行为不变。

### 27.3 为什么这一轮不接转发

内联转发需要：**端口对配置**（ingress → egress）、`rte_eth_tx_burst` 的批量与背压、
TX 失败时的红线策略、以及"drop 后流状态如何处理"。这些在没有两块网卡的测试环境里
无法验证，而 IPS 出错是**断网**——比漏报严重。

所以顺序是：判决 + 单元测试（这一轮）→ 端口对与转发（下一轮，需真实双口或 veth）→
drop/reject 生效与回滚开关。

### 27.4 测试

| 用例 | 断言 |
|------|------|
| 无命中 | `NONE` |
| 仅 alert 命中 | `NONE`（仍转发） |
| `pass` 命中 | `PASS` |
| `drop` 命中 | `DROP` |
| alert + drop 同时命中 | `DROP` |
| `reject` 命中 | `DROP` |
| 引擎未启用 | `NONE` |
| 旧入口 `ids_engine_inspect()` | 仍然只报告警，行为不变 |

## 28. IPS 第 2 步：内联转发（默认关闭）

第 1 步给了判决，这一步给它接上转发。**默认仍然是旁路**：`[ips] enabled = false`
时转发路径完全不介入，`ids_engine_last_verdict()` 的结果只被记录。

### 28.1 生效条件（缺一不可）

| 条件 | 不满足时 |
|------|----------|
| `[ips] enabled = true` | 旁路，行为与传感器完全一致 |
| `egress_port` 已配置 | `LOG_ERROR` + 旁路（不会变成半吊子内联） |
| `ingress_port != egress_port` | 同上 |
| egress 端口 init/start 成功 | 同上 |

也就是说：**任何配置错误都退化为旁路**，绝不会出现"以为在转发其实没转"的状态。

### 28.2 数据面

worker 收包后：

```
dpi_packet_process(...)                     # 与旁路完全相同的流水线
verdict = ids_engine_last_verdict(worker)   # 判决通道（第 1 步）
action  = ips_policy_decide(&policy, verdict == DROP)
  DROP    -> rte_pktmbuf_free（不入 TX 队列）
  FORWARD -> 攒进 tx_buf，本批末尾 dpdk_tx_burst 一次发出
未发出的 -> free + 计入 tx_unsent，并喂给 ips_policy_tx_result()
```

判决用"每 worker 最后一条判决"读取，而不是把出参穿过四层函数
（`dpi_packet_process` → `flow_table_process_packet_ex` → `flow_entry_inspect_ids`）：
`ids_engine_inspect_v()` 在每次匹配前把该 worker 的记录清零，所以"本包无载荷"或
"没走到匹配器"都不会继承上一条判决。

### 28.3 fail-open 的两层含义

1. **启动期**：端口对不成立 → 旁路（见 28.1）。
2. **运行期**：连续 `tx_fail_limit`（默认 64）次突发出现未发出的包 → `degraded`，
   **停止 drop**，直到一次完整成功的突发把它复位。

第二层是这条链路上唯一会"悄悄改变行为"的地方，所以它被单元测试钉死：
`test_ips_policy` 覆盖禁用/启用/降级/恢复/部分突发计数/空指针。

### 28.4 测试边界（诚实说明）

`ips_policy` 与判决通道都有单元测试；**端口对与真实 TX 路径没有**——本机只有一块
可用网卡，无法构造 ingress→egress 的真实路径。因此这一段的保证来自：
默认关闭 + 配置错误即旁路 + fail-open 策略的单测；上线前必须在双口（或 veth 对）
环境跑一次 `drop` 规则的端到端验证。

## 29. IPS 第 3 步：`reject`（伪造 TCP RST）

`reject` 不再等同于 `drop`：它**照旧阻断**，并额外回一个 TCP RST 告诉两端连接没了。

### 29.1 判决分了三档

```
NONE(0) < PASS(1) < REJECT(2) < DROP(3)
```

`drop` 压过 `reject`——既然要静默阻断，就没必要再发通知。`reject` 压过 `pass`。

### 29.2 两个必要条件

发 RST 是**往链路里注入伪造包**，风险高于阻断本身，所以它有两道闸：

1. `[ips] reset_on_reject = true`（**默认 false**）——运维显式打开
2. `ips_policy_send_reset()` 还要满足：IPS 已启用、且未处于 fail-open 降级

阻断本身不依赖这两条：RST 没发出去，包照样被丢。

### 29.3 组包（`src/ips/ips_reset.{c,h}`）

纯字节拼装，无状态、无分配：Ethernet(14) [+VLAN(4)] + IPv4(20) + TCP(20)。

| 字段 | 取值 |
|------|------|
| L2 | 源/目的 MAC **互换**（回到发送方） |
| L3 | 源/目的 IP 互换；TTL 沿用原包；IPv4 头校验和 |
| L4 | 端口互换；`RST|ACK`；`seq = 原 seq + 载荷长度`，`ack = 原 seq` |
| 校验和 | 伪首部 + TCP 头（RFC 1071），结果为 0 时写 0xFFFF |

`reject` 目前**只对 IPv4/TCP** 生效；UDP 的 ICMP port-unreachable 未实现，
UDP reject 行为等同 drop（文档记录）。

### 29.4 测试（能测的都测了）

| 用例 | 断言 |
|------|------|
| `ips_reset_build_tcp` | 帧长、EtherType、MAC 互换、IP 头 `0x45/6/40`、**IP 校验和重算为 0**、`RST|ACK`、seq/ack 字段、**TCP 伪首部校验和重算为 0** |
| 无 ACK | 只有 RST（flags 0x04） |
| VLAN | 整体偏移 4 字节、内层 EtherType、校验和仍成立 |
| 缓冲区不足 / 缺 MAC | 返回 0（**拒绝截断**，不生成半截包） |
| `ips_policy_send_reset` | 禁用 / 非 reject / fail-open 降级 → 都不发 |

校验和是这类代码里最容易"看起来对"的地方：抓包里错了不会报错，只会在对端被静默丢弃。
所以测试用**接收端的算法重算整帧**，要求结果为 0。

### 29.5 未验证的部分

RST 的**实际发送**（`rte_pktmbuf_alloc` + `dpdk_tx_burst`）与第 2 步一样，
本机没有双口环境，没有自动化测试。代码路径做了 NULL 检查（无 egress / 无 pool /
分配失败 / 驱动未接收 → 计数并继续），但上线前必须在双口环境验证一次。

## 30. IPS 第 4 步：阻断后的流状态

前几步只丢"命中那一个包"。这会留下两个问题：同一连接的下一个包**不匹配就不丢了**，
而且被阻断的流还在继续跑 nDPI 与规则匹配（白费 CPU，还会继续产告警）。

### 30.1 流级阻断

`struct dpi_flow_entry` 增加 `ips_blocked`（存 `enum ids_verdict`）：

```
包到达 → 流已 blocked？ → 是：不再匹配，判决沿用 blocked（转发层继续丢）
                        → 否：照常匹配；若判决是 DROP/REJECT → 记住这个流
```

要点：

- **阻断是"粘"的**：被阻断的流不会因为下一个包不匹配而复活。
- **跳过的是匹配，不是丢弃**：`dpi_packet_result.ips_verdict` 携带该流存储的判决，
  转发层照常丢包，只是不再花 CPU 去匹配。
- **生命周期跟随流表**：阻断持续时间 = 流的超时时间，没有额外计时器。
- **只在启用 IPS 时生效**：`dpi_flow_set_enforcement()` 由 `[ips] enabled` +
  `[ips] flow_block`（默认 true）驱动；不启用时 `ips_blocked` 永远是 0，行为与旁路一致。

### 30.2 判决的来源变成"每包结果"

`dpi_packet_process()` 的 `struct dpi_packet_result` 新增 `ips_verdict`：

```
流已阻断 → 该流存储的判决
否则     → ids_engine_last_verdict(worker)
```

`dpi_main` 的 worker 改读这个字段，于是"被阻断的流"即使跳过了匹配，转发层仍然丢弃它。

### 30.3 行为对照

| 场景 | 关闭 flow_block（或 IPS 关闭） | 开启 flow_block |
|------|------------------------------|-----------------|
| 第 1 个包命中 drop | 丢弃 | 丢弃 + 记住流 |
| 第 2 个包不命中 | **转发**（连接可能继续） | 丢弃（不再匹配） |
| 第 2 个包命中 pass | 转发 | 丢弃（阻断不因 pass 解除） |
| 告警 | 每包评估（dedup 限制） | 阻断后不再评估 |

### 30.4 测试边界

`ips_blocked` 的置位与短路依赖流表 + 引擎 + 包处理三层，属于数据面集成行为；
本轮**没有**自动化测试覆盖它（需要一个能跑 DPDK 流表的集成环境，本机不具备）。
可以单独验证的部分已经覆盖：判决取值与优先级（`test_ids_engine`）、
策略门控与 RST 组包（`test_ips_policy`）。这条限制与内联转发、RST 发送同源，
一并记录在 §28.4。

## 31. IPS 验证：环境不允许双口，改用干跑

想用 veth 对 + DPDK 做端到端验证，结论是**这个环境做不到**：

```
$ id -u                      → 1000
$ ip link add veth0 ...      → RTNETLINK answers: Operation not permitted
$ sudo -n true               → a password is required
```

没有 root ⇒ 建不了 veth、绑不了 DPDK 设备、配不了大页。所以"两端口真实转发"
在本机不可能验证，这一点必须写清楚，不能靠"代码看起来对"。

### 31.1 能做的是"决策链路"的干跑

`pcap_replay` 增加 `[ips]` 干跑模式：走**真实的流表 + 真实规则 + 真实判决**，
只把最后一步（TX）换成计数。

```
包 → dpi_packet_process（真流表、真引擎） → res.ips_verdict
   → ips_policy_decide（真策略）           → would drop / would forward
   → dpi_flow_blocked_count()
```

这恰好覆盖了上一节唯一没有测试的部分：**粘性流阻断**。

### 31.2 实测（4 个包、一条流）

| 抓包内容 | `flow_block = true` | `flow_block = false` |
|----------|---------------------|----------------------|
| ① `GET /evil`（匹配 alert） | 转发 | 转发 |
| ② `GET /evil2`（匹配 drop） | **丢弃 + 记住流** | 丢弃 |
| ③ `GET /benign`（不匹配） | **丢弃**（不再匹配） | 转发 |
| ④ `GET /other`（不匹配） | **丢弃** | 丢弃（窗口里仍有旧字节） |
| 汇总 | drop 3 / forward 1 / blocked 1 | drop 2 / forward 2 / blocked 0 |

第三行就是这次要证明的东西：**被阻断的流不会因为后续包不匹配而复活**。

第四行的 "off 也丢" 是重组语义：窗口里还留着 `GET /evil2` 的字节，所以独立评估
仍会命中。测试因此断言"开着阻断比关着丢得更多（3 > 2）"，而不是"关着只丢一个包"。

### 31.3 这个测试自己踩过的坑

第一版把 pcap 的序号写成了**非累积**（1000/1024/1048/1072，而载荷长度各不相同），
重组器把这些包当作空洞持有，判决整体**延迟一个包**——测试照样"通过"，
但测的是错的东西。改成累积序号后才看到真实行为，也才发现"off 只丢一个包"的
预期本身是错的。

## 32. 双口验证脚本（需 root，本机跳过）

`tests/integration/test_ids_ips_inline.sh`：在**有 root 和两个端口**的机器上
证明 IPS 真的生效；本机（无 root）以退出码 77 跳过，meson 显示 `Skipped: 1`
而不是失败——把"需要硬件"这件事留在流水线里，而不是藏起来。

### 32.1 拓扑

```
注入(python) →  veth-a  [DPDK ingress]  dpi_main  [DPDK egress]  veth-b  → 抓取(python)
```

用 `net_af_packet` PMD（不需要 IOMMU、不需要绑设备），所以只要有 root 和 `iproute2`
就能跑；真实网卡用环境变量指定：

```
DPI_IPS_INGRESS=eth1 DPI_IPS_INGRESS_PEER=eth1 \
DPI_IPS_EGRESS=eth2  DPI_IPS_EGRESS_PEER=eth2 \
tests/integration/test_ids_ips_inline.sh [build_dir]
```

### 32.2 四组断言

| 组 | 场景 | 断言 |
|----|------|------|
| A | `ips.enabled = false` | 匹配 drop 规则的包**也不出现在对端**（旁路不转发，这是默认安全） |
| B | 内联 + drop 规则 | 不匹配的包**出现在对端**（frames=1） |
| C | 同上，随后发不匹配的包 | 对端帧数**不增加**（粘性阻断）+ 日志 `blocked flows 1` |
| D | `reset_on_reject = true` | 对端出现 **TCP RST**（`rst=1`） |

### 32.3 与其它测试的分工

| 层 | 覆盖者 |
|----|--------|
| 判决取值/优先级 | `test_ids_engine`（21 例） |
| 策略门控 / fail-open / RST 组包 | `test_ips_policy`（7 例） |
| 粘性流阻断（真实流表） | `integration_ids_ips_dryrun`（干跑，5 断言） |
| **真实转发 / 真实 RST 上线** | **本脚本（需硬件）** |

前四层都能在无特权环境跑；只有最后一层需要真环境，这就是为什么它被单独写成脚本
并且默认跳过。

## 33. 纠正：WSL 可以验证（并发现一个新问题）

上一节曾断言"没有 root ⇒ 无法验证"。**这个结论是错的**：

```
$ wsl -u root -- id -u          → 0
$ ip link add ... type veth ... → VETH OK
```

WSL 可以直接以 root 运行，`net_af_packet` PMD 也不需要 IOMMU、不需要绑设备。
实测跑通了这些：

| 步骤 | 结果 |
|------|------|
| veth 对创建 + up | ✅ |
| EAL（`--no-huge --no-pci` + `--vdev=net_af_packet0/1`） | ✅ 两个端口 up |
| `dpi_main` 启动 | ✅ `IPS inline: 0 -> 1, drop enabled, fail-open after 64 failed bursts` |
| 旁路组（A） | ✅ **PASS**：`ips.enabled=false` 时匹配 drop 规则的包不出现在对端 |
| 转发 + TX | ✅ 对端抓到帧（说明 egress 转发真的工作） |
| 注入流量触发 IDS | ❌ **未命中**（见下） |

### 33.1 过程中修掉的脚本缺陷

| 缺陷 | 现象 |
|------|------|
| `dpi-ips-out-peer` 16 字符 | IFNAMSIZ 15 ⇒ `ip link add` 失败（改名 `dpi-out-p`） |
| `-l 0` 只有主 lcore | `Not enough worker lcores: 0 available`（改 `-l 0-1`） |
| `mbuf_data_size=2048` | af_packet 要 2016 B 数据区（改 2176） |
| 应用参数没放 `--` 之后 | `-c` 被 EAL 当成 coremask |
| 注入用固定 seq=1000 | 重组器当重传丢弃（改累积 seq） |
| file-prefix 固定 | 第二次启动 EAL 冲突（改每轮唯一） |

### 33.2 结论：卡在 WSL 的 af_packet PMD，不是 DPI 代码

继续定位，用临时探针（`dpi_packet_process` 返回码、`dpi_mbuf_parse` 字段、
`protocol_detected` 与 `flow_entry_inspect_ids()` 的计数）逐层排除：

| 层 | 检查 | 结果 |
|----|------|------|
| 帧构造 | 同一份字节离线回放 | ✅ `detected=1 proto=7` → `inspect called` → 告警 |
| veth + 注入 | 普通 AF_PACKET socket 监听 `dpi-in` | ✅ 3/3 帧收到（注入本身没问题） |
| 混杂模式 | DPDK 启动后看 `ip link` | ✅ `PROMISC` 已置位 |
| DPDK 收包 | 在线跑同一份帧（含完整握手、单播/广播/目的MAC=本口） | ❌ **零 `dbgflow` 输出**：帧根本没进流水线 |
| 对照 | 同一进程里 veth 自身产生的 IPv6 ND 帧 | ✅ 收到了（但解析 `-DPI_EINVAL`，属正常噪声） |

也就是说：**内核把这帧交给了 `dpi-in`（普通 socket 能收到、PROMISC 已开），
DPDK 的 `net_af_packet` 端口却只收到内核自己产生的组播，收不到对端注入的帧。**

这是 PMD/环境层面的限制（WSL 的 veth + AF_PACKET 环形缓冲），**不是 DPI 代码的问题**：
同一份帧走离线路径完全正常，且判决/策略/阻断/组包的单元测试与干跑测试都通过。

### 33.3 真机验证还需要什么

| 选项 | 说明 |
|------|------|
| 真实网卡 + `vfio-pci`/`igb_uio` | 最接近生产；需要 IOMMU（WSL 没有） |
| 物理机/VM 里的 veth + af_packet | 报告 af_packet 在裸机 veth 上工作正常，值得先在裸机 Linux 试 |
| 两台机器 + 直连线 | 最真实，也最贵 |

脚本已经按这个前提写好（`test_ids_ips_inline.sh`），换到上述环境直接跑即可；
它现在在 WSL 里"能起来、能跳过 A 组之外的部分"，但**不能作为 IPS 已就绪的证据**。

## 8. 后续

1. 文件扫描 stage（§5）：把五元组/方向带进 `scan_file_ctx`，对还原后的
   完整内容做一次匹配——这是把「跨段漏报」补掉的正确位置。
2. `$(HOME_NET)` 等变量与 `snort.conf`/`suricata.yaml` 的 `vars` 段解析。
3. 若规则集规模上到 5 万条：自动机目前按「每规则一个锚」构建，内存约
   `总锚长 × 36 B`；届时需要锚去重（相同 content 共享）与 `fast_pattern`
   选择最长锚。
