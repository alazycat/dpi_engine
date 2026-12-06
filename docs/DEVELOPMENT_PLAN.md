# DPI引擎后续开发规划

## 文档信息

| 项目 | 内容 |
|------|------|
| 版本 | 1.50 |
| 日期 | 2026-12-04 |
| 状态 | 阶段 1「主数据面打通」✅（1.3 节）；阶段 2「IPv6 全面支持」✅（1.4 节）；阶段 3「输出扩展」✅（1.5 节）；阶段 4「IP 分片重组」✅（1.6 节）；阶段 5「质量文档」✅（1.7 节）；阶段 6「Modbus/MQTT + 元数据基础设施修复」✅（1.8 节）；阶段 7「Redis/MySQL/PostgreSQL 断链修复」✅（1.9 节）；阶段 8「1.9 节遗留候选」✅（1.10 节）；阶段 9「共享解析层扩展与 FTP 文件传输检测」✅（1.11 节）；阶段 10「还原后检测流水线」✅（1.12 节）；阶段 11「L1 YARA 规则引擎」✅（1.13 节）；阶段 12「L2 递归解包」✅（1.14 节）；阶段 13「fuzz harness（解包/HTTP/L0 三目标）」✅（1.15 节）；阶段 14「L3 敏感数据检测（DLP）」✅（1.16 节）；阶段 15「L4 外置沙箱」✅（1.17 节）；阶段 16「零警告门禁修复」✅（1.18 节）；阶段 17「元数据可测化 + fuzz 全覆盖」✅（1.19 节）；阶段 18「pcap 离线回放 + 文件检测断链修复」✅（1.20 节）；阶段 19「魔数表 fuzz + 表一致性回归」✅（1.21 节）；阶段 20「性能基线脚本化」✅（1.22 节）；阶段 21「输出轮转与压缩」✅（1.23 节）；阶段 22「流审计」✅（1.24 节）；阶段 23「架构 smell 整改 + DLP 匹配引擎」✅（1.25 节）；阶段 24「DLP 形状类扫描器合并」✅（1.26 节）；阶段 25「smell W5 + JWT 预筛」✅（1.27 节）；阶段 26「TLS JA3/JA4 + 证书事实」✅（1.28 节）；阶段 27「TLS 证书链解析」✅（1.29 节）；阶段 28「输出后端可插拔（file/syslog）」✅（1.30 节）；阶段 29「Snort/Suricata 规则子集」✅（1.31 节）；阶段 30「IDS 规则跑在还原文件上（补跨段漏报）」✅（1.32 节）；阶段 31「IDS 规则集覆盖率测量 + 三个解析缺口」✅（1.33 节）；阶段 32「IDS 变量（$HOME_NET 等）」✅（1.34 节）；阶段 33「数据面流重组（P0）」✅（1.35 节）；阶段 34「HTTP 事务 + sticky buffer（P2 闭环）」✅（1.36 节）；阶段 35「P2 重测 + 点号写法/stat_code/urilen」✅（1.37 节）；阶段 36「P3a：bsize + 三个缓冲」✅（1.38 节）；阶段 37「P2b：应用层协议头 + DNS query + dotprefix」✅（1.39 节）；阶段 38「P2c：TLS 缓冲（SNI/证书）」✅（1.40 节）；阶段 39「P3c：PCRE 支持」✅（1.41 节）；阶段 40「应用层缓冲提供者接缝」✅（1.42–1.45 节）；阶段 41「二进制算子与证书缓冲」✅（1.46 节）；阶段 42「二进制锚/byte_jump/stream_size」✅（1.47 节）；阶段 43「零头：变量列表/threshold/HTTP 头缓冲」✅（1.48 节）；阶段 44「消息体」✅（1.49 节）；阶段 45「内存与规则容量」✅（1.50 节）；阶段 46「装载链条」✅（1.51 节）；阶段 47「能力面：规则热重载」✅（1.52 节）；阶段 48「流内匹配」✅（1.53/1.54 节）；阶段 49「告警富化」✅（1.55/1.56 节）；阶段 50「IPS 判决通道」✅（1.57 节）；阶段 51「IPS 内联转发」✅（1.58 节）；阶段 52「IPS reject」✅（1.59 节）；阶段 53「阻断后的流状态」✅（1.60 节）；阶段 54「IPS 干跑验证」✅（1.61 节）；阶段 55「双口验证脚本」✅（1.62 节）；阶段 56「WSL 真机验证 + 发现」✅（1.63 节） |

---

## 目录

1. [项目现状](#1-项目现状)
2. [开发项一：file_restore_main.c](#2-开发项一file_restore_mainc)
3. [开发项二：IPv6支持](#3-开发项二ipv6支持)
4. [开发项三：SMTP/FTP元数据提取](#4-开发项三smtpftp元数据提取)
5. [实现优先级与依赖关系](#5-实现优先级与依赖关系)
6. [测试计划](#6-测试计划)
7. [风险评估](#7-风险评估)

---

## 1. 项目现状

### 1.1 已完成功能

> **注记（2026-12-01，阶段 5）**：本表为早期自评快照，多项完成度虚高，
> 不反映当前实际。实际状态以 1.3–1.7 节阶段记录为准：表中「自定义协议
> 解析 100%」失实——Modbus/MQTT 仅有常量定义（`include/dpi_flow_types.h:64-65`），
> 无任何解析器实现；「元数据提取 100%」当时实际未接入数据面（见 1.3 节）。
> MySQL/PostgreSQL/Redis 元数据提取现已真实实现（`src/metadata/meta_*.c`）。

| 模块 | 完成度 | 说明 |
|------|--------|------|
| DPI引擎 | ✅ 100% | nDPI 5.0封装，协议检测 |
| 流表管理 | ✅ 100% | 哈希查找、超时处理 |
| 自定义协议解析 | ✅ 100% | MySQL、Redis、Modbus、MQTT、PostgreSQL |
| 元数据提取 | ✅ 100% | HTTP、TLS、DNS、SMTP、FTP全部完成 |
| 文件还原 | ✅ 100% | 核心逻辑完成，进程入口已实现 |
| IPC通信 | ✅ 100% | DPDK Ring实现 |
| IPv6支持 | ✅ 100% | 统一地址结构、解析、哈希函数已完成 |

### 1.2 待处理TODO

| 位置 | 说明 | 状态 |
|------|------|------|
| `src/ipc/ipc_msg.c:137` | 文件完整性验证（MD5/SHA256） | ✅ 已完成 |
| `src/file_restore/fr_file.c:367` | 同上 | ✅ 已完成 |

### 1.3 阶段 1「主数据面打通」完成记录（2026-12-01）

此前「完成度 100%」的自评与实际不符：收发链路、协议检测、元数据、
文件还原 IPC 均存在断点。阶段 1 按低风险顺序逐模块修复（每步带单测，
共 9 个提交，`f6eb5ac..3b481c1`，25/25 测试组通过）：

| 提交 | 内容 |
|------|------|
| `f6eb5ac` | dpdk_mbuf 解析加固：payload 长度按 claimed/captured 钳制、多段 mbuf 拒绝、VLAN 截断防护、flow_key 复用统一解析 |
| `829912f` | **关键修复**：nDPI 检测从未生效——`ndpi_detection_process_packet` 需要传入 L3 起始（IP 头）而非 L4 payload；`dpi_process_packet`/`flow_key_from_packet` 重写为复用统一解析（VLAN/IPv6/边界/下溢） |
| `9136699` | shard/IPC ring 按 worker_id 选择（原 `rte_lcore_id()` 直接下标在 lcore≥shards 时全量丢包）；file_detector 按 worker_id 发送 |
| `b7503fe` | IPC 生命周期重构：send 复制进池对象、recv 后归还（原实现入队栈地址/已 free 指针且从不归还）；池去掉 SP/SC 标志与 per-lcore cache，尺寸收敛（16×256 对象） |
| `cb0389f` | 删除 primary 内嵌 file_restore_loop（未初始化指针 + 与 Secondary 争抢消息）；启动校验 worker lcore 数 |
| `09d0ea8` | 元数据提取接入数据面（检测成功→挂接 handler→逐包喂增量→extract 成功后 LOG JSON；此前 handler 从未被调用）；`metadata_handlers_init` 先于流表创建 |
| `14c2ffa` | 流超时回调（中断传输 + 发 FLOW_EXPIRE，此前静默删除）；FILE_START 携带真实五元组（此前全零） |
| `b492609` | file_restore_main 切 multi-ring 消费全部 worker ring（此前只消费 ring 0）；移除无人消费的 FILE_COMPLETE 响应 |
| `3b481c1` | IPC 生命周期测试套件（往返/超时/轮转/6000 消息泄漏检测）；file_restore_main EAL 参数边界修复 |

验证：WSL 25/25 测试组（含 test_ipc_ring、ASan 复核）；`net_null0`
双进程冒烟（primary 4 worker 启动/RSS RETA/优雅退出；secondary attach
受 WSL 非 root hugepage 限制，IPC 层由测试套件覆盖）。

后续：阶段 3「输出与协议扩展」。

### 1.4 阶段 2「IPv6 全面支持」完成记录（2026-12-01）

范围经确认收敛为「解析层核心三缺口」（扩展头解析、分片识别+守卫、
单测补全），分片重组与输出侧增强（DNS 响应 IP、元数据日志五元组、
`dpi_mbuf_get_type` IPv6 细分）留待阶段 3。提交 `4f9953d`：

| 缺口 | 修复内容 |
|------|----------|
| 扩展头不解析 | `parse_ipv6` 遍历扩展头链（hop-by-hop/routing/fragment/AH/dest-opts），修正真实 L4 协议与传输头起始；此前 43/44/51/60 落 default 分支，端口缺失、payload 起点错 |
| 分片不识别 | fragment 头解析 13 位偏移 + M 标志，32 位 identification 存 `ip_id`（uint16_t→uint32_t）；atomic fragment（offset=0 且 M=0）不算分片；非首分片不再把残片数据当 L4 头解析（IPv4 对称修复），`dpi_process_packet` 非首片守卫自此对 IPv6 生效 |
| 单测不足 | test_dpdk_mbuf 新增 14 用例：HbH/Routing/多链/AH+TCP、分片首片/非首片/atomic、截断拒绝、链超限（>8）拒绝、ICMPv6、VLAN+IPv6、IPv4 非首片 |

防护与语义：扩展头截断或链超限拒绝整包（不越界读取）；`l3_len`
统一为含扩展头总长（与 IPv4 含 options 对齐）；TCP/ICMPv6/default
的 payload claimed 扣除扩展头长度。

验证：WSL 常规构建 25/25 测试组；ASan 复核 test_dpdk_mbuf 无越界
告警。存量问题（与本次无关，基线复跑确认）：ASan 下
`test_get_protocol_category_unknown` 段错误，系 nDPI 5.0
`ndpi_get_proto_category` 对未知协议 ID 越界访问。

已就绪无需改动（阶段 1 及更早完成）：统一地址结构与格式化、
flow_key/SipHash 哈希、nDPI 检测路径（v6 地址进 flow）、IPC 五元组
（内嵌完整 `struct flow_key`）、流方向检测。

### 1.5 阶段 3「输出扩展」完成记录（2026-12-01）

范围经确认收敛为「小项包 + 元数据 JSONL 输出通道」；分片重组、
Modbus/MQTT 扩展（需 nDPI 自定义检测器注册）、fr 完成状态结构化
输出留待阶段 4。4 个提交：

| 提交 | 内容 |
|------|------|
| `77e62ce` | DNS 响应 IP 提取（A/AAAA）：`meta_dns_extract` 此前未读 nDPI 已解析的 `protos.dns.rsp_addr[]`（上限 4，`response_ips[16]` 恒空）；to_json 输出 `response_ips` 数组，顺带修复拼接闭括号用错游标的缺陷；新增 6 用例 |
| `c8b8562` | 元数据日志行加五元组（`flow=[...]`，`flow_key_to_string` 支持 v6）；纯日志格式增强，由回归覆盖 |
| `a85a553` | `dpi_mbuf_get_type` 复用统一解析分类：IPv6 此前恒返 `IPv6/OTHER`（扩展头/VLAN/分片失真）；新增 3 用例（IPv6 TCP、HbH+TCP、ICMPv6） |
| `18170b8` | **元数据结构化输出通道**：新增 `metadata_output` 模块，每 worker 独立 JSONL 文件（`<dir>/metadata_w<id>_<时间戳>.jsonl`，数据面零锁、64KB 缓冲周期 flush）；`[metadata] output_dir` 配置（默认禁用）；清理 config 中从未被读取的死键（`output_type/output_path/batch_size/batch_timeout` 及附录模板的 `extract_*`）；新增测试组 10 用例（26/26 组） |

验证：WSL 26/26 测试组全绿；ASan 复核除存量 nDPI 问题外全绿。

阶段 4 遗留：分片重组（单独评审）、Modbus/MQTT 协议扩展、fr 完成
状态结构化输出（`fr_file_get_md5` API 已就绪未接）、元数据输出
文件轮转（当前按启动时间戳分文件，无大小轮转）。

### 1.6 阶段 4「IP 分片重组」完成记录（2026-12-01）

评审四项决策（D1 L3 统一重组 / D2 IPv4 修剪保留先到 + IPv6 RFC 5722
弃整任务 / D3 全旁路 + 完成后注入 / D4 默认启用 + 保守预算）后按
`docs/FRAGMENT_REASSEMBLY_DESIGN.md` 四步实现，5 个提交：

| 提交 | 内容 |
|------|------|
| `2a3839f` | 设计文档：威胁模型、四防（孤儿/洪水 max_pending/字节预算按收到字节/片数）、预算与接线点、测试计划 |
| `efac20c` | **步骤 1 IPv4 重组表**：`src/dpdk/dpdk_reasm.[ch]`（per-worker，键 `(family,protocol,frag_id,src,dst)` 40B；rte_hash add/lookup_key_data 存任务指针）；解析器补 `frag_offset`/`frag_more` 字段；12 用例 |
| `a3bdd22` | **步骤 2 IPv6**：提交流程泛化为 `reasm_submit_common`，v6 以 `discard_on_overlap=true` 复用（RFC 5722：任一重叠弃整任务，后续同键分片成孤儿）；完成判定复用 covered ≥ claimed_payload && seen_last；v6 键含 fragment 头 next_header；3 用例（重组/重叠弃任务/键隔离） |
| `15f2137` | **步骤 3 注入路径**：`DPI_E_DPI_FRAGMENT` 错误码；`flow_table_process_packet_ex`（分片旁路 → 完成后首片端口补全 key 建流 → `dpi_process_assembled` 喂 nDPI → 元数据缓冲变体 → 1 包/全长统计）；删除零调用者的 `dpi_process_raw_packet`；`dpi_main.c` 接 `[reasm]` 配置、worker 建表、文件检测用 assembled 出参、周期清理回收；旧签名薄包装零回归 |
| 本提交 | **步骤 4 文档回写**：本节、ARCHITECTURE.md 数据流、设计文档实现状态与更正 |

验证：WSL 全量 27/27 测试组绿（test_dpdk_reasm 15 用例、
test_dpi_flow 21 用例含分片 HTTP 注入端到端用例）。设计差异更正：
offset 回绕不靠显式检查弃任务，而是 `frag_len = min(captured,
claimed - off)` 钳位结构性防住（见设计文档 6 节更正）。

阶段 4 剩余遗留：Modbus/MQTT 协议扩展、fr 完成状态结构化输出、
元数据输出文件轮转。

### 1.7 阶段 5「质量文档」完成记录（2026-12-01）

范围经确认为「文档与代码实际全面对齐」：五份文档修正（ARCHITECTURE /
README / 本文档 / METADATA_EXTENSION_PLAN / CI_CD），零代码变更，
WSL 全量 27/27 测试组回归确认无影响。

| 文档 | 修正内容 |
|------|----------|
| ARCHITECTURE.md | §7.1 配置示例删除已废弃死键（`output_type/output_path/batch_size/batch_timeout`，阶段 3 已从 config 与代码中移除）、补 `[reasm]` 节、`rx_lcore` 改掩码格式；§11.2 测试清单重写为 27/27 真实组名（原「17/17」且含不存在的 test_metadata_extract/test_proto_parser）；§3 结构树补 metadata_output；§12 子节编号 10.1/10.2 → 12.1/12.2 |
| README.md | 配置示例同步对齐（删死键、补 `[reasm]`/`output_dir`/`rx_lcore`）；核心功能表补 IP 分片重组与 JSONL 输出；结构树补 dpdk_reasm/metadata_output |
| METADATA_EXTENSION_PLAN.md | §1 现状按代码实际校正：协议表补 MySQL/PostgreSQL/Redis（实质实现且有测试）、架构树改为 metadata_handler/metadata_output 真实结构、删除从未存在的 `metadata_extract.c` 与 `src/dpi/protocols/` 引用、注明 Modbus/MQTT 仅常量定义（`include/dpi_flow_types.h:64-65`）无解析器；§2 开发项一标已完成；本文档 1.1 节自评虚高处加注记 |
| CI_CD.md | 补漏记的 Documentation Build job（Doxyfile 缺失时自动跳过）；cppcheck 本地命令修正为 `-I include`（原 `-I src/include` 为旧路径）；故障排除中不存在的 `test_flow_manager` 改为 `meson test -C build test_dpi_flow -v` |

核对无误项：`.github` 三个 workflow（ci/codeql/pr-check）与 CI_CD.md
描述一致（除上述漏记外）；meson_options.txt、tests 目录结构、脚本清单
与 README 一致。

附带发现：`.claude/PROGRESS.md`（2026-05-31 遗留快照，git 跟踪中）严重
失实（「7/7 测试」、不存在的 proto_modbus/proto_mqtt 标为已实现 80%）、
处理方式待用户决定，本阶段未改动。

阶段 5 后遗留候选（承接阶段 4）：Modbus/MQTT 协议扩展、fr 完成状态
结构化输出（`fr_file_get_md5` API 已就绪未接）、元数据输出文件轮转。

### 1.8 阶段 6「Modbus/MQTT + 元数据基础设施修复」完成记录（2026-12-01）

遗留项处理，范围经确认（meta_state 修复为硬前置 + 精简字段集；
redis/mysql 断链仅记录另案）。5 个提交：

| 提交 | 内容 |
|------|------|
| `5ccb0bb` | **meta_state 恒 NULL（阶段 1 以来）**：dpi_flow_shard.c 流创建时调 `metadata_state_alloc(NULL)` 恒返回 NULL -> 增量协议（SMTP/FTP/SSH）的 process_packet 喂包条件从未成立，增量解析从未工作。改为检测挂接 handler 时按 state_size 分配（新增 flow_entry_attach_metadata 助手）；SSH banner 注入回归用例 |
| `efb0822` | meta_modbus：MBAP 增量状态机（7 字节定长头定帧、残帧跨包拼接、坏 protocol_id/越界 len 逐字节滑窗丢弃重同步）；精简字段（事务 ID/从站/功能码+名称/起始地址/数量 fc05/06 存写入值/方向/异常码+名称/计数）；8 用例 |
| `a4bd51d` | meta_mqtt：固定头 type/flags + 剩余长度 varint 状态机，CONNECT（client_id/username/协议版本/is_anonymous，含 will/password 按规范顺序跳过）/PUBLISH（topic/qos/计数）；超限帧（>512B）整帧丢弃。开发中发现并修正：CONNECT 变头 keepalive 未跳过导致 client_id 解析错位；剩余长度为 0 的帧（PINGREQ）缺立即完整性检查；10 用例 |
| `a111ad0` + `a31764e` | **flow key 方向归一化（端到端用例暴露的存量缺陷）**：key 无方向归一化 -> 反向响应包新建镜像流（nDPI c/s 颠倒、响应当请求喂）。新增 dpi_flow_key_normalize（地址字典序+端口平手）；init_src 方向判定改用真实包源（legacy 改 dpi_mbuf_parse 直调、分片路径改 rr 真实源）；meta_modbus 地址/数量仅请求帧解码、extract 等响应帧完成。新增双向同流与 Modbus 端到端注入用例 |

历史遗留判断更正：nDPI 5.0 原生 MODBUS(44)/MQTT(222) 且有
dissector（502/1883），**无需自定义检测器注册**（此前文档描述有误）。

新发现的历史断链（本阶段仅记录，另案处理）：meta_redis 分发死链
（handler 注册 PROTO_CUSTOM_REDIS=1002，数据面 protocol_id 来自
nDPI 检测永不为 1002；nDPI 5.0 无 REDIS 协议 ID；parse_command
无任何数据面调用者）；meta_mysql/meta_postgres extract 只读
host_server_name（nDPI 数据库 dissector 不填该字段）输出基本恒空。

验证：WSL 全量 **29/29** 测试组绿（27 + test_meta_modbus/
test_meta_mqtt 两组新增，test_dpi_flow 23 用例）；ASan 复核
dpi_flow/dpdk_mbuf/dpdk_reasm/meta_modbus/meta_mqtt 5 组无告警。

阶段 6 后遗留候选：fr 完成状态结构化输出（`fr_file_get_md5` API
已就绪未接）、元数据输出文件轮转、redis/mysql 元数据修复（新，
见上文断链记录）。

### 1.9 阶段 7「Redis/MySQL/PostgreSQL 元数据断链修复」完成记录（2026-12-01）

范围经确认（完整修复）。1.8 节记录的 redis/mysql/postgres 断链
至此全部关闭。3 个提交：

| 提交 | 内容 |
|------|------|
| `1e462e1` | meta_mysql 增量解析：3B 小端长度头定帧、残帧跨包缓冲（2048B）；服务器 greeting（server_version/connection_id）+ 客户端 COM_QUERY（query/命令字）；extract 状态驱动（无数据等待，banner 兜底）；test_meta_mysql 空壳用例改造为真解析断言 |
| `45bd86a` | meta_postgres 增量解析：type(1)+len(4 大端自含) 定帧，客户端 startup/SSLRequest 无 type 字节——按 pending[0] 是否可打印 ASCII 区分两类帧；startup 参数对（user/database/application_name）、'Q' 查询、'R' 认证码映射 PGSQL_AUTH_*（code 0 置 auth_success）、'K' pid/key、'S' ParameterStatus 版本、'E' 错误、'P' is_prepared；追加 4 真断言用例 |
| `cc7da29` | Redis 分发死链修复：redis_heuristic_match（端口 6379 + payload 首字节 RESP 类型字节 `* $ + - :`）前置于 nDPI 检测——nDPI 端口 guess 会把 6379 猜成无关协议（端到端用例暴露后调整顺序），legacy 与分片重组两路径接线；meta_redis_process_packet 双方向接入（栈临时对象解码后合并，规避底层解析器 memset 清历史）；test_meta_redis 追加 4 用例 + 端到端 wiring 用例（6379 RESP GET -> PROTO_CUSTOM_REDIS -> 命令解码） |

已知限制（文档注明）：Redis 跨包 RESP 消息不重组（单包完整帧才
解码）；MySQL/PostgreSQL 残帧缓冲超限（2048B）整帧丢弃；MySQL
认证交换、PostgreSQL 扩展查询协议（'P'/'B'/'D' 绑定行）不在
精简集。

验证：WSL 全量 **29/29** 测试组绿（test_dpi_flow 24 用例，含
HTTP/SSH/Modbus/Redis 4 个元数据端到端注入用例）；ASan 复核
dpi_flow/meta_redis/meta_mysql/meta_postgres 4 组无告警。

阶段 7 后遗留候选：fr 完成状态结构化输出、元数据输出文件轮转。

### 1.10 阶段 8「1.9 节遗留候选」完成记录（2026-12-01）

范围经确认（两项遗留候选全部关闭，形态与轮转策略经 AskUserQuestion
确认）。2 个提交：

| 提交 | 内容 |
|------|------|
| `aff5f30` | **fr 完成状态结构化输出**：新增 `fr_output` 模块（`src/file_restore/fr_output.{c,h}`），secondary 进程单线程 JSONL（`<dir>/file_restore_<时间戳>.jsonl`，64KB 缓冲周期 flush）；终态事件含 file_id/flow_id/路径（JSON 转义，filename 来自网络不可信）/size/integrity_ok，成功事件经 `fr_file_get_md5`/`fr_file_get_sha256`（API 就绪以来首次接入）携带 MD5/SHA256 hex，失败事件按 reason（end/timeout/flow_expire）记录且省略摘要；fr_main.c 三处事件接线（handle_file_end/check_timeouts/handle_flow_expire）+ init/cleanup 生命周期；新配置 `[file_restore] structured_output_dir`（默认空=禁用，与 metadata output_dir 风格一致）；新增测试组 test_fr_output 7 用例 |
| `c84da62` | **元数据 JSONL 按大小轮转**：通道跟踪已写字节，write 前超阈值先轮转再写（单条超大记录整行落新文件不拆分）；新文件名 `<base>.r<seq>.jsonl`（seq 从 1 起）避免秒级时间戳碰撞，旧文件保留原名与内容；轮转 fopen 失败通道禁用（与写失败处理一致）；轮转在 worker 线程内完成，保持数据面零锁约束；`metadata_output_init` 签名加 rotate_bytes 参数（0=禁用保持现行为），dpi_main.c 读新配置 `[metadata] output_rotate_mb`（默认 0）换算传入；test_metadata_output 追加 3 用例（阈值两级轮转+旧文件内容保留 / rotate=0 行为不变 / 超大单条落新文件）；顺带修正 -Wrestrict 误报（snprintf 目标/源同聚合对象，栈副本隔离） |

验证：WSL 全量 **30/30** 测试组绿（29 + test_fr_output 新组，
test_metadata_output 13 用例）；ASan 复核 test_fr_output/
test_metadata_output 无告警。

1.9 节遗留候选至此全部关闭，无新增遗留。

### 1.11 阶段 9「共享解析层扩展与 FTP 文件传输检测」完成记录（2026-12-02）

用户临时插入任务系列（每步带测试），横跨 parser/filexfer 两层，
12 个提交。背景：`src/parser/` 为 2026-12-01 重构建立的共享裸字节
解析层（此前仅 http_parser 一个模块、无独立测试）。

| 提交 | 内容 |
|------|------|
| `4220ff3` | **头文件结构体数组尺寸宏化**：dpi_const.h 新增通用宏（DPI_MAX_HTTP_FILENAME_LEN/FILEPATH_LEN/DIR_PATH_LEN/POOL_NAME_LEN/ERROR_MSG_LEN）；metadata_types.h 新增按协议分组 DPI_META_* 宏节（38 个，含跨 MySQL/PG 的 DPI_META_SQL_* 共享组）；73 处字段替换；保留字面量（v6[16] RFC 8200、md5/sha256 算法内部、ipc reserved[] padding）注明原因；值不变零 ABI 变化。遗留决策：content_type（IPC/xfer 64 vs 通用 128）与 filename（512 vs 256）值不一致保持原状，统一需同步检查解析器截断与 IPC wire 大小 |
| `c5d15a1` | **test_parser 独立测试组**（17 用例）覆盖 http_parser 全行为；暴露并修复 unquoted filename 截断缺陷——先空格后分号导致 `filename=report.pdf; size=1` 吞分号，改 `;` 优先（RFC 6266）；确认超长头行先被内部 line[512] 钳制，测试按防御性截断语义断言 |
| `d889252` | **parser 扩展三项**：`parse_http_request`（请求行 method/URI，URI 强制 `/`/`*` 开头防版本号误当 URI；与响应共享抽取的 parse_header_lines helper 消除 60 行重复）；multipart boundary 提取（is_multipart/boundary 字段进请求与响应两结构，大小写不敏感 quoted/裸值）；`decode_http_chunked` 纯函数（chunk 扩展/裸 LF/trailers 全消耗；out=NULL 测量模式；无部分状态：EAGAIN/EOVERFLOW/EINVAL 失败清零出参）；`find_http_body` 空 body（offset==len）不再误拒；新宏 METHOD_LEN(8)/BOUNDARY_LEN(70)；test_parser 35 用例 |
| `9e95eec` | **multipart 文件 part 提取**：`find_multipart_file_part`（首个含 filename 的 part：name/filename/content_type/body_offset/body_len）；抽取 extract_header_param 共享 helper；修复隐蔽截断缺陷——parse_part_headers 收 `[ptr, hdr_end)` 而 hdr_end 指 `\r\n\r\n` 首 \r，最后一行头行尾 \n 被排除致 memchr 失败**静默丢行**，改为传完整范围+空行 break（continue 会把 body 当头解析）；test_parser 42 用例 |
| `6bc8d20` | **HTTP 上传检测闭环**：接口加 boundary 字段+可选 set_mode 指针（parse 后 detector 回调定 pipeline 模式 CHUNKED/UPLOAD）；is_file_response_start 加 `"POST "`；parse 分支走 parse_http_request+multipart；process_data 上传分支=part body 直传+delimiter 扫描（跨界命中先于包内、tail 缓存 delimiter-1 字节处理跨包拆半、任何下一 delimiter=COMPLETE 单文件模型）；detector UPLOAD 跳过白名单直接建 transfer、首包即 COMPLETE 正确收尾（chunked 顺带修复既有缺口）；find_multipart_file_part 流式语义（截断输入 body_len=剩余全部）；已知限制：文件 part 头必须在 POST 起始包 |
| `a08e7c3` | **FTP 文件传输检测**：FTP 控制流/数据流分离在不同 TCP 连接——新增 `src/parser/ftp_parser.{c,h}`（RETR/STOR/PORT/227/150 行级纯函数）+ `src/filexfer/ftp_file_handler.{c,h}` 双 handler 经**端口映射表**（32 项，TTL 60s）跨流关联：ftp_control_file_handler（FTP_CONTROL）observe 每包嗅探 PORT/227→RETR/STOR 绑定文件名+方向入表→150 补 size；ftp_data_file_handler（FTP_DATA）数据流首包查表建 transfer（纯文件字节走直传分支，完成=150 size 达量/流结束兜底）；接口 is_start/parse 加 flow 首参、新增可选 observe_packet；已知限制：控制连接串行传输假设、FTP_DATA 识别依赖 nDPI |
| `47b0465`/`897a73d` | 测试修正：数据端口换算笔误（19*256+139=5003）；size 用例手写长度超实际串长被 ASan 抓越界读——改 strlen 传长 |
| `3510b06` | **ftp_parser 边界加固**：修 3 处边界缺陷——command 第 5 字符不再写死空格（`"RETR\r\n"` 无参命令漏判）；227/150 NULL 参数误返 ENOENT 改 EINVAL；新增第 4 字符非数字检查防 `"2277"`/`"1500"` 前缀误判；test_ftp_parser 11→23 用例 |
| `7c0bb09` | **chunked 解码统一**：http_file_handler 内嵌约 150 行状态机整体迁移至 parser 层（`http_chunked_decoder_t` + init/feed 增量 API，emit 回调透传失败码，complete 出参），CHUNKED 分支改调 feed 行为零变化，`http_parse_chunk_size` 随迁导出（测试引用零改动链接切换）；`decode_http_chunked` 纯函数保留；**修复迁移暴露的存量缺陷**（内嵌实现同样存在、既有测试未覆盖）：partial 缓冲完成 size 行解析后 `ptr = data + available`（复制字节数）——size 行仅消耗新数据的部分字节，行后紧随 payload 被吞，改为 `data + (line_len - 旧缓冲长度)`；test_parser 新增 decoder 组 6 用例（44→50） |
| `71e25d2` | **上传多文件 part**：串行多 transfer 模型，每文件独立还原流+独立 MD5。接口加 `FILE_PROCESS_FILE_SWITCH` + 可选 `next_file_info()` 回调；handler 上传管线重构为 DATA/HEADERS/FIELD 三相流状态机——delimiter 后增量解析 part 头（filename=→换文件、纯表单字段丢 body、仅 `--boundary` 终界 COMPLETE），换文件时未消耗流存 per-state backlog（detector 以 data==NULL 触发 flush）；修复两个存量缺陷：空行检测比较整个 hdr_buf 累积长度而非当前行（多行头区永不触发空行，旧单文件路径未覆盖未暴露）、delimiter 行尾 CRLF（RFC 2046 padding）未跳过致头区首空行误判（含跨包拆分）；detector 经 `detector_run_upload_pipeline` 驱动：SWITCH→FILE_END 收旧→handler state 所有权转移至新 transfer（跳过 set_mode，其 memset 会毁 backlog/phase）→FILE_START 开新→flush；顺带解除"文件 part 头必须在起始包"限制（仅首 part 保留）；parser 导出 `http_header_param` 供 filename 提取；test_http_file_handler 24→27、test_file_detector 新增双文件端到端（2 start/2 complete/failed=0） |
| `9ab0635` | **FTP 端口映射表按连接分片**：条目挂控制连接客户端 IP（struct dpi_ip_addr，v4/v6）+ has_cmd 标志——PORT/227 立即入占位条目、RETR/STOR 绑本连接最新未绑占位（刷新时间戳供 150 选最新）、150 补本连接最新已绑条目、数据流查表要求端口任侧匹配 **且** src_ip==归属 IP。消除三处串扰：static pending_port 进程级单槽被并发连接错绑（A 的 RETR 绑走 B 刚宣告的端口）、查表仅按端口（第三方流量误命中）、150 补全表最新条目；顺带删除旧 find 的死代码分支（同端口双侧匹配 continue）；残留歧义（注记）：同客户端地址并发复用同一数据端口；PORT/227 包未观测到则命令无法关联（同旧版）；test_ftp_file_handler 4→7（双控制连接交错不串扰/150 仅归属本连接/同端口不同客户端按地址消歧）；测试要点：端口映射表进程级全局，用例间用不同 owner IP 隔离残留条目 |

验证：WSL 全量 **33/33** 测试组绿（30 + test_parser/test_ftp_parser/
test_ftp_file_handler 三组新增）；ASan 复核 parser/ftp/detector/
http/file_handler 全部受影响组无告警（其中一次 ASan 抓到测试
手写长度越界的真实缺陷）。多文件提交（`71e25d2`）后复验：
33/33 绿 + ASan 受影响组绿（ASan 既有失败 test_dpi_engine/
test_get_protocol_category_unknown 段错误为 nDPI 越界 category
查询的存量问题，经 stash 对照确认与 filexfer 改动无关）。
分片提交（`9ab0635`）后复验：33/33 绿 + ASan 32/33（唯一失败
同上存量项）。

1.9 节系列遗留候选至此全部关闭（chunked 下载、上传多文件、
映射表分片），无新增遗留。

### 1.12 阶段 10「还原后检测流水线（file_scan）」完成记录（2026-12-03）

按 docs/FILE_SCAN_PIPELINE_DESIGN.md 实现（设计决策 D1 独立检测进程、
D2 JSONL tail 分发、D3 首版 L0 轻量层），§11 顺序 5 步推进（每步带测试）：

| 提交 | 内容 |
|------|------|
| `b77ff4a` | **① fr_output content_type 字段**：fr_file_get_content_type() + fr_output_file_event 增参，JSONL 追加 `,"content_type":"..."`（转义同 path）；fr_main 三处调用点传入（失败事件也携带，供扫描侧溯源半截文件）；test_fr_output 8/8 |
| `3764445` | **② scan_tail**：JSONL tail 状态机（src/scan/scan_tail.{c,h}）——完整行消费/半行容忍、offset 断点（tmp+rename 原子写）、文件名字典序轮转（仅 EOF 后切换同轮继续）、背压不轮转、外部截断重对齐、空目录空转；test_scan_tail 13/13 |
| `043d587` | **③ scan_repute + scan_l0**：TI 名单装载（混排 md5/sha256 行按长度分流两表、黑优先、SIGHUP 热重载、上限截断）；L0 三检查——magic 三方比对（实际类型 vs content_type vs 扩展名）、Shannon 熵头中尾分段采样（ARCHIVE/VIDEO/AUDIO 豁免）、哈希信誉聚合（blacklist→malicious、whitelist 不短路仅消音）；scan.h 统一 scan_file_ctx/scan_file_result（L1–L4 stage 预留）；test_scan_repute/test_scan_l0 19 用例 |
| `8d2627a` | **④ scan_output + file_scan_main 组装**：结果 JSONL 写入（设计 §4.4 schema：event=scan 全上下文/scan_error/scan_timeout，大小轮转 .r\<seq\> 后缀同 metadata 先例，写失败 warn-once 降级不停摆）；独立进程入口 src/apps/file_scan_main.c（**非 DPDK**，不调 rte_eal_init）：[file_scan] 配置节加载（enabled 无 input_dir → fail-fast 退出码 1）、realpath 双向信任前缀校验（[file_restore] output_dir）、有界 FIFO 满队停读 tail 背压、信号 SIGQUIT/USR1(stats)/SIGHUP(TI reload)、tail 行解析仅消费 event=complete（failed 跳过计数、解析失败计 parse_errors）；test_scan_output 10/10；config/dpi_engine.conf 追加 [file_scan] 节 |
| 本次提交 | **⑤ 集成测试 + 文档回写**：tests/integration/test_file_scan.sh 端到端——造还原 JSONL（complete×3 + failed×1）与三类样本（良性低熵/伪装 PNG→zip/黑名单高熵）→ 运行 file_scan_main → 断言 verdict/reasons/ti_label/magic_type/join 键/failed 跳过/state 文件，13 项检查全过；设计文档状态行更新；本条目回写 |

验证：WSL 普通构建 37/37 测试组绿；ASan 36/37（唯一失败
test_get_protocol_category_unknown 为 nDPI 存量问题）；集成测试
13/13。全程零编译警告。

后续增强（同日）：

| 提交 | 内容 |
|------|------|
| `45f317a` | scan_tail/scan_output 测试扩充 13→24、10→18；修复 scan_tail_poll(NULL) 先解引用后判空的段错误；轮转切换由"直接跳最新文件"改为 find_next 顺序走中间文件（对齐设计 §4.2 不丢事件语义） |
| `04c2635` | scan_timeout_ms 预算真实执行：scan_l0 在 magic 读取后与熵每 64KB 块后检查时钟，超限返回 -DPI_ETIMEOUT；scan_output_timeout_event 携带已识别 magic_type；main 计入 scan_timeouts 统计 |
| `4d7a585` | scan_l0 边界测试 12→24（symlink O_NOFOLLOW/EACCES/目录 read EISDIR/sha256 命中/黑优先/分段熵解析级精确断言 H({2/3,1/3})=0.918296/采样配置兜底等） |
| 本次提交 | 设计 §4.3 模块补齐：scan_queue.{c,h} 从 file_scan_main 抽出为独立有界 FIFO（环形数组，push 满返回 false 即背压信号）；scan.h 落地 stage 注册 API（scan_stage_register/run_all/count/reset，scan_stage.c 实现，scan_l0_run 签名兼容 scan_stage_fn），main 改经注册表驱动 stage 链；output_stats 增加结果通道健康（enabled/DEGRADED）与当前文件路径；新增 test_scan_queue（8 用例：FIFO/背压/环形回绕/NULL 安全）与 test_scan_stage（8 用例：注册校验/满表/顺序聚合/短路错误/空表/l0 签名兼容） |

### 1.13 阶段 11「L1 YARA 规则引擎」完成记录（2026-12-03）

接入 libyara 4.5（`yara_dep` 硬依赖，pkg-config 名 `yara`；构建环境需
`apt install libyara-dev`），检测链升级为 L0 → L1 两级 stage：

- **scan_yara.{c,h}**（src/scan/）：启动时编译 `<yara_rules_dir>` 下全部
  *.yar（每文件独立 namespace，scandir 字典序装载）为单一 YR_RULES；
  fail-closed——任一编译错误使整次装载失败（reload 场景保留旧规则集，
  与 TI 名单热重载同策略）。命中规则记 `yara:<rule>` reason、首个规则
  名入 ti_label、verdict 升级 MALICIOUS；scan_timeout_ms 预算经
  `scan_yara_set_timeout` 以整秒粒度传给 libyara 自带超时，超限返回
  -DPI_ETIMEOUT（与 L0 同语义，部分结果保留）。SIGHUP 同时热重载 TI
  与 YARA 规则。
- **main 接线**：`yara_rules_dir` 未配置 → stage 不注册（纯 L0 运行）；
  装载失败 → warn + 不注册；statistics 增加 `YARA rules` 行。
- **关键 API 事实**（4.5 实测）：`YR_CALLBACK_FUNC` 为 4 参数，
  匹配规则经 `message_data` 传入；编译器回调 `error_level` 取值
  （1=error/2=warning）不在公开头文件，错误计数须用
  `yr_compiler_add_file` 返回值（编译器回调仅作日志）；有编译错误时
  调 `yr_compiler_get_rules` 会触发内部断言。
- **测试**：test_scan_yara 10 用例（未配置空闲/目录不存在/编译错误
  fail-closed/PNG 签名+无条件双命中/非命中文件/空规则目录不污染既有
  结果/热重载失败保旧集/热重载增量加载/缺文件报错/参数校验）。

验证：WSL 普通构建 40/40 测试组绿 + 零警告；ASan 39/40（唯一失败
test_get_protocol_category_unknown 为 nDPI 存量问题）；集成测试
13/13。

---

### 1.14 阶段 12「L2 递归解包」完成记录（2026-12-04）

设计：`docs/FILE_SCAN_L2_UNPACK_DESIGN.md`（评审版 + 3 处实现期事实修正）。
按 §11 四步推进，每步带测试：

| 提交 | 内容 |
|------|------|
| `9aad2fb` | **① 上下文/结果字段 + stage 骨架**：`scan_file_ctx` 增 `depth/sub_id/parent_file_id/parent_entry/budget`，`scan_file_result` 增 `magic_type_id`（`magic_name` 是显示字符串、无反向查表，L2 无法据此分派格式——评审遗漏，设计 §4.2 已补），`scan_submit_fn` 作为回注抽象（L2 不依赖 `scan_queue`）；`scan_unpack.{c,h}` 骨架含配置钳制、临时区生命周期、静默 `run`、`release`/`cleanup`、统计；`file_scan_main` 排空循环单点 `release` + 退出 `cleanup`（在 `scan_queue_destroy` 之前）。本步无 libarchive 符号，不引入构建依赖 |
| `41c8c45` | **既有 CRITICAL 缺陷修复（step ② 测试暴露）**：`dpi_md5_final()` 把四个 state 字交叉写入 digest（`md5("")` 出 `d48fe9ec…`），`dpi_sha256_final()` 把字节计数当位长用（非空输入全错）。二者是全项目唯一摘要实现——还原 JSONL 的 md5/sha256、TI 信誉查表、子文件摘要全部受影响。`test_utils.c` 此前**没有任何摘要测试**，故补 RFC 1321 A.5 / FIPS 180-2 向量 + 逐字节流式一致性用例；顺带标 SipHash 尾 switch 的故意 fallthrough |
| `2abbc82` | **② 单层解包**：libarchive 硬依赖（`scan_deps`，不污染 DPDK 入口）；格式分派用 L0 的 `magic_type_id`（不重复读盘）；**raw 防呆**（归档格式永不注册 `format_raw`，损坏 zip 不会自拷贝；raw 仅 gz/bz2/xz 且需 `archive_filter_code != NONE`）；平面命名 `e%05u_<sanitized>` + `O_CREAT\|O_EXCL` 使 zip slip 结构性不可能，仅创建 `AE_IFREG`；流式 md5/sha256 让归档内样本可查 TI；五重上界（条目字节/膨胀比（按 `archive_filter_bytes` 增量实测，不信声明值）/条目数/字节/截止时间）；**预算注册表 + refcount**（评审版排在 ③，实现时提前：产出子文件即有消费者）；`[file_scan]` 8 个 `unpack_*` 键 + 统计行 |
| `88c24d4` | **③ 递归 + 共享预算 + 启动 sweep**：解除 `depth > 0` 早退，子 ctx 走 `budget` 快路径共享条目/字节/截止预算（嵌套炸弹无法按深度放大配额）；启动清理上次崩溃遗留的 `<temp_dir>/*`（此前仅按 root_file_id 复用目录时才清） |
| 本次提交 | **④ 输出与集成**：`scan_output` 在 `sub_id != 0` 时追加 `sub_id/depth/parent_file_id/parent_entry`（顶层 schema 逐字节不变）；子文件 `sub_id` 从 1 起（0 保留给顶层，与设计 §4.5 对齐）；`test_file_scan.sh` 扩到 22 项——真 zip 内含黑名单 PE → 断言子事件坐标、子事件 `malicious`+`ti_label`、父事件仍 `clean`（D3 回归）、临时区随 shutdown 清空 |

验证：WSL 普通构建 41/41 测试组、零警告；ASan 下
`test_scan_unpack` 23、`test_scan_output` 21、`test_scan_l0` 24、
`test_utils` 20、`fr_file`/`fr_output` 全绿；集成测试 22/22。

后续候选（承接设计 §12）：L3 DLP（吃 L2 产物）、L4 沙箱（用子文件
sha256 去重）、解包器 fuzz harness。

---

### 1.15 阶段 13「解包器 fuzz harness」完成记录（2026-12-04）

目标：给「直接吃不可信字节」的解包路径（`src/scan/scan_unpack.c`）
建立可持续的崩溃挖掘能力。环境限制：WSL 无 `clang`、无 `afl-fuzz`，
故走**自研 fork+mutation driver + ASan/UBSan/LSan** 路线，同时为每个
目标保留 `LLVMFuzzerTestOneInput` 入口，装了 clang 的机器可直接切
覆盖率引导（docs/FUZZING.md §8）。

| 内容 | 说明 |
|------|------|
| `tests/fuzz/fuzz_driver.{c,h}` | 语料装载（目录或内置）、变异（位翻/改字节/插入/删除/拼接/截断/清零）、**批处理 fork**（默认 16 输入/子进程，`MAP_SHARED` 槽位发布当前下标用于崩溃归因）、per-input `setitimer` 看门狗、finding 落地为可复现输入。子进程用 `exit()` 而非 `_exit()` 以便 LSan 每批检查泄漏 |
| `tests/fuzz/fuzz_scan_unpack.c` | L2 解包目标：`magic_type_id` 留 0 以覆盖头部探测兜底；sink 内再次调用 `scan_unpack_run` 覆盖递归；配置收紧（深度 2 / 条目 8 / 字节 1MB / 单条目 128KB / 膨胀比 32 / 200ms）；内置语料用 libarchive 写 API 在内存生成真实 zip、嵌套 zip、tar（含 symlink+dir）、gzip + 截断/残缺两个畸形样本，仓库零二进制 fixture |
| `tests/fuzz/meson.build` + `enable_fuzz` | `-Denable_fuzz=true` 构建；`scripts/run_fuzz.sh` 一键 configure（`-Db_sanitize=address,undefined`）+ 构建 + 运行 |
| `docs/FUZZING.md` | 为何自研、快速开始、自检命令、driver 设计要点、覆盖清单、已跑结果、新目标接入模板、libFuzzer 切换方法 |
| `-V` 自检 + `FUZZ_REPORT_STATS` | `-V` 逐语料未变异跑一遍；`FUZZ_REPORT_STATS=1` 打印 `scan_unpack` 统计，用来证明输入真的走到了解包路径（嵌套 zip 语料显示 `identified=2 / children=4`）；`-t 1` 负向对照可复现「看门狗 + finding 落地」链路 |

结果：20 000 输入（ASan+UBSan+LSan）0 crash / 0 timeout / 0 failure，
~487 exec/s；批处理把吞吐从逐输入 fork 的 ~95 exec/s 提到 ~485 exec/s。
开发期 harness 自身被 ASan 抓到 2 个缺陷（内置语料数组越界写、变异器
base/len 取不同下标导致堆越界读），均已修复。

同日扩展（目标从 1 个增到 3 个）：

| 目标 | 调用面 | 结果 |
|------|--------|------|
| `fuzz_scan_unpack` | L2 解包（含递归、命名/配额/sweep、refcount） | 20 000 输入 0 发现，~487 exec/s |
| `fuzz_http_parser` | `parse_http_response/request`、`http_header_param`、`decode_http_chunked`、`http_parse_chunk_size`、`http_chunked_decoder_feed`（流式切片）、`find_multipart_file_part` | 20 000 输入 0 发现，~2 400 exec/s |
| `fuzz_scan_l0` | 魔数/扩展名/声明类型三方比对、分段熵、md5 信誉查表 | 20 000 输入 0 发现，~1 660 exec/s |

每个目标带 `FUZZ_REPORT_STATS=1 -V` 自检：`http_parser` 输出
`status=200 body_off=135`（响应头生效）、`batch_decoded=11 streamed=11`
（chunked 两条解码路径生效）、`req_off=127 chunked=1 multipart=1
part_file=1`（请求+multipart 生效）；`scan_l0` 输出
`verdict/reasons/magic/entropy` 四元组。`scripts/run_fuzz.sh` 支持
`TARGET=all` 三目标连跑。

**未接入 `meta_*`**：元数据处理器依赖 DPDK 内存池
（`metadata_handler.c` 的 `rte_mempool_create`），fuzz 进程需先
`rte_eal_init`（hugepage/root）或给 handler 加可注入的状态分配器，
成本高于当前收益——已记入 docs/FUZZING.md §5.1 作为候选。

诚实边界：无覆盖率反馈的变异效率远低于 libFuzzer，**只能证明「没崩」**，
不能替代覆盖率统计。

---

### 1.16 阶段 14「L3 敏感数据检测（DLP）」完成记录（2026-12-04）

设计：`docs/FILE_SCAN_L3_DLP_DESIGN.md`（与首版实现同批落地）。检测链
升为 `l0 → l1 → l2 → l3`，L2 解出的归档成员自动获得 DLP 结论。

| 内容 | 说明 |
|------|------|
| `src/scan/scan_dlp.{c,h}` | 9 条**手写**扫描器（不用 POSIX regex：目标形状有界、无回溯风险，见设计 D1）：email、cn_id、phone_cn、card、aws_key、gcp_key、jwt、private_key、password；外加自定义关键词表（每行一个，ASCII 大小写不敏感） |
| 误报控制 | 能校验的一律校验（设计 D2）：身份证 **GB 11643 mod-11-2** 校验位 + 出生日期合法、银行卡 **Luhn**、手机号 `1[3-9]` 前缀 + 两侧非数字边界、email 要求域名含点且 TLD≥2 位字母；每个匹配都要求与同类字符断开 |
| 内容门 | 先按 L0 的 `magic_type_id` 短路二进制类别（ARCHIVE/IMAGE/VIDEO/AUDIO/EXECUTABLE），再要求「可打印 ≥95% 且首 4KB 无 NUL」（设计 D3） |
| 结果表达 | 每规则最多一条 reason（`dlp:<rule>`，关键词为 `dlp:kw:<term>`），命中总数进新字段 `dlp_hits`；**匹配值不落日志**（设计 D5，避免检测日志成为新的泄露源） |
| 预算 | `dlp_max_bytes`（默认 4MB）读入上限、`dlp_max_hits`（默认 64）计数上限、复用 `scan_timeout_ms` 每分钟检查时钟；单遍线性扫描、无分配（除读缓冲与关键词表） |
| 接线 | `scan_file_result` 增 `dlp_hits`；`scan_output` 在非 0 时追加 `,"dlp_hits":N`（其余字段不变）；`file_scan_main` 读 6 个 `dlp_*` 键、注册 `l3`、统计增两行、退出清理；`config/dpi_engine.conf` 加注释块 |
| 测试 | 新增 `test_scan_dlp`（24 例）：9 条规则的**正命中 + 近邻不命中**（身份证改动校验位/月份 13、卡号 Luhn 失败、手机号嵌长数字、AKIA 长度不足、GCP 只出现一个标记、PEM 截断、口令过短、JWT 两段）、规则开关、关键词大小写、二进制/NUL 跳过、magic 短路、命中与读入上限、`dlp_flag` 关闭、malicious 不被降级；`test_scan_output` 覆盖 `dlp_hits` 字段出现/不出现 |
| 集成 | `test_file_scan.sh` 13→**32 项**：新增明文 `secrets.txt`（AWS key + 邮箱）与含同文件的 `leak.zip`，断言父事件（归档=clean）与子事件（`dlp:aws_key`/`dlp:email`/`dlp_hits`/suspicious）——即 L2→L3 链路 |
| Fuzz | 新增 `tests/fuzz/fuzz_scan_dlp.c`（第 4 个目标）：末字节选 magic type，覆盖二进制短路、文本门、扫描器边界与校验算法拒绝；20 000 输入 0 发现，~1 540 exec/s |

顺带修复：`tests/unit/test_scan_yara.c` 的 `snprintf(cmd, 512, ...)` 在
两个 256 字节路径下可能截断（`-Wformat-truncation`，此前仅在增量构建
被掩盖）；`scan_dlp` 单元测试自身也被 ASan 抓到一处「未终止字符串
交给 `strlen`」的栈越界读，已修。

验证：WSL 普通构建 **42/42** 测试组、零警告；ASan 下 `test_scan_dlp`
24/24、`test_scan_output` 21/21、`test_scan_unpack` 23/23 全绿；集成
测试 32/32。

---

### 1.17 阶段 15「L4 外置沙箱」完成记录（2026-12-04）

设计：`docs/FILE_SCAN_L4_SANDBOX_DESIGN.md`。检测链补齐最后一层，且
**是异步的**：提交/轮询在独立线程，结果以 `event=verdict` 延迟回灌。

| 内容 | 说明 |
|------|------|
| `src/scan/scan_sandbox.{c,h}` | libcurl（新增硬依赖 `curl_dep`）提交 `POST /submit`（multipart：`file`+`sha256`+`size`，可配 `X-Api-Key`）→ 拿 `correlation_id` → 轮询 `GET /result/<id>`（202/404 视为排队中）→ 结果入队 |
| 线程模型 | 1 worker + 两个有界队列（提交 256、结果 256）+ mutex/cond；主线程只入队、poll 结果并写事件，`scan_output` 保持单线程语义；队列满**丢弃不阻塞**，本地检测永不因沙箱停顿 |
| 去重 | sha256 去重表（FNV-1a open addressing，容量取 2 的幂，TTL 1h）：at-least-once 重扫与多层投递只提交一次；无 sha256 的样本跳过并计数 |
| 失败语义 | 每次 HTTP 操作重试 `sandbox_retries`(2)；仍失败 → `event=sandbox_unreachable`；整任务超 `sandbox_verdict_timeout_ms`(60s) → `event=sandbox_timeout`；进程退出 join worker，在途任务计 `inflight_dropped` |
| 不改变父 verdict | 提交本身不写 reason、不改 verdict（设计 D8），避免「因为提交了所以可疑」的假信号；结论只由延迟 `event=verdict` 携带 |
| 接线 | 未配置 `sandbox_url` 时 stage 不注册（行为与之前完全一致）；`scan_output` 增 `scan_output_verdict_event` / `scan_output_sandbox_error_event`；主循环每轮 drain 结果；统计增两行；退出时先 join worker 再关输出 |
| 测试 | `test_scan_sandbox`（8 例，无网络）：未配置 idle、NULL 安全、sha256 去重（三次入队一次提交 + `cache_hits=2`）、无 hash 跳过、队列满丢弃、不可达产生 `unreachable` 结果且调用方 verdict 不变、cleanup 能在有在途任务时 join、幂等 |
| 集成 | `test_file_scan_sandbox.sh`（8 项）：python3 假沙箱（先 202 后 `{"verdict":"malicious","label":"fake_emotet"}`）→ 断言 `event=verdict` 的 `sandbox`/`verdict`/`label`/`sha256`/`reason`、父 `event=scan` 仍为 `clean` 未被回填、无 `sandbox_unreachable` |

验证：WSL 普通构建 **43/43** 测试组；ASan 下 `test_scan_sandbox` 8/8；
沙箱集成 8/8。

**顺带发现（需单独立项）**：一次 `ninja -t clean` 后全量重编暴露 **~19 条
既有警告**（此前「零警告」是增量構建的结论，并不成立）。其中两条不是
风格问题：`src/ipc/ipc_ring.c:158/228/294` 的 `-Wdangling-pointer`
（取复合字面量地址）、`src/dpi/dpi_flow_shard.c:54-55` 的
`-Waddress-of-packed-member`（潜在非对齐访问）。其余为未使用变量 /
`strncpy` 截断 / `snprintf` 截断。建议作为「零警告门禁修复」单独一轮。

---

### 1.18 阶段 16「零警告门禁修复」完成记录（2026-12-04）

起因：L4 引入 libcurl 依赖触发一次全量重编，暴露 **~19 条既有警告**——
此前各阶段「零警告」的结论只在增量构建下成立。本轮目标是让门禁可机检：
`-Werror` 默认开启，三种构建配置（release / ASan / fuzz）全部零警告。

| 类别 | 位置 | 处理 |
|------|------|------|
| **真实缺陷：复合字面量悬垂指针** | `src/ipc/ipc_ring.c:150,245` | 块作用域复合字面量 `config = &(ipc_ring_config_t){...}` 的生命周期在 `if` 块结束处终止，后续 `config->...` 是 UB（GCC `-Wdanging-pointer`）。改为文件作用域 `static const k_default_ipc_config` |
| **真实缺陷：packed 成员取址** | `src/dpi/dpi_flow_shard.c:54-55` | `struct dpi_ip_addr` 是 packed，`v6[]` 只有字节对齐，转 `uint32_t*` 是非对齐访问。改为 `memcpy` 到对齐的局部数组后异或（数值不变） |
| **真实缺陷：`config_export` 越界写** | `src/common/config.c:577` | `offset += snprintf(...)` 在截断时会把 offset 推过 `size`，下一轮 `size - offset` 下溢成巨值 → 写越界。三处 snprintf 全部改为「截断即停」 |
| **真实缺陷：nDPI 越界读** | `src/dpi/dpi_engine.c` `dpi_get_protocol_category` | nDPI 5.0 的 `ndpi_get_proto_category()` 不检查 id 上界，`proto_defaults[id]` 越界（ASan 下 id=9999 直接段错误）。wrapper 加 `ndpi_get_num_protocols()` 上界判断；测试改为断言返回 `UNSPECIFIED`（含 65535 边界），ASan 存量失败用例就此清零 |
| **真实缺陷：还原路径静默截断** | `src/file_restore/fr_file.c` | `make_unique_filename()` 的 `snprintf` 未检查返回值，超长路径会被截断成同名/错名文件。改为返回 `-DPI_EOVERFLOW`，调用方 `fr_file_create` 记错误并返回 NULL |
| **真实缺陷：tail 选文件截断** | `src/scan/scan_tail.c:99,204` | 目录项名（≤255B）写入 128B 缓冲时未检查；截断会选错文件。改为超长即跳过并 WARN |
| **潜在截断** | `common/log.c:149`、`metadata/metadata_output.c:57,59` | `strncpy` 改为显式 clamp+NUL；元数据输出路径缓冲扩到 `base+32`（`.r<seq>.jsonl` 后缀） |
| 测试缺陷 | `tests/unit/test_parser.c` | `"ÿØbinary"` 中 `Øb` 被解析成越界十六进制转义；拆成相邻字面量。同文件 `MULTIPART_BODY` 含 NUL 却用 `strlen` 取长（永远得到 8），改为数组 + `sizeof` |
| 卫生 | `hash.c` 未用变量、`ftp_parser.c` 缺 `<stdio.h>`/未用变量、`meta_mysql.c` 符号比较、`test_fr_main.c` 忽略 `system()` 返回值、`test_dpi_flow.c`/`test_meta_mysql.c` 未用函数、`test_dpdk_mbuf.c` 未注册的 ICMP 用例（已注册） | 逐条修正 |

门禁实施：`meson_options.txt` 新增 `enable_werror`（默认 **true**），根
`meson.build` 在开启时追加 `-Werror`；新工具链若引入新警告，用
`-Denable_werror=false` 临时绕过，但应当修掉再恢复——文档已写入
`docs/CI_CD.md`。

验证（全量 `ninja -t clean` 后重编）：

| 配置 | 结果 |
|------|------|
| release `build`（-Werror） | **0 警告**，43/43 测试组 |
| ASan `~/dpi_build_asan`（-Werror） | **0 警告**，**43/43**（原 42/43，存量的 `test_get_protocol_category_unknown` 段错误已由 nDPI 上界判断修掉） |
| fuzz `build-fuzz`（-Werror + sanitizers） | **0 警告**，四个目标 `-V` 自检全过 |
| 集成 | `test_file_scan.sh` 32/32、`test_file_scan_sandbox.sh` 8/8 |

---

### 1.19 阶段 17「元数据解析器可测化 + fuzz 全覆盖」完成记录（2026-12-04）

问题：11 个协议元数据解析器是唯一还没被 fuzz 覆盖的「吃网络字节」的代码，
原因是每流状态只能从 DPDK 内存池分配（`metadata_handler.c` 的
`rte_mempool_create`），fuzz/单测进程必须先 `rte_eal_init`（hugepage/root）。

| 内容 | 说明 |
|------|------|
| `metadata_handler_set_allocator(alloc, free, user)` | 注入式状态分配器：注入后 `metadata_state_alloc()` 不再创建内存池，`metadata_handlers_init()` 也不再需要 EAL。分配器**无需** zero，框架会按 `handler->state_size` 清零。已有池时拒绝切换（`-DPI_EBUSY`），避免把状态还错分配器 |
| `metadata_handler_count()` / `metadata_handler_at(i)` | 枚举接口（fuzz 目标与测试都需要；原先只能按 protocol_id 反查） |
| `tests/unit/test_metadata_alloc.c`（新组，6 例） | 无 EAL 下完成：注册表枚举 + 反查一致性、注入分配器被使用且返回**已清零**内存、无状态 handler 返回 NULL、NULL 安全、**Redis 解析器端到端**（喂 RESP 命令 → extract → to_json 产出 `{"type":"Redis"...}`）、分配器可清回默认 |
| `tests/fuzz/fuzz_meta.c`（第 5 个 fuzz 目标） | 覆盖全部 11 个解析器：按输入字节切片喂 `process_packet`（方向交替，覆盖任意帧边界），对零初始化 `ndpi_flow_struct` 跑 `extract`（HTTP/TLS/DNS 属批量处理器，只有 extract），再跑 `to_json`。`FUZZ_REPORT_STATS=1 -V` 自检逐个打印 handler 的 chunks/state/type/json 长度 |

验证：WSL 普通构建 **44/44** 测试组、零警告（`-Werror` 生效）；ASan
**44/44**；`fuzz_meta` 20 000 输入（ASan+UBSan+LSan）0 crash / 0 timeout
/ 0 failure，~1 490 exec/s；四目标 `TARGET=all` 与既有集成测试不受影响。

---

### 1.20 阶段 18「pcap 离线回放 + 文件检测断链修复」完成记录（2026-12-04）

目标：集成测试与性能基准不再依赖网卡。过程中发现并修复了一个
**功能级断链**（见下表第 2 行）。

| 内容 | 说明 |
|------|------|
| `src/pcap/pcap_reader.{c,h}` | 经典 pcap 读取（两种字节序、us/ns 时间戳、Ethernet/RAW linktype）；流式读取、显式拒绝截断记录与 `caplen > wirelen`。**不依赖 DPDK**，因此可用纯文件单测覆盖 |
| `src/dpi/dpi_packet.{c,h}`（提取） | 把 RX worker 循环里「流表 → 协议检测 → 元数据 → 文件检测」这段逻辑抽成 `dpi_packet_process()`，`dpi_main` 与回放共用同一实现（原先只能各写一遍，必然漂移） |
| `src/apps/pcap_replay.c` | 新的入口：无网卡 EAL 默认参数、mbuf 池、流表（1 shard）、可选元数据/重组/文件检测，逐包喂真实管线；输出 `packets/bytes/fragments/pps/files/protocols` 摘要；支持 `--loop/--limit/--no-metadata/--no-file-detection` |
| **CRITICAL：文件检测从未生效** | `file_detector_init()` 只把 `g_default_detector` 指向自己，**从不注册任何 handler**；`file_detector_find_handler()` 因此永远返回 NULL，`file_detector_check()` 立刻 return —— 整条文件检测/还原链路在生产中是死的。单测之所以通过，是因为 `test_file_detector.c` 自己手动 `register_handler()`，把缺陷藏住了。修复：init 内注册 HTTP + FTP 控制/数据三个内置 handler，并新增 `test_builtin_handlers_registered` 回归用例（同时删掉测试里的手动注册） |
| `tests/unit/test_pcap_reader.c`（新组，9 例） | 两种字节序、ns 时间戳、非 pcap/截断头/空文件、不支持的 linktype、记录头截断、包体截断、`caplen>wirelen`、超长 caplen、零长报文、NULL 安全 |
| `tests/integration/test_pcap_replay.sh`（8 项） | python3 生成双向 HTTP 会话（含 `Content-Disposition` 下载）→ 断言 2 包/HTTP 双包/文件传输 1 次、`--loop 3`、`--limit 1`、缺失文件、非 pcap、缺 `--pcap` 的报错路径 |
| `tests/integration/meson.build`（新增） | `enable_integration_tests=true` 时把三个集成脚本注册进 ctest（此前 `subdir('integration')` 指向不存在的文件，等于该选项从未可用） |

验证：普通构建 **45/45** 测试组、零警告；ASan **45/45**；
`-Denable_integration_tests=true` 下 **48/48**（含三个集成脚本）；回放实测
`files: started=1 completed=1 bytes=64`（修复前恒为 0）。

---

### 1.21 阶段 19「魔数表 fuzz + 表一致性回归」完成记录（2026-12-04）

补齐最后一个未覆盖的字节解析面：魔数表（`src/filexfer/file_magic.c`）。
危险点在**非零偏移签名 + 短缓冲区**的组合（TAR 的 `ustar` 在 257、部分
Mach-O 变体），以及文本/JSON 启发式。

| 内容 | 说明 |
|------|------|
| `tests/fuzz/fuzz_file_magic.c`（第 6 个目标） | 单输入驱动 `identify` / `identify_ex` / `check_type`（type id 由输入轮转，跨一轮跑遍全表）/ `get_info`（含 `UNKNOWN`/`MAX` 边界），以及 `by_extension` / `by_mime_type`（输入截成 NUL 结尾副本，与真实调用方一致）。自检可看到 `TAR offset=257` 这类非零偏移命中 |
| `test_file_magic` 新增 2 例 | ① **表一致性**：`get_info(id)` 对 `1..FILE_TYPE_MAX-1` 全部非空、`type_id` 自洽，且 `by_extension(ext)` / `by_mime_type(mime)` 回环落在同扩展名/同 MIME 的类型上（多类型共用扩展名时按内容比较而非 id）；边界 id（`UNKNOWN`/`MAX`/`MAX+5`）返回 NULL。② **识别结果有效**：7 个最小真实文件头（PNG/PDF/ZIP/ELF/MZ/GZIP/RIFF-WAVE，其中 WAVE 必须给足 12 字节）识别出的类型来自 type-info 表本体、名字非空、类别在合法区间 |

验证：普通构建 **45/45** 测试组、零警告；ASan **45/45**；六个 fuzz 目标
`-V` 自检全过；`fuzz_file_magic` 20 000 输入 0 crash / 0 timeout /
0 failure（~2 690 exec/s）。

至此「吃不可信字节」的模块已全部有 fuzz 覆盖：解包、HTTP 解析层、
L0 检测、L3 扫描、11 个元数据解析器、魔数表。

---

### 1.22 阶段 20「性能基线脚本化」完成记录（2026-12-04）

pcap 回放就绪后，把「怎么测、阈值多少、回归怎么拦」固化成可执行门禁。

| 内容 | 说明 |
|------|------|
| `tests/perf/gen_pcap.py` | 确定性抓包生成器：`--flows N` 生成 N 条**独立流**（客户端 IP/源端口逐流变化）× 3 包（HTTP 请求 / HTTP 响应 / DNS 查询）。同参数产出字节一致的抓包，吞吐才可比较 |
| `tests/perf/run_perf_baseline.sh` | 生成 → 预热一次（丢弃）→ 测 `--runs` 次取**中位数** → 与阈值比较 → 退出码 0/1（设置问题为 2）。除吞吐外还校验：包数必须与预期一致、必须检出 HTTP（「跑得快但没干活」要被拦下）。支持 `--json` 输出机器可读结果、`--keep` 保留抓包 |
| `tests/perf/baseline.json` | 阈值与参考记录：`min_pps=150000`（实测中位数 444 176 的约 1/3），含测量环境与三次实测值，便于换机器时对照更新 |
| `enable_perf_baseline`（默认 false） | 走 ctest 时注册 `perf_baseline`（600s 超时），避免默认流程的 CI 抖动 |
| `docs/PERFORMANCE.md` | 测什么/测不到什么（离线回放 ≠ 线速）、怎么跑、基线值、更新流程，以及三条实测观察：首次运行偏慢 15–20%、流数接近上限时 pps 掉到 ~60 万、重复流复用会让 pps 虚高到 ~1.6M |

实测（WSL2，release，单 lcore，`--no-huge`）：20000 流 / 60000 包，
三次 359 281 / 447 761 / 441 176 pps，中位数 **444 176 pps**；门禁通过。
失败路径验证：`--min-pps 99999999` → 退出码 1 且 JSON 标记 `"status": "fail"`。

验证：普通构建 **45/45** 测试组、零警告（`-Werror`）；ASan **45/45**；
`-Denable_perf_baseline=true` 时 `perf_baseline` 通过（约 2.7s）。

---

### 1.23 阶段 21「输出轮转与压缩」完成记录（2026-12-04）

三个 JSONL 通道此前只有「大小轮转」（`metadata_output`/`scan_output`），
`fr_output` 连轮转都没有，且全部不压缩。本轮补成一套可复用的能力。

| 内容 | 说明 |
|------|------|
| `src/common/file_compress.{c,h}`（新） | ① 同步 gzip：`file_compress_gzip()` 写 `*.gz.tmp` 再 rename，失败不留半截 `.gz`；② **异步压缩器**：单 worker + 有界队列，`file_compress_async()` 永不阻塞调用者（队列满即丢弃并计数），并带 **最小文件年龄** 门（`min_age_s`）：刚封口的文件可能仍有读者，替换它比不压缩更糟 |
| `metadata_output` | 新增 `metadata_output_set_compress()`；轮转时把已封口的旧文件交给异步压缩器（该通道无人 tail，无年龄限制）。dpi_main 读 `[metadata] output_compress` |
| `scan_output` | 新增 `scan_output_set_compress()`；轮转时压缩旧文件（扫描进程自己是消费者，无年龄限制）。file_scan_main 读 `[file_scan] output_compress` |
| `fr_output` | 新增 `fr_output_set_rotation(rotate_bytes, compress, min_age_s)`：按大小轮转，名字为 `file_restore_<ts>.rNNNN.jsonl`（**零填充**，否则 `r10` 会排在 `r2` 前面，破坏 tail 的字典序）；压缩仅作用于已轮转文件且受最小年龄约束（默认 300s）。`fr_output_cleanup()` 同时清空轮转配置——重开后不再继承上一轮设置 |
| 配置 | `[metadata] output_compress`、`[file_scan] output_compress`、`[file_restore] structured_output_rotate_mb` / `structured_output_compress` / `structured_output_compress_min_age_s`，`config/dpi_engine.conf` 全部带注释说明 |
| 依赖 | 新增 `zlib_dep`（`package_config('zlib')`），已并入 `common_deps` |
| 测试 | `test_file_compress`（新组，6 例）：gzip 往返（用 zlib 解压后逐字节比对）、源文件被替换且不留 `.tmp`、异步完成与计数（`bytes_out < bytes_in`）、最小年龄拒绝年轻文件、未初始化返回 `-DPI_EAGAIN`、shutdown 前把队列排空。`test_fr_output` 新增轮转用例（`r0001.jsonl` 存在且内容连续、当前文件不丢行） |

关键教训（已写进测试注释）：**队列空 ≠ 压缩完成**——worker 先出队再压缩，
所以等待要盯结果计数而不是队列长度；这条在写测试时踩到过。

验证：普通构建 **46/46** 测试组、零警告（`-Werror`）；ASan **46/46**；
三个集成脚本不受影响（32/8/8）。

---

### 1.24 阶段 22「流审计（Flow Audit）」完成记录（2026-12-04）

新增一条**独立于检测结论**的连接台账通道，用于合规/取证：每条流结束时
写一行 JSONL（五元组、起止时间、双向字节/包数、识别出的应用、是否伴随
文件传输）。设计文档：`docs/AUDIT.md`。

| 内容 | 说明 |
|------|------|
| `src/audit/audit_output.{c,h}`（新模块） | 每 worker 一个通道（无锁：流只属于一个 shard）；JSONL 记录；大小轮转（`.rNNNN`，零填充保证字典序）；轮转后可交给 `common/file_compress` 的后台线程 gzip；写失败 warn-once 降级，不阻塞数据面 |
| 记录内容 | `flow_id`（与 metadata/file 事件同源，可关联）、`src/src_port/dst/dst_port/proto/vlan`（IPv4/IPv6 同构，v6 由 `inet_ntop` 渲染）、`app/app_id`（nDPI 协议名/ID）、`first_seen/last_seen/duration_s`、`bytes_c2s/bytes_s2c/pkts_c2s/pkts_s2c`、`file` |
| 接线（primary） | `worker_on_flow_timeout` 里先写审计再做 IPC 收尾（IPC 不可用时审计照常）；退出前用**审计专用回调**把所有存活流过期一遍（不触发 FLOW_EXPIRE 副作用），保证不丢尾部；统计加一行 |
| 接线（replay） | `pcap_replay` 同样支持 `[audit]`：flush 时逐流写记录并打印 `[replay] audit: N flow record(s) written`——这让审计路径可以**无网卡端到端验证** |
| 配置 | `[audit] enabled / output_dir / rotate_mb / compress / compress_min_age_s`，`config/dpi_engine.conf` 带注释 |
| 测试 | 新增 `test_audit_output`（6 例）：默认停用、IPv4/IPv6 记录布局、`app` 为空、轮转序号、worker 下标越界、NULL 参数；`test_pcap_replay.sh` +6 项：真抓包 → 断言 `event=flow`/`app":"HTTP"`/端口/方向计数/单流一条记录 |
| 边界（写进文档） | 不做 payload 留存、不做用户身份归一、不做威胁结论；只在流结束时写（长连接期间无中间记录）；无保留期/总配额（清理仍靠外部） |

实测（pcap replay，3 条流）：3 条审计记录，HTTP 流 `bytes_c2s=129`
`bytes_s2c=122`，DNS 流 `app":"DNS"`，字段与抓包一致。

验证：普通构建 **47/47** 测试组、零警告（`-Werror`）；ASan **47/47**；
`test_pcap_replay.sh` 16/16（含审计 6 项）。

### 1.25 阶段 23「架构 smell 整改 + DLP 匹配引擎」完成记录（2026-12-04）

起点是 `tasks/smell-report-2026-12-04-1645.md`（全库 0 Critical / 5 Warning
/ 5 Suggestion）。整改按「警告先做、每条都带测量或测试」推进：

| 提交 | 内容 |
|------|------|
| `3490353` | W2/S4：`file_scan_main` 的 `load_config` 表驱动化（~250 行 → 键表循环）、`file_detector_check` 按职责拆段（纯内部重构，测试保护下完成） |
| `6b39d69` | W4：从 `file_scan_main` 抽出 `pipeline_start()/pipeline_stop()`，入口文件职责收敛 |
| `f4fdd55` | W1 第一步：DLP 子串匹配从朴素 O(n·m) 换 Boyer-Moore-Horspool（单条模式 O(n/模式长)） |
| `db9087f` | S1：`file_detector` handler 注册双扫描合并为单循环 |
| 本阶段末 | W1 第二步（见下）：**先实测再决定**——新增 `test_perf_dlp` 基准，实测出「复杂度随关键词数线性膨胀」后，把全部字面量规则改为一台 Aho-Corasick 自动机 |

W1 的实测数据（4 MiB、无命中文本，`stage − read` 即匹配成本）：

| case | BMH 逐条（整改前） | Aho-Corasick（整改后） |
|---|---:|---:|
| keywords=1 | 2.06 ms | 3.38 ms |
| keywords=10 | 13.15 ms | 3.31 ms |
| keywords=100 | 127.9 ms | 3.45 ms |
| **keywords=1000** | **1172 ms** | **3.46 ms**（339×） |
| rules=all-builtin | 42.0 ms | 23.1 ms（1.8×） |
| all+kw=1000 | 1186 ms | 23.4 ms（51×） |

顺带修掉一个真实缺陷：`scan_timeout_ms` 此前只在读阶段检查，匹配阶段
（最贵的一段）不受预算约束——1000 关键词配置可跑满 1.17 s/文件。现在
读循环、自动机（每 64 KiB）、每条规则前三处都检查。

新增：`src/scan/scan_ac.{c,h}`（自动机，独立可测）、`tests/unit/test_scan_ac.c`
（12 例）、`tests/fuzz/fuzz_scan_ac.c`（断言「上报命中必须真在原位」，2 万
输入 0 失败）、`tests/perf/test_perf_dlp.c`（基准，已接入 `run_perf_tests.sh`）。
设计记录：`docs/FILE_SCAN_L3_DLP_DESIGN.md` §8。

验证：普通构建 **48/48** 测试组、零警告（`-Werror`）；ASan+UBSan 下
`test_scan_ac`/`test_scan_dlp` 全绿；`fuzz_scan_ac` 20000 输入 0 crash。

剩余（未做，记录在案）：W3/S3（sandbox 缓存改为 `common/hash`，当前实现
已是开放寻址哈希，仅在缓存上限 >256 时才值得动）、W5（`dpdk_port` 纯逻辑
单测或明确「由 E2E 覆盖」）。

### 1.26 阶段 24「DLP 形状类扫描器合并」完成记录（2026-12-04）

1.25 节把字面量规则压成一遍后，email/cn_id/phone/card 四条形状规则成为
新热点（4 MiB 合计 12.5 ms）。四条规则只依赖 `'@'` 和「极大数字串」两种
形状，于是合并为一次遍历：找数字串 → 按长度分类 → 套各自的校验器。
等价性论证（长度 L 的数字串只有 L 恰等于规则长度才能同时满足左右边界）
与实测见 `docs/FILE_SCAN_L3_DLP_DESIGN.md` §9。

| 内容 | 说明 |
|------|------|
| `dlp_shape_pass()` | 256 项字节分类表；数字串一次分类不再逐位置前瞻；email-only 配置走 `memchr`；四个规则都未启用时直接返回 |
| 删除 | `scan_email/scan_cn_id/scan_phone_cn/scan_card`（约 -150 行） |
| 预算 | 每 64 KiB 检查时限；每规则按 `max_hits` 截断，公共预算在主循环 clamp（与旧语义一致） |
| **顺带修复** | 旧 `scan_cn_id` 前瞻索引 `size_t j = i`（应为 0）导致**只有起始偏移 <18 字节的身份证才会被匹配**，该规则自 `4c9cfc4` 起基本失效；单测没抓到是因为号码都放在缓冲区开头。已修复并补回归用例 |
| 测试 | `test_scan_dlp` 24 → 29 例：域名内数字仍命中（合并不跳过域名）、四规则单遍计数、超长数字串拒绝、公共预算跨规则 clamp、身份证在 >18 偏移处命中 |

实测（固定内容、同库、仅替换 `scan_dlp.o` 交错 A/B，4 MiB）：全开
**25.75 → 12.98 ms（2.0×）**，card 7.40 → 2.71、email 1.79 → 0.28；
回归对照 keyword/jwt 持平（3.86→3.96 / 2.75→2.71，在噪声内）。

验证：普通构建 **48/48** 测试组、零警告；ASan+UBSan 下 `test_scan_dlp`
29/29；`fuzz_scan_dlp` 8000 输入 0 crash / 0 timeout / 0 failure。

---

### 1.27 阶段 25「smell W5 + JWT 预筛」完成记录（2026-12-04）

**W5（dpdk_port 无测试组）**：`dpdk_port.c` 绝大部分是 `rte_eth_*` 调用，
没有绑定设备与 hugepage 就无法执行；因此按报告给的第二选项处理——
把**驱动之前的那一层**隔离出来测，其余明确记为 E2E 覆盖：

| 内容 | 说明 |
|------|------|
| 新增 `tests/unit/test_dpdk_port.c`（9 例） | `dpdk_port_init` 的 NULL 参数（在碰 rte 之前返回）、`port_start` 幂等路径、`port_stop` 未启动 no-op、`rx/tx_burst` 的三个空参数守卫、`mbuf_free_bulk` 全 NULL 数组、`mac_str` 的格式化与 `size < 18` 守卫、`get_stats`/`setup_rss_reta`/`get_rss_config` 的参数与队列数校验、配置结构可零初始化 |
| 明确不测 | `rte_eth_dev_configure/start/stop/close`、RETA 实际写入、mbuf 池创建——需 EAL + 绑定口，由 `net_null` E2E 冒烟覆盖（1.3 节） |
| 设计约束（写进测试文件头） | 用例全部在无 EAL 下完成；一旦某条守卫开始调用 `rte_eth_*`，测试会崩而不是静默要求 hugepage |

**JWT 预筛**：`scan_jwt()` 原先每字节一次 `memcmp("eyJ")`（4 MiB ≈ 2.3 ms）。
候选必须 `buf[i+2] == 'J'`，故改用 `memchr('J')` 反查再回退两字节确认
`"ey"`。`'e'` 预筛实测无效（正文 12% 是 'e'）；`'J'` 在正文里几乎不出现，
整块通常只调一次 memchr。失败后 `i = start + 1` 保证不漏候选。

实测（固定内容、同库、仅换 `scan_dlp.o`、交错、取最小）：jwt
**2.32–2.56 → 0.250 ms（~10×）**；九条内置全开 11.6 → 9.9 ms（1.17×）。
`test_perf_dlp`：jwt 2.42 → 0.27，all-builtin 16.3 → 14.2 ms。

测试：`test_scan_dlp` 29 → 30 例（`test_jwt_prefilter_edges`：候选在偏移 1、
两个 token 连排、小写 `eyj` 不命中、尾部截断不命中）。

验证：普通构建 **49/49** 测试组（新增 test_dpdk_port）、零警告；ASan+UBSan
下 `test_scan_dlp` 30/30 与 `test_dpdk_port` 9/9；`fuzz_scan_dlp` 8000
输入 0 crash / 0 timeout / 0 failure。文档：`FILE_SCAN_L3_DLP_DESIGN` §9.7/§10。

至此 smell 报告（`tasks/smell-report-2026-12-04-1645.md`）的 5 条 Warning
与 5 条 Suggestion 全部闭环：W1/W2/W4/S1/S4 前序完成，W3 评审后撤销，
W5 本节完成；S2 保持「事不过三」记录、S3 因缓存上限 ≤64 维持现状、
S5 为核查记录。

---

### 1.28 阶段 26「TLS JA3/JA4 + 证书事实」完成记录（2026-12-04）

加密流量的分类以前只有 SNI + 协商套件，看不到「谁在连」（客户端实现）
与「连到谁」（证书）。本阶段补齐指纹与证书事实，并顺带修正一个元数据
时序缺陷。

| 内容 | 来源 | 说明 |
|------|------|------|
| `ja3`（客户端） | **自实现** | nDPI 5.0 只算服务端 `ja3_server`；客户端 JA3 需解析 ClientHello，故新增 `meta_tls_ja3_string()`：从 handshake 消息里取 client_version / cipher 列表 / extension 类型列表 / supported_groups / ec_point_formats，拼成 `"version,ciphers,extensions,curves,formats"` 后取 MD5 |
| `ja3s`、`ja4` | nDPI | `protos.tls_quic.ja3_server` / `ja4_client`，直接透出 |
| `alpn` | nDPI | `negotiated_alpn` |
| 证书事实 | nDPI 叶证书 | `notBefore/notAfter` + `cert_flags`：自签（issuer==subject）、已过期（now > notAfter）、SHA1 指纹是否存在 |
| 事件 JSON | — | 空字段不再输出（`ja3` 缺失时不会有 `"ja3":""`）；缓冲不足时返回 `-DPI_ENOMEM` 而不是写截断的 JSON；`dpi_flow.c` 的 JSON 缓冲 1024 → 2048（TLS 字段 + 转义后 1024 已经偏紧） |

**时序修复**：`meta_tls_extract` 原先无条件返回成功，于是事件在**第一个**
带载荷的包（ClientHello）上就发完了 —— 而证书要等服务端回包，导致
issuer/subject/有效期永远是空的。现在 handler 多了 `process_packet`
（client 侧重组 ClientHello、server 侧计数），`extract` 在「证书已解析」
或「服务端已发 3 个 payload / 16 KiB」之前返回 `-DPI_EAGAIN`，让一个事件
同时带上指纹与证书。

**代价（写进文档，需要运营知道）**：只有 ClientHello、服务端从不回包的流
（扫描/半开连接）不再产出 TLS 元数据事件；服务端正常回包时事件延后到第
1–3 个 response 包。上限是有界的，不会永久挂起。

成本：JA3 解析 **352 ns/ClientHello**（含 MD5，100 万次实测），每个 TLS
流一次；`meta_tls_flow_state` 每流 4 KiB（ClientHello 重组上限），由既有
metadata 状态池分配。

测试（`test_meta_tls` 11 → 16 例）：JA3 字符串与 MD5 对独立生成的向量
（`771,4865-4866-49195,0-11-10-13-43,29-23,0` → `bbd6600…`）、逐字节截断
全部拒绝、输出缓冲不足返回 ENOMEM、扩展块长度不自洽（总长越界、curve
列表长度越界）必须拒绝、跨两个 TCP 段的 ClientHello 重组、非 TLS 载荷
不产生指纹、事件延迟语义（先 EAGAIN 后成功）、证书自签/过期标记与 JSON
字段、JSON 缓冲不足。

验证：普通构建 **49/49** 测试组、零警告；ASan+UBSan 下 `test_meta_tls`
16/16；`fuzz_meta`（已覆盖新解析器，client/server 交替喂入）12000 输入
0 crash / 0 timeout / 0 failure。

**未做（下一步）**：完整**证书链**。当前只透出 nDPI 解析的叶证书；要给出
链上每一张证书（subject/issuer/有效期/自签判断）需自解析服务端
Certificate 消息（handshake type 11）+ 最小 DER/X.509 walker（约 250–300
行，独立模块 + 自有测试 + fuzz 目标）。记录在此，避免「证书链」被误认为
已完整支持。

---

### 1.29 阶段 27「TLS 证书链解析」完成记录（2026-12-05）

1.28 节只透出了 nDPI 解析的**叶证书**，链上的中间 CA / 根 CA 看不到。
本阶段补上自解析的证书链。

**关键约束**：metadata 的每流状态来自 mempool，池大小 = `state_pool_size`
（默认 50000）× **最大 handler 状态**。若把证书消息整体缓冲（TLS 1.2
服务端常把整个握手放进一个几 KB 的记录里），TLS 状态会从 4.1 KB 涨到
20 KB，默认池从 227 MiB 变成 1 GiB —— 不可接受。所以做成**流式**：

| 设计点 | 做法 |
|------|------|
| 框架 | `src/parser/tls_cert.c` 两层状态机：记录层（5 字节头/长度/类型）+ 消息层（4 字节握手头/证书列表长度/单个证书长度/证书体）。握手消息跨记录时消息状态必须留着，因此两层用两个独立状态字段 |
| DER | 只读 TBSCertificate 到 subject 为止，因此每个证书只需保留**前缀**（640 B）：issuer / validity / subject 都在证书前部 |
| 省内存 | 不缓冲整条 Certificte 消息，收到多少处理多少；`struct tls_cert_stream` ≈ 1.3 KB |
| 状态池 | TLS 状态 4140 → **3396 B**（ClientHello 缓冲 4 KiB → 2 KiB，加证书流 1.3 KB），仍在 PostgreSQL 的 4756 B 之下 → **max_state_size 不变，默认池仍是 226.8 MiB** |
| X.509 | 最小 DER walker：TLV 边界检查（不定长/超长长度拒绝）、跳过 version/serial/签名算法、Name 字符串化（CN/O/OU/C/L/ST/email，DER 顺序）、UTCTime/GeneralizedTime → Unix 时间（自实现 days-from-civil，不依赖时区） |
| 自签判定 | 比较 issuer/subject 的**DER 字节区间**（不是截断后的显示串），避免长名字截断造成误判 |
| 终止条件 | 记录类型 20/23（ChangeCipherSpec / 应用数据）→ `ABSENT`：TLS 1.3 的证书是加密的，不可能拿到 |
| 事件 | `extract` 现在在「证书已判定（找到/不可见）」时立即放行，不再等满 3 个服务端包 —— 1.28 的延迟代价因此收窄 |

**未覆盖**：TLS 1.3（证书加密，结构上不可见）、超过 3 张证书的链（`more`
标记）、单张证书前缀不足 640 B 才够到 subject 的极端情况（`partial` 标记 +
`flags` 的 UNPARSED 位）。

**测试**：
- 新增 `test_tls_cert`（15 例，纯解析器）：真实 OpenSSL EC 链（leaf ←
  intermediate ← root，fixture 由 `tests/unit/gen_tls_cert_fixture.py`
  生成）的 subject/issuer/有效期/自签/过期/未生效；**每个前缀长度**都必须
  是"解析成功"或"标记 unparsed"，绝不越界；报文长度自洽性（列表长度越界、
  单证书长度越界、多一个字节、少一个字节）全部拒绝；记录流整块/逐字节/跨
  记录/ServerHello 在前/CCS 终止/非 TLS 输入；`stop` 语义
- `test_meta_tls` 16 → 17 例：handler 侧喂入 ServerHello + Certificate 两个
  记录（拆成两段），断言 `chain.count==3`、根自签、JSON 有 `chain` 数组；
  TLS 1.3 序列（ServerHello + CCS）→ `chain.count==0` 且立即 settle
- 新增 fuzz 目标 `fuzz_tls_cert`：报文框架 + DER 前缀 + 记录流按任意分片，
  除崩溃外断言解析结果自洽（unparsed 不得带值、有效期不得倒挂、自签必须
  subject==issuer）；5000 输入 0 crash / 0 timeout / 0 failure

验证：普通构建 **50/50** 测试组（新增 test_tls_cert）、零警告；
ASan+UBSan 下 `test_tls_cert` 15/15、`test_meta_tls` 17/17。

---

### 1.30 阶段 28「输出后端可插拔（file/syslog）」完成记录（2026-12-05）

三条事件通道（metadata/audit/scan）此前各自实现"写 JSONL 文件"，其中
audit 与 metadata 两份逐行重复（per-worker 文件、64 KiB 缓冲、按大小轮转、
可选 gzip）。要接 Syslog/Kafka 就得改三处写三遍。

新增 `src/common/output_sink.{c,h}`：通道只负责生成 JSON 行，传输由后端
决定；`docs/OUTPUT_BACKENDS.md` 记录设计与契约。

| 内容 | 说明 |
|------|------|
| 抽象 | `output_sink_create/write/flush/flush_worker/destroy/get_stats`；每 worker 一个槽位（独立 FILE\* 与独立 socket），写路径无锁无分配 |
| file 后端 | 行为与迁移前一致：`<dir>/<prefix>_w<i>_<ts>.jsonl`、写前判断轮转、gzip 走后台线程、打开失败禁用通道 |
| syslog 后端 | RFC 5424（PRI/毫秒时间戳/host/APP-NAME/PID/MSGID/`-`/JSON）；transport 支持 unix datagram（默认 /dev/log）、`unix:<path>`、`udp:host:port`、`tcp:host:port`（octet-counting + 重连） |
| 不阻塞 | `EAGAIN`/`ENOBUFS`/连接失败/部分发送一律"丢弃 + 计数"，调用方永远拿 DPI_SUCCESS（事件丢了也不能拖慢或中断数据面） |
| 迁移 | `audit_output`、`metadata_output` 内部改为使用 sink（对外 API 与语义不变，`test_audit_output`/`test_metadata_output` 全绿） |
| 行为变化（已记录） | 轮转序号统一为**零填充** `.r0001.jsonl`（此前 metadata 是 `.r1.jsonl`），保证按名字排序即时间序；`metadata_output_set_compress`/新增的 `set_backend` 必须在 `init` 之前调用（`dpi_main` 里原本是 init 之后调用，压缩其实从未生效，顺带修正） |
| 范围外（明确记录） | `scan_output` 未迁移（接口已就绪，约 60 行改动）；`file_restore` 的结构化输出是给 scan 消费的 IPC 通道，不是运维出口，不迁移 |

**Kafka 为什么不在本轮**：参考构建环境没有 `librdkafka`（`pkg-config` 不存在），
既无法编译也无法用真实 broker 验证，不做"没跑过"的代码。`OUTPUT_BACKENDS.md`
§4 写明了接入契约（有界队列 + 生产者线程、投递语义、key 用 flow_id、构建期
optional dependency 与"配了但构建不支持必须 WARN"）。

测试：新增 `test_output_sink`（9 例）——后端名解析、非法参数、per-worker
文件与行终止、按大小轮转（含"单条超大记录整条落新文件"）、超长行丢弃计数、
**真实 unix datagram 收集器**验证 RFC 5424 字段、收集器不在线只计丢弃、
**真实 TCP 监听器**验证 octet-counting 分帧。新增集成测试
`integration_output_syslog`（8 项）：真跑 `pcap_replay`，`[audit] backend=syslog`
→ 本地 unix 收集器收到 3 条流事件，断言 PRI、APP-NAME、MSGID、JSON、`app":"HTTP"`、
`bytes_c2s=129`，并确认没有生成文件通道。

验证：普通构建 **51/51** 测试组、零警告；`integration_output_syslog` 8/8
（`-Denable_integration_tests=true` 时随套件运行）；ASan 复核见下轮。

---

### 1.31 阶段 29「Snort/Suricata 规则子集」完成记录（2026-12-05）

目标是把 Snort 2 / Suricata 规则文件**直接吃进来**，而不是要求用户改写。
先说清楚不是什么：没有 TCP 流重组、没有 `http_*`/`tls_*` 协议缓冲、不引入
PCRE——所以实现的是**规则格式的子集**，且**不能支持的选项会让整条规则跳过**
（半条规则会命中它本不该命中的流量），跳过数量进加载统计，规则集的实际
覆盖率可测量。设计与关键字表：`docs/IDS_RULES.md`。

| 内容 | 说明 |
|------|------|
| `src/rules/ids_rule.{c,h}` | 规则解析 + 匹配，纯文本/字节，无 I/O 无日志。头（action/proto/地址 CIDR·取反/端口区间·取反/方向 `->`·`<>`）、`content`（`\|hex\|`、`!` 取反）、粘性修饰符（`nocase`/`offset`/`depth`/`distance`/`within`/`startswith`/`endswith`）、`flow:to_server/from_server`、`dsize`、`msg/sid/rev/classtype/priority`；`reference/metadata/fast_pattern` 等接受并计数忽略 |
| 匹配形状 | 与 Snort 同形：规则装载时选「锚」= 第一个非取反 content → 两个 Aho-Corasick 自动机（大小写敏感 / nocase）→ 每 payload 两趟 → 逐条校验。为此给 `scan_ac_build_ex()` 增加了大小写模式开关（DLP 仍是大小写无关） |
| `src/rules/ids_engine.{c,h}` | 运行时：装载规则、每 worker 去重环（每流每规则一条告警）、告警 JSON、出口复用 `common/output_sink`（file/syslog） |
| 接线 | `dpi_flow.c` 在元数据提取旁调用（方向/五元组/payload 都在手边，因此 header 约束是**真评估**的）；`dpi_main` 与 `pcap_replay` 读 `[ids]` 配置 |
| 范围外（记录在案） | 跨 TCP 段拆分的 content 不命中（无流重组）；`$HOME_NET` 等变量与 IPv6 地址字面量；`pcre`/`http_*`/`tls_*`/`ja3_*`/`threshold` 等选项 |

测试：`test_ids_rule`（19 例）覆盖解析（十六进制 content、修饰符、取反、
classtype/priority、不支持选项必须整条跳过、注释与 `\\` 续行）与匹配
（大小写敏感 vs nocase、`offset/depth`、`distance/within` 边界、
`startswith/endswith`、取反 content、`flow`、`dsize`、`<>` 反向、无 content
规则、每规则每 payload 只报一次、多规则）；`test_ids_engine`（3 例）覆盖
每流去重、告警 JSON 字段、无出口仍计数、坏配置禁用；新增 fuzz 目标
`fuzz_ids_rule`（6000 输入 0 crash，并断言「接受的规则必须可匹配、拒绝的
规则不得进目录、命中必须有 sid」）；新增集成测试 `integration_ids_rules`
（8 项）：真跑 `pcap_replay`，3 条流 → sid 9000001 命中 3 次、
不应命中的规则 0 次、端口不符的规则 0 次、PCRE 规则被计为 skipped。

验证：普通构建 **53/53** 测试组、零警告；ASan+UBSan 下 `test_ids_rule`
19/19、`test_ids_engine` 3/3；`integration_ids_rules` 8/8。

下一步（`docs/IDS_RULES.md` §5/§8）：文件扫描 stage——把 `FILE_START` 里
已有的五元组与方向带进 `scan_file_ctx`，对**还原后的完整内容**匹配一次，
这是补掉「跨段漏报」的正确位置；以及 `$VAR` 变量解析、锚去重（规则集上到
5 万条时）。

---

### 1.32 阶段 30「IDS 规则跑在还原文件上」完成记录（2026-12-05）

1.31 节的 IDS 规则在**包级**匹配，跨 TCP 段的 content 会漏。这一节补掉这个
盲区：把规则跑在**还原后的完整文件**上。也顺带把「还原事件的流身份」这条
断链接上——`FILE_START`（IPC）本来就带五元组与方向，但一路没走到扫描进程。

| 内容 | 说明 |
|------|------|
| IPC → 还原 | `struct active_file` 增加 `flow_key`/`direction`（`handle_file_start` 从消息拷入） |
| 还原 → JSONL | `fr_output_file_event()` 增加 `key`/`direction` 参数，事件写出 `src/src_port/dst/dst_port/proto/vlan/dir`（旧事件无这些字段也兼容） |
| JSONL → 扫描 | `scan_file_ctx` 增加同名字段；`file_scan_main` 解析（IPv4 点分转 host order，缺失则 0 = 未知） |
| 新 stage | `src/scan/scan_ids.{c,h}`，注册为 `l1r`（L1 YARA 后、L2 解包前）：一次读完文件（默认上限 4 MB，含时限检查），调用 `ids_ruleset_match()`，每条命中一个 `ids:<sid>` reason + `result->ids_hits`，按配置升 suspicious |
| 方向语义 | `dir=download`（服务端→客户端）时规则的 `->` 按 `to_server=false` 评估；地址/端口约束用还原事件的五元组真评估 |
| 输出 | `scan_output` 增加 `"ids_hits":N`（>0 时） |
| 配置 | `[scan] ids_rules_file`（空 = 不注册该 stage） |
| 复用 | 规则解析/匹配/去重全部复用 `src/rules`，本阶段只负责「读文件 + 造上下文 + 出 reason」 |

测试：
- 新增 `test_scan_ids`（4 例）：命中与 reason、**端口/地址受限规则不得误命中**
  （证明五元组真的进了规则头）、字节上限截断计数、`flag_suspicious` 开关、
  无/坏规则文件时 stage 关闭、NULL/未初始化守卫
- `test_fr_output` 更新签名，并断言事件里出现五元组与方向字段
- `test_file_scan.sh` 新增 6 项：一个内容跨多行的文件（包级必然漏）必须命中
  `ids:9000100`、`ids_hits:1`、verdict 升级；端口受限规则与网段受限规则
  必须**不**命中；为此新增 `assert_not_in_line` 断言助手
- 端到端链条：`FILE_START(五元组/方向) → fr_main → fr_output JSONL →
  scan_tail → scan_file_ctx → l1r stage → 结果 JSONL`

验证：普通构建 **54/54** 测试组、零警告；ASan+UBSan 下 `test_scan_ids` 4/4、
`test_fr_output` 9/9；`test_file_scan.sh` **37/37**。

下一步：数据面流重组（P0），把包级检测也升级为流级；以及 `$VAR` 变量、
PCRE（Hyperscan）、`flowbits`。

---

### 1.33 阶段 31「IDS 规则集覆盖率测量」完成记录（2026-12-05）

在继续堆 IDS 功能之前先测量：**ET Open（suricata-6.0，51,841 条）只有
0.2% 能加载**。数字把后续顺序从"感觉"变成了事实：

| 拦截原因 | 条数 | 占比 |
|---|---:|---:|
| app-proto（`alert http/tls/dns/...` + sticky buffer） | 47,693 | 92.0% |
| variable（`$HOME_NET` …） | 3,993 | 7.7% |
| byte_test / flow / pcre / threshold / isdataat / itype / icode / 其他 | 59 | 0.1% |
| 可用 | 96 | 0.2% |

两个反直觉结论：**`pcre` 只有 9 条**（"PCRE 是最大坑"的假设错了），**92%
的规则是应用层规则**——不做协议事务引擎，覆盖率上不了两位数；而 `$VAR`
是唯一"小投入大产出"（7.7%）。

| 内容 | 说明 |
|------|------|
| `ids_load_stats` 增加按原因的计数表（`rejected[16]` + `capped` + `ids_load_stats_sort`） | 报告能说出"因为哪个选项被跳过"，而不是笼统的 syntax |
| 拦截原因细化 | `variable`（`$VAR`）、`app-proto`（已知应用层协议关键字）、具体选项名、`sid`、`syntax` |
| 新增 `ids_ruleset_check()` | **只解析不建自动机**：可以量整个生产规则集（远超单实例 `IDS_MAX_RULES`），并在超限时报告提示 |
| 新增工具 `src/apps/ids_rulecheck` | 不需要 DPDK/EAL；`-v` 打印被拒规则原文与原因；多文件汇总；不可读输入非 0 退出 |
| 顺带修掉三个真实解析缺口（ET 实测中占 syntax 桶的绝大多数） | ① `tcp-pkt`/`tcp-stream`/`udp-pkt` 变体（现在 syntax 从 268 → 3）；② 端口方括号列表 `[21,22,80]`；③ 冒号后的空格（`flow: established`、`dsize: >100`） |
| 复用 | 报告与运行时共用同一套解析器与计数器，不会漂移 |

测试：`test_ids_rule` 19 → 21 例（新增 `test_reject_reasons` 断言每类拦截
原因、新增 `test_real_world_syntax` 覆盖 `tcp-pkt`/方括号端口/冒号空格）；
新增 `integration_ids_coverage`（11 项）覆盖工具的计数、原因命名、`-v`
示例、多文件汇总与退出码。

验证：普通构建 **54/54** 测试组、零警告；`integration_ids_coverage` 11/11；
ET Open 实测解析 5.2 万条规则 ~30 ms。

**由数据得出的后续顺序**：P1 `$VAR`（0.2% → ~8%）→ P2 应用层事务 +
sticky buffer（~8% → 50%+）→ P3 `flowbits`/`threshold`/`byte_*` → P4 PCRE
（ET Open 只差 0.02%，优先级最低）。

---

### 1.34 阶段 32「IDS 变量」完成记录（2026-12-05）

1.33 节测出 7.7% 的 ET Open 规则只因 `$HOME_NET`/`$EXTERNAL_NET` 被跳过，
这是唯一"小投入大产出"的项。本节把它做掉。

| 内容 | 说明 |
|------|------|
| 新模块 `src/rules/ids_vars.{c,h}` | 变量表（最多 64 条）；值按**文本**保存；snort.conf 的 `var/ipvar/portvar` 与 suricata.yaml 的 `address-groups`/`port-groups` 两个载入器（不实现完整 YAML，零依赖） |
| 展开 | `$NAME`、`!$NAME`、`${NAME}`、嵌套（深度上限 4，环引用报错）；展开结果交给与字面量**完全相同**的地址/端口解析器 |
| 安全默认 | 未定义变量**不当作 any**，整条规则跳过并计入 `variable` 原因 |
| 接线 | `[ids] vars_file`（`ids_engine`）与 `[scan] ids_vars_file`（`scan_ids`）；文件缺失/损坏只告警并继续 |
| 示例 | `config/ids_vars.conf.example`（ET Open 用的 25 条定义） |
| 顺带修复（ET 实测暴露） | ① `flow:...,to_client`/`from_client` 别名；② `IDS_MAX_PORTS` 4 → 96（`$HTTP_PORTS` 有 87 项，原来一展开就跳过）；③ `token_copy` 静默截断改为"返回源长度 + 调用方拒绝"——截断地址列表会改变规则语义 |

**实测（ET Open，51,841 条）**：可用规则 **95（0.2%）→ 2,254（4.3%）**，
`variable` 拦截 3,994 → **0**，`syntax` 268 → **0**。变量清零后下一层瓶颈
显形：`app-proto` 47,693（92%）、pcre 621、byte_test 298、threshold 285、
byte_jump 99、isdataat 82。

测试：新增 `test_ids_vars`（4 例：表读写/展开与嵌套/两种配置文件解析）；
`test_ids_rule` 21 → 22 例（`$HOME_NET`/`$EXTERNAL_NET` 取反/端口组展开
后必须与字面量同样匹配，未定义变量只跳过自己那条）；`test_scan_ids` 4 → 5 例
（变量文件生效、坏文件不影响 stage）；`integration_ids_coverage` 11 → 14 项
（`--vars` 前后对比）。

验证：普通构建 **55/55** 测试组、零警告；`integration_ids_coverage` 14/14。

**结论**：变量已清零，剩下的 96% 集中在应用层规则。下一步只剩两条路——
应用层事务 + sticky buffer（P2，覆盖 92%），以及 `pcre`/`byte_*`/`threshold`
这批零头（P3/P4，合计 ~5%）。

---

### 1.35 阶段 33「数据面流重组（P0）」完成记录（2026-12-05）

包级匹配的跨段漏报是 IDS 最后一个正确性大洞。本节把数据面接上有界流重组，
为随后的应用层事务（P2）打底座。

| 内容 | 说明 |
|------|------|
| 新模块 `src/rules/ids_stream.{c,h}` | 每流每方向一个滚动窗口（默认 4 KB）+ 绝对偏移；序号算术处理顺序/重传/部分重叠/空洞（先持有 1 个乱序段，再遇空洞则放弃并计数） |
| **内存上界** | 固定槽位池（默认 4096 × 2 方向 × 4 KB ≈ 32 MiB），LRU 回收；抢不到槽位的流退回包级匹配 —— 不会因内存失败 |
| 交给匹配器的内容 | 只给"新连续字节 + overlap"，overlap = 规则集**最长锚**（`ids_ruleset_max_anchor_len()`），绝对偏移经 `ids_packet.stream_offset` 传入，`offset`/`depth`/`startswith` 语义不变 |
| 接线 | `dpi_mbuf` 解析 TCP 序号；`dpi_flow` 把规范化的 `flow_key` + `tcp_seq` + 方向传给引擎（规则头用报文自身方向，流槽用规范化 key，双向共享） |
| 配置 | `[ids] stream_reassembly / stream_slots / stream_window_kb` |
| 统计 | `stream_emits / gaps / retransmits / evictions / no_slot` 进引擎统计与 replay 摘要 |

**实测代价**（200 条 content 规则，20 万包 × 1 KB）：包级 1.11–1.14 Mpps →
流级 0.99–1.00 Mpps，**+12–14%**。第一版把 overlap 固定成 1536 B，实测
**+137%**（每包重扫 2.5 KB）；改成最长锚后回到 13% —— 又一次"先测再定参数"。

测试：新增 `test_ids_stream`（7 例：顺序+overlap 让跨界文本连续、重传与部分
重叠、空洞持有与放弃、双向独立、窗口回卷、槽位回收有界、参数守卫）；
`test_ids_engine` 3 → 4 例（**跨段匹配**：同一对报文在关流重组时漏报、开时
命中）；顺带修掉两个真 bug：`memset(slot, ...)` 把表自己持有的缓冲指针清零
（段错误），以及 `ids_stream_feed` 返回值语义混淆（字节数 vs 告警数）。

验证：普通构建 **56/56** 测试组、零警告；ASan+UBSan 下 `test_ids_stream`
7/7、`test_ids_engine` 4/4。

**已知限制**（文档 §10.4）：仅 1 个乱序槽位；多 content 的
`distance`/`within` 链跨回调可能漏报（需要把匹配器做成有状态流扫描器）；
LRU 回收会让长连接中途丢状态（计数可见）。

---

### 1.36 阶段 34「HTTP 事务 + sticky buffer」完成记录（2026-12-05）

1.33 节实测：ET Open 92% 的规则是应用层规则。本节打通 P2 的**最短闭环**——
HTTP 事务 + 5 个 sticky buffer，并复用 1.35 的流重组让跨段的 URI 也能拼齐。

| 内容 | 说明 |
|------|------|
| 规则侧 | `struct ids_content.buffer`（`enum ids_buffer`）；sticky 选项 `http_uri`/`http_host`/`http_user_agent`/`http_method`/`http_header`（+ `http_raw_uri`/`http_raw_header`）；**每种缓冲一组自动机**（cs + nocase），一次匹配只评估"本 pass 提供了缓冲"的规则；`alert http` 被接受并标记为"仅应用层 pass" |
| 解析侧 | 新模块 `src/rules/ids_http.{c,h}`：每方向增量状态机，按 `\r\n\r\n` 切消息（8 KB 上限，超限丢弃计数），解析起始行 + Host/User-Agent，用 `Content-Length` **跳过消息体**（body 不作缓冲，因此不做 chunked/multipart 解码） |
| 引擎侧 | `dpi_flow` 把 nDPI 协议 id 映射成 `enum ids_app_proto`；流回调里先喂 HTTP 解析器（只喂**新增字节** `new_len`，overlap 只给匹配器），再对缓冲做一次匹配；统计 `http_messages`/`http_truncated` |
| 仍不支持 | `http_client_body`/`http_server_body`/`file_data`/`http_cookie`/`pcre`/`tls_*` 等继续整条跳过（报告可见） |

测试：新增 `test_ids_http`（6 例：请求/响应字段、逐字节分片、消息体跳过、
超长头部丢弃后可恢复、守卫）；`test_ids_rule` 22 → 23 例（sticky buffer 的
双向隔离：raw pass 只命中 raw 规则、message pass 只命中缓冲规则）；
`test_ids_engine` 4 → 5 例（`http_uri` 跨段命中 sid 2000、`http_host` 命中
2001）；`test_ids_stream` 回调新增 `new_len`。

过程中修掉的真实缺陷：① 流回调把 overlap 一起交给 HTTP 解析器 → 字节重复、
URI 被拼错（因此回调新增 `new_len`）；② 缓冲 pass 没有 payload 时
`ids_ruleset_match` 提前返回 0（现按"有缓冲即可"放行）；③ HTTP 解析出的告警
没有累加进 job（返回值恒 0）；④ 早期把槽位 `memset` 清零导致段错误（1.35
已记）。

验证：普通构建 **57/57** 测试组、零警告。

---

### 1.37 阶段 35「P2 重测 + 三个补丁」完成记录（2026-12-05）

按 1.36 的计划先重测再决定方向。重测本身暴露了三件事：

1. **拒绝原因表太小**：16 项被 2.3 万条规则撑爆，全部折进 `other`，报告失去
   意义。扩到 64 项。
2. **ET Open 用 Suricata 6 的点号写法**：`http.method` 7,678、`http.uri` 5,201、
   `http.host` 3,268、`http.user_agent` 1,002、`http.header` 282 —— 第一版只
   实现了 Snort 的下划线写法，1.7 万条被误判成"应用层不支持"。补别名。
3. 顺带补三个同机构的小项：`http.stat_code`（1,072）、`http.cookie`、
   `urilen`（703）。

| 内容 | 说明 |
|------|------|
| 拒绝原因表 | `IDS_REJECT_MAX` 16 → 64（报告能看出真实分布） |
| 点号别名 | `http.uri`/`http.host`/`http.user_agent`/`http.method`/`http.header`（+ `.raw` 变体）映射到已有的 5 个缓冲 |
| 新缓冲 | `IDS_BUF_HTTP_STAT_CODE`（响应码文本，引擎从解析结果格式化）、`IDS_BUF_HTTP_COOKIE`（`Cookie:` 值，解析器新增字段） |
| 新选项 | `urilen:N` / `>N` / `<N` / `N<>M`，作用于 URI 缓冲（与 dsize 同形，无 URI 时不评估） |

**实测（ET Open / suricata-6.0，51,841 条）**：

| | P1 之后 | P2 之后 | **本轮** |
|---|---:|---:|---:|
| 可用规则 | 2,254（4.3%） | 2,559（4.9%） | **11,219（21.6%）** |

剩余分布：`app-proto` 24,208（`alert tls/dns/smtp/ftp/smb…`，下一块）、
pcre 4,545（P2 前仅 9 条，被应用层规则挡住）、`http.request_body` 2,482、
`bsize` 1,559、`file_data`+`file.data` 2,158、`syntax` 1,101、`header_names`
1,008、`threshold` 640 等。

由此确定的顺序（§12.1）：**P3a 白送的 3.4k（bsize/content_type/request_line/
header_names）→ P2b TLS/DNS 事务 2.4 万 → P3b 消息体缓冲 → P3c PCRE**。

测试：`test_ids_rule` 23 → 24 例（`test_dotted_buffers_and_urilen`：点号
5 个缓冲、stat_code、cookie、urilen 双向边界）。验证：普通构建 **57/57**
测试组、零警告。

---

### 1.38 阶段 36「P3a：bsize + 三个缓冲」完成记录（2026-12-05）

按 1.37 的顺序做"白送"的那批：四个复用现有缓冲/匹配机构的小项。

| 内容 | 说明 |
|------|------|
| `bsize` | 与 `dsize` 同形的操作符集（`N`/`>N`/`<N`/`N<>M`），作用于**锚所在缓冲**的长度；没有锚时不评估 |
| `http.content_type` / `http.content_type`（点号） | `Content-Type:` 值缓冲（解析器新增字段） |
| `http.request_line` / 点号 | 起始行缓冲（请求行 / 状态行，不含 CRLF） |
| `http.header_names` / 点号 | 头部名列表缓冲：每项后跟 CRLF、**不含冒号与值**（与 Suricata 语义一致，ET 规则用 `content:"User-Agent\|0d 0a\|"` 匹配）；解析器用一个 2 KB scratch 生成 |
| 点号别名 | 上述三项同时接受 Snort 下划线与 Suricata 6 点号两种写法（1.37 的教训） |

**实测（ET Open，51,841 条）**：11,219（21.6%）→ **12,822（24.7%）**，
即 **+1,603**。四项目标规则合计 3.4k，净增只有一半——因为其中不少规则还
带别的未支持选项（`pcre`、`http.request_body`、`http.content_len` 等），
重测的分布变化印证了这一点（pcre 4,545 → 4,785、request_body 2,482 → 3,540）。

剩余：`app-proto` 24,208（TLS/DNS，下一块）、pcre 4,785、消息体类
（request_body 3,540 + file_data/file.data 2,426 + response_body 510）、
`syntax` 1,101、`threshold` 686、`byte_*`/`isdataat`/`stream_size` 842、
`http.content_len` 103。

测试：`test_ids_http` 增加 Content-Type / 起始行 / 头部名列表断言；
`test_ids_rule` 24 → 25 例（`test_bsize_and_extra_buffers`：bsize 双向边界
+ 三个新缓冲各自命中）。验证：普通构建 **57/57** 测试组、零警告。

---

### 1.39 阶段 37「P2b：应用层协议头 + DNS query + dotprefix」完成记录（2026-12-05）

1.38 之后先量了 ET 的**选项分布**再动手，避免猜：`alert dns` 14,027 条、
`alert tls` 9,891 条，而 `dns.query` 出现 18,461 次、`tls_sni` 仅 57 次 ——
结论是"TLS 规则大多是裸 content（不需要缓冲），DNS 才是缓冲大户"。

| 内容 | 说明 |
|------|------|
| 应用层协议头 | `http/tls/dns/smtp/ftp/smb/ssh/dcerpc` 被接受 → `IDS_RULE_APP_*`；`dpi_flow` 把 nDPI id 映射成 `ids_app_proto`（含 `MAIL_SMTP`/`FTP_CONTROL`/`SMBV23`/`DCERPC` 这些 nDPI 实际的名字）；规则头约束按协议匹配，因此 `alert tls (content:...)` 只在 TLS 流上评估 |
| `dns.query` 缓冲 | 新模块 `src/rules/ids_dns.{c,h}`：头部 + 首问题标签解码成点分隔名；问题内压缩指针视为非法（不跟随，避免放大/环）；UDP 一报一消息，无需重组 |
| `dotprefix` | 修饰符可出现在 content **之前**（ET 的写法），实现为"匹配必须落在标签边界"；锚与后续 content 都检查 |
| 缓冲隔离修正 | 无 `buffers` 的包 pass 里，应用层缓冲不再静默退回裸 payload（否则应用层规则会误匹配） |

**实测（ET Open，51,841 条）**：12,822（24.7%）→ **26,618（51.3%）**，
**+13,796**。剩余：`tls.sni` 8,417（下一个大项）、`pcre` 4,926、
`http.request_body` 3,541、`file_data`+`file.data` 2,433、`syntax` 1,139、
`threshold` 810、`tls.cert_subject` 751。

测试：新增 `test_ids_dns`（3 例：多标签/单标签解码、QDCOUNT=0、问题内压缩
指针、标签越界、缺 QTYPE/QCLASS、名字缓冲过小）；`test_ids_rule` 25 → 26 例
（`test_dns_query_and_dotprefix`：dns.query 命中、dotprefix 只在标签边界命中、
非 DNS 流不命中、无缓冲不命中）。顺带修掉两处由测试暴露的问题：锚的
dotprefix 此前未检查；无 buffers 时应用层缓冲退回裸 payload。

验证：普通构建 **58/58** 测试组、零警告；ASan+UBSan 下 `test_ids_dns` 3/3、
`test_ids_rule` 26/26。

---

### 1.40 阶段 38「P2c：TLS 缓冲」完成记录（2026-12-05）

1.39 的实测把 `tls.sni` 8,417 条指为最大单项，本轮补上。

| 内容 | 说明 |
|------|------|
| `src/rules/ids_tls.{c,h}` | 客户端方向累积一条 TLS 记录，若是 ClientHello 就遍历扩展取 `server_name`；所有边界按记录长度检查；每流只解析一次 |
| 证书方向 | 复用 `parser/tls_cert.h` 的**增量链解析**（记录框架/跨记录握手/DER 前缀都已完成），只把叶证书 subject/issuer 拷进稳定缓冲 |
| TLS 1.3 | 证书加密 → subject/issuer 不可用（链解析在 CCS 处 ABSENT），SNI 仍可见（已在文档说明） |
| 接线 | 每个流槽位×方向一个 `ids_tls_stream`（复用 HTTP 解析器的槽位），只喂新增字节；命中后按方向构造匹配上下文 |
| 统计 | `tls_messages` |

**实测（ET Open，51,841 条）**：26,618（51.3%）→ **35,618（68.7%）**，
**+9,000**。剩余：`pcre` 5,011（已是第一大项）、`http.request_body` 3,541、
`file_data`+`file.data` 2,433、`syntax` 1,139、`threshold` 899、
`http.response_body` 510、`tls.certs` 441、`isdataat` 437、`byte_test` 306。

测试：新增 `test_ids_tls`（5 例：SNI 单次喂入、逐字节分片重组、证书链
（用 `tls_cert_fixture.h` 的真实 OpenSSL 链）、非 TLS 载荷与截断、守卫）；
`test_ids_engine` 5 → 6 例（`tls.sni` **跨段**命中 sid 3000 + `tls_messages`
计数）。过程中修掉：解析器在 FOUND 之后会重复回调（state 守卫只在客户端方向）。

验证：普通构建 **59/59** 测试组、零警告；ASan+UBSan 下 `test_ids_tls` 5/5、
`test_ids_engine` 6/6。

---

### 1.41 阶段 39「P3c：PCRE 支持」完成记录（2026-12-05）

1.40 的实测把 `pcre` 5,011 条指为第一大项，本轮接 **PCRE2（可选依赖）**。

| 内容 | 说明 |
|------|------|
| 可选依赖 | `dependency('libpcre2-8', required: false)`；找到则 `-DHAVE_PCRE` + 链接，缺失时 `src/rules/ids_pcre.c` 整体退化为 no-op、规则继续"跳过并计数"（绝不静默永不匹配） |
| 句柄与 scratch | 编译句柄不可变、多 worker 共享；PCRE2 match data 每 worker 一份（不能跨线程），匹配路径零分配；无 worker 上下文时退回临时分配 |
| 解析 | `pcre:"/regex/flags"`；`i`/`s`/`m`/`x`/`U` 映射到 PCRE2 选项，`R`（相对）单独处理，**其他标志（`P`/`O`）整条拒绝** |
| `R` 语义 | 通过**切出剩余部分**实现（而非 start_offset），这样 `^` 落在剩余部分开头，与 Suricata 一致；pcre 放在其他条件之后评估，pcre-only 规则同样生效 |

**实测（ET Open，51,841 条）**：35,618（68.7%）→ **39,947（77.1%）**，
**+4,329**，`pcre` 从跳过列表消失。剩余：`http.request_body` 3,767、
`file_data`+`file.data` 2,442、`syntax` 1,139、`threshold` 982、
`http.response_body` 513、`byte_test` 453、`isdataat` 443。

顺带修掉一个**通用内容解析缺陷**（由 `/R` 用例暴露）：`content:"USER "` 的
尾部空格被当成引号外空白剥掉，模式被静默改成 `"USER"`。现在只在无引号形式
下裁剪尾部空白，并补 `test_content_keeps_quoted_spaces` 回归。

验证：普通构建 **59/59** 测试组、零警告；ASan+UBSan 下 `test_ids_rule` 28/28
（PCRE2 可用时跑真实现，不可用时断言"跳过并计数"的另一条路径）。

---

### 1.42 阶段 40「应用层缓冲提供者接缝」进展（2026-12-05）

架构评审（`improve-codebase-architecture`）选出的第一个深耕项：把"规则能看到的
应用层缓冲从哪来"收成一条接缝。分四阶段，每阶段 ET Open 覆盖率必须不变。

**阶段 1（已完成）**

| 内容 | 说明 |
|------|------|
| `src/rules/ids_app.{c,h}` | `struct ids_app_provider`（`feed`/`reset`/`slot_size`/`owns_mask`）+ 关表按枚举查找 |
| `struct ids_buffer_set` | 取代 15 对扁平结构：`buf[]`/`len[]`/`mask`；`buffer_bytes()` 的 14 分支 switch 变成一次 `ids_buffer_at()` |
| DNS 提供者 | 无状态（`slot_size = 0`），引擎传 `NULL` 槽位；`ids_engine_inspect()` 里 DNS 提前返回被删除 |
| raw pass 统一 | 每次 feed 之后恰好一次 raw pass；`buffer_bytes()` 在"有缓冲集"时不再提供 raw，结构性排除重复告警 |
| 统计 | `dns_messages` → 通用 `app_sets` |

**顺带修复**：`alert udp ... 53 (content:"...")` 这类纯 raw 规则在 nDPI 判定为
DNS 的流上从不命中（旧代码对 DNS 提前返回且给 raw 传 `NULL, 0`）。
`test_raw_rules_on_dns_flow` 覆盖。

验证：59/59 测试组、零警告；`test_ids_engine` 6→7、`test_ids_dns` 3→5；
ET Open 覆盖率保持 **39,947 / 51,841（77.1%）**。

阶段 2 验证：59/59、零警告；`test_ids_engine` 7→9、`test_ids_stream` 7→8；
ASan+UBSan 全绿；覆盖率仍 **77.1%**。

**阶段 2（已完成）** —— 槽位所有权

| 内容 | 说明 |
|------|------|
| `ids_tls_provider` | `slot_size = sizeof(ids_tls_stream)`、`owns_mask = SNI/SUBJECT/ISSUER`；解析器自己累积 ClientHello，因此只吃 `new_len` 尾部 |
| 按需分配 | `ids_ruleset_used_buffers()` ∩ `owns_mask` 才分配；仅 raw 规则集为 **0 字节**，含 `tls.*` 才付 `slots×2×5,928 B`（旧代码无条件 ≈127 MiB，日志少报 4 倍） |
| 重置归引擎 | `ids_stream` 新增槽位观察者，创建/回收时引擎丢弃该索引上所有提供者状态；去掉监听器时 `test_slot_reuse_drops_provider_state` 从 0 变 1（复用槽位继承上一条流半解析的 ClientHello，产生假告警） |
| 方向只算一次 | `stream_emit` 入口定向一次，提供者回调与 raw pass 共用；提供者只用 `from_client` 做协议语义 |
| 统计 | `tls_messages` 删除 → 通用 `app_sets`；新增 `app_pool_bytes`（可测的真实占用） |

**阶段 3（已完成）** —— HTTP 进接缝

`g_http` / `g_http_slots` / `match_http_message` / `http_ctx` /
`http_message_cb` / `http_truncated` 从引擎删除；HTTP 成为第三个提供者
（`slot_size = sizeof(ids_http_stream)`，10 个缓冲位）。截断通过 `feed` 返回
`IDS_APP_TRUNCATED` 上报，统计改为通用的 `app_truncated`。引擎
（626 行）**不再出现任何协议名**。

`test_need_driven_allocation` 精确断言三种规则集各自的槽位内存：
raw 0、http 仅 `slots×2×sizeof(ids_http_stream)`、tls 仅
`slots×2×sizeof(ids_tls_stream)`。

验证：59/59 测试组、零警告；`test_ids_http` 6→7；ASan+UBSan 全绿；
覆盖率仍 **39,947 / 51,841（77.1%）**。

**阶段 4（已完成）** —— 收尾与复查

删除遗留 `tls_messages` 统计；`match_job.http_slot` → `stream_slot`（一直是通用
流槽位索引）；`enum ids_app_proto` 与 `IDS_RULE_APP_*` 用 `_Static_assert` 钉住；
`stream_slots` 的内存注释拆成"重组 + 应用层解析器"两段。

复查发现并修掉一个真实缺陷：`urilen` 读取 URI 但不需要 content 锚定，按需分配
会因此**不分配** HTTP 槽位，规则加载成功却永不命中。`ids_ruleset_used_buffers()`
现对 `has_urilen` 补 `IDS_BUF_HTTP_URI`，`test_used_buffers` 钉住。

接缝重构完成（四个阶段）：ET Open 覆盖率始终 **39,947 / 51,841（77.1%）**，
59/59 测试组、零警告、ASan+UBSan 全绿；`test_ids_engine` 6→9、
`test_ids_http` 6→7、`test_ids_tls` 5→5(适配器随阶段 2)、`test_ids_dns` 3→5、
`test_ids_stream` 7→8、`test_ids_rule` 26→29。

---

### 1.46 阶段 41「isdataat / byte_test / tls.certs」完成记录（2026-12-05）

| 选项 | 实现 | 结果 |
|------|------|------|
| `isdataat` | `[!]N[,relative]`；`rawbytes` 整条拒绝（应用层 pass 没有原始坐标） | 从跳过列表消失 |
| `byte_test` | 1–4 字节、`= ! < > <= >= & ^`、`0x`/`hex`/`string`、`big`/`little`、负偏移；`oct`/`dce` 拒绝 | 从跳过列表消失 |
| `tls.certs` | `tls_cert_stream.leaf_der[2048]` 保存叶证书头部，`leaf_truncated` 显式标记；`IDS_BUF_TLS_CERTS` 新缓冲位 | 从跳过列表消失 |

评估顺序：content 链 → `isdataat`/`byte_test`（需要 `prev_end`）→ `pcre`。

**实测**：39,947（77.1%）→ **40,866（78.8%）**，**+919**。新暴露的跳过项：
`byte_jump` 419、`stream_size` 193、`content` 181、`http.content_len` 124。

**顺带澄清**：上一轮路线图里"`scan_repute` / `scan_tail` 从未被调用"是**错的**
（grep 的名字不存在）——两者都已接线：`scan_repute_init()` 在
`file_scan_main.c:944`、`scan_tail_create/poll` 在 1134/1264，`on_restore_line`
把 JSONL 事件灌入扫描队列。因此本轮只做规则侧。

验证：59/59 测试组、零警告；`test_ids_rule` 29→32（isdataat 相对/取反、
byte_test 大小端/字符串/位与/越界、tls.certs 缓冲隔离）；`test_ids_tls` 增加
叶证书字节断言；ASan+UBSan 全绿（它抓到了新测试里"4 个告警写进 1 元数组"的
越界，已修）。

---

### 1.47 阶段 42：二进制锚、byte_jump、stream_size（2026-12-05）

| 项 | 内容 | 收益 |
|----|------|------|
| 内容上限 | 按需分配 `content` 数组，上限 8 → 32（ET 最多 25 条 content） | +159，且内存下降 |
| `stream_size` | `ids_stream_view` 在每次 emit 前更新双向累计字节，规则按方向比较 | +84 |
| `byte_jump` | 按 `after`（写入时已解析的 content 数）与链交错执行，游标 = 读到字节末尾 + 值；支持 align/multiplier/from_beginning | +361，剩 126（from_end/string/dce） |
| **阻断级缺陷** | `scan_ac` 的 `strlen` 接口无法表达以 NUL 开头的二进制锚（RPC 规则），`build` 把 NULL 当 OOM → **整个规则集加载失败**；新增 `scan_ac_build_bin(patterns, lens, …)` | 否则 byte_jump 的收益根本到不了手上 |

顺带修 `ret = -DPI_ENOMEM` → `ret = DPI_ENOMEM`（`DPI_ENOMEM` 已是负数，取负得 +1001）。

**实测**：41,109（79.3%）→ **41,470（80.0%）**；连同本轮前两项合计
39,947 → 41,470，**+1,523**。

验证：59/59 测试组、零警告；`test_ids_rule` 32→33（byte_jump 单跳/对齐/双跳/越界）、
`test_scan_ac` 12→13（NUL 开头与内嵌 NUL 的二进制模式）；ASan+UBSan 全绿。

---

### 1.48 阶段 43：零头清理（2026-12-05）

先修度量工具：`ids_rulecheck -v` 复跑规则时没传变量表，51,636 行被记成
`[variable]`，采样失真。

| 项 | 内容 | 收益 |
|----|------|------|
| 变量列表 | `IDS_MAX_ADDRS` 4→24（`[$HOME_NET,$HTTP_SERVERS]` = 6 个前缀）；列表内逐项取反；嵌套方括号摊平 | +587 |
| `threshold`/`detection_filter` | `type`×`track`×`count`/`seconds`；计数在引擎（跨流），命中携带 `ids_threshold*`，固定 2048 表；新增 `alerts_thresholded` | +1,016 |
| HTTP 头缓冲 | `http.accept`/`accept_lang`/`referer`/`connection`/`content_len`，零拷贝指向已保留的头块 | +245 |

**实测**：41,470（80.0%）→ **43,318（83.6%）**，+1,848。`syntax`、`threshold`、
HTTP 头类为 0。剩余除消息体（`request_body` 4,319 + `file.*` 2,473 +
`response_body` 571）外只有零头。

**记下的债务**：`struct ids_rule` 的定长端口数组 ≈1,152 B/规则、
地址数组 ≈384 B/规则——43k 规则约 66 MiB，绝大多数规则只用 1–2 个值。
应改成按需分配（同 `content`），单独一轮做。

验证：59/59、零警告；`test_ids_rule` 33→36（逐项取反、threshold 解析与命中
携带、HTTP 头缓冲隔离）、`test_ids_engine` 9→10（limit 2 时 4 次告警只出 2 次，
`alerts_thresholded==2`）、`test_ids_http` 7→8（五个头的值与长度）；
ASan+UBSan 全绿。

---

### 1.49 阶段 44：消息体（2026-12-05）

| 内容 | 说明 |
|------|------|
| 保留 | `ids_http_stream.body[4096]`；头块结束后收 body，**消息完整才 emit**（头条目仍指向已保留的头块） |
| 分帧 | Content-Length 与 chunked 两套；chunked 有独立 `SIZE_CRLF` 状态，逐字节喂入也不会错位 |
| 截断 | 超限只留前 4 KiB 并置 `body_truncated`，剩余字节继续解析（丢分帧会让后续消息错位） |
| 缓冲名 | `http.request_body` / `http.response_body` 按方向，`file_data`/`file.data` 同一份字节 |

顺带把 `http.start`（= 已有 start line）与 `http.accept_enc` 接上。

**实测**：43,318（83.6%）→ **50,605（97.6%）**，**+7,287**。剩余 1,236 条全是冷门
flag 组合与杂项（`byte_test`/`byte_jump` 尾部、`sid`、`pcre` 叠加、`ja3_hash`、
`distance`、`tls.cert_serial`）。

**代价**：HTTP 槽位从 10,280 B 涨到 14,680 B（body 4 KiB），4096×2 ≈ **114.7 MiB**；
按需分配目前只到提供者粒度（有任意 `http.*` 规则就分配 body 缓冲）。下一步优化：
provider 声明 `slot_size_for(used_mask)`，以及把 `struct ids_rule` 的定长端口/地址数组
改成按需（≈66 MiB）。

验证：59/59、零警告；`test_ids_http` 8→12（Content-Length 体、chunked 解码、
字节级切分、截断上报、无体不提供缓冲）、`test_ids_rule` 36→37（三个体缓冲互不串台）；
ASan+UBSan 全绿。

---

### 1.50 阶段 45：内存与规则容量（2026-12-05）

**先修一个真问题**：引擎的 `ids_ruleset_add()` 有 `IDS_MAX_RULES = 8192` 上限，
而覆盖率度量走的是 `ids_ruleset_check_vars()`（只解析不装载）——
**ET Open 能解析 50,605 条，引擎实际只装前 8,192 条**，超出的只置 `capped`
标记。上限提到 262,144。

| 项 | 内容 | 效果 |
|----|------|------|
| 规则容量 | `IDS_MAX_RULES` 8192 → 262144 | 全量 ET 可装载 |
| 规则结构 | `src/dst/sport/dport` 定长数组 → 按需分配（先解析到栈暂存再精确 malloc） | 1,536 B/规则 → ~150 B，省 ~68 MiB（计算值） |
| 提供者槽位 | 新增 `slot_size_for(used_mask)` / `slot_init(slot, total)`；HTTP body 缓冲移到槽位尾部，仅 body 规则才分配 | 仅头部规则 82.7 MiB vs 含 body 114.7 MiB |
| **死循环** | body 缓冲满/不存在时 `take=0` 而 `off` 不动 → 数据面卡死；改为"先推进、后拷贝" | 修复 |

**实测**：装载 ET Open 全量 50,605 条，常驻 **39.4 MiB**。

验证：59/59、零警告；`test_ids_engine` 增加"仅头部规则不分配 body 缓冲 /
body 规则分配"的精确断言；`test_ids_http` 的 body 测试改为通过
`slot_init` 分配（并暴露了上面那个死循环）；ASan+UBSan 全绿。

---

### 1.51 阶段 46：装载链条（2026-12-05）

| 项 | 内容 |
|----|------|
| 工具化装载 | `ids_rulecheck --load` 调引擎同一个 `ids_ruleset_load_vars()`，并校验"上报条数 == 实际存储条数"，不一致打印 `MISMATCH` 并非零退出 |
| 上限不再沉默 | `ids_engine_stats.rules_capped`；命中时 `LOG_ERROR` 明说"其余规则被丢弃" |
| 回归 | `test_ids_engine::test_rule_capacity`（8,300 条全装 + 最后一条真命中；改回 8,192 时失败）、新增 `integration_ids_rule_load`（解析数==装载数、8,500 条全装、无 CAPPED、无 MISMATCH） |
| 修过期脚本 | `test_ids_coverage.sh`（byte_test/threshold/pcre 早已支持）、`test_ids_rules.sh`（pcre 规则）——它们描述的是两轮之前的现实，因为默认构建不跑集成测试 |

集成测试已开启（`-Denable_integration_tests=true`），当前 **66/66**。

---

### 1.52 阶段 47：规则热重载（2026-12-05）

覆盖率 97.6% 之后转能力面。第一项：不重启换规则。

| 内容 | 说明 |
|------|------|
| generation | `rules`/`stream`/`pools`/`epoch` 打包成一个不可变结构，运行时只有**一个指针** `g_gen`；重载先建好整个新 generation，再一次指针交换 |
| 延迟释放 | worker 在 `ids_engine_inspect()` 入口确认 epoch；全部确认后旧 generation 才释放。热路径无原子操作、无锁 |
| 耦合重建 | 槽位池按新 `used_mask` 重算、`ids_stream` 的 overlap 按新最长锚重算——否则"加载成功却永不命中"或跨段漏报 |
| 入口 | `dpi_main`（SIGHUP，主 lcore 在 sleep 之间）、`file_scan_main`（已有 SIGHUP 分支加 `scan_ids_reload()`）、`pcap_replay`（循环内，顺带新增 `--pps` 限速） |
| 失败安全 | 新文件不可用则保留旧集并报错 |

验证：单元 `test_reload`（旧失效/新生效/坏文件保留）+ `test_reload_pool_follows_rules`
（池随规则重建）；新增集成 `integration_ids_reload`（活进程 SIGHUP）；
67/67 测试（含 8 个集成）、零警告、ASan+UBSan 全绿。

---

### 1.53 阶段 48：流内匹配（2026-12-05）

先测量：把载荷在每个字节位置切开，统计漏报。短链（`distance:0`）0/11 漏报；
带 `within:64` 的链 **51/51** 全灭。

**缺陷 1（已修）**：`find_in_buf()` 对 `end > len` 直接返回 -1，等于"窗口超出缓冲区即不匹配"。
`within:64` 在 52 B 缓冲上算出 68 → 整段搜索被拒绝，连整块缓冲区都不命中。
改为截断到 `buf_len`（开区间）。

**缺陷 2（已修）**：`stream_emit` 在 feed 之前拷贝 job，raw pass 拿不到 `stream_slot`，
续接表从未被填充。

**跨段链续接（部分完成）**：每流每方向 16 条 `ids_chain_pending`，用**绝对偏移**
记录续接位置与窗口终点，`ids_ruleset_match()` 在自动机之前续接；槽位回收清零。
间隔 44 B 时 51/51 切分命中（去掉续接则 15/51 漏报）。

**已知边界**：间隔 200 B（`within:256`）仍有 142/207 切分漏报——续接只覆盖"锚后一步"，
多步链滑出缓冲区后无法重建。正确做法是把整条链的绝对位置全部纳入续接状态，留待下一轮。

验证：67/67（含 8 集成）、零警告、ASan+UBSan 全绿；覆盖率保持 50,605 / 51,841（97.6%）。

---

### 1.54 阶段 48 续：整链续接（2026-12-05）

复查上一节记录的"已知边界"，结论**相反**：续接本来就是整链的——每次续接取得进展时
会把同一条目改写为「下一个 content + 新绝对游标 + 新绝对窗口终点」，
所以三步链同样成立。此前 200 B 用例的 142/207 漏报来自**测试的 `stream_slots=64`**：
每个切分点一条新流，207 条流超过槽位表，槽位回收时（正确地）丢弃该流的续接与重组。

| 用例（切分点在每个字节位置） | 切分点 | 漏报 |
|------|--------|------|
| 44 B 间隔，within:64 | 51 | 0 |
| 200 B 间隔，within:256 | 206 | 0 |
| 三步链（两个 100 B 间隔） | 210 | 0 |
| 200 B 用例 + `stream_slots=4`（持续回收） | 206 | >0（**断言**：回收必须丢弃续接） |

测试从 1 个扩到 4 个（`test_chain_window_past_buffer` / `test_chain_beyond_overlap` /
`test_chain_three_steps` / `test_chain_survives_without_eviction`），
明确把"槽位回收 ⇒ 链丢弃"钉成预期行为，而不是缺陷。

验证：67/67（含 8 集成）、零警告、ASan+UBSan 全绿。

---

### 1.55 阶段 49：告警富化（2026-12-05）

| 问题 | 做法 |
|------|------|
| 多数规则跑在 raw pass，手上没有缓冲集 | `emit_match()` 在消息解析时把 HTTP 事实拷进每槽位每方向的 `struct ids_flow_facts`（有界：method 16 / uri 128 / host 64 / ua 64 / status 8 / content_type 64），raw pass 回退到它；槽位回收时清零 |
| 采集端不该过滤空值 | 新增字段**只在有值时出现**：`pkt_size`、`stream_offset`、可选 `http{}` 块 |
| JSON 完整性 | 所有字符串 `dpi_json_escape`；上下文块放不下时整块丢弃，绝不产生半截 JSON |

**测试**：`test_ids_engine::test_alert_enrichment`（raw 规则命中时仍带 HTTP 上下文）；
`integration_ids_rules` 增加"每行告警必须能被 `json.loads` 解析且含 envelope 字段"。

验证：67/67（含 8 集成）、零警告、ASan+UBSan 全绿。

---

### 1.56 阶段 49 续：DNS 与 TLS 上下文（2026-12-05）

| 层 | 事实 | 存放 |
|----|------|------|
| TLS | SNI + 叶证书 subject | 每槽位 × 方向 |
| DNS | `dns.query` | **每 worker 一条**（UDP 无流槽位；emit 与原始 pass 同包同 worker 顺序执行） |

顺带修一个初始化顺序问题：`g_workers` 必须在构建 generation **之前**赋值，
否则无重组的配置下 `datagram_facts` 不会被分配，DNS 告警里没有 `dns` 块
（第一版正是如此，被新测试抓到）。

测试：`test_alert_enrichment_dns_tls`（raw 规则命中 DNS 数据报，断言带 `dns` 块且不带
`http`/`tls` 块）。67/67、零警告、ASan+UBSan 全绿。

---

### 1.57 阶段 50：IPS 第 1 步——判决通道（2026-12-05）

IPS 立项后的第一版**只做判决**，不接线、不改转发。

| 内容 | 说明 |
|------|------|
| 规则动作 | `alert`/`pass`/`drop`/`reject` 不再折叠；`reject` 保守当作 `drop`（发不了 RST） |
| 判决枚举 | `NONE < PASS < DROP`；无命中或仅 alert 命中都是 `NONE`（fail-open） |
| 入口 | `ids_engine_inspect_v(..., enum ids_verdict *out)`；旧 `ids_engine_inspect()` 转调并传 NULL，调用点行为不变 |
| 优先级细节 | 判决在**告警策略之前**累加：dedup/threshold 可以压掉告警，但**不能吞掉 drop** |

**为什么先不接转发**：内联转发需要端口对配置、TX 批量与背压、TX 失败的红线策略、
drop 后的流状态处理；这些在没有两块网卡的环境里无法验证，而 IPS 出错就是断网。
顺序：判决（本轮）→ 端口对与转发 → drop 生效与回滚开关。

验证：`test_ids_engine` 21 例（新增 7 条判决用例 + 旧入口不变）、67/67、零警告、
ASan+UBSan 全绿。

---

### 1.58 阶段 51：IPS 内联转发（2026-12-05）

| 内容 | 说明 |
|------|------|
| 配置 | `[ips] enabled`（默认 **false**）/ `ingress_port` / `egress_port` / `tx_fail_limit` |
| 生效条件 | 四项缺一不可；任一不满足 → `LOG_ERROR` + **旁路**（绝不半吊子内联） |
| 数据面 | 判决 `DROP` → free；其余攒批 `dpdk_tx_burst`；未发出 → free + `tx_unsent` |
| 判决读取 | `ids_engine_last_verdict(worker)`，避免出参穿透四层函数；匹配前清零，不继承上一包 |
| fail-open | 启动期配置错误 → 旁路；运行期连续 64 次突发丢失 → 停止 drop，直到一次完整成功复位 |
| 模块 | 新增 `src/ips/ips_policy.{c,h}`（纯逻辑、无 DPDK） |

**测试边界**：`ips_policy` 5 例单测（禁用/启用/降级/恢复/部分突发/空指针）+
判决通道 7 例；端口对与真实 TX 路径**无自动化测试**（本机单网卡）。
上线前需在双口或 veth 环境做 `drop` 规则端到端验证——已写进文档。

验证：68/68（新增 1 个测试组）、零警告、ASan+UBSan 全绿；
`pcap_replay` 与 IDS 集成测试全过（旁路默认不变）。

---

### 1.59 阶段 52：`reject` 实现（2026-12-05）

| 内容 | 说明 |
|------|------|
| 判决 | `NONE < PASS < REJECT < DROP`；drop 压过 reject（静默阻断不需要通知） |
| 两道闸 | `[ips] reset_on_reject = false`（默认）+ `ips_policy_send_reset()`（需启用且未降级）；**阻断不依赖它们** |
| 组包 | `src/ips/ips_reset.{c,h}`：Ethernet(+VLAN)/IPv4/TCP 纯字节拼装，MAC+IP+端口互换，`seq = 原seq + 载荷长度`，`ack = 原seq`，两个校验和 |
| 范围 | 仅 IPv4/TCP；UDP reject 等同 drop（ICMP 未实现，已记录） |
| 健壮性 | 缓冲不足/缺 MAC → 返回 0，不生成半截包；发送路径全部 NULL 检查 |

**测试**：`test_ips_policy` 7 例，其中组包测试用**接收端算法重算校验和**（结果为 0），
覆盖 RST-only / VLAN / 缓冲不足 / 缺 MAC。`test_ids_engine` 增加 reject 与
"drop 压过 reject"两条判决。

**未验证**：RST 的真实发送（mbuf 分配 + TX）与第 2 步同样受限（无双口环境）。

验证：68/68、零警告、ASan+UBSan 全绿。

---

### 1.60 阶段 53：阻断后的流状态（2026-12-05）

| 内容 | 说明 |
|------|------|
| 流级阻断 | `dpi_flow_entry.ips_blocked`（存判决）；被阻断的流**不再匹配**，判决沿用 |
| 粘性 | 阻断不因后续包不匹配或 `pass` 而解除；持续到流超时 |
| 判决来源 | `dpi_packet_result.ips_verdict`：流已阻断取存储值，否则取引擎 last_verdict |
| 门控 | `dpi_flow_set_enforcement()` ← `[ips] enabled` + `[ips] flow_block`（默认 true）；不启用时 `ips_blocked` 恒 0 |
| 统计 | 关闭时日志输出 `blocked flows N` |

**行为差异**（关键）：关闭 flow_block 时，同一连接的第 2 个包只要不命中就**转发**——
连接会继续；开启后整条流被阻断。

**测试边界**：置位与短路跨流表/引擎/包处理三层，本轮无自动化测试（需能跑 DPDK 流表的
集成环境）。可单测的部分已覆盖（判决优先级、策略门控、RST 组包），限制与 §28.4 同源。

验证：68/68、零警告。

---

### 1.61 阶段 54：IPS 干跑验证（2026-12-05）

先确认环境：无 root（`id -u`=1000、无免密 sudo）⇒ **建不了 veth、绑不了 DPDK 设备**，
双口端到端验证在本机不可能，已如实记录。

改为验证"决策链路"：`pcap_replay` 新增 `[ips]` 干跑模式，走真实流表 + 真实规则 + 真实策略，
仅把 TX 换成计数。这样覆盖了上一节唯一缺测的部分——**粘性流阻断**。

| 抓包（4 包一条流） | flow_block=true | false |
|------|------|------|
| ① 匹配 alert | 转发 | 转发 |
| ② 匹配 drop | 丢弃 + 记住 | 丢弃 |
| ③ 不匹配 | **丢弃**（不再匹配） | 转发 |
| ④ 不匹配 | 丢弃 | 丢弃（窗口仍有旧字节） |

新增集成测试 `integration_ids_ips_dryrun`（5 条断言）。

**测试自身踩的坑**：第一版 pcap 序号非累积（1000/1024/1048/1072 而载荷长度不同），
重组器当作空洞持有，判决延迟一个包——测试"通过"但测错了东西。改累积序号后
才看到真实行为，也发现"关闭阻断只丢一个包"的预期是错的（窗口语义）。

验证：69/69（新增 1 个集成测试）、零警告。

---

### 1.62 阶段 55：双口验证脚本（2026-12-05）

`tests/integration/test_ids_ips_inline.sh`：在有 root + 两个端口的机器上验证
IPS 真的生效；本机无 root，脚本以 **退出码 77 跳过**（meson 显示 `Skipped: 1`），
把"需要硬件"留在流水线里。

| 组 | 断言 |
|----|------|
| A 旁路 | `ips.enabled=false` 时匹配 drop 规则的包**也不出现在对端**（默认安全） |
| B 转发 | 内联模式下不匹配的包出现在对端 |
| C 粘性阻断 | 随后不匹配的包不再出现；日志 `blocked flows 1` |
| D reject | `reset_on_reject=true` 时对端出现 TCP RST |

实现用 `net_af_packet` PMD（无需 IOMMU/设备绑定），拓扑为两对 veth；真实网卡可用
`DPI_IPS_INGRESS/EGRESS(_PEER)` 环境变量指定。

**脚本自身踩的坑**：`trap cleanup EXIT` 会吞掉 `exit 77`，必须 `local rc=$?` 后
`exit "$rc"` 才能保住退出码——否则"跳过"会变成"通过"。

验证：69/69 + 1 skipped、零警告。

---

### 1.63 阶段 56：WSL 里真的跑起来了（2026-12-05）

纠正上一节的结论：**WSL 可以验证**（`wsl -u root`、veth、`net_af_packet` PMD 都可用）。

| 项 | 结果 |
|----|------|
| 双端口 + 内联启动 | ✅ `IPS inline: 0 -> 1, drop enabled` |
| 旁路组（A） | ✅ 匹配 drop 规则的包不出现在对端 |
| 转发 + TX | ✅ 对端抓到帧 |
| 注入触发 IDS | ❌ 在线注入不被看见（同一份帧离线回放能命中） |

**脚本修掉 6 个缺陷**：接口名超 15 字符、`-l 0` 无 worker lcore、`mbuf_data_size`
不足（af_packet 需 2016 B）、应用参数未放到 `--` 之后、注入 seq 非累积、
file-prefix 未按轮唯一。

**定位结论**：逐层排除后，问题不在 DPI 代码——离线回放同一份帧正常（`detected=1 proto=7`
→ 告警），普通 AF_PACKET socket 能在 `dpi-in` 上收到注入帧（3/3），`PROMISC` 已由
DPDK 置位；但 **DPDK `net_af_packet` 端口只收到内核自身的 IPv6 组播，收不到对端注入的
单播/广播帧**（零 `dbgflow` 输出）。这是 WSL 的 PMD/环形缓冲限制。真机验证需
vfio/igb_uio + 真实网卡，或裸机 Linux 上的 veth + af_packet。

---

---

## 2. 开发项一：file_restore_main.c

> **实现状态（2026-12-01）✅**：入口已实现并完成 Phase 1 打通——
> `ipc_multi_ring_init_secondary` 连接全部 worker ring（`-n/--num-workers`
> 需与 Primary worker 数一致，默认 4）、`fr_process_step` 经
> `ipc_multi_ring_recv_any` 轮询消费（64KB 平坦缓冲按类型分发）、
> FILE_COMPLETE 响应通道移除（单消费者 ring 属 Secondary）。
> 下方 2.2–2.5 为当时的设计记录，实际实现与设计的差异以上述为准。

### 2.1 概述

实现文件还原进程的独立入口点，补齐架构缺失的核心部分。

**优先级：最高（架构完整性问题）**

### 2.2 设计决策

#### 2.2.1 进程启动方式

| 决策 | 选择 | 说明 |
|------|------|------|
| 启动模式 | 脚本统一启动（主要）+ 手动独立启动（调试） | 符合DPDK多进程管理惯例 |

#### 2.2.2 进程生命周期

| 决策 | 选择 | 说明 |
|------|------|------|
| Primary退出时 | Secondary跟随退出 | DPDK共享内存依赖Primary |
| 信号处理 | 捕获并设置标志位 | 主循环检查`g_quit`标志退出 |
| 退出清理 | 完成当前文件处理后退出 | 避免文件损坏 |

#### 2.2.3 初始化与连接

| 决策 | 选择 | 说明 |
|------|------|------|
| Ring连接 | 带超时重试（默认10秒） | 兼容Primary启动时序 |
| Ring命名 | 基于`--file-prefix`动态生成 | 支持多实例部署 |
| 超时配置 | 配置文件指定，默认10秒 | `file_restore.connect_timeout` |

#### 2.2.4 消息处理

| 决策 | 选择 | 说明 |
|------|------|------|
| 处理模式 | 单线程串行处理 | 简单可靠，符合当前规模 |
| 代码复用 | 调用`fr_process_step()` | 已有完整实现 |
| 轮询超时 | 固定100ms | 平衡响应性和CPU占用 |

#### 2.2.5 配置与日志

| 决策 | 选择 | 说明 |
|------|------|------|
| 输出目录 | 命令行 > 配置文件 > 默认值 | 混合模式，灵活配置 |
| 日志配置 | 配置文件默认 + 命令行覆盖 | `-v`(DEBUG), `-q`(ERROR) |
| 统计信息 | 定期日志输出 + SIGUSR1触发 | 每60秒或按需 |

#### 2.2.6 错误处理

| 退出码 | 说明 |
|--------|------|
| 1 | 配置文件错误 |
| 2 | DPDK EAL初始化失败 |
| 3 | Ring连接超时 |
| 4 | 输出目录不可写 |

### 2.3 启动脚本设计

```bash
# scripts/start.sh - 服务化脚本
./start.sh start        # 启动两个进程
./start.sh stop         # 停止两个进程
./start.sh status       # 检查进程状态
./start.sh restart      # 重启
./start.sh start dpi    # 仅启动Primary（调试用）
./start.sh start file_restore  # 仅启动Secondary（调试用）
```

**脚本职责：**

1. 检查大页配置
2. 检查DPDK网卡绑定
3. 按顺序启动进程（Primary先，Secondary后）
4. 记录PID文件（`/var/run/dpi_main.pid`, `/var/run/file_restore.pid`）
5. 监控Primary进程，退出时杀死Secondary

### 2.4 命令行参数

```bash
# DPDK参数由脚本封装
./build/file_restore_main \
    -c 0xF0 -n 4 \              # DPDK参数（脚本传入）
    --file-prefix=dpi_engine \  # 必须与Primary一致
    --proc-type=secondary \     # 固定为secondary
    -- \                        # 分隔符
    -c /etc/dpi/dpi_engine.conf \  # 应用参数
    -o /var/dpi_files \            # 输出目录
    -v                               # 详细日志
```

### 2.5 主循环伪代码

```c
volatile sig_atomic_t g_quit = 0;

void signal_handler(int sig) {
    g_quit = 1;
}

int main(int argc, char *argv[]) {
    fr_process_ctx_t ctx;
    int ret;

    /* 1. 解析应用参数 */
    ret = parse_app_args(argc, argv);
    if (ret != 0) return ret;

    /* 2. 初始化日志 */
    log_init(config.log_file, config.log_level);

    /* 3. 初始化DPDK EAL（Secondary模式）*/
    ret = rte_eal_init(argc, argv);
    if (ret < 0) {
        LOG_ERROR("DPDK EAL init failed");
        return 2;
    }

    /* 4. 注册信号处理 */
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    signal(SIGUSR1, stats_handler);

    /* 5. 连接IPC Ring（带超时）*/
    ret = connect_ring_with_timeout(config.ring_name, config.connect_timeout);
    if (ret != 0) {
        LOG_ERROR("Ring connection timeout");
        return 3;
    }

    /* 6. 初始化文件还原上下文 */
    ret = fr_process_init(&ctx);
    if (ret != 0) return ret;

    /* 7. 主循环 */
    while (!g_quit) {
        ret = fr_process_step(&ctx, 100);  /* 100ms超时 */
        if (ret != DPI_SUCCESS && ret != DPI_TIMEOUT) {
            LOG_ERROR("Process step failed: %d", ret);
        }

        /* 定期统计输出 */
        if (stats_timer_expired()) {
            log_stats(&ctx);
        }
    }

    /* 8. 清理退出 */
    LOG_INFO("Shutting down...");
    fr_process_cleanup(&ctx);
    rte_eal_cleanup();

    return 0;
}
```

### 2.6 影响文件

| 文件 | 操作 | 说明 |
|------|------|------|
| `src/main/file_restore_main.c` | 新增 | Secondary进程入口 |
| `scripts/start.sh` | 新增 | 服务化启动脚本 |
| `config/dpi_engine.conf` | 修改 | 添加`[file_restore]`配置段 |
| `tests/integration/test_file_restore.sh` | 新增 | 集成测试脚本 |

---

## 3. 开发项二：IPv6支持

> **实现状态（2026-12-01）✅**：核心数据结构（`dpi_ip_addr`/`flow_key`）、
> 哈希（SipHash v6 分支）、nDPI 检测路径、IPC 五元组、流方向检测在
> 阶段 1 及更早已就绪；扩展头解析与分片识别+守卫见 1.4 节（`4f9953d`）。
> 本节 3.2.2/3.2.4 与实际不符处以 `include/dpi_ip_types.h` 实现为准
> （哈希在 `src/common/utils.c`，格式化用 `dpi_ip_addr_str`）。
> 下方 3.2.5 扩展头设计已按「防护+拒绝截断链」实现；3.2.6 的
> detect_ipv4/ipv6 封装未采用（`dpi_process_packet` 统一路径已覆盖）；
> 3.2.7 的 `enable_ipv6` 开关未实现（无场景需求）。遗留到阶段 3：
> 分片重组、DNS AAAA 响应 IP 提取、元数据日志五元组、
> `dpi_mbuf_get_type` IPv6 细分。

### 3.1 概述

添加完整的IPv6协议支持，使DPI引擎能够处理IPv6流量。

**优先级：高（现代网络必备）**

### 3.2 设计决策

#### 3.2.1 核心数据结构

**统一地址结构：**

```c
/* src/include/dpi_types.h */

struct dpi_ip_addr {
    uint8_t family;  /* AF_INET 或 AF_INET6 */
    union {
        uint32_t v4;
        uint8_t v6[16];
    };
};

/* 改造后的flow_key */
struct flow_key {
    struct dpi_ip_addr src_ip;  /* 替换原 uint32_t */
    struct dpi_ip_addr dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  protocol;
    uint8_t  reserved;
    uint16_t vlan_id;
} __attribute__((packed));

/* 改造后的dpi_pkt_info */
struct dpi_pkt_info {
    /* L2 info - 不变 */
    const struct rte_ether_hdr *eth_hdr;
    uint16_t eth_type;
    uint16_t vlan_id;
    uint8_t  vlan_count;

    /* L3 info - 统一地址 */
    struct dpi_ip_addr src_ip;     /* 替换 */
    struct dpi_ip_addr dst_ip;     /* 替换 */
    uint8_t  l3_proto;             /* 4=IPv4, 6=IPv6 */
    uint8_t  ttl;
    uint8_t  l3_hdr_len;
    uint8_t  next_proto;

    /* L4 info - 不变 */
    const void *l4_hdr;
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t l4_len;
    uint8_t  tcp_flags;

    /* Payload */
    const uint8_t *payload;
    uint32_t payload_len;

    /* Flow key */
    struct flow_key key;

    /* Metadata */
    enum dpi_pkt_type pkt_type;
    uint32_t pkt_len;
    bool is_fragment;
    bool is_first_fragment;
};
```

#### 3.2.2 哈希函数

**分支处理策略：**

```c
/* src/dpi/dpi_flow.c */

static inline uint64_t flow_key_hash(const struct flow_key *key) {
    uint64_t hash;

    if (key->src_ip.family == AF_INET) {
        /* IPv4快速路径：XOR哈希 */
        hash = key->src_ip.v4 ^ key->dst_ip.v4;
        hash ^= (key->src_port << 16) | key->dst_port;
        hash ^= key->protocol;
    } else {
        /* IPv6：SipHash（抗哈希碰撞攻击）*/
        hash = siphash64(key->src_ip.v6, 16, SIPHASH_KEY);
        hash ^= siphash64(key->dst_ip.v6, 16, SIPHASH_KEY);
        hash ^= (key->src_port << 16) | key->dst_port;
        hash ^= key->protocol;
    }

    return hash;
}
```

#### 3.2.3 流表组织

| 决策 | 选择 | 说明 |
|------|------|------|
| 表结构 | 单表统一 | IPv4/IPv6共享同一张哈希表 |

#### 3.2.4 地址格式化

```c
/* src/common/utils.c */

const char *dpi_ip_addr_str(const struct dpi_ip_addr *addr,
                             char *buf, size_t size) {
    if (addr->family == AF_INET) {
        struct in_addr v4 = { .s_addr = addr->v4 };
        return inet_ntop(AF_INET, &v4, buf, size);
    } else {
        return inet_ntop(AF_INET6, addr->v6, buf, size);
    }
}

/* 使用示例 */
char src_str[INET6_ADDRSTRLEN];
dpi_ip_addr_str(&info->src_ip, src_str, sizeof(src_str));
```

#### 3.2.5 IPv6扩展头处理

| 决策 | 选择 | 说明 |
|------|------|------|
| 扩展头解析 | 选择性解析 | 仅处理分片扩展头，其他跳过 |

```c
/* src/dpdk/dpdk_mbuf.c */

static int parse_ipv6_ext(const struct rte_mbuf *mbuf, uint16_t offset,
                           struct dpi_pkt_info *info) {
    uint8_t next_hdr = info->next_proto;

    while (is_extension_header(next_hdr)) {
        const uint8_t *ext_hdr;
        uint8_t hdr_len;

        ext_hdr = rte_pktmbuf_mtod_offset(mbuf, const uint8_t *, offset);

        if (next_hdr == IPPROTO_FRAGMENT) {
            /* 分片头必须解析 */
            info->is_fragment = true;
            info->fragment_id = rte_be_to_cpu_32(*(uint32_t *)(ext_hdr + 4));
            info->fragment_offset = (rte_be_to_cpu_16(*(uint16_t *)(ext_hdr + 2)) & 0xFFF8) >> 3;
            info->is_first_fragment = (info->fragment_offset == 0);
        }

        next_hdr = ext_hdr[0];
        hdr_len = 8;  /* 分片头固定8字节 */
        offset += hdr_len;
    }

    info->next_proto = next_hdr;
    return parse_l4(mbuf, offset, info);
}
```

#### 3.2.6 协议检测封装

```c
/* src/dpi/dpi_engine.c */

int dpi_engine_detect(dpi_engine_t *engine,
                       const struct dpi_pkt_info *info,
                       struct dpi_proto_info *proto) {
    /* 内部处理IPv4/IPv6差异 */
    if (info->l3_proto == 4) {
        return detect_ipv4(engine, info, proto);
    } else if (info->l3_proto == 6) {
        return detect_ipv6(engine, info, proto);
    }
    return -DPI_EINVAL;
}
```

#### 3.2.7 配置项

```ini
; config/dpi_engine.conf
[dpi]
enable_ipv6 = true   ; IPv6开关，默认开启
```

### 3.3 渐进式改造计划

#### 阶段1：核心数据结构（预计2天）

| 文件 | 改动 |
|------|------|
| `src/include/dpi_types.h` | 添加 `dpi_ip_addr`，修改 `flow_key` |
| `src/dpdk/dpdk_mbuf.h` | 修改 `dpi_pkt_info` |
| `src/dpdk/dpdk_mbuf.c` | 完善 `parse_ipv6()`，实现扩展头解析 |
| `src/dpi/dpi_flow.c` | 修改哈希函数 |

#### 阶段2：协议解析（预计2天）

| 文件 | 改动 |
|------|------|
| `src/dpi/dpi_engine.c` | IPv6检测封装 |
| `src/metadata/meta_http.c` | IPv6地址格式化适配 |
| `src/metadata/meta_tls.c` | 同上 |
| `src/metadata/meta_dns.c` | IPv6响应IP处理 |

#### 阶段3：IPC（预计1天）

| 文件 | 改动 |
|------|------|
| `src/ipc/ipc_msg.c/h` | IPC消息支持IPv6流key |

#### 阶段4：测试（预计2天）

| 文件 | 改动 |
|------|------|
| `tests/unit/test_ipv6_parse.c` | 新增单元测试 |
| `tests/unit/test_ipv6_hash.c` | 哈希函数测试 |
| `tests/integration/test_ipv6.sh` | 集成测试 |

### 3.4 影响文件汇总

| 文件 | 操作 | 说明 |
|------|------|------|
| `src/include/dpi_types.h` | 修改 | 核心数据结构 |
| `src/dpdk/dpdk_mbuf.h` | 修改 | 包解析结构 |
| `src/dpdk/dpdk_mbuf.c` | 修改 | IPv6解析实现 |
| `src/dpi/dpi_flow.c` | 修改 | 哈希函数 |
| `src/dpi/dpi_flow.h` | 修改 | 流表API |
| `src/dpi/dpi_engine.c` | 修改 | 检测封装 |
| `src/metadata/meta_*.c` | 修改 | 地址格式化 |
| `src/ipc/ipc_msg.h` | 修改 | IPC消息结构 |
| `tests/unit/test_ipv6_*.c` | 新增 | 单元测试 |

---

## 4. 开发项三：SMTP/FTP元数据提取 ✅ 已完成

### 4.1 概述

扩展元数据提取模块，支持SMTP和FTP协议的安全审计需求。

**优先级：中（功能增强）**

**状态：已完成 (2026-06-01)**

实现内容：
- `meta_smtp_process_packet()` - SMTP状态机解析
- `meta_ftp_process_packet()` - FTP状态机解析
- 集成到 `dpi_main.c` 主循环
- 单元测试：SMTP 23个、FTP 33个，全部通过

### 4.2 SMTP元数据

#### 4.2.1 数据结构

```c
/* src/include/dpi_types.h */

enum smtp_auth_method {
    SMTP_AUTH_NONE = 0,
    SMTP_AUTH_PLAIN,
    SMTP_AUTH_LOGIN,
    SMTP_AUTH_CRAM_MD5,
    SMTP_AUTH_DIGEST_MD5,
    SMTP_AUTH_XOAUTH2,
    SMTP_AUTH_OTHER,
};

struct dpi_meta_smtp {
    struct dpi_metadata_hdr hdr;
    char mail_from[256];       /* MAIL FROM地址 */
    char rcpt_to[1024];        /* RCPT TO地址列表（分号分隔） */
    char subject[512];         /* 邮件主题 */
    char auth_user[128];       /* AUTH登录用户名 */
    char client_id[256];       /* EHLO客户端标识 */
    char server_id[256];       /* 服务器220响应标识 */
    uint32_t mail_size;        /* 邮件大小（如有SIZE命令） */
    uint8_t  auth_method;      /* 认证方法枚举 */
    uint8_t  use_tls;          /* STARTTLS标志 */
    uint8_t  login_success;    /* 登录是否成功 */
};
```

#### 4.2.2 设计决策

| 决策项 | 选择 | 说明 |
|--------|------|------|
| 提取时机 | 阶段提取 | 连接、EHLO、认证、DATA结束 |
| 多邮件处理 | 追加模式 | 每封邮件独立记录 |
| 认证方法 | 枚举识别 | PLAIN、LOGIN、CRAM-MD5等 |
| Subject提取 | 简单提取 | 不处理MIME编码 |

#### 4.2.3 提取阶段

| 阶段 | 触发条件 | 提取内容 |
|------|----------|----------|
| 连接建立 | 220响应 | server_id |
| EHLO/HELO | EHLO命令 | client_id |
| 认证完成 | 235响应 | auth_user, auth_method |
| DATA结束 | 250响应 | mail_from, rcpt_to, subject, mail_size |

### 4.3 FTP元数据

#### 4.3.1 数据结构

```c
/* src/include/dpi_types.h */

struct dpi_meta_ftp {
    struct dpi_metadata_hdr hdr;
    char username[128];         /* USER命令 */
    char client_id[256];        /* 客户端SYST响应 */
    char server_id[256];        /* 服务器220响应 */
    char filename[512];         /* 当前传输文件名 */
    char data_channel_ip[64];   /* 数据通道IP */
    uint16_t data_channel_port; /* 数据通道端口 */
    uint64_t file_size;         /* 文件大小 */
    uint32_t bytes_transferred; /* 已传输字节 */
    uint8_t  transfer_type;     /* ASCII=0, BINARY=1 */
    uint8_t  transfer_dir;      /* DOWNLOAD=0, UPLOAD=1 */
    uint8_t  passive_mode;      /* PASV=1, PORT=0 */
    uint8_t  login_success;     /* 登录是否成功 */
};
```

#### 4.3.2 设计决策

| 决策项 | 选择 | 说明 |
|--------|------|------|
| 提取时机 | 传输结束提取 | 226响应时提取 |
| 密码处理 | 不记录 | 符合安全合规要求 |
| 数据通道解析 | PASV和PORT都解析 | 覆盖两种模式 |
| 数据连接关联 | IP端口关联 | 上层系统合并 |
| 状态机 | 依赖nDPI | 复用解析结果 |

#### 4.3.3 PASV/PORT解析

```c
/* src/metadata/meta_ftp.c */

/* PASV响应解析: 227 Entering Passive Mode (h1,h2,h3,h4,p1,p2) */
static int parse_pasv_response(const char *resp, struct dpi_meta_ftp *ftp) {
    int h1, h2, h3, h4, p1, p2;
    if (sscanf(resp, "227 Entering Passive Mode (%d,%d,%d,%d,%d,%d)",
               &h1, &h2, &h3, &h4, &p1, &p2) == 6) {
        snprintf(ftp->data_channel_ip, sizeof(ftp->data_channel_ip),
                 "%d.%d.%d.%d", h1, h2, h3, h4);
        ftp->data_channel_port = p1 * 256 + p2;
        ftp->passive_mode = 1;
        return 0;
    }
    return -1;
}

/* PORT命令解析: PORT h1,h2,h3,h4,p1,p2 */
static int parse_port_command(const char *cmd, struct dpi_meta_ftp *ftp) {
    int h1, h2, h3, h4, p1, p2;
    if (sscanf(cmd, "PORT %d,%d,%d,%d,%d,%d",
               &h1, &h2, &h3, &h4, &p1, &p2) == 6) {
        snprintf(ftp->data_channel_ip, sizeof(ftp->data_channel_ip),
                 "%d.%d.%d.%d", h1, h2, h3, h4);
        ftp->data_channel_port = p1 * 256 + p2;
        ftp->passive_mode = 0;
        return 0;
    }
    return -1;
}
```

### 4.4 通用扩展

#### 4.4.1 metadata_result_t扩展

```c
/* src/metadata/metadata_extract.h */

typedef struct metadata_result {
    enum dpi_meta_type type;
    union {
        struct dpi_meta_http http;
        struct dpi_meta_tls tls;
        struct dpi_meta_dns dns;
        struct dpi_meta_smtp smtp;  /* 新增 */
        struct dpi_meta_ftp ftp;    /* 新增 */
    } data;
} metadata_result_t;
```

#### 4.4.2 元数据类型枚举

```c
/* src/include/dpi_types.h */

enum dpi_meta_type {
    DPI_META_HTTP = 1,
    DPI_META_TLS,
    DPI_META_DNS,
    DPI_META_SMTP,   /* 新增 */
    DPI_META_FTP,    /* 新增 */
    DPI_META_SSH,    /* 预留 */
    DPI_META_MAX,
};
```

### 4.5 影响文件汇总

| 文件 | 操作 | 说明 |
|------|------|------|
| `src/include/dpi_types.h` | 修改 | 添加SMTP/FTP结构定义 |
| `src/metadata/meta_smtp.h` | 新增 | SMTP提取接口 |
| `src/metadata/meta_smtp.c` | 新增 | SMTP提取实现 |
| `src/metadata/meta_ftp.h` | 新增 | FTP提取接口 |
| `src/metadata/meta_ftp.c` | 新增 | FTP提取实现 |
| `src/metadata/metadata_extract.c` | 修改 | 分发逻辑扩展 |
| `tests/unit/test_meta_smtp.c` | 新增 | SMTP单元测试 |
| `tests/unit/test_meta_ftp.c` | 新增 | FTP单元测试 |

---

## 5. 实现优先级与依赖关系

### 5.1 开发顺序

```
优先级1: file_restore_main.c（架构完整性）
    ↓
优先级2: IPv6支持（核心功能）
    ↓
优先级3: SMTP/FTP元数据（功能增强）
```

### 5.2 依赖关系图

```
file_restore_main.c
    ├── 无前置依赖
    └── 后续依赖：测试验证后才能发布

IPv6支持
    ├── 前置依赖：无（可与file_restore_main.c并行）
    └── 影响：几乎所有解析模块

SMTP/FTP元数据
    ├── 前置依赖：无
    └── 建议顺序：在IPv6完成后（地址格式化统一后更简单）
```

### 5.3 时间估算

| 开发项 | 设计 | 实现 | 测试 | 总计 |
|--------|------|------|------|------|
| file_restore_main.c | 已完成 | 2天 | 1天 | 3天 |
| IPv6支持 | 已完成 | 5天 | 2天 | 7天 |
| SMTP/FTP元数据 | 已完成 | 3天 | 2天 | 5天 |
| **总计** | - | **10天** | **5天** | **15天** |

---

## 6. 测试计划

### 6.1 file_restore_main.c测试

> **测试覆盖决策（2026-12-04，smell 报告 W5）**：`src/dpdk/dpdk_port.c` 不设
> 单元测试组——其 11 个 public 函数全部依赖 `rte_*` 运行时（端口初始化/
> 链路状态/队列启停/RSS RETA），可脱离 DPDK 环境的纯逻辑只有一行
> `dpdk_port_is_valid`。该模块由 E2E 与真实/虚拟 NIC 环境覆盖；若未来
> 出现实质性的纯逻辑（如配置状态机），再按"拆出可测函数补单测"处理。

#### 单元测试

| 测试用例 | 说明 |
|----------|------|
| `test_ring_connection_timeout` | Ring连接超时处理 |
| `test_signal_handling` | 信号捕获和退出 |
| `test_config_parsing` | 配置文件解析 |

#### 集成测试

```bash
# tests/integration/test_file_restore.sh

1. 启动Primary进程
2. 启动Secondary进程
3. 发送测试文件（通过IPC）
4. 验证输出目录文件正确
5. 停止Primary
6. 验证Secondary跟随退出
```

### 6.2 IPv6测试

#### 单元测试

| 测试用例 | 说明 |
|----------|------|
| `test_ipv6_header_parse` | IPv6基本头解析 |
| `test_ipv6_ext_fragment` | 分片扩展头解析 |
| `test_ipv6_hash` | 哈希函数正确性 |
| `test_ip_addr_str` | 地址格式化 |

#### 模拟包测试

```python
# 使用scapy构造IPv6测试包

# IPv6 TCP
ipv6_tcp = Ether()/IPv6(src="2001:db8::1", dst="2001:db8::2")/TCP(dport=80)/Raw("GET /")

# IPv6 UDP
ipv6_udp = Ether()/IPv6(src="2001:db8::1", dst="2001:db8::2")/UDP(dport=53)/DNS()

# IPv6分片包
ipv6_frag = Ether()/IPv6(src="2001:db8::1", dst="2001:db8::2")/IPv6ExtHdrFragment(offset=0, m=1, id=12345)/TCP()
```

### 6.3 SMTP/FTP测试

#### 单元测试

| 测试用例 | 说明 |
|----------|------|
| `test_parse_pasv_response` | PASV响应解析 |
| `test_parse_port_command` | PORT命令解析 |
| `test_extract_smtp_subject` | Subject提取 |
| `test_smtp_auth_method` | 认证方法识别 |

#### 模拟流量测试

```python
# SMTP会话模拟
smtp_packets = [
    "220 server.example.com ESMTP",
    "EHLO client.example.com",
    "250 OK",
    "AUTH LOGIN",
    "334 VXNlcm5hbWU6",
    "dXNlcg==",
    "334 UGFzc3dvcmQ6",
    "cGFzcw==",
    "235 Authentication successful",
    "MAIL FROM:<sender@example.com>",
    "250 OK",
    "RCPT TO:<recipient@example.com>",
    "250 OK",
    "DATA",
    "354 End data with <CR><LF>.<CR><LF>",
    "Subject: Test Email\r\n\r\nHello\r\n.",
    "250 OK: queued",
]

# FTP会话模拟
ftp_packets = [
    "220 FTP Server ready",
    "USER admin",
    "331 Password required",
    "PASS ****",
    "230 User logged in",
    "PASV",
    "227 Entering Passive Mode (192,168,1,100,195,21)",
    "RETR test.txt",
    "150 Opening BINARY mode data connection",
    "226 Transfer complete",
]
```

---

## 7. 风险评估

### 7.1 技术风险

| 风险 | 级别 | 缓解措施 |
|------|------|----------|
| IPv6改造引入回归bug | 高 | 分阶段改造，每阶段完整测试 |
| DPDK Secondary进程稳定性 | 中 | 充分测试异常场景（Primary崩溃等） |
| SMTP/FTP协议兼容性 | 中 | 参考nDPI实现，使用标准测试用例 |

### 7.2 进度风险

| 风险 | 级别 | 缓解措施 |
|------|------|----------|
| 时间估算乐观 | 中 | 预留20%缓冲时间 |
| 依赖问题（DPDK版本等） | 低 | 开发前验证环境 |

### 7.3 质量风险

| 风险 | 级别 | 缓解措施 |
|------|------|----------|
| 测试覆盖不足 | 中 | 要求测试覆盖率 >= 80% |
| 内存泄漏 | 中 | valgrind检测数据面代码 |

---

## 附录A：配置文件模板

```ini
; config/dpi_engine.conf - 完整配置模板

[dpdk]
ports = 0,1
rx_queues = 2
tx_queues = 2
hugepage_path = /dev/hugepages

[dpi]
enable_ipv6 = true
flow_timeout_tcp = 300
flow_timeout_udp = 30

[flow_table]
max_flows = 1000000
hash_buckets = 65536

[metadata]
# Per-flow state pool size (pre-allocated handler states)
state_pool_size = 50000

# Structured metadata output directory (one JSONL file per worker,
# file name carries the start timestamp; empty = output disabled)
# output_dir = /var/log/dpi/metadata

[file_restore]
enabled = true
output_dir = /var/dpi_files
max_file_size = 1073741824
max_concurrent_files = 1000
connect_timeout = 10
log_level = INFO
log_file = /var/log/dpi_file_restore.log
stats_interval = 60

[log]
level = INFO
file = /var/log/dpi_engine.log
max_size = 104857600
max_files = 10
```

---

## 附录B：文件清单汇总

### 新增文件

| 文件 | 说明 |
|------|------|
| `src/main/file_restore_main.c` | Secondary进程入口 |
| `scripts/start.sh` | 服务化启动脚本 |
| `src/metadata/meta_smtp.h` | SMTP元数据接口 |
| `src/metadata/meta_smtp.c` | SMTP元数据实现 |
| `src/metadata/meta_ftp.h` | FTP元数据接口 |
| `src/metadata/meta_ftp.c` | FTP元数据实现 |
| `tests/unit/test_ipv6_parse.c` | IPv6解析测试 |
| `tests/unit/test_ipv6_hash.c` | IPv6哈希测试 |
| `tests/unit/test_meta_smtp.c` | SMTP元数据测试 |
| `tests/unit/test_meta_ftp.c` | FTP元数据测试 |
| `tests/integration/test_file_restore.sh` | 文件还原集成测试 |
| `tests/integration/test_ipv6.sh` | IPv6集成测试 |

### 修改文件

| 文件 | 说明 |
|------|------|
| `src/include/dpi_types.h` | 核心数据结构（IPv6、SMTP、FTP） |
| `src/dpdk/dpdk_mbuf.h` | 包解析结构 |
| `src/dpdk/dpdk_mbuf.c` | IPv6解析实现 |
| `src/dpi/dpi_flow.c` | 哈希函数 |
| `src/dpi/dpi_flow.h` | 流表API |
| `src/dpi/dpi_engine.c` | IPv6检测封装 |
| `src/metadata/metadata_extract.c` | 分发逻辑 |
| `src/metadata/metadata_extract.h` | 结果结构扩展 |
| `src/ipc/ipc_msg.h` | IPC消息结构 |
| `config/dpi_engine.conf` | 配置模板 |
| `docs/ARCHITECTURE.md` | 架构文档更新 |

---

## 文档修订历史

| 版本 | 日期 | 作者 | 说明 |
|------|------|------|------|
| 1.0 | 2026-06-01 | Claude | 初始版本 |
| 1.10 | 2026-12-01 | GLM | 阶段 8 完成：fr 完成状态结构化输出（fr_output JSONL）、元数据输出按大小轮转（1.10 节） |
