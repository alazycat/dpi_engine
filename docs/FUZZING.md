# 模糊测试（fuzzing）

> 目标：为解析/解包这类**直接吃不可信字节**的代码提供持续崩溃挖掘。
> 当前覆盖六个目标：L2 归档解包、共享 HTTP 解析层（含 chunked 两套解码）、L0 文件检测、L3 敏感数据扫描、11 个协议元数据解析器、魔数表。
> 同一套骨架可 5 行接入新目标。

## 1. 为什么是自研 driver

参考环境（WSL Ubuntu 24.04）只有 gcc：没有 `clang`，因此没有 libFuzzer 的覆盖率反馈，也没有 `afl-fuzz`。

| 方案 | 状态 | 结论 |
|---|---|---|
| libFuzzer（clang） | 环境无 clang | 保留入口点：每个目标同时导出 `LLVMFuzzerTestOneInput`，装了 clang 的机器可直接拿覆盖率引导 |
| AFL++ | 未安装 | 同上，不做运行时改造 |
| 自研 fork+mutation driver | **采用** | 无外部依赖，配合 ASan/UBSan/LSan 仍能抓到内存错误、UB、泄漏与挂死 |

诚实边界：无覆盖率反馈的变异效率远低于 libFuzzer，**它只能证明「没崩」，不能算作覆盖率的替代**。它的价值在于零安装成本 + 可进 CI + 与 sanitizer 组合后仍能挖出真问题（本 harness 自身在开发期就被它抓到 2 个越界写/读）。

## 2. 快速开始

```bash
# 构建 + 跑 20000 个输入（ASan + UBSan 全开）
scripts/run_fuzz.sh

# 三个目标各跑 20000 个输入
TARGET=all scripts/run_fuzz.sh 20000

# 指定输入数与随机种子（可复现）
scripts/run_fuzz.sh 200000 -s 1234

# 只跑内置语料的未变异自检（验证 harness 真的走到了解包路径）
FUZZ_REPORT_STATS=1 scripts/run_fuzz.sh 0 -V
```

自检输出应能看到非零 `children=`（归档解出了子文件），嵌套 zip 语料还会显示 `identified=2`（父子两级都被处理）：

```
[fuzz] stats: identified=2 unpacked=2 children=4 dropped=0 skipped=1 bytes=507 bombs=0 encrypted=0 truncated=0 errors=0
```

发现物默认写入 `fuzz-findings/crash-<target>-<seq>-sig<N>.bin`，可直接作为输入复现：

```bash
./build-fuzz/tests/fuzz/fuzz_scan_unpack -n 1 -c fuzz-findings/
```

## 3. 组件

| 文件 | 职责 |
|---|---|
| `tests/fuzz/fuzz_driver.c` | 语料装载（目录或内置）、变异、fork 批处理、看门狗、崩溃归因与落地 |
| `tests/fuzz/fuzz_driver.h` | 目标契约：`fuzz_one(data,size)` + `fuzz_get_builtin_seeds()` |
| `tests/fuzz/fuzz_scan_unpack.c` | L2 解包目标 |
| `tests/fuzz/fuzz_http_parser.c` | HTTP 响应/请求头、chunked 批量与流式解码、multipart 定位、header 参数 |
| `tests/fuzz/fuzz_scan_l0.c` | L0 检测：魔数/扩展名/声明类型三方比对、分段熵、摘要信誉 |
| `tests/fuzz/fuzz_scan_dlp.c` | L3 敏感数据扫描：9 条手写扫描器 + 校验算法（身份证/Luhn/日期）+ 关键词表 |
| `tests/fuzz/fuzz_scan_ac.c` | Aho-Corasick 自动机：模式表建表 + 扫描；除崩溃外还断言「上报命中必须真在原位」的语义不变量 |
| `tests/fuzz/fuzz_meta.c` | 11 个协议元数据解析器（HTTP/TLS/DNS/SMTP/FTP/SSH/MySQL/PostgreSQL/Redis/Modbus/MQTT） |
| `tests/fuzz/fuzz_tls_cert.c` | TLS Certificate 消息 + X.509 DER 链解析器：报文框架、DER 前缀、记录流按任意分片喂入；断言解析结果自洽（unparsed 不得带值、有效期不得倒挂、自签必须 subject==issuer） |
| `tests/fuzz/fuzz_file_magic.c` | 魔数表（含非零偏移签名、掩码比较、文本/JSON 启发式、扩展名/MIME 字符串查表） |
| `tests/fuzz/meson.build` | `-Denable_fuzz=true` 时构建 |
| `scripts/run_fuzz.sh` | 一键配置 + 构建 + 运行 |

### driver 设计要点

- **批处理 + 共享内存**：每 `-b N`（默认 16）个输入 fork 一次子进程，子进程把「正在执行第几个」写进 `MAP_SHARED` 槽位；崩溃/超时即可精确定位到那一条输入。逐输入 fork 在 ASan 下只有 ~95 exec/s，批处理后 ~485 exec/s。
- **看门狗**：每个输入 `setitimer(ITIMER_REAL, timeout)`，超时即 SIGALRM 击杀子进程并记为 timeout（附带输入）。
- **sanitizer 友好**：子进程用 `exit()` 而非 `_exit()`，所以 LSan 每批都会检查泄漏；ASan/UBSan 报告会以非零退出码形式被记为 finding。
- **崩溃后清理**：子进程可能残留解包目录，父进程在 finding 之后清理 `/tmp/dpi_fuzz_*`。
- **可复现**：`-s` 固定 xorshift64 状态，同一 seed + 同一语料 = 同一输入序列。

## 4. 语料

无 `-c` 时使用**内置语料**：目标自己用 libarchive 写 API 在内存里生成真实 zip / 嵌套 zip / tar（含符号链接与目录）/ gzip，外加「截断 zip」和「只剩局部头」两个畸形样本。因此 harness 开箱即跑，仓库不放二进制 fixture。

外部语料目录（`-c DIR`）里的每个文件都会被当作种子读入（上限 256KB / 64 个文件）。

## 5. 覆盖了什么

`fuzz_scan_unpack` 的每个输入都会走：

1. `scan_unpack_init()`（配置钳制、临时区建立、启动 sweep）
2. 格式识别（`magic_type_id` 留 0 → 走**头部探测兜底**路径）
3. 打开策略（archive 格式无 `format_raw` / gz-bz2-xz 需 filter 生效）
4. 条目循环（`AE_IFREG` 过滤、加密位、膨胀比、条目/字节配额、截止时间）
5. 平面命名与路径拼接（条目名含 `../`、绝对路径、超长名、控制字符）
6. 流式写盘 + 摘要
7. 子文件回注 → **递归**（sink 内再次调用 `scan_unpack_run`，深度上限 2）
8. refcount 释放与 `scan_unpack_cleanup()`


## 5.1 各目标的调用面

### `fuzz_scan_unpack`

1. `scan_unpack_init()`（配置钳制、临时区建立、启动 sweep）
2. 格式识别（`magic_type_id` 留 0 → 走**头部探测兜底**路径）
3. 打开策略（archive 格式无 `format_raw` / gz-bz2-xz 需 filter 生效）
4. 条目循环（`AE_IFREG` 过滤、加密位、膨胀比、条目/字节配额、截止时间）
5. 平面命名与路径拼接（条目名含 `../`、绝对路径、超长名、控制字符）
6. 流式写盘 + 摘要
7. 子文件回注 → **递归**（sink 内再次调用 `scan_unpack_run`，深度上限 2）
8. refcount 释放与 `scan_unpack_cleanup()`

### `fuzz_http_parser`

单次输入同时喂给：`parse_http_response`、`parse_http_request`、
`http_header_param`、`decode_http_chunked`（定长输出缓冲）、
`http_parse_chunk_size`、`http_chunked_decoder_feed`（流式，切片大小由
输入决定，覆盖跨包分帧）、`find_multipart_file_part`。输入末字节选
mode、前若干字节当载荷，因此变异对六个入口都有意义。

自检输出（`FUZZ_REPORT_STATS=1 ... -V`）应看到解析真的生效：

```
[fuzz] http: status=200 body_off=135 req_off=0 chunked=0 multipart=0 part_file=0 batch_decoded=0 streamed=0
[fuzz] http: status=0 body_off=0 req_off=0 chunked=0 multipart=0 part_file=0 batch_decoded=11 streamed=11
[fuzz] http: status=0 body_off=127 req_off=127 chunked=1 multipart=1 part_file=1 batch_decoded=0 streamed=0
```

### `fuzz_scan_l0`

输入写成文件后走 `scan_l0_run()`：扩展名与声明 MIME 由输入字节选择
（覆盖「扩展名比对」「声明 vs 实际」矩阵），一半输入携带 md5
（覆盖信誉查表），文件名/大小/熵采样上限按输入规模切换。自检输出：

```
[fuzz] l0: verdict=1 reasons=1 magic=1 entropy=0.03
[fuzz] l0: verdict=0 reasons=0 magic=16 entropy=1.01
[fuzz] l0: verdict=1 reasons=1 magic=0 entropy=8.00
```

### `fuzz_scan_dlp`

输入末字节选「L0 报告的 magic type」（文本/未知/归档/可执行），其余字节
作为文件内容，覆盖：二进制类别短路、可打印比例门、9 条扫描器的边界、
校验算法对近邻的拒绝、命中上限与读入上限。自检输出：

```
[fuzz] dlp: magic=41 hits=7 reasons=6 scanned=1 binary_skipped=0
[fuzz] dlp: magic=16 hits=0 reasons=0 scanned=0 binary_skipped=1
[fuzz] dlp: magic=0 hits=4 reasons=3 scanned=1 binary_skipped=0
```

第二条即「魔数为归档 → 不读文件」，第三条是「校验位/Luhn 失败的近邻被拒」。

### `fuzz_meta`

元数据处理器原本只能用 DPDK 内存池分配每流状态（`rte_mempool_create`），
fuzz 进程需要 `rte_eal_init`（hugepage/root）。现由
`metadata_handler_set_allocator()` 注入普通 allocator，无需 EAL：

- 每次迭代选 1 个 handler（每 8 个输入跑全部 11 个）；`process_packet`
  按输入字节切片、方向交替，覆盖两侧状态机与任意帧边界；
- `extract` 对一个零初始化的 `ndpi_flow_struct` 运行（HTTP/TLS/DNS 是
  批量处理器，只有 `extract` 可跑，也一并覆盖）；
- `to_json` 一并调用，覆盖格式化路径。

自检（`FUZZ_REPORT_STATS=1 ... -V`）应看到每个 handler 都真正跑过：

```
[fuzz] meta: SMTP       chunks=1 state=1 type=0 json=166
[fuzz] meta: HTTP       chunks=0 state=0 type=0 json=109
[fuzz] meta: Redis      chunks=1 state=1 type=0 json=80
```

### `fuzz_dpi_ac`（原 `fuzz_scan_ac`，2026-12-08 迁移改名）

输入按 NUL 切分为「模式表 + 干草堆」（空模式终止列表），同时覆盖建表
（字母表压缩/trie/失败链/边布局）与扫描。除崩溃外校验语义不变量：每个
上报命中必须在原位真的是该模式（ASCII 大小写不敏感）——失败链写错会
表现为假阳性而不是线上误报。

```
[fuzz] ac: 0 bogus matches of 12
```

## 6. 已跑结果

| 日期 | 目标 | 输入数 | 结果 |
|---|---|---|---|
| 2026-12-04 | `fuzz_scan_unpack` | 20 000（ASan+UBSan+LSan） | 0 crash / 0 timeout / 0 failure，~487 exec/s |
| 2026-12-04 | `fuzz_http_parser` | 20 000 | 0 crash / 0 timeout / 0 failure，~2 400 exec/s |
| 2026-12-04 | `fuzz_scan_l0` | 20 000 | 0 crash / 0 timeout / 0 failure，~1 660 exec/s |
| 2026-12-04 | `fuzz_scan_dlp` | 20 000 | 0 crash / 0 timeout / 0 failure，~1 540 exec/s |
| 2026-12-04 | `fuzz_meta` | 20 000 | 0 crash / 0 timeout / 0 failure，~1 490 exec/s |
| 2026-12-04 | `fuzz_file_magic` | 20 000 | 0 crash / 0 timeout / 0 failure，~2 690 exec/s |
| 2026-12-04 | `fuzz_scan_ac` | 20 000 | 0 crash / 0 timeout / 0 failure，~1 890 exec/s |
| 2026-12-05 | `fuzz_tls_cert` | 5 000 | 0 crash / 0 timeout / 0 failure，~2 990 exec/s |

开发期 harness 自身被 ASan 抓到 2 个缺陷（内置语料数组少一个槽位越界写；变异器 base/len 取自不同语料下标导致堆越界读），均已修复——这也是检测链路有效的证据。

## 7. 接入新目标

```c
/* tests/fuzz/fuzz_my_target.c */
#include "fuzz_driver.h"

int fuzz_one(const uint8_t *data, size_t size)
{
    /* 调用被测接口；不要 assert 业务结果，崩溃交给 driver 捕获 */
    return 0;
}

void fuzz_get_builtin_seeds(const struct fuzz_seed **seeds, size_t *count)
{
    static const uint8_t seed[] = { /* ... */ };
    static struct fuzz_seed s[1];

    s[0].data = seed;
    s[0].size = sizeof(seed);
    *seeds = s;
    *count = 1;
}

#ifdef FUZZ_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    return fuzz_one(data, size);
}
#endif
```

在 `tests/fuzz/meson.build` 的 `fuzz_targets` 字典里加一行即可。已接入
`scan_unpack` / `http_parser` / `scan_l0` / `scan_dlp` / `meta` / `file_magic`；
当前吃不可信字节的模块已全覆盖。

## 8. 上 clang 后如何切到 libFuzzer

```bash
meson setup build-lf -Denable_fuzz=true -Dc_args=-DFUZZ_LIBFUZZER
# 或手工：
clang -g -O1 -fsanitize=fuzzer,address -DFUZZ_LIBFUZZER \
      tests/fuzz/fuzz_scan_unpack.c -Iinclude -Isrc \
      $(pkg-config --cflags --libs libarchive libdpdk libndpi yara) \
      build/src/libdpi_engine.a -o fuzz_scan_unpack_lf
./fuzz_scan_unpack_lf -max_total_time=600 corpus/
```

注意：`FUZZ_LIBFUZZER` 与 `FUZZ_STANDALONE` 互斥——后者由 meson 自动加上，手工编译时不要定义。
