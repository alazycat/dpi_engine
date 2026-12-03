# 模糊测试（fuzzing）

> 目标：为解析/解包这类**直接吃不可信字节**的代码提供持续崩溃挖掘。
> 当前覆盖 L2 归档解包（`src/scan/scan_unpack.c`）；同一套骨架可 5 行接入新目标。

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

## 6. 已跑结果

| 日期 | 目标 | 输入数 | 结果 |
|---|---|---|---|
| 2026-12-04 | `fuzz_scan_unpack` | 20 000（ASan+UBSan+LSan） | 0 crash / 0 timeout / 0 failure，~487 exec/s |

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

在 `tests/fuzz/meson.build` 的 `fuzz_targets` 字典里加一行即可。建议后续目标：`parser/http_parser.c`（chunked 解码历史上出过两次缺陷）、`scan_l0`、`meta_*` 各协议解析器。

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
