# DPI引擎项目 - Claude开发指南

## 项目概述

DPI引擎是一个基于DPDK的高性能应用层协议解析引擎，使用C语言实现。

### 核心功能
| 功能 | 说明 |
|------|------|
| **DPI（深度包检测）** | 识别应用层协议（HTTP、TLS、DNS等450+协议） |
| **元数据提取** | 提取HTTP URL、TLS证书、DNS查询等关键信息 |
| **文件还原** | 独立进程重组和还原传输文件 |

### 关键约束
- **文件还原功能必须在独立进程中运行**，与DPI和元数据提取不在同一流程
- 主进程与文件还原进程通过DPDK Ring进行高性能IPC通信
- 底层数据包收发使用DPDK

---

## 技术栈

| 组件 | 技术 | 版本/说明 |
|------|------|----------|
| 语言 | C | C11标准 |
| 收发包框架 | DPDK | >= 21.11 |
| 协议解析 | nDPI | >= 5.0（450+协议支持） |
| 进程通信 | DPDK Ring | 无锁环形队列 |
| 构建系统 | Meson + Ninja | DPDK官方推荐 |
| 内存管理 | DPDK hugepage | 共享内存 |
| 日志 | 自研模块 | 类似syslog格式 |

### 进程模型
- **Primary进程**：DPI主进程，负责收包、解析、元数据提取
- **Secondary进程**：文件还原进程，独立运行

---

## 目录结构

```
dpi_engine/
├── include/                       # 公共头文件（对外类型/API，裸名包含）
│   ├── dpi_const.h                # 常量定义
│   ├── dpi_errno.h                # 错误码
│   ├── dpi_ip_types.h             # IP地址类型
│   ├── dpi_flow_types.h           # 流键与协议类型
│   ├── dpi_ipc_types.h            # IPC消息类型
│   └── dpi_file_types.h           # 文件传输类型
│
├── src/                           # 源代码（每个模块一个 meson.build）
│   ├── apps/                      # 进程入口
│   │   ├── dpi_main.c             # DPI主进程入口（Primary）
│   │   └── file_restore_main.c    # 文件还原进程入口（Secondary）
│   │
│   ├── common/                    # 公共基础库
│   │   ├── config.c/h             # 配置解析
│   │   ├── log.c/h                # 日志系统
│   │   ├── utils.c/h              # 工具函数
│   │   └── hash.c/h               # 哈希表
│   │
│   ├── dpdk/                      # DPDK适配层
│   │   ├── dpdk_port.c/h          # 端口初始化与管理
│   │   ├── dpdk_mbuf.c/h          # mbuf处理
│   │   └── dpdk_hash.c/h          # 哈希封装（未接线，perf测试用）
│   │
│   ├── ipc/                       # 进程间通信
│   │   ├── ipc_ring.c/h           # DPDK Ring实现
│   │   └── ipc_msg.c/h            # 消息定义
│   │
│   ├── parser/                    # 共享载荷解析层
│   │   ├── http_parser.c/h        # HTTP响应解析（供文件检测消费）
│   │   ├── proto_parser.c/h       # 自定义协议解析框架（未接线）
│   │   └── proto_*.c              # MySQL/Redis/Modbus/MQTT/PostgreSQL解析器
│   │
│   ├── dpi/                       # nDPI封装与流管理
│   │   ├── dpi_engine.c/h         # nDPI封装
│   │   ├── dpi_flow.c/h           # 流管理
│   │   └── dpi_flow_shard.c/h     # 分片流表
│   │
│   ├── metadata/                  # 元数据提取模块
│   │   ├── metadata_handler.c/h   # 处理器注册表
│   │   ├── metadata_types.h       # 元数据类型
│   │   ├── metadata_state.h       # 解析器内部状态
│   │   └── meta_*.c/h             # 各协议提取器（http/tls/dns/smtp/ftp/ssh/mysql/postgres/redis）
│   │
│   ├── filexfer/                  # 文件传输检测（协议无关）
│   │   ├── file_detector.c/h      # 传输生命周期管理
│   │   ├── file_protocol_handler.h# 文件协议处理器接口
│   │   ├── file_magic.c/h         # 文件魔数识别
│   │   └── http_file_handler.c/h  # HTTP文件处理器
│   │
│   └── file_restore/              # 文件还原模块（独立进程）
│       ├── fr_main.c/h            # 文件还原主循环
│       ├── fr_stream.c/h          # TCP流重组
│       └── fr_file.c/h            # 文件重组与存储
│
├── tests/                         # 测试代码
│   ├── unit/                      # 单元测试
│   ├── integration/               # 集成测试
│   └── perf/                      # 性能测试
│
├── config/                        # 配置文件
│   └── dpi_engine.conf            # 主配置
│
├── docs/                          # 文档
│   └── ARCHITECTURE.md            # 架构设计文档
│
├── scripts/                       # 脚本
│   ├── setup_hugepages.sh         # 配置大页
│   └── start.sh                   # 启动脚本
│
├── meson.build                    # 根构建配置（聚合，模块清单在各 src/*/meson.build）
├── meson_options.txt              # 构建选项
├── CLAUDE.md                      # 本文件
└── README.md                      # 项目说明
```

### 依赖方向与包含规则

分层依赖（无循环）：`apps → filexfer → dpi → metadata → parser → {ipc, common, dpdk} → include`；`file_restore → {ipc, common} → include`。

| 包含类型 | 写法 | 示例 |
|----------|------|------|
| 公共头（include/） | 裸名 | `#include "dpi_errno.h"` |
| 同模块头 | 裸名 | `#include "dpi_flow.h"`（位于 dpi/ 内） |
| 跨模块头 | 模块前缀 | `#include "common/log.h"`、`#include "metadata/metadata_handler.h"` |

禁止使用 `../` 相对路径包含；新增模块时在 `src/<module>/meson.build` 定义 `<module>_sources` 并在 `src/meson.build` 聚合。

---

## 编码规范

### C语言规范

#### 命名约定
| 类型 | 命名风格 | 示例 |
|------|----------|------|
| 函数 | 小写+下划线 | `dpdk_port_init()` |
| 结构体 | 小写+下划线+_t后缀 | `flow_key_t` |
| 枚举 | 大写+下划线 | `NDPI_PROTOCOL_HTTP` |
| 宏 | 大写+下划线 | `MAX_FLOW_COUNT` |
| 全局变量 | g_前缀 | `g_log_level` |
| 静态变量 | s_前缀 | `s_flow_table` |

#### 文件组织
```c
/* 文件头部注释 */
/* Copyright (C) 2026 ...
 * SPDX-License-Identifier: LGPL-3.0
 */

/* 1. 系统头文件 */
#include <stdio.h>
#include <stdlib.h>

/* 2. 项目公共头文件（include/，裸名包含） */
#include "dpi_errno.h"
#include "dpi_flow_types.h"

/* 3. 模块内部头文件（同模块裸名） */
#include "dpi_flow.h"

/* 3b. 跨模块头文件（模块前缀） */
#include "common/log.h"

/* 4. 宏定义 */
#define MAX_RETRY_COUNT 3

/* 5. 结构体定义 */
struct internal_context {
    int fd;
    char *buffer;
};

/* 6. 静态变量 */
static struct internal_context s_ctx;

/* 7. 内部函数声明 */
static int internal_helper(void);

/* 8. 公共函数实现 */
int dpi_flow_create(void) {
    /* ... */
}

/* 9. 内部函数实现 */
static int internal_helper(void) {
    /* ... */
}
```

#### 错误处理
```c
/* 使用错误码，不使用异常 */
int dpi_flow_process(dpi_flow_t *flow, struct rte_mbuf *mbuf) {
    if (flow == NULL || mbuf == NULL) {
        return -DPI_EINVAL;
    }

    int ret = validate_flow(flow);
    if (ret != DPI_SUCCESS) {
        LOG_ERROR("flow validation failed: %d", ret);
        return ret;
    }

    return DPI_SUCCESS;
}

/* 调用方处理 */
ret = dpi_flow_process(flow, mbuf);
if (ret != DPI_SUCCESS) {
    /* 错误处理 */
    goto cleanup;
}
```

#### 内存管理
```c
/* 使用DPDK内存分配器 */
void *ptr = rte_zmalloc("module_name", size, RTE_CACHE_LINE_SIZE);
if (ptr == NULL) {
    return -DPI_ENOMEM;
}

/* 使用后释放 */
rte_free(ptr);

/* 禁止使用malloc/free在数据面 */
/* 错误：void *ptr = malloc(size); */
```

#### 注释规范
```c
/**
 * @brief 初始化DPDK端口
 * @param cfg 端口配置参数
 * @param ctx 输出参数，返回端口上下文
 * @return DPI_SUCCESS成功，负数错误码失败
 */
int dpdk_port_init(struct dpdk_port_config *cfg, struct dpdk_port_ctx **ctx);

/* 单行注释用于解释复杂逻辑 */
/* 检查TCP序列号是否在有效窗口内 */
if (seq >= stream->next_seq_expected) {
    /* ... */
}
```

### DPDK相关规范

#### mbuf操作
```c
/* 正确：批量处理 */
uint16_t nb_rx = rte_eth_rx_burst(port_id, queue_id, mbufs, BURST_SIZE);
for (i = 0; i < nb_rx; i++) {
    process_packet(mbufs[i]);
}

/* 正确：释放mbuf */
rte_pktmbuf_free(mbuf);

/* 错误：忘记释放 */
/* process_packet(mbuf); -- 如果函数内部没有释放，会内存泄漏 */
```

#### Ring操作
```c
/* 单生产者单消费者模式（最高性能）*/
struct rte_ring *ring = rte_ring_create("my_ring", RING_SIZE,
    rte_socket_id(), RING_F_SP_ENQ | RING_F_SC_DEQ);

/* 批量入队 */
void *objs[BATCH_SIZE];
rte_ring_sp_enqueue_bulk(ring, objs, BATCH_SIZE, NULL);

/* 批量出队 */
void *objs[BATCH_SIZE];
rte_ring_sc_dequeue_bulk(ring, objs, BATCH_SIZE, NULL);
```

---

## 常用命令

### 构建命令
```bash
# 配置构建目录
meson setup build

# 带选项配置
meson setup build -Denable_tests=true -Denable_debug=true

# 编译
ninja -C build

# 安装
ninja -C build install

# 清理
ninja -C build clean

# 重新配置
meson configure build -Denable_tests=false
```

### 运行命令
```bash
# 配置大页内存（需要root）
./scripts/setup_hugepages.sh

# 或手动配置
echo 1024 > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages

# 启动DPI主进程（Primary）
sudo ./build/dpi_main -c 0x0F -n 4 \
    --file-prefix=dpi_engine \
    -- -c config/dpi_engine.conf

# 启动文件还原进程（Secondary）
sudo ./build/file_restore_main -c 0xF0 -n 4 \
    --file-prefix=dpi_engine \
    --proc-type=secondary \
    -- -c config/dpi_engine.conf -o /var/dpi_files

# 查看DPDK端口信息
dpdk-devbind.py --status

# 绑定网卡到DPDK驱动
dpdk-devbind.py --bind=vfio-pci eth0
```

### 调试命令
```bash
# 查看大页使用情况
cat /proc/meminfo | grep Huge

# 查看DPDK进程
ps aux | grep dpi

# 使用testpmd测试
dpdk-testpmd -c 0x0F -n 4 -- -i

# 使用pdump抓包
dpdk-pdump -- --pdump 'port=0,queue=*,rx-dev=/tmp/capture.pcap'
```

### 测试命令
```bash
# 运行单元测试
ninja -C build test

# 运行特定测试
./build/tests/unit/test_flow_manager

# 代码覆盖率
ninja -C build coverage
```

---

## 质量门禁

### Pre-commit钩子

项目提供自动化的pre-commit检查脚本，确保每次提交符合质量标准。

#### 安装方法
```bash
# 方法1：使用安装脚本
./scripts/setup-pre-commit.sh

# 方法2：手动安装
ln -sf ../../scripts/pre-commit.sh .git/hooks/pre-commit
chmod +x scripts/pre-commit.sh
```

#### 检查内容
| 检查项 | 说明 | 严重程度 |
|--------|------|----------|
| 敏感信息扫描 | 检测API密钥、密码、私钥等 | **强制** |
| 代码风格检查 | 行尾空格、Tab缩进、文件末尾空行 | 警告 |
| 编译检查 | 确保代码可编译且无警告 | **强制** |
| 静态分析 | cppcheck分析警告和性能问题 | 警告 |
| 单元测试 | 运行所有单元测试 | 警告 |
| 文档更新提醒 | 提醒更新相关文档 | 提示 |

#### 跳过检查
```bash
# 紧急情况下跳过检查
git commit --no-verify
```

> 注意：跳过检查仅用于紧急情况，生产代码必须通过所有检查。

---

### 提交前检查清单

#### 必须通过的检查
- [ ] **敏感信息扫描通过**：无API密钥、密码、私钥泄露
- [ ] **编译检查通过**：代码编译无警告（`-Wall -Wextra -Werror`）
- [ ] **代码覆盖率 >= 80%**：新代码必须有足够测试覆盖
- [ ] **无内存泄漏**：使用valgrind检测数据面代码

#### 建议通过的检查
- [ ] 所有单元测试通过
- [ ] 静态分析无严重警告
- [ ] 遵循命名规范
- [ ] 添加必要的注释（复杂逻辑、公共API）
- [ ] 更新相关文档（架构变更、API修改）

#### 手动验证
```bash
# 1. 运行完整测试
ninja -C build test

# 2. 内存泄漏检测（针对数据面代码）
valgrind --leak-check=full ./build/dpi_main --simulate

# 3. 静态分析
cppcheck --enable=all --std=c11 src/
scan-build ninja -C build
```

---

### 性能基准

| 指标 | 目标值 | 测试方法 |
|------|--------|----------|
| 10G线速处理 | >= 10Mpps | DPDK testpmd基准测试 |
| 流表容量 | >= 100万并发流 | 流表压力测试 |
| 协议识别延迟 | < 100us | 协议识别延迟测试 |
| 文件还原延迟 | < 1s | 文件还原性能测试 |

#### 性能测试命令
```bash
# testpmd性能基准
dpdk-testpmd -c 0x0F -n 4 -- -i
testpmd> show port stats all

# 流表容量测试
./build/tests/perf/test_flow_capacity

# 协议识别延迟测试
./build/tests/perf/test_dpi_latency
```

---

### CI/CD集成

项目支持CI/CD流水线集成，确保持续质量保证。

#### GitHub Actions示例
```yaml
# .github/workflows/ci.yml
name: DPI Engine CI

on: [push, pull_request]

jobs:
  build-and-test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      
      - name: Install dependencies
        run: |
          sudo apt-get install -y meson ninja-build cppcheck valgrind
      
      - name: Setup build
        run: meson setup build -Denable_tests=true
      
      - name: Build
        run: ninja -C build
      
      - name: Static analysis
        run: cppcheck --enable=all --std=c11 src/
      
      - name: Run tests
        run: ninja -C build test
      
      - name: Memory check
        run: valgrind --leak-check=full ./build/dpi_main --simulate
```

---

### 质量问题分级

| 级别 | 说明 | 处理方式 |
|------|------|----------|
| **CRITICAL** | 安全漏洞、数据丢失风险 | **立即修复，阻止提交** |
| **HIGH** | Bug、性能问题 | **修复后提交** |
| **MEDIUM** | 维护性问题 | 建议修复 |
| **LOW** | 代码风格问题 | 提示改进 |

#### CRITICAL级别问题示例
- 敏感信息泄露（API密钥、密码）
- 内存泄漏（mbuf未释放）
- 空指针解引用
- 缓冲区溢出风险

#### HIGH级别问题示例
- 编译警告（未使用变量、类型转换）
- 静态分析警告（未初始化变量）
- 单元测试失败
- 覆盖率不足

---

### 静态分析工具

```bash
# cppcheck - 全面静态分析
cppcheck --enable=all --std=c11 --suppress=missingIncludeSystem src/

# scan-build - Clang静态分析器
scan-build ninja -C build

# flawfinder - 安全漏洞扫描
flawfinder src/

# splint - 严格类型检查
splint +strict src/common/utils.c
```

---

### Pre-commit故障排除

#### 编译检查失败
```bash
# 检查构建配置
meson configure build

# 检查依赖
pkg-config --list-all | grep dpdk

# 清理重建
rm -rf build && meson setup build
```

#### 单元测试失败
```bash
# 查看详细输出
ninja -C build test -v

# 运行单个测试
./build/tests/unit/test_flow_manager
```

#### cppcheck警告
```bash
# 查看具体警告
cppcheck --enable=all --std=c11 src/ 2>&1 | grep "warning"

# 抑制特定警告（在代码中添加）
/* cppcheck-suppress unusedVariable */
int unused_var;
```

---

## 禁止事项

### 绝对禁止

| 禁止事项 | 原因 | 替代方案 |
|----------|------|----------|
| 在数据面使用`malloc/free` | 性能问题、内存碎片 | 使用`rte_zmalloc/rte_free` |
| 忘记释放`rte_mbuf` | 内存泄漏 | 每个mbuf必须有明确的释放路径 |
| 使用全局变量传递状态 | 线程安全问题 | 使用函数参数或上下文结构 |
| 在Ring中使用阻塞操作 | 影响性能 | 使用轮询模式 |
| 文件还原与DPI同进程运行 | 架构约束 | 必须分离为Secondary进程 |
| 硬编码配置参数 | 维护困难 | 使用配置文件 |

### 代码禁忌

```c
/* 禁止：数据面使用malloc */
void process_packet(struct rte_mbuf *mbuf) {
    char *buf = malloc(1024);  /* ❌ */
    rte_pktmbuf_free(mbuf);
}

/* 正确：使用DPDK内存池 */
void process_packet(struct rte_mbuf *mbuf) {
    char *buf = rte_zmalloc("temp", 1024, 0);  /* ✓ */
    rte_free(buf);
    rte_pktmbuf_free(mbuf);
}

/* 禁止：阻塞等待 */
while (rte_ring_dequeue(ring, &obj) != 0) {
    sleep(1);  /* ❌ */
}

/* 正确：非阻塞轮询 */
if (rte_ring_dequeue(ring, &obj) == 0) {
    /* 有数据处理 */
} else {
    /* 做其他事情，稍后重试 */
}

/* 禁止：全局状态 */
static int g_connection_state;  /* ❌ 多线程不安全 */

/* 正确：上下文传递 */
struct worker_context {
    int connection_state;
};
```

### 配置禁忌

```c
/* 禁止：硬编码 */
#define PORT_COUNT 4  /* ❌ */

/* 正确：配置文件 */
int port_count = config_get_int("dpdk", "port_count");
```

---

## 参考资源

### 项目文档
- [架构设计文档](docs/ARCHITECTURE.md)

### 外部资源
- [nDPI GitHub](https://github.com/ntop/nDPI)
- [DPDK官方文档](https://doc.dpdk.org/)
- [DPDK API参考](https://doc.dpdk.org/api/)
- [DPDK多进程示例](https://doc.dpdk.org/guides/sample_app_ug/multi_process.html)