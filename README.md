# DPI Engine

**高性能深度包检测引擎** - 基于 DPDK 和 nDPI 5.0

[![License](https://img.shields.io/badge/license-LGPLv3-blue.svg)](LICENSE)
[![DPDK](https://img.shields.io/badge/DPDK-21.11+-green.svg)](https://www.dpdk.org/)
[![nDPI](https://img.shields.io/badge/nDPI-5.0+-orange.svg)](https://github.com/ntop/nDPI)

---

## 概述

DPI Engine 是一个高性能的应用层协议解析引擎，专为网络流量分析、安全监控和流量管理等场景设计。

### 核心功能

| 功能 | 说明 |
|------|------|
| **DPI（深度包检测）** | 识别 450+ Layer-7 协议（HTTP、TLS、DNS、FTP、SMTP 等） |
| **元数据提取** | 提取 HTTP URL、TLS SNI/证书链（含 JA3/JA3S/JA4 指纹）、DNS 查询（含响应 IP）等关键信息，支持 JSONL 结构化输出 |
| **IP 分片重组** | Per-worker IPv4/IPv6 分片重组（IPv6 遵循 RFC 5722 重叠弃整任务） |
| **文件还原** | 独立进程重组和还原传输中的文件 |
| **高性能 IPC** | 基于 DPDK Ring 的零拷贝进程间通信 |
| **IDS 规则** | 直接加载 Snort 2 / Suricata 规则子集（content + 修饰符 + flow/dsize/五元组头），告警走 JSONL 或 syslog |
| **事件出口** | JSONL 文件（轮转 + gzip）或 RFC 5424 syslog（unix/UDP/TCP），每 worker 独立通道 |

### 架构特点

- **双进程架构**：DPI 主进程与文件还原进程分离运行
- **零拷贝 IPC**：使用 DPDK hugepage 共享内存实现高性能通信
- **无锁设计**：Ring 队列采用单生产者单消费者模式，最大化吞吐量

---

## 技术栈

| 组件 | 技术 | 版本 |
|------|------|------|
| 语言 | C | C11 |
| 收发包框架 | DPDK | >= 21.11 |
| 协议解析 | nDPI | >= 5.0 |
| 进程通信 | DPDK Ring | - |
| 构建系统 | Meson + Ninja | - |

---

## 快速开始

### 系统要求

- Linux (推荐 Ubuntu 20.04+)
- DPDK 21.11 或更高版本
- nDPI 5.0 或更高版本
- GCC 9+ 或 Clang 10+
- Meson 0.55+ 和 Ninja

### 安装依赖

**Ubuntu/Debian:**

```bash
# 安装构建工具
sudo apt-get install -y meson ninja-build pkg-config

# 安装 DPDK
sudo apt-get install -y dpdk dpdk-dev

# 安装 nDPI (从源码安装)
git clone https://github.com/ntop/nDPI.git
cd nDPI
./autogen.sh
./configure
make
sudo make install
sudo ldconfig

# 安装测试依赖（可选）
sudo apt-get install -y libcmocka-dev
```

### 构建项目

```bash
# 克隆项目
git clone https://github.com/alazycat/dpi_engine.git
cd dpi_engine

# 配置构建目录
meson setup build

# 带测试构建
meson setup build -Denable_tests=true

# 编译
ninja -C build

# 运行测试
ninja -C build test
```

### 安装

```bash
sudo ninja -C build install
```

---

## 使用方法

### 1. 配置大页内存

```bash
# 方法一：使用脚本
sudo ./scripts/setup_hugepages.sh

# 方法二：手动配置
echo 1024 | sudo tee /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
```

### 2. 绑定网卡到 DPDK

```bash
# 查看网卡状态
dpdk-devbind.py --status

# 绑定网卡到 vfio-pci 驱动
sudo dpdk-devbind.py --bind=vfio-pci eth0
```

### 3. 启动 DPI 主进程

```bash
# Primary 进程
sudo ./build/dpi_main -c 0x0F -n 4 \
    --file-prefix=dpi_engine \
    -- -c config/dpi_engine.conf
```

### 4. 启动文件还原进程

```bash
# Secondary 进程
sudo ./build/file_restore_main -c 0xF0 -n 4 \
    --file-prefix=dpi_engine \
    --proc-type=secondary \
    -- -c config/dpi_engine.conf -o /var/dpi_files
```

### 命令行参数

**DPDK EAL 参数：**

| 参数 | 说明 |
|------|------|
| `-c <coremask>` | CPU 核心掩码 |
| `-n <num>` | 内存通道数 |
| `--file-prefix <name>` | 共享内存前缀（Primary/Secondary 必须相同） |
| `--proc-type <type>` | 进程类型：primary / secondary |

**应用参数：**

| 参数 | 说明 |
|------|------|
| `-c, --config <file>` | 配置文件路径 |
| `-l, --log-level <level>` | 日志级别：debug/info/warn/error |
| `-o, --output <dir>` | 输出目录（文件还原进程） |
| `-v, --version` | 显示版本信息 |
| `-h, --help` | 显示帮助信息 |

---

## 配置文件

主配置文件：`config/dpi_engine.conf`

```ini
[dpdk]
port_id = 0
nb_rx_queues = 2
nb_tx_queues = 2
rx_desc = 1024
tx_desc = 1024
mbuf_pool_size = 8192
rx_lcore = 0x01
worker_lcore = 0x06

[dpi]
max_flows = 1000000
flow_table_size = 65536
flow_timeout = 300
enable_protocols = http,https,dns,ftp,smtp,pop3,imap,ssh

[reasm]
# Per-worker IP 分片重组（默认启用）
enabled = true
timeout_seconds = 30
max_pending = 256
byte_budget_mb = 2
max_fragments = 64

[metadata]
# 流级解析状态池
state_pool_size = 50000
# 结构化元数据输出目录（每 worker 一个 JSONL 文件，留空禁用）
# output_dir = /var/log/dpi/metadata

[file_restore]
request_ring_size = 4096
response_ring_size = 1024

[log]
level = INFO
path = /var/log/dpi/
```

---

## 项目结构

```
dpi_engine/
├── include/                   # 公共头文件（对外类型/API，裸名包含）
│   ├── dpi_const.h            # 常量定义
│   ├── dpi_errno.h            # 错误码
│   ├── dpi_ip_types.h         # IP 地址类型
│   ├── dpi_flow_types.h       # 流键与协议类型
│   └── dpi_ipc_types.h        # IPC 消息类型
│
├── src/                       # 源代码（每个模块一个 meson.build）
│   ├── apps/                  # 进程入口
│   │   ├── dpi_main.c         # DPI 主进程（Primary）
│   │   └── file_restore_main.c # 文件还原进程（Secondary）
│   │
│   ├── common/                # 公共基础库
│   │   ├── config.c/h         # 配置解析
│   │   ├── log.c/h            # 日志系统
│   │   ├── utils.c/h          # 工具函数
│   │   └── hash.c/h           # 哈希表
│   │
│   ├── dpdk/                  # DPDK 适配层
│   │   ├── dpdk_port.c/h      # 端口管理
│   │   ├── dpdk_mbuf.c/h      # mbuf 处理与数据包解析
│   │   └── dpdk_reasm.c/h     # IP 分片重组表（per-worker，IPv4/IPv6）
│   │
│   ├── ipc/                   # 进程间通信
│   │   ├── ipc_ring.c/h       # DPDK Ring 实现
│   │   └── ipc_msg.c/h        # 消息定义
│   │
│   ├── parser/                # 共享载荷解析层
│   │   ├── http_parser.c/h    # HTTP 请求/响应解析、multipart、chunked 解码
│   │   └── ftp_parser.c/h     # FTP 控制行解析（RETR/STOR/PORT/227/150）
│   │
│   ├── dpi/                   # nDPI 封装与流管理
│   │   ├── dpi_engine.c/h     # nDPI 封装
│   │   ├── dpi_flow.c/h       # 流管理
│   │   └── dpi_flow_shard.c/h # 分片流表
│   │
│   ├── metadata/              # 元数据提取
│   │   ├── metadata_handler.c/h # 处理器注册表
│   │   ├── metadata_output.c/h  # 结构化 JSONL 输出（per-worker 独立文件）
│   │   ├── metadata_types.h   # 元数据类型
│   │   ├── metadata_state.h   # 解析器内部状态
│   │   └── meta_*.c/h         # 各协议提取器（http/tls/dns/smtp/ftp/ssh/mysql/postgres/redis/modbus/mqtt）
│   │
│   ├── filexfer/              # 文件传输检测（协议无关）
│   │   ├── file_detector.c/h  # 传输生命周期管理
│   │   ├── file_protocol_handler.h # 文件协议处理器接口
│   │   ├── file_magic.c/h     # 文件魔数识别
│   │   ├── http_file_handler.c/h # HTTP 文件处理器（下载+multipart 上传）
│   │   └── ftp_file_handler.c/h  # FTP 控制流/数据流双处理器（端口映射表关联）
│   │
│   └── file_restore/          # 文件还原（独立进程）
│       ├── fr_main.c/h        # 主循环
│       ├── fr_stream.c/h      # TCP 流重组
│       └── fr_file.c/h        # 文件存储
│
├── tests/                     # 测试（unit / integration / perf）
├── config/                    # 配置文件
├── scripts/                   # 辅助脚本
└── docs/                      # 文档
    └── ARCHITECTURE.md        # 架构设计
```

**依赖方向（无循环）**：`apps → filexfer → dpi → metadata → parser → {ipc, common, dpdk} → include`；`file_restore → {ipc, common} → include`。跨模块包含统一使用模块前缀（如 `#include "common/log.h"`），公共头直接裸名包含（如 `#include "dpi_errno.h"`）。

---

## 性能指标

| 指标 | 目标值 |
|------|--------|
| 处理能力 | >= 10 Mpps (10G 线速) |
| 流表容量 | >= 100 万并发流 |
| 协议识别延迟 | < 100 μs |
| 文件还原延迟 | < 1 s |

---

## 开发指南

### 编码规范

- 函数命名：`模块_功能()`（如 `dpdk_port_init()`）
- 结构体命名：`xxx_t` 后缀（如 `flow_key_t`）
- 宏命名：大写+下划线（如 `MAX_FLOW_COUNT`）
- 内存管理：数据面使用 DPDK 分配器（`rte_zmalloc/rte_free`）

### 提交代码

```bash
# 安装 pre-commit 钩子
./scripts/setup-pre-commit.sh

# 运行检查
./scripts/pre-commit.sh
```

### 运行完整测试

```bash
# 构建并运行测试
ninja -C build test

# 运行单个测试
./build/tests/unit/test_dpi_engine
```

---

## 常见问题

### Q: 启动失败：No hugepages available

```bash
# 配置大页内存
echo 1024 | sudo tee /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
```

### Q: 绑定网卡失败

```bash
# 确保 vfio-pci 驱动已加载
sudo modprobe vfio-pci

# 检查 IOMMU 是否启用
dmesg | grep -i iommu
```

### Q: Secondary 进程无法连接

确保 Primary 和 Secondary 进程使用相同的 `--file-prefix` 参数。

---

## 贡献指南

欢迎提交 Issue 和 Pull Request！

1. Fork 项目
2. 创建特性分支 (`git checkout -b feature/amazing-feature`)
3. 提交更改 (`git commit -m 'feat: add amazing feature'`)
4. 推送分支 (`git push origin feature/amazing-feature`)
5. 创建 Pull Request

---

## 许可证

本项目采用 LGPL-3.0 许可证。详见 [LICENSE](LICENSE) 文件。

---

## 致谢

- [DPDK](https://www.dpdk.org/) - 数据平面开发套件
- [nDPI](https://github.com/ntop/nDPI) - 深度包检测库
- [ntop](https://www.ntop.org/) - nDPI 维护者

---

## 联系方式

- Issues: [GitHub Issues](https://github.com/alazycat/dpi_engine/issues)
- GitHub: [@alazycat](https://github.com/alazycat)