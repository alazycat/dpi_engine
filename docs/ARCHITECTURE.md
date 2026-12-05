# DPI引擎架构设计文档

## 1. 项目概述

### 1.1 项目目标
构建一个基于DPDK的高性能应用层协议解析引擎，实现：
- **DPI（深度包检测）**：识别应用层协议
- **元数据提取**：提取HTTP URL、TLS证书、DNS查询等关键信息
- **文件还原**：独立进程重组和还原传输文件

### 1.2 关键约束
- 文件还原功能必须在独立进程中运行
- 主进程与文件还原进程通过高性能IPC通信
- 底层数据包收发使用DPDK

---

## 2. 技术选型

### 2.1 协议解析库：nDPI
| 特性 | 说明 |
|------|------|
| 协议支持 | 450+ Layer-7协议 |
| 许可证 | LGPLv3（开源商用友好） |
| DPDK集成 | 原生支持（example/ndpiReader） |
| 元数据提取 | 内置HTTP URL、TLS证书、DNS查询等 |
| 性能 | 已验证100G线速处理能力 |

**选择理由**：
- 业界验证的开源DPI库，ntop产品家族使用
- 原生支持DPDK和PF_RING
- 元数据提取功能完备，无需重复开发
- 活跃维护，每周更新签名库

### 2.2 进程间通信：DPDK Ring
| 特性 | 说明 |
|------|------|
| 实现方式 | 基于共享内存的无锁环形队列 |
| 性能 | 零拷贝、无锁、多生产者多消费者 |
| 内存布局 | 位于DPDK hugepage共享内存 |
| API | rte_ring_* |

**选择理由**：
- DPDK原生支持，与DPDK生态无缝集成
- 高性能：无锁设计、批量操作
- 多进程安全：Primary/Secondary进程共享
- 相比System V IPC/消息队列性能更优

### 2.3 构建系统：Meson + Ninja
- DPDK官方推荐构建系统
- 比autotools更快更现代
- 支持跨平台编译

---

## 3. 目录结构

```
dpi_engine/
├── include/                       # 公共头文件（对外类型/API，裸名包含）
│   ├── dpi_const.h                # 常量定义
│   ├── dpi_errno.h                # 错误码
│   ├── dpi_ip_types.h             # IP地址类型
│   ├── dpi_flow_types.h           # 流键与协议类型
│   ├── dpi_ipc_types.h            # IPC消息类型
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
│   │   ├── dpdk_port.c/h          # 端口管理
│   │   ├── dpdk_mbuf.c/h          # mbuf处理与数据包解析
│   │   └── dpdk_reasm.c/h         # IP分片重组表（per-worker，v4/v6）
│   │
│   ├── ipc/                       # 进程间通信
│   │   ├── ipc_ring.c/h           # DPDK Ring实现
│   │   └── ipc_msg.c/h            # 消息定义
│   │
│   ├── rules/                     # Snort/Suricata 规则子集（解析 + 匹配 + 告警）
│   ├── parser/                    # 共享载荷解析层（含 TLS 证书链解析）
│   │   ├── http_parser.c/h        # HTTP 请求/响应解析、multipart、chunked 解码（阶段 9）
│   │   └── ftp_parser.c/h         # FTP 控制行解析（RETR/STOR/PORT/227/150）
│   │
│   ├── dpi/                       # nDPI封装与流管理
│   │   ├── dpi_engine.c/h         # nDPI封装
│   │   ├── dpi_flow.c/h           # 流管理
│   │   └── dpi_flow_shard.c/h     # 分片流表
│   │
│   ├── metadata/                  # 元数据提取模块
│   │   ├── metadata_handler.c/h   # 处理器注册表
│   │   ├── metadata_output.c/h    # 结构化 JSONL 输出（per-worker 独立文件）
│   │   ├── metadata_types.h       # 元数据类型
│   │   ├── metadata_state.h       # 解析器内部状态
│   │   └── meta_*.c/h             # 各协议提取器（http/tls/dns/smtp/ftp/ssh/mysql/postgres/redis/modbus/mqtt）
│   │
│   ├── filexfer/                  # 文件传输检测（协议无关）
│   │   ├── file_detector.c/h      # 传输生命周期管理
│   │   ├── file_protocol_handler.h# 文件协议处理器接口
│   │   ├── file_magic.c/h         # 文件魔数识别
│   │   ├── http_file_handler.c/h  # HTTP文件处理器（下载+multipart 上传）
│   │   └── ftp_file_handler.c/h   # FTP 控制流/数据流双处理器（端口映射表关联）
│   │
│   └── file_restore/              # 文件还原模块（独立进程）
│       ├── fr_main.c/h            # 文件还原主循环
│       ├── fr_stream.c/h          # TCP流重组
│       └── fr_file.c/h            # 文件存储与完整性校验
│
├── tests/                         # 测试代码
│   ├── unit/                      # 单元测试
│   ├── integration/               # 集成测试
│   └── perf/                      # 性能测试
│
├── config/                        # 配置文件
│   └── dpi_engine.conf            # 主配置
│
├── scripts/                       # 脚本
│   ├── setup_hugepages.sh         # 配置大页
│   └── start.sh                   # 启动脚本
│
├── docs/                          # 文档目录
│   └── ARCHITECTURE.md            # 架构设计文档
│
├── meson.build                    # 根构建配置（聚合）
├── meson_options.txt              # 构建选项
└── README.md                      # 项目说明
```

分层依赖（无循环）：`apps → filexfer → dpi → metadata → parser → {ipc, common, dpdk} → include`；`file_restore → {ipc, common} → include`。跨模块包含统一使用模块前缀（如 `#include "common/log.h"`），公共头裸名包含（如 `#include "dpi_errno.h"`）。

---

## 4. 核心模块设计

### 4.1 DPDK收发包模块 (`src/dpdk/`)

#### 4.1.1 主要功能
- 端口初始化与配置
- 接收队列管理（Rx）
- 发送队列管理（Tx，可选用于IPS模式）
- mbuf池管理

#### 4.1.2 关键结构

```c
/* dpdk_port.h */

/* 端口配置 */
struct dpdk_port_config {
    uint16_t port_id;           /* 端口ID */
    uint16_t nb_rx_queues;     /* Rx队列数 */
    uint16_t nb_tx_queues;     /* Tx队列数 */
    uint16_t rx_desc;          /* Rx描述符数量 */
    uint16_t tx_desc;          /* Tx描述符数量 */
    uint32_t mbuf_pool_size;   /* mbuf池大小 */
};

/* 端口上下文 */
struct dpdk_port_ctx {
    uint16_t port_id;
    struct rte_mempool *mbuf_pool;
    uint16_t nb_rx_queues;
    uint16_t nb_tx_queues;
};
```

#### 4.1.3 主要接口

```c
/* 端口初始化 */
int dpdk_port_init(struct dpdk_port_config *cfg, struct dpdk_port_ctx **ctx);

/* 端口启动 */
int dpdk_port_start(struct dpdk_port_ctx *ctx);

/* 接收数据包 */
uint16_t dpdk_rx_burst(struct dpdk_port_ctx *ctx, uint16_t queue_id,
                       struct rte_mbuf **mbufs, uint16_t nb_mbufs);

/* 发送数据包 */
uint16_t dpdk_tx_burst(struct dpdk_port_ctx *ctx, uint16_t queue_id,
                       struct rte_mbuf **mbufs, uint16_t nb_mbufs);

/* 端口停止 */
void dpdk_port_stop(struct dpdk_port_ctx *ctx);
```

### 4.2 DPI解析模块 (`src/dpi/`)

#### 4.2.1 主要功能
- nDPI库初始化与管理
- 流状态跟踪
- 协议识别
- 自定义协议解析器扩展

#### 4.2.2 关键结构

```c
/* dpi_flow.h */

/* 流标识（5元组） */
struct flow_key {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  protocol;      /* TCP=6, UDP=17 */
    uint16_t vlan_id;
};

/* 流状态 */
struct dpi_flow {
    struct flow_key key;
    struct ndpi_flow *ndpi_flow;  /* nDPI流结构 */
    uint8_t protocol_detected;    /* 协议已识别标志 */
    uint16_t protocol_id;          /* 识别的协议ID */
    uint64_t bytes_in;             /* 入方向字节数 */
    uint64_t bytes_out;            /* 出方向字节数 */
    uint32_t packets_in;           /* 入方向包数 */
    uint32_t packets_out;          /* 出方向包数 */
    time_t   start_time;           /* 流开始时间 */
    time_t   last_time;            /* 最后活跃时间 */
};

/* DPI引擎上下文 */
struct dpi_engine_ctx {
    ndpi_detector *ndpi;
    struct dpi_flow **flow_table;  /* 流哈希表 */
    uint32_t flow_table_size;
    uint32_t max_flows;
};
```

#### 4.2.3 主要接口

```c
/* DPI引擎初始化 */
int dpi_engine_init(struct dpi_engine_config *cfg, struct dpi_engine_ctx **ctx);

/* 处理单个数据包 */
int dpi_process_packet(struct dpi_engine_ctx *ctx, struct rte_mbuf *mbuf,
                       struct dpi_flow **flow);

/* 获取流识别的协议 */
int dpi_get_protocol(struct dpi_flow *flow, struct dpi_proto_info *info);

/* 流超时检测 */
void dpi_check_flow_timeout(struct dpi_engine_ctx *ctx, time_t timeout);

/* 流销毁 */
void dpi_flow_destroy(struct dpi_flow *flow);
```

### 4.3 元数据提取模块 (`src/metadata/`)

#### 4.3.1 主要功能
- 根据协议类型提取关键元数据
- 元数据格式化输出
- 支持的元数据类型：
  - HTTP: URL, User-Agent, Content-Type, Host
  - TLS: SNI, 证书信息, 加密套件, JA3/JA3S/JA4 指纹, ALPN, 证书链（subject/issuer/有效期/自签标记，TLS 1.3 加密不可见）
  - DNS: 查询域名, 响应IP（A/AAAA，`response_ips[]`）
  - SMTP: 发件人, 收件人
  - FTP: 用户名, 文件名
  - SSH / Redis / MySQL / PostgreSQL（自定义协议，`PROTO_CUSTOM_*`）
- 结构化输出通道（阶段 3，`metadata_output.c`）：`[metadata] output_dir`
  配置后，每 worker 独立 JSONL 文件（`metadata_w<id>_<时间戳>.jsonl`，
  数据面零锁、64KB 缓冲周期 flush；未配置时仅 LOG JSON）

#### 4.3.2 关键结构

```c
/* meta_common.h */

/* 元数据类型 */
enum meta_type {
    META_HTTP = 1,
    META_TLS,
    META_DNS,
    META_SMTP,
    META_FTP,
};

/* 通用元数据头部 */
struct metadata_header {
    enum meta_type type;
    uint32_t length;
    uint64_t flow_id;      /* 关联的流ID */
    uint64_t timestamp;
};

/* HTTP元数据 */
struct metadata_http {
    struct metadata_header hdr;
    char *method;          /* GET/POST/... */
    char *url;             /* 完整URL */
    char *host;
    char *user_agent;
    char *content_type;
    char *referer;
};

/* TLS元数据 */
struct metadata_tls {
    struct metadata_header hdr;
    char *sni;             /* Server Name Indication */
    char *issuer;
    char *subject;
    char *serial_number;
    uint16_t cipher_suite;
    uint8_t tls_version;   /* 1.2, 1.3 */
};

/* DNS元数据 */
struct metadata_dns {
    struct metadata_header hdr;
    char *query_name;
    uint16_t query_type;   /* A, AAAA, MX, ... */
    uint32_t *response_ips;
    uint16_t response_ip_count;
};
```

### 4.4 文件还原模块 (`src/file_restore/`)

#### 4.4.1 功能定位
- **独立进程运行**
- 接收来自主进程的重组请求
- 流重组（TCP序列号处理）
- 文件完整性与格式检测
- 文件存储管理

#### 4.4.2 关键结构

```c
/* fr_stream.h */

/* TCP流重组状态 */
struct tcp_stream {
    struct flow_key key;
    uint32_t next_seq_expected;   /* 期望的序列号 */
    struct rte_ring *segment_ring; /* 报文段队列 */
    struct tcp_segment *segments;  /* 排序后的段列表 */
    uint32_t total_bytes;
    uint8_t  state;               /* TCP状态机 */
};

/* 文件重组状态 */
struct file_context {
    uint64_t file_id;
    struct tcp_stream *stream;
    uint8_t *file_buffer;         /* 文件缓冲区 */
    uint32_t buffer_size;
    uint32_t bytes_received;
    char *filename;               /* 提取的文件名 */
    char *content_type;           /* MIME类型 */
    uint8_t  complete;            /* 是否完整 */
};

/* 文件还原进程上下文 */
struct fr_process_ctx {
    struct rte_ring *request_ring;  /* 从主进程接收请求 */
    struct rte_ring *response_ring; /* 向主进程回复 */
    struct file_context **files_table; /* 文件上下文哈希表 */
    uint32_t max_files;
    char *output_dir;               /* 文件输出目录 */
};
```

#### 4.4.3 主循环伪代码

```c
void file_restore_main_loop(struct fr_process_ctx *ctx) {
    struct ipc_msg *msg;

    while (!stop_requested) {
        /* 1. 从Ring队列获取请求 */
        if (rte_ring_dequeue(ctx->request_ring, (void **)&msg) == 0) {

            switch (msg->type) {
            case IPC_MSG_FILE_START:
                /* 开始新文件还原 */
                handle_file_start(ctx, msg);
                break;

            case IPC_MSG_FILE_DATA:
                /* 文件数据块 */
                handle_file_data(ctx, msg);
                break;

            case IPC_MSG_FILE_END:
                /* 文件结束 */
                handle_file_end(ctx, msg);
                break;

            case IPC_MSG_FLOW_EXPIRE:
                /* 流超时，清理资源 */
                handle_flow_expire(ctx, msg);
                break;
            }
        }

        /* 2. 处理超时文件 */
        check_timeout_files(ctx);

        /* 3. 写入完整文件到磁盘 */
        flush_completed_files(ctx);
    }
}
```

### 4.5 进程间通信模块 (`src/ipc/`)

#### 4.5.1 通信架构（现行实现）

```
┌──────────────────────────┐          ┌──────────────────────────┐
│   DPI主进程 (Primary)     │          │  文件还原进程 (Secondary) │
│                          │          │                          │
│  worker0 ──► dpi_req_ring_0 ──┐     │                          │
│  worker1 ──► dpi_req_ring_1 ──┼───► │ ipc_multi_ring_recv_any  │
│  worker2 ──► dpi_req_ring_2 ──┤     │ （轮询消费全部 worker ring）│
│  workerN ──► dpi_req_ring_N ──┘     │                          │
│                          │          │  单消费者：FILE_START/    │
│  dpi_ipc_msg_pool        │          │  DATA/END/FLOW_EXPIRE    │
│  （64KB/对象，SPSC ring  │          │                          │
│   存放池对象指针）        │          │  无响应通道：完成状态由    │
│                          │          │  本进程记录/输出          │
└──────────────────────────┘          └──────────────────────────┘
```

要点（Phase 1 数据面打通后的语义，见 `src/ipc/ipc_ring.c`）：

- **每个 worker 一条 SPSC ring**：生产者是 worker lcore（发送时用
  `worker_id` 选择自己的 ring，不是 `rte_lcore_id()`——lcore 编号可能
  超过分片数）；消费者是文件还原进程（单线程轮询全部 ring）。
- **消息生命周期**：ring 中存放的是共享消息池对象的指针。
  `ipc_ring_send()` 把调用方消息（可为栈上消息）复制进池对象后入队，
  队满/超时/非法长度时归还对象；`ipc_ring_recv()`/
  `ipc_multi_ring_recv_any()` 把消息复制到调用方缓冲（须能容纳
  `DPI_IPC_MAX_MSG_SIZE` 字节）后归还池对象。池无 per-lcore cache
  （跨进程安全），对象耗尽表现为发送侧超时（背压）。
- **FILE_COMPLETE 响应已移除**：worker ring 是单消费者且属于文件
  还原进程，完成状态在本进程记录/输出（阶段 3 扩展输出通道）。

#### 4.5.2 消息格式

```c
/* ipc_msg.h */

/* 消息类型 */
enum ipc_msg_type {
    IPC_MSG_FILE_START = 1,    /* 开始文件还原 */
    IPC_MSG_FILE_DATA,         /* 文件数据 */
    IPC_MSG_FILE_END,          /* 文件结束 */
    IPC_MSG_FILE_COMPLETE,     /* 文件还原完成（响应） */
    IPC_MSG_FLOW_EXPIRE,       /* 流超时 */
    IPC_MSG_ERROR,             /* 错误 */
};

/* IPC消息头部 */
struct ipc_msg_hdr {
    enum ipc_msg_type type;
    uint32_t length;
    uint64_t msg_id;          /* 消息唯一ID */
    uint64_t flow_id;         /* 关联的流ID */
};

/* 文件开始消息 */
struct ipc_msg_file_start {
    struct ipc_msg_hdr hdr;
    struct flow_key key;
    char filename[256];
    char content_type[64];
    uint64_t file_id;
};

/* 文件数据消息 */
struct ipc_msg_file_data {
    struct ipc_msg_hdr hdr;
    uint64_t file_id;
    uint32_t seq_num;         /* 序列号 */
    uint32_t data_len;
    uint8_t  data[0];         /* 可变长度数据 */
};

/* 文件完成响应 */
struct ipc_msg_file_complete {
    struct ipc_msg_hdr hdr;
    uint64_t file_id;
    char    filepath[512];    /* 保存的文件路径 */
    uint8_t  success;         /* 是否成功 */
    uint32_t file_size;       /* 文件大小 */
};
```

#### 4.5.3 DPDK Ring初始化

```c
/* 主进程：创建共享Ring */
struct rte_ring *request_ring;
struct rte_ring *response_ring;

request_ring = rte_ring_create("file_request_ring",
                                RING_SIZE,
                                rte_socket_id(),
                                RING_F_SP_ENQ | RING_F_SC_DEQ);

response_ring = rte_ring_create("file_response_ring",
                                 RING_SIZE,
                                 rte_socket_id(),
                                 RING_F_SP_ENQ | RING_F_SC_DEQ);

/* 文件还原进程：从共享内存获取Ring */
struct rte_ring *request_ring = rte_ring_lookup("file_request_ring");
struct rte_ring *response_ring = rte_ring_lookup("file_response_ring");
```

---

## 5. 数据流设计

### 5.1 主进程数据流

```
┌──────────────────────────────────────────────────────────────────────┐
│                          DPI主进程 (Primary)                          │
│                                                                       │
│   ┌─────────────┐    ┌─────────────┐    ┌─────────────┐              │
│   │             │    │             │    │             │              │
│   │  DPDK Rx    │───►│  DPI解析    │───►│ 元数据提取   │              │
│   │  (收发包)   │    │  (nDPI)     │    │             │              │
│   │             │    │             │    │             │              │
│   └─────────────┘    └──────┬──────┘    └──────┬──────┘              │
│                              │                   │                    │
│                              │                   │                    │
│                              ▼                   ▼                    │
│                      ┌─────────────┐      ┌─────────────┐            │
│                      │             │      │             │            │
│                      │  流表管理    │      │ 输出队列    │            │
│                      │             │      │ (日志/API)  │            │
│                      └──────┬──────┘      └─────────────┘            │
│                             │                                        │
│                             │ 检测到文件传输                          │
│                             ▼                                        │
│                      ┌─────────────┐                                │
│                      │             │                                │
│                      │ IPC发送请求  │───────────────────────┐        │
│                      │             │                       │        │
│                      └─────────────┘                       │        │
│                                                            │        │
└────────────────────────────────────────────────────────────│────────┘
                                                             │
                                                             ▼
                                                    ┌───────────────┐
                                                    │  request_ring │
                                                    └───────┬───────┘
                                                            │
                                                            ▼
```

**分片重组支路（阶段 4）**：DPDK Rx 之后、DPI 解析之前，IP 分片包
（`dpi_mbuf_parse` 判定 `is_fragment`）被分流进 per-worker 分片重组表
（`src/dpdk/dpdk_reasm.c`，owner-core 独占无锁）：

- 未完成/被丢弃（孤儿、溢出、重叠、超时）→ 直接丢弃并计数，**不建流**；
  IPv4 重叠修剪保留先到数据，IPv6 任一重叠按 RFC 5722 弃整任务。
- 数据报完成 → 以首片缓存的首部补全端口合成五元组建流 →
  `dpi_process_assembled` 将整 IP 数据报喂 nDPI → 元数据缓冲变体与
  文件检测消费 L4 载荷 → 流统计按 1 包/数据报全长计。

原子包与重组禁用（`[reasm] enabled=false`）时行为与上图完全一致。

### 5.2 文件还原进程数据流

```
┌──────────────────────────────────────────────────────────────────────┐
│                      文件还原进程 (Secondary)                          │
│                                                                       │
│   ┌─────────────┐    ┌─────────────┐    ┌─────────────┐              │
│   │             │    │             │    │             │              │
│   │ Ring接收    │───►│ TCP流重组    │───►│ 文件重组     │              │
│   │             │    │             │    │             │              │
│   └─────────────┘    └─────────────┘    └──────┬──────┘              │
│                                                 │                    │
│                                                 ▼                    │
│                                          ┌─────────────┐            │
│                                          │             │            │
│                                          │ 文件完整性   │            │
│                                          │ 检测        │            │
│                                          └──────┬──────┘            │
│                                                 │                    │
│                                                 ▼                    │
│                                          ┌─────────────┐            │
│                                          │             │            │
│                                          │ 写入磁盘    │            │
│                                          │             │            │
│                                          └──────┬──────┘            │
│                                                 │                    │
│                                                 ▼                    │
│                                          ┌─────────────┐            │
│                                          │             │            │
│                                          │ 响应队列    │─────────►  │
│                                          │             │            │
│                                          └─────────────┘            │
└──────────────────────────────────────────────────────────────────────┘
```

### 5.3 完整数据流时序

```
时间轴 │ DPI主进程                  │ IPC Ring          │ 文件还原进程
    ──┼───────────────────────────┼───────────────────┼─────────────────
      │                           │                   │
 T0   │ DPDK收到数据包             │                   │
      │ ├─> DPI协议识别            │                   │
      │ ├─> 检测到HTTP文件下载     │                   │
      │                           │                   │
 T1   │ 发送 IPC_MSG_FILE_START   │                   │
      │ ─────────────────────────►│                   │
      │                           │ ──────────────────►│ 创建文件上下文
      │                           │                   │
 T2   │ 收到文件数据包             │                   │
      │ 发送 IPC_MSG_FILE_DATA    │                   │
      │ ─────────────────────────►│                   │
      │                           │ ──────────────────►│ 缓存数据
      │                           │                   │
 T3   │ ... (重复T2)              │                   │
      │                           │                   │
 T4   │ 文件传输结束               │                   │
      │ 发送 IPC_MSG_FILE_END     │                   │
      │ ─────────────────────────►│                   │
      │                           │ ──────────────────►│ 完成文件重组
      │                           │                   │ ├─> 完整性校验
      │                           │                   │ ├─> 写入磁盘
      │                           │                   │
 T5   │                           │◄────────────────── │
      │◄────────────────────────── │ IPC_MSG_FILE_COMPLETE
      │ 收到文件还原结果           │                   │
      │                           │                   │
```

---

## 6. DPDK多进程模型

### 6.1 进程模型选择

采用 **非对称多进程模型 (Asymmetric/Non-Peer)**：
- Primary进程：DPI主进程，负责收包、解析、元数据提取
- Secondary进程：文件还原进程，独立运行

### 6.2 启动流程

```bash
# 1. 配置大页内存
./scripts/setup_hugepages.sh

# 2. 启动DPI主进程 (Primary)
sudo ./dpi_main -c 0x0F -n 4 --file-prefix=dpi_engine -- -c config/dpi_engine.conf

# 3. 启动文件还原进程 (Secondary)
sudo ./file_restore_main -c 0xF0 -n 4 --file-prefix=dpi_engine --proc-type=secondary -- -c config/dpi_engine.conf -o /var/dpi_files
```

### 6.3 关键参数说明

| 参数 | Primary进程 | Secondary进程 | 说明 |
|------|-------------|---------------|------|
| `--file-prefix` | dpi_engine | dpi_engine | **必须相同**，共享内存标识 |
| `--proc-type` | primary | secondary | 进程类型 |
| `-c` (coremask) | 0x0F | 0xF0 | **必须不同**，避免CPU竞争 |
| 共享对象 | 主动创建 | 主动查找 | Ring、mempool等 |

---

## 7. 配置管理

### 7.1 主配置文件 (`config/dpi_engine.conf`)

```ini
[dpdk]
# 端口配置
port_id = 0
nb_rx_queues = 2
nb_tx_queues = 2
rx_desc = 1024
tx_desc = 1024
mbuf_pool_size = 8192

# CPU核心绑定（十六进制掩码）
rx_lcore = 0x01
worker_lcore = 0x06

[dpi]
# 流表大小
flow_table_size = 65536
max_flows = 1000000
flow_timeout = 300        # 流超时（秒）

# 协议配置
enable_protocols = http,https,dns,ftp,smtp,pop3,imap,ssh

[reasm]
# Per-worker IP 分片重组（阶段 4）
enabled = true
timeout_seconds = 30      # 未完成报文空闲超时（秒）
max_pending = 256         # 每 worker 最大并发重组任务
byte_budget_mb = 2        # 每 worker 存储字节预算（MB，按收到的未修剪字节计）
max_fragments = 64        # 单报文最大分片数（1-256）

[metadata]
# 流级解析状态池
state_pool_size = 50000

# 结构化元数据输出目录（每 worker 一个 JSONL 文件，留空禁用）
# output_dir = /var/log/dpi/metadata

[file_restore]
# IPC配置
request_ring_size = 4096
response_ring_size = 1024

[log]
level = INFO              # DEBUG, INFO, WARN, ERROR
path = /var/log/dpi/
```

---

## 8. 性能优化要点

### 8.1 DPDK层
- 使用RSS+CRC哈希实现流量分发
- 批量收发包 (`rte_eth_rx_burst`)
- 多队列(rx/tx)绑定不同CPU核心
- 独占CPU核心（避免调度）

### 8.2 DPI层
- 流查找使用DPDK cuckoo hash (`rte_hash`)
- 定期批量清理超时流
- nDPI检测结果缓存

### 8.3 IPC层
- 单生产者单消费者模式 (`RING_F_SP_ENQ | RING_F_SC_DEQ`)
- 批量消息入队（减少内存屏障）
- 消息内存池预分配

### 8.4 文件还原层
- 零拷贝数据传递（共享内存指针）
- 异步磁盘写入
- 大文件分块处理

---

## 9. 扩展性设计

### 9.1 新增协议解析

1. nDPI 内置协议：升级 nDPI 或启用其内置协议即可被 dpi_engine 识别
2. 自定义协议元数据：在 `src/metadata/` 参照 `meta_redis.c` 模式添加提取器，
   通过 `metadata_handler_register()` 注册（协议 ID 见 `include/dpi_flow_types.h`
   的 `PROTO_CUSTOM_*` 定义）

### 9.2 多文件还原进程

可扩展为多个Secondary进程：
```
┌──────────┐     ┌──────────────┐
│ DPI主进程 ├────►│ request_ring │
└──────────┘     └───┬──────┬───┘
                     │      │
              ┌──────┘      └──────┐
              ▼                    ▼
       ┌─────────────┐      ┌─────────────┐
       │ 文件还原#1   │      │ 文件还原#2   │
       └─────────────┘      └─────────────┘
```

通过流哈希分流到不同进程。

---

## 10. 文件检测与还原模块（新增）

### 10.1 模块概览

| 模块 | 文件 | 功能 |
|------|------|------|
| file_magic | `src/filexfer/file_magic.c` | 文件魔数识别（30+文件类型） |
| file_detector | `src/filexfer/file_detector.c` | HTTP文件传输检测 |
| fr_stream | `src/file_restore/fr_stream.c` | TCP流重组与窗口管理 |
| fr_file | `src/file_restore/fr_file.c` | 文件存储与完整性校验 |
| fr_main | `src/file_restore/fr_main.c` | 文件还原进程主循环 |

### 10.2 文件魔数识别

支持识别的文件类型：

| 类别 | 文件类型 |
|------|----------|
| 图像 | PNG, JPEG, GIF, BMP, WEBP, TIFF, ICO |
| 文档 | PDF, DOC, DOCX, XLS, XLSX, PPT, PPTX, RTF |
| 压缩 | ZIP, RAR, 7Z, TAR, GZ, BZ2, XZ |
| 视频 | MP4, AVI, MKV, MOV, WMV, FLV, WebM |
| 音频 | MP3, WAV, FLAC, AAC, OGG, WMA |
| 可执行 | EXE, ELF, DLL, SO, Mach-O, Java Class |
| 数据库 | SQLite |
| 文本 | TXT, XML, JSON, HTML, CSV |

```c
/* 使用示例 */
const uint8_t *data = ...; /* 文件前32字节 */
const file_type_info_t *info = file_magic_identify(data, len);
if (info) {
    printf("Type: %s, Ext: %s, MIME: %s\n",
           info->name, info->extension, info->mime_type);
}
```

### 10.3 HTTP文件传输检测

功能特性：
- 自动检测HTTP响应中的文件下载
- 解析Content-Type、Content-Disposition、Content-Length
- 支持Chunked传输编码
- 魔数验证（Content-Type与实际内容对比）
- IPC消息生成与发送

```c
/* 初始化 */
file_detector_config_t config = {
    .max_concurrent = DPI_FILE_MAX_CONCURRENT,
    .chunk_size = 32 * 1024,
    .timeout = DPI_FILE_TRANSFER_TIMEOUT,
    .enabled = true,
};
file_detector_init(&config, ipc_ctx, &detector);

/* 处理数据包（worker_id 指定该 worker 的 IPC ring） */
file_detector_check(detector, worker_id, flow, payload, payload_len);
```

### 10.4 TCP窗口管理

实现RFC 7323窗口缩放：
- 窗口缩放因子（最高14位左移）
- 滑动窗口状态跟踪
- 零窗口检测与超时
- 窗口更新事件回调

```c
/* 设置窗口缩放 */
fr_stream_set_window_scale(stream, send_scale, recv_scale);

/* 获取可用窗口 */
uint32_t usable = fr_stream_get_usable_window(stream);

/* 检测零窗口 */
bool closed = fr_stream_window_closed(stream);
```

### 10.5 快速重传检测

实现RFC 5681快速重传算法：
- 重复ACK计数（阈值：3）
- 高序列号跟踪
- 快速恢复状态机
- 重传事件回调

```c
/* 设置回调 */
fr_stream_set_callback(stream, fr_callback, user_data);

/* 回调类型 */
typedef enum fr_result {
    FR_RESULT_NONE,           /* 无事件 */
    FR_RESULT_FAST_REXMIT,     /* 快速重传 */
    FR_RESULT_DUP_ACK,         /* 重复ACK */
    FR_RESULT_OOO_DATA,       /* 乱序数据 */
    FR_RESULT_RETRANSMIT,      /* 重传 */
} fr_result_t;
```

### 10.6 进程架构

```
┌─────────────────────────────────────────────────────────────────────┐
│                    DPI 主进程 (Primary)                              │
│                                                                      │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐          │
│  │  DPDK Rx     │───▶│  DPI Engine  │───▶│file_detector │          │
│  │  (收发包)    │    │  (nDPI)      │    │  (文件检测)   │          │
│  └──────────────┘    └──────────────┘    └───────┬──────┘          │
│                                                   │                  │
│                                           IPC Ring│                  │
└───────────────────────────────────────────────────│──────────────────┘
                                                    │
                                                    ▼
┌─────────────────────────────────────────────────────────────────────┐
│                   文件还原进程 (Secondary)                            │
│                                                                      │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐          │
│  │  IPC Ring    │───▶│   fr_main    │───▶│   fr_file    │          │
│  │  (消息接收)   │    │  (主循环)     │    │  (文件存储)   │          │
│  └──────────────┘    └──────────────┘    └──────────────┘          │
│                             │                                        │
│                             ▼                                        │
│                      ┌──────────────┐                               │
│                      │  fr_stream   │                               │
│                      │  (TCP重组)    │                               │
│                      └──────────────┘                               │
└─────────────────────────────────────────────────────────────────────┘
```

---

## 10.6 流审计（src/audit/）

`[audit]` 通道在每条流结束时写一行 JSONL：五元组、起止时间、双向
字节/包数、识别出的应用、是否伴随文件传输。它与检测结论（metadata /
scan 事件）**相互独立**：IPC、文件还原、检测链全都不可用时，审计照常
落盘。字段、边界（无 payload 留存）与运维口径见 `docs/AUDIT.md`。

## 10.7 离线回放（pcap_replay）

集成测试与性能基准不需要网卡：`src/apps/pcap_replay.c` 把 pcap 文件喂进
**与 RX worker 完全相同的** 单包处理函数（`src/dpi/dpi_packet.c`，RX 循环
也调用它），因此两者不会漂移。EAL 以无网卡参数启动
（`--no-huge -m 256 --no-pci`），不做端口配置。

```
pcap_replay --pcap cap.pcap            # 全部报文跑一遍
pcap_replay --pcap cap.pcap --loop 100 # 重复 100 遍（基准）
```

输出摘要包含报文/字节/分片计数、活跃流、pps、文件传输统计与协议直方图，
可作为冒烟测试与性能基线的机器可读输入（`tests/integration/test_pcap_replay.sh`）。

## 11. 性能基准

> 离线回放基线（可执行门禁）：`docs/PERFORMANCE.md`，
> 脚本 `tests/perf/run_perf_baseline.sh`。下表的线速目标仍需要真实网卡 + 多核验证。


### 11.1 目标指标

| 指标 | 目标值 | 测试方法 |
|------|--------|----------|
| 10G线速处理 | ≥ 10Mpps | DPDK testpmd基准测试 |
| 流表容量 | ≥ 100万并发流 | 流表压力测试 |
| 协议识别延迟 | < 100μs | 协议识别延迟测试 |
| 文件还原延迟 | < 1s | 文件还原性能测试 |

### 11.2 单元测试覆盖

```
当前测试状态：33/33 测试组通过（meson test，WSL，2026-12-02）

测试模块（33 组，注册于 tests/meson.build）：
├── test_utils             ✅
├── test_hash              ✅
├── test_log               ✅
├── test_config            ✅
├── test_fr_file           ✅
├── test_fr_main           ✅
├── test_ipv6_parse        ✅
├── test_ipv6_hash         ✅
├── test_metadata_output   ✅
├── test_dpi_engine        ✅（ASan 下 test_get_protocol_category_unknown
│                             存量段错误，系 nDPI 5.0 未知协议 ID 越界，非本仓库缺陷）
├── test_dpi_flow          ✅（含分片注入、元数据接线、双向同流端到端用例）
├── test_dpdk_mbuf         ✅（flow key 方向归一化用例）
├── test_dpdk_reasm        ✅
├── test_meta_http         ✅
├── test_meta_tls          ✅
├── test_meta_dns          ✅
├── test_meta_smtp         ✅
├── test_meta_ftp          ✅
├── test_meta_ssh          ✅
├── test_meta_mysql        ✅
├── test_meta_postgres     ✅
├── test_meta_redis        ✅
├── test_meta_modbus       ✅（MBAP 增量解析：跨包拆帧/异常/滑窗重同步）
├── test_meta_mqtt         ✅（varint 状态机：CONNECT/PUBLISH/超限帧丢弃）
├── test_fr_stream         ✅
├── test_file_magic        ✅
├── test_file_detector     ✅（含 HTTP 上传端到端用例）
├── test_http_file_handler ✅（下载/chunked/上传 pipeline：24 用例）
├── test_parser            ✅（http_parser 全行为 + multipart/chunked：44 用例）
├── test_ftp_parser        ✅（控制行解析边界：23 用例）
├── test_ftp_file_handler  ✅（控制→数据流端口关联：4 用例）
└── test_ipc_ring          ✅

另有（不注册为 meson test）：
├── perf/test_perf_hash    手动运行（tests/perf/run_perf_tests.sh）
├── perf/test_perf_ipc     手动运行
└── integration/           需 -Denable_integration_tests=true
```

---

## 12. 参考资源

### 12.1 官方资料
- [nDPI GitHub](https://github.com/ntop/nDPI) - 协议解析库
- [DPDK官方文档](https://doc.dpdk.org/) - DPDK技术文档
- [DPDK多进程示例](https://doc.dpdk.org/guides/sample_app_ug/multi_process.html)

### 12.2 技术论文
- Luca Deri, "nDPI: Open-source high-speed deep packet inspection" (IWCMC 2014)
- "Using nDPI over DPDK to Classify and Block Unwanted Network Traffic" (DPDK Summit 2018)

---

*文档版本: v1.0*
*创建日期: 2026-04-13*