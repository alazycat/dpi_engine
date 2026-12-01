# 元数据提取扩展开发计划

## 文档信息

| 项目 | 内容 |
|------|------|
| 版本 | 1.1 |
| 日期 | 2026-12-01 |
| 状态 | 规划中（1.1/1.2 现状已按 2026-12-01 代码实际校正；开发项一已实现，二至四待开发） |

---

## 目录

1. [项目现状](#1-项目现状)
2. [开发项概览](#2-开发项概览)
3. [开发项一：数据库协议元数据](#3-开发项一数据库协议元数据)
4. [开发项二：RDP远程桌面元数据](#4-开发项二rdp远程桌面元数据)
5. [开发项三：IM即时通讯元数据](#5-开发项三im即时通讯元数据)
6. [开发项四：敏感数据检测](#6-开发项四敏感数据检测)
7. [实现优先级与依赖关系](#7-实现优先级与依赖关系)
8. [测试计划](#8-测试计划)

---

## 1. 项目现状

### 1.1 已实现协议

> **校正（2026-12-01）**：下表已按代码实际更新。早期文档声称的
> `src/dpi/protocols/proto_*.c`（含 proto_modbus/proto_mqtt）从未存在，
> Modbus/MQTT 仅有协议 ID 常量定义（`include/dpi_flow_types.h:64-65`），
> 解析器未实现。

| 协议 | 模块 | 元数据字段 |
|------|------|-----------|
| HTTP | `meta_http.c` | method, url, host, user_agent, content_type, referer, status_code |
| TLS | `meta_tls.c` | sni, issuer, subject, cipher_suite, tls_version, validation |
| DNS | `meta_dns.c` | query_name, query_type, response_ips, response_code |
| SMTP | `meta_smtp.c` | mail_from, rcpt_to, subject, auth_user, client_id, server_id |
| FTP | `meta_ftp.c` | username, filename, data_channel, file_size, transfer_type |
| SSH | `meta_ssh.c` | client/server_version, hassh指纹, algorithms, auth_method |
| MySQL | `meta_mysql.c` | username, database, server_version, query, connection_id |
| PostgreSQL | `meta_postgres.c` | username, database, server_version, query, backend_pid, auth_success |
| Redis | `meta_redis.c` | command, key, db_index, op_type, is_dangerous |
| Modbus | `meta_modbus.c` | transaction_id, unit_id, function_code+name, start_addr, quantity, is_request, is_exception, exception_code, request/response_count |
| MQTT | `meta_mqtt.c` | message_type, protocol_version, client_id, username, is_anonymous, topic, qos, publish_count |

### 1.2 现有架构

```
src/metadata/
├── metadata_handler.c/h    # 处理器注册表（按 nDPI 协议 ID 分发）
├── metadata_output.c/h     # 结构化 JSONL 输出（per-worker 独立文件）
├── metadata_types.h        # 元数据类型
├── metadata_state.h        # 解析器内部状态
├── meta_http.c/h           # HTTP提取
├── meta_tls.c/h            # TLS提取
├── meta_dns.c/h            # DNS提取
├── meta_smtp.c/h           # SMTP提取
├── meta_ftp.c/h            # FTP提取
├── meta_ssh.c/h            # SSH提取
├── meta_mysql.c/h          # MySQL提取
├── meta_postgres.c/h       # PostgreSQL提取
├── meta_redis.c/h          # Redis提取
├── meta_modbus.c/h         # Modbus/TCP提取（增量MBAP解析）
└── meta_mqtt.c/h           # MQTT提取（增量报文解析）
```

数据面接线：nDPI 检测成功 → `metadata_handler` 挂接 per-flow handler →
逐包喂增量 → extract 成功后 `metadata_output` 写 JSONL（见
DEVELOPMENT_PLAN.md 1.3/1.5 节）。

### 1.3 元数据结构模式

```c
/* 标准结构模式 */
struct dpi_meta_xxx {
    struct dpi_metadata_hdr hdr;   /* 通用头部 */
    /* 协议特定字段 */
    char field1[N];
    char field2[N];
    uint8_t flags;
    uint8_t reserved[N];            /* 对齐填充 */
};
```

---

## 2. 开发项概览

| 开发项 | 状态 | 优先级 | 复杂度 | 预计时间 |
|--------|------|--------|----------|----------|
| 数据库协议元数据（MySQL/PostgreSQL/Redis） | ✅ 已实现（`meta_mysql/postgres/redis.c`） | 高 | 中 | - |
| RDP远程桌面元数据 | ⏳ 待开发 | 高 | 中 | 3天 |
| IM即时通讯（XMPP） | ⏳ 待开发 | 中 | 中 | 3天 |
| 敏感数据检测 | ⏳ 待开发 | 高 | 高 | 4天 |

**剩余预计时间：10天**

---

## 3. 开发项一：数据库协议元数据

### 3.1 概述

将现有的自定义协议解析器（MySQL、PostgreSQL、Redis）升级为完整元数据提取模块，支持数据库安全审计需求。

**安全审计价值：**
- SQL注入攻击检测
- 敏感表访问审计
- 异常查询行为识别
- 数据库用户行为分析

### 3.2 MySQL元数据

#### 3.2.1 数据结构

```c
/* src/include/dpi_types.h */

enum dpi_mysql_command {
    DPI_MYSQL_CMD_SLEEP = 0,
    DPI_MYSQL_CMD_QUIT = 1,
    DPI_MYSQL_CMD_INIT_DB = 2,
    DPI_MYSQL_CMD_QUERY = 3,
    DPI_MYSQL_CMD_FIELD_LIST = 4,
    DPI_MYSQL_CMD_CREATE_DB = 5,
    DPI_MYSQL_CMD_DROP_DB = 6,
    DPI_MYSQL_CMD_REFRESH = 7,
    DPI_MYSQL_CMD_SHUTDOWN = 8,
    DPI_MYSQL_CMD_STATISTICS = 9,
    DPI_MYSQL_CMD_PROCESS_INFO = 10,
    DPI_MYSQL_CMD_CONNECT = 11,
    DPI_MYSQL_CMD_PROCESS_KILL = 12,
    DPI_MYSQL_CMD_DEBUG = 13,
    DPI_MYSQL_CMD_PING = 14,
    DPI_MYSQL_CMD_TIME = 15,
    DPI_MYSQL_CMD_DELAYED_INSERT = 16,
    DPI_MYSQL_CMD_CHANGE_USER = 17,
    DPI_MYSQL_CMD_BINLOG_DUMP = 18,
    DPI_MYSQL_CMD_TABLE_DUMP = 19,
    DPI_MYSQL_CMD_CONNECT_OUT = 20,
    DPI_MYSQL_CMD_REGISTER_SLAVE = 21,
    DPI_MYSQL_CMD_STMT_PREPARE = 22,
    DPI_MYSQL_CMD_STMT_EXECUTE = 23,
    DPI_MYSQL_CMD_STMT_SEND_LONG_DATA = 24,
    DPI_MYSQL_CMD_STMT_CLOSE = 25,
    DPI_MYSQL_CMD_STMT_RESET = 26,
    DPI_MYSQL_CMD_SET_OPTION = 27,
    DPI_MYSQL_CMD_STMT_FETCH = 28,
};

struct dpi_meta_mysql {
    struct dpi_metadata_hdr hdr;
    char username[64];             /* 登录用户名 */
    char database[64];             /* 当前数据库 */
    char server_version[32];       /* MySQL服务器版本 (5.7.32-log) */
    char client_version[32];       /* 客户端版本 */
    char query[2048];              /* SQL查询语句（截断） */
    char table[128];               /* 涉及的表名（提取） */
    uint32_t connection_id;        /* MySQL连接ID */
    uint16_t server_port;          /* 服务器端口 */
    uint16_t error_code;           /* 错误码（如有） */
    uint8_t  command;              /* 当前命令类型 */
    uint8_t  auth_method;          /* 认证方式：native, sha256, caching_sha2 */
    uint8_t  auth_success;         /* 登录成功标志 */
    uint8_t  ssl_enabled;          /* SSL加密标志 */
    uint8_t  is_admin;             /* 管理员命令标志 */
    uint8_t  sensitive_op;         /* 敏感操作标志（DROP/DELETE/TRUNCATE） */
};
```

#### 3.2.2 提取时机

| 阶段 | 触发条件 | 提取内容 |
|------|----------|----------|
| 连接建立 | 握手包 | server_version, auth_method, connection_id |
| 认证完成 | 认证响应 | username, database, auth_success |
| 命令执行 | COM_QUERY | query, command, sensitive_op |
| 错误响应 | ERROR包 | error_code |

#### 3.2.3 敏感操作检测

```c
/* 敏感SQL关键字 */
static const char *sensitive_keywords[] = {
    "DROP", "DELETE", "TRUNCATE", "GRANT", "REVOKE",
    "ALTER USER", "CREATE USER", "DROP USER",
    "LOAD_FILE", "INTO OUTFILE", "INTO DUMPFILE",
    NULL
};

/* 敏感表检测 */
static const char *sensitive_tables[] = {
    "user", "users", "account", "accounts",
    "password", "passwd", "credential",
    "admin", "administrator",
    "order", "orders", "payment", "transaction",
    NULL
};
```

### 3.3 PostgreSQL元数据

#### 3.3.1 数据结构

```c
/* src/include/dpi_types.h */

enum dpi_pgsql_msg_type {
    DPI_PGSQL_MSG_QUERY = 'Q',
    DPI_PGSQL_MSG_PARSE = 'P',
    DPI_PGSQL_MSG_BIND = 'B',
    DPI_PGSQL_MSG_EXECUTE = 'E',
    DPI_PGSQL_MSG_DESCRIBE = 'D',
    DPI_PGSQL_MSG_SYNC = 'S',
    DPI_PGSQL_MSG_CLOSE = 'C',
    DPI_PGSQL_MSG_TERMINATE = 'X',
    DPI_PGSQL_MSG_COPY_DATA = 'd',
    DPI_PGSQL_MSG_COPY_DONE = 'c',
    DPI_PGSQL_MSG_COPY_FAIL = 'f',
};

struct dpi_meta_postgres {
    struct dpi_metadata_hdr hdr;
    char username[64];             /* 登录用户名 */
    char database[64];             /* 目标数据库 */
    char server_version[32];       /* PostgreSQL版本 (14.2) */
    char client_encoding[32];      /* 客户端编码 (UTF8) */
    char query[2048];              /* SQL查询语句 */
    char table[128];               /* 涉及的表名 */
    uint32_t backend_pid;          /* 后端进程PID */
    uint32_t backend_key;          /* 取消密钥 */
    uint16_t server_port;          /* 服务器端口 */
    uint8_t  msg_type;             /* 当前消息类型 */
    uint8_t  auth_method;          /* 认证方式：md5, scram-sha-256, cert */
    uint8_t  auth_success;         /* 认证成功标志 */
    uint8_t  ssl_used;             /* SSL连接标志 */
    uint8_t  is_prepared;          /* 预编译语句标志 */
    uint8_t  sensitive_op;         /* 敏感操作标志 */
    uint8_t  reserved[2];
};
```

#### 3.3.2 PostgreSQL协议特点

- 前端-后端消息协议（v3.0）
- 启动消息包含参数：user, database, options
- 认证消息链：AuthenticationOk/MD5Password/SCRAM
- 支持预编译语句（Parse/Bind/Execute）

### 3.4 Redis元数据

#### 3.4.1 数据结构

```c
/* src/include/dpi_types.h */

enum dpi_redis_op_type {
    DPI_REDIS_OP_READ = 0,         /* GET, MGET, HGET, LRANGE, etc. */
    DPI_REDIS_OP_WRITE = 1,        /* SET, HSET, LPUSH, etc. */
    DPI_REDIS_OP_DELETE = 2,       /* DEL, UNLINK, FLUSHDB */
    DPI_REDIS_OP_ADMIN = 3,        /* CONFIG, SHUTDOWN, FLUSHALL */
    DPI_REDIS_OP_TRANS = 4,        /* MULTI, EXEC, WATCH */
};

struct dpi_meta_redis {
    struct dpi_metadata_hdr hdr;
    char command[32];              /* Redis命令（大写） */
    char key[512];                 /* 操作的key（第一个参数） */
    char pattern[256];             /* 模式匹配（KEYS/SCAN） */
    char client_addr[64];          /* 客户端地址 */
    char server_version[16];       /* Redis版本（INFO解析） */
    uint32_t db_index;             /* 当前数据库索引（SELECT） */
    uint32_t key_count;            /* 操作key数量 */
    uint8_t  op_type;              /* 操作类型枚举 */
    uint8_t  is_dangerous;         /* 危险命令标志 */
    uint8_t  auth_success;         /* 认证状态 */
    uint8_t  reserved[5];
};
```

#### 3.4.2 Redis危险命令

```c
/* 高危命令列表 */
static const char *dangerous_commands[] = {
    "FLUSHALL",     /* 删除所有数据库 */
    "FLUSHDB",      /* 删除当前数据库 */
    "KEYS",         /* 阻塞式key遍历 */
    "DEBUG",        /* 调试命令 */
    "CONFIG",       /* 配置修改 */
    "SHUTDOWN",     /* 关闭服务器 */
    "BGSAVE",       /* 后台保存 */
    "BGREWRITEAOF", /* AOF重写 */
    "SCRIPT",       /* Lua脚本 */
    "EVAL",         /* 执行Lua */
    "EVALSHA",
    "SLAVEOF",      /* 主从配置 */
    "REPLICAOF",
    NULL
};
```

### 3.5 影响文件

| 文件 | 操作 | 说明 |
|------|------|------|
| `src/include/dpi_types.h` | 修改 | 添加MySQL/PostgreSQL/Redis结构定义 |
| `src/metadata/meta_mysql.h` | 新增 | MySQL元数据接口 |
| `src/metadata/meta_mysql.c` | 新增 | MySQL元数据实现 |
| `src/metadata/meta_postgres.h` | 新增 | PostgreSQL元数据接口 |
| `src/metadata/meta_postgres.c` | 新增 | PostgreSQL元数据实现 |
| `src/metadata/meta_redis.h` | 新增 | Redis元数据接口 |
| `src/metadata/meta_redis.c` | 新增 | Redis元数据实现 |
| `src/metadata/metadata_extract.c` | 修改 | 分发逻辑扩展 |
| `src/metadata/metadata_extract.h` | 修改 | 结果结构扩展 |
| `src/main/dpi_main.c` | 修改 | 主循环集成 |
| `tests/unit/test_meta_mysql.c` | 新增 | MySQL单元测试 |
| `tests/unit/test_meta_postgres.c` | 新增 | PostgreSQL单元测试 |
| `tests/unit/test_meta_redis.c` | 新增 | Redis单元测试 |
| `meson.build` | 修改 | 添加新源文件 |

---

## 4. 开发项二：RDP远程桌面元数据

### 4.1 概述

RDP（Remote Desktop Protocol）是Windows远程桌面的核心协议，对其元数据的提取可以支持：
- 异常远程访问检测
- 横向移动行为分析
- 剪贴板数据泄露检测

**安全审计价值：**
- 检测暴力破解尝试
- 识别异常登录时段/地点
- 监控剪贴板敏感数据传输

### 4.2 RDP协议层次

```
T.123 (ITU-T Standard)
└── T.125 (MCS - Multipoint Communication Service)
    └── T.124 (GCC - Generic Conference Control)
        └── RDP (Remote Desktop Protocol)
            ├── Security Layer (RDP Security / TLS / CredSSP)
            ├── MCS Channels
            │   ├── Main Channel (graphics, input)
            │   ├── Cliprdr Channel (clipboard)
            │   ├── Drdynvc Channel (dynamic virtual channels)
            │   └── Rdpdr Channel (device redirection)
            └── Fast-Path (optimized data transfer)
```

### 4.3 数据结构

```c
/* src/include/dpi_types.h */

enum dpi_rdp_security_level {
    DPI_RDP_SECURITY_NONE = 0,      /* 无加密（不安全） */
    DPI_RDP_SECURITY_STANDARD = 1,  /* 标准RDP安全 */
    DPI_RDP_SECURITY_TLS = 2,       /* TLS加密 */
    DPI_RDP_SECURITY_CREDSSP = 3,   /* CredSSP（NLA） */
    DPI_RDP_SECURITY_HYBRID = 4,    /* 混合模式 */
};

enum dpi_rdp_auth_method {
    DPI_RDP_AUTH_NONE = 0,          /* 无需认证 */
    DPI_RDP_AUTH_NTLM = 1,          /* NTLM认证 */
    DPI_RDP_AUTH_KERBEROS = 2,      /* Kerberos认证 */
    DPI_RDP_AUTH_CERTIFICATE = 3,   /* 证书认证 */
    DPI_RDP_AUTH_SMARTCARD = 4,     /* 智能卡认证 */
};

struct dpi_meta_rdp {
    struct dpi_metadata_hdr hdr;
    char client_name[64];           /* 客户端计算机名 */
    char client_ip[64];             /* 客户端IP（从X.224解析） */
    char server_name[256];          /* 服务器名称（从证书SNI或路由） */
    char username[128];            /* 登录用户名（剪贴板解析） */
    char domain[64];               /* Windows域 */
    char client_version[32];        /* RDP客户端版本 */
    char client_build[16];          /* 客户端构建号 */
    char screen_resolution[32];     /* 分辨率 (1920x1080) */
    uint16_t color_depth;           /* 色深（8/15/16/24/32位） */
    uint16_t server_port;           /* 服务端口（默认3389） */
    uint8_t  security_level;        /* 安全级别枚举 */
    uint8_t  auth_method;           /* 认证方式枚举 */
    uint8_t  auth_success;          /* 认证成功标志 */
    uint8_t  nla_enabled;           /* NLA启用标志 */
    uint8_t  clipboard_redirected;  /* 剪贴板重定向标志 */
    uint8_t  drive_redirected;      /* 磁盘重定向标志 */
    uint8_t  printer_redirected;    /* 打印机重定向标志 */
    uint8_t  reserved[3];
};
```

### 4.4 提取时机

| 阶段 | 协议层 | 提取内容 |
|------|--------|----------|
| 连接请求 | X.224 | client_ip, routing_token |
| 协商 | RDP Negotiation | security_level, nla_enabled |
| MCS连接 | T.125 | client_name, username, domain |
| 能力协商 | RDP Capabilities | screen_resolution, color_depth |
| 通道建立 | MCS | clipboard_redirected, drive_redirected |

### 4.5 RDP协议特征

```c
/* X.224 连接请求（TPKT） */
/* 03 00 00 xx - TPKT标识 */
/* 02 f0 80 - X.224数据标识 */

/* RDP Negotiation Request */
struct rdp_negotiation_req {
    uint8_t  type;           /* 0x01 = TYPE_RDP_NEG_REQ */
    uint8_t  flags;
    uint16_t length;         /* 8 */
    uint32_t requested_protocols;
    /* 0x00000001 = SSL */
    /* 0x00000002 = CREDSSP */
    /* 0x00000004 = HYBRID */
};

/* MCS Connect Initial (包含Client Core Data) */
struct gcc_client_core_data {
    uint32_t version;        /* RDP版本 */
    uint16_t desktop_width;
    uint16_t desktop_height;
    uint16_t color_depth;
    uint16_t sas_sequence;
    uint32_t keyboard_layout;
    uint32_t client_build;
    uint32_t client_name[8]; /* Unicode字符串 */
    /* ... 更多字段 */
};
```

### 4.6 影响文件

| 文件 | 操作 | 说明 |
|------|------|------|
| `src/include/dpi_types.h` | 修改 | 添加RDP结构定义 |
| `src/metadata/meta_rdp.h` | 新增 | RDP元数据接口 |
| `src/metadata/meta_rdp.c` | 新增 | RDP元数据实现（约500行） |
| `src/metadata/metadata_extract.c` | 修改 | 分发逻辑 |
| `src/main/dpi_main.c` | 修改 | 主循环集成 |
| `tests/unit/test_meta_rdp.c` | 新增 | RDP单元测试 |
| `meson.build` | 修改 | 添加新源文件 |

---

## 5. 开发项三：IM即时通讯元数据

### 5.1 概述

XMPP（Extensible Messaging and Presence Protocol）是企业级即时通讯的核心协议。提取其元数据可支持：
- 合规审计（聊天记录留存）
- 敏感信息泄露检测
- 异常行为分析

### 5.2 数据结构

```c
/* src/include/dpi_types.h */

enum dpi_xmpp_msg_type {
    DPI_XMPP_MSG_CHAT = 0,
    DPI_XMPP_MSG_GROUPCHAT = 1,
    DPI_XMPP_MSG_NORMAL = 2,
    DPI_XMPP_MSG_HEADLINE = 3,
    DPI_XMPP_MSG_ERROR = 4,
};

enum dpi_xmpp_presence {
    DPI_XMPP_PRESENCE_UNAVAILABLE = 0,
    DPI_XMPP_PRESENCE_AVAILABLE = 1,
    DPI_XMPP_PRESENCE_AWAY = 2,
    DPI_XMPP_PRESENCE_DND = 3,
    DPI_XMPP_PRESENCE_XA = 4,
};

struct dpi_meta_xmpp {
    struct dpi_metadata_hdr hdr;
    char from_jid[256];           /* 发送者JID (user@domain/resource) */
    char to_jid[256];             /* 接收者JID */
    char message_id[64];          /* 消息ID */
    char thread[64];             /* 会话线程ID */
    char body[1024];             /* 消息内容（截断） */
    char subject[256];           /* 消息主题 */
    char muc_room[128];          /* 群聊房间名 */
    char muc_nickname[64];       /* 群聊昵称 */
    char client_name[64];        /* 客户端软件名（XEP-0092） */
    char client_version[32];     /* 客户端版本 */
    uint16_t msg_type;           /* 消息类型枚举 */
    uint16_t presence;           /* 在线状态枚举 */
    uint8_t  is_encrypted;       /* OMEMO/OpenPGP加密标志 */
    uint8_t  is_muc;             /* 群聊标志 */
    uint8_t  is_mam;             /* MAM归档消息标志 */
    uint8_t  reserved[5];
};
```

### 5.3 XMPP流示例

```xml
<!-- 流开始 -->
<stream:stream xmlns="jabber:client" xmlns:stream="http://etherx.jabber.org/streams">
  <!-- 认证 -->
  <auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="PLAIN">
    AGFsaWNlAHRlc3QxMjM=
  </auth>

  <!-- 消息 -->
  <message from="alice@example.com/resource" to="bob@example.com" type="chat">
    <body>Hello, this is a test message</body>
    <thread>thread-123</thread>
    <subject>Test</subject>
  </message>

  <!-- 群聊消息 -->
  <message from="room@conference.example.com/alice" to="bob@example.com" type="groupchat">
    <body>Hello everyone!</body>
  </message>

  <!-- 在线状态 -->
  <presence>
    <show>away</show>
    <status>In a meeting</status>
  </presence>
</stream:stream>
```

### 5.4 提取时机

| 阶段 | XML元素 | 提取内容 |
|------|---------|----------|
| 流开始 | `<stream:stream>` | from_jid, to_jid (服务器) |
| 认证 | `<auth>` | 认证方式 |
| 消息 | `<message>` | from_jid, to_jid, body, msg_type |
| 群聊 | `<message type="groupchat">` | muc_room, muc_nickname |
| 客户端信息 | `<query xmlns="jabber:iq:version">` | client_name, client_version |

### 5.5 影响文件

| 文件 | 操作 | 说明 |
|------|------|------|
| `src/include/dpi_types.h` | 修改 | 添加XMPP结构定义 |
| `src/metadata/meta_xmpp.h` | 新增 | XMPP元数据接口 |
| `src/metadata/meta_xmpp.c` | 新增 | XMPP元数据实现（约600行） |
| `src/metadata/metadata_extract.c` | 修改 | 分发逻辑 |
| `tests/unit/test_meta_xmpp.c` | 新增 | XMPP单元测试 |

---

## 6. 开发项四：敏感数据检测

### 6.1 概述

在元数据提取基础上，增加敏感数据识别能力，用于：
- 数据泄露防护（DLP）
- 合规审计（GDPR、个人信息保护法）
- 安全事件检测

### 6.2 检测类型

```c
/* src/include/dpi_types.h */

enum dpi_sensitive_type {
    DPI_SENSITIVE_NONE = 0,

    /* 个人身份信息 */
    DPI_SENSITIVE_ID_CARD_CN = 1,     /* 中国身份证 */
    DPI_SENSITIVE_ID_CARD_TW = 2,     /* 台湾身份证 */
    DPI_SENSITIVE_ID_CARD_HK = 3,     /* 香港身份证 */
    DPI_SENSITIVE_PASSPORT_CN = 4,    /* 中国护照 */
    DPI_SENSITIVE_SSN_US = 5,         /* 美国社保号 */

    /* 金融信息 */
    DPI_SENSITIVE_BANK_CARD_CN = 10,  /* 中国银行卡 */
    DPI_SENSITIVE_BANK_CARD_VISA = 11, /* Visa卡 */
    DPI_SENSITIVE_CREDIT_CARD = 12,   /* 信用卡号（Luhn校验） */

    /* 联系方式 */
    DPI_SENSITIVE_PHONE_CN_MOBILE = 20, /* 中国手机号 */
    DPI_SENSITIVE_PHONE_CN_TEL = 21,   /* 中国座机 */
    DPI_SENSITIVE_EMAIL = 22,          /* 邮箱地址 */

    /* 密钥凭据 */
    DPI_SENSITIVE_API_KEY = 30,        /* API密钥 */
    DPI_SENSITIVE_AWS_KEY = 31,        /* AWS Access Key */
    DPI_SENSITIVE_GCP_KEY = 32,        /* GCP Service Account */
    DPI_SENSITIVE_JWT_TOKEN = 33,      /* JWT Token */
    DPI_SENSITIVE_PRIVATE_KEY = 34,    /* PEM私钥 */

    /* 敏感文本 */
    DPI_SENSITIVE_PASSWORD = 40,      /* 密码字段 */
    DPI_SENSITIVE_SQL_INJECTION = 41, /* SQL注入特征 */
    DPI_SENSITIVE_XSS = 42,           /* XSS特征 */

    DPI_SENSITIVE_MAX,
};

struct dpi_sensitive_match {
    enum dpi_sensitive_type type;      /* 敏感类型 */
    uint32_t offset;                  /* 在payload中的偏移 */
    uint32_t length;                  /* 匹配长度 */
    uint8_t  confidence;              /* 置信度 (0-100) */
    char     masked_value[64];        /* 脱敏后的值（前3后4） */
};

struct dpi_sensitive_result {
    uint32_t count;                           /* 匹配数量 */
    struct dpi_sensitive_match matches[16];   /* 匹配结果 */
    uint8_t  has_critical;                    /* 存在高危匹配 */
    uint8_t  reserved[7];
};
```

### 6.3 正则模式

```c
/* src/metadata/sensitive_patterns.c */

/* 中国身份证：18位或15位 */
static const char *pattern_id_card_cn =
    "\\b[1-9]\\d{5}(18|19|20)\\d{2}(0[1-9]|1[0-2])"
    "(0[1-9]|[12]\\d|3[01])\\d{3}[0-9Xx]\\b";

/* 中国手机号：11位，1开头 */
static const char *pattern_phone_cn =
    "\\b1[3-9]\\d{9}\\b";

/* 银行卡号：16位，Luhn校验 */
static const char *pattern_bank_card =
    "\\b\\d{16}\\b";

/* AWS Access Key */
static const char *pattern_aws_key =
    "(?i)AKIA[0-9A-Z]{16}";

/* JWT Token */
static const char *pattern_jwt =
    "eyJ[A-Za-z0-9-_=]+\\.eyJ[A-Za-z0-9-_=]+\\.[A-Za-z0-9-_.+/=]*";

/* PEM私钥 */
static const char *pattern_private_key =
    "-----BEGIN (RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----";

/* SQL注入特征 */
static const char *pattern_sql_injection =
    "(?i)(union.*select|select.*from|insert.*into|delete.*from|"
    "drop\\s+table|update.*set|exec\\s+|or\\s+1\\s*=\\s*1|"
    "'\\s*or\\s*'|\"\\s*or\\s*\")";
```

### 6.4 脱敏处理

```c
/* 身份证脱敏：110101199001011234 -> 110***********1234 */
static void mask_id_card(const char *src, char *dst, size_t size)
{
    size_t len = strlen(src);
    if (len == 18) {
        memcpy(dst, src, 3);
        memset(dst + 3, '*', 11);
        memcpy(dst + 14, src + 14, 4);
        dst[18] = '\0';
    } else if (len == 15) {
        memcpy(dst, src, 3);
        memset(dst + 3, '*', 9);
        memcpy(dst + 12, src + 12, 3);
        dst[15] = '\0';
    }
}

/* 手机号脱敏：13812345678 -> 138****5678 */
static void mask_phone(const char *src, char *dst, size_t size)
{
    memcpy(dst, src, 3);
    memset(dst + 3, '*', 4);
    memcpy(dst + 7, src + 7, 4);
    dst[11] = '\0';
}

/* 银行卡脱敏：6222021234567890 -> 6222********7890 */
static void mask_bank_card(const char *src, char *dst, size_t size)
{
    memcpy(dst, src, 4);
    memset(dst + 4, '*', 8);
    memcpy(dst + 12, src + 12, 4);
    dst[16] = '\0';
}
```

### 6.5 影响文件

| 文件 | 操作 | 说明 |
|------|------|------|
| `src/include/dpi_types.h` | 修改 | 添加敏感数据结构定义 |
| `src/metadata/sensitive_detect.h` | 新增 | 敏感数据检测接口 |
| `src/metadata/sensitive_detect.c` | 新增 | 检测实现（约800行） |
| `src/metadata/sensitive_patterns.c` | 新增 | 正则模式定义 |
| `src/metadata/metadata_extract.c` | 修改 | 集成敏感检测 |
| `tests/unit/test_sensitive_detect.c` | 新增 | 单元测试 |

---

## 7. 实现优先级与依赖关系

### 7.1 开发顺序

```
Phase 1: 数据库协议（第1周）
├── MySQL元数据（2天）
├── PostgreSQL元数据（2天）
└── Redis元数据（1天）

Phase 2: 远程访问协议（第2周前半）
├── RDP元数据（3天）

Phase 3: 即时通讯协议（第2周后半）
├── XMPP元数据（3天）

Phase 4: 敏感数据检测（第3周）
├── 正则引擎集成（1天）
├── 个人身份信息检测（1天）
├── 密钥凭据检测（1天）
└── 注入攻击检测（1天）
```

### 7.2 依赖关系

```
MySQL元数据 ─────┐
PostgreSQL元数据 ├──> metadata_extract.c分发器扩展
Redis元数据 ─────┘
         │
         ▼
RDP元数据 ─────────────────────────────────┐
         │                                  │
         ▼                                  ▼
XMPP元数据 ──────────────────────────> 敏感数据检测
                                            │
                                            ▼
                                      集成到主循环
```

### 7.3 时间估算

| 开发项 | 设计 | 实现 | 测试 | 总计 |
|--------|------|------|------|------|
| MySQL元数据 | 已完成 | 1.5天 | 0.5天 | 2天 |
| PostgreSQL元数据 | 已完成 | 1.5天 | 0.5天 | 2天 |
| Redis元数据 | 已完成 | 0.75天 | 0.25天 | 1天 |
| RDP元数据 | 已完成 | 2天 | 1天 | 3天 |
| XMPP元数据 | 已完成 | 2天 | 1天 | 3天 |
| 敏感数据检测 | 已完成 | 3天 | 1天 | 4天 |
| **总计** | - | **12.25天** | **4.75天** | **15天** |

---

## 8. 测试计划

### 8.1 单元测试

#### 8.1.1 数据库协议测试

| 测试用例 | 说明 |
|----------|------|
| `test_mysql_handshake_parse` | MySQL握手包解析 |
| `test_mysql_auth_parse` | 认证响应解析 |
| `test_mysql_query_extract` | SQL查询提取 |
| `test_mysql_sensitive_op_detect` | 敏感操作检测 |
| `test_postgres_startup_parse` | PostgreSQL启动消息解析 |
| `test_postgres_query_parse` | 查询消息解析 |
| `test_redis_command_parse` | Redis命令解析 |
| `test_redis_dangerous_detect` | 危险命令检测 |

#### 8.1.2 RDP测试

| 测试用例 | 说明 |
|----------|------|
| `test_rdp_tpkt_parse` | TPKT头部解析 |
| `test_rdp_x224_parse` | X.224连接请求解析 |
| `test_rdp_negotiation_parse` | 安全协商解析 |
| `test_rdp_mcs_parse` | MCS连接初始解析 |
| `test_rdp_client_core_data` | 客户端核心数据提取 |

#### 8.1.3 敏感数据测试

| 测试用例 | 说明 |
|----------|------|
| `test_detect_id_card_cn` | 中国身份证检测 |
| `test_detect_phone_cn` | 中国手机号检测 |
| `test_detect_bank_card` | 银行卡号检测（含Luhn校验） |
| `test_detect_aws_key` | AWS密钥检测 |
| `test_detect_jwt_token` | JWT令牌检测 |
| `test_detect_sql_injection` | SQL注入特征检测 |
| `test_masking` | 脱敏处理正确性 |

### 8.2 模拟流量测试

#### 8.2.1 数据库协议模拟

```python
# tests/integration/gen_mysql_traffic.py
from scapy.all import *

# MySQL握手包
mysql_handshake = (
    b'\x0a'  # protocol version
    b'5.7.32-log\x00'  # server version
    b'\x01\x00\x00\x00'  # connection ID
    b'\x00\x00\x00\x00\x00\x00\x00\x00'  # auth plugin data part 1
    b'\x00'  # filler
    b'\x00\x00'  # capability flags lower
    b'\x21'  # character set
    b'\x00\x00'  # status flags
    b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'  # filler
)

# MySQL COM_QUERY
def mysql_query_packet(sql):
    length = len(sql) + 1
    return bytes([
        length & 0xff,
        (length >> 8) & 0xff,
        (length >> 16) & 0xff,
        0x00,  # sequence
        0x03,  # COM_QUERY
    ]) + sql.encode()
```

#### 8.2.2 RDP流量模拟

```python
# tests/integration/gen_rdp_traffic.py

# TPKT + X.224 Connection Request
def rdp_connection_request(client_ip, routing_token):
    # TPKT header
    tpkt = bytes([0x03, 0x00])  # version, reserved

    # X.224 Connection Request
    x224_data = routing_token.encode() + b'\r\n'
    x224 = bytes([
        len(x224_data) + 7,  # length indicator
        0x02,  # X.224 type: CR
        0xf0, 0x80,  # destination reference
        0x00, 0x00,  # source reference
        0x00,  # class option
    ]) + x224_data

    tpkt += bytes([0x00, len(x224) + 4])  # TPKT length
    return tpkt + x224
```

### 8.3 性能测试

| 指标 | 目标 | 说明 |
|------|------|------|
| MySQL解析延迟 | < 50us | 单包解析时间 |
| PostgreSQL解析延迟 | < 50us | 单包解析时间 |
| Redis解析延迟 | < 20us | 单包解析时间 |
| RDP解析延迟 | < 100us | 单包解析时间 |
| 敏感数据检测延迟 | < 200us | 1KB payload |
| 内存占用 | < 10MB | 元数据模块 |

---

## 附录A：配置文件模板

```ini
; config/dpi_engine.conf

[metadata]
; 已有协议
extract_http = true
extract_tls = true
extract_dns = true
extract_smtp = true
extract_ftp = true
extract_ssh = true

; 新增协议
extract_mysql = true
extract_postgres = true
extract_redis = true
extract_rdp = true
extract_xmpp = true

; 敏感数据检测
detect_sensitive = true
detect_id_card = true
detect_phone = true
detect_bank_card = true
detect_api_key = true
detect_sql_injection = true

; 日志配置
log_sensitive = false           ; 是否记录敏感数据（脱敏后）
sensitive_mask_char = *
```

---

## 附录B：JSON输出示例

### MySQL元数据

```json
{
  "type": "mysql",
  "timestamp": 1717234567890,
  "flow_id": 12345678,
  "username": "root",
  "database": "mysql",
  "server_version": "5.7.32-log",
  "connection_id": 12345,
  "query": "SELECT * FROM user WHERE Host='localhost'",
  "command": "QUERY",
  "auth_success": true,
  "ssl_enabled": true,
  "sensitive_op": false
}
```

### 敏感数据检测结果

```json
{
  "sensitive_detected": true,
  "count": 2,
  "matches": [
    {
      "type": "ID_CARD_CN",
      "offset": 128,
      "length": 18,
      "confidence": 95,
      "masked_value": "110***********1234"
    },
    {
      "type": "PHONE_CN_MOBILE",
      "offset": 256,
      "length": 11,
      "confidence": 99,
      "masked_value": "138****5678"
    }
  ],
  "has_critical": true
}
```

---

## 文档修订历史

| 版本 | 日期 | 作者 | 说明 |
|------|------|------|------|
| 1.0 | 2026-06-01 | Claude | 初始版本 |
