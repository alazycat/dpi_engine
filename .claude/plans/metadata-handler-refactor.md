# 元数据处理器架构重构计划

## 目标

将协议元数据提取从硬编码分发改为处理器注册模式，实现：
1. 添加新协议只需注册处理器，无需修改核心代码
2. 所有协议统一使用相同接口
3. 状态存储从内嵌 union 改为内存池分配

---

## 实现步骤

### 阶段1：框架搭建

#### 1.1 创建处理器接口定义

**文件**: `src/metadata/metadata_handler.h`

定义处理器接口：
- `metadata_handler_t` 结构体
- 注册、查找、初始化、清理函数声明

#### 1.2 实现处理器注册表

**文件**: `src/metadata/metadata_handler.c`

实现：
- 全局注册表 `g_metadata_handlers`
- `metadata_handler_register()` - 注册处理器
- `metadata_handler_find()` - 按协议ID查找
- `metadata_handlers_init()` - 初始化并注册内置处理器
- `metadata_handlers_cleanup()` - 清理注册表
- `metadata_state_pool_init()` - 初始化共享内存池
- `metadata_state_alloc()` - 从内存池分配状态
- `metadata_state_free()` - 释放状态到内存池

#### 1.3 定义状态结构体

**文件**: `src/metadata/metadata_state.h`

将现有元数据结构体定义从 `dpi_types.h` 移动到此文件：
- `meta_smtp_state_t` (原 `dpi_meta_smtp`)
- `meta_ftp_state_t` (原 `dpi_meta_ftp`)
- `meta_ssh_state_t` (原 `dpi_meta_ssh`)
- `meta_http_t` (原 `dpi_meta_http`)
- `meta_tls_t` (原 `dpi_meta_tls`)
- `meta_dns_t` (原 `dpi_meta_dns`)
- `meta_mysql_t` (原 `dpi_meta_mysql`)
- `meta_postgres_t` (原 `dpi_meta_postgres`)
- `meta_redis_t` (原 `dpi_meta_redis`)

#### 1.4 修改流表结构

**文件**: `src/dpi/dpi_flow.h`

修改 `dpi_flow_entry`：
- 移除 `union { ... } meta`
- 移除 `uint8_t meta_type`
- 添加 `void *meta_state`
- 添加 `const metadata_handler_t *meta_handler`
- 保留 `uint8_t meta_complete`

**文件**: `src/dpi/dpi_flow.c`

修改：
- `flow_table_create()` - 初始化时预分配状态内存池
- `flow_table_destroy()` - 释放状态内存池
- `flow_entry_init()` - 初始化新字段为 NULL
- `flow_entry_cleanup()` - 调用处理器 `on_flow_end`（如有）并释放状态

#### 1.5 添加配置项

**文件**: `config/dpi_engine.conf`

添加：
```ini
[metadata]
state_pool_size = 50000
max_state_size = 0
```

**文件**: `src/common/config.c`

添加配置项解析。

---

### 阶段2：迁移协议处理器

每个处理器需要：

1. 定义静态 `metadata_handler_t` 实例
2. 将状态结构体重命名并移到 `metadata_state.h`
3. 实现 `process_packet`（增量协议）或保持 NULL
4. 实现 `extract` 函数
5. 在 `metadata_handlers_init()` 中注册

#### 2.1 SMTP 处理器

**文件**: `src/metadata/meta_smtp.c`

- 重命名 `dpi_meta_smtp` 为 `meta_smtp_state_t`
- 创建静态处理器实例
- 注册处理器

#### 2.2 FTP 处理器

**文件**: `src/metadata/meta_ftp.c`

- 重命名 `dpi_meta_ftp` 为 `meta_ftp_state_t`
- 创建静态处理器实例
- 注册处理器

#### 2.3 SSH 处理器

**文件**: `src/metadata/meta_ssh.c`

- 重命名 `dpi_meta_ssh` 为 `meta_ssh_state_t`
- 创建静态处理器实例
- 注册处理器

#### 2.4 HTTP 处理器

**文件**: `src/metadata/meta_http.c`

- 重命名 `dpi_meta_http` 为 `meta_http_t`
- 创建静态处理器实例（`state_size = 0`）
- 注册处理器

#### 2.5 TLS 处理器

**文件**: `src/metadata/meta_tls.c`

- 重命名 `dpi_meta_tls` 为 `meta_tls_t`
- 创建静态处理器实例（`state_size = 0`）
- 注册处理器

#### 2.6 DNS 处理器

**文件**: `src/metadata/meta_dns.c`

- 重命名 `dpi_meta_dns` 为 `meta_dns_t`
- 创建静态处理器实例（`state_size = 0`）
- 注册处理器

#### 2.7 MySQL 处理器

**文件**: `src/metadata/meta_mysql.c`

- 重命名 `dpi_meta_mysql` 为 `meta_mysql_t`
- 创建静态处理器实例（`state_size = 0`）
- 注册处理器

#### 2.8 PostgreSQL 处理器

**文件**: `src/metadata/meta_postgres.c`

- 重命名 `dpi_meta_postgres` 为 `meta_postgres_t`
- 创建静态处理器实例（`state_size = 0`）
- 注册处理器

#### 2.9 Redis 处理器

**文件**: `src/metadata/meta_redis.c`

- 重命名 `dpi_meta_redis` 为 `meta_redis_t`
- 创建静态处理器实例（`state_size = 0`）
- 注册处理器

---

### 阶段3：修改主循环

**文件**: `src/main/dpi_main.c`

替换硬编码分发逻辑为通用处理器调用：

```c
if (flow->protocol_detected) {
    const metadata_handler_t *handler = flow->meta_handler;
    
    if (handler == NULL) {
        handler = metadata_handler_find(flow->protocol_id);
        if (handler != NULL) {
            flow->meta_handler = handler;
        }
    }
    
    if (handler != NULL && handler->process_packet != NULL) {
        bool is_from_client = /* ... */;
        handler->process_packet(payload, payload_len, is_from_client, flow->meta_state);
    }
}
```

---

### 阶段4：清理

#### 4.1 移除旧代码

- 删除 `metadata_extract.h` 中的协议特定函数声明
- 删除 `metadata_extract.c` 中的分发器实现
- 从 `dpi_types.h` 移除元数据结构体定义
- 更新所有 `#include` 引用

#### 4.2 更新构建系统

**文件**: `meson.build`

- 添加新源文件
- 移除旧源文件

#### 4.3 更新测试

- 更新单元测试以使用新接口
- 添加处理器注册测试

---

## 文件变更汇总

| 文件 | 操作 |
|------|------|
| `src/metadata/metadata_handler.h` | 新增 |
| `src/metadata/metadata_handler.c` | 新增 |
| `src/metadata/metadata_state.h` | 新增 |
| `src/dpi/dpi_flow.h` | 修改 |
| `src/dpi/dpi_flow.c` | 修改 |
| `src/main/dpi_main.c` | 修改 |
| `src/metadata/meta_smtp.c` | 修改 |
| `src/metadata/meta_ftp.c` | 修改 |
| `src/metadata/meta_ssh.c` | 修改 |
| `src/metadata/meta_http.c` | 修改 |
| `src/metadata/meta_tls.c` | 修改 |
| `src/metadata/meta_dns.c` | 修改 |
| `src/metadata/meta_mysql.c` | 修改 |
| `src/metadata/meta_postgres.c` | 修改 |
| `src/metadata/meta_redis.c` | 修改 |
| `src/metadata/metadata_extract.h` | 删除或重构 |
| `src/metadata/metadata_extract.c` | 删除或重构 |
| `src/include/dpi_types.h` | 修改 |
| `config/dpi_engine.conf` | 修改 |
| `meson.build` | 修改 |

---

## 实现顺序

1. 创建框架文件（metadata_handler.h/c, metadata_state.h）
2. 修改流表结构（dpi_flow.h/c）
3. 迁移增量处理协议（SMTP, FTP, SSH）
4. 迁移批量提取协议（HTTP, TLS, DNS, MySQL, PostgreSQL, Redis）
5. 修改主循环（dpi_main.c）
6. 清理和测试
