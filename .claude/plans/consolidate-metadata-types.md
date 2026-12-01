# 合并类型定义到 metadata_types.h - 实现计划

## 设计决策汇总

| 问题 | 决策 |
|------|------|
| 公共/内部分离 | 公共字段移到 `metadata_types.h`，内部解析状态保留在 `metadata_state.h` |
| 枚举处理 | 所有协议相关枚举随结构体移动到 `metadata_types.h` |
| 文件结构 | 保留两文件 |
| 结构体命名 | 公共用 `meta_X_state_t`，内部用 `meta_X_parser_t` |
| state_size | 有内部状态的协议指向 `sizeof(meta_X_parser_t)`，无内部状态的为 0 |

---

## 协议分类

### 无内部状态协议（批量提取）

| 协议 | `state_size` | `process_packet` |
|------|-------------|-----------------|
| HTTP | 0 | NULL |
| TLS | 0 | NULL |
| DNS | 0 | NULL |
| MySQL | 0 | NULL |
| PostgreSQL | 0 | NULL |
| Redis | 0 | NULL |

### 有内部状态协议（增量解析）

| 协议 | `state_size` | `process_packet` | 内部状态结构体 |
|------|-------------|-----------------|----------------|
| SMTP | `sizeof(meta_smtp_parser_t)` | 有 | `meta_smtp_parser_t` |
| FTP | `sizeof(meta_ftp_parser_t)` | 有 | `meta_ftp_parser_t` |
| SSH | `sizeof(meta_ssh_parser_t)` | 有 | `meta_ssh_parser_t` |

---

## 文件结构

### `metadata_types.h`（公共类型）

```
- meta_type_t 枚举
- metadata_hdr_t 头结构体
- 协议相关枚举：
  - smtp_auth_method_t
  - ftp_transfer_type_t, ftp_transfer_dir_t
  - ssh_auth_method_t
  - mysql_command_t, mysql_auth_method_t
  - pgsql_auth_method_t
  - redis_op_type_t
- 公共结构体：
  - meta_http_state_t
  - meta_tls_state_t
  - meta_dns_state_t
  - meta_smtp_state_t
  - meta_ftp_state_t
  - meta_ssh_state_t
  - meta_mysql_state_t
  - meta_postgres_state_t
  - meta_redis_state_t
- metadata_result_t 联合体
- metadata_type_name() 声明
```

### `metadata_state.h`（内部解析状态）

```
- #include "metadata_types.h"
- 内部解析状态结构体：
  - meta_smtp_parser_t
  - meta_ftp_parser_t
  - meta_ssh_parser_t
```

---

## 实现步骤

### 阶段1：更新 `metadata_types.h`

移动所有公共类型定义，添加 `metadata_result_t` 联合体。

### 阶段2：更新 `metadata_state.h`

删除已移动的类型，仅保留内部解析状态结构体。

### 阶段3：更新协议处理器

- meta_smtp.c：更新 `state_size` 为 `sizeof(meta_smtp_parser_t)`
- meta_ftp.c：更新 `state_size` 为 `sizeof(meta_ftp_parser_t)`
- meta_ssh.c：更新 `state_size` 为 `sizeof(meta_ssh_parser_t)`

### 阶段4：更新头文件引用

确保依赖关系正确。

### 阶段5：编译验证

---

## 文件变更汇总

| 文件 | 操作 |
|------|------|
| `src/metadata/metadata_types.h` | 大幅扩展 |
| `src/metadata/metadata_state.h` | 缩减 |
| `src/metadata/meta_smtp.c` | 修改 state_size |
| `src/metadata/meta_ftp.c` | 修改 state_size |
| `src/metadata/meta_ssh.c` | 修改 state_size |
