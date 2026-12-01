# 消除 metadata_extract 透传模块 - 实现计划

## 目标

删除 `metadata_extract.c/h` 透传模块，统一使用处理器注册表接口，减少重复代码和分发逻辑。

---

## 设计决策汇总

| 问题 | 决策 |
|------|------|
| 联合体处理 | 保留 `metadata_result_t`，添加 `metadata_type` 字段到处理器 |
| 输出格式 | 统一为 JSON，删除所有 `to_log` 函数 |
| 迁移策略 | 一次性删除 |
| 类型定义位置 | 新建 `metadata_types.h` |
| 结构体命名 | 结果结构体统一为 `meta_http_t` |
| 工具函数 | 迁移 `has_extractable`、`type_for_protocol`、`type_name` 到 `metadata_handler.h` |
| 废弃处理 | 完全删除，不保留别名 |
| 状态结构体 | 保持在 `metadata_state.h` |
| 测试迁移 | 合并到现有 handler 测试 |

---

## 实现步骤

### 阶段1：创建类型定义文件

#### 1.1 创建 `src/metadata/metadata_types.h`

**内容**：
- `dpi_meta_type` 枚举（从 `dpi_flow_types.h` 移动或重新定义）
- 所有协议结果结构体（重命名为 `meta_http_t`、`meta_tls_t` 等）
- `metadata_result_t` 联合体

**结构体重命名映射**：
| 旧名称 | 新名称 |
|--------|--------|
| `dpi_meta_http` | `meta_http_t` |
| `dpi_meta_tls` | `meta_tls_t` |
| `dpi_meta_dns` | `meta_dns_t` |
| `dpi_meta_smtp` | `meta_smtp_t` |
| `dpi_meta_ftp` | `meta_ftp_t` |
| `dpi_meta_ssh` | `meta_ssh_t` |
| `dpi_meta_mysql` | `meta_mysql_t` |
| `dpi_meta_postgres` | `meta_postgres_t` |
| `dpi_meta_redis` | `meta_redis_t` |

#### 1.2 修改 `src/include/dpi_flow_types.h`

- 删除 `dpi_meta_type` 枚举定义
- 添加 `#include "metadata_types.h"` 注释说明迁移

---

### 阶段2：扩展处理器接口

#### 2.1 修改 `src/metadata/metadata_handler.h`

**添加字段**：
```c
typedef struct metadata_handler {
    uint16_t protocol_id;           /* nDPI protocol ID */
    uint16_t metadata_type;         /* Metadata type枚举值 */
    const char *name;               /* Protocol name */
    size_t state_size;              /* State struct size */
    
    /* Callbacks */
    int (*process_packet)(...);
    int (*extract)(...);
    int (*to_json)(const void *meta, char *buf, size_t size);
} metadata_handler_t;
```

**添加工具函数声明**：
```c
bool metadata_has_extractable(uint16_t protocol_id);
uint16_t metadata_type_for_protocol(uint16_t protocol_id);
const char *metadata_type_name(uint16_t metadata_type);
```

#### 2.2 修改 `src/metadata/metadata_handler.c`

**添加**：
- `meta_type_names[]` 数组（从 `metadata_extract.c` 迁移）
- `metadata_has_extractable()` 实现（使用注册表查找）
- `metadata_type_for_protocol()` 实现（使用注册表查找）
- `metadata_type_name()` 实现

---

### 阶段3：更新协议处理器

每个处理器需要添加 `metadata_type` 字段。

#### 3.1 更新 `meta_http.c`
- 处理器静态实例添加 `.metadata_type = DPI_META_HTTP`
- 重命名结构体 `dpi_meta_http` → `meta_http_t`（在 `metadata_types.h` 中）

#### 3.2 更新 `meta_tls.c`
- 添加 `.metadata_type = DPI_META_TLS`

#### 3.3 更新 `meta_dns.c`
- 添加 `.metadata_type = DPI_META_DNS`

#### 3.4 更新 `meta_smtp.c`
- 添加 `.metadata_type = DPI_META_SMTP`
- 删除 `meta_smtp_to_log()` 函数

#### 3.5 更新 `meta_ftp.c`
- 添加 `.metadata_type = DPI_META_FTP`
- 删除 `meta_ftp_to_log()` 函数

#### 3.6 更新 `meta_ssh.c`
- 添加 `.metadata_type = DPI_META_SSH`
- 删除 `meta_ssh_to_log()` 函数

#### 3.7 更新 `meta_mysql.c`
- 添加 `.metadata_type = DPI_META_MYSQL`

#### 3.8 更新 `meta_postgres.c`
- 添加 `.metadata_type = DPI_META_POSTGRES`

#### 3.9 更新 `meta_redis.c`
- 添加 `.metadata_type = DPI_META_REDIS`

---

### 阶段4：更新头文件引用

#### 4.1 修改 `src/metadata/metadata_state.h`
- 添加 `#include "metadata_types.h"`

#### 4.2 修改 `src/metadata/metadata_handler.h`
- 添加 `#include "metadata_types.h"`

#### 4.3 修改 `src/include/dpi_types.h`
- 删除所有 `dpi_meta_X` 结构体定义
- 添加迁移说明注释：
```c
/* Protocol metadata structures moved to metadata_types.h
 * Use meta_http_t, meta_tls_t, etc.
 */
```

#### 4.4 更新所有协议处理器头文件
- `meta_http.h`：更新结构体名称引用
- `meta_tls.h`：更新结构体名称引用
- `meta_dns.h`：更新结构体名称引用
- `meta_smtp.h`：更新结构体名称引用
- `meta_ftp.h`：更新结构体名称引用
- `meta_ssh.h`：更新结构体名称引用
- `meta_mysql.h`：更新结构体名称引用
- `meta_postgres.h`：更新结构体名称引用
- `meta_redis.h`：更新结构体名称引用

---

### 阶段5：删除透传模块

#### 5.1 删除文件
- `src/metadata/metadata_extract.c`
- `src/metadata/metadata_extract.h`

#### 5.2 更新 `meson.build`
- 从源文件列表中移除 `metadata_extract.c`

---

### 阶段6：迁移测试

#### 6.1 更新 `tests/unit/test_metadata_extract.c`

**修改**：
- 重命名为 `tests/unit/test_metadata_handler.c`
- `test_metadata_extract_*` → `test_handler_extract_*`
- `test_metadata_to_json_*` → `test_handler_to_json_*`
- 删除所有 `test_metadata_to_log_*` 测试用例
- 合并到现有 handler 测试逻辑

#### 6.2 更新 `tests/meson.build`
- 重命名测试文件引用

---

## 文件变更汇总

| 文件 | 操作 |
|------|------|
| `src/metadata/metadata_types.h` | **新增** |
| `src/metadata/metadata_handler.h` | 修改（添加字段和函数） |
| `src/metadata/metadata_handler.c` | 修改（添加工具函数实现） |
| `src/metadata/metadata_extract.c` | **删除** |
| `src/metadata/metadata_extract.h` | **删除** |
| `src/metadata/metadata_state.h` | 修改（添加 include） |
| `src/metadata/meta_http.c` | 修改（添加字段、删除 to_log） |
| `src/metadata/meta_http.h` | 修改（更新类型名） |
| `src/metadata/meta_tls.c` | 修改（添加字段） |
| `src/metadata/meta_tls.h` | 修改（更新类型名） |
| `src/metadata/meta_dns.c` | 修改（添加字段） |
| `src/metadata/meta_dns.h` | 修改（更新类型名） |
| `src/metadata/meta_smtp.c` | 修改（添加字段、删除 to_log） |
| `src/metadata/meta_smtp.h` | 修改（更新类型名） |
| `src/metadata/meta_ftp.c` | 修改（添加字段、删除 to_log） |
| `src/metadata/meta_ftp.h` | 修改（更新类型名） |
| `src/metadata/meta_ssh.c` | 修改（添加字段、删除 to_log） |
| `src/metadata/meta_ssh.h` | 修改（更新类型名） |
| `src/metadata/meta_mysql.c` | 修改（添加字段） |
| `src/metadata/meta_mysql.h` | 修改（更新类型名） |
| `src/metadata/meta_postgres.c` | 修改（添加字段） |
| `src/metadata/meta_postgres.h` | 修改（更新类型名） |
| `src/metadata/meta_redis.c` | 修改（添加字段） |
| `src/metadata/meta_redis.h` | 修改（更新类型名） |
| `src/include/dpi_types.h` | 修改（删除结构体定义） |
| `src/include/dpi_flow_types.h` | 修改（删除枚举定义） |
| `tests/unit/test_metadata_extract.c` | 重命名为 `test_metadata_handler.c` |
| `meson.build` | 修改（更新源文件列表） |
| `tests/meson.build` | 修改（更新测试文件引用） |

---

## 实现顺序

1. 创建 `metadata_types.h`（类型定义 + 联合体）
2. 修改 `dpi_flow_types.h`（删除枚举）
3. 修改 `dpi_types.h`（删除结构体定义）
4. 修改 `metadata_state.h`（添加 include）
5. 修改 `metadata_handler.h`（添加字段和函数声明）
6. 修改 `metadata_handler.c`（添加工具函数实现）
7. 更新所有协议处理器（添加 metadata_type 字段）
8. 删除协议处理器中的 `to_log` 函数
9. 更新所有协议处理器头文件（类型名称）
10. 删除 `metadata_extract.c` 和 `metadata_extract.h`
11. 更新 `meson.build`
12. 迁移测试文件
13. 编译验证
14. 运行测试验证

---

## 验证清单

- [ ] 编译无错误无警告
- [ ] 所有单元测试通过
- [ ] 结构体名称全局替换无遗漏
- [ ] 无残留 `to_log` 函数引用
- [ ] `metadata_extract.h` 无残留 include
