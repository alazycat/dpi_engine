# 提取公共工具函数消除重复 - 实现计划

## 设计决策汇总

| 问题 | 决策 |
|------|------|
| `safe_strcpy` 处理 | 扩展 `dpi_strlcpy`，添加NULL检查 |
| NULL检查行为 | 返回NULL + 设置 `errno = EINVAL` |
| `json_escape` 签名 | 返回目标指针 `char *` |
| 控制字符处理 | 转义控制字符（`\n` → `\\n`, `\t` → `\\t` 等） |
| 迁移范围 | 全部9个文件 |

---

## 接口设计

### utils.h 新增声明

```c
/**
 * @brief 安全字符串复制（带NULL检查）
 * @param dest 目标缓冲区
 * @param src 源字符串
 * @param size 目标缓冲区大小
 * @return 成功返回dest指针，失败返回NULL并设置errno
 * @note NULL参数会设置errno=EINVAL并返回NULL
 */
char *dpi_strlcpy(char *dest, const char *src, size_t size);

/**
 * @brief JSON字符串转义
 * @param src 源字符串
 * @param dest 目标缓冲区
 * @param dest_size 目标缓冲区大小
 * @return 成功返回dest指针，失败返回NULL
 *
 * 转义规则：
 * - `"` → `\"`
 * - `\` → `\\`
 * - 控制字符：`\n` → `\\n`, `\t` → `\\t`, `\r` → `\\r` 等
 * - 其他可打印ASCII字符保持不变
 * - 非ASCII字符过滤掉
 */
char *dpi_json_escape(const char *src, char *dest, size_t dest_size);
```

---

## 控制字符转义表

| 字符 | ASCII | 转义序列 |
|------|-------|----------|
| `\n` | 10 | `\\n` |
| `\t` | 9 | `\\t` |
| `\r` | 13 | `\\r` |
| `\b` | 8 | `\\b` |
| `\f` | 12 | `\\f` |
| 其他控制字符 | 0-31 | `\\xXX` 或过滤 |

---

## 实现步骤

### 阶段1：扩展 utils.c

1. 修改 `dpi_strlcpy` 实现，添加NULL检查
2. 添加 `dpi_json_escape` 函数实现

### 阶段2：迁移元数据处理器

按顺序修改9个文件：
1. meta_http.c
2. meta_tls.c
3. meta_dns.c
4. meta_smtp.c
5. meta_ftp.c
6. meta_ssh.c
7. meta_mysql.c
8. meta_postgres.c
9. meta_redis.c

每个文件的修改：
- 删除 `safe_strcpy` 静态函数
- 删除 `json_escape` 静态函数
- 替换调用：`safe_strcpy(...)` → `dpi_strlcpy(...)`
- 替换调用：`json_escape(...)` → `dpi_json_escape(...)`

### 阶段3：编译验证

---

## 文件变更汇总

| 文件 | 操作 |
|------|------|
| `src/common/utils.h` | 添加 `dpi_json_escape` 声明 |
| `src/common/utils.c` | 修改 `dpi_strlcpy`，添加 `dpi_json_escape` |
| `src/metadata/meta_http.c` | 删除重复函数，改用公共接口 |
| `src/metadata/meta_tls.c` | 删除重复函数，改用公共接口 |
| `src/metadata/meta_dns.c` | 删除重复函数，改用公共接口 |
| `src/metadata/meta_smtp.c` | 删除重复函数，改用公共接口 |
| `src/metadata/meta_ftp.c` | 删除重复函数，改用公共接口 |
| `src/metadata/meta_ssh.c` | 删除重复函数，改用公共接口 |
| `src/metadata/meta_mysql.c` | 删除重复函数，改用公共接口 |
| `src/metadata/meta_postgres.c` | 删除重复函数，改用公共接口 |
| `src/metadata/meta_redis.c` | 删除重复函数，改用公共接口 |

---

## 预计代码减少

- 删除重复代码：约 252 行
- 新增公共代码：约 40 行
- 净减少：约 212 行
