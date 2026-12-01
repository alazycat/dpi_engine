# 为文件检测器创建HTTP解析接缝 - 实现计划

## 目标

提取 file_detector.c 中的HTTP响应解析逻辑到独立模块 proto_http，消除重复代码，创建可复用的HTTP解析接缝。

---

## 设计决策汇总

| 问题 | 决策 |
|------|------|
| 模块位置 | 新建 `src/metadata/proto_http.c/h` |
| 接口范围 | 最小接口：只暴露 `parse_http_response()` |
| 函数命名 | `parse_http_response()` |
| 结构体命名 | `proto_http_response_t` |
| 状态码解析 | 添加，解析 "HTTP/1.1 XXX" 行 |

---

## 接口设计

### 头文件 `src/metadata/proto_http.h`

```c
typedef struct proto_http_response {
    /* HTTP状态行 */
    uint16_t status_code;           /**< HTTP状态码 (200, 404, etc.) */
    
    /* 响应头 */
    char content_type[128];         /**< Content-Type值 */
    char filename[512];             /**< Content-Disposition filename */
    uint64_t content_length;        /**< Content-Length值 */
    
    /* 传输编码 */
    bool chunked;                    /**< Transfer-Encoding: chunked */
    
    /* 解析位置 */
    uint32_t body_offset;            /**< HTTP body起始偏移 */
    
    /* 存在性标志 */
    bool has_content_length;
    bool has_content_disposition;
} proto_http_response_t;

/**
 * @brief 解析HTTP响应
 * @param data 原始HTTP响应数据
 * @param len 数据长度
 * @param resp 输出：解析结果结构体
 * @return DPI_SUCCESS成功，负数错误码失败
 */
int parse_http_response(const uint8_t *data, uint32_t len,
                        proto_http_response_t *resp);
```

---

## 实现步骤

### 阶段1：创建 proto_http 模块

#### 1.1 创建 `src/metadata/proto_http.h`

定义 `proto_http_response_t` 结构体和 `parse_http_response()` 函数声明。

#### 1.2 创建 `src/metadata/proto_http.c`

从 file_detector.c 迁移以下函数（修改为使用新结构体）：
- `find_http_body()` → 内部函数
- `parse_chunk_size()` → 内部函数（供chunked处理使用）
- `parse_http_response()` → 公开接口

新增功能：
- 状态码解析（解析 "HTTP/1.1 XXX" 行）

#### 1.3 更新 `meson.build`

添加 `src/metadata/proto_http.c` 到源文件列表。

---

### 阶段2：重构 file_detector.c

#### 2.1 删除内部函数

删除以下函数：
- `find_http_body()` (行99-129)
- `parse_chunk_size()` (行139-175)
- `parse_http_response()` (行180-293)

#### 2.2 添加头文件引用

```c
#include "proto_http.h"
```

#### 2.3 修改调用点

在 `detect_file_transfer()` 或相关函数中：
```c
proto_http_response_t resp;
int ret = parse_http_response(payload, payload_len, &resp);
if (ret != DPI_SUCCESS) {
    return ret;
}

/* 使用解析结果 */
content_type = resp.content_type;
filename = resp.filename;
body_offset = resp.body_offset;
content_length = resp.content_length;
is_chunked = resp.chunked;
```

#### 2.4 更新结构体引用

将 `file_detector.c` 中所有对旧解析结果的使用改为新结构体字段。

---

### 阶段3：处理 Chunked 编码

当前 file_detector.c 在处理 chunked 传输编码时需要解析每个 chunk 的大小。

**方案**：
- `parse_chunk_size()` 保持为 proto_http.c 内部函数
- 如果 file_detector 需要解析后续 chunk，可添加公开接口或内联处理

**待确认**：chunked 编码处理是流式的还是一次性的？

---

## 文件变更汇总

| 文件 | 操作 |
|------|------|
| `src/metadata/proto_http.h` | **新增** |
| `src/metadata/proto_http.c` | **新增** |
| `src/dpi/file_detector.c` | 修改（删除函数，改用新接口） |
| `src/dpi/file_detector.h` | 可能修改（如果有内部声明） |
| `meson.build` | 修改（添加源文件） |

---

## 实现顺序

1. 创建 `proto_http.h`（接口定义）
2. 创建 `proto_http.c`（从 file_detector.c 迁移代码）
3. 添加状态码解析逻辑
4. 更新 `meson.build`
5. 修改 `file_detector.c` 调用新接口
6. 编译验证
7. 运行测试验证

---

## 验证清单

- [ ] 编译无错误无警告
- [ ] file_detector 相关测试通过
- [ ] HTTP响应解析功能正确（状态码、Content-Type、Content-Disposition、Content-Length、Transfer-Encoding）
- [ ] Body offset 计算正确
- [ ] 无内存泄漏
