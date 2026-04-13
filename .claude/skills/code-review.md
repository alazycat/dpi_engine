# 代码审查指南

对DPI引擎代码进行系统性审查，确保符合项目规范和质量标准。

## 触发条件

- 用户请求代码审查、代码检查、代码review
- 提交前自动触发（如已配置hook）
- 合并请求审查

## 审查维度

### 一、安全审查 [CRITICAL]

#### 1.1 敏感信息检查

```bash
# 检查硬编码密钥
grep -rn "password\s*=\s*\"" src/ --include="*.c"
grep -rn "api_key\s*=\s*\"" src/ --include="*.c"
grep -rn "secret\s*=\s*\"" src/ --include="*.c"
grep -rn "BEGIN.*PRIVATE" src/ --include="*.c"

# 检查配置文件中的敏感信息
grep -rn "password" config/ --include="*.conf"
```

**检查清单：**
- [ ] 无硬编码密码、API密钥、私钥
- [ ] 敏感配置使用环境变量
- [ ] 日志不输出敏感数据
- [ ] 错误消息不泄露系统信息

#### 1.2 内存安全

**检查项：**

```c
// ❌ 错误：缓冲区溢出风险
char buf[64];
sprintf(buf, "%s", user_input);

// ✅ 正确：使用安全函数
char buf[64];
snprintf(buf, sizeof(buf), "%s", user_input);

// ❌ 错误：无边界检查
void process(char *data) {
    char local[256];
    strcpy(local, data);  // 危险！
}

// ✅ 正确：边界检查
void process(char *data, size_t len) {
    if (len > sizeof(local) - 1) {
        return -DPI_EINVAL;
    }
    memcpy(local, data, len);
}
```

**检查清单：**
- [ ] 所有数组访问有边界检查
- [ ] 字符串操作使用安全版本（snprintf, strncpy等）
- [ ] 无格式化字符串漏洞（不使用printf(user_input)）
- [ ] 指针使用前检查NULL

#### 1.3 输入验证

**检查项：**

```c
// ❌ 错误：未验证输入
int process_packet(struct rte_mbuf *mbuf) {
    struct rte_ether_hdr *eth = rte_pktmbuf_mtod(mbuf, struct rte_ether_hdr *);
    // 直接使用，未检查mbuf长度
}

// ✅ 正确：验证输入
int process_packet(struct rte_mbuf *mbuf) {
    if (mbuf == NULL) {
        return -DPI_EINVAL;
    }

    if (rte_pktmbuf_data_len(mbuf) < sizeof(struct rte_ether_hdr)) {
        return -DPI_EINVAL;
    }

    struct rte_ether_hdr *eth = rte_pktmbuf_mtod(mbuf, struct rte_ether_hdr *);
    // ...
}
```

**检查清单：**
- [ ] 所有公共API验证输入参数
- [ ] 数据包长度验证
- [ ] 整数溢出检查
- [ ] 配置值范围验证

---

### 二、内存管理审查 [CRITICAL]

#### 2.1 DPDK内存规范

```c
// ❌ 错误：数据面使用malloc
void process_packet(struct rte_mbuf *mbuf) {
    char *buf = malloc(1024);  // 禁止！
    free(buf);
}

// ✅ 正确：使用DPDK内存分配器
void process_packet(struct rte_mbuf *mbuf) {
    char *buf = rte_zmalloc("temp", 1024, RTE_CACHE_LINE_SIZE);
    rte_free(buf);
}
```

#### 2.2 mbuf生命周期

```c
// ❌ 错误：mbuf泄漏
void process_packet(struct rte_mbuf *mbuf) {
    if (error_condition) {
        return;  // 忘记释放mbuf！
    }
    rte_pktmbuf_free(mbuf);
}

// ✅ 正确：确保所有路径释放
void process_packet(struct rte_mbuf *mbuf) {
    if (error_condition) {
        rte_pktmbuf_free(mbuf);
        return;
    }
    rte_pktmbuf_free(mbuf);
}

// ✅ 更好：使用goto清理模式
int process_flow(struct rte_mbuf **mbufs, uint16_t count) {
    int ret = DPI_SUCCESS;

    for (int i = 0; i < count; i++) {
        if (process_one(mbufs[i]) < 0) {
            ret = -DPI_ERROR;
            goto cleanup;
        }
    }

cleanup:
    for (int i = 0; i < count; i++) {
        rte_pktmbuf_free(mbufs[i]);
    }
    return ret;
}
```

**检查清单：**
- [ ] 每个mbuf有明确的释放路径
- [ ] 无内存泄漏（valgrind验证）
- [ ] 无重复释放
- [ ] 数据面使用DPDK内存分配器

---

### 三、代码质量审查 [HIGH]

#### 3.1 文件大小

```bash
# 检查文件行数
find src/ -name "*.c" -exec wc -l {} \; | sort -rn | head -20

# 阈值：< 800行
# 警告：400-800行
# 违规：> 800行
```

**检查清单：**
- [ ] 单个C文件 < 800行
- [ ] 单个函数 < 50行
- [ ] 嵌套深度 < 4层

#### 3.2 函数复杂度

```bash
# 使用复杂度分析工具
pmccabe src/**/*.c | sort -rn | head -20

# 或
lizard src/
```

**复杂度标准：**
| 圈复杂度 | 评级 | 处理 |
|----------|------|------|
| 1-10 | 良好 | 通过 |
| 11-20 | 可接受 | 建议拆分 |
| > 20 | 需重构 | 必须拆分 |

**检查清单：**
- [ ] 函数圈复杂度 <= 20
- [ ] 函数参数数量 <= 5
- [ ] 无深度嵌套（使用early return）

#### 3.3 命名规范

**命名检查表：**

| 类型 | 规范 | 示例 | 检查 |
|------|------|------|------|
| 函数 | 小写+下划线 | `dpdk_port_init` | [ ] |
| 结构体 | 小写+下划线+_t | `flow_key_t` | [ ] |
| 枚举 | 大写+下划线 | `NDPI_PROTOCOL_HTTP` | [ ] |
| 宏 | 大写+下划线 | `MAX_FLOW_COUNT` | [ ] |
| 全局变量 | g_前缀 | `g_log_level` | [ ] |
| 静态变量 | s_前缀 | `s_flow_table` | [ ] |

```bash
# 检查命名规范
# 检查函数命名
grep -rn "^[a-z_]*(" src/ --include="*.c" | grep -v "^[a-z_]*_[a-z_]*(" | head -20

# 检查结构体命名
grep -rn "struct [a-z_]*_t" src/ --include="*.h"

# 检查宏命名
grep -rn "#define [a-z]" src/ --include="*.h"  # 应该是大写
```

---

### 四、错误处理审查 [HIGH]

#### 4.1 错误码使用

```c
// ❌ 错误：忽略返回值
process_flow(flow);
// 未检查返回值

// ✅ 正确：检查并处理错误
int ret = process_flow(flow);
if (ret != DPI_SUCCESS) {
    LOG_ERROR("Flow processing failed: %d", ret);
    goto cleanup;
}
```

#### 4.2 错误传播

```c
// ❌ 错误：吞掉错误
int process_packet(struct rte_mbuf *mbuf) {
    if (error) {
        return DPI_SUCCESS;  // 隐藏错误
    }
    return DPI_SUCCESS;
}

// ✅ 正确：传播错误
int process_packet(struct rte_mbuf *mbuf) {
    int ret = validate_packet(mbuf);
    if (ret != DPI_SUCCESS) {
        return ret;  // 传播错误
    }
    return DPI_SUCCESS;
}
```

**检查清单：**
- [ ] 所有函数返回值被检查
- [ ] 错误码正确定义（负数）
- [ ] 错误消息包含上下文
- [ ] 无静默失败

---

### 五、并发安全审查 [HIGH]

#### 5.1 数据竞争

```c
// ❌ 错误：数据竞争
static int g_counter;
void increment(void) {
    g_counter++;  // 非原子操作
}

// ✅ 正确：使用原子操作
static rte_atomic32_t g_counter;
void increment(void) {
    rte_atomic32_inc(&g_counter);
}
```

#### 5.2 共享资源访问

```c
// ❌ 错误：无保护的共享资源
struct flow_table *s_flow_table;
void update_flow(flow_t *flow) {
    // 直接修改共享资源
    flow->state = NEW_STATE;
}

// ✅ 正确：使用锁保护
static rte_spinlock_t s_flow_lock;
void update_flow(flow_t *flow) {
    rte_spinlock_lock(&s_flow_lock);
    flow->state = NEW_STATE;
    rte_spinlock_unlock(&s_flow_lock);
}
```

**检查清单：**
- [ ] 无全局变量竞争
- [ ] 共享资源使用锁保护
- [ ] 避免死锁（锁顺序一致）
- [ ] DPDK Ring使用正确的生产者/消费者模式

---

### 六、性能审查 [MEDIUM]

#### 6.1 数据面性能

```c
// ❌ 错误：数据面使用printf
void process_packet(struct rte_mbuf *mbuf) {
    printf("Processing packet\n");  // 数据面禁用
}

// ❌ 错误：数据面使用动态内存
void process_packet(struct rte_mbuf *mbuf) {
    char *buf = rte_zmalloc("temp", size, 0);  // 避免在热路径使用
}

// ✅ 正确：预分配内存池
void process_packet(struct rte_mbuf *mbuf) {
    struct rte_mempool *pool = get_mempool();
    void *obj = rte_mempool_get(pool);  // 从预分配池获取
    rte_mempool_put(pool, obj);  // 归还池
}
```

#### 6.2 批量处理

```c
// ❌ 低效：单个处理
for (int i = 0; i < nb_rx; i++) {
    process_one(mbufs[i]);
}

// ✅ 高效：批量处理
process_batch(mbufs, nb_rx);
```

**检查清单：**
- [ ] 数据面无动态内存分配
- [ ] 使用批量操作（burst API）
- [ ] 内存对齐（RTE_CACHE_LINE_SIZE）
- [ ] 避免数据面日志输出

---

### 七、DPDK规范审查 [HIGH]

#### 7.1 正确的API使用

```c
// ❌ 错误：直接访问mbuf数据
char *data = (char *)mbuf + sizeof(struct rte_mbuf);

// ✅ 正确：使用DPDK API
char *data = rte_pktmbuf_mtod(mbuf, char *);

// ❌ 错误：忘记释放
struct rte_mbuf *mbuf = rte_pktmbuf_alloc(pool);
// 使用后忘记 rte_pktmbuf_free(mbuf);

// ✅ 正确：释放路径明确
struct rte_mbuf *mbuf = rte_pktmbuf_alloc(pool);
if (mbuf == NULL) return -DPI_ENOMEM;
// ... 使用 ...
rte_pktmbuf_free(mbuf);
```

#### 7.2 Ring使用

```c
// ❌ 错误：使用阻塞模式
while (rte_ring_dequeue(ring, &obj) != 0) {
    sleep(1);  // 禁止！
}

// ✅ 正确：非阻塞轮询
if (rte_ring_dequeue(ring, &obj) == 0) {
    process(obj);
}
```

**检查清单：**
- [ ] 使用DPDK API而非直接操作
- [ ] Ring操作使用正确的标志
- [ ] 端口初始化正确
- [ ] 内存池配置正确

---

## 审查流程

### 自动化检查

```bash
# 1. 编译检查
rm -rf build && meson setup build -Dwerror=true
ninja -C build

# 2. 静态分析
cppcheck --enable=all --std=c11 --error-exitcode=1 src/

# 3. 格式检查
# 检查行尾空格
grep -rn " $" src/ --include="*.c" --include="*.h"

# 检查Tab缩进（如果项目要求空格）
grep -rn $'\t' src/ --include="*.c" --include="*.h"

# 4. 敏感信息扫描
./scripts/pre-commit.sh
```

### 手动审查步骤

1. **理解变更范围**
   ```bash
   git diff main...HEAD
   git log main..HEAD --oneline
   ```

2. **审查每个变更文件**
   - [ ] 安全性检查
   - [ ] 内存管理检查
   - [ ] 代码质量检查
   - [ ] 错误处理检查
   - [ ] 并发安全检查
   - [ ] 性能检查
   - [ ] DPDK规范检查

3. **运行测试**
   ```bash
   ninja -C build test
   ```

4. **生成报告**

---

## 输出格式

完成审查后，生成如下报告：

```
## 代码审查报告

**日期**: YYYY-MM-DD HH:MM:SS
**分支**: [分支名]
**提交范围**: [起始提交]..[结束提交]
**审查人**: Claude

### 审查摘要

| 维度 | 问题数 | CRITICAL | HIGH | MEDIUM | LOW |
|------|--------|----------|------|--------|-----|
| 安全 | N | N | N | N | N |
| 内存 | N | N | N | N | N |
| 质量 | N | N | N | N | N |
| 错误处理 | N | N | N | N | N |
| 并发 | N | N | N | N | N |
| 性能 | N | N | N | N | N |
| DPDK规范 | N | N | N | N | N |

### 问题详情

#### [CRITICAL] [安全] 硬编码密码

**文件**: src/auth/auth.c:123
**问题**: 代码中存在硬编码的密码字符串
**代码**:
```c
const char *password = "admin123";  // 硬编码密码
```
**建议**: 使用环境变量或配置文件存储敏感信息

---

#### [HIGH] [内存] 潜在内存泄漏

**文件**: src/dpi/dpi_flow.c:45
**问题**: 错误路径未释放mbuf
**代码**:
```c
if (error) {
    return -DPI_ERROR;  // 忘记释放mbuf
}
```
**建议**: 添加 rte_pktmbuf_free(mbuf) 后再返回

---

### 审查结论

- [ ] **批准**: 无CRITICAL/HIGH问题
- [ ] **有条件批准**: 仅存在MEDIUM/LOW问题
- [ ] **拒绝**: 存在CRITICAL/HIGH问题，需修复后重新审查

### 改进建议

1. [建议1]
2. [建议2]
```

## 注意事项

1. **优先级**: CRITICAL > HIGH > MEDIUM > LOW
2. **阻止合并**: CRITICAL问题必须修复
3. **建议修复**: HIGH问题强烈建议修复
4. **记录问题**: 所有发现的问题都应记录
5. **提供方案**: 每个问题提供具体的修复建议
