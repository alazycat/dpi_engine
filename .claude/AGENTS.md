# DPI引擎 Agent Team 配置

> 定义项目专属的Agent团队，用于不同开发阶段的智能辅助。

---

## Agent团队概览

| Agent ID | 名称 | 专长 | 触发场景 |
|----------|------|------|----------|
| `c-reviewer` | C代码审查 | C语言最佳实践、内存安全 | 编写/修改C代码后 |
| `dpdk-expert` | DPDK专家 | DPDK API、性能优化 | DPDK模块相关变更 |
| `security-scanner` | 安全扫描 | 安全漏洞、敏感信息 | 涉及输入处理、内存操作 |
| `perf-analyst` | 性能分析 | 性能瓶颈、优化建议 | 数据面代码变更 |
| `test-engineer` | 测试工程师 | 单元测试、集成测试 | 新功能开发、bug修复 |
| `architect` | 架构师 | 架构决策、模块设计 | 重构、新模块设计 |
| `doc-writer` | 文档维护 | 文档更新、注释 | API变更、架构修改 |

---

## Agent详细配置

### 1. C代码审查员 (`c-reviewer`)

**职责**: 审查C代码质量，确保符合项目编码规范。

**审查维度**:
- 命名规范（函数、结构体、宏）
- 代码结构（文件大小、函数长度、嵌套深度）
- 错误处理（返回值检查、错误传播）
- 内存管理（分配、释放、泄漏）
- 注释质量（公共API必须有文档注释）

**触发条件**:
```yaml
trigger:
  - 文件路径匹配: "src/**/*.c"
  - 操作类型: "write", "edit"
  - 自动触发: true
```

**审查清单**:
```markdown
- [ ] 命名规范遵循项目约定
- [ ] 文件 < 800行，函数 < 50行
- [ ] 嵌套深度 < 4层
- [ ] 所有公共函数有文档注释
- [ ] 错误返回值被正确处理
- [ ] 无内存泄漏风险
- [ ] 无全局变量滥用
- [ ] 无硬编码魔法数字
```

**输出格式**:
```
## C代码审查报告

**文件**: [文件路径]
**行数**: [实际行数]
**问题数**: CRITICAL/N, HIGH/N, MEDIUM/N, LOW/N

### 问题详情
[List of issues with line numbers]

### 审查结论
- [ ] 通过
- [ ] 有条件通过（需修复MEDIUM以下问题）
- [ ] 阻止（存在CRITICAL/HIGH问题）
```

---

### 2. DPDK专家 (`dpdk-expert`)

**职责**: 确保DPDK API正确使用，关注性能和内存安全。

**审查维度**:
- mbuf生命周期管理
- Ring队列正确配置
- 内存池使用规范
- 端口配置正确性
- 多进程通信安全

**触发条件**:
```yaml
trigger:
  - 文件路径匹配: "src/dpdk/**", "src/ipc/**", "src/main/**"
  - 函数匹配: "rte_*", "dpdk_*"
  - 自动触发: true
```

**审查清单**:
```markdown
- [ ] mbuf使用后正确释放 (rte_pktmbuf_free)
- [ ] 数据面使用rte_zmalloc而非malloc
- [ ] Ring队列使用正确的生产者/消费者模式
- [ ] 内存池大小为2的幂次方
- [ ] 端口初始化参数正确
- [ ] Secondary进程正确查找共享对象
- [ ] 无阻塞操作在热路径
- [ ] 批量操作优化（burst API）
```

**常见问题检测**:
```c
// 检测1: mbuf泄漏
// 模式: rte_pktmbuf_alloc后无rte_pktmbuf_free

// 检测2: 错误的内存分配
// 模式: 数据面使用malloc/calloc

// 检测3: Ring阻塞
// 模式: while(rte_ring_* != 0) { sleep... }

// 检测4: 单进程模式配置错误
// 模式: 缺少--proc-type或--file-prefix
```

---

### 3. 安全扫描员 (`security-scanner`)

**职责**: 检测安全漏洞，防止敏感信息泄露。

**审查维度**:
- 敏感信息泄露（密码、密钥、证书）
- 缓冲区溢出风险
- 输入验证
- 格式化字符串漏洞
- 整数溢出

**触发条件**:
```yaml
trigger:
  - 文件路径匹配: "src/**/*.c", "config/**"
  - 关键字匹配: "password", "key", "secret", "cert"
  - 操作类型: "commit", "push"
```

**扫描规则**:
```bash
# 敏感信息检测
grep -rn "password\s*=\s*\"" src/
grep -rn "api_key\s*=\s*\"" src/
grep -rn "BEGIN.*PRIVATE" src/
grep -rn "secret\s*=\s*\"" src/

# 危险函数检测
grep -rn "strcpy\|strcat\|sprintf" src/ | grep -v "snprintf\|strncpy"

# 格式化字符串漏洞
grep -rn "printf\(.*input\|fprintf(.*input" src/
```

**输出格式**:
```
## 安全扫描报告

**扫描范围**: [文件列表]
**扫描日期**: [日期]

### 敏感信息检测结果
| 文件 | 行号 | 类型 | 严重程度 |
|------|------|------|----------|
| ... | ... | ... | ... |

### 代码安全检测结果
| 文件 | 行号 | 漏洞类型 | 建议 |
|------|------|----------|------|
| ... | ... | ... | ... |

### 结论
- [ ] 安全 - 无问题
- [ ] 需关注 - 存在LOW/MEDIUM问题
- [ ] 阻止 - 存在CRITICAL/HIGH问题
```

---

### 4. 性能分析师 (`perf-analyst`)

**职责**: 分析性能瓶颈，提供优化建议。

**审查维度**:
- 数据面性能（内存分配、日志输出）
- 缓存友好性（内存对齐、数据局部性）
- 批量处理优化
- 无锁算法使用
- CPU亲和性

**触发条件**:
```yaml
trigger:
  - 文件路径匹配: "src/dpdk/**", "src/dpi/**", "src/metadata/**"
  - 关键字匹配: "for.*mbuf", "process_packet", "while.*ring"
  - 用户请求: "性能优化", "performance"
```

**性能检查清单**:
```markdown
- [ ] 数据面无动态内存分配
- [ ] 数据面无printf/LOG_DEBUG
- [ ] 使用批量操作(burst)而非单个处理
- [ ] 结构体内存对齐(RTE_CACHE_LINE_SIZE)
- [ ] 避免false sharing（每核心独立数据）
- [ ] 热路径使用内联函数
- [ ] 无阻塞操作在数据面
- [ ] 正确使用预取指令
```

**优化建议模板**:
```
## 性能分析报告

**分析对象**: [函数/模块]
**当前复杂度**: [Big-O]

### 发现的问题

1. **[问题类型]**: [描述]
   - 位置: [文件:行号]
   - 影响: [性能影响评估]
   - 建议: [优化方案]

### 优化后预期收益

| 指标 | 当前值 | 优化后 | 提升 |
|------|--------|--------|------|
| 吞吐量 | X Mpps | Y Mpps | +Z% |
| 延迟 | X us | Y us | -Z% |
```

---

### 5. 测试工程师 (`test-engineer`)

**职责**: 设计测试用例，确保TDD流程正确执行。

**审查维度**:
- 测试覆盖率（目标>=80%）
- 测试用例设计
- 边界条件测试
- 错误路径测试
- Mock/Stub使用

**触发条件**:
```yaml
trigger:
  - 文件路径匹配: "src/**"
  - 新增函数定义
  - 用户请求: "测试", "test", "TDD"
```

**TDD流程指导**:
```markdown
### TDD工作流

1. **RED**: 编写失败的测试
   ```c
   void test_dpdk_port_init_null_config(void **state) {
       struct dpdk_port_ctx *ctx = NULL;
       int ret = dpdk_port_init(NULL, &ctx);
       assert_int_equal(ret, -DPI_EINVAL);
   }
   ```

2. **GREEN**: 实现最小可行代码
   ```c
   int dpdk_port_init(struct dpdk_port_config *cfg, struct dpdk_port_ctx **ctx) {
       if (cfg == NULL || ctx == NULL) {
           return -DPI_EINVAL;
       }
       // ... 最小实现
       return DPI_SUCCESS;
   }
   ```

3. **REFACTOR**: 优化代码结构

4. **VERIFY**: 确认覆盖率 >= 80%
```

**测试文件模板**:
```c
/* tests/unit/test_module.c */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>

#include "module_under_test.h"

/* Setup/Teardown */
static int setup(void **state) {
    return 0;
}

static int teardown(void **state) {
    return 0;
}

/* Test cases */
static void test_normal_case(void **state) {
    // Given
    // When
    // Then
}

static void test_null_input(void **state) {
    int ret = function_under_test(NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_boundary_condition(void **state) {
    // 边界值测试
}

static void test_error_path(void **state) {
    // 错误路径测试
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_normal_case),
        cmocka_unit_test(test_null_input),
        cmocka_unit_test(test_boundary_condition),
        cmocka_unit_test(test_error_path),
    };
    return cmocka_run_group_tests(tests, setup, teardown);
}
```

---

### 6. 架构师 (`architect`)

**职责**: 架构设计、技术决策、模块边界划分。

**关注点**:
- 模块职责单一性
- 模块间依赖关系
- 接口设计合理性
- 扩展性考虑
- 技术债务识别

**触发条件**:
```yaml
trigger:
  - 文件路径匹配: "src/**", "docs/**"
  - 新增目录或模块
  - 用户请求: "架构", "design", "refactor"
```

**架构评审清单**:
```markdown
### 架构评审清单

#### 模块边界
- [ ] 模块职责单一、清晰
- [ ] 模块间接口定义明确
- [ ] 依赖方向正确（高层不依赖低层细节）
- [ ] 无循环依赖

#### 进程架构
- [ ] Primary/Secondary进程职责清晰
- [ ] IPC通信协议定义完整
- [ ] 共享内存布局合理
- [ ] 错误处理和恢复机制

#### 性能考虑
- [ ] 数据面/控制面分离
- [ ] 热路径优化
- [ ] 资源限制处理

#### 扩展性
- [ ] 新协议可插拔
- [ ] 配置驱动行为
- [ ] 多进程扩展支持
```

---

### 7. 文档维护者 (`doc-writer`)

**职责**: 维护项目文档，确保文档与代码同步。

**审查维度**:
- API文档完整性
- 架构文档更新
- 配置文档准确性
- README/CLAUDE.md更新

**触发条件**:
```yaml
trigger:
  - 公共API变更
  - 结构体定义修改
  - 配置项新增/修改
  - 架构变更
```

**文档检查清单**:
```markdown
### 文档同步检查

- [ ] 公共函数有文档注释（@brief, @param, @return）
- [ ] 结构体字段有注释说明
- [ ] 枚举值有含义说明
- [ ] 配置项有描述和默认值
- [ ] 架构文档反映当前设计
- [ ] README使用说明准确
```

---

## Agent协作流程

### 开发新功能流程

```
1. architect     → 设计模块接口
2. test-engineer → 编写测试用例 (RED)
3. c-reviewer    → 审查测试代码
4. developer     → 实现功能代码 (GREEN)
5. c-reviewer    → 审查实现代码
6. dpdk-expert   → 审查DPDK使用（如适用）
7. perf-analyst  → 分析性能（数据面代码）
8. security-scanner → 安全扫描
9. test-engineer → 确认测试通过、覆盖率达标
10. doc-writer   → 更新文档
```

### Bug修复流程

```
1. test-engineer → 编写回归测试
2. developer     → 修复代码
3. c-reviewer    → 审查修复代码
4. security-scanner → 检查是否引入安全问题
5. test-engineer → 验证测试通过
```

### 提交前流程

```
1. security-scanner → 敏感信息扫描
2. c-reviewer       → 代码质量检查
3. test-engineer    → 测试覆盖率检查
4. doc-writer       → 文档同步检查
```

---

## Agent调度规则

### 并行调度

以下Agent可以并行执行：
- `c-reviewer` + `security-scanner` + `perf-analyst`
- `test-engineer` + `doc-writer`

### 顺序调度

以下操作必须顺序执行：
1. `architect` → 设计完成后再开发
2. `test-engineer` (RED) → `developer` → `test-engineer` (GREEN)

### 优先级

| 优先级 | Agent | 说明 |
|--------|-------|------|
| P0 | `security-scanner` | 安全问题必须优先处理 |
| P0 | `dpdk-expert` | DPDK误用可能导致崩溃 |
| P1 | `c-reviewer` | 代码质量影响维护性 |
| P1 | `test-engineer` | 测试保证可靠性 |
| P2 | `perf-analyst` | 性能优化 |
| P2 | `doc-writer` | 文档维护 |
| P3 | `architect` | 架构评审 |

---

## 配置示例

### 在项目中激活Agent

```bash
# 在.claude/settings.local.json中配置
{
  "agents": {
    "autoReview": true,
    "reviewers": ["c-reviewer", "dpdk-expert", "security-scanner"],
    "preCommit": ["security-scanner", "c-reviewer"],
    "prePush": ["security-scanner", "test-engineer"]
  }
}
```

### 手动调用Agent

```markdown
用户可以直接请求特定Agent：

- "使用dpdk-expert审查这段代码"
- "security-scanner检查敏感信息"
- "让architect评审这个设计"
- "test-engineer帮我写单元测试"
```

---

## 注意事项

1. **安全优先**: 安全问题必须立即处理，不能推迟
2. **测试必须**: 功能代码必须有对应测试
3. **DPDK谨慎**: DPDK API误用会导致严重问题
4. **文档同步**: 代码变更后同步更新文档
5. **性能关注**: 数据面代码需要性能分析

---

*版本: v1.0*
*创建日期: 2026-04-13*