# CI/CD Pipeline Documentation

## Overview

DPI引擎项目使用GitHub Actions实现持续集成和持续部署（CI/CD）流水线。

## Pipeline Jobs

### 1. Build & Test (`ci.yml`)

**触发条件：** Push到main/master/develop分支，或Pull Request

**执行步骤：**
1. 安装构建依赖（DPDK、nDPI、libyara、libarchive、libcurl、Meson、Ninja 等）
2. 配置构建目录（`-Denable_tests=true`；警告即错误由 `enable_werror` 默认开启）
3. 编译项目（`-Werror` 生效，任何警告都会让该 job 失败）
4. 运行cppcheck静态分析
5. 执行单元测试
6. 生成代码覆盖率报告
7. 上传覆盖率到Codecov

**必需检查：** 此任务必须通过才能合并PR

### 2. Security Scan (`ci.yml`)

**工具：**
- **Trivy** - 依赖漏洞扫描
- **Semgrep** - 代码安全模式检查

**检查规则：**
- `p/security-audit` - 安全审计规则
- `p/secrets` - 密钥泄露检测
- `p/c` - C语言特定规则

### 3. Code Quality (`ci.yml`)

**检查项：**
- 源代码中的敏感信息（密码、API密钥等）
- 文件编码（必须UTF-8）
- 行尾空白字符
- TODO/FIXME待办项

### 4. Documentation Build (`ci.yml`)

**工具：** Doxygen + Graphviz

**行为：** 仓库根目录存在 `Doxyfile` 时生成 API 文档；当前未提交 `Doxyfile`，该任务自动跳过（不失败）。

### 5. CodeQL Analysis (`codeql.yml`)

**触发条件：** Push/PR到main/master，每周日运行

**查询集：**
- `security-extended` - 扩展安全查询
- `security-and-quality` - 安全和质量查询

### 6. PR Check (`pr-check.yml`)

**检查项：**
- PR标题格式（必须符合Conventional Commits）
- 大文件检测（>1MB警告）
- 分支命名规范
- 变更文件数量
- 合并冲突检测

### 7. Release (`ci.yml`)

**触发条件：** 创建`v*`标签

**步骤：**
1. 构建release版本
2. 创建发布归档
3. 创建GitHub Release

## 使用方法

### 创建Pull Request

```bash
# 1. 创建功能分支
git checkout -b feature/your-feature-name

# 2. 提交代码
git commit -m "feat: Add your feature"

# 3. 推送分支
git push origin feature/your-feature-name

# 4. 在GitHub创建PR
# PR标题格式：feat: 简洁描述
```

### 发布新版本

```bash
# 1. 确保所有测试通过
ninja -C build test

# 2. 创建版本标签
git tag -a v1.0.0 -m "Release v1.0.0"

# 3. 推送标签
git push origin v1.0.0

# 4. CI自动构建并发布
```

## 本地测试

在提交前本地运行相同的检查：

```bash
# 1. 静态分析
cppcheck --enable=all --std=c11 --suppress=missingIncludeSystem --inline-suppr -I include src/

# 2. 构建测试
meson setup build -Denable_tests=true -Denable_coverage=true
ninja -C build test

# 3. 检查覆盖率
lcov --capture --directory build --output-file coverage.info
lcov --list coverage.info

# 4. 敏感信息检查
grep -rE "(password|secret|api_key|token)\s*=\s*['\"][^'\"]+['\"]" src/
```

## 配置Secrets

在GitHub仓库设置中配置以下Secrets：

| Secret | 用途 |
|--------|------|
| `CODECOV_TOKEN` | Codecov覆盖率上传令牌 |

## 工作流文件

| 文件 | 用途 |
|------|------|
| `.github/workflows/ci.yml` | 主CI流水线 |
| `.github/workflows/codeql.yml` | CodeQL安全分析 |
| `.github/workflows/pr-check.yml` | PR检查 |
| `.github/dependabot.yml` | 依赖更新配置 |

## 故障排除

### 构建失败

```bash
# 清理重建
rm -rf build
meson setup build -Denable_tests=true
ninja -C build
```

### 测试失败

```bash
# 查看详细日志
ninja -C build test -v

# 运行单个测试
meson test -C build test_dpi_flow -v
```

### Coverage上传失败

确保`CODECOV_TOKEN`已正确配置在仓库Secrets中。

## 最佳实践

1. **提交前检查**
   - 所有测试通过
   - 无静态分析警告
   - 遵循Conventional Commits格式

2. **PR规范**
   - 标题清晰描述变更
   - 描述变更原因和影响
   - 关联相关Issue

3. **分支命名**
   - `feature/` - 新功能
   - `bugfix/` - Bug修复
   - `hotfix/` - 紧急修复
   - `docs/` - 文档更新

4. **代码质量**
   - 覆盖率 >= 80%
   - 无内存泄漏
   - 无安全漏洞