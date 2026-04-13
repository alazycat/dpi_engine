#!/bin/bash
#
# pre-commit检查脚本
# 在git commit前自动执行代码质量检查
#
# 安装方法：
#   ln -sf ../../scripts/pre-commit.sh .git/hooks/pre-commit
#   chmod +x scripts/pre-commit.sh
#

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
BUILD_DIR="${PROJECT_ROOT}/build"

# 颜色定义
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# 检查结果
ERRORS=0
WARNINGS=0

print_header() {
    echo ""
    echo "========================================"
    echo " $1"
    echo "========================================"
}

print_success() {
    echo -e "${GREEN}[PASS]${NC} $1"
}

print_error() {
    echo -e "${RED}[FAIL]${NC} $1"
    ((ERRORS++))
}

print_warning() {
    echo -e "${YELLOW}[WARN]${NC} $1"
    ((WARNINGS++))
}

# 检查1：获取待提交的文件
check_staged_files() {
    print_header "检查待提交文件"

    STAGED_C_FILES=$(git diff --cached --name-only --diff-filter=ACM -- '*.c' '*.h' 2>/dev/null || true)
    STAGED_FILES=$(git diff --cached --name-only --diff-filter=ACM 2>/dev/null || true)

    if [ -z "$STAGED_FILES" ]; then
        echo "没有待检查的文件"
        exit 0
    fi

    if [ -n "$STAGED_C_FILES" ]; then
        echo "C/H文件:"
        echo "$STAGED_C_FILES" | while read -r f; do
            echo "  - $f"
        done
    fi

    print_success "找到待检查文件"
}

# 检查2：敏感信息扫描
check_secrets() {
    print_header "检查敏感信息"

    local has_secrets=0

    # 检查API密钥、密码等
    SECRET_PATTERNS=(
        "api_key\s*=\s*['\"][^'\"]+['\"]"
        "password\s*=\s*['\"][^'\"]+['\"]"
        "secret\s*=\s*['\"][^'\"]+['\"]"
        "token\s*=\s*['\"][^'\"]+['\"]"
        "private_key\s*=\s*['\"][^'\"]+['\"]"
        "-----BEGIN.*PRIVATE KEY-----"
        "aws_access_key_id"
        "aws_secret_access_key"
    )

    for pattern in "${SECRET_PATTERNS[@]}"; do
        if git diff --cached -U0 | grep -iE "$pattern" > /dev/null 2>&1; then
            print_error "发现可能的敏感信息: $pattern"
            has_secrets=1
        fi
    done

    if [ $has_secrets -eq 0 ]; then
        print_success "未发现敏感信息"
    fi
}

# 检查3：代码风格检查
check_code_style() {
    print_header "检查代码风格"

    if [ -z "$STAGED_C_FILES" ]; then
        echo "没有C/H文件需要检查"
        return
    fi

    local style_errors=0

    # 检查行尾空格
    if git diff --cached --check 2>&1 | grep -q "trailing whitespace"; then
        print_warning "存在行尾空格"
        git diff --cached --check 2>&1 | head -5
        style_errors=1
    fi

    # 检查Tab缩进（项目使用空格缩进）
    for file in $STAGED_C_FILES; do
        if [ -f "${PROJECT_ROOT}/${file}" ]; then
            if grep -n $'\t' "${PROJECT_ROOT}/${file}" > /dev/null 2>&1; then
                print_warning "$file: 使用Tab缩进（应使用空格）"
                style_errors=1
            fi
        fi
    done

    # 检查文件末尾空行
    for file in $STAGED_C_FILES; do
        if [ -f "${PROJECT_ROOT}/${file}" ]; then
            if [ "$(tail -c 1 "${PROJECT_ROOT}/${file}" | wc -l)" -eq 0 ]; then
                print_warning "$file: 文件末尾缺少空行"
                style_errors=1
            fi
        fi
    done

    if [ $style_errors -eq 0 ]; then
        print_success "代码风格检查通过"
    fi
}

# 检查4：编译检查
check_compilation() {
    print_header "检查编译"

    if [ ! -d "$BUILD_DIR" ]; then
        echo "构建目录不存在，跳过编译检查"
        print_warning "请先运行: meson setup build"
        return
    fi

    # 尝试编译
    if ninja -C "$BUILD_DIR" 2>&1 | tee /tmp/build_output.txt; then
        # 检查是否有警告
        if grep -q "warning:" /tmp/build_output.txt; then
            print_warning "编译成功但存在警告"
            grep "warning:" /tmp/build_output.txt | head -5
        else
            print_success "编译无警告"
        fi
    else
        print_error "编译失败"
        return 1
    fi
}

# 检查5：静态分析
check_static_analysis() {
    print_header "静态分析"

    if [ -z "$STAGED_C_FILES" ]; then
        echo "没有C/H文件需要分析"
        return
    fi

    # 检查cppcheck是否可用
    if ! command -v cppcheck &> /dev/null; then
        print_warning "cppcheck未安装，跳过静态分析"
        return
    fi

    # 对修改的文件进行静态分析
    for file in $STAGED_C_FILES; do
        if [ -f "${PROJECT_ROOT}/${file}" ]; then
            if cppcheck --std=c11 --enable=warning,performance,portability \
                --suppress=missingIncludeSystem \
                --error-exitcode=1 \
                "${PROJECT_ROOT}/${file}" 2>&1; then
                print_success "$file: 静态分析通过"
            else
                print_warning "$file: 静态分析发现问题"
            fi
        fi
    done
}

# 检查6：单元测试
check_unit_tests() {
    print_header "运行单元测试"

    if [ ! -d "$BUILD_DIR" ]; then
        print_warning "构建目录不存在，跳过单元测试"
        return
    fi

    # 检查是否有测试目标
    if [ -d "${BUILD_DIR}/tests" ]; then
        if ninja -C "$BUILD_DIR" test 2>&1; then
            print_success "所有单元测试通过"
        else
            print_error "单元测试失败"
            return 1
        fi
    else
        echo "未找到测试目录，跳过"
    fi
}

# 检查7：文档更新检查
check_documentation() {
    print_header "检查文档"

    # 检查是否修改了src/目录但没有更新CLAUDE.md或docs/
    if echo "$STAGED_FILES" | grep -q "^src/"; then
        if ! echo "$STAGED_FILES" | grep -qE "^(CLAUDE\.md|docs/)"; then
            print_warning "修改了源代码但未更新文档"
        fi
    else
        print_success "文档检查通过"
    fi
}

# 主函数
main() {
    echo "========================================"
    echo " DPI引擎 - Pre-commit检查"
    echo " $(date '+%Y-%m-%d %H:%M:%S')"
    echo "========================================"

    cd "$PROJECT_ROOT"

    check_staged_files
    check_secrets
    check_code_style
    check_compilation || true
    check_static_analysis
    check_unit_tests || true
    check_documentation

    echo ""
    echo "========================================"
    echo " 检查完成"
    echo "========================================"

    if [ $ERRORS -gt 0 ]; then
        echo -e "${RED}发现 $ERRORS 个错误${NC}"
        echo ""
        echo "请修复上述错误后重新提交"
        exit 1
    elif [ $WARNINGS -gt 0 ]; then
        echo -e "${YELLOW}发现 $WARNINGS 个警告${NC}"
        echo ""
        echo "建议修复警告后重新提交"
        echo "如需强制提交，请使用: git commit --no-verify"
        exit 0
    else
        echo -e "${GREEN}所有检查通过！${NC}"
        exit 0
    fi
}

main "$@"
