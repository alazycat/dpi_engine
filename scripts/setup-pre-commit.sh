#!/bin/bash
#
# 安装pre-commit钩子
#

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
GIT_HOOKS_DIR="${PROJECT_ROOT}/.git/hooks"

if [ ! -d "$GIT_HOOKS_DIR" ]; then
    echo "错误: .git/hooks 目录不存在"
    echo "请在git仓库根目录下运行此脚本"
    exit 1
fi

# 创建符号链接
ln -sf ../../scripts/pre-commit.sh "${GIT_HOOKS_DIR}/pre-commit"
chmod +x "${SCRIPT_DIR}/pre-commit.sh"

echo "Pre-commit钩子已安装到: ${GIT_HOOKS_DIR}/pre-commit"
echo ""
echo "检查内容："
echo "  - 敏感信息扫描"
echo "  - 代码风格检查"
echo "  - 编译检查"
echo "  - 静态分析"
echo "  - 单元测试"
echo "  - 文档更新提醒"
echo ""
echo "跳过检查: git commit --no-verify"
