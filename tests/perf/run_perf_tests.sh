#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors
#
# run_perf_tests.sh - Run performance benchmarks

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${SCRIPT_DIR}/../../build"

# Colors
RED='\031[0;31m'
GREEN='\032[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo "==================================="
echo "  DPI Engine Performance Tests"
echo "==================================="
echo ""

# Check if build directory exists
if [ ! -d "$BUILD_DIR" ]; then
    echo "Build directory not found. Run 'meson setup build' first."
    exit 1
fi

# Function to run benchmark
run_benchmark() {
    local name=$1
    local binary=$2
    local dpdk_args=${3:-""}

    echo ""
    echo "--- Running $name ---"
    if [ -n "$dpdk_args" ]; then
        # DPDK tests need root for hugepages
        if [ "$(id -u)" != "0" ]; then
            echo -e "${YELLOW}Skipping $name (requires root for DPDK)${NC}"
            return 0
        fi
        sudo "$binary" $dpdk_args
    else
        "$binary"
    fi
}

# Hash performance (no DPDK required for custom hash)
echo ""
echo "=== Hash Performance ==="
run_benchmark "Hash Benchmark" "$BUILD_DIR/tests/test_perf_hash"

# IPC performance (requires DPDK)
echo ""
echo "=== IPC Ring Performance ==="
run_benchmark "IPC Benchmark" "$BUILD_DIR/tests/test_perf_ipc" "--no-pci"

echo ""
echo "=== L3 DLP Matcher Throughput ==="
run_benchmark "DLP Benchmark" "$BUILD_DIR/tests/test_perf_dlp" ""

echo ""
echo "==================================="
echo -e "${GREEN}Performance tests complete${NC}"
echo "==================================="
