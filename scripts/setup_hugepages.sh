#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors
#
# Setup hugepages for DPDK

# Default configuration
HUGEPAGES=1024
HUGEPAGE_SIZE=2048  # 2MB

usage() {
    echo "Usage: $0 [options]"
    echo ""
    echo "Setup hugepages for DPDK"
    echo ""
    echo "Options:"
    echo "  -n, --num <count>    Number of hugepages (default: $HUGEPAGES)"
    echo "  -s, --size <size>    Hugepage size in KB (default: $HUGEPAGE_SIZE)"
    echo "  -c, --clear          Clear hugepages instead of allocating"
    echo "  -h, --help           Show this help"
    echo ""
    echo "Examples:"
    echo "  $0                   # Allocate 1024 x 2MB hugepages"
    echo "  $0 -n 4096           # Allocate 4096 hugepages"
    echo "  $0 -c                # Clear all hugepages"
}

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        -n|--num)
            HUGEPAGES="$2"
            shift 2
            ;;
        -s|--size)
            HUGEPAGE_SIZE="$2"
            shift 2
            ;;
        -c|--clear)
            HUGEPAGES=0
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            usage
            exit 1
            ;;
    esac
done

# Check if running as root
if [[ $EUID -ne 0 ]]; then
    echo "Error: This script must be run as root"
    exit 1
fi

# Hugepage path
HUGEPAGE_PATH="/sys/kernel/mm/hugepages/hugepages-${HUGEPAGE_SIZE}kB"

if [[ ! -d "$HUGEPAGE_PATH" ]]; then
    echo "Error: Hugepage size ${HUGEPAGE_SIZE}kB not supported"
    echo "Available sizes:"
    ls /sys/kernel/mm/hugepages/
    exit 1
fi

# Allocate hugepages
echo "Setting hugepages to $HUGEPAGES..."
echo $HUGEPAGES > "$HUGEPAGE_PATH/nr_hugepages"

# Verify
CURRENT=$(cat "$HUGEPAGE_PATH/nr_hugepages")
TOTAL_MB=$((CURRENT * HUGEPAGE_SIZE / 1024))

echo "Hugepages configured: $CURRENT (${TOTAL_MB}MB)"

# Show memory info
echo ""
echo "Memory Info:"
grep -i huge /proc/meminfo

# Mount hugetlbfs if not mounted
if ! mountpoint -q /dev/hugepages; then
    echo ""
    echo "Mounting hugetlbfs..."
    mkdir -p /dev/hugepages
    mount -t hugetlbfs nodev /dev/hugepages
    echo "Mounted /dev/hugepages"
fi

echo ""
echo "Hugepages setup complete!"
echo "Total: ${TOTAL_MB}MB available for DPDK"