#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors
#
# DPI Engine Startup Script

set -e

# Script directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

# Default configuration
CONFIG_FILE="${PROJECT_DIR}/config/dpi_engine.conf"
OUTPUT_DIR="/var/dpi/files"
LOG_DIR="/var/log/dpi"

# DPDK EAL options
COREMASK_PRIMARY="0x0F"
COREMASK_SECONDARY="0xF0"
MEMORY_CHANNELS=4
FILE_PREFIX="dpi_engine"

# Build directory
BUILD_DIR="${PROJECT_DIR}/build"

usage() {
    echo "Usage: $0 [command] [options]"
    echo ""
    echo "DPI Engine Management Script"
    echo ""
    echo "Commands:"
    echo "  start       Start DPI engine (primary + secondary)"
    echo "  stop        Stop DPI engine"
    echo "  status      Check status"
    echo "  restart     Restart DPI engine"
    echo "  logs        Show logs"
    echo ""
    echo "Options:"
    echo "  -c, --config <file>   Configuration file"
    echo "  -o, --output <dir>    Output directory for files"
    echo "  -h, --help            Show this help"
    echo ""
    echo "Examples:"
    echo "  $0 start                         # Start with defaults"
    echo "  $0 start -c /etc/dpi.conf        # Start with custom config"
    echo "  $0 stop                          # Stop all processes"
}

# Setup directories
setup_dirs() {
    mkdir -p "$OUTPUT_DIR"
    mkdir -p "$LOG_DIR"
}

# Start primary process
start_primary() {
    echo "Starting DPI primary process..."

    if ! pgrep -f "dpi_main" > /dev/null; then
        "${BUILD_DIR}/dpi_main" \
            -c "$COREMASK_PRIMARY" \
            -n "$MEMORY_CHANNELS" \
            --file-prefix="$FILE_PREFIX" \
            -- \
            -c "$CONFIG_FILE" \
            -l info \
            > "${LOG_DIR}/dpi_main.log" 2>&1 &

        sleep 2

        if pgrep -f "dpi_main" > /dev/null; then
            echo "Primary process started (PID: $(pgrep -f 'dpi_main'))"
        else
            echo "Error: Failed to start primary process"
            exit 1
        fi
    else
        echo "Primary process already running"
    fi
}

# Start secondary process
start_secondary() {
    echo "Starting file restore secondary process..."

    if ! pgrep -f "file_restore_main" > /dev/null; then
        sleep 1  # Wait for primary to be ready

        "${BUILD_DIR}/file_restore_main" \
            -c "$COREMASK_SECONDARY" \
            -n "$MEMORY_CHANNELS" \
            --file-prefix="$FILE_PREFIX" \
            --proc-type=secondary \
            -- \
            -c "$CONFIG_FILE" \
            -o "$OUTPUT_DIR" \
            -l info \
            > "${LOG_DIR}/file_restore_main.log" 2>&1 &

        sleep 1

        if pgrep -f "file_restore_main" > /dev/null; then
            echo "Secondary process started (PID: $(pgrep -f 'file_restore_main'))"
        else
            echo "Warning: Failed to start secondary process"
        fi
    else
        echo "Secondary process already running"
    fi
}

# Stop processes
stop() {
    echo "Stopping DPI engine..."

    # Stop secondary first
    if pgrep -f "file_restore_main" > /dev/null; then
        pkill -TERM -f "file_restore_main"
        echo "Stopped secondary process"
    fi

    # Stop primary
    if pgrep -f "dpi_main" > /dev/null; then
        pkill -TERM -f "dpi_main"
        echo "Stopped primary process"
    fi

    sleep 2

    # Force kill if still running
    if pgrep -f "dpi_main" > /dev/null; then
        echo "Force killing primary process..."
        pkill -KILL -f "dpi_main"
    fi

    if pgrep -f "file_restore_main" > /dev/null; then
        echo "Force killing secondary process..."
        pkill -KILL -f "file_restore_main"
    fi

    echo "DPI engine stopped"
}

# Check status
status() {
    echo "DPI Engine Status:"
    echo ""

    if pgrep -f "dpi_main" > /dev/null; then
        echo "Primary process:   RUNNING (PID: $(pgrep -f 'dpi_main'))"
    else
        echo "Primary process:   STOPPED"
    fi

    if pgrep -f "file_restore_main" > /dev/null; then
        echo "Secondary process: RUNNING (PID: $(pgrep -f 'file_restore_main'))"
    else
        echo "Secondary process: STOPPED"
    fi

    echo ""

    # Show hugepages
    if [[ -f /proc/meminfo ]]; then
        echo "Hugepages:"
        grep -i huge /proc/meminfo | head -2
    fi
}

# Show logs
logs() {
    local log_file="${LOG_DIR}/dpi_main.log"

    if [[ -f "$log_file" ]]; then
        tail -f "$log_file"
    else
        echo "Log file not found: $log_file"
    fi
}

# Parse arguments
COMMAND=""
while [[ $# -gt 0 ]]; do
    case $1 in
        start|stop|status|restart|logs)
            COMMAND="$1"
            shift
            ;;
        -c|--config)
            CONFIG_FILE="$2"
            shift 2
            ;;
        -o|--output)
            OUTPUT_DIR="$2"
            shift 2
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

# Execute command
case $COMMAND in
    start)
        setup_dirs
        start_primary
        start_secondary
        ;;
    stop)
        stop
        ;;
    status)
        status
        ;;
    restart)
        stop
        sleep 2
        setup_dirs
        start_primary
        start_secondary
        ;;
    logs)
        logs
        ;;
    *)
        usage
        exit 1
        ;;
esac