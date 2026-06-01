#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors
#
# DPI Engine Service Management Script
#
# Provides start/stop/status/restart commands for DPI engine processes.
# Handles Primary (dpi_main) and Secondary (file_restore_main) processes.

set -e

# ============================================================================
# Configuration
# ============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
BUILD_DIR="${PROJECT_DIR}/build"

# PID files
PID_DIR="/var/run"
PID_PRIMARY="${PID_DIR}/dpi_main.pid"
PID_SECONDARY="${PID_DIR}/file_restore.pid"

# Default configuration
CONFIG_FILE="${PROJECT_DIR}/config/dpi_engine.conf"
OUTPUT_DIR="/var/dpi/files"
LOG_DIR="/var/log/dpi"

# DPDK EAL options
COREMASK_PRIMARY="0x0F"
COREMASK_SECONDARY="0xF0"
MEMORY_CHANNELS=4
FILE_PREFIX="dpi_engine"

# Timeout settings
PRIMARY_START_TIMEOUT=10
SECONDARY_START_TIMEOUT=15
STOP_TIMEOUT=10

# ============================================================================
# Utility Functions
# ============================================================================

log_info() {
    echo "[INFO] $1"
}

log_warn() {
    echo "[WARN] $1" >&2
}

log_error() {
    echo "[ERROR] $1" >&2
}

usage() {
    cat << EOF
Usage: $0 <command> [options]

DPI Engine Service Management Script

Commands:
  start [process]        Start DPI engine (or specific process)
                         process: all (default), dpi, file_restore
  stop [process]         Stop DPI engine (or specific process)
  status                 Check process status
  restart [process]     Restart DPI engine (or specific process)
  logs [process]         Tail log file

Options:
  -c, --config <file>    Configuration file path
  -o, --output <dir>     Output directory for restored files
  -l, --log-dir <dir>    Log directory
  -h, --help             Show this help message

Examples:
  $0 start                          # Start all processes
  $0 start dpi                      # Start only primary process
  $0 start file_restore             # Start only secondary process
  $0 stop                           # Stop all processes
  $0 status                         # Check status
  $0 restart                        # Restart all
  $0 logs                           # Tail primary log
  $0 logs file_restore              # Tail secondary log
EOF
}

# ============================================================================
# Directory Setup
# ============================================================================

setup_dirs() {
    log_info "Setting up directories..."

    # Create output directory
    if [[ ! -d "$OUTPUT_DIR" ]]; then
        mkdir -p "$OUTPUT_DIR"
        chmod 755 "$OUTPUT_DIR"
        log_info "Created output directory: $OUTPUT_DIR"
    fi

    # Create log directory
    if [[ ! -d "$LOG_DIR" ]]; then
        mkdir -p "$LOG_DIR"
        chmod 755 "$LOG_DIR"
        log_info "Created log directory: $LOG_DIR"
    fi

    # Create PID directory if needed
    if [[ ! -d "$PID_DIR" ]]; then
        mkdir -p "$PID_DIR"
        chmod 755 "$PID_DIR"
    fi
}

# ============================================================================
# Process Management
# ============================================================================

get_pid() {
    local pid_file="$1"
    if [[ -f "$pid_file" ]]; then
        local pid=$(cat "$pid_file" 2>/dev/null)
        if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
            echo "$pid"
            return 0
        fi
    fi
    return 1
}

is_running() {
    local pid_file="$1"
    local name="$2"
    local pid
    pid=$(get_pid "$pid_file")
    if [[ -n "$pid" ]]; then
        return 0
    fi
    return 1
}

wait_for_process() {
    local pid_file="$1"
    local name="$2"
    local timeout="$3"
    local count=0

    while [[ $count -lt $timeout ]]; do
        if is_running "$pid_file" "$name"; then
            return 0
        fi
        sleep 1
        ((count++))
    done
    return 1
}

# ============================================================================
# Primary Process (dpi_main)
# ============================================================================

start_primary() {
    log_info "Starting DPI primary process..."

    if is_running "$PID_PRIMARY" "dpi_main"; then
        log_warn "Primary process already running (PID: $(get_pid $PID_PRIMARY))"
        return 0
    fi

    # Check hugepages
    local hugepages_free=$(grep -i HugePages_Free /proc/meminfo 2>/dev/null | awk '{print $2}')
    if [[ -z "$hugepages_free" ]] || [[ "$hugepages_free" -lt 100 ]]; then
        log_warn "Insufficient hugepages. Run: $SCRIPT_DIR/setup_hugepages.sh"
    fi

    # Check binary exists
    if [[ ! -x "${BUILD_DIR}/dpi_main" ]]; then
        log_error "Primary binary not found: ${BUILD_DIR}/dpi_main"
        log_error "Run 'ninja -C build' to build the project"
        return 1
    fi

    # Start primary process
    "${BUILD_DIR}/dpi_main" \
        -c "$COREMASK_PRIMARY" \
        -n "$MEMORY_CHANNELS" \
        --file-prefix="$FILE_PREFIX" \
        -- \
        -c "$CONFIG_FILE" \
        -l info \
        > "${LOG_DIR}/dpi_main.log" 2>&1 &

    local pid=$!
    echo "$pid" > "$PID_PRIMARY"

    # Wait for process to start
    if wait_for_process "$PID_PRIMARY" "dpi_main" "$PRIMARY_START_TIMEOUT"; then
        log_info "Primary process started (PID: $pid)"
        return 0
    else
        log_error "Failed to start primary process"
        # Check log for errors
        if [[ -f "${LOG_DIR}/dpi_main.log" ]]; then
            log_error "Last 10 lines of log:"
            tail -10 "${LOG_DIR}/dpi_main.log" >&2
        fi
        rm -f "$PID_PRIMARY"
        return 1
    fi
}

stop_primary() {
    log_info "Stopping DPI primary process..."

    local pid
    pid=$(get_pid "$PID_PRIMARY")
    if [[ -z "$pid" ]]; then
        log_info "Primary process not running"
        rm -f "$PID_PRIMARY"
        return 0
    fi

    # Send SIGTERM
    kill -TERM "$pid" 2>/dev/null

    # Wait for graceful shutdown
    local count=0
    while kill -0 "$pid" 2>/dev/null && [[ $count -lt $STOP_TIMEOUT ]]; do
        sleep 1
        ((count++))
    done

    # Force kill if still running
    if kill -0 "$pid" 2>/dev/null; then
        log_warn "Force killing primary process..."
        kill -KILL "$pid" 2>/dev/null
        sleep 1
    fi

    rm -f "$PID_PRIMARY"
    log_info "Primary process stopped"
}

# ============================================================================
# Secondary Process (file_restore_main)
# ============================================================================

start_secondary() {
    log_info "Starting file restore secondary process..."

    if is_running "$PID_SECONDARY" "file_restore_main"; then
        log_warn "Secondary process already running (PID: $(get_pid $PID_SECONDARY))"
        return 0
    fi

    # Check primary is running first
    if ! is_running "$PID_PRIMARY" "dpi_main"; then
        log_error "Primary process must be running before starting secondary"
        return 1
    fi

    # Check binary exists
    if [[ ! -x "${BUILD_DIR}/file_restore_main" ]]; then
        log_error "Secondary binary not found: ${BUILD_DIR}/file_restore_main"
        log_error "Run 'ninja -C build' to build the project"
        return 1
    fi

    # Start secondary process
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

    local pid=$!
    echo "$pid" > "$PID_SECONDARY"

    # Wait for process to start
    if wait_for_process "$PID_SECONDARY" "file_restore_main" "$SECONDARY_START_TIMEOUT"; then
        log_info "Secondary process started (PID: $pid)"
        return 0
    else
        log_error "Failed to start secondary process"
        # Check log for errors
        if [[ -f "${LOG_DIR}/file_restore_main.log" ]]; then
            log_error "Last 10 lines of log:"
            tail -10 "${LOG_DIR}/file_restore_main.log" >&2
        fi
        rm -f "$PID_SECONDARY"
        return 1
    fi
}

stop_secondary() {
    log_info "Stopping file restore secondary process..."

    local pid
    pid=$(get_pid "$PID_SECONDARY")
    if [[ -z "$pid" ]]; then
        log_info "Secondary process not running"
        rm -f "$PID_SECONDARY"
        return 0
    fi

    # Send SIGTERM
    kill -TERM "$pid" 2>/dev/null

    # Wait for graceful shutdown
    local count=0
    while kill -0 "$pid" 2>/dev/null && [[ $count -lt $STOP_TIMEOUT ]]; do
        sleep 1
        ((count++))
    done

    # Force kill if still running
    if kill -0 "$pid" 2>/dev/null; then
        log_warn "Force killing secondary process..."
        kill -KILL "$pid" 2>/dev/null
        sleep 1
    fi

    rm -f "$PID_SECONDARY"
    log_info "Secondary process stopped"
}

# ============================================================================
# Status Check
# ============================================================================

show_status() {
    echo "=========================================="
    echo "DPI Engine Status"
    echo "=========================================="
    echo ""

    # Primary process
    local primary_pid
    primary_pid=$(get_pid "$PID_PRIMARY")
    if [[ -n "$primary_pid" ]]; then
        echo "Primary Process (dpi_main):"
        echo "  Status:  RUNNING"
        echo "  PID:     $primary_pid"

        # Memory usage
        local mem=$(ps -o rss= -p "$primary_pid" 2>/dev/null | awk '{printf "%.1f MB", $1/1024}')
        if [[ -n "$mem" ]]; then
            echo "  Memory:  $mem"
        fi

        # CPU time
        local cpu=$(ps -o time= -p "$primary_pid" 2>/dev/null | tr -d ' ')
        if [[ -n "$cpu" ]]; then
            echo "  CPU Time: $cpu"
        fi
    else
        echo "Primary Process (dpi_main):"
        echo "  Status:  STOPPED"
    fi

    echo ""

    # Secondary process
    local secondary_pid
    secondary_pid=$(get_pid "$PID_SECONDARY")
    if [[ -n "$secondary_pid" ]]; then
        echo "Secondary Process (file_restore_main):"
        echo "  Status:  RUNNING"
        echo "  PID:     $secondary_pid"

        # Memory usage
        local mem=$(ps -o rss= -p "$secondary_pid" 2>/dev/null | awk '{printf "%.1f MB", $1/1024}')
        if [[ -n "$mem" ]]; then
            echo "  Memory:  $mem"
        fi

        # CPU time
        local cpu=$(ps -o time= -p "$secondary_pid" 2>/dev/null | tr -d ' ')
        if [[ -n "$cpu" ]]; then
            echo "  CPU Time: $cpu"
        fi
    else
        echo "Secondary Process (file_restore_main):"
        echo "  Status:  STOPPED"
    fi

    echo ""
    echo "------------------------------------------"
    echo "Configuration:"
    echo "  Config File: $CONFIG_FILE"
    echo "  Output Dir:  $OUTPUT_DIR"
    echo "  Log Dir:     $LOG_DIR"
    echo "------------------------------------------"

    # Hugepages info
    echo ""
    echo "Hugepages:"
    grep -i huge /proc/meminfo 2>/dev/null | head -3 || echo "  Not available"

    echo "=========================================="
}

# ============================================================================
# Logs
# ============================================================================

show_logs() {
    local process="${1:-dpi}"
    local log_file

    case "$process" in
        dpi|primary)
            log_file="${LOG_DIR}/dpi_main.log"
            ;;
        file_restore|secondary)
            log_file="${LOG_DIR}/file_restore_main.log"
            ;;
        *)
            log_error "Unknown process: $process"
            return 1
            ;;
    esac

    if [[ ! -f "$log_file" ]]; then
        log_error "Log file not found: $log_file"
        return 1
    fi

    tail -f "$log_file"
}

# ============================================================================
# Monitor Process (Secondary follows Primary)
# ============================================================================

monitor_processes() {
    # This function can be run in background to monitor Primary
    # and stop Secondary when Primary exits
    while true; do
        if ! is_running "$PID_PRIMARY" "dpi_main"; then
            log_info "Primary process exited, stopping secondary..."
            stop_secondary
            break
        fi
        sleep 5
    done
}

# ============================================================================
# Main
# ============================================================================

COMMAND=""
PROCESS="all"

# Parse arguments
while [[ $# -gt 0 ]]; do
    case "$1" in
        start|stop|restart|status|logs)
            COMMAND="$1"
            shift
            # Check for process argument
            if [[ $# -gt 0 ]] && [[ "$1" != -* ]]; then
                PROCESS="$1"
                shift
            fi
            ;;
        -c|--config)
            CONFIG_FILE="$2"
            shift 2
            ;;
        -o|--output)
            OUTPUT_DIR="$2"
            shift 2
            ;;
        -l|--log-dir)
            LOG_DIR="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            log_error "Unknown option: $1"
            usage
            exit 1
            ;;
    esac
done

# Execute command
case "$COMMAND" in
    start)
        setup_dirs
        case "$PROCESS" in
            all)
                start_primary && start_secondary
                ;;
            dpi|primary)
                start_primary
                ;;
            file_restore|secondary)
                start_secondary
                ;;
            *)
                log_error "Unknown process: $PROCESS"
                usage
                exit 1
                ;;
        esac
        ;;

    stop)
        case "$PROCESS" in
            all)
                stop_secondary
                stop_primary
                ;;
            dpi|primary)
                stop_primary
                ;;
            file_restore|secondary)
                stop_secondary
                ;;
            *)
                log_error "Unknown process: $PROCESS"
                usage
                exit 1
                ;;
        esac
        ;;

    restart)
        case "$PROCESS" in
            all)
                stop_secondary
                stop_primary
                sleep 2
                setup_dirs
                start_primary && start_secondary
                ;;
            dpi|primary)
                stop_primary
                sleep 2
                start_primary
                ;;
            file_restore|secondary)
                stop_secondary
                sleep 1
                start_secondary
                ;;
            *)
                log_error "Unknown process: $PROCESS"
                usage
                exit 1
                ;;
        esac
        ;;

    status)
        show_status
        ;;

    logs)
        show_logs "$PROCESS"
        ;;

    "")
        usage
        exit 1
        ;;

    *)
        log_error "Unknown command: $COMMAND"
        usage
        exit 1
        ;;
esac
