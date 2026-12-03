#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors
#
# test_file_scan.sh - End-to-end test for the post-restore file scan
# pipeline (no DPDK required).
#
# Creates sample restored files + a restore completion JSONL, runs
# file_scan_main over them and asserts the result JSONL content
# (verdicts, reasons, TI label, skip counting, state file).
#
# Usage: tests/integration/test_file_scan.sh [build_dir]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
BUILD_DIR="${1:-$PROJECT_DIR/build}"

TEST_DIR="/tmp/dpi_file_scan_test.$$"
JSONL_DIR="$TEST_DIR/jsonl"
RESTORE_DIR="$TEST_DIR/restore"
SCAN_DIR="$TEST_DIR/scan_out"
CONF="$TEST_DIR/file_scan.conf"
LOG="$TEST_DIR/scan.log"
SCAN_PID=""

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

TESTS_RUN=0
TESTS_PASSED=0
TESTS_FAILED=0

log_info() { echo -e "${GREEN}[INFO]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }

pass() {
    echo -e "${GREEN}[PASS]${NC} $1"
    TESTS_PASSED=$((TESTS_PASSED + 1))
}

fail() {
    echo -e "${RED}[FAIL]${NC} $1"
    TESTS_FAILED=$((TESTS_FAILED + 1))
}

cleanup() {
    if [ -n "$SCAN_PID" ] && kill -0 "$SCAN_PID" 2>/dev/null; then
        kill -TERM "$SCAN_PID" 2>/dev/null
        wait "$SCAN_PID" 2>/dev/null
    fi
    rm -rf "$TEST_DIR"
}
trap cleanup EXIT

# Assert that the result line for file_id N matches expected patterns
assert_line() {
    local file_id="$1"; shift
    local desc="$1"; shift
    local line

    TESTS_RUN=$((TESTS_RUN + 1))
    line=$(grep "\"file_id\":$file_id," "$RESULT_FILE" 2>/dev/null | head -1)
    if [ -z "$line" ]; then
        fail "$desc: no result line for file_id $file_id"
        return 1
    fi
    for pattern in "$@"; do
        # [[ with quoted rhs matches literally: brackets in patterns are
        # not glob character classes here
        if [[ "$line" == *"$pattern"* ]]; then
            pass "$desc: $pattern"
        else
            fail "$desc: pattern '$pattern' not in line"
            echo "      line: $line"
        fi
    done
    return 0
}

assert_absent() {
    local file_id="$1"
    local desc="$2"

    TESTS_RUN=$((TESTS_RUN + 1))
    if grep -q "\"file_id\":$file_id," "$RESULT_FILE" 2>/dev/null; then
        fail "$desc: unexpected result for file_id $file_id"
    else
        pass "$desc"
    fi
}

# ----------------------------------------------------------------------------
# Prerequisites
# ----------------------------------------------------------------------------

# meson places the src/apps executables under build/src
for candidate in "$BUILD_DIR/file_scan_main" "$BUILD_DIR/src/file_scan_main" \
                 "$BUILD_DIR/src/apps/file_scan_main"; do
    if [ -x "$candidate" ]; then
        SCAN_BIN="$candidate"
        break
    fi
done
if [ -z "$SCAN_BIN" ]; then
    log_error "file_scan_main not found in $BUILD_DIR"
    log_error "Build first, e.g.: ninja -C ~/dpi_build"
    exit 1
fi

mkdir -p "$JSONL_DIR" "$RESTORE_DIR" "$SCAN_DIR"

# ----------------------------------------------------------------------------
# Sample files
# ----------------------------------------------------------------------------

# 1. Benign: low entropy (~1.6 bit), no magic, no declared type
for i in $(seq 1 4096); do printf 'AB'; done > "$RESTORE_DIR/normal.bin"

# 2. Disguised: PNG content with .zip extension and zip declared type
{ printf '\x89PNG\r\n\x1a\n'; for i in $(seq 1 4090); do printf 'AB'; done; } \
    > "$RESTORE_DIR/report.zip"

# 3. Malicious: high-entropy payload whose md5 is on the blacklist
head -c 262144 /dev/urandom > "$RESTORE_DIR/evil.bin"

# Digests for the JSONL (must match the actual files)
N_MD5=$(md5sum "$RESTORE_DIR/normal.bin" | awk '{print $1}')
N_SHA=$(sha256sum "$RESTORE_DIR/normal.bin" | awk '{print $1}')
R_MD5=$(md5sum "$RESTORE_DIR/report.zip" | awk '{print $1}')
R_SHA=$(sha256sum "$RESTORE_DIR/report.zip" | awk '{print $1}')
E_MD5=$(md5sum "$RESTORE_DIR/evil.bin" | awk '{print $1}')
E_SHA=$(sha256sum "$RESTORE_DIR/evil.bin" | awk '{print $1}')

# TI blacklist: evil.bin only
printf '%s ransom_test_2026\n' "$E_MD5" > "$TEST_DIR/blacklist.txt"

# ----------------------------------------------------------------------------
# Restore completion JSONL (field order follows fr_output)
# ----------------------------------------------------------------------------

cat > "$JSONL_DIR/file_restore_20261203_120000.jsonl" << EOF
{"ts":"2026-12-03T12:00:00","event":"complete","reason":"end","file_id":1,"flow_id":11,"path":"$RESTORE_DIR/normal.bin","content_type":"","size":8192,"integrity_ok":true,"md5":"$N_MD5","sha256":"$N_SHA"}
{"ts":"2026-12-03T12:00:01","event":"complete","reason":"end","file_id":2,"flow_id":22,"path":"$RESTORE_DIR/report.zip","content_type":"application/zip","size":8188,"integrity_ok":true,"md5":"$R_MD5","sha256":"$R_SHA"}
{"ts":"2026-12-03T12:00:02","event":"complete","reason":"end","file_id":3,"flow_id":33,"path":"$RESTORE_DIR/evil.bin","content_type":"application/octet-stream","size":262144,"integrity_ok":true,"md5":"$E_MD5","sha256":"$E_SHA"}
{"ts":"2026-12-03T12:00:03","event":"failed","reason":"timeout","file_id":99,"flow_id":990,"path":"$RESTORE_DIR/partial.bin","content_type":"application/zip","size":100,"integrity_ok":false}
EOF

# ----------------------------------------------------------------------------
# Configuration ([file_restore] output_dir is the path trust prefix)
# ----------------------------------------------------------------------------

cat > "$CONF" << EOF
[file_restore]
output_dir = $RESTORE_DIR

[file_scan]
enabled = true
input_dir = $JSONL_DIR
output_dir = $SCAN_DIR
output_rotate_mb = 0
input_poll_ms = 50
ti_blacklist = $TEST_DIR/blacklist.txt
max_ti_entries = 1000
entropy_high = 7.5
magic_sample_kb = 64
max_queue_depth = 1024
stats_interval = 0
log_level = INFO
EOF

# ----------------------------------------------------------------------------
# Run the scan process and wait for results
# ----------------------------------------------------------------------------

log_info "Starting file_scan_main..."
"$SCAN_BIN" -c "$CONF" > "$LOG" 2>&1 &
SCAN_PID=$!

RESULT_FILE=""
for i in $(seq 1 50); do
    if ! kill -0 "$SCAN_PID" 2>/dev/null; then
        log_error "file_scan_main exited early:"
        cat "$LOG"
        exit 1
    fi
    RESULT_FILE=$(ls "$SCAN_DIR"/scan_result_*.jsonl 2>/dev/null | head -1)
    if [ -n "$RESULT_FILE" ] && [ "$(wc -l < "$RESULT_FILE")" -ge 3 ]; then
        break
    fi
    sleep 0.2
done

kill -TERM "$SCAN_PID" 2>/dev/null
wait "$SCAN_PID" 2>/dev/null
SCAN_PID=""

if [ -z "$RESULT_FILE" ] || [ "$(wc -l < "$RESULT_FILE" 2>/dev/null || echo 0)" -lt 3 ]; then
    log_error "Result JSONL never reached 3 scan events"
    cat "$LOG"
    exit 1
fi

log_info "Result file: $RESULT_FILE"

# ----------------------------------------------------------------------------
# Assertions
# ----------------------------------------------------------------------------

# file_id 1: benign file -> clean, no reasons
assert_line 1 "benign" '"verdict":"clean"'
assert_line 1 "benign" '"reasons":[]'

# file_id 2: PNG content / zip extension / zip declared type
assert_line 2 "disguised" '"verdict":"suspicious"'
assert_line 2 "disguised" '"reasons":["type_mismatch","ext_mismatch"]'
assert_line 2 "disguised" '"magic_type":"PNG"'
assert_line 2 "disguised" '"declared_type":"application/zip"'

# file_id 3: blacklisted md5 -> malicious with TI label
assert_line 3 "malicious" '"verdict":"malicious"'
assert_line 3 "malicious" '"ti_label":"ransom_test_2026"'

# Every scan event carries the join keys and scanner tag
assert_line 1 "join" "\"md5\":\"$N_MD5\""
assert_line 3 "join" "\"sha256\":\"$E_SHA\""
assert_line 2 "scanner" '"scanner":"l0"'

# Failed restore events are skipped, not scanned
assert_absent 99 "failed skipped"

# Checkpoint file was persisted after consuming the JSONL
TESTS_RUN=$((TESTS_RUN + 1))
if [ -f "$SCAN_DIR/scan_state.json" ] && \
   grep -q '"last_file":"file_restore_20261203_120000.jsonl"' \
        "$SCAN_DIR/scan_state.json"; then
    pass "state file persisted with last_file"
else
    fail "state file missing or incomplete"
fi

# ----------------------------------------------------------------------------
# Summary
# ----------------------------------------------------------------------------

echo ""
echo "========================================"
echo "         File Scan E2E Summary"
echo "========================================"
echo -e "Checks Run:    $TESTS_RUN"
echo -e "Checks Passed: ${GREEN}$TESTS_PASSED${NC}"
echo -e "Checks Failed: ${RED}$TESTS_FAILED${NC}"
echo "========================================"

if [ "$TESTS_FAILED" -eq 0 ]; then
    echo -e "${GREEN}All file scan integration tests passed!${NC}"
    exit 0
else
    echo -e "${RED}Some file scan integration tests failed.${NC}"
    exit 1
fi
