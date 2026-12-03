#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors
#
# test_file_scan_sandbox.sh - End-to-end test for the L4 sandbox stage
#
# Runs a fake sandbox API (python3) that answers 202 on the first poll and
# a verdict afterwards, then checks that file_scan_main delivers the
# delayed event=verdict with the correlation id, label and sha256 while
# leaving the parent scan event untouched.
#
# Usage: tests/integration/test_file_scan_sandbox.sh [build_dir]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
BUILD_DIR="${1:-$PROJECT_DIR/build}"

TEST_DIR="/tmp/dpi_sandbox_test.$$"
JSONL_DIR="$TEST_DIR/jsonl"
RESTORE_DIR="$TEST_DIR/restore"
SCAN_DIR="$TEST_DIR/scan_out"
CONF="$TEST_DIR/file_scan.conf"
LOG="$TEST_DIR/scan.log"
SERVER_LOG="$TEST_DIR/server.log"
PORT_FILE="$TEST_DIR/port"
SCAN_PID=""
SERVER_PID=""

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
    for pid in "$SCAN_PID" "$SERVER_PID"; do
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill -TERM "$pid" 2>/dev/null
            wait "$pid" 2>/dev/null
        fi
    done
    rm -rf "$TEST_DIR"
}
trap cleanup EXIT

# ----------------------------------------------------------------------------
# Prerequisites
# ----------------------------------------------------------------------------

for candidate in "$BUILD_DIR/file_scan_main" "$BUILD_DIR/src/file_scan_main" \
                 "$BUILD_DIR/src/apps/file_scan_main"; do
    if [ -x "$candidate" ]; then
        SCAN_BIN="$candidate"
        break
    fi
done
if [ -z "$SCAN_BIN" ]; then
    log_error "file_scan_main not found in $BUILD_DIR"
    exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
    log_error "python3 is required for the fake sandbox"
    exit 1
fi

mkdir -p "$JSONL_DIR" "$RESTORE_DIR" "$SCAN_DIR"

# ----------------------------------------------------------------------------
# Sample and restore event
# ----------------------------------------------------------------------------

printf 'sample payload for the sandbox stage\n' > "$RESTORE_DIR/sample.txt"
S_MD5=$(md5sum "$RESTORE_DIR/sample.txt" | awk '{print $1}')
S_SHA=$(sha256sum "$RESTORE_DIR/sample.txt" | awk '{print $1}')
S_SIZE=$(stat -c %s "$RESTORE_DIR/sample.txt")

cat > "$JSONL_DIR/file_restore_20261204_120000.jsonl" << EOF
{"ts":"2026-12-04T12:00:00","event":"complete","reason":"end","file_id":1,"flow_id":11,"path":"$RESTORE_DIR/sample.txt","content_type":"text/plain","size":$S_SIZE,"integrity_ok":true,"md5":"$S_MD5","sha256":"$S_SHA"}
EOF

# ----------------------------------------------------------------------------
# Fake sandbox
# ----------------------------------------------------------------------------

log_info "Starting fake sandbox..."
python3 "$SCRIPT_DIR/fake_sandbox.py" "$PORT_FILE" malicious fake_emotet \
    > "$SERVER_LOG" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 50); do
    [ -s "$PORT_FILE" ] && break
    sleep 0.1
done
if [ ! -s "$PORT_FILE" ]; then
    log_error "fake sandbox did not report a port"
    cat "$SERVER_LOG"
    exit 1
fi
SANDBOX_PORT=$(cat "$PORT_FILE")
log_info "Fake sandbox on 127.0.0.1:$SANDBOX_PORT"

# ----------------------------------------------------------------------------
# Scan process configuration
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
max_queue_depth = 256
unpack_enabled = false
dlp_enabled = false
sandbox_url = http://127.0.0.1:$SANDBOX_PORT
sandbox_upload_files = true
sandbox_queue_depth = 16
sandbox_timeout_ms = 2000
sandbox_verdict_timeout_ms = 10000
sandbox_poll_ms = 100
sandbox_retries = 1
sandbox_cache_entries = 64
sandbox_cache_ttl_s = 60
stats_interval = 0
log_level = INFO
EOF

log_info "Starting file_scan_main..."
"$SCAN_BIN" -c "$CONF" > "$LOG" 2>&1 &
SCAN_PID=$!

RESULT_FILE=""
for _ in $(seq 1 100); do
    if ! kill -0 "$SCAN_PID" 2>/dev/null; then
        log_error "file_scan_main exited early:"
        cat "$LOG"
        exit 1
    fi
    RESULT_FILE=$(ls "$SCAN_DIR"/scan_result_*.jsonl 2>/dev/null | head -1)
    if [ -n "$RESULT_FILE" ] && grep -q '"event":"verdict"' "$RESULT_FILE"; then
        break
    fi
    sleep 0.2
done

kill -TERM "$SCAN_PID" 2>/dev/null
wait "$SCAN_PID" 2>/dev/null
SCAN_PID=""

if [ -z "$RESULT_FILE" ] || ! grep -q '"event":"verdict"' "$RESULT_FILE"; then
    log_error "no verdict event was produced"
    echo "--- scan log ---"; cat "$LOG"
    echo "--- results ---"; cat "$RESULT_FILE" 2>/dev/null
    echo "--- server log ---"; cat "$SERVER_LOG"
    exit 1
fi

log_info "Result file: $RESULT_FILE"

# ----------------------------------------------------------------------------
# Assertions
# ----------------------------------------------------------------------------

VERDICT_LINE=$(grep '"event":"verdict"' "$RESULT_FILE" | head -1)
SCAN_LINE=$(grep '"event":"scan"' "$RESULT_FILE" | head -1)

for pattern in '"sandbox":"sb-1"' '"verdict":"malicious"' \
               '"label":"fake_emotet"' "\"sha256\":\"$S_SHA\"" \
               '"reason":"sandbox"' '"file_id":1'; do
    TESTS_RUN=$((TESTS_RUN + 1))
    if [[ "$VERDICT_LINE" == *"$pattern"* ]]; then
        pass "verdict event: $pattern"
    else
        fail "verdict event: $pattern missing"
        echo "      line: $VERDICT_LINE"
    fi
done

# The delayed verdict must not have rewritten the parent event (design D5)
TESTS_RUN=$((TESTS_RUN + 1))
if [[ "$SCAN_LINE" == *'"verdict":"clean"'* ]] && \
   [[ "$SCAN_LINE" != *'"sandbox":"'* ]]; then
    pass "parent scan event unchanged by the sandbox"
else
    fail "parent scan event was modified"
    echo "      line: $SCAN_LINE"
fi

TESTS_RUN=$((TESTS_RUN + 1))
if grep -q '"event":"sandbox_unreachable"' "$RESULT_FILE"; then
    fail "unexpected sandbox_unreachable event"
else
    pass "no sandbox_unreachable event"
fi

# ----------------------------------------------------------------------------
# Summary
# ----------------------------------------------------------------------------

echo ""
echo "========================================"
echo "      Sandbox E2E Summary"
echo "========================================"
echo -e "Checks Run:    $TESTS_RUN"
echo -e "Checks Passed: ${GREEN}$TESTS_PASSED${NC}"
echo -e "Checks Failed: ${RED}$TESTS_FAILED${NC}"
echo "========================================"

if [ "$TESTS_FAILED" -eq 0 ]; then
    echo -e "${GREEN}All sandbox integration tests passed!${NC}"
    exit 0
fi
echo -e "${RED}Some sandbox integration tests failed.${NC}"
exit 1
