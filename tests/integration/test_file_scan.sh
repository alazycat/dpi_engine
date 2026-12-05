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

# Pattern must not appear in the result line of this file_id
assert_not_in_line() {
    local file_id="$1"
    local desc="$2"
    local pattern="$3"
    local line

    TESTS_RUN=$((TESTS_RUN + 1))
    line=$(grep "\"file_id\":$file_id," "$RESULT_FILE" 2>/dev/null | head -1)
    if [[ "$line" == *"$pattern"* ]]; then
        fail "$desc: pattern '$pattern' must not be in the line"
        echo "      line: $line"
    else
        pass "$desc"
    fi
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

# 4. Archive delivery: a plain zip whose only entry is a blacklisted
#    executable (L2 must extract it and hand it to the same stage chain)
{ printf 'MZ'; for i in $(seq 1 2000); do printf 'AB'; done; }     > "$TEST_DIR/sample.exe"
P_MD5=$(md5sum "$TEST_DIR/sample.exe" | awk '{print $1}')
(cd "$TEST_DIR" && zip -q payload.zip sample.exe)
cp "$TEST_DIR/payload.zip" "$RESTORE_DIR/payload.zip"

# 5. Plaintext leak, and 6. the same file delivered inside a zip so the
#    L2 child event has to carry the L3 verdict as well
{
    printf 'user=alice@example.com
'
    printf 'aws_access_key_id = AKIAIOSFODNN7EXAMPLE
'
} > "$TEST_DIR/secrets.txt"
cp "$TEST_DIR/secrets.txt" "$RESTORE_DIR/secrets.txt"
(cd "$TEST_DIR" && zip -q leak.zip secrets.txt)
cp "$TEST_DIR/leak.zip" "$RESTORE_DIR/leak.zip"

# 7. IDS rule match: content only present in the whole (reassembled) file,
#    so this is exactly the case the packet-based stage cannot see
{
    printf 'header-marker START\n'
    for i in $(seq 1 64); do printf 'padding-padding-padding\n'; done
    printf 'IDS-SPLIT-MARKER tail\n'
} > "$RESTORE_DIR/split.txt"
I_MD5=$(md5sum "$RESTORE_DIR/split.txt" | awk '{print $1}')
I_SHA=$(sha256sum "$RESTORE_DIR/split.txt" | awk '{print $1}')
I_SIZE=$(stat -c %s "$RESTORE_DIR/split.txt")

cat > "$TEST_DIR/ids.rules" <<'RULES'
alert tcp any any -> any any (msg:"split marker"; content:"IDS-SPLIT-MARKER"; sid:9000100; rev:1;)
alert tcp any any -> any 445 (msg:"wrong port"; content:"IDS-SPLIT-MARKER"; sid:9000101; rev:1;)
alert tcp 192.0.2.0/24 any -> any any (msg:"wrong net"; content:"IDS-SPLIT-MARKER"; sid:9000102; rev:1;)
RULES

# Digests for the JSONL (must match the actual files)
N_MD5=$(md5sum "$RESTORE_DIR/normal.bin" | awk '{print $1}')
N_SHA=$(sha256sum "$RESTORE_DIR/normal.bin" | awk '{print $1}')
R_MD5=$(md5sum "$RESTORE_DIR/report.zip" | awk '{print $1}')
R_SHA=$(sha256sum "$RESTORE_DIR/report.zip" | awk '{print $1}')
E_MD5=$(md5sum "$RESTORE_DIR/evil.bin" | awk '{print $1}')
E_SHA=$(sha256sum "$RESTORE_DIR/evil.bin" | awk '{print $1}')
A_MD5=$(md5sum "$RESTORE_DIR/payload.zip" | awk '{print $1}')
A_SHA=$(sha256sum "$RESTORE_DIR/payload.zip" | awk '{print $1}')
A_SIZE=$(stat -c %s "$RESTORE_DIR/payload.zip")
S_MD5=$(md5sum "$RESTORE_DIR/secrets.txt" | awk '{print $1}')
S_SHA=$(sha256sum "$RESTORE_DIR/secrets.txt" | awk '{print $1}')
S_SIZE=$(stat -c %s "$RESTORE_DIR/secrets.txt")
L_MD5=$(md5sum "$RESTORE_DIR/leak.zip" | awk '{print $1}')
L_SHA=$(sha256sum "$RESTORE_DIR/leak.zip" | awk '{print $1}')
L_SIZE=$(stat -c %s "$RESTORE_DIR/leak.zip")

# TI blacklist: evil.bin + the executable packed inside payload.zip
{
        printf '%s ransom_test_2026\n' "$E_MD5"
        printf '%s packed_dropper\n' "$P_MD5"
} > "$TEST_DIR/blacklist.txt"

# ----------------------------------------------------------------------------
# Restore completion JSONL (field order follows fr_output)
# ----------------------------------------------------------------------------

cat > "$JSONL_DIR/file_restore_20261203_120000.jsonl" << EOF
{"ts":"2026-12-03T12:00:00","event":"complete","reason":"end","file_id":1,"flow_id":11,"path":"$RESTORE_DIR/normal.bin","content_type":"","size":8192,"integrity_ok":true,"md5":"$N_MD5","sha256":"$N_SHA"}
{"ts":"2026-12-03T12:00:01","event":"complete","reason":"end","file_id":2,"flow_id":22,"path":"$RESTORE_DIR/report.zip","content_type":"application/zip","size":8188,"integrity_ok":true,"md5":"$R_MD5","sha256":"$R_SHA"}
{"ts":"2026-12-03T12:00:02","event":"complete","reason":"end","file_id":3,"flow_id":33,"path":"$RESTORE_DIR/evil.bin","content_type":"application/octet-stream","size":262144,"integrity_ok":true,"md5":"$E_MD5","sha256":"$E_SHA"}
{"ts":"2026-12-03T12:00:04","event":"complete","reason":"end","file_id":4,"flow_id":44,"path":"$RESTORE_DIR/payload.zip","content_type":"application/zip","size":$A_SIZE,"integrity_ok":true,"md5":"$A_MD5","sha256":"$A_SHA"}
{"ts":"2026-12-03T12:00:05","event":"complete","reason":"end","file_id":5,"flow_id":55,"path":"$RESTORE_DIR/secrets.txt","content_type":"text/plain","size":$S_SIZE,"integrity_ok":true,"md5":"$S_MD5","sha256":"$S_SHA"}
{"ts":"2026-12-03T12:00:06","event":"complete","reason":"end","file_id":6,"flow_id":66,"path":"$RESTORE_DIR/leak.zip","content_type":"application/zip","size":$L_SIZE,"integrity_ok":true,"md5":"$L_MD5","sha256":"$L_SHA"}
{"ts":"2026-12-03T12:00:07","event":"complete","reason":"end","file_id":7,"flow_id":77,"path":"$RESTORE_DIR/split.txt","content_type":"text/plain","size":$I_SIZE,"integrity_ok":true,"md5":"$I_MD5","sha256":"$I_SHA","src":"203.0.113.9","src_port":443,"dst":"10.0.0.5","dst_port":50000,"proto":6,"vlan":0,"dir":"download"}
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
dlp_enabled = true
ids_rules_file = $TEST_DIR/ids.rules
dlp_flag = true
unpack_enabled = true
unpack_max_depth = 3
unpack_max_entries = 64
unpack_max_bytes = 16
unpack_max_entry_bytes = 4
unpack_max_ratio = 200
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
    if [ -n "$RESULT_FILE" ] && [ "$(wc -l < "$RESULT_FILE")" -ge 9 ]; then
        break
    fi
    sleep 0.2
done

kill -TERM "$SCAN_PID" 2>/dev/null
wait "$SCAN_PID" 2>/dev/null
SCAN_PID=""

if [ -z "$RESULT_FILE" ] || [ "$(wc -l < "$RESULT_FILE" 2>/dev/null || echo 0)" -lt 9 ]; then
    log_error "Result JSONL never reached 9 scan events"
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
# file_id 7: IDS rules over the restored file. The any/any rule fires; the
# port-restricted and address-restricted ones must not, which proves the
# 5-tuple from the restore event reached the rule header.
assert_line 7 "ids split" '"ids:9000100"'
assert_line 7 "ids split" '"ids_hits":1'
assert_line 7 "ids split" '"verdict":"suspicious"'
assert_not_in_line 7 "ids wrong port" 'ids:9000101'
assert_not_in_line 7 "ids wrong net" 'ids:9000102'

assert_absent 99 "failed skipped"

# file_id 5: plaintext leak -- L3 adds rule reasons plus a hit count
assert_line 5 "dlp plaintext" '"verdict":"suspicious"'
assert_line 5 "dlp plaintext" '"dlp:email"'
assert_line 5 "dlp plaintext" '"dlp:aws_key"'
assert_line 5 "dlp plaintext" '"dlp_hits":'

# file_id 6: same content inside a zip -- the parent archive is binary and
# stays clean, the extracted child carries the DLP reasons (L2 -> L3 chain)
assert_line 6 "dlp archive parent" '"verdict":"clean"'
TESTS_RUN=$((TESTS_RUN + 1))
LEAK_CHILD=$(grep '"file_id":6,' "$RESULT_FILE" | grep '"sub_id":1,' | head -1)
if [ -z "$LEAK_CHILD" ]; then
    fail "dlp archive child: no sub_id 1 event for file_id 6"
else
    pass "dlp archive child: child event present"
    for pattern in '"dlp:aws_key"' '"dlp:email"' '"dlp_hits":'                    '"verdict":"suspicious"'; do
        TESTS_RUN=$((TESTS_RUN + 1))
        if [[ "$LEAK_CHILD" == *"$pattern"* ]]; then
            pass "dlp archive child: $pattern"
        else
            fail "dlp archive child: $pattern missing"
            echo "      line: $LEAK_CHILD"
        fi
    done
fi

# file_id 4: the archive itself stays clean -- children get their own events
# and never rewrite the parent's verdict (design §2 D3)
assert_line 4 "archive parent" '"verdict":"clean"'
assert_line 4 "archive parent" '"reasons":[]'

# Extracted child: same file_id, own sub_id/depth/parent_entry, and it is
# the blacklisted executable, so L0 reputation fires on the packed sample
TESTS_RUN=$((TESTS_RUN + 1))
CHILD_LINE=$(grep '"file_id":4,' "$RESULT_FILE" | grep '"sub_id":1,' | head -1)
if [ -z "$CHILD_LINE" ]; then
    fail "packed child: no sub_id 1 event for file_id 4"
    echo "      results:"; cat "$RESULT_FILE"
else
    pass "packed child: child event present"
    for pattern in '"depth":1' '"parent_file_id":4'                    '"parent_entry":"e00001_sample.exe"'                    '"verdict":"malicious"' '"ti_label":"packed_dropper"'; do
        TESTS_RUN=$((TESTS_RUN + 1))
        if [[ "$CHILD_LINE" == *"$pattern"* ]]; then
            pass "packed child: $pattern"
        else
            fail "packed child: $pattern missing"
            echo "      line: $CHILD_LINE"
        fi
    done
fi

# The extraction tree is removed on shutdown (cleanup backstop)
TESTS_RUN=$((TESTS_RUN + 1))
if [ -d "$SCAN_DIR/l2_unpack" ]; then
    fail "unpack temp tree left behind: $(ls -R "$SCAN_DIR/l2_unpack" 2>/dev/null)"
else
    pass "unpack temp tree removed on shutdown"
fi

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
