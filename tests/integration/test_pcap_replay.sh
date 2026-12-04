#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors
#
# test_pcap_replay.sh - End-to-end test for the offline pcap replay
#
# Builds small synthetic captures (python3, no scapy) and checks that the
# replay drives the real pipeline: protocol detection, file-transfer
# detection, loop/limit handling and error paths. No NIC, no hugepages
# (the tool supplies --no-huge itself).
#
# Usage: tests/integration/test_pcap_replay.sh [build_dir]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
BUILD_DIR="${1:-$PROJECT_DIR/build}"

TEST_DIR="/tmp/dpi_pcap_replay_test.$$"

RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m'

TESTS_RUN=0
TESTS_PASSED=0
TESTS_FAILED=0

log_info() { echo -e "${GREEN}[INFO]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }

pass() {
    echo -e "${GREEN}[PASS]${NC} $1"
    TESTS_RUN=$((TESTS_RUN + 1))
    TESTS_PASSED=$((TESTS_PASSED + 1))
}

fail() {
    echo -e "${RED}[FAIL]${NC} $1"
    TESTS_RUN=$((TESTS_RUN + 1))
    TESTS_FAILED=$((TESTS_FAILED + 1))
}

cleanup() { rm -rf "$TEST_DIR"; }
trap cleanup EXIT

# ----------------------------------------------------------------------------
# Prerequisites
# ----------------------------------------------------------------------------

for candidate in "$BUILD_DIR/pcap_replay" "$BUILD_DIR/src/pcap_replay" \
                 "$BUILD_DIR/src/apps/pcap_replay"; do
    if [ -x "$candidate" ]; then
        REPLAY_BIN="$candidate"
        break
    fi
done
if [ -z "$REPLAY_BIN" ]; then
    log_error "pcap_replay not found in $BUILD_DIR"
    exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
    log_error "python3 is required to build the test captures"
    exit 1
fi

mkdir -p "$TEST_DIR"

# ----------------------------------------------------------------------------
# Capture generation
# ----------------------------------------------------------------------------

cat > "$TEST_DIR/mkpcap.py" <<'PYEOF'
import struct
import sys


def eth_ipv4_tcp(sport, dport, payload, seq, flags=0x18, reverse=False):
    # reverse=True builds the server -> client direction
    eth = (bytes.fromhex('001122334455') + bytes.fromhex('66778899aabb') +
           b'\x08\x00')
    total = 20 + 20 + len(payload)
    src = bytes([10, 0, 0, 2]) if reverse else bytes([10, 0, 0, 1])
    dst = bytes([10, 0, 0, 1]) if reverse else bytes([10, 0, 0, 2])
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, total, 0, 0x4000, 64, 6, 0,
                     src, dst)
    tcp = struct.pack('!HHIIBBHHH', sport, dport, seq, 1, 5 << 4, flags,
                      8192, 0, 0)
    return eth + ip + tcp + payload


def write_pcap(path, packets):
    with open(path, 'wb') as f:
        f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i, data in enumerate(packets):
            ts = 1700000000 + i
            f.write(struct.pack('<IIII', ts, 0, len(data), len(data)))
            f.write(data)


kind = sys.argv[1]
out = sys.argv[2]

if kind == 'http':
    req = (b'GET /index.html HTTP/1.1\r\nHost: example.test\r\n'
           b'User-Agent: pcap\r\n\r\n')
    resp = (b'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n'
            b'Content-Length: 5\r\n\r\nhello')
    write_pcap(out, [eth_ipv4_tcp(40000, 80, req, 1),
                     eth_ipv4_tcp(80, 40000, resp, 1, reverse=True)])
elif kind == 'download':
    req = (b'GET /a.bin HTTP/1.1\r\nHost: example.test\r\n\r\n')
    body = b'X' * 64
    resp = (b'HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n'
            b'Content-Disposition: attachment; filename="a.bin"\r\n'
            b'Content-Length: ' + str(len(body)).encode() + b'\r\n\r\n' +
            body)
    write_pcap(out, [eth_ipv4_tcp(40001, 80, req, 1),
                     eth_ipv4_tcp(80, 40001, resp, 1, reverse=True)])
else:
    raise SystemExit('unknown capture kind: ' + kind)
PYEOF

python3 "$TEST_DIR/mkpcap.py" http "$TEST_DIR/http.pcap" || exit 1
python3 "$TEST_DIR/mkpcap.py" download "$TEST_DIR/download.pcap" || exit 1
printf 'not a capture file at all\n' > "$TEST_DIR/bogus.pcap"

# run_replay <args...>: writes stdout+stderr to $TEST_DIR/out, returns the code
run_replay() {
    "$REPLAY_BIN" --no-metadata "$@" > "$TEST_DIR/out" 2>&1
    return $?
}

# ----------------------------------------------------------------------------
# 1. Protocol detection
# ----------------------------------------------------------------------------

if run_replay --pcap "$TEST_DIR/http.pcap" -q; then
    if grep -q 'packets=2 ' "$TEST_DIR/out"; then
        pass "http capture: 2 packets replayed"
    else
        fail "http capture: packet count wrong"
        cat "$TEST_DIR/out"
    fi
    if grep -q 'protocols: HTTP=2' "$TEST_DIR/out"; then
        pass "http capture: HTTP detected on both packets"
    else
        fail "http capture: HTTP not detected"
        cat "$TEST_DIR/out"
    fi
else
    fail "http capture: replay failed"
    cat "$TEST_DIR/out"
fi

# ----------------------------------------------------------------------------
# 2. File transfer detection (no IPC: detect only)
# ----------------------------------------------------------------------------

if run_replay --pcap "$TEST_DIR/download.pcap" -q; then
    if grep -q 'files: started=1' "$TEST_DIR/out"; then
        pass "download capture: file transfer detected"
    else
        fail "download capture: no file transfer"
        cat "$TEST_DIR/out"
    fi
else
    fail "download capture: replay failed"
    cat "$TEST_DIR/out"
fi

# ----------------------------------------------------------------------------
# 3. Loops and limits
# ----------------------------------------------------------------------------

if run_replay --pcap "$TEST_DIR/http.pcap" --loop 3 -q; then
    if grep -q 'packets=6 ' "$TEST_DIR/out"; then
        pass "--loop 3 replays the capture three times"
    else
        fail "--loop 3: packet count wrong"
        cat "$TEST_DIR/out"
    fi
else
    fail "--loop 3: replay failed"
fi

if run_replay --pcap "$TEST_DIR/http.pcap" --limit 1 -q; then
    if grep -q 'packets=1 ' "$TEST_DIR/out"; then
        pass "--limit 1 stops after one packet"
    else
        fail "--limit 1: packet count wrong"
        cat "$TEST_DIR/out"
    fi
else
    fail "--limit 1: replay failed"
fi

# ----------------------------------------------------------------------------
# 3b. Flow audit trail
# ----------------------------------------------------------------------------

AUDIT_DIR="$TEST_DIR/audit"
AUDIT_CONF="$TEST_DIR/audit.conf"
mkdir -p "$AUDIT_DIR"

cat > "$AUDIT_CONF" <<EOF
[audit]
enabled = true
output_dir = $AUDIT_DIR
rotate_mb = 0

[reasm]
enabled = false
EOF

if "$REPLAY_BIN" --pcap "$TEST_DIR/http.pcap" -c "$AUDIT_CONF"         --no-metadata -q > "$TEST_DIR/out" 2>&1; then
    AUDIT_FILE=$(ls "$AUDIT_DIR"/flow_audit_*.jsonl 2>/dev/null | head -1)
    if [ -z "$AUDIT_FILE" ]; then
        fail "audit: no audit file produced"
        cat "$TEST_DIR/out"
    else
        pass "audit: channel created"
        if grep -q '"event":"flow"' "$AUDIT_FILE"; then
            pass "audit: flow records present"
        else
            fail "audit: no flow records"
            cat "$AUDIT_FILE"
        fi
        for pattern in '"app":"HTTP"' '"proto":6' '"dst_port":80'                        '"pkts_c2s":' '"file":false'; do
            if grep -q "$pattern" "$AUDIT_FILE"; then
                pass "audit record: $pattern"
            else
                fail "audit record: $pattern missing"
                head -2 "$AUDIT_FILE"
            fi
        done
        # One record per flow: the capture has a single flow
        if [ "$(wc -l < "$AUDIT_FILE")" -eq 1 ]; then
            pass "audit: exactly one record for one flow"
        else
            fail "audit: unexpected record count"
            cat "$AUDIT_FILE"
        fi
    fi
else
    fail "audit: replay with audit failed"
    cat "$TEST_DIR/out"
fi

# ----------------------------------------------------------------------------
# 4. Error paths
# ----------------------------------------------------------------------------

if run_replay --pcap "$TEST_DIR/missing.pcap" -q; then
    fail "missing capture: expected a non-zero exit"
else
    if grep -qi 'cannot open' "$TEST_DIR/out"; then
        pass "missing capture: reported as a startup error"
    else
        fail "missing capture: wrong error message"
        cat "$TEST_DIR/out"
    fi
fi

if run_replay --pcap "$TEST_DIR/bogus.pcap" -q; then
    fail "bogus capture: expected a non-zero exit"
else
    pass "bogus capture: rejected"
fi

if run_replay -q; then
    fail "no --pcap: expected a usage error"
else
    if grep -q 'Usage:' "$TEST_DIR/out"; then
        pass "no --pcap: usage printed"
    else
        fail "no --pcap: no usage output"
    fi
fi

# ----------------------------------------------------------------------------
# Summary
# ----------------------------------------------------------------------------

echo ""
echo "========================================"
echo "      pcap Replay E2E Summary"
echo "========================================"
echo -e "Checks Run:    $TESTS_RUN"
echo -e "Checks Passed: ${GREEN}$TESTS_PASSED${NC}"
echo -e "Checks Failed: ${RED}$TESTS_FAILED${NC}"
echo "========================================"

if [ "$TESTS_FAILED" -eq 0 ]; then
    echo -e "${GREEN}All pcap replay integration tests passed!${NC}"
    exit 0
fi
echo -e "${RED}Some pcap replay integration tests failed.${NC}"
exit 1
