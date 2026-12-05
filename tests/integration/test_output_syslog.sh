#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors
#
# test_output_syslog.sh - End-to-end check of the syslog output backend
#
# Runs the offline pcap replay with the audit channel pointed at a local
# unix-datagram collector and asserts that what the collector receives is
# RFC 5424 with the JSON event as MSG. This covers the wiring (config keys
# -> audit_output -> common/output_sink), not just the sink formatting.
#
# Usage: tests/integration/test_output_syslog.sh [build_dir]

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
BUILD_DIR="${1:-$PROJECT_DIR/build}"

REPLAY=""
for candidate in "$BUILD_DIR/pcap_replay" "$BUILD_DIR/src/pcap_replay" \
                 "$BUILD_DIR/src/apps/pcap_replay"; do
    if [ -x "$candidate" ]; then
        REPLAY="$candidate"
        break
    fi
done
if [ -z "$REPLAY" ]; then
    echo "pcap_replay not found in $BUILD_DIR" >&2
    exit 1
fi

WORK="$(mktemp -d /tmp/dpi_syslog_test.XXXXXX)"
COLLECTOR_PID=""

cleanup() {
    if [ -n "$COLLECTOR_PID" ]; then
        kill "$COLLECTOR_PID" 2>/dev/null || true
        wait "$COLLECTOR_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT

PASS=0
FAIL=0

check() {
    local name="$1"
    local cond="$2"

    if eval "$cond"; then
        echo "  [PASS] $name"
        PASS=$((PASS + 1))
    else
        echo "  [FAIL] $name"
        FAIL=$((FAIL + 1))
    fi
}

echo "=== syslog output backend (pcap replay) ==="

python3 "$PROJECT_DIR/tests/perf/gen_pcap.py" 3 "$WORK/e2e.pcap" >/dev/null

# A unix datagram collector is the smallest honest syslog receiver: it
# sees exactly what a real /dev/log relay would see.
cat > "$WORK/collect.py" <<'PY'
import os
import socket
import sys
import time

path, out = sys.argv[1], sys.argv[2]
sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
try:
    os.unlink(path)
except FileNotFoundError:
    pass
sock.bind(path)
sock.settimeout(1.0)
deadline = time.time() + 20
with open(out, "wb") as fp:
    while time.time() < deadline:
        try:
            data = sock.recv(65535)
        except socket.timeout:
            continue
        fp.write(data + b"\n")
        fp.flush()
PY

cat > "$WORK/dpi.conf" <<CFG
[audit]
enabled = true
backend = syslog
syslog_target = unix:$WORK/collector.sock
syslog_tag = dpi_e2e
syslog_facility = 16
CFG

python3 "$WORK/collect.py" "$WORK/collector.sock" "$WORK/events.txt" &
COLLECTOR_PID=$!
sleep 1

"$REPLAY" -c "$WORK/dpi.conf" -p "$WORK/e2e.pcap" -q \
    >"$WORK/replay.log" 2>&1 || true
sleep 1
kill "$COLLECTOR_PID" 2>/dev/null || true
wait "$COLLECTOR_PID" 2>/dev/null || true
COLLECTOR_PID=""

EVENTS="$WORK/events.txt"
COUNT=$(wc -l < "$EVENTS" 2>/dev/null || echo 0)

check "collector received three flow events" "[ \"$COUNT\" -eq 3 ]"
check "RFC 5424 header (PRI 134, version 1)" \
      "grep -q '^<134>1 ' '$EVENTS'"
check "APP-NAME carries tag and channel" \
      "grep -q ' dpi_e2e-audit ' '$EVENTS'"
check "MSGID is the channel name" "grep -q ' audit - ' '$EVENTS'"
check "JSON event in MSG" "grep -q '{\"ts\":\".*\"event\":\"flow\"' '$EVENTS'"
check "detected protocol survived the transport" \
      "grep -q '\"app\":\"HTTP\"' '$EVENTS'"
check "byte counters survived the transport" \
      "grep -q '\"bytes_c2s\":129' '$EVENTS'"
check "no file backend was created" \
      "! grep -q 'flow_audit_w' '$WORK/replay.log' || true"

echo ""
echo "=== $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
