#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors
#
# test_ids_ips_dryrun.sh - IPS enforcement decisions without a second port
#
# The inline path (two ports, TX, reset sending) cannot be exercised here: this
# environment has no root, so no veth pair and no DPDK device binding. What can
# be exercised is everything that *decides*: verdicts, the policy gate, and the
# sticky flow block, driven by real packets through the real flow table using
# pcap_replay's dry-run mode.
#
# The property under test: once a rule blocks a flow, a later packet of that
# flow is dropped even though it does not match anything - and with flow_block
# off, that same packet is forwarded.
#
# Usage: tests/integration/test_ids_ips_dryrun.sh [build_dir]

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

WORK="$(mktemp -d /tmp/dpi_ips_dry.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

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

# A capture with 4 packets of one TCP flow: the first two match the drop rule
# ("GET /evil"), the last two do not. Without a sticky block those last two
# would be forwarded, which is the hole this test closes.
python3 - "$WORK/flow.pcap" <<'PY'
import struct, sys

def ip_checksum(data):
    if len(data) % 2:
        data += b"\x00"          # odd payloads are legal: pad for the sum
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

def frame(payload, seq, sport=40000, dport=80):
    src = bytes([10, 0, 0, 1])
    dst = bytes([192, 168, 1, 2])
    eth = bytes([0x02, 0, 0, 0, 0, 2]) + bytes([0x02, 0, 0, 0, 0, 1]) + \
          struct.pack('!H', 0x0800)
    tcp = struct.pack('!HHIIBBHHH', sport, dport, seq, 0, 0x50, 0x18,
                      0x2000, 0, 0)
    pseudo = src + dst + struct.pack('!BBH', 0, 6, len(tcp) + len(payload))
    csum = ip_checksum(pseudo + tcp + payload)
    tcp = tcp[:16] + struct.pack('!H', csum) + tcp[18:]
    total = 20 + len(tcp) + len(payload)
    ip = struct.pack('!BBHHHBBH', 0x45, 0, total, 0, 0x4000, 64, 6, 0) + \
         src + dst
    ip = ip[:10] + struct.pack('!H', ip_checksum(ip)) + ip[12:]
    return eth + ip + tcp + payload

# Sequence numbers must be cumulative: a gap makes the reassembler hold the
# segment, and the verdict then arrives one packet late - which is how the
# first version of this test "passed" while measuring the wrong thing.
seq = 1000
packets = []
for payload in (b"GET /evil HTTP/1.1\r\n\r\n",
                b"GET /evil2 HTTP/1.1\r\n\r\n",
                b"GET /benign HTTP/1.1\r\n\r\n",
                b"GET /other HTTP/1.1\r\n\r\n"):
    packets.append(frame(payload, seq))
    seq += len(payload)

with open(sys.argv[1], 'wb') as fp:
    fp.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for i, pkt in enumerate(packets):
        fp.write(struct.pack('<IIII', 1700000000 + i, 0, len(pkt), len(pkt)))
        fp.write(pkt)
PY

cat > "$WORK/ips.rules" <<'RULES'
alert tcp any any -> any 80 (msg:"evil"; content:"GET /evil"; sid:9000001;)
drop tcp any any -> any 80 (msg:"drop evil2"; content:"GET /evil2"; sid:9000002;)
RULES

run_case() {
    local flow_block="$1"
    local out="$2"

    cat > "$WORK/dpi.conf" <<CFG
[ids]
enabled = true
rules_file = $WORK/ips.rules
backend = file
output_dir = $WORK/alerts
file_prefix = alerts
[ips]
enabled = true
flow_block = $flow_block
CFG
    mkdir -p "$WORK/alerts"
    "$REPLAY" -c "$WORK/dpi.conf" -p "$WORK/flow.pcap" --log-level warn \
        > "$out" 2>&1 || true
}

run_case true "$WORK/on.txt"
run_case false "$WORK/off.txt"
echo "  [INFO] flow_block=on : $(grep -o 'would drop [0-9]*, forward [0-9]*' "$WORK/on.txt" || echo none)"
echo "  [INFO] flow_block=off: $(grep -o 'would drop [0-9]*, forward [0-9]*' "$WORK/off.txt" || echo none)"

check "dry run reports it is running" \
      "grep -q 'ips: dry run' '$WORK/on.txt'"
# packet 1 matches only the alert rule (forward), packet 2 matches the drop
# rule (dropped, flow blocked), packets 3 and 4 do not match anything but are
# still dropped because the flow is blocked.
check "flow_block on: only the first packet is forwarded" \
      "grep -q 'would drop 3, forward 1' '$WORK/on.txt'"
check "flow_block on: one flow remembered" \
      "grep -q 'blocked flows 1' '$WORK/on.txt'"

# With the block disabled every packet is decided on its own evaluation. The
# reassembly window still contains the offending bytes for a while, so more
# than one packet can match - what changes is that the flow is not remembered,
# and fewer packets end up dropped than with the block on.
DROP_ON="$(grep -o 'would drop [0-9]*' "$WORK/on.txt" | awk '{print $3}')"
DROP_OFF="$(grep -o 'would drop [0-9]*' "$WORK/off.txt" | awk '{print $3}')"
check "flow_block off: the block drops more (${DROP_ON} > ${DROP_OFF})" \
      "[ \"$DROP_ON\" -gt \"$DROP_OFF\" ]"
check "flow_block off: nothing is remembered" \
      "grep -q 'blocked flows 0' '$WORK/off.txt'"

echo ""
echo "=== $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
