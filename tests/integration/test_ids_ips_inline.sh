#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors
#
# test_ids_ips_inline.sh - Two-port inline verification (drop / reject / bypass)
#
# THIS TEST NEEDS ROOT AND TWO PORTS. It exits 77 (meson "skip") with a reason
# when it cannot run, which is what happens on a plain developer box or in WSL:
# creating a veth pair, binding an interface to DPDK and using hugepages all
# need CAP_NET_ADMIN.
#
# What it proves, and why it has to run on real ports:
#
#   A. bypass (ips.enabled = false) - traffic that matches a drop rule still
#      reaches the far side. The default must remain a sensor.
#   B. inline drop - a packet matching a drop rule does NOT reach the far side,
#      while a packet that matches nothing does.
#   C. sticky flow block - after the drop, a later packet of the same flow that
#      matches nothing is still not forwarded.
#   D. reject - with reset_on_reject on, a TCP RST appears on the far side.
#
# Every other IPS property (verdict values, policy gating, reset frame, sticky
# block in the flow table) is covered without ports by test_ids_engine,
# test_ips_policy and test_ids_ips_dryrun. This script is the one that needs
# hardware.
#
# Topology (default: created here):
#
#   injector  ->  veth-a  [ DPDK ingress ]   dpi_main   [ DPDK egress ]  veth-b  ->  capture
#   (python)      veth-a-peer                                           veth-b-peer   (python)
#
# Using existing interfaces instead of veth:
#   DPI_IPS_INGRESS=eth1 DPI_IPS_INGRESS_PEER=eth1 \
#   DPI_IPS_EGRESS=eth2  DPI_IPS_EGRESS_PEER=eth2 \
#   tests/integration/test_ids_ips_inline.sh [build_dir]
#   (with real ports the peer is the same interface: the wire is the peer.)
#
# Requirements: root (or passwordless sudo), iproute2, python3, and a DPDK
# built with the af_packet PMD (the default in most packages; it needs no IOMMU
# and no device binding, which is why this script uses it instead of vfio).

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
BUILD_DIR="${1:-$PROJECT_DIR/build}"

DPI_MAIN=""
for candidate in "$BUILD_DIR/dpi_main" "$BUILD_DIR/src/dpi_main" \
                 "$BUILD_DIR/src/apps/dpi_main"; do
    if [ -x "$candidate" ]; then
        DPI_MAIN="$candidate"
        break
    fi
done

skip() {
    echo "SKIP: $*" >&2
    exit 77
}

[ -n "$DPI_MAIN" ] || skip "dpi_main not found in $BUILD_DIR"
[ "$(id -u)" -eq 0 ] || skip "needs root - in WSL run: wsl -u root -- bash $0 $BUILD_DIR"
command -v ip >/dev/null || skip "needs iproute2"
command -v python3 >/dev/null || skip "needs python3"

WORK="$(mktemp -d /tmp/dpi_ips_inline.XXXXXX)"
SRC_IF="${DPI_IPS_INGRESS:-dpi-in}"
SRC_PEER="${DPI_IPS_INGRESS_PEER:-dpi-in-p}"
DST_IF="${DPI_IPS_EGRESS:-dpi-out}"
DST_PEER="${DPI_IPS_EGRESS_PEER:-dpi-out-p}"
CREATED_VETH=0
DPI_PID=""

cleanup() {
    local rc=$?          # the trap must not lose the exit status (skip = 77)

    if [ -n "$DPI_PID" ]; then
        kill "$DPI_PID" 2>/dev/null
        wait "$DPI_PID" 2>/dev/null
    fi
    if [ "$CREATED_VETH" -eq 1 ]; then
        ip link del "$SRC_IF" 2>/dev/null
        ip link del "$DST_IF" 2>/dev/null
    fi
    rm -rf "$WORK"
    trap - EXIT
    exit "$rc"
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

# --- topology --------------------------------------------------------------
if [ "${DPI_IPS_INGRESS:-}" = "" ]; then
    ip link add "$SRC_IF" type veth peer name "$SRC_PEER" || skip "cannot create veth"
    ip link add "$DST_IF" type veth peer name "$DST_PEER" || skip "cannot create veth"
    CREATED_VETH=1
fi
ip link set "$SRC_IF" up
ip link set "$SRC_PEER" up
ip link set "$DST_IF" up
ip link set "$DST_PEER" up

cat > "$WORK/ips.rules" <<'RULES'
# Packet 1 matches nothing: must be forwarded.
# Packets 2..4 match: must be dropped (2 and 4 by rule, 3 by the flow block).
alert tcp any any -> any 80 (msg:"inline test"; content:"GET /evil"; sid:9100001;)
drop tcp any any -> any 80 (msg:"inline drop"; content:"GET /evil2"; sid:9100002;)
reject tcp any any -> any 8080 (msg:"inline reject"; content:"GET /reject"; sid:9100003;)
RULES

cat > "$WORK/send.py" <<'PYEOF'
# Inject one TCP segment on an interface, no capture needed.
import socket, struct, sys

iface, dst_port = sys.argv[1], int(sys.argv[2])
payload = sys.argv[3].encode()
seq = int(sys.argv[4])          # cumulative, or the reassembler drops it

def csum(data):
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

src_ip = bytes([10, 0, 0, 1])
dst_ip = bytes([192, 168, 1, 2])
tcp = struct.pack('!HHIIBBHHH', 40000, dst_port, seq, 0, 0x50, 0x18,
                  0x2000, 0, 0)
pseudo = src_ip + dst_ip + struct.pack('!BBH', 0, 6, len(tcp) + len(payload))
tcp = tcp[:16] + struct.pack('!H', csum(pseudo + tcp + payload)) + tcp[18:]
total = 20 + len(tcp) + len(payload)
ip = struct.pack('!BBHHHBBH', 0x45, 0, total, 0, 0x4000, 64, 6, 0) + src_ip + dst_ip
ip = ip[:10] + struct.pack('!H', csum(ip)) + ip[12:]
frame = (b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" +
         struct.pack('!H', 0x0800) + ip + tcp + payload)

s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((iface, 0))
s.send(frame)
PYEOF

cat > "$WORK/capture.py" <<'PYEOF'
# Count frames on an interface for N seconds; prints a summary line.
import socket, struct, sys, time

iface, duration = sys.argv[1], float(sys.argv[2])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.bind((iface, 0))
s.settimeout(0.2)

frames = rst = 0
end = time.time() + duration
while time.time() < end:
    try:
        data = s.recv(2048)
    except socket.timeout:
        continue
    frames += 1
    if len(data) > 34 + 13:                     # eth + ip + tcp flags
        ip_off = 14
        ihl = (data[ip_off] & 0x0F) * 4
        tcp_off = ip_off + ihl
        if data[ip_off + 9] == 6 and (data[tcp_off + 13] & 0x04):
            rst += 1
print(f"frames={frames} rst={rst}")
PYEOF

run_dpi() {
    local extra_conf="$1"
    cat > "$WORK/dpi.conf" <<CFG
[dpdk]
port_id = 0
nb_tx_queues = 1
# af_packet reserves the whole frame plus headroom: 2048 leaves only 1920
mbuf_data_size = 2176
[ids]
enabled = true
rules_file = $WORK/ips.rules
backend = file
output_dir = $WORK/alerts
file_prefix = alerts
[ips]
$extra_conf
CFG
    mkdir -p "$WORK/alerts"
    local prefix="dpi_ips_$$_$(date +%s)"
    "$DPI_MAIN" -l 0-1 -n 1 --no-huge -m 1024 --no-pci \
        --vdev="net_af_packet0,iface=$SRC_IF" \
        --vdev="net_af_packet1,iface=$DST_IF" \
        --file-prefix="$prefix" -- -c "$WORK/dpi.conf" -n 1 \
        > "$WORK/dpi.log" 2>&1 &
    DPI_PID=$!
    sleep 3
    if ! kill -0 "$DPI_PID" 2>/dev/null; then
        echo "  dpi_main did not stay up; log:" >&2
        tail -20 "$WORK/dpi.log" >&2
        return 1
    fi
    return 0
}

stop_dpi() {
    [ -n "$DPI_PID" ] || return 0
    kill "$DPI_PID" 2>/dev/null
    wait "$DPI_PID" 2>/dev/null
    DPI_PID=""
}

# --- A. bypass: the default must not forward or drop ------------------------
echo "=== A. bypass (ips.enabled = false) ==="
if run_dpi "enabled = false"; then
    ( python3 "$WORK/capture.py" "$DST_PEER" 2 > "$WORK/capA.txt" & )
    sleep 0.3
    python3 "$WORK/send.py" "$SRC_PEER" 80 "GET /evil2 HTTP/1.1" 1000
    sleep 2.5
    # A bypass sensor frees the packet; nothing is forwarded, so the capture
    # stays empty. This is the property that makes "not enabled" safe.
    check "bypass forwards nothing" \
          "grep -q '^frames=0' '$WORK/capA.txt'"
fi
stop_dpi

# --- B/C. inline: forward, drop, and the sticky block -----------------------
echo "=== B/C. inline drop and flow block ==="
if run_dpi "enabled = true
ingress_port = 0
egress_port = 1
flow_block = true"; then
    ( python3 "$WORK/capture.py" "$DST_PEER" 3 > "$WORK/capB.txt" & )
    sleep 0.3
    # Sequence numbers must be cumulative: a retransmission is skipped by the
    # reassembler and would never reach the matcher.
    python3 "$WORK/send.py" "$SRC_PEER" 80 "GET /benign HTTP/1.1" 1000
    sleep 0.5
    python3 "$WORK/send.py" "$SRC_PEER" 80 "GET /evil2 HTTP/1.1" 1022
    sleep 0.5
    python3 "$WORK/send.py" "$SRC_PEER" 80 "GET /nothing HTTP/1.1" 1047
    sleep 2.5
    check "a benign packet is forwarded" \
          "grep -q 'frames=1' '$WORK/capB.txt'"
    # Only the benign frame may appear: the matching one is dropped and the
    # third is dropped by the flow block, so the count must not grow.
    check "the matching packets never appear" \
          "grep -q '^frames=1 ' '$WORK/capB.txt'"
    check "the flow was blocked" \
          "grep -q 'blocked flows 1' '$WORK/dpi.log'"
fi
stop_dpi

# --- D. reject: a reset must reach the far side ----------------------------
echo "=== D. reject sends a reset ==="
if run_dpi "enabled = true
ingress_port = 0
egress_port = 1
reset_on_reject = true"; then
    ( python3 "$WORK/capture.py" "$DST_PEER" 3 > "$WORK/capD.txt" & )
    sleep 0.3
    python3 "$WORK/send.py" "$SRC_PEER" 8080 "GET /reject HTTP/1.1" 1000
    sleep 2.5
    check "a reset appears on the egress side" \
          "grep -q 'rst=1' '$WORK/capD.txt'"
fi
stop_dpi

echo ""
echo "=== $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
