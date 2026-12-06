#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors
#
# test_ids_rules.sh - End-to-end check of the Snort/Suricata rule engine
#
# Runs the offline replay with a small rule file and asserts that the rules
# that must fire do fire (one alert per flow), the ones that must not stay
# silent, unsupported rules are counted as skipped, and the alert JSON
# carries the fields a collector joins on.
#
# Usage: tests/integration/test_ids_rules.sh [build_dir]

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

WORK="$(mktemp -d /tmp/dpi_ids_test.XXXXXX)"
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

echo "=== Snort/Suricata rules (pcap replay) ==="

python3 "$PROJECT_DIR/tests/perf/gen_pcap.py" 3 "$WORK/e2e.pcap" >/dev/null
mkdir -p "$WORK/alerts"

cat > "$WORK/ids.rules" <<'RULES'
# Fires: the generated capture carries "GET /index.html"
alert tcp any any -> any 80 (msg:"ET TEST HTTP GET index"; content:"GET /index"; sid:9000001; rev:1; classtype:not-suspicious;)
# Must stay silent
alert tcp any any -> any 80 (msg:"must not fire"; content:"POST /admin"; sid:9000002; rev:1;)
# Must stay silent: the header port does not match
alert tcp any any -> any 8080 (msg:"wrong port"; content:"GET /index"; sid:9000004; rev:1;)
# Must be skipped and counted: we keep bodies decoded, not the raw bytes
alert http any any -> any any (msg:"raw body"; http_raw_body; content:"evil"; sid:9000003;)
RULES

cat > "$WORK/dpi.conf" <<CFG
[ids]
enabled = true
rules_file = $WORK/ids.rules
backend = file
output_dir = $WORK/alerts
file_prefix = ids_alerts
rotate_mb = 0
CFG

"$REPLAY" -c "$WORK/dpi.conf" -p "$WORK/e2e.pcap" --log-level info \
    >"$WORK/replay.log" 2>&1 || true

ALERTS=$(cat "$WORK"/alerts/*.jsonl 2>/dev/null || true)
COUNT=$(printf '%s' "$ALERTS" | grep -c '"event":"ids_alert"' || true)

check "rule load statistics reported" \
      "grep -q '3 loaded, 1 skipped' '$WORK/replay.log'"
check "one alert per matching flow (3)" "[ \"$COUNT\" -eq 3 ]"
check "fired rule is the expected sid" "printf '%s' \"\$ALERTS\" | grep -q '\"sid\":9000001'"
check "non-matching content stayed silent" \
      "! printf '%s' \"\$ALERTS\" | grep -q '\"sid\":9000002'"
check "wrong-port rule stayed silent" \
      "! printf '%s' \"\$ALERTS\" | grep -q '\"sid\":9000004'"
check "alert carries flow identity" "printf '%s' \"\$ALERTS\" | grep -q '\"flow_id\":'"
check "alert carries direction and app" \
      "printf '%s' \"\$ALERTS\" | grep -q '\"dir\":\"c2s\".*\"app\":\"HTTP\"'"

# The alert is a JSON document a collector parses: every line must load, and
# the envelope fields must be there (the http block is optional by design).
check "every alert line is valid JSON" \
      "printf '%s' \"\$ALERTS\" | python3 -c '
import json,sys
n=0
for line in sys.stdin:
    line=line.strip()
    if not line:
        continue
    doc=json.loads(line)
    assert doc.get(\"event\")==\"ids_alert\", doc
    assert isinstance(doc.get(\"sid\"), int), doc
    assert \"pkt_size\" in doc and \"stream_offset\" in doc, doc
    n+=1
sys.exit(0 if n else 1)'"
check "replay summary counts alerts" \
      "grep -q 'ids: 3 alert(s) from 3 rule(s)' '$WORK/replay.log'"

echo ""
echo "=== $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
