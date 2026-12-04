#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors
#
# run_perf_baseline.sh - Offline throughput baseline for the DPI pipeline
#
# Replays a deterministic, generated capture through pcap_replay (the same
# per-packet function the RX workers use), takes the median of several
# runs and compares it against a floor from tests/perf/baseline.json.
#
# What this measures: single-core, offline, page-cached throughput of
# "mbuf -> flow table -> nDPI -> metadata" for HTTP + DNS traffic. It is a
# regression tripwire, not a line-rate claim: no NIC, no RSS, no DPDK
# driver, no packet loss modelling.
#
# Usage: tests/perf/run_perf_baseline.sh [build_dir] [options]
#   --flows N       flows in the capture (default: baseline.json "flows")
#   --runs N        measured runs, median wins (default: 3)
#   --min-pps N     override the floor (0 = no gate)
#   --json PATH     also write a machine-readable summary
#   --keep          keep the generated capture
#
# Exit codes: 0 pass, 1 below the floor or replay failure, 2 setup problem.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
BASELINE_JSON="$SCRIPT_DIR/baseline.json"

BUILD_DIR="${1:-$PROJECT_DIR/build}"
shift || true

FLOWS=20000
RUNS=3
MIN_PPS=""          # empty = take it from baseline.json
JSON_OUT=""
KEEP=0

while [ $# -gt 0 ]; do
    case "$1" in
    --flows) FLOWS="$2"; shift 2 ;;
    --runs) RUNS="$2"; shift 2 ;;
    --min-pps) MIN_PPS="$2"; shift 2 ;;
    --json) JSON_OUT="$2"; shift 2 ;;
    --keep) KEEP=1; shift ;;
    -h|--help)
        sed -n '3,20p' "$0" | sed 's/^# \{0,1\}//'
        exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

fail_setup() { echo -e "${RED}[perf] $1${NC}" >&2; exit 2; }

# ---------------------------------------------------------------- prerequisites

for candidate in "$BUILD_DIR/pcap_replay" "$BUILD_DIR/src/pcap_replay" \
                 "$BUILD_DIR/src/apps/pcap_replay"; do
    if [ -x "$candidate" ]; then
        REPLAY_BIN="$candidate"
        break
    fi
done
[ -n "${REPLAY_BIN:-}" ] || fail_setup "pcap_replay not found in $BUILD_DIR (build first)"
command -v python3 >/dev/null 2>&1 || fail_setup "python3 is required"

# Pull defaults out of baseline.json without requiring jq
json_number() {
    sed -n "s/.*\"$1\"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p" \
        "$BASELINE_JSON" 2>/dev/null | head -1
}

if [ -z "$MIN_PPS" ]; then
    MIN_PPS="$(json_number min_pps)"
    MIN_PPS="${MIN_PPS:-0}"
fi
if [ "$FLOWS" = "20000" ]; then
    configured="$(json_number flows)"
    [ -n "$configured" ] && FLOWS="$configured"
fi

WORK_DIR="$(mktemp -d /tmp/dpi_perf_baseline.XXXXXX)"
CAPTURE="$WORK_DIR/mix.pcap"
cleanup() {
    if [ "$KEEP" -eq 0 ]; then
        rm -rf "$WORK_DIR"
    else
        echo "[perf] capture kept at $CAPTURE"
    fi
}
trap cleanup EXIT

# ---------------------------------------------------------------- generate

if ! python3 "$SCRIPT_DIR/gen_pcap.py" "$FLOWS" "$CAPTURE" >/dev/null; then
    fail_setup "capture generation failed"
fi
EXPECTED_PACKETS=$((FLOWS * 3))

# ---------------------------------------------------------------- replay

run_once() {
    "$REPLAY_BIN" --pcap "$CAPTURE" --no-metadata -q 2>/dev/null
}

parse_field() {   # parse_field <line> <name>
    sed -n "s/.*[[:space:]]$2=\([0-9][0-9]*\).*/\1/p" <<<"$1"
}

# Warm-up: first run pays page-cache population and EAL setup
if ! warm="$(run_once)"; then
    fail_setup "replay failed (warm-up)"
fi
WARM_PACKETS="$(parse_field "$(grep 'packets=' <<<"$warm")" packets)"
if [ "${WARM_PACKETS:-0}" != "$EXPECTED_PACKETS" ]; then
    echo "$warm" >&2
    fail_setup "warm-up replayed ${WARM_PACKETS:-?} of $EXPECTED_PACKETS packets"
fi
if ! grep -q 'HTTP=' <<<"$warm"; then
    echo "$warm" >&2
    fail_setup "warm-up detected no HTTP flows: the pipeline is not doing work"
fi

PPS_LIST=()
for ((i = 0; i < RUNS; i++)); do
    out="$(run_once)" || fail_setup "replay failed (run $((i + 1)))"
    line="$(grep 'packets=' <<<"$out")"
    pps="$(parse_field "$line" pps)"
    packets="$(parse_field "$line" packets)"
    if [ "${packets:-0}" != "$EXPECTED_PACKETS" ] || [ -z "$pps" ]; then
        echo "$out" >&2
        fail_setup "run $((i + 1)) replayed ${packets:-?} packets"
    fi
    PPS_LIST+=("$pps")
done

# Median without sorting the array in place (bash has no sort built in)
MEDIAN="$(printf '%s\n' "${PPS_LIST[@]}" | sort -n |
    awk '{v[NR]=$1} END {print (NR % 2) ? v[(NR+1)/2] : int((v[NR/2]+v[NR/2+1])/2)}')"

# ---------------------------------------------------------------- report

echo "[perf] capture:    $FLOWS flows, $EXPECTED_PACKETS packets"
echo "[perf] runs (pps): ${PPS_LIST[*]}"
echo "[perf] median pps: $MEDIAN"

STATUS="pass"
if [ "${MIN_PPS:-0}" -gt 0 ]; then
    if [ "$MEDIAN" -ge "$MIN_PPS" ]; then
        echo -e "[perf] floor $MIN_PPS pps: ${GREEN}pass${NC}"
    else
        echo -e "[perf] floor $MIN_PPS pps: ${RED}FAIL${NC}"
        STATUS="fail"
    fi
else
    echo -e "[perf] no floor configured (${YELLOW}informational${NC})"
fi

if [ -n "$JSON_OUT" ]; then
    mkdir -p "$(dirname "$JSON_OUT")" 2>/dev/null || true
    {
        printf '{\n'
        printf '  "flows": %s,\n' "$FLOWS"
        printf '  "packets": %s,\n' "$EXPECTED_PACKETS"
        printf '  "runs_pps": [%s],\n' "$(IFS=,; echo "${PPS_LIST[*]}")"
        printf '  "median_pps": %s,\n' "$MEDIAN"
        printf '  "min_pps": %s,\n' "${MIN_PPS:-0}"
        printf '  "status": "%s"\n' "$STATUS"
        printf '}\n'
    } > "$JSON_OUT"
    echo "[perf] wrote $JSON_OUT"
fi

[ "$STATUS" = "pass" ] || exit 1
exit 0
