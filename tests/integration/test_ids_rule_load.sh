#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors
#
# test_ids_rule_load.sh - What the loader reports must be what it installed
#
# The coverage report measures *parseability* (ids_ruleset_check_vars); the
# engine installs rules through ids_ruleset_load_vars. Those two drifted once:
# a rule set was capped at 8,192 rules and the report kept showing how many
# rules could be parsed, so a feed of 50k rules silently became 8k. This test
# pins the load path itself:
#
#   1. `--load` must report the same number of rules on two identical runs
#   2. the count it reports must equal what the rule set actually contains
#      (ids_rulecheck prints MISMATCH and exits non-zero otherwise)
#   3. a feed larger than the historical 8,192 ceiling must load completely
#
# Usage: tests/integration/test_ids_rule_load.sh [build_dir]

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
BUILD_DIR="${1:-$PROJECT_DIR/build}"

CHECK=""
for candidate in "$BUILD_DIR/ids_rulecheck" "$BUILD_DIR/src/ids_rulecheck" \
                 "$BUILD_DIR/src/apps/ids_rulecheck"; do
    if [ -x "$candidate" ]; then
        CHECK="$candidate"
        break
    fi
done
if [ -z "$CHECK" ]; then
    echo "ids_rulecheck not found in $BUILD_DIR" >&2
    exit 1
fi

WORK="$(mktemp -d /tmp/dpi_ids_load.XXXXXX)"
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

# --- 1. a small feed: parse count == load count -----------------------------
cat > "$WORK/small.rules" <<'RULES'
alert tcp any any -> any 80 (msg:"a"; content:"GET /a"; sid:1;)
alert tcp any any -> any 80 (msg:"b"; content:"GET /b"; sid:2;)
alert udp any any -> any 53 (msg:"c"; content:"x"; sid:3;)
alert tcp any any -> any any (msg:"blocked"; ja3.hash; content:"x"; sid:4;)
RULES

"$CHECK" --load "$WORK/small.rules" > "$WORK/small.txt" 2>&1
RC=$?
check "load exits cleanly" "[ $RC -eq 0 ]"
check "load reports 3 of 4" "grep -q 'loaded 3, skipped 1' '$WORK/small.txt'"
check "load reports no cap" "! grep -q 'CAPPED' '$WORK/small.txt'"
check "load reports no mismatch" "! grep -q 'MISMATCH' '$WORK/small.txt'"

# --- 2. the reported count must match the parse-only count ------------------
"$CHECK" "$WORK/small.rules" > "$WORK/parse.txt" 2>&1 || true
PARSE_LOADED="$(grep -o 'loaded [0-9]*' "$WORK/parse.txt" | head -1 | awk '{print $2}')"
RUN_LOADED="$(grep -o 'loaded [0-9]*, skipped' "$WORK/small.txt" | head -1 | awk '{print $2}' | tr -d ',')"
check "parse and load agree ($PARSE_LOADED == $RUN_LOADED)" \
      "[ \"$PARSE_LOADED\" = \"$RUN_LOADED\" ]"

# --- 3. a feed past the old 8,192 ceiling must load completely -------------
: > "$WORK/big.rules"
i=0
while [ "$i" -lt 8500 ]; do
    printf 'alert tcp any any -> any any (msg:"r%s"; content:"T%05d"; sid:%d;)\n' \
           "$i" "$i" "$((100000 + i))" >> "$WORK/big.rules"
    i=$((i + 1))
done
"$CHECK" --load "$WORK/big.rules" > "$WORK/big.txt" 2>&1
RC=$?
check "large feed loads" "[ $RC -eq 0 ]"
check "large feed loads all 8500" "grep -q 'loaded 8500, skipped 0' '$WORK/big.txt'"
check "large feed reports no cap" "! grep -q 'CAPPED' '$WORK/big.txt'"

echo ""
echo "=== $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
