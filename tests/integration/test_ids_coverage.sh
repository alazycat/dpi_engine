#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors
#
# test_ids_coverage.sh - Ruleset coverage report (ids_rulecheck)
#
# The report is what decides the order of IDS work, so its numbers and
# reasons are pinned here: a fixture ruleset with one rule per blocker
# (variable, app-layer protocol, pcre, byte_test, threshold, plain content)
# must produce the expected loaded/skipped counts and name every blocker.
#
# Usage: tests/integration/test_ids_coverage.sh [build_dir]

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

WORK="$(mktemp -d /tmp/dpi_ids_coverage.XXXXXX)"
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

cat > "$WORK/ids.rules" <<'RULES'
# One rule per blocker, plus three that must load
alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:"vars"; content:"x"; sid:1;)
alert http any any -> any any (msg:"app proto"; content:"x"; http_uri; sid:2;)
alert tls any any -> any any (msg:"ja3"; content:"x"; ja3.hash; sid:3;)
alert tcp any any -> any any (msg:"pcre"; pcre:"/a[0-9]+/"; sid:4;)
alert tcp any any -> any any (msg:"byte_test"; content:"A"; byte_test:1,=,0,0; sid:5;)
alert tcp any any -> any any (msg:"threshold"; content:"A"; threshold:type both,track by_src,count 5,seconds 60; sid:6;)
alert tcp any any -> any 80 (msg:"plain"; content:"GET /admin"; nocase; sid:7; rev:1;)
alert udp any any -> any 53 (msg:"dns port"; content:"evil"; sid:8;)
alert ip any any -> any any (msg:"dsize"; dsize:>100; sid:9;)
RULES

OUT="$WORK/report.txt"
"$CHECK" -v "$WORK/ids.rules" > "$OUT" 2>&1 || true

check "report runs" "grep -q 'IDS ruleset coverage' '$OUT'"
check "counts loaded and skipped" "grep -q 'loaded 3 / 9 rules' '$OUT'"
check "names variables as the blocker" "grep -q 'skipped by variable' '$OUT'"
check "names app-layer protocols as the blocker" \
      "grep -q 'skipped by app-proto *2' '$OUT'"
check "names pcre as the blocker" "grep -q 'skipped by pcre *1' '$OUT'"
check "names byte_test as the blocker" "grep -q 'skipped by byte_test *1' '$OUT'"
check "names threshold as the blocker" "grep -q 'skipped by threshold *1' '$OUT'"
check "-v shows the offending lines" "grep -q '\\[variable.*HOME_NET' '$OUT'"

# Multiple files: a total section appears
"$CHECK" "$WORK/ids.rules" "$WORK/ids.rules" > "$WORK/two.txt" 2>&1 || true
check "totals section for several files" "grep -q 'Total (2 file(s))' '$WORK/two.txt'"

# Variables: the same ruleset loads more once $HOME_NET is defined
cat > "$WORK/vars.conf" <<'VARS'
var HOME_NET [10.0.0.0/8]
ipvar EXTERNAL_NET !$HOME_NET
portvar HTTP_PORTS [80,8080]
VARS
"$CHECK" --vars "$WORK/vars.conf" "$WORK/ids.rules" > "$WORK/withvars.txt" 2>&1 \
    || true
check "vars are reported" "grep -q 'vars: 3 definition(s)' '$WORK/withvars.txt'"
check "vars remove the variable blocker" \
      "! grep -q 'skipped by variable' '$WORK/withvars.txt'"
check "more rules load with vars" \
      "grep -q 'loaded 4 / 9 rules' '$WORK/withvars.txt'"

# Unreadable input: non-zero exit (a report needs at least one file)
set +e
"$CHECK" "$WORK/does-not-exist.rules" > /dev/null 2>&1
RC=$?
"$CHECK" > /dev/null 2>&1
RC_NOARG=$?
set -e
check "unreadable file exits non-zero" "[ \"$RC\" -ne 0 ]"
check "no arguments exits non-zero" "[ \"$RC_NOARG\" -ne 0 ]"

echo ""
echo "=== $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
