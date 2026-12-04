#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0
# Copyright (C) 2026 DPI Engine Authors
#
# run_fuzz.sh - Build and run a standalone fuzz target
#
# The reference environment has gcc only, so the harness is a
# fork-per-batch mutation driver (see docs/FUZZING.md). Sanitizers are
# always on here: a fuzz run without them mostly finds nothing.
#
# Usage:
#   scripts/run_fuzz.sh                      # 20000 inputs, scan_unpack
#   scripts/run_fuzz.sh 100000               # input count
#   TARGET=fuzz_scan_unpack scripts/run_fuzz.sh 5000 -s 1234
#   scripts/run_fuzz.sh 0 -V                 # seed self-check only
#
# Environment:
#   BUILD_DIR   build directory        (default: build-fuzz)
#   TARGET      target name, or "all"  (default: fuzz_scan_unpack)
#   CORPUS      seed corpus directory  (default: built-in seeds)
#   CRASH_DIR   findings directory     (default: ./fuzz-findings)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

BUILD_DIR="${BUILD_DIR:-$PROJECT_DIR/build-fuzz}"
TARGET="${TARGET:-fuzz_scan_unpack}"
CORPUS="${CORPUS:-}"
CRASH_DIR="${CRASH_DIR:-$PROJECT_DIR/fuzz-findings}"
ITERATIONS="${1:-20000}"
shift || true

mkdir -p "$CRASH_DIR"

if [ ! -f "$BUILD_DIR/build.ninja" ]; then
    echo "[fuzz] configuring $BUILD_DIR (sanitizers on)"
    meson setup "$BUILD_DIR" "$PROJECT_DIR" \
        -Denable_fuzz=true \
        -Denable_tests=false \
        -Db_sanitize=address,undefined \
        -Dbuildtype=debugoptimized
fi

if [ "$TARGET" = "all" ]; then
    for t in fuzz_scan_unpack fuzz_http_parser fuzz_scan_l0 fuzz_scan_dlp fuzz_meta fuzz_file_magic; do
        echo "=== $t ==="
        TARGET="$t" BUILD_DIR="$BUILD_DIR" CRASH_DIR="$CRASH_DIR"             "$0" "$ITERATIONS" "$@"
    done
    exit $?
fi

ninja -C "$BUILD_DIR" "tests/fuzz/$TARGET"

BIN="$BUILD_DIR/tests/fuzz/$TARGET"
if [ ! -x "$BIN" ]; then
    echo "[fuzz] target binary missing: $BIN" >&2
    exit 1
fi

ARGS=(-o "$CRASH_DIR")
if [ -n "$CORPUS" ]; then
    ARGS+=(-c "$CORPUS")
fi

echo "[fuzz] $TARGET: $ITERATIONS inputs, findings -> $CRASH_DIR"
set +e
"$BIN" -n "$ITERATIONS" "${ARGS[@]}" "$@"
RC=$?
set -e

if [ "$RC" -ne 0 ]; then
    echo "[fuzz] findings recorded in $CRASH_DIR:" >&2
    ls -1 "$CRASH_DIR" >&2
fi

exit "$RC"
