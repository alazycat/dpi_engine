/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_ac.h - Aho-Corasick multi-pattern matcher (L3 DLP engine)
 *
 * Design: docs/FILE_SCAN_L3_DLP_DESIGN.md §8
 *
 * The DLP stage holds up to 1000 operator keywords plus the built-in
 * literal sets (PEM headers, password keys, cloud key prefixes). Scanning
 * them one at a time is O(patterns x bytes): measured at 4 MiB, 1000
 * keywords cost 1.17 s per file, i.e. 3.4 MB/s (tests/perf/test_perf_dlp.c).
 * One automaton over the same patterns is a single pass, independent of
 * the pattern count.
 *
 * Matching is ASCII case-insensitive (bytes are folded to lowercase at
 * build and scan time), which is what the previous per-pattern search
 * did. Patterns are reported as (index, end) pairs where @c end is the
 * offset one past the last matched byte; overlapping occurrences are
 * reported, callers that want "consume the match" semantics track that
 * themselves.
 *
 * The automaton is immutable after build (safe to share, no per-scan
 * allocation) and allocation is bounded by the total pattern length:
 * node, edge and queue arrays are sized exactly, never grown.
 */

#ifndef SCAN_AC_H
#define SCAN_AC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Bytes between on_poll calls (deadline granularity for callers) */
#define SCAN_AC_POLL_STEP       (64 * 1024)

/** Upper bound on pattern bytes in one automaton (build refuses more) */
#define SCAN_AC_MAX_PATTERN_BYTES  (8u * 1024 * 1024)

/** Opaque automaton */
struct scan_ac;

/**
 * Callbacks for one scan.
 *
 * @c on_match is required; returning false stops the scan. @c on_poll is
 * optional and runs every SCAN_AC_POLL_STEP bytes (or fewer, at the end)
 * so a caller can enforce a wall-clock budget; returning false stops the
 * scan too.
 */
struct scan_ac_hooks {
    bool (*on_match)(void *user, uint32_t pattern, size_t end);
    bool (*on_poll)(void *user);
    void *user;
};

/**
 * @brief Build an automaton over @p patterns
 *
 * @param patterns Non-NULL array of NUL-terminated patterns
 * @param count    Pattern count; each pattern must be non-empty
 * @return Automaton (release with scan_ac_pattern_count() to query the
 *         accepted pattern count, indices preserved as given), or NULL
 *         when the input is invalid or allocation fails
 */
struct scan_ac *scan_ac_build(const char *const *patterns, size_t count);

/**
 * @brief Build an automaton with explicit case handling
 *
 * The DLP stage wants ASCII case-insensitive matching (its previous
 * behaviour); IDS rules are case-sensitive unless the rule says
 * `nocase`, so both live in one engine.
 *
 * @param ignore_case Fold A-Z when building and scanning
 */
struct scan_ac *scan_ac_build_ex(const char *const *patterns, size_t count,
                                 bool ignore_case);

/** @brief Release an automaton (NULL is a no-op) */
void scan_ac_free(struct scan_ac *ac);

/** @brief Number of patterns the automaton reports (0 for NULL) */
uint32_t scan_ac_pattern_count(const struct scan_ac *ac);

/**
 * @brief Scan @p buf for all patterns in one pass
 *
 * @param ac     Automaton, may be NULL (returns 0)
 * @param buf    Bytes to scan
 * @param len    Byte count
 * @param hooks  Callbacks (NULL or missing on_match returns 0)
 * @param aborted Out: set to true when a hook stopped the scan early,
 *                cleared otherwise (may be NULL)
 * @return Number of matches reported before any abort
 */
/**
 * @brief Build from binary patterns with explicit lengths
 *
 * Rule anchors are binary (a pattern may start with a NUL byte), so they
 * cannot go through the C-string form.
 */
struct scan_ac *scan_ac_build_bin(const uint8_t *const *patterns,
                                  const size_t *lens, size_t count,
                                  bool ignore_case);

size_t scan_ac_scan(const struct scan_ac *ac, const uint8_t *buf, size_t len,
                    const struct scan_ac_hooks *hooks, bool *aborted);

#ifdef __cplusplus
}
#endif

#endif /* SCAN_AC_H */
