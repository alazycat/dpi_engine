/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ids_pcre.h - PCRE2 Wrapper for the IDS `pcre` Option
 *
 * Design: docs/IDS_RULES.md §15
 *
 * Suricata's `pcre` option carries a full regular expression, which the
 * hand-written matchers cannot cover. PCRE2 is used as an *optional*
 * dependency: when it is not available at build time every function here is
 * a no-op, ids_pcre_available() returns false, and the rule loader keeps
 * rejecting `pcre` rules (counted in the coverage report) instead of
 * silently never matching them.
 *
 * Two lifetimes:
 *   - a compiled pattern (immutable, shared by all workers),
 *   - a match scratch (per worker, because PCRE2 match data cannot be
 *     shared between threads). Both are explicit so the rule set stays
 *     allocation-free on the match path.
 */

#ifndef IDS_PCRE_H
#define IDS_PCRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* pcre2_compile() flags we support from a rule's trailing letters */
#define IDS_PCRE_CASELESS   0x0001u
#define IDS_PCRE_DOTALL     0x0002u
#define IDS_PCRE_MULTILINE  0x0004u
#define IDS_PCRE_EXTENDED   0x0008u
#define IDS_PCRE_UNGREEDY   0x0010u

/** @brief True when the engine was built with PCRE2 support */
bool ids_pcre_available(void);

/**
 * @brief Compile a pattern
 *
 * @param pattern Pattern bytes (no delimiters)
 * @param len Pattern length
 * @param flags IDS_PCRE_* set
 * @param erroffset Optional: offset of a compile error
 * @return Compiled handle (release with ids_pcre_free), or NULL
 */
void *ids_pcre_compile(const char *pattern, size_t len, uint32_t flags,
                       size_t *erroffset);

/** @brief Release a compiled pattern (NULL is a no-op) */
void ids_pcre_free(void *handle);

/**
 * @brief Allocate per-worker match scratch
 *
 * @return Scratch handle (release with ids_pcre_scratch_free), or NULL
 */
void *ids_pcre_scratch_new(void);

/** @brief Release match scratch (NULL is a no-op) */
void ids_pcre_scratch_free(void *scratch);

/**
 * @brief Match @p handle against a buffer
 *
 * @param scratch Per-worker scratch; when NULL a temporary one is created
 *        (slower, only for callers without worker context)
 * @return true when the pattern matches anywhere in the buffer
 */
bool ids_pcre_match(const void *handle, const uint8_t *buf, size_t len,
                    void *scratch);

#ifdef __cplusplus
}
#endif

#endif /* IDS_PCRE_H */
