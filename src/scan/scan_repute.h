/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_repute.h - Local Hash Reputation Lists (L0)
 *
 * Loads plain-text TI lists: one "<hex> <label>" pair per line, '#'
 * comments, blank lines ignored. MD5 and SHA256 lists are held in
 * separate hash tables keyed by the lowercase hex string.
 */

#ifndef SCAN_REPUTE_H
#define SCAN_REPUTE_H

#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Check Results
 * ============================================================================ */

typedef enum scan_ti_hit {
    SCAN_TI_NONE = 0,          /**< No list hit */
    SCAN_TI_BLACK,             /**< Blacklist hit (malicious) */
    SCAN_TI_WHITE,             /**< Whitelist hit (benign) */
} scan_ti_hit_t;

struct scan_repute_stats {
    uint32_t black_md5;        /**< Blacklist MD5 table entries */
    uint32_t black_sha256;     /**< Blacklist SHA256 table entries */
    uint32_t white_md5;        /**< Whitelist MD5 table entries */
    uint32_t white_sha256;     /**< Whitelist SHA256 table entries */
};

/* ============================================================================
 * Interface
 * ============================================================================ */

/**
 * @brief Load TI lists (NULL path = that list stays absent)
 *
 * Per the design's failure policy, a list that cannot be loaded disables
 * only the reputation lookup (warn), not the whole pipeline: this call
 * succeeds unless memory allocation fails.
 *
 * @param blacklist_path Blacklist file (may be NULL)
 * @param whitelist_path Whitelist file (may be NULL)
 * @param max_entries Per-table load cap; excess lines are skipped
 * @return DPI_SUCCESS or negative dpi_errno
 */
int scan_repute_init(const char *blacklist_path, const char *whitelist_path,
                     uint32_t max_entries);

/**
 * @brief Free both tables
 */
void scan_repute_cleanup(void);

/**
 * @brief Re-load both lists (SIGHUP hot reload)
 * @return DPI_SUCCESS or negative dpi_errno
 */
int scan_repute_reload(void);

/**
 * @brief Look up the file digests in the TI lists
 *
 * Blacklist wins over whitelist; md5 and sha256 are both consulted.
 * The label pointer stays valid until the next reload/cleanup.
 *
 * @param md5_hex Lowercase MD5 hex ("" to skip)
 * @param sha256_hex Lowercase SHA256 hex ("" to skip)
 * @param label_out Receives the matching list label (may be NULL)
 * @return SCAN_TI_NONE / SCAN_TI_BLACK / SCAN_TI_WHITE
 */
scan_ti_hit_t scan_repute_check(const char *md5_hex, const char *sha256_hex,
                                const char **label_out);

/**
 * @brief Query loaded entry counts
 */
void scan_repute_get_stats(struct scan_repute_stats *out);

#ifdef __cplusplus
}
#endif

#endif /* SCAN_REPUTE_H */
