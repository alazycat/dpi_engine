/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_dlp.h - L3 Sensitive Data Detection Stage
 *
 * Design: docs/FILE_SCAN_L3_DLP_DESIGN.md
 *
 * Text-side PII / credential detection over the file content that L0-L2
 * already established as a real file (archive members included, because
 * children run through the whole stage chain).
 *
 * Every rule that can be validated is validated (ID card checksum, Luhn
 * for card numbers, phone prefix and boundaries, calendar-valid dates),
 * because a DLP stage that cries wolf gets switched off. Each rule
 * contributes at most one reason; the total count lands in
 * result->dlp_hits, and matched values are never written to the event.
 */

#ifndef SCAN_DLP_H
#define SCAN_DLP_H

#include <stdbool.h>
#include <stdint.h>

#include "scan.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Configuration
 * ============================================================================ */

#define SCAN_DLP_RULESET_LEN    128
#define SCAN_DLP_KEYWORD_MAX    1000
#define SCAN_DLP_KEYWORD_LEN    64
#define SCAN_DLP_HITS_DEFAULT   64
#define SCAN_DLP_BYTES_DEFAULT  (4u * 1024 * 1024)

struct scan_dlp_config {
    const char *rules;          /**< Comma list; NULL/"" = all built-ins */
    const char *keywords_path;  /**< One keyword per line (optional) */
    uint32_t max_bytes;         /**< Per-file read cap (default 4MB) */
    uint32_t max_hits;          /**< Stop counting after this many (64) */
    bool flag_suspicious;       /**< Hits raise SUSPICIOUS (default true) */
    uint32_t scan_timeout_ms;   /**< Per-file wall-time budget (0 = none) */
};

/* ============================================================================
 * Statistics
 * ============================================================================ */

#define SCAN_DLP_RULE_COUNT     10

struct scan_dlp_stats {
    uint64_t files_scanned;
    uint64_t files_with_hits;
    uint64_t hits_total;
    uint64_t rule_hits[SCAN_DLP_RULE_COUNT];
    uint64_t bytes_scanned;
    uint64_t binary_skipped;
    uint64_t truncated;
    uint64_t timeouts;
    uint64_t errors;
    uint32_t rules_enabled;
    uint32_t keywords_loaded;
};

/* ============================================================================
 * Interface
 * ============================================================================ */

/**
 * @brief Configure the stage (call once before registering it)
 *
 * Loads the optional keyword list; unknown rule ids are ignored with a
 * warning. A missing keyword file is not an error (the keyword rule is
 * simply not enabled).
 *
 * @return DPI_SUCCESS or negative dpi_errno
 */
int scan_dlp_init(const struct scan_dlp_config *cfg);

/** @brief Release the keyword list */
void scan_dlp_cleanup(void);

/**
 * @brief Stage entry point (registered as "l3")
 *
 * Skips binary content by magic category and by a printable-ratio check,
 * then runs the enabled rules over the first scan_dlp.max_bytes bytes.
 *
 * @return DPI_SUCCESS (a scan failure never invalidates the earlier
 *         stages' verdict); -DPI_EINVAL for NULL arguments
 */
int scan_dlp_run(const struct scan_file_ctx *ctx,
                 struct scan_file_result *result);

/** @brief Snapshot the counters */
void scan_dlp_get_stats(struct scan_dlp_stats *out);

#ifdef __cplusplus
}
#endif

#endif /* SCAN_DLP_H */
