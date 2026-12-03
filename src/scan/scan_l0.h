/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_l0.h - L0 Lightweight Detection Stage
 *
 * Three checks over the restored file (design §4.3):
 *   1. Magic cross-check: identified type vs declared content type and
 *      vs the filename extension (mismatch detection)
 *   2. Entropy analysis: sampled Shannon entropy with high/low thresholds
 *   3. Hash reputation: local TI blacklist/whitelist lookup
 *
 * Aggregation: blacklist hit -> MALICIOUS; whitelist hit suppresses
 * SUSPICIOUS (reasons are still recorded for audit); otherwise any
 * reason -> SUSPICIOUS, none -> CLEAN.
 */

#ifndef SCAN_L0_H
#define SCAN_L0_H

#include "scan.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Configuration
 * ============================================================================ */

struct scan_l0_config {
    double entropy_high;     /**< 0..8; above this (non-compressed types)
                                  -> high_entropy (default 7.5) */
    uint32_t magic_sample_kb; /**< Head bytes for magic (default 64) */
    uint32_t entropy_sample_mb; /**< Per-segment sampling cap (default 1);
                                     files up to 3x this are read whole */
    uint32_t scan_timeout_ms; /**< Per-file wall-time budget; the scan
                                  aborts with -DPI_ETIMEOUT once exceeded,
                                  keeping whatever results are already
                                  filled (0 = unlimited, default 0) */
};

/* ============================================================================
 * Interface
 * ============================================================================ */

/**
 * @brief Configure the L0 stage (call once before scanning)
 */
void scan_l0_set_config(const struct scan_l0_config *cfg);

/**
 * @brief Run the L0 checks on one file
 *
 * Opens the file itself (O_RDONLY|O_NOFOLLOW, defense in depth against
 * symlinked paths). On open failure returns a negative dpi_errno and the
 * caller emits a scan_error event; the result is left untouched.
 *
 * When the configured wall-time budget (scan_timeout_ms) runs out
 * mid-scan, returns -DPI_ETIMEOUT and the caller emits a scan_timeout
 * event; results filled so far (e.g. the identified magic type) stay
 * valid in the result for the event.
 *
 * @param ctx File context (path/md5/sha256/declared_type filled in)
 * @param result Result to fill (verdict/reasons/magic/entropy)
 * @return DPI_SUCCESS or negative dpi_errno
 */
int scan_l0_run(const struct scan_file_ctx *ctx, struct scan_file_result *result);

#ifdef __cplusplus
}
#endif

#endif /* SCAN_L0_H */
