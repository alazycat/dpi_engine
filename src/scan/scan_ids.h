/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_ids.h - IDS Rules over Restored Files (scan stage)
 *
 * Design: docs/IDS_RULES.md §5
 *
 * The data-plane stage matches rules against individual packet payloads, so
 * a content pattern split across TCP segments is not found. The restored
 * file is the fully reassembled content of the transfer, so running the
 * same rule set over it is exact - and it is where the file-oriented rules
 * (droppers, leaked documents, exfil markers) actually belong.
 *
 * The stage reuses src/rules/ids_rule (parser + matcher) and only supplies
 * the context: file bytes as payload, and the flow 5-tuple / direction from
 * the restore event so rule headers are evaluated for real. Rules without
 * flow context (older restore events) are still matched, but address and
 * port constraints are not applied - that is reported by the rule loader as
 * usual, not silently guessed.
 */

#ifndef SCAN_IDS_H
#define SCAN_IDS_H

#include <stdbool.h>
#include <stdint.h>

#include "scan.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Default cap on bytes read per file (mirrors the DLP stage) */
#define SCAN_IDS_BYTES_DEFAULT  (4u * 1024 * 1024)

struct scan_ids_config {
    const char *rules_file;     /**< NULL/"" = stage not registered */
    const char *vars_file;      /**< var/ipvar/portvar definitions (optional) */
    uint32_t max_bytes;         /**< Per-file read cap (default 4 MB) */
    uint32_t max_hits;          /**< Stop after this many matches (default 64) */
    bool flag_suspicious;       /**< Matches raise SUSPICIOUS (default true) */
    uint32_t scan_timeout_ms;   /**< Per-file wall-clock budget (0 = none) */
};

struct scan_ids_stats {
    uint64_t files_scanned;
    uint64_t files_with_hits;
    uint64_t hits_total;
    uint64_t bytes_scanned;
    uint64_t truncated;
    uint64_t timeouts;
    uint64_t errors;
    uint32_t rules_loaded;
    uint32_t rules_skipped;
};

/**
 * @brief Load the rule file (call once before registering the stage)
 *
 * @return DPI_SUCCESS (also when no rule file is configured: the caller
 *         simply does not register the stage), negative dpi_errno when the
 *         file cannot be read or nothing usable was loaded
 */
int scan_ids_init(const struct scan_ids_config *cfg);

/**
 * @brief Reload the rule file (SIGHUP)
 *
 * Single-threaded stage: the swap happens between two files. A file that
 * yields no usable rule keeps the current set.
 *
 * @return DPI_SUCCESS or a negative error code
 */
int scan_ids_reload(void);

/** @brief Release the rule set */
void scan_ids_cleanup(void);

/** @brief True when a rule set is loaded */
bool scan_ids_available(void);

/** @brief Number of matchable rules */
uint32_t scan_ids_rule_count(void);

/**
 * @brief Stage entry point (registered as "l1r")
 *
 * Matches the enabled rules once over the first max_bytes of the file.
 * Each matching rule contributes one reason "ids:<sid>" (bounded by the
 * result's reason slots) and increments result->ids_hits.
 */
int scan_ids_run(const struct scan_file_ctx *ctx,
                 struct scan_file_result *result);

/** @brief Snapshot the counters */
void scan_ids_get_stats(struct scan_ids_stats *out);

#ifdef __cplusplus
}
#endif

#endif /* SCAN_IDS_H */
