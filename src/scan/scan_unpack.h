/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_unpack.h - L2 Recursive Archive Unpacking Stage
 *
 * Design: docs/FILE_SCAN_L2_UNPACK_DESIGN.md
 *
 * Identifies an archive by the type already established by L0, extracts
 * its regular-file entries into a private temp area and submits each
 * child back to the scan queue (scan_submit_fn, injected by the process
 * entry point -- this module never links against scan_queue).
 *
 * Depth / entry / byte / ratio / wall-time budgets are shared by the
 * whole recursion tree of one root file (design §5).
 */

#ifndef SCAN_UNPACK_H
#define SCAN_UNPACK_H

#include <stdbool.h>
#include <stdint.h>

#include "scan.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Configuration
 * ============================================================================ */

struct scan_unpack_config {
    const char *temp_dir;      /**< Private extraction root (required) */
    uint32_t max_depth;        /**< 1..SCAN_DEPTH_MAX (default 3) */
    uint32_t max_entries;      /**< Entries per root tree (default 256) */
    uint64_t max_bytes;        /**< Extracted bytes per root tree (64MB) */
    uint64_t max_entry_bytes;  /**< Bytes per single entry (16MB) */
    uint32_t max_ratio;        /**< Declared expansion ratio cap (200) */
    bool flag_encrypted;       /**< Encrypted entries raise SUSPICIOUS */
    uint32_t scan_timeout_ms;  /**< Unpack budget per root tree (10s) */
};

/* ============================================================================
 * Statistics
 * ============================================================================ */

struct scan_unpack_stats {
    uint64_t archives_identified;
    uint64_t archives_unpacked;
    uint64_t children_queued;
    uint64_t children_dropped;
    uint64_t entries_skipped;
    uint64_t bytes_extracted;
    uint64_t bombs;
    uint64_t encrypted;
    uint64_t truncated;
    uint64_t errors;
    uint64_t tmp_dirs_removed;
    uint32_t max_depth_seen;
};

/* ============================================================================
 * Interface
 * ============================================================================ */

/**
 * @brief Configure the L2 stage (call once before registering it)
 *
 * Out-of-range values are clamped to the documented bounds; a NULL or
 * empty temp_dir is rejected. The stage is not registered by this call:
 * the process entry point decides that (design §10).
 *
 * @param cfg Configuration (copied; temp_dir is strdup'ed)
 * @return DPI_SUCCESS or negative dpi_errno
 */
int scan_unpack_init(const struct scan_unpack_config *cfg);

/**
 * @brief Force-release every live budget and remove all temp dirs
 *
 * Exit-path backstop (design §4.3): children still queued at SIGQUIT
 * never reach scan_unpack_release(), so their refcounts are dropped
 * here. Must run before scan_queue_destroy(). Idempotent.
 */
void scan_unpack_cleanup(void);

/**
 * @brief Inject the child submission callback
 * @param fn Sink implementation (NULL disables submission)
 * @param user Opaque owner state passed back to fn
 */
void scan_unpack_set_submit(scan_submit_fn fn, void *user);

/**
 * @brief Stage entry point (registered as "l2")
 *
 * Step 1 skeleton: configuration and context plumbing only, the stage
 * is a no-op until archive extraction lands (design §11).
 *
 * @param ctx File context
 * @param result Result to extend with archive findings
 * @return DPI_SUCCESS, or negative dpi_errno when the file is unreadable
 */
int scan_unpack_run(const struct scan_file_ctx *ctx,
                    struct scan_file_result *result);

/**
 * @brief Drop one scan reference held by a queued/processed context
 *
 * Called by the drain loop after every process_one(). Contexts with a
 * budget pointer (children) release it directly; top-level contexts are
 * resolved through the root_file_id registry. NULL / unknown ids are a
 * no-op. When the last reference goes away the temp dir is removed.
 */
void scan_unpack_release(const struct scan_file_ctx *ctx);

/**
 * @brief Snapshot the stage counters
 */
void scan_unpack_get_stats(struct scan_unpack_stats *out);

#ifdef __cplusplus
}
#endif

#endif /* SCAN_UNPACK_H */
