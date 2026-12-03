/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_sandbox.h - L4 External Sandbox Submission Stage
 *
 * Design: docs/FILE_SCAN_L4_SANDBOX_DESIGN.md
 *
 * The stage itself only enqueues a job (deduplicated by sha256) and
 * returns; an HTTP worker thread submits the sample and polls for the
 * verdict, which reaches the event stream later as event=verdict. The
 * main loop stays single-threaded and owns all output writes.
 */

#ifndef SCAN_SANDBOX_H
#define SCAN_SANDBOX_H

#include <stdbool.h>
#include <stdint.h>

#include "scan.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Configuration (design §6)
 * ============================================================================ */

#define SCAN_SANDBOX_URL_LEN        256
#define SCAN_SANDBOX_KEY_LEN        128
#define SCAN_SANDBOX_CORR_LEN       64
#define SCAN_SANDBOX_RESULT_DEPTH   256

struct scan_sandbox_config {
    const char *base_url;       /**< NULL/"" = stage disabled */
    const char *api_key;        /**< Optional X-Api-Key */
    uint32_t queue_depth;       /**< Pending submissions (256) */
    uint32_t timeout_ms;        /**< Per HTTP request (5000) */
    uint32_t verdict_timeout_ms;/**< Submit+poll budget per file (60000) */
    uint32_t poll_ms;           /**< Result poll interval (2000) */
    uint32_t retries;           /**< Per HTTP operation (2) */
    uint32_t cache_entries;     /**< Dedupe table size (4096) */
    uint32_t cache_ttl_s;       /**< Dedupe TTL (3600) */
    bool upload_files;          /**< multipart upload vs hash-only query */
};

/* ============================================================================
 * Results handed back to the main loop
 * ============================================================================ */

typedef enum sandbox_result_kind {
    SANDBOX_RESULT_VERDICT = 0,  /**< Verdict arrived */
    SANDBOX_RESULT_UNREACHABLE,  /**< Submit/poll failed after retries */
    SANDBOX_RESULT_TIMEOUT,      /**< Whole-job budget exceeded */
} sandbox_result_kind_t;

struct scan_sandbox_result {
    sandbox_result_kind_t kind;
    uint64_t file_id;
    uint32_t sub_id;
    char sha256[SCAN_SHA256_HEX_LEN];
    char correlation_id[SCAN_SANDBOX_CORR_LEN];
    char label[SCAN_REASON_LEN];
    scan_verdict_t verdict;      /**< Valid for SANDBOX_RESULT_VERDICT */
};

/* ============================================================================
 * Statistics
 * ============================================================================ */

struct scan_sandbox_stats {
    uint64_t submitted;
    uint64_t verdicts;
    uint64_t verdict_malicious;
    uint64_t verdict_suspicious;
    uint64_t verdict_clean;
    uint64_t unreachable;
    uint64_t timeouts;
    uint64_t dropped;
    uint64_t results_dropped;
    uint64_t cache_hits;
    uint64_t skipped_no_hash;
    uint64_t inflight_dropped;   /**< Jobs abandoned at shutdown */
    uint32_t cache_size;
    uint32_t inflight;
};

/* ============================================================================
 * Interface
 * ============================================================================ */

/**
 * @brief Configure the stage and start the worker thread
 *
 * A NULL/empty base_url is not an error: the stage stays disabled and
 * the caller simply does not register it.
 *
 * @return DPI_SUCCESS (including disabled) or negative dpi_errno
 */
int scan_sandbox_init(const struct scan_sandbox_config *cfg);

/**
 * @brief Stop the worker and release everything (idempotent)
 */
void scan_sandbox_cleanup(void);

/**
 * @brief Whether submissions are active
 */
bool scan_sandbox_enabled(void);

/**
 * @brief Stage entry point (registered as "l4")
 *
 * Enqueues one job, deduplicated by sha256. Never blocks on the network
 * and never touches the verdict (design §2 D8).
 */
int scan_sandbox_run(const struct scan_file_ctx *ctx,
                     struct scan_file_result *result);

/**
 * @brief Pop one finished result (called from the main loop)
 * @return true when @p out was filled
 */
bool scan_sandbox_poll(struct scan_sandbox_result *out);

/** @brief Snapshot the counters */
void scan_sandbox_get_stats(struct scan_sandbox_stats *out);

#ifdef __cplusplus
}
#endif

#endif /* SCAN_SANDBOX_H */
