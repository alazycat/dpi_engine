/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan.h - Shared Types for the Post-Restore File Scan Pipeline
 *
 * Stage contract: each stage (L0 today, L1-L4 reserved) receives the
 * per-file context and fills in the result. Stages run sequentially and
 * may add reasons; verdict aggregation happens inside the stages
 * (scan_l0 owns the L0 aggregation rules).
 */

#ifndef SCAN_H
#define SCAN_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Constants
 * ============================================================================ */

#define SCAN_PATH_LEN           512
#define SCAN_CONTENT_TYPE_LEN   128
#define SCAN_MD5_HEX_LEN        33
#define SCAN_SHA256_HEX_LEN     65
#define SCAN_MAGIC_NAME_LEN     64
#define SCAN_ENTRY_NAME_LEN     128     /**< Archive entry name (sanitized) */

#define SCAN_REASON_MAX         8
#define SCAN_REASON_LEN         64

/** Limits for future stages (e.g. L2 recursive unpacking) */
#define SCAN_STAGE_MAX_DEPTH    8

/** Hard cap for L2 recursion depth (same as the registry limit) */
#define SCAN_DEPTH_MAX          SCAN_STAGE_MAX_DEPTH

/** sub_id of a top-level (restored) file */
#define SCAN_SUB_ID_ROOT        0u

/** Opaque per-root-tree unpacking budget (owned by scan_unpack) */
struct scan_unpack_budget;

/* ============================================================================
 * Verdict
 * ============================================================================ */

typedef enum scan_verdict {
    SCAN_VERDICT_CLEAN = 0,    /**< No suspicion raised */
    SCAN_VERDICT_SUSPICIOUS,   /**< At least one suspicious reason */
    SCAN_VERDICT_MALICIOUS,    /**< TI blacklist hit */
} scan_verdict_t;

/* ============================================================================
 * Per-File Context (filled by the consumer of restore JSONL events)
 * ============================================================================ */

struct scan_file_ctx {
    uint64_t file_id;
    uint64_t flow_id;
    char path[SCAN_PATH_LEN];               /**< Restored file path (validated) */
    char declared_type[SCAN_CONTENT_TYPE_LEN]; /**< Transport-declared MIME */
    char md5_hex[SCAN_MD5_HEX_LEN];         /**< Lowercase hex ("" if absent) */
    char sha256_hex[SCAN_SHA256_HEX_LEN];   /**< Lowercase hex ("" if absent) */
    uint32_t size;                          /**< Bytes written (restore side) */

    /* Flow identity from the restore event (0 = unknown). Used by the IDS
     * rule stage to evaluate rule headers against the originating flow. */
    uint32_t src_ip;                        /**< Host byte order (IPv4) */
    uint32_t dst_ip;
    uint16_t src_port;                      /**< Host byte order */
    uint16_t dst_port;
    uint8_t  ip_proto;                      /**< 6/17/0 */
    uint8_t  vlan_id;
    uint8_t  direction;                     /**< 0 = download, 1 = upload */

    /* --- L2 recursive unpacking (design §4.2) ------------------------- */
    uint32_t depth;                         /**< 0 = top-level restored file */
    uint32_t sub_id;                        /**< Unique per root tree; 0 = top */
    uint64_t parent_file_id;                /**< 0 = top-level (= root id below) */
    char parent_entry[SCAN_ENTRY_NAME_LEN]; /**< Direct container entry ("") */
    struct scan_unpack_budget *budget;      /**< Shared root budget (children) */
};

/* ============================================================================
 * Per-File Result (filled by stages)
 * ============================================================================ */

struct scan_file_result {
    scan_verdict_t verdict;
    char reasons[SCAN_REASON_MAX][SCAN_REASON_LEN];
    int reason_count;
    char ti_label[SCAN_REASON_LEN];         /**< TI label on blacklist hit */
    char magic_name[SCAN_MAGIC_NAME_LEN];   /**< Identified type ("" if none) */
    int magic_type_id;                      /**< file_type_id_t; 0 = unknown */
    uint32_t dlp_hits;                      /**< L3 sensitive-data hits */
    uint32_t ids_hits;                      /**< IDS rule matches */
    double entropy;                         /**< Shannon entropy 0..8 */
    uint64_t scan_us;                       /**< Wall time spent scanning */
};

/** Append a reason (silently dropped when full; never fatal) */
void scan_result_add_reason(struct scan_file_result *result, const char *reason);

/* ============================================================================
 * Stage Registry (design §4.3: unified stage interface, L1-L4 reserved;
 * first version registers only the L0 stage)
 * ============================================================================ */

#define SCAN_STAGE_NAME_LEN     32
#define SCAN_STAGE_MAX          8

/**
 * Stage contract: fill the result for one file. Stages run in
 * registration order and append reasons; each stage owns its own
 * verdict aggregation rules (scan_l0 owns the L0 rules today).
 * A negative dpi_errno aborts the chain (e.g. the file cannot be
 * read at all); partial results stay valid for the caller.
 *
 * L2 exception (design §8): budget exhaustion inside the unpacking
 * stage is recorded as a reason on the parent result, NOT returned as
 * -DPI_ETIMEOUT -- returning it would make the caller discard the
 * whole parent result (file_scan_main emits scan_timeout and drops
 * the event). Only unreadable files bubble an error up.
 */
typedef int (*scan_stage_fn)(const struct scan_file_ctx *ctx,
                             struct scan_file_result *result);

/**
 * Submit one child file (produced by L2) back to the scan queue.
 *
 * @param child Fully filled context of the extracted file
 * @param user Owning process state (opaque to scan_unpack)
 * @return DPI_SUCCESS, or a negative dpi_errno; -DPI_EAGAIN means
 *         backpressure (queue full) and makes the stage stop unpacking
 */
typedef int (*scan_submit_fn)(const struct scan_file_ctx *child, void *user);

/**
 * @brief Register a detection stage (kept across the process lifetime)
 * @param name Short stage tag ("l0"; copied internally)
 * @param fn Stage entry point
 * @return Current stage count, or negative dpi_errno
 *         (-DPI_EINVAL for bad args, -DPI_ENOMEM when the registry is full)
 */
int scan_stage_register(const char *name, scan_stage_fn fn);

/**
 * @brief Run all registered stages in order on one file
 *
 * First failing stage aborts the chain and its error is returned.
 * With no stages registered this succeeds vacuously.
 *
 * @return DPI_SUCCESS (all stages ran), negative dpi_errno from the
 *         aborting stage, or -DPI_EINVAL for bad arguments
 */
int scan_stage_run_all(const struct scan_file_ctx *ctx,
                       struct scan_file_result *result);

/**
 * @brief Number of registered stages
 */
int scan_stage_count(void);

/**
 * @brief Drop all registrations (test isolation only)
 */
void scan_stage_reset(void);

#ifdef __cplusplus
}
#endif

#endif /* SCAN_H */
