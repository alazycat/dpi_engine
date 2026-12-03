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

#define SCAN_REASON_MAX         8
#define SCAN_REASON_LEN         64

/** Limits for future stages (e.g. L2 recursive unpacking) */
#define SCAN_STAGE_MAX_DEPTH    8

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
    double entropy;                         /**< Shannon entropy 0..8 */
    uint64_t scan_us;                       /**< Wall time spent scanning */
};

/** Append a reason (silently dropped when full; never fatal) */
void scan_result_add_reason(struct scan_file_result *result, const char *reason);

#ifdef __cplusplus
}
#endif

#endif /* SCAN_H */
