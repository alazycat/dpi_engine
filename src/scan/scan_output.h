/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_output.h - Scan Result JSONL Output
 *
 * Writes detection results as <dir>/scan_result_<timestamp>.jsonl lines
 * (design §4.4 schema). Full buffering like fr_output; a size-rotation
 * threshold (metadata output_rotate_mb semantics) moves oversized files
 * to a .r<seq>.jsonl suffix. Write failures degrade to a disabled
 * channel (warn-once): detection never stalls on output errors.
 */

#ifndef SCAN_OUTPUT_H
#define SCAN_OUTPUT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "scan.h"
#include "scan_sandbox.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Interface
 * ============================================================================ */

/**
 * @brief Open the result output file
 *
 * Opens <dir>/scan_result_<timestamp>.jsonl. Not configured (dir NULL or
 * empty) is not an error: output stays disabled. rotate_mb = 0 disables
 * size rotation.
 *
 * @param dir Output directory (must exist)
 * @param rotate_mb Rotate at this file size in MB (0 = no rotation)
 * @return DPI_SUCCESS on success (including disabled), negative on failure
 */
int scan_output_init(const char *dir, uint32_t rotate_mb);

/**
 * @brief gzip rotated result files (call after init)
 *
 * Compression runs on the background compressor; rotation is rare, so the
 * scan loop is never blocked by it.
 */
void scan_output_set_compress(bool enabled);

/**
 * @brief Flush and close the output file
 */
void scan_output_cleanup(void);

/**
 * @brief Flush the output file
 */
void scan_output_flush(void);

/**
 * @brief Check whether the output channel is enabled
 */
bool scan_output_enabled(void);

/**
 * @brief Query the current output file path
 * @param buf Output buffer
 * @param size Buffer size
 * @return true if the path was written to buf
 */
bool scan_output_get_path(char *buf, size_t size);

/**
 * @brief Record the result of one scanned file (event=scan)
 *
 * External strings (path, declared type, TI label) are JSON-escaped; the
 * path/digests join with the restore JSONL by file_id/flow_id.
 * No-op when disabled.
 */
void scan_output_scan_event(const struct scan_file_ctx *ctx,
                            const struct scan_file_result *result);

/**
 * @brief Record a scan failure (event=scan_error)
 *
 * Emitted when the file cannot be opened/read (design §8: no retry).
 *
 * @param file_id File identifier from the restore event
 * @param reason Short machine-readable cause ("enoent", "eacces", ...)
 * @param scan_us Wall time spent before the failure
 */
void scan_output_error_event(uint64_t file_id, const char *reason,
                             uint64_t scan_us);

/**
 * @brief Record a budget overrun (event=scan_timeout)
 *
 * When the L0 stage already identified the magic type before the budget
 * ran out, pass the partial result to keep it in the event (design §8);
 * pass NULL otherwise.
 *
 * @param file_id File identifier from the restore event
 * @param reason Short machine-readable cause ("budget_exceeded", ...)
 * @param result Partial result with magic_name filled (may be NULL)
 */
void scan_output_timeout_event(uint64_t file_id, const char *reason,
                               const struct scan_file_result *result);

/** @brief Record a delayed sandbox verdict (event=verdict, design §4) */
void scan_output_verdict_event(const struct scan_sandbox_result *result);

/**
 * @brief Record a sandbox submission failure
 * @param kind SANDBOX_RESULT_UNREACHABLE or SANDBOX_RESULT_TIMEOUT
 */
void scan_output_sandbox_error_event(const struct scan_sandbox_result *result);

#ifdef __cplusplus
}
#endif

#endif /* SCAN_OUTPUT_H */
