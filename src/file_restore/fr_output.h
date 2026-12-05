/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * fr_output.h - File Restore Structured JSONL Output
 */

#ifndef FR_OUTPUT_H
#define FR_OUTPUT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "common/utils.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Constants
 * ============================================================================ */

/** Reason why a file transfer reached its terminal state */
typedef enum {
    FR_OUTPUT_REASON_END = 0,         /**< FILE_END message received */
    FR_OUTPUT_REASON_TIMEOUT = 1,     /**< Transfer timed out */
    FR_OUTPUT_REASON_FLOW_EXPIRE = 2, /**< Flow expired mid-transfer */
} fr_output_reason_t;

/* ============================================================================
 * File Restore Output Interface
 * ============================================================================ */

/**
 * @brief Open the structured output file
 *
 * Opens <dir>/file_restore_<timestamp>.jsonl. The file restore process is
 * single-threaded, so no locking is required. Not configured (dir NULL or
 * empty) is not an error: output stays disabled.
 *
 * @param dir Output directory (must exist)
 * @return DPI_SUCCESS on success (including disabled), negative on failure
 */
int fr_output_init(const char *dir);

/**
 * @brief Enable size-based rotation, optionally compressing rotated files
 *
 * @param rotate_bytes Rotate when the current file would exceed this (0 = off)
 * @param compress     gzip rotated files (opt-in: the file_scan tail may
 *                     still be reading a just-sealed file, so compression is
 *                     age-gated and only ever applies to rotated files)
 * @param compress_min_age_s Minimum file age before compressing (0 = none)
 */
void fr_output_set_rotation(uint64_t rotate_bytes, bool compress,
                            uint32_t compress_min_age_s);

/**
 * @brief Record the terminal state of one file transfer as a JSONL line
 *
 * @param key Flow 5-tuple the file travelled on (NULL = unknown); it lets
 *        the scan stage evaluate IDS rule headers against the real flow
 * @param direction 0 = download (server -> client), 1 = upload
 *
 * Successful events carry MD5/SHA256 (hex); failed events omit the digest
 * fields. The path is JSON-escaped (the filename comes from the network
 * and is untrusted). No-op when disabled.
 *
 * @param file_id File identifier
 * @param flow_id Flow identifier
 * @param filepath Restored file path (may be NULL)
 * @param content_type Declared content type from transport layer (may be NULL)
 * @param size Bytes written
 * @param success Whether the transfer completed successfully
 * @param integrity_ok Whether integrity verification passed
 * @param reason Terminal reason
 * @param md5 MD5 digest (may be NULL if unavailable)
 * @param sha256 SHA256 digest (may be NULL if unavailable)
 */
void fr_output_file_event(uint64_t file_id, uint64_t flow_id,
                          const struct flow_key *key, uint8_t direction,
                          const char *filepath, const char *content_type,
                          uint32_t size,
                          bool success, bool integrity_ok,
                          fr_output_reason_t reason,
                          const uint8_t md5[DPI_MD5_DIGEST_SIZE],
                          const uint8_t sha256[DPI_SHA256_DIGEST_SIZE]);

/**
 * @brief Flush the output file
 */
void fr_output_flush(void);

/**
 * @brief Flush and close the output file
 */
void fr_output_cleanup(void);

/**
 * @brief Check whether structured output is enabled
 */
bool fr_output_enabled(void);

/**
 * @brief Query the output file path
 * @param buf Output buffer
 * @param size Buffer size
 * @return true if the path was written to buf
 */
bool fr_output_get_path(char *buf, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* FR_OUTPUT_H */
