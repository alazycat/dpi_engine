/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * fr_main.h - File Restore Main Module Header
 */

#ifndef FR_MAIN_H
#define FR_MAIN_H

#include <stdint.h>
#include <stdbool.h>

#include "dpi_const.h"
#include "dpi_flow_types.h"
#include "dpi_ipc_types.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Forward declaration for internal context */
struct fr_internal_ctx;

/**
 * @brief File restore process context
 */
typedef struct fr_process_ctx {
    void *ipc;                  /**< IPC context */
    void *files_table;          /**< Internal context (fr_internal_ctx) */
    char output_dir[DPI_MAX_DIR_PATH_LEN];       /**< Output directory */
    char structured_output_dir[DPI_MAX_DIR_PATH_LEN]; /**< JSONL output directory ("" = disabled) */
    uint64_t structured_rotate_bytes;        /**< Rotate JSONL at this size (0 = off) */
    bool structured_compress;                /**< gzip rotated JSONL files */
    uint32_t structured_compress_min_age_s;  /**< Wait this long before gzipping */
    uint32_t max_files;         /**< Maximum concurrent files */
    uint64_t files_processed;   /**< Total files processed */
    uint64_t bytes_written;     /**< Total bytes written */
} fr_process_ctx_t;

/**
 * @brief Initialize file restore process
 * @param ctx File restore context to initialize
 * @return DPI_SUCCESS or error code
 */
int fr_process_init(fr_process_ctx_t *ctx);

/**
 * @brief Cleanup file restore process
 * @param ctx File restore context to cleanup
 */
void fr_process_cleanup(fr_process_ctx_t *ctx);

/**
 * @brief Process one iteration of the main loop
 * @param ctx File restore context
 * @param timeout_ms Timeout for receiving messages (milliseconds)
 * @return DPI_SUCCESS or error code
 *
 * This function should be called in a loop until the process should stop.
 * It processes one message from the IPC queue and handles periodic tasks.
 */
int fr_process_step(fr_process_ctx_t *ctx, uint32_t timeout_ms);

/**
 * @brief Get current statistics
 * @param ctx File restore context
 * @param active_files Output: number of active files
 * @param files_completed Output: total files completed
 * @param files_failed Output: total files failed
 * @param bytes_written Output: total bytes written
 */
void fr_process_get_stats(fr_process_ctx_t *ctx,
                           uint32_t *active_files,
                           uint64_t *files_completed,
                           uint64_t *files_failed,
                           uint64_t *bytes_written);

#ifdef __cplusplus
}
#endif

#endif /* FR_MAIN_H */
