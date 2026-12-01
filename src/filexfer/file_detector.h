/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * file_detector.h - File Transfer Detection Interface
 */

#ifndef FILE_DETECTOR_H
#define FILE_DETECTOR_H

#include <stdint.h>
#include <stdbool.h>

#include "dpi_const.h"
#include "dpi_errno.h"
#include "ipc/ipc_ring.h"

/* Forward declaration */
struct dpi_flow_entry;

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * File Detection Types
 * ============================================================================ */

/**
 * @brief File transfer direction
 */
typedef enum file_direction {
    FILE_DIR_DOWNLOAD = 0,    /**< Download (server to client) */
    FILE_DIR_UPLOAD = 1,      /**< Upload (client to server) */
} file_direction_t;

/**
 * @brief File transfer state
 */
typedef enum file_state {
    FILE_STATE_NONE = 0,      /**< No file transfer detected */
    FILE_STATE_STARTED,       /**< File transfer started */
    FILE_STATE_DATA,          /**< Receiving file data */
    FILE_STATE_COMPLETE,      /**< File transfer complete */
    FILE_STATE_ERROR,         /**< File transfer error */
} file_state_t;

/**
 * @brief File transfer information
 */
struct file_transfer_info {
    uint64_t file_id;         /**< Unique file ID */
    uint64_t flow_id;         /**< Associated flow ID */

    char filename[DPI_MAX_FILENAME_LEN];
    char content_type[DPI_MAX_CONTENT_TYPE_LEN];

    uint64_t expected_size;   /**< Expected size (from Content-Length) */
    uint64_t bytes_received;  /**< Bytes received so far */

    file_direction_t direction;
    file_state_t state;

    uint32_t seq_num;         /**< Next sequence number for data chunks */

    time_t start_time;
    time_t last_activity;
};

/**
 * @brief File detector configuration
 */
typedef struct file_detector_config {
    uint32_t max_concurrent;  /**< Maximum concurrent file transfers */
    uint32_t chunk_size;      /**< Data chunk size for IPC messages */
    uint32_t timeout;         /**< File transfer timeout (seconds) */
    bool enabled;             /**< File detection enabled */
} file_detector_config_t;

/**
 * @brief File detector context (opaque)
 */
typedef struct file_detector_ctx file_detector_ctx_t;

/* ============================================================================
 * Initialization
 * ============================================================================ */

/**
 * @brief Initialize file detector
 * @param config Configuration
 * @param ipc_ctx Multi-ring IPC context for sending messages
 * @param ctx Output context
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int file_detector_init(const file_detector_config_t *config,
                        ipc_multi_ctx_t *ipc_ctx,
                        file_detector_ctx_t **ctx);

/**
 * @brief Cleanup file detector
 * @param ctx File detector context
 */
void file_detector_cleanup(file_detector_ctx_t *ctx);

/* ============================================================================
 * File Detection
 * ============================================================================ */

/**
 * @brief Check flow for file transfer
 * @param ctx File detector context
 * @param worker_id Calling worker ID (selects its IPC ring; the detector
 *                 context is shared by all workers)
 * @param flow DPI flow entry
 * @param payload Packet payload
 * @param payload_len Payload length
 * @return DPI_SUCCESS on success, negative error code on failure
 *
 * This function analyzes the flow and payload to detect file transfers.
 * When a file transfer is detected, it sends IPC messages to the
 * file restore process.
 */
int file_detector_check(file_detector_ctx_t *ctx,
                         uint32_t worker_id,
                         struct dpi_flow_entry *flow,
                         const uint8_t *payload,
                         uint32_t payload_len);

/**
 * @brief Notify flow termination
 * @param ctx File detector context
 * @param worker_id Calling worker ID (selects its IPC ring)
 * @param flow Flow being terminated
 *
 * Called when a flow expires or is terminated to cleanup
 * any pending file transfers.
 */
int file_detector_flow_end(file_detector_ctx_t *ctx,
                            uint32_t worker_id,
                            struct dpi_flow_entry *flow);

/* ============================================================================
 * Status Functions
 * ============================================================================ */

/**
 * @brief Get active file transfer count
 * @param ctx File detector context
 * @return Number of active file transfers
 */
uint32_t file_detector_active_count(file_detector_ctx_t *ctx);

/**
 * @brief Get file transfer statistics
 * @param ctx File detector context
 * @param started Output: files started
 * @param completed Output: files completed
 * @param failed Output: files failed
 * @param bytes Output: bytes transferred
 */
void file_detector_get_stats(file_detector_ctx_t *ctx,
                              uint64_t *started,
                              uint64_t *completed,
                              uint64_t *failed,
                              uint64_t *bytes);

/**
 * @brief Handle file complete response from restore process
 * @param ctx File detector context
 * @param response Response message
 */
void file_detector_handle_complete(file_detector_ctx_t *ctx,
                                    const struct ipc_msg_file_complete *response);

#ifdef __cplusplus
}
#endif

#endif /* FILE_DETECTOR_H */
