/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * file_protocol_handler.h - File Transfer Protocol Handler Interface
 *
 * This interface defines the seam between the protocol-agnostic file
 * detector and protocol-specific file transfer handlers (HTTP, FTP, SMTP, etc.)
 */

#ifndef FILE_PROTOCOL_HANDLER_H
#define FILE_PROTOCOL_HANDLER_H

#include <stdint.h>
#include <stdbool.h>
#include "dpi_const.h"
#include "dpi_errno.h"
#include "dpi/dpi_flow_shard.h"
#include "file_detector.h"

#ifdef __cplusplus
extern "C" {
#endif

/* MIME content type in transfer responses; narrower than the generic
 * DPI_MAX_CONTENT_TYPE_LEN by design (compact handler result struct) */
#define DPI_XFER_CONTENT_TYPE_LEN   64

/* ============================================================================
 * Process Result
 * ============================================================================ */

/**
 * @brief Result of processing protocol data
 */
typedef enum file_process_result {
    FILE_PROCESS_OK,           /**< Data processed successfully */
    FILE_PROCESS_NEED_MORE,    /**< Need more data to complete processing */
    FILE_PROCESS_ERROR,        /**< Parse/processing error */
    FILE_PROCESS_COMPLETE,     /**< File transfer complete (e.g., final chunk) */
    FILE_PROCESS_FILE_SWITCH,  /**< Current file complete AND a new file
                                *   part follows (multipart upload with
                                *   several files); retrieve the new
                                *   metadata via next_file_info() */
} file_process_result_t;

/* ============================================================================
 * File Transfer Info (Protocol Response)
 * ============================================================================ */

/**
 * @brief File information extracted from protocol response
 *
 * This structure is populated by the protocol handler when parsing
 * a file transfer response (e.g., HTTP response with file download).
 */
typedef struct file_transfer_response_info {
    char filename[DPI_MAX_FILENAME_LEN];     /**< Extracted filename */
    char content_type[DPI_XFER_CONTENT_TYPE_LEN];    /**< MIME content type */
    char boundary[DPI_MAX_HTTP_BOUNDARY_LEN];        /**< multipart boundary (uploads) */
    uint64_t expected_size;          /**< Expected file size (if known) */
    file_direction_t direction;      /**< Transfer direction */
    bool has_expected_size;          /**< Whether expected_size is valid */
    bool is_chunked;                 /**< Transfer uses chunked encoding */
    uint32_t body_offset;            /**< Offset to body data in response */
} file_transfer_response_info_t;

/* ============================================================================
 * Callback Types
 * ============================================================================ */

/**
 * @brief Callback for outputting processed file data
 *
 * Protocol handlers call this callback when they have decoded/extracted
 * file data from the protocol stream.
 *
 * @param data Processed file data
 * @param len Data length
 * @param user User context (typically file_detector context)
 * @return DPI_SUCCESS or negative error code
 */
typedef int (*file_data_callback)(const uint8_t *data, uint32_t len, void *user);

/* ============================================================================
 * Protocol Handler Interface
 * ============================================================================ */

/**
 * @brief File transfer protocol handler interface
 *
 * Each protocol (HTTP, FTP, SMTP, etc.) implements this interface to handle
 * protocol-specific file transfer detection and data processing.
 *
 * The handler is responsible for:
 * - Detecting file transfer response start
 * - Parsing response headers to extract file metadata
 * - Processing protocol-specific encoding (chunked, base64, etc.)
 * - Managing protocol-specific state lifecycle
 */
typedef struct file_protocol_handler {
    uint16_t protocol_id;            /**< nDPI protocol ID (e.g., NDPI_PROTOCOL_HTTP) */

    /**
     * @brief Observe a packet without creating a transfer
     *
     * Called for every packet on flows handled by this handler before
     * any transfer decision. Lets protocol-specific handlers maintain
     * cross-flow context — e.g. the FTP control connection publishes
     * the data-channel port, transfer filename and direction so the
     * FTP-DATA handler can recognise its transfers. Optional: NULL
     * skips the call.
     *
     * @param flow Flow entry (5-tuple, protocol id)
     * @param payload Packet payload
     * @param payload_len Payload length
     */
    void (*observe_packet)(const struct dpi_flow_entry *flow,
                           const uint8_t *payload, uint32_t payload_len);

    /**
     * @brief Check if data is a file transfer response start
     *
     * Used to determine if this packet contains the beginning of a
     * file transfer response (e.g., "HTTP/1.1 200 OK" for HTTP download).
     *
     * @param flow Flow entry (may carry transfer correlation context)
     * @param data Packet payload
     * @param len Payload length
     * @return true if this is a file response start, false otherwise
     */
    bool (*is_file_response_start)(const struct dpi_flow_entry *flow,
                                   const uint8_t *data, uint32_t len);

    /**
     * @brief Parse file transfer response
     *
     * Extract file metadata from the protocol response headers.
     * Also returns the offset to body data for initial processing.
     *
     * @param flow Flow entry
     * @param data Response data
     * @param len Data length
     * @param info Output: extracted file info
     * @return DPI_SUCCESS or negative error code
     */
    int (*parse_file_response)(const struct dpi_flow_entry *flow,
                               const uint8_t *data, uint32_t len,
                               file_transfer_response_info_t *info);

    /**
     * @brief Create protocol-specific state
     *
     * Allocates state for tracking transfer (e.g., chunked decoder state).
     * The state is opaque to file_detector - only the handler interprets it.
     *
     * @return Pointer to allocated state, or NULL on failure
     */
    void *(*create_state)(void);

    /**
     * @brief Configure the pipeline mode from parsed transfer info
     *
     * Called by file_detector after parse_file_response succeeded and
     * the per-transfer state was created. Lets the handler record what
     * the process_data pipeline must decode (chunked vs multipart
     * upload, boundary, etc.). Optional: NULL skips the call.
     *
     * @param state Protocol state
     * @param info Parsed transfer info
     * @return DPI_SUCCESS or negative error code
     */
    int (*set_mode)(void *state, const file_transfer_response_info_t *info);

    /**
     * @brief Retrieve metadata of the next file part
     *
     * Called by file_detector after process_data returned
     * FILE_PROCESS_FILE_SWITCH: closes the previous transfer and opens
     * a new one with the metadata this call provides. Optional; only
     * meaningful for handlers that track multi-file streams (multipart
     * upload with several file parts).
     *
     * @param state Protocol state
     * @param info Output: metadata of the file that follows
     * @return DPI_SUCCESS or negative error code
     */
    int (*next_file_info)(void *state, file_transfer_response_info_t *info);

    /**
     * @brief Destroy protocol-specific state
     *
     * @param state State to destroy (may be NULL)
     */
    void (*destroy_state)(void *state);

    /**
     * @brief Reset protocol state for reuse
     *
     * Resets state to initial conditions (e.g., for new chunked transfer).
     *
     * @param state Protocol state
     */
    void (*reset_state)(void *state);

    /**
     * @brief Process protocol data incrementally
     *
     * Takes raw protocol data, decodes/extracts file data, and outputs
     * via callback. Supports incremental processing with partial data.
     *
     * @param state Protocol state (contains decoder state)
     * @param data Input protocol data
     * @param len Input data length
     * @param callback Callback to output processed file data
     * @param user User context for callback
     * @return file_process_result_t indicating processing result
     */
    file_process_result_t (*process_data)(void *state,
                                           const uint8_t *data, uint32_t len,
                                           file_data_callback callback, void *user);

    /**
     * @brief Handler name (for logging)
     */
    const char *name;

} file_protocol_handler_t;

/* ============================================================================
 * Registration Interface
 * ============================================================================ */

/**
 * @brief Register a protocol handler
 *
 * Handlers are registered at runtime. Only one handler per protocol_id.
 *
 * @param handler Handler to register
 * @return DPI_SUCCESS or -DPI_EEXIST if already registered
 */
int file_detector_register_handler(const file_protocol_handler_t *handler);

/**
 * @brief Unregister a protocol handler
 *
 * @param protocol_id Protocol ID to unregister
 * @return DPI_SUCCESS or -DPI_ENOENT if not found
 */
int file_detector_unregister_handler(uint16_t protocol_id);

/**
 * @brief Find handler for a protocol
 *
 * @param protocol_id Protocol ID
 * @return Handler pointer or NULL if not registered
 */
const file_protocol_handler_t *file_detector_find_handler(uint16_t protocol_id);

/**
 * @brief Check if handler exists for a protocol
 *
 * @param protocol_id Protocol ID
 * @return true if handler registered, false otherwise
 */
bool file_detector_has_handler(uint16_t protocol_id);

#ifdef __cplusplus
}
#endif

#endif /* FILE_PROTOCOL_HANDLER_H */