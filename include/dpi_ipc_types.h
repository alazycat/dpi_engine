/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpi_ipc_types.h - IPC Message Type Definitions
 */

#ifndef DPI_IPC_TYPES_H
#define DPI_IPC_TYPES_H

#include <stdint.h>

#include "dpi_const.h"
#include "dpi_flow_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * IPC Message Types
 * ============================================================================ */

/**
 * @brief IPC message type enumeration
 */
enum dpi_ipc_msg_type {
    DPI_IPC_MSG_FILE_START = 1,     /**< Start file restore */
    DPI_IPC_MSG_FILE_DATA,         /**< File data chunk */
    DPI_IPC_MSG_FILE_END,          /**< File transfer end */
    DPI_IPC_MSG_FILE_COMPLETE,     /**< File restore complete (response) */
    DPI_IPC_MSG_FLOW_EXPIRE,       /**< Flow expiration */
    DPI_IPC_MSG_ERROR,             /**< Error notification */
    DPI_IPC_MSG_MAX,
};

/**
 * @brief IPC message header
 */
struct dpi_ipc_msg_hdr {
    enum dpi_ipc_msg_type type;
    uint32_t length;
    uint64_t msg_id;           /**< Unique message ID */
    uint64_t flow_id;          /**< Associated flow ID */
};

/**
 * @brief File start message
 *
 * content_type uses a narrower limit than the generic
 * DPI_MAX_CONTENT_TYPE_LEN to keep the wire message compact; the
 * two values are intentionally independent.
 */
#define DPI_IPC_CONTENT_TYPE_LEN    64          /**< MIME content type in FILE_START */

struct dpi_ipc_file_start {
    struct dpi_ipc_msg_hdr hdr;
    struct flow_key key;
    char filename[DPI_MAX_FILENAME_LEN];
    char content_type[DPI_IPC_CONTENT_TYPE_LEN];
    uint64_t file_id;
};

/**
 * @brief File data message
 */
struct dpi_ipc_file_data {
    struct dpi_ipc_msg_hdr hdr;
    uint64_t file_id;
    uint32_t seq_num;
    uint32_t data_len;
    uint8_t  data[];          /**< Variable length data (flexible array member) */
};

/**
 * @brief File complete response
 */
struct dpi_ipc_file_complete {
    struct dpi_ipc_msg_hdr hdr;
    uint64_t file_id;
    char filepath[DPI_MAX_FILEPATH_LEN];
    uint8_t  success;
    uint32_t file_size;
};

#ifdef __cplusplus
}
#endif

#endif /* DPI_IPC_TYPES_H */