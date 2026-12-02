/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ipc_msg.h - IPC Message Definitions
 */

#ifndef IPC_MSG_H
#define IPC_MSG_H

#include <stdint.h>
#include <stdbool.h>

#include "dpi_flow_types.h"
#include "dpi_ipc_types.h"
#include "dpi_const.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Message Types
 * ============================================================================ */

/**
 * @brief IPC message type enumeration
 */
typedef enum ipc_msg_type {
    IPC_MSG_FILE_START = DPI_IPC_MSG_FILE_START,
    IPC_MSG_FILE_DATA = DPI_IPC_MSG_FILE_DATA,
    IPC_MSG_FILE_END = DPI_IPC_MSG_FILE_END,
    IPC_MSG_FILE_COMPLETE = DPI_IPC_MSG_FILE_COMPLETE,
    IPC_MSG_FLOW_EXPIRE = DPI_IPC_MSG_FLOW_EXPIRE,
    IPC_MSG_ERROR = DPI_IPC_MSG_ERROR,
    IPC_MSG_MAX = DPI_IPC_MSG_MAX,
} ipc_msg_type_t;

/* ============================================================================
 * Message Header
 * ============================================================================ */

/**
 * @brief IPC message header
 */
struct ipc_msg_header {
    ipc_msg_type_t type;         /**< Message type */
    uint32_t length;              /**< Total message length */
    uint64_t msg_id;              /**< Unique message ID */
    uint64_t flow_id;             /**< Associated flow ID */
    uint32_t checksum;            /**< Message checksum */
    uint32_t flags;               /**< Message flags */
} __attribute__((packed));

#define IPC_MSG_FLAG_RESPONSE    (1 << 0)  /**< Response message */
#define IPC_MSG_FLAG_ERROR       (1 << 1)  /**< Error flag */
#define IPC_MSG_FLAG_COMPRESSED  (1 << 2)  /**< Compressed payload */

/* ============================================================================
 * Message Structures
 * ============================================================================ */

/* reserved[] members are wire-format alignment padding, sized to the
 * surrounding packed layout — intentionally kept as literals, not
 * named macros. */

/**
 * @brief File start message
 */
struct ipc_msg_file_start {
    struct ipc_msg_header hdr;
    struct flow_key key;
    char filename[DPI_MAX_FILENAME_LEN];
    char content_type[DPI_MAX_CONTENT_TYPE_LEN];
    uint64_t file_id;
    uint64_t expected_size;
    uint8_t direction;           /**< 0=download, 1=upload */
    uint8_t reserved[7];
} __attribute__((packed));

/**
 * @brief File data message
 */
struct ipc_msg_file_data {
    struct ipc_msg_header hdr;
    uint64_t file_id;
    uint32_t seq_num;
    uint32_t data_len;
    uint8_t data[];             /**< Variable length data (flexible array member) */
} __attribute__((packed));

/**
 * @brief File end message
 */
struct ipc_msg_file_end {
    struct ipc_msg_header hdr;
    uint64_t file_id;
    uint8_t success;
    uint8_t reserved[7];
} __attribute__((packed));

/**
 * @brief File complete response
 */
struct ipc_msg_file_complete {
    struct ipc_msg_header hdr;
    uint64_t file_id;
    char filepath[DPI_MAX_FILEPATH_LEN];
    uint8_t success;
    uint8_t integrity_ok;
    /* reserved[6]: wire-format alignment padding, sized to the
     * surrounding packed layout — intentionally not a named macro */
    uint8_t reserved[6];
    uint32_t file_size;
    uint32_t checksum;
} __attribute__((packed));

/**
 * @brief Flow expire message
 */
struct ipc_msg_flow_expire {
    struct ipc_msg_header hdr;
    struct flow_key key;
    uint64_t flow_id;
    uint8_t reason;
    uint8_t reserved[7];
} __attribute__((packed));

/**
 * @brief Error message
 */
struct ipc_msg_error {
    struct ipc_msg_header hdr;
    int error_code;
    char error_msg[DPI_MAX_ERROR_MSG_LEN];
    uint64_t related_msg_id;
} __attribute__((packed));

/* ============================================================================
 * Generic Message
 * ============================================================================ */

/**
 * @brief Generic IPC message wrapper
 */
struct ipc_msg {
    struct ipc_msg_header hdr;
    union {
        struct ipc_msg_file_start file_start;
        struct ipc_msg_file_data file_data;
        struct ipc_msg_file_end file_end;
        struct ipc_msg_file_complete file_complete;
        struct ipc_msg_flow_expire flow_expire;
        struct ipc_msg_error error;
    } payload;
} __attribute__((packed));

/* ============================================================================
 * Message Creation Functions
 * ============================================================================ */

/**
 * @brief Initialize file start message
 */
void ipc_msg_file_start_init(struct ipc_msg_file_start *msg,
                              uint64_t msg_id, uint64_t flow_id,
                              const struct flow_key *key,
                              const char *filename,
                              const char *content_type,
                              uint64_t file_id);

/**
 * @brief Initialize file data message
 */
void ipc_msg_file_data_init(struct ipc_msg_file_data *msg,
                             uint64_t msg_id, uint64_t flow_id,
                             uint64_t file_id, uint32_t seq_num,
                             const uint8_t *data, uint32_t data_len);

/**
 * @brief Initialize file end message
 */
void ipc_msg_file_end_init(struct ipc_msg_file_end *msg,
                            uint64_t msg_id, uint64_t flow_id,
                            uint64_t file_id, uint8_t success);

/**
 * @brief Initialize file complete response
 */
void ipc_msg_file_complete_init(struct ipc_msg_file_complete *msg,
                                 uint64_t msg_id, uint64_t flow_id,
                                 uint64_t file_id, const char *filepath,
                                 uint32_t file_size, uint8_t success,
                                 uint8_t integrity_ok);

/**
 * @brief Initialize flow expire message
 */
void ipc_msg_flow_expire_init(struct ipc_msg_flow_expire *msg,
                               uint64_t msg_id, uint64_t flow_id,
                               const struct flow_key *key, uint8_t reason);

/**
 * @brief Initialize error message
 */
void ipc_msg_error_init(struct ipc_msg_error *msg,
                         uint64_t msg_id, uint64_t flow_id,
                         int error_code, const char *error_msg);

/* ============================================================================
 * Message Utilities
 * ============================================================================ */

/**
 * @brief Calculate message checksum
 */
uint32_t ipc_msg_checksum(const struct ipc_msg_header *hdr);

/**
 * @brief Validate message checksum
 * @return true if valid
 */
bool ipc_msg_validate_checksum(const struct ipc_msg_header *hdr);

/**
 * @brief Get message type name
 */
const char *ipc_msg_type_name(ipc_msg_type_t type);

/**
 * @brief Get message size for type
 */
size_t ipc_msg_size(ipc_msg_type_t type);

#ifdef __cplusplus
}
#endif

#endif /* IPC_MSG_H */