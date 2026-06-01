/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ipc_msg.c - IPC Message Implementation
 */

#include <string.h>
#include <stdio.h>

#include "ipc_msg.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * Message Type Names
 * ============================================================================ */

static const char *msg_type_names[] = {
    [IPC_MSG_FILE_START]   = "FILE_START",
    [IPC_MSG_FILE_DATA]    = "FILE_DATA",
    [IPC_MSG_FILE_END]     = "FILE_END",
    [IPC_MSG_FILE_COMPLETE] = "FILE_COMPLETE",
    [IPC_MSG_FLOW_EXPIRE]  = "FLOW_EXPIRE",
    [IPC_MSG_ERROR]        = "ERROR",
};

/* ============================================================================
 * Message Initialization Functions
 * ============================================================================ */

void ipc_msg_file_start_init(struct ipc_msg_file_start *msg,
                              uint64_t msg_id, uint64_t flow_id,
                              const struct flow_key *key,
                              const char *filename,
                              const char *content_type,
                              uint64_t file_id)
{
    if (msg == NULL) {
        return;
    }

    memset(msg, 0, sizeof(struct ipc_msg_file_start));

    msg->hdr.type = IPC_MSG_FILE_START;
    msg->hdr.length = sizeof(struct ipc_msg_file_start);
    msg->hdr.msg_id = msg_id;
    msg->hdr.flow_id = flow_id;

    if (key != NULL) {
        memcpy(&msg->key, key, sizeof(struct flow_key));
    }

    if (filename != NULL) {
        dpi_strlcpy(msg->filename, filename, sizeof(msg->filename));
    }

    if (content_type != NULL) {
        dpi_strlcpy(msg->content_type, content_type, sizeof(msg->content_type));
    }

    msg->file_id = file_id;

    /* Calculate checksum */
    msg->hdr.checksum = ipc_msg_checksum(&msg->hdr);
}

void ipc_msg_file_data_init(struct ipc_msg_file_data *msg,
                             uint64_t msg_id, uint64_t flow_id,
                             uint64_t file_id, uint32_t seq_num,
                             const uint8_t *data, uint32_t data_len)
{
    if (msg == NULL) {
        return;
    }

    memset(msg, 0, sizeof(struct ipc_msg_file_data) + data_len);

    msg->hdr.type = IPC_MSG_FILE_DATA;
    msg->hdr.length = sizeof(struct ipc_msg_file_data) + data_len;
    msg->hdr.msg_id = msg_id;
    msg->hdr.flow_id = flow_id;

    msg->file_id = file_id;
    msg->seq_num = seq_num;
    msg->data_len = data_len;

    if (data != NULL && data_len > 0) {
        memcpy(msg->data, data, data_len);
    }

    /* Calculate checksum */
    msg->hdr.checksum = ipc_msg_checksum(&msg->hdr);
}

void ipc_msg_file_end_init(struct ipc_msg_file_end *msg,
                            uint64_t msg_id, uint64_t flow_id,
                            uint64_t file_id, uint8_t success)
{
    if (msg == NULL) {
        return;
    }

    memset(msg, 0, sizeof(struct ipc_msg_file_end));

    msg->hdr.type = IPC_MSG_FILE_END;
    msg->hdr.length = sizeof(struct ipc_msg_file_end);
    msg->hdr.msg_id = msg_id;
    msg->hdr.flow_id = flow_id;

    msg->file_id = file_id;
    msg->success = success;

    /* Calculate checksum */
    msg->hdr.checksum = ipc_msg_checksum(&msg->hdr);
}

void ipc_msg_file_complete_init(struct ipc_msg_file_complete *msg,
                                 uint64_t msg_id, uint64_t flow_id,
                                 uint64_t file_id, const char *filepath,
                                 uint32_t file_size, uint8_t success,
                                 uint8_t integrity_ok)
{
    if (msg == NULL) {
        return;
    }

    memset(msg, 0, sizeof(struct ipc_msg_file_complete));

    msg->hdr.type = IPC_MSG_FILE_COMPLETE;
    msg->hdr.length = sizeof(struct ipc_msg_file_complete);
    msg->hdr.msg_id = msg_id;
    msg->hdr.flow_id = flow_id;
    msg->hdr.flags = IPC_MSG_FLAG_RESPONSE;

    msg->file_id = file_id;
    msg->file_size = file_size;
    msg->success = success;
    msg->integrity_ok = integrity_ok;

    if (filepath != NULL) {
        dpi_strlcpy(msg->filepath, filepath, sizeof(msg->filepath));
    }

    /* Calculate checksum */
    msg->hdr.checksum = ipc_msg_checksum(&msg->hdr);
}

void ipc_msg_flow_expire_init(struct ipc_msg_flow_expire *msg,
                               uint64_t msg_id, uint64_t flow_id,
                               const struct flow_key *key, uint8_t reason)
{
    if (msg == NULL) {
        return;
    }

    memset(msg, 0, sizeof(struct ipc_msg_flow_expire));

    msg->hdr.type = IPC_MSG_FLOW_EXPIRE;
    msg->hdr.length = sizeof(struct ipc_msg_flow_expire);
    msg->hdr.msg_id = msg_id;
    msg->hdr.flow_id = flow_id;

    if (key != NULL) {
        memcpy(&msg->key, key, sizeof(struct flow_key));
    }

    msg->reason = reason;

    /* Calculate checksum */
    msg->hdr.checksum = ipc_msg_checksum(&msg->hdr);
}

void ipc_msg_error_init(struct ipc_msg_error *msg,
                         uint64_t msg_id, uint64_t flow_id,
                         int error_code, const char *error_msg)
{
    if (msg == NULL) {
        return;
    }

    memset(msg, 0, sizeof(struct ipc_msg_error));

    msg->hdr.type = IPC_MSG_ERROR;
    msg->hdr.length = sizeof(struct ipc_msg_error);
    msg->hdr.msg_id = msg_id;
    msg->hdr.flow_id = flow_id;
    msg->hdr.flags = IPC_MSG_FLAG_ERROR;

    msg->error_code = error_code;
    msg->related_msg_id = msg_id;

    if (error_msg != NULL) {
        dpi_strlcpy(msg->error_msg, error_msg, sizeof(msg->error_msg));
    } else {
        dpi_strlcpy(msg->error_msg, dpi_strerror(error_code), sizeof(msg->error_msg));
    }

    /* Calculate checksum */
    msg->hdr.checksum = ipc_msg_checksum(&msg->hdr);
}

/* ============================================================================
 * Message Utilities
 * ============================================================================ */

uint32_t ipc_msg_checksum(const struct ipc_msg_header *hdr)
{
    uint32_t checksum;
    const uint8_t *data;
    size_t len;

    if (hdr == NULL) {
        return 0;
    }

    /* Calculate checksum over entire message except checksum field */
    data = (const uint8_t *)hdr;
    len = hdr->length;

    /* Skip checksum field (offset 24, 4 bytes) */
    checksum = dpi_crc32(data, 24, 0xFFFFFFFF);
    if (len > 28) {
        checksum = dpi_crc32(data + 28, len - 28, checksum);
    }

    return checksum ^ 0xFFFFFFFF;
}

bool ipc_msg_validate_checksum(const struct ipc_msg_header *hdr)
{
    uint32_t calculated;

    if (hdr == NULL) {
        return false;
    }

    calculated = ipc_msg_checksum(hdr);

    return calculated == hdr->checksum;
}

const char *ipc_msg_type_name(ipc_msg_type_t type)
{
    if (type >= IPC_MSG_MAX || msg_type_names[type] == NULL) {
        return "UNKNOWN";
    }

    return msg_type_names[type];
}

size_t ipc_msg_size(ipc_msg_type_t type)
{
    switch (type) {
    case IPC_MSG_FILE_START:
        return sizeof(struct ipc_msg_file_start);
    case IPC_MSG_FILE_DATA:
        return sizeof(struct ipc_msg_file_data); /* + variable data */
    case IPC_MSG_FILE_END:
        return sizeof(struct ipc_msg_file_end);
    case IPC_MSG_FILE_COMPLETE:
        return sizeof(struct ipc_msg_file_complete);
    case IPC_MSG_FLOW_EXPIRE:
        return sizeof(struct ipc_msg_flow_expire);
    case IPC_MSG_ERROR:
        return sizeof(struct ipc_msg_error);
    default:
        return 0;
    }
}