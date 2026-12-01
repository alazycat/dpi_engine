/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * http_file_handler.c - HTTP File Transfer Handler Implementation
 *
 * Implements the file_protocol_handler interface for HTTP protocol.
 * Handles HTTP response parsing and chunked transfer encoding.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#include <ndpi/ndpi_api.h>

#include "file_protocol_handler.h"
#include "../metadata/proto_http.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * Chunked Encoding State
 * ============================================================================ */

/**
 * @brief Chunked transfer encoding decoder state
 *
 * This state is maintained across multiple data packets for incremental
 * chunked encoding processing.
 */
typedef struct http_chunked_state {
    uint32_t chunk_remaining;        /**< Bytes remaining in current chunk */
    bool in_chunk_data;              /**< Currently processing chunk data */
    bool last_chunk_seen;            /**< Final chunk (size=0) received */

    /* Partial data buffer for incomplete chunk size lines */
    uint8_t partial_buf[32];
    uint32_t partial_len;

    /* Statistics */
    uint64_t total_bytes;            /**< Total bytes decoded */
} http_chunked_state_t;

/* ============================================================================
 * Chunked Encoding Parsing (Single Implementation)
 * ============================================================================ */

/**
 * @brief Parse chunked encoding size line
 *
 * Parses a chunk size line in format: "HEXSIZE[;extensions]\r\n"
 * This is the canonical implementation - do not duplicate elsewhere.
 *
 * @param data Data starting at chunk size line
 * @param len Available data length
 * @param chunk_size Output: parsed chunk size (hex value)
 * @param line_len Output: total line length including \r\n
 * @return DPI_SUCCESS or -DPI_EINVAL if incomplete/invalid
 */
int http_parse_chunk_size(const uint8_t *data, uint32_t len,
                          uint32_t *chunk_size, uint32_t *line_len)
{
    const char *ptr = (const char *)data;
    const char *end;
    char size_str[16];
    size_t str_len;
    char *semi;

    if (len < 1) {
        return -DPI_EINVAL;
    }

    /* Find end of chunk size line */
    end = memchr(ptr, '\n', len);
    if (end == NULL) {
        /* Need more data - incomplete line */
        return -DPI_EINVAL;
    }

    /* Extract size string (before \r\n or \n) */
    str_len = end - ptr;
    if (str_len > 0 && ptr[str_len - 1] == '\r') {
        str_len--;
    }

    if (str_len >= sizeof(size_str)) {
        str_len = sizeof(size_str) - 1;
    }

    memcpy(size_str, ptr, str_len);
    size_str[str_len] = '\0';

    /* Strip chunk extensions (after semicolon) */
    semi = strchr(size_str, ';');
    if (semi != NULL) {
        *semi = '\0';
    }

    /* Parse hex chunk size */
    *chunk_size = (uint32_t)strtoul(size_str, NULL, 16);
    *line_len = (uint32_t)(end - ptr) + 1;  /* Include \n */

    return DPI_SUCCESS;
}

/* ============================================================================
 * Handler Implementation
 * ============================================================================ */

/**
 * @brief Check if data is HTTP response start
 */
static bool http_is_file_response_start(const uint8_t *data, uint32_t len)
{
    /* Check for HTTP response status line */
    if (len >= 5 && memcmp(data, "HTTP/", 5) == 0) {
        return true;
    }
    return false;
}

/**
 * @brief Parse HTTP response and extract file info
 */
static int http_parse_file_response(const uint8_t *data, uint32_t len,
                                    file_transfer_response_info_t *info)
{
    proto_http_response_t resp;
    int ret;

    if (data == NULL || info == NULL) {
        return -DPI_EINVAL;
    }

    /* Initialize output */
    memset(info, 0, sizeof(*info));

    /* Use existing HTTP response parser */
    ret = parse_http_response(data, len, &resp);
    if (ret != DPI_SUCCESS) {
        return ret;
    }

    /* Convert to file_transfer_response_info format */
    dpi_strlcpy(info->filename,
                resp.filename[0] ? resp.filename : "download.dat",
                sizeof(info->filename));
    dpi_strlcpy(info->content_type,
                resp.content_type[0] ? resp.content_type : "application/octet-stream",
                sizeof(info->content_type));

    info->expected_size = resp.content_length;
    info->has_expected_size = resp.has_content_length;
    info->is_chunked = resp.chunked;
    info->body_offset = resp.body_offset;
    info->direction = FILE_DIR_DOWNLOAD;  /* HTTP file detection is download */

    return DPI_SUCCESS;
}

/**
 * @brief Create HTTP handler state
 */
static void *http_create_state(void)
{
    http_chunked_state_t *state;

    state = calloc(1, sizeof(http_chunked_state_t));
    if (state == NULL) {
        LOG_ERROR("%s", "Failed to allocate HTTP chunked state");
        return NULL;
    }

    return state;
}

/**
 * @brief Destroy HTTP handler state
 */
static void http_destroy_state(void *state)
{
    if (state != NULL) {
        free(state);
    }
}

/**
 * @brief Reset HTTP handler state
 */
static void http_reset_state(void *state)
{
    http_chunked_state_t *s = (http_chunked_state_t *)state;

    if (s != NULL) {
        memset(s, 0, sizeof(*s));
    }
}

/**
 * @brief Process HTTP data (handles chunked encoding)
 */
static file_process_result_t http_process_data(void *state,
                                                const uint8_t *data, uint32_t len,
                                                file_data_callback callback,
                                                void *user)
{
    http_chunked_state_t *s = (http_chunked_state_t *)state;
    const uint8_t *ptr = data;
    const uint8_t *end = data + len;
    uint32_t chunk_size, line_len;
    int ret;

    if (s == NULL || callback == NULL) {
        return FILE_PROCESS_ERROR;
    }

    /* Process any partial data from previous call */
    if (s->partial_len > 0) {
        uint32_t needed = 32 - s->partial_len;  /* Max buffer size */
        uint32_t available = len;

        if (available > needed) {
            available = needed;
        }

        memcpy(s->partial_buf + s->partial_len, data, available);
        s->partial_len += available;

        /* Try to parse the complete line */
        ret = http_parse_chunk_size(s->partial_buf, s->partial_len,
                                    &chunk_size, &line_len);
        if (ret == DPI_SUCCESS) {
            s->chunk_remaining = chunk_size;
            s->in_chunk_data = true;
            s->partial_len = 0;

            if (chunk_size == 0) {
                s->last_chunk_seen = true;
                return FILE_PROCESS_COMPLETE;
            }

            ptr = data + available;
        } else {
            /* Still incomplete */
            return FILE_PROCESS_NEED_MORE;
        }
    }

    /* Process data */
    while (ptr < end) {
        if (!s->in_chunk_data || s->chunk_remaining == 0) {
            /* Parse next chunk size */
            ret = http_parse_chunk_size(ptr, end - ptr, &chunk_size, &line_len);
            if (ret != DPI_SUCCESS) {
                /* Incomplete - buffer for next call */
                uint32_t remaining = end - ptr;
                if (remaining < 32) {
                    memcpy(s->partial_buf, ptr, remaining);
                    s->partial_len = remaining;
                }
                return FILE_PROCESS_NEED_MORE;
            }

            ptr += line_len;
            s->chunk_remaining = chunk_size;
            s->in_chunk_data = true;

            if (chunk_size == 0) {
                /* Last chunk */
                s->last_chunk_seen = true;
                return FILE_PROCESS_COMPLETE;
            }
        }

        /* Process chunk data */
        if (s->chunk_remaining > 0) {
            uint32_t available = end - ptr;
            uint32_t to_process = s->chunk_remaining;

            if (to_process > available) {
                to_process = available;
            }

            if (to_process > 0) {
                /* Output file data via callback */
                ret = callback(ptr, to_process, user);
                if (ret != DPI_SUCCESS) {
                    LOG_ERROR("Callback failed: %d", ret);
                    return FILE_PROCESS_ERROR;
                }

                s->total_bytes += to_process;
                ptr += to_process;
                s->chunk_remaining -= to_process;

                /* Skip trailing \r\n after chunk data */
                if (s->chunk_remaining == 0 && ptr + 2 <= end) {
                    if (ptr[0] == '\r' && ptr[1] == '\n') {
                        ptr += 2;
                        s->in_chunk_data = false;
                    }
                }
            }
        }
    }

    return FILE_PROCESS_OK;
}

/* ============================================================================
 * Handler Instance
 * ============================================================================ */

/**
 * @brief HTTP file transfer handler instance
 *
 * This is the singleton handler for HTTP protocol file transfers.
 * Register with file_detector at initialization.
 */
const file_protocol_handler_t http_file_handler = {
    .protocol_id = NDPI_PROTOCOL_HTTP,

    .is_file_response_start = http_is_file_response_start,
    .parse_file_response = http_parse_file_response,
    .create_state = http_create_state,
    .destroy_state = http_destroy_state,
    .reset_state = http_reset_state,
    .process_data = http_process_data,

    .name = "http_file_handler",
};

/**
 * @brief Get HTTP file handler instance
 *
 * Convenience function for registration.
 *
 * @return Pointer to HTTP file handler
 */
const file_protocol_handler_t *http_file_handler_get(void)
{
    return &http_file_handler;
}