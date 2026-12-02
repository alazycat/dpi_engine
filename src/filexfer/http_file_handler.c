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
#include "parser/http_parser.h"
#include "common/log.h"
#include "common/utils.h"

/* ============================================================================
 * Handler Transfer State
 * ============================================================================ */

/**
 * @brief Pipeline mode selected by set_mode
 */
typedef enum http_xfer_mode {
    HTTP_MODE_NONE = 0,      /**< Not configured (no data expected) */
    HTTP_MODE_CHUNKED,       /**< Download with Transfer-Encoding: chunked */
    HTTP_MODE_UPLOAD,        /**< multipart upload part body passthrough */
} http_xfer_mode_t;

/**
 * @brief HTTP handler transfer state
 *
 * Maintained across multiple data packets for incremental processing
 * of chunked downloads and multipart upload part bodies.
 */
typedef struct http_chunked_state {
    http_xfer_mode_t mode;           /**< Pipeline mode */

    /* Chunked mode */
    uint32_t chunk_remaining;        /**< Bytes remaining in current chunk */
    bool in_chunk_data;              /**< Currently processing chunk data */
    bool last_chunk_seen;            /**< Final chunk (size=0) received */

    /* Partial data buffer for incomplete chunk size lines */
    uint8_t partial_buf[32];
    uint32_t partial_len;

    /* Upload mode */
    char boundary[DPI_MAX_HTTP_BOUNDARY_LEN];   /**< Boundary (without "--") */
    uint32_t boundary_len;
    /* Tail of the stream that may contain a partial delimiter; holds
     * up to (delimiter total length - 1) bytes across packets */
    uint8_t tail_buf[DPI_MAX_HTTP_BOUNDARY_LEN + 4];
    uint32_t tail_len;

    /* Statistics */
    uint64_t total_bytes;            /**< Total bytes decoded/forwarded */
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
 * @brief Check if data is a file transfer start (response or upload)
 */
static bool http_is_file_response_start(const struct dpi_flow_entry *flow,
                                        const uint8_t *data, uint32_t len)
{
    (void)flow;

    /* HTTP response status line */
    if (len >= 5 && memcmp(data, "HTTP/", 5) == 0) {
        return true;
    }
    /* HTTP upload request line (method + space; only POST carries a
     * body worth inspecting) */
    if (len >= 5 && memcmp(data, "POST ", 5) == 0) {
        return true;
    }
    return false;
}

/**
 * @brief Parse a multipart upload request and extract the file part
 */
static int http_parse_file_upload(const uint8_t *data, uint32_t len,
                                  file_transfer_response_info_t *info)
{
    proto_http_request_t req;
    proto_multipart_part_t part;
    int ret;

    ret = parse_http_request(data, len, &req);
    if (ret != DPI_SUCCESS) {
        return ret;
    }

    /* Only multipart POSTs can carry an uploaded file */
    if (!req.is_multipart || req.boundary[0] == '\0') {
        return -DPI_ENOENT;
    }

    ret = find_multipart_file_part(data + req.body_offset,
                                   len - req.body_offset,
                                   req.boundary, &part);
    if (ret != DPI_SUCCESS) {
        return ret;
    }

    dpi_strlcpy(info->filename,
                part.filename[0] ? part.filename : "upload.dat",
                sizeof(info->filename));
    dpi_strlcpy(info->content_type,
                part.content_type[0] ? part.content_type
                                     : "application/octet-stream",
                sizeof(info->content_type));
    dpi_strlcpy(info->boundary, req.boundary, sizeof(info->boundary));

    info->expected_size = 0;   /* part body has no explicit length */
    info->has_expected_size = false;
    info->is_chunked = false;
    info->body_offset = req.body_offset + part.body_offset;
    info->direction = FILE_DIR_UPLOAD;

    return DPI_SUCCESS;
}

/**
 * @brief Parse HTTP response or upload request and extract file info
 */
static int http_parse_file_response(const struct dpi_flow_entry *flow,
                                    const uint8_t *data, uint32_t len,
                                    file_transfer_response_info_t *info)
{
    proto_http_response_t resp;
    int ret;

    (void)flow;

    if (data == NULL || info == NULL) {
        return -DPI_EINVAL;
    }

    /* Initialize output */
    memset(info, 0, sizeof(*info));

    /* Upload request */
    if (len >= 5 && memcmp(data, "POST ", 5) == 0) {
        return http_parse_file_upload(data, len, info);
    }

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
    info->direction = FILE_DIR_DOWNLOAD;  /* HTTP response file detection is download */

    return DPI_SUCCESS;
}

/**
 * @brief set_mode: record the pipeline mode from parsed info
 */
static int http_set_mode(void *state, const file_transfer_response_info_t *info)
{
    http_chunked_state_t *s = (http_chunked_state_t *)state;

    if (s == NULL || info == NULL) {
        return -DPI_EINVAL;
    }

    memset(s, 0, sizeof(*s));

    if (info->boundary[0] != '\0') {
        s->mode = HTTP_MODE_UPLOAD;
        dpi_strlcpy(s->boundary, info->boundary, sizeof(s->boundary));
        s->boundary_len = (uint32_t)strlen(s->boundary);
    } else if (info->is_chunked) {
        s->mode = HTTP_MODE_CHUNKED;
    } else {
        s->mode = HTTP_MODE_NONE;
    }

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
 * @brief Emit pending data via callback (both segments optional)
 */
static int http_upload_emit(http_chunked_state_t *s, file_data_callback cb,
                            void *user, const uint8_t *a, uint32_t a_len,
                            const uint8_t *b, uint32_t b_len)
{
    int ret;

    if (a_len > 0) {
        ret = cb(a, a_len, user);
        if (ret != DPI_SUCCESS) {
            return ret;
        }
        s->total_bytes += a_len;
    }
    if (b_len > 0) {
        ret = cb(b, b_len, user);
        if (ret != DPI_SUCCESS) {
            return ret;
        }
        s->total_bytes += b_len;
    }
    return DPI_SUCCESS;
}

/**
 * @brief Forward multipart upload part body, stopping at the next
 *        boundary delimiter
 *
 * The part body has no explicit length: it ends at "\r\n--<boundary>".
 * Data is forwarded as it becomes unambiguously delimiter-free; the
 * last (delimiter length - 1) bytes are cached across packets so a
 * delimiter split between packets is still detected.
 *
 * Any next delimiter (final "--boundary--" or the start of another
 * part) completes the tracked file part.
 */
static file_process_result_t http_process_upload(http_chunked_state_t *s,
                                                 const uint8_t *data,
                                                 uint32_t len,
                                                 file_data_callback callback,
                                                 void *user)
{
    char delim[DPI_MAX_HTTP_BOUNDARY_LEN + 8];  /* "\r\n--" + boundary */
    uint32_t delim_total;   /* full delimiter length */
    uint32_t reserve;       /* tail bytes kept across packets */
    int ret;

    delim_total = s->boundary_len + 4;  /* "\r\n--" is 4 bytes */
    reserve = delim_total - 1;
    snprintf(delim, sizeof(delim), "\r\n--%s", s->boundary);

    /* 1) Delimiter split across the tail/packet boundary (these start
     *    earlier than any in-packet match, so they run first) */
    if (s->tail_len > 0 && len > 0) {
        uint8_t join[2 * (DPI_MAX_HTTP_BOUNDARY_LEN + 4)];
        uint32_t front = s->tail_len < reserve ? s->tail_len : reserve;
        uint32_t back = len < reserve ? len : reserve;
        const uint8_t *hit;

        memcpy(join, s->tail_buf + (s->tail_len - front), front);
        memcpy(join + front, data, back);
        hit = memmem(join, front + back, delim, delim_total);
        if (hit != NULL && (uint32_t)(hit - join) < front) {
            uint32_t hit_rel = (uint32_t)(hit - join);
            /* Tail bytes before the match are data; the rest of the
             * tail plus the first bytes of data form the delimiter */
            ret = http_upload_emit(s, callback, user,
                                   s->tail_buf, hit_rel, NULL, 0);
            if (ret != DPI_SUCCESS) {
                return FILE_PROCESS_ERROR;
            }
            s->tail_len = 0;
            return FILE_PROCESS_COMPLETE;
        }
    }

    /* 2) Full delimiter inside this packet */
    {
        const uint8_t *hit = memmem(data, len, delim, delim_total);
        if (hit != NULL) {
            uint32_t off = (uint32_t)(hit - data);
            /* Pending tail bytes are pure data now */
            ret = http_upload_emit(s, callback, user,
                                   s->tail_buf, s->tail_len, data, off);
            if (ret != DPI_SUCCESS) {
                return FILE_PROCESS_ERROR;
            }
            s->tail_len = 0;
            return FILE_PROCESS_COMPLETE;
        }
    }

    /* 3) No delimiter in sight: forward everything except the trailing
     *    reserve bytes, which stay cached as the new tail */
    {
        uint32_t avail = s->tail_len + len;
        if (avail >= reserve) {
            uint32_t emit_total = avail - reserve;
            if (emit_total <= s->tail_len) {
                uint32_t tail_rest = s->tail_len - emit_total;
                uint32_t take = reserve - tail_rest;
                if (take > len) take = len;
                ret = http_upload_emit(s, callback, user,
                                       s->tail_buf, emit_total, NULL, 0);
                if (ret != DPI_SUCCESS) {
                    return FILE_PROCESS_ERROR;
                }
                memmove(s->tail_buf, s->tail_buf + emit_total, tail_rest);
                memcpy(s->tail_buf + tail_rest, data, take);
                s->tail_len = tail_rest + take;
            } else {
                uint32_t from_data = emit_total - s->tail_len;
                ret = http_upload_emit(s, callback, user,
                                       s->tail_buf, s->tail_len,
                                       data, from_data);
                if (ret != DPI_SUCCESS) {
                    return FILE_PROCESS_ERROR;
                }
                memcpy(s->tail_buf, data + from_data, len - from_data);
                s->tail_len = len - from_data;
            }
        } else if (len > 0) {
            /* Append to the tail, dropping oldest overflow */
            uint32_t total = s->tail_len + len;
            if (total <= reserve) {
                memcpy(s->tail_buf + s->tail_len, data, len);
                s->tail_len = total;
            } else {
                uint32_t drop = total - reserve;
                memmove(s->tail_buf, s->tail_buf + drop,
                        s->tail_len - drop);
                s->tail_len -= drop;
                memcpy(s->tail_buf + s->tail_len, data, len);
                s->tail_len += len;
            }
        }
    }

    return FILE_PROCESS_OK;
}

/**
 * @brief Process HTTP data (dispatches by pipeline mode)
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

    if (s->mode == HTTP_MODE_UPLOAD) {
        return http_process_upload(s, data, len, callback, user);
    }
    if (s->mode == HTTP_MODE_NONE) {
        return FILE_PROCESS_OK;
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
    .set_mode = http_set_mode,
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