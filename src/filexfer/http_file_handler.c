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
 * @brief Phase of the multipart upload stream
 */
typedef enum http_upload_phase {
    UPLOAD_PHASE_DATA = 0,   /**< Inside a file part body */
    UPLOAD_PHASE_HEADERS,    /**< Collecting the headers of the next part */
    UPLOAD_PHASE_FIELD,      /**< Inside a non-file form field (dropped) */
} http_upload_phase_t;

/**
 * @brief HTTP handler transfer state
 *
 * Maintained across multiple data packets for incremental processing
 * of chunked downloads and multipart upload part bodies.
 */
typedef struct http_chunked_state {
    http_xfer_mode_t mode;           /**< Pipeline mode */

    /* Chunked mode: decoding state lives in the shared parser layer */
    http_chunked_decoder_t decoder;  /**< Incremental chunked decoder */

    /* Upload mode */
    char boundary[DPI_MAX_HTTP_BOUNDARY_LEN];   /**< Boundary (without "--") */
    uint32_t boundary_len;
    /* Tail of the stream that may contain a partial delimiter; holds
     * up to (delimiter total length - 1) bytes across packets */
    uint8_t tail_buf[DPI_MAX_HTTP_BOUNDARY_LEN + 4];
    uint32_t tail_len;

    /* Multi-part upload tracking */
    http_upload_phase_t upload_phase;   /**< Current part phase (0 = DATA) */
    char hdr_buf[512];                  /**< Part headers collected so far */
    uint32_t hdr_len;
    bool has_pending_info;              /**< next_file_info payload ready */
    file_transfer_response_info_t pending_info;
    uint8_t *backlog;                   /**< Unconsumed stream after a switch */
    uint32_t backlog_len;
    uint32_t backlog_cap;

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
 * @brief next_file_info: metadata of the file part that follows a
 *        FILE_PROCESS_FILE_SWITCH
 */
static int http_next_file_info(void *state,
                               file_transfer_response_info_t *info)
{
    http_chunked_state_t *s = (http_chunked_state_t *)state;

    if (s == NULL || info == NULL) {
        return -DPI_EINVAL;
    }
    if (!s->has_pending_info) {
        return -DPI_ENOENT;
    }
    *info = s->pending_info;
    s->has_pending_info = false;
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
    http_chunked_state_t *s = (http_chunked_state_t *)state;

    if (s != NULL) {
        free(s->backlog);
        free(s);
    }
}

/**
 * @brief Reset HTTP handler state
 */
static void http_reset_state(void *state)
{
    http_chunked_state_t *s = (http_chunked_state_t *)state;

    if (s != NULL) {
        free(s->backlog);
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
 * @brief Append bytes to the switch backlog
 *
 * The backlog holds the stream after a FILE_SWITCH until the detector
 * opened the next transfer and triggers the flush.
 */
static void http_upload_backlog_append(http_chunked_state_t *s,
                                       const uint8_t *data, uint32_t len)
{
    uint8_t *nb;
    uint32_t ncap;

    if (len == 0) {
        return;
    }
    if (s->backlog_len + len > s->backlog_cap) {
        ncap = s->backlog_cap ? s->backlog_cap : 256;
        while (ncap < s->backlog_len + len) {
            ncap *= 2;
        }
        nb = realloc(s->backlog, ncap);
        if (nb == NULL) {
            LOG_ERROR("%s", "Backlog realloc failed, dropping queued bytes");
            s->backlog_len = 0;
            return;
        }
        s->backlog = nb;
        s->backlog_cap = ncap;
    }
    memcpy(s->backlog + s->backlog_len, data, len);
    s->backlog_len += len;
}

/* Forward declaration: phases feed each other */
static file_process_result_t http_upload_feed_headers(http_chunked_state_t *s,
                                                      const uint8_t *data,
                                                      uint32_t len);

/**
 * @brief Scan the stream for the delimiter, forwarding (or dropping)
 *        bytes before it
 *
 * Shared by the file-data phase (emit enabled) and the form-field
 * phase (emit disabled). On a delimiter hit the delimiter is consumed
 * and the rest of the stream moves to the headers phase.
 */
static file_process_result_t http_upload_scan(http_chunked_state_t *s,
                                              const uint8_t *data, uint32_t len,
                                              bool do_emit,
                                              file_data_callback cb, void *user)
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
            uint32_t need = delim_total - (front - hit_rel);

            if (do_emit) {
                /* Tail bytes before the match are data */
                ret = http_upload_emit(s, cb, user,
                                       s->tail_buf, hit_rel, NULL, 0);
                if (ret != DPI_SUCCESS) {
                    return FILE_PROCESS_ERROR;
                }
            }
            s->tail_len = 0;
            return http_upload_feed_headers(s, data + need, len - need);
        }
    }

    /* 2) Full delimiter inside this packet */
    {
        const uint8_t *hit = memmem(data, len, delim, delim_total);
        if (hit != NULL) {
            uint32_t off = (uint32_t)(hit - data);

            if (do_emit) {
                /* Pending tail bytes are pure data now */
                ret = http_upload_emit(s, cb, user,
                                       s->tail_buf, s->tail_len, data, off);
                if (ret != DPI_SUCCESS) {
                    return FILE_PROCESS_ERROR;
                }
            }
            s->tail_len = 0;
            return http_upload_feed_headers(s, data + off + delim_total,
                                            len - off - delim_total);
        }
    }

    /* 3) No delimiter in sight: forward (or drop) everything except
     *    the trailing reserve bytes, which stay cached as the tail */
    {
        uint32_t avail = s->tail_len + len;
        if (avail >= reserve) {
            uint32_t emit_total = avail - reserve;
            if (emit_total <= s->tail_len) {
                uint32_t tail_rest = s->tail_len - emit_total;
                uint32_t take = reserve - tail_rest;
                if (take > len) take = len;
                if (do_emit) {
                    ret = http_upload_emit(s, cb, user,
                                           s->tail_buf, emit_total, NULL, 0);
                    if (ret != DPI_SUCCESS) {
                        return FILE_PROCESS_ERROR;
                    }
                }
                memmove(s->tail_buf, s->tail_buf + emit_total, tail_rest);
                memcpy(s->tail_buf + tail_rest, data, take);
                s->tail_len = tail_rest + take;
            } else {
                uint32_t from_data = emit_total - s->tail_len;
                if (do_emit) {
                    ret = http_upload_emit(s, cb, user,
                                           s->tail_buf, s->tail_len,
                                           data, from_data);
                    if (ret != DPI_SUCCESS) {
                        return FILE_PROCESS_ERROR;
                    }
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
 * @brief Collect the headers of the next part
 *
 * The stream right after a delimiter starts with either "--" (final
 * boundary), the delimiter line's trailing CRLF, or part headers
 * directly. Headers are collected until the empty line; a filename=
 * parameter switches to a new file, without one the part is a plain
 * form field whose body gets dropped.
 */
static file_process_result_t http_upload_feed_headers(http_chunked_state_t *s,
                                                      const uint8_t *data,
                                                      uint32_t len)
{
    const uint8_t *p = data;
    const uint8_t *end = data + len;
    bool headers_done = false;

    /* Final boundary marker: stream starts with "--" */
    if (s->hdr_len == 0 && (uint32_t)(end - p) >= 2 &&
        p[0] == '-' && p[1] == '-') {
        return FILE_PROCESS_COMPLETE;
    }
    if (s->hdr_len == 0 && p < end && p[0] == '-') {
        s->hdr_buf[s->hdr_len++] = '-';
        p++;
    }
    if (s->hdr_len == 1 && s->hdr_buf[0] == '-' && p < end) {
        if (p[0] == '-') {
            return FILE_PROCESS_COMPLETE;
        }
        s->hdr_buf[s->hdr_len++] = p[0];
        p++;
    }
    /* The delimiter line carries its own trailing CRLF (RFC 2046
     * transport padding); drop it so the part headers start clean */
    if (s->hdr_len == 0 && (uint32_t)(end - p) >= 2 &&
        p[0] == '\r' && p[1] == '\n') {
        p += 2;
    } else if (s->hdr_len == 1 && s->hdr_buf[0] == '\r' && p < end &&
               p[0] == '\n') {
        /* Same CRLF split across packets: discard both halves */
        s->hdr_len = 0;
        p++;
    }

    /* Collect header lines */
    while (p < end) {
        const uint8_t *nl = memchr(p, '\n', (uint32_t)(end - p));
        const uint8_t *line_end = nl ? nl + 1 : end;
        uint32_t seg = (uint32_t)(line_end - p);

        /* Empty line terminates the header block */
        if (nl != NULL && seg <= 2 &&
            (seg == 1 || (p[0] == '\r' && p[1] == '\n'))) {
            p = line_end;
            headers_done = true;
            break;
        }

        if (s->hdr_len + seg > sizeof(s->hdr_buf)) {
            /* Header overflow: treat as a plain form field part */
            s->hdr_len = 0;
            s->upload_phase = UPLOAD_PHASE_FIELD;
            return http_upload_scan(s, line_end,
                                    (uint32_t)(end - line_end), false,
                                    NULL, NULL);
        }
        memcpy(s->hdr_buf + s->hdr_len, p, seg);
        s->hdr_len += seg;
        p = line_end;
    }

    if (!headers_done) {
        return FILE_PROCESS_NEED_MORE;
    }

    /* Parse the collected headers */
    {
        char filename[DPI_MAX_FILENAME_LEN] = "";
        char ctype[DPI_MAX_HTTP_FILENAME_LEN] = "";
        uint32_t off = 0;

        while (off < s->hdr_len) {
            const char *line = s->hdr_buf + off;
            const char *eol = memchr(line, '\n', s->hdr_len - off);
            uint32_t llen = eol ? (uint32_t)(eol - line) + 1
                                : s->hdr_len - off;

            if (filename[0] == '\0' &&
                http_header_param(line, "filename=", filename,
                                  sizeof(filename))) {
                /* keep scanning for Content-Type */
            } else if (ctype[0] == '\0' && llen > 13 &&
                       strncasecmp(line, "Content-Type:", 13) == 0) {
                const char *v = line + 13;
                const char *vend;
                uint32_t clen;

                while (v < line + llen && *v == ' ') {
                    v++;
                }
                vend = v;
                while (vend < line + llen && *vend != '\r' && *vend != '\n' &&
                       *vend != ';') {
                    vend++;
                }
                clen = (uint32_t)(vend - v);
                if (clen >= sizeof(ctype)) {
                    clen = sizeof(ctype) - 1;
                }
                memcpy(ctype, v, clen);
                ctype[clen] = '\0';
            }
            off += llen;
        }
        s->hdr_len = 0;

        if (filename[0] != '\0') {
            memset(&s->pending_info, 0, sizeof(s->pending_info));
            dpi_strlcpy(s->pending_info.filename, filename,
                        sizeof(s->pending_info.filename));
            dpi_strlcpy(s->pending_info.content_type,
                        ctype[0] != '\0' ? ctype : "application/octet-stream",
                        sizeof(s->pending_info.content_type));
            s->pending_info.direction = FILE_DIR_UPLOAD;
            s->pending_info.body_offset = 0;
            s->has_pending_info = true;
            s->upload_phase = UPLOAD_PHASE_DATA;
            http_upload_backlog_append(s, p, (uint32_t)(end - p));
            return FILE_PROCESS_FILE_SWITCH;
        }

        /* Plain form field: drop its body */
        s->upload_phase = UPLOAD_PHASE_FIELD;
        return http_upload_scan(s, p, (uint32_t)(end - p), false, NULL, NULL);
    }
}

/**
 * @brief Multipart upload pipeline entry: flushes a pending backlog
 *        first (data == NULL means flush-only, called by the detector
 *        right after it opened the next transfer)
 */
static file_process_result_t http_process_upload(http_chunked_state_t *s,
                                                 const uint8_t *data,
                                                 uint32_t len,
                                                 file_data_callback callback,
                                                 void *user)
{
    file_process_result_t ret;

    while (s->backlog_len > 0) {
        uint8_t *bl = s->backlog;
        uint32_t blen = s->backlog_len;

        s->backlog = NULL;
        s->backlog_len = 0;
        s->backlog_cap = 0;

        switch (s->upload_phase) {
        case UPLOAD_PHASE_HEADERS:
            ret = http_upload_feed_headers(s, bl, blen);
            break;
        case UPLOAD_PHASE_FIELD:
            ret = http_upload_scan(s, bl, blen, false, NULL, NULL);
            break;
        default:
            ret = http_upload_scan(s, bl, blen, true, callback, user);
            break;
        }
        free(bl);

        if (ret != FILE_PROCESS_OK) {
            return ret;
        }
        if (data == NULL) {
            return FILE_PROCESS_OK;
        }
    }

    if (data == NULL) {
        return FILE_PROCESS_OK;
    }

    switch (s->upload_phase) {
    case UPLOAD_PHASE_HEADERS:
        return http_upload_feed_headers(s, data, len);
    case UPLOAD_PHASE_FIELD:
        return http_upload_scan(s, data, len, false, NULL, NULL);
    default:
        return http_upload_scan(s, data, len, true, callback, user);
    }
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
    bool complete = false;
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

    /* Chunked mode: shared parser-layer incremental decoder */
    ret = http_chunked_decoder_feed(&s->decoder, data, len, callback,
                                    user, &complete);
    if (ret == -DPI_EAGAIN) {
        return FILE_PROCESS_NEED_MORE;
    }
    if (ret != DPI_SUCCESS) {
        LOG_ERROR("Chunked feed failed: %d", ret);
        return FILE_PROCESS_ERROR;
    }
    s->total_bytes = s->decoder.total_bytes;

    return complete ? FILE_PROCESS_COMPLETE : FILE_PROCESS_OK;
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
    .next_file_info = http_next_file_info,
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