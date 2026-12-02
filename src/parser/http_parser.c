/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * http_parser.c - HTTP Protocol Parser Implementation
 */

#include <string.h>
#include <stdlib.h>

#include "http_parser.h"
#include "common/utils.h"
#include "common/log.h"

/* ============================================================================
 * Internal Types
 * ============================================================================ */

/* Header fields shared by the request and response parsers */
struct http_hdr_fields {
    char content_type[DPI_MAX_CONTENT_TYPE_LEN];
    char boundary[DPI_MAX_HTTP_BOUNDARY_LEN];
    char host[DPI_MAX_HOST_LEN];
    char filename[DPI_MAX_HTTP_FILENAME_LEN];
    uint64_t content_length;
    bool chunked;
    bool has_content_length;
    bool has_content_disposition;
    bool is_multipart;
};

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

/**
 * @brief Find HTTP body offset
 */
static int find_http_body(const uint8_t *data, uint32_t len, uint32_t *body_offset)
{
    const char *ptr = (const char *)data;
    const char *header_end;
    uint32_t offset;

    if (len < 4) {
        return -DPI_EINVAL;
    }

    /* Find end of headers (\r\n\r\n or \n\n) */
    header_end = strstr(ptr, "\r\n\r\n");
    if (header_end != NULL) {
        offset = (header_end - ptr) + 4;
    } else {
        header_end = strstr(ptr, "\n\n");
        if (header_end != NULL) {
            offset = (header_end - ptr) + 2;
        } else {
            /* No body separator found */
            return -DPI_EINVAL;
        }
    }

    /* offset == len means headers-only with an empty body (e.g. GET) */
    if (offset > len) {
        return -DPI_EINVAL;
    }

    *body_offset = offset;
    return DPI_SUCCESS;
}

/**
 * @brief Extract the multipart boundary parameter from a Content-Type line
 *
 * Handles quoted ("...") and bare values; bare values end at ';'.
 */
static void extract_boundary(const char *line, char *out, size_t size)
{
    const char *b = strcasestr(line, "boundary=");
    const char *end;

    if (b == NULL || size == 0) {
        return;
    }
    b += strlen("boundary=");

    if (*b == '"') {
        b++;
        end = strchr(b, '"');
        if (end == NULL) {
            return;
        }
    } else {
        end = strchr(b, ';');
        if (end == NULL) {
            end = b + strlen(b);
        }
    }

    if ((size_t)(end - b) + 1 > size) {
        end = b + size - 1;
    }
    memcpy(out, b, (size_t)(end - b));
    out[end - b] = '\0';
}

/**
 * @brief Extract "param=value" from a header line
 *
 * Value may be quoted ("...") or bare; a bare value ends at ';'
 * (';' separates header parameters per RFC 6266, so it wins over
 * spaces in the value). Writes a NUL-terminated value to out.
 * @return true when the parameter was present.
 */
static bool extract_header_param(const char *line, const char *param,
                                 char *out, size_t size)
{
    const char *v = strcasestr(line, param);
    const char *end;
    size_t plen = strlen(param);

    if (v == NULL || size == 0) {
        return false;
    }
    v += plen;

    if (*v == '"') {
        v++;
        end = strchr(v, '"');
        if (end == NULL) {
            return false;
        }
    } else {
        end = strchr(v, ';');
        if (end == NULL) {
            end = v + strlen(v);
        }
    }

    if ((size_t)(end - v) + 1 > size) {
        end = v + size - 1;
    }
    memcpy(out, v, (size_t)(end - v));
    out[end - v] = '\0';
    return true;
}

/**
 * @brief Parse header lines until the blank line (or input end)
 *
 * Shared by the request and response parsers. Stops at the empty line
 * separating headers from the body, or when input runs out (the caller
 * decides whether that is acceptable via find_http_body).
 */
static void parse_header_lines(const char *ptr, const char *end,
                               struct http_hdr_fields *f)
{
    const char *line_start, *line_end;
    char line[512];

    while (ptr < end) {
        size_t line_len;

        line_start = ptr;
        line_end = memchr(ptr, '\n', (size_t)(end - ptr));
        if (line_end == NULL) {
            break;
        }

        /* Extract line (skip \r\n) */
        line_len = (size_t)(line_end - line_start);
        if (line_len > 0 && line_start[line_len - 1] == '\r') {
            line_len--;
        }

        if (line_len == 0) {
            /* End of headers */
            break;
        }

        /* Copy line and null-terminate */
        if (line_len >= sizeof(line)) {
            line_len = sizeof(line) - 1;
        }
        memcpy(line, line_start, line_len);
        line[line_len] = '\0';

        /* Parse Host */
        if (strncasecmp(line, "Host:", 5) == 0) {
            char *start = line + 5;
            while (*start == ' ') start++;
            dpi_strlcpy(f->host, start, sizeof(f->host));
        }
        /* Parse Content-Length */
        else if (strncasecmp(line, "Content-Length:", 15) == 0) {
            f->content_length = strtoull(line + 15, NULL, 10);
            f->has_content_length = true;
        }
        /* Parse Content-Type (with multipart boundary) */
        else if (strncasecmp(line, "Content-Type:", 13) == 0) {
            char *start = line + 13;
            while (*start == ' ') start++;
            dpi_strlcpy(f->content_type, start, sizeof(f->content_type));
            /* Remove trailing parameters */
            char *semi = strchr(f->content_type, ';');
            if (semi) *semi = '\0';
            /* Multipart boundary */
            if (strncasecmp(f->content_type, "multipart/", 10) == 0) {
                f->is_multipart = true;
                extract_boundary(line, f->boundary, sizeof(f->boundary));
            }
        }
        /* Parse Content-Disposition for filename */
        else if (strncasecmp(line, "Content-Disposition:", 20) == 0) {
            f->has_content_disposition = true;
            extract_header_param(line, "filename=", f->filename,
                                 sizeof(f->filename));
        }
        /* Check for Transfer-Encoding: chunked */
        else if (strncasecmp(line, "Transfer-Encoding:", 18) == 0) {
            if (strcasestr(line + 18, "chunked") != NULL) {
                f->chunked = true;
            }
        }

        ptr = line_end + 1;
    }
}

/* ============================================================================
 * Public Interface
 * ============================================================================ */

int parse_http_response(const uint8_t *data, uint32_t len,
                        proto_http_response_t *resp)
{
    const char *ptr = (const char *)data;
    const char *line_end;
    struct http_hdr_fields fields;
    int ret;

    if (data == NULL || resp == NULL) {
        return -DPI_EINVAL;
    }

    if (len < 16) {
        return -DPI_EINVAL;
    }

    /* Initialize output */
    memset(resp, 0, sizeof(proto_http_response_t));
    memset(&fields, 0, sizeof(fields));

    /* Parse status line: HTTP/1.1 XXX Reason */
    line_end = memchr(ptr, '\n', len);
    if (line_end == NULL) {
        return -DPI_EINVAL;
    }

    /* Extract status code from status line */
    if (len >= 12 && strncmp(ptr, "HTTP/", 5) == 0) {
        /* Find the status code after "HTTP/x.x " */
        const char *status_start = ptr + 5;
        /* Skip version digit and dot (e.g., "1.1") */
        while (status_start < line_end && *status_start != ' ') {
            status_start++;
        }
        /* Skip spaces */
        while (status_start < line_end && *status_start == ' ') {
            status_start++;
        }
        /* Parse 3-digit status code */
        if (status_start + 3 <= line_end &&
            status_start[0] >= '0' && status_start[0] <= '9' &&
            status_start[1] >= '0' && status_start[1] <= '9' &&
            status_start[2] >= '0' && status_start[2] <= '9') {
            resp->status_code = (status_start[0] - '0') * 100 +
                                (status_start[1] - '0') * 10 +
                                (status_start[2] - '0');
        }
    }

    /* Parse headers */
    parse_header_lines(line_end + 1, ptr + len, &fields);

    resp->content_length = fields.content_length;
    resp->has_content_length = fields.has_content_length;
    resp->has_content_disposition = fields.has_content_disposition;
    resp->chunked = fields.chunked;
    resp->is_multipart = fields.is_multipart;
    dpi_strlcpy(resp->content_type, fields.content_type,
                sizeof(resp->content_type));
    dpi_strlcpy(resp->filename, fields.filename, sizeof(resp->filename));
    dpi_strlcpy(resp->boundary, fields.boundary, sizeof(resp->boundary));

    /* Find body offset */
    ret = find_http_body(data, len, &resp->body_offset);
    if (ret != DPI_SUCCESS) {
        return ret;
    }

    return DPI_SUCCESS;
}

int parse_http_request(const uint8_t *data, uint32_t len,
                       proto_http_request_t *req)
{
    const char *ptr = (const char *)data;
    const char *line_end, *token;
    struct http_hdr_fields fields;
    int ret;

    if (data == NULL || req == NULL) {
        return -DPI_EINVAL;
    }

    if (len < 16) {
        return -DPI_EINVAL;
    }

    /* Initialize output */
    memset(req, 0, sizeof(proto_http_request_t));
    memset(&fields, 0, sizeof(fields));

    /* Parse request line: METHOD URI HTTP/x.x */
    line_end = memchr(ptr, '\n', len);
    if (line_end == NULL) {
        return -DPI_EINVAL;
    }

    /* Method: token before the first space */
    token = ptr;
    while (ptr < line_end && *ptr != ' ' && *ptr != '\r') {
        ptr++;
    }
    if (ptr == token || ptr >= line_end || *ptr != ' ') {
        return -DPI_EINVAL;
    }
    dpi_strlcpy(req->method, token,
                (size_t)(ptr - token) + 1 < sizeof(req->method) ?
                (size_t)(ptr - token) + 1 : sizeof(req->method));

    /* URI: token after the spaces */
    while (ptr < line_end && *ptr == ' ') {
        ptr++;
    }
    token = ptr;
    while (ptr < line_end && *ptr != ' ' && *ptr != '\r') {
        ptr++;
    }
    if (ptr == token) {
        return -DPI_EINVAL;
    }
    /* RFC 7230 request-target: origin-form starts with '/', asterisk-form
     * is '*'. Anything else (e.g. mistaking the version token for the
     * URI when the target is missing) is not a valid request line. */
    if (*token != '/' && *token != '*') {
        return -DPI_EINVAL;
    }
    dpi_strlcpy(req->uri, token,
                (size_t)(ptr - token) + 1 < sizeof(req->uri) ?
                (size_t)(ptr - token) + 1 : sizeof(req->uri));

    /* Parse headers */
    parse_header_lines(line_end + 1, (const char *)data + len, &fields);

    req->content_length = fields.content_length;
    req->has_content_length = fields.has_content_length;
    req->chunked = fields.chunked;
    req->is_multipart = fields.is_multipart;
    dpi_strlcpy(req->host, fields.host, sizeof(req->host));
    dpi_strlcpy(req->content_type, fields.content_type,
                sizeof(req->content_type));
    dpi_strlcpy(req->boundary, fields.boundary, sizeof(req->boundary));

    /* Find body offset */
    ret = find_http_body(data, len, &req->body_offset);
    if (ret != DPI_SUCCESS) {
        return ret;
    }

    return DPI_SUCCESS;
}

int decode_http_chunked(const uint8_t *data, uint32_t len,
                        uint8_t *out, uint32_t out_cap,
                        uint32_t *out_len, uint32_t *consumed)
{
    uint32_t pos = 0;
    uint32_t written = 0;

    /* Pure function: no partial state on failure */
    if (out_len != NULL) {
        *out_len = 0;
    }
    if (consumed != NULL) {
        *consumed = 0;
    }

    if (data == NULL || out_len == NULL || consumed == NULL) {
        return -DPI_EINVAL;
    }
    if (out == NULL && out_cap > 0) {
        return -DPI_EINVAL;
    }

    for (;;) {
        uint32_t size = 0;
        int digits = 0;

        /* Chunk-size line: HEXDIG[;ext] line-ending */
        while (pos < len && data[pos] != '\r' && data[pos] != '\n') {
            char c = (char)data[pos];
            int v;

            if (c == ';') {
                /* Chunk extension: skip to line ending */
                while (pos < len && data[pos] != '\r' && data[pos] != '\n') {
                    pos++;
                }
                break;
            }
            if (c >= '0' && c <= '9') {
                v = c - '0';
            } else if (c >= 'a' && c <= 'f') {
                v = c - 'a' + 10;
            } else if (c >= 'A' && c <= 'F') {
                v = c - 'A' + 10;
            } else {
                return -DPI_EINVAL;
            }
            if (digits >= 8) {
                return -DPI_EINVAL;
            }
            size = size * 16 + (uint32_t)v;
            digits++;
            pos++;
        }
        if (digits == 0) {
            return -DPI_EINVAL;
        }

        /* Line ending after the size */
        if (pos < len && data[pos] == '\r') {
            pos++;
        }
        if (pos >= len) {
            return -DPI_EAGAIN;
        }
        if (data[pos] != '\n') {
            return -DPI_EINVAL;
        }
        pos++;

        if (size == 0) {
            /* Terminating chunk: everything after (trailers, final
             * CRLF) is consumed; its content carries no extracted
             * information */
            *out_len = written;
            *consumed = len;
            return DPI_SUCCESS;
        }

        /* Chunk payload */
        if (pos + size > len) {
            return -DPI_EAGAIN;
        }
        if (out != NULL && written + size > out_cap) {
            return -DPI_EOVERFLOW;
        }
        if (out != NULL) {
            memcpy(out + written, data + pos, size);
        }
        written += size;
        pos += size;

        /* Line ending after the payload */
        if (pos < len && data[pos] == '\r') {
            pos++;
        }
        if (pos >= len) {
            return -DPI_EAGAIN;
        }
        if (data[pos] != '\n') {
            return -DPI_EINVAL;
        }
        pos++;
    }
}

/* ============================================================================
 * Incremental Chunked Decoder (streaming)
 * ============================================================================ */

/**
 * @brief Parse one chunk-size line ("5a;ext=1\r\n")
 *
 * @param line_len Output: total line length including the line ending
 * @return DPI_SUCCESS; -DPI_EINVAL when no complete line is present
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

void http_chunked_decoder_init(http_chunked_decoder_t *d)
{
    memset(d, 0, sizeof(*d));
}

int http_chunked_decoder_feed(http_chunked_decoder_t *d,
                              const uint8_t *data, uint32_t len,
                              http_chunked_emit_cb emit, void *user,
                              bool *complete)
{
    const uint8_t *ptr = data;
    const uint8_t *end = data + len;
    uint32_t chunk_size, line_len;
    int ret;

    if (d == NULL || emit == NULL || complete == NULL ||
        (data == NULL && len > 0)) {
        return -DPI_EINVAL;
    }
    *complete = false;

    /* Finish a chunk-size line buffered from the previous feed */
    if (d->partial_len > 0) {
        uint32_t old_partial = d->partial_len;
        uint32_t needed = sizeof(d->partial_buf) - old_partial;
        uint32_t available = len;

        if (available > needed) {
            available = needed;
        }

        memcpy(d->partial_buf + old_partial, data, available);
        d->partial_len += available;

        ret = http_parse_chunk_size(d->partial_buf, d->partial_len,
                                    &chunk_size, &line_len);
        if (ret == DPI_SUCCESS) {
            d->chunk_remaining = chunk_size;
            d->in_chunk_data = true;
            d->partial_len = 0;

            if (chunk_size == 0) {
                d->last_chunk_seen = true;
                *complete = true;
                return DPI_SUCCESS;
            }

            /* The size line spans the old buffer plus the first
             * (line_len - old_partial) bytes of this packet; resume
             * after exactly those (using `available` here would
             * swallow payload bytes when the packet carried more
             * than the line needed) */
            ptr = data + (line_len - old_partial);
        } else {
            /* Still incomplete */
            return -DPI_EAGAIN;
        }
    }

    while (ptr < end) {
        if (!d->in_chunk_data || d->chunk_remaining == 0) {
            /* Parse next chunk size */
            ret = http_parse_chunk_size(ptr, (uint32_t)(end - ptr),
                                        &chunk_size, &line_len);
            if (ret != DPI_SUCCESS) {
                /* Incomplete - buffer for next feed */
                uint32_t remaining = (uint32_t)(end - ptr);
                if (remaining < sizeof(d->partial_buf)) {
                    memcpy(d->partial_buf, ptr, remaining);
                    d->partial_len = remaining;
                }
                return -DPI_EAGAIN;
            }

            ptr += line_len;
            d->chunk_remaining = chunk_size;
            d->in_chunk_data = true;

            if (chunk_size == 0) {
                /* Last chunk */
                d->last_chunk_seen = true;
                *complete = true;
                return DPI_SUCCESS;
            }
        }

        /* Emit chunk payload */
        if (d->chunk_remaining > 0) {
            uint32_t available = (uint32_t)(end - ptr);
            uint32_t to_emit = d->chunk_remaining;

            if (to_emit > available) {
                to_emit = available;
            }

            if (to_emit > 0) {
                ret = emit(ptr, to_emit, user);
                if (ret != DPI_SUCCESS) {
                    return ret;
                }

                d->total_bytes += to_emit;
                ptr += to_emit;
                d->chunk_remaining -= to_emit;

                /* Skip trailing \r\n after chunk data */
                if (d->chunk_remaining == 0 && ptr + 2 <= end) {
                    if (ptr[0] == '\r' && ptr[1] == '\n') {
                        ptr += 2;
                        d->in_chunk_data = false;
                    }
                }
            }
        }
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Multipart Body Parsing
 * ============================================================================ */

/**
 * @brief Parse one part's header block
 *
 * Parses Content-Disposition (name/filename) and Content-Type lines
 * within [ptr, hdr_end).
 */
static void parse_part_headers(const char *ptr, const char *hdr_end,
                               proto_multipart_part_t *part)
{
    const char *line_start, *line_end;
    char line[512];

    while (ptr < hdr_end) {
        size_t line_len;

        line_start = ptr;
        line_end = memchr(ptr, '\n', (size_t)(hdr_end - ptr));
        if (line_end == NULL) {
            break;
        }

        line_len = (size_t)(line_end - line_start);
        if (line_len > 0 && line_start[line_len - 1] == '\r') {
            line_len--;
        }
        if (line_len == 0) {
            /* Blank line: end of the part header block */
            break;
        }

        if (line_len >= sizeof(line)) {
            line_len = sizeof(line) - 1;
        }
        memcpy(line, line_start, line_len);
        line[line_len] = '\0';

        if (strncasecmp(line, "Content-Disposition:", 20) == 0) {
            extract_header_param(line, "name=", part->name,
                                 sizeof(part->name));
            if (extract_header_param(line, "filename=", part->filename,
                                     sizeof(part->filename))) {
                part->has_filename = true;
            }
        } else if (strncasecmp(line, "Content-Type:", 13) == 0) {
            char *start = line + 13;
            while (*start == ' ') start++;
            dpi_strlcpy(part->content_type, start,
                        sizeof(part->content_type));
            char *semi = strchr(part->content_type, ';');
            if (semi) *semi = '\0';
        }

        ptr = line_end + 1;
    }
}

int find_multipart_file_part(const uint8_t *data, uint32_t len,
                             const char *boundary,
                             proto_multipart_part_t *part)
{
    char delim[DPI_MAX_HTTP_BOUNDARY_LEN + 4];      /* "--" + boundary */
    char body_end_delim[DPI_MAX_HTTP_BOUNDARY_LEN + 6]; /* CRLF + "--" + boundary */
    size_t delim_len, body_end_len;
    const char *ptr, *end;
    const char *d;

    if (data == NULL || part == NULL || boundary == NULL ||
        boundary[0] == '\0') {
        return -DPI_EINVAL;
    }

    memset(part, 0, sizeof(proto_multipart_part_t));

    end = (const char *)data + len;
    snprintf(delim, sizeof(delim), "--%s", boundary);
    delim_len = strlen(delim);
    snprintf(body_end_delim, sizeof(body_end_delim), "\r\n--%s", boundary);
    body_end_len = strlen(body_end_delim);

    /* First boundary delimiter (skips any preamble) */
    d = memmem(data, len, delim, delim_len);
    if (d == NULL) {
        return -DPI_EINVAL;
    }

    ptr = d + delim_len;
    for (;;) {
        const char *hdr_end, *body_start, *hit;
        size_t remain;

        memset(part, 0, sizeof(proto_multipart_part_t));

        /* Boundary line ending: skip transport padding, accept CRLF
         * and bare LF; "--" right after the boundary text marks the
         * final delimiter */
        while (ptr < end && *ptr == ' ') ptr++;
        if (ptr < end && *ptr == '\r') ptr++;
        if (ptr >= end) return -DPI_EINVAL;
        if (*ptr == '-') {
            return -DPI_ENOENT;
        }
        if (*ptr != '\n') return -DPI_EINVAL;
        ptr++;

        /* Part header block: up to the blank line. The parse range
         * extends to the whole remaining input — parse_part_headers
         * stops at the blank line, so the last header line's ending
         * is always inside the range (a [ptr, hdr_end) range would
         * chop the final CRLF and silently drop the last line). */
        hdr_end = memmem(ptr, (size_t)(end - ptr), "\r\n\r\n", 4);
        if (hdr_end != NULL) {
            body_start = hdr_end + 4;
        } else {
            hdr_end = memmem(ptr, (size_t)(end - ptr), "\n\n", 2);
            if (hdr_end == NULL) {
                return -DPI_EINVAL;
            }
            body_start = hdr_end + 2;
        }

        parse_part_headers(ptr, end, part);

        /* Part body ends at the CRLF preceding the next delimiter */
        remain = (size_t)(end - body_start);
        hit = memmem(body_start, remain, body_end_delim, body_end_len);
        if (hit == NULL && remain >= delim_len &&
            strncmp(body_start, delim, delim_len) == 0) {
            /* Empty part body: delimiter directly after the blank line */
            hit = body_start;
        }

        part->body_offset = (uint32_t)(body_start - (const char *)data);
        if (part->has_filename) {
            if (hit != NULL) {
                part->body_len = (uint32_t)(hit - body_start);
            } else {
                /* Truncated input (streaming): the body extends to the
                 * end of the available data */
                part->body_len = (uint32_t)remain;
            }
            return DPI_SUCCESS;
        }
        if (hit == NULL) {
            /* Input ends mid-part and this part carries no file: no
             * file part is reachable */
            return -DPI_ENOENT;
        }

        /* Not a file part: resume right after the consumed delimiter
         * ("--" + boundary), where the loop expects to be */
        ptr = (hit == body_start) ? body_start + delim_len
                                  : hit + body_end_len;
    }
}

