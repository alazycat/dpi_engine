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

    if (offset >= len) {
        return -DPI_EINVAL;
    }

    *body_offset = offset;
    return DPI_SUCCESS;
}

/* ============================================================================
 * Public Interface
 * ============================================================================ */

int parse_http_response(const uint8_t *data, uint32_t len,
                        proto_http_response_t *resp)
{
    const char *ptr = (const char *)data;
    const char *end = ptr + len;
    const char *line_start, *line_end;
    char line[512];
    int ret;

    if (data == NULL || resp == NULL) {
        return -DPI_EINVAL;
    }

    if (len < 16) {
        return -DPI_EINVAL;
    }

    /* Initialize output */
    memset(resp, 0, sizeof(proto_http_response_t));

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

    ptr = line_end + 1;

    /* Parse headers */
    while (ptr < end) {
        line_start = ptr;
        line_end = memchr(ptr, '\n', end - ptr);
        if (line_end == NULL) {
            break;
        }

        /* Extract line (skip \r\n) */
        size_t line_len = line_end - line_start;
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

        /* Parse Content-Length */
        if (strncasecmp(line, "Content-Length:", 15) == 0) {
            resp->content_length = strtoull(line + 15, NULL, 10);
            resp->has_content_length = true;
        }
        /* Parse Content-Type */
        else if (strncasecmp(line, "Content-Type:", 13) == 0) {
            char *start = line + 13;
            while (*start == ' ') start++;
            dpi_strlcpy(resp->content_type, start, sizeof(resp->content_type));
            /* Remove trailing parameters */
            char *semi = strchr(resp->content_type, ';');
            if (semi) *semi = '\0';
        }
        /* Parse Content-Disposition for filename */
        else if (strncasecmp(line, "Content-Disposition:", 20) == 0) {
            resp->has_content_disposition = true;
            const char *fn = strstr(line, "filename=");
            if (fn != NULL) {
                fn += 9;  /* Skip "filename=" */
                if (*fn == '"') {
                    fn++;
                    const char *end_quote = strchr(fn, '"');
                    if (end_quote) {
                        size_t fn_len = end_quote - fn;
                        dpi_strlcpy(resp->filename, fn,
                                    fn_len + 1 < sizeof(resp->filename) ?
                                    fn_len + 1 : sizeof(resp->filename));
                    }
                } else {
                    /* No quotes, take until the first parameter
                     * separator (';' separates header parameters per
                     * RFC 6266, so it wins over spaces in the value),
                     * or end of line */
                    const char *end_fn = strchr(fn, ';');
                    if (end_fn == NULL) {
                        end_fn = strchr(fn, ' ');
                    }
                    if (end_fn) {
                        size_t fn_len = end_fn - fn;
                        dpi_strlcpy(resp->filename, fn, fn_len + 1);
                    } else {
                        dpi_strlcpy(resp->filename, fn, sizeof(resp->filename));
                    }
                }
            }
        }
        /* Check for Transfer-Encoding: chunked */
        else if (strncasecmp(line, "Transfer-Encoding:", 18) == 0) {
            if (strcasestr(line + 18, "chunked") != NULL) {
                resp->chunked = true;
            }
        }

        ptr = line_end + 1;
    }

    /* Find body offset */
    ret = find_http_body(data, len, &resp->body_offset);
    if (ret != DPI_SUCCESS) {
        return ret;
    }

    return DPI_SUCCESS;
}