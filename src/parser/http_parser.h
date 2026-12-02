/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * http_parser.h - HTTP Protocol Parser Interface
 */

#ifndef PROTO_HTTP_H
#define PROTO_HTTP_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include "dpi_const.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * HTTP Response Parsing
 * ============================================================================ */

/**
 * @brief HTTP response header parsing result
 *
 * Contains extracted information from HTTP response headers.
 * Used by file detector and other modules that need to parse raw HTTP.
 */
typedef struct proto_http_response {
    /* Status line */
    uint16_t status_code;           /**< HTTP status code (200, 404, etc.) */

    /* Response headers */
    char content_type[DPI_MAX_CONTENT_TYPE_LEN];    /**< Content-Type value (stripped of parameters) */
    char filename[DPI_MAX_HTTP_FILENAME_LEN];       /**< Filename from Content-Disposition */
    uint64_t content_length;        /**< Content-Length value */

    /* Transfer encoding */
    bool chunked;                   /**< Transfer-Encoding: chunked */

    /* Parsing position */
    uint32_t body_offset;           /**< Offset to HTTP body start */

    /* Presence flags */
    bool has_content_length;        /**< Content-Length header present */
    bool has_content_disposition;   /**< Content-Disposition header present */
} proto_http_response_t;

/**
 * @brief Parse HTTP response headers
 *
 * Parses the status line and headers of an HTTP response.
 * Extracts Content-Type, Content-Disposition filename, Content-Length,
 * Transfer-Encoding, and calculates the body offset.
 *
 * @param data Raw HTTP response data
 * @param len Data length
 * @param resp Output: parsing result structure
 * @return DPI_SUCCESS on success, negative error code on failure
 *
 * @note This function does not parse the HTTP body.
 * @note Use body_offset to access the body in the original data.
 */
int parse_http_response(const uint8_t *data, uint32_t len,
                        proto_http_response_t *resp);

#ifdef __cplusplus
}
#endif

#endif /* PROTO_HTTP_H */