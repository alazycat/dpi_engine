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
    char boundary[DPI_MAX_HTTP_BOUNDARY_LEN];       /**< multipart boundary (if multipart) */
    uint64_t content_length;        /**< Content-Length value */

    /* Transfer encoding */
    bool chunked;                   /**< Transfer-Encoding: chunked */

    /* Parsing position */
    uint32_t body_offset;           /**< Offset to HTTP body start */

    /* Presence flags */
    bool has_content_length;        /**< Content-Length header present */
    bool has_content_disposition;   /**< Content-Disposition header present */
    bool is_multipart;              /**< Content-Type is multipart/ */
} proto_http_response_t;

/**
 * @brief Parse HTTP response headers
 *
 * Parses the status line and headers of an HTTP response.
 * Extracts Content-Type (with multipart boundary), Content-Disposition
 * filename, Content-Length, Transfer-Encoding, and calculates the body
 * offset.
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

/* ============================================================================
 * HTTP Request Parsing
 * ============================================================================ */

/**
 * @brief HTTP request header parsing result
 *
 * Contains extracted information from an HTTP request.
 * Used by upload detection and other modules that need to parse raw HTTP.
 */
typedef struct proto_http_request {
    /* Request line */
    char method[DPI_MAX_HTTP_METHOD_LEN];   /**< Request method (GET, POST, ...) */
    char uri[DPI_MAX_URL_LEN];              /**< Request URI */
    char host[DPI_MAX_HOST_LEN];            /**< Host header */

    /* Request headers */
    char content_type[DPI_MAX_CONTENT_TYPE_LEN];    /**< Content-Type value (stripped of parameters) */
    char boundary[DPI_MAX_HTTP_BOUNDARY_LEN];       /**< multipart boundary (if multipart) */
    uint64_t content_length;        /**< Content-Length value */

    /* Transfer encoding */
    bool chunked;                   /**< Transfer-Encoding: chunked */

    /* Parsing position */
    uint32_t body_offset;           /**< Offset to HTTP body start */

    /* Presence flags */
    bool has_content_length;        /**< Content-Length header present */
    bool is_multipart;              /**< Content-Type is multipart/ */
} proto_http_request_t;

/**
 * @brief Parse HTTP request headers
 *
 * Parses the request line and headers of an HTTP request.
 * Extracts method, URI, Host, Content-Type (with multipart boundary),
 * Content-Length, Transfer-Encoding, and calculates the body offset.
 * Tolerant of a missing HTTP/ version token (same as the response
 * parser); requires at least a method and URI token on the first line.
 *
 * @param data Raw HTTP request data
 * @param len Data length
 * @param req Output: parsing result structure
 * @return DPI_SUCCESS on success, negative error code on failure
 *
 * @note This function does not parse the HTTP body.
 */
int parse_http_request(const uint8_t *data, uint32_t len,
                       proto_http_request_t *req);

/* ============================================================================
 * Chunked Body Decoding
 * ============================================================================ */

/**
 * @brief Decode a chunked (Transfer-Encoding: chunked) body
 *
 * Reassembles hex-sized chunks into a contiguous buffer. Tolerates
 * chunk extensions ("5;ext=1") and trailing headers after the
 * terminating chunk. Line endings accept CRLF and bare LF.
 *
 * @param data Chunked body (starting at the first chunk-size line)
 * @param len Data length
 * @param out Output buffer (may be NULL to decode without storing,
 *            in which case out_cap is ignored)
 * @param out_cap Output buffer capacity
 * @param out_len Output: decoded bytes written to out (never exceeds out_cap)
 * @param consumed Output: input bytes consumed (complete only when
 *                DPI_SUCCESS is returned)
 * @return DPI_SUCCESS when the terminating chunk was reached;
 *         -DPI_EAGAIN if input ended mid-stream (partial decode);
 *         -DPI_EOVERFLOW when out_cap is exhausted (partial decode);
 *         -DPI_EINVAL on malformed chunk framing
 */
int decode_http_chunked(const uint8_t *data, uint32_t len,
                        uint8_t *out, uint32_t out_cap,
                        uint32_t *out_len, uint32_t *consumed);

/**
 * @brief Extract "param=value" from a header line
 *
 * Value may be quoted ("...") or bare; a bare value ends at ';'
 * (RFC 6266 parameter separator, wins over spaces). Writes a
 * NUL-terminated value to out.
 *
 * @return true when the parameter was present
 */
bool http_header_param(const char *line, const char *param,
                       char *out, size_t size);

/* ============================================================================
 * Incremental Chunked Decoder (streaming)
 * ============================================================================ */

/**
 * @brief Parse one chunk-size line ("5a;ext=1\r\n")
 *
 * @param data Line start
 * @param len Available data length
 * @param chunk_size Output: parsed chunk size (hex value)
 * @param line_len Output: total line length including the line ending
 * @return DPI_SUCCESS; -DPI_EINVAL when no complete line is present
 */
int http_parse_chunk_size(const uint8_t *data, uint32_t len,
                          uint32_t *chunk_size, uint32_t *line_len);

/**
 * @brief Data sink for decoded chunk payload
 *
 * @return DPI_SUCCESS to continue; negative error aborts the feed and
 *         is returned verbatim by http_chunked_decoder_feed
 */
typedef int (*http_chunked_emit_cb)(const uint8_t *data, uint32_t len,
                                    void *user);

/**
 * @brief Cross-packet incremental chunked decoder
 *
 * Streaming counterpart of decode_http_chunked: retains the parse
 * position across feed() calls so chunk frames split between TCP
 * segments decode correctly. Feeds the decoded payload to the emit
 * callback as soon as it is unambiguous.
 */
typedef struct http_chunked_decoder {
    uint32_t chunk_remaining;        /**< Bytes remaining in current chunk */
    bool in_chunk_data;              /**< Currently processing chunk data */
    bool last_chunk_seen;            /**< Final chunk (size=0) received */
    uint8_t partial_buf[32];         /**< Partial chunk-size line buffer */
    uint32_t partial_len;            /**< Bytes buffered in partial_buf */
    uint64_t total_bytes;            /**< Decoded payload bytes emitted */
} http_chunked_decoder_t;

/**
 * @brief (Re)initialize a decoder to the start of a chunked stream
 */
void http_chunked_decoder_init(http_chunked_decoder_t *d);

/**
 * @brief Feed the next packet of the chunked stream
 *
 * @param d Decoder state
 * @param data Packet payload
 * @param len Payload length
 * @param emit Decoded payload sink
 * @param user Opaque emit context
 * @param complete Output: true when the terminating chunk arrived
 * @return DPI_SUCCESS when the whole packet was consumed (check
 *         *complete); -DPI_EAGAIN when more data is needed to finish
 *         the current frame (packet partially consumed, remainder is
 *         buffered inside the decoder); a negative error from emit or
 *         -DPI_EINVAL on bad arguments/invalid state
 */
int http_chunked_decoder_feed(http_chunked_decoder_t *d,
                              const uint8_t *data, uint32_t len,
                              http_chunked_emit_cb emit, void *user,
                              bool *complete);

/* ============================================================================
 * Multipart Body Parsing
 * ============================================================================ */

/**
 * @brief A file-carrying part inside a multipart body
 */
typedef struct proto_multipart_part {
    char name[DPI_MAX_HTTP_PART_NAME_LEN];          /**< form-field name */
    char filename[DPI_MAX_HTTP_FILENAME_LEN];       /**< uploaded filename */
    char content_type[DPI_MAX_CONTENT_TYPE_LEN];    /**< part Content-Type */
    uint32_t body_offset;   /**< part body start (absolute offset in input) */
    uint32_t body_len;      /**< part body bytes (excludes the CRLF before
                             *   the next boundary delimiter) */
    bool has_filename;      /**< part carried a filename parameter */
} proto_multipart_part_t;

/**
 * @brief Find the first file part in a multipart body
 *
 * Scans parts of a multipart body (boundary from the Content-Type
 * header, see parse_http_request). Returns the first part that carries
 * a filename parameter, typically the uploaded file of a form upload.
 *
 * @param data Multipart body (starting at the first boundary delimiter)
 * @param len Body length
 * @param boundary Boundary string (without the leading "--")
 * @param part Output: the matching part
 * @return DPI_SUCCESS when a file part was found; -DPI_ENOENT when the
 *         body contains no file part (normal for text-only forms);
 *         -DPI_EINVAL on bad arguments or malformed framing
 */
int find_multipart_file_part(const uint8_t *data, uint32_t len,
                             const char *boundary,
                             proto_multipart_part_t *part);

#ifdef __cplusplus
}
#endif

#endif /* PROTO_HTTP_H */