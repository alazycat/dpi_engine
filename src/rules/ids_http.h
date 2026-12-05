/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ids_http.h - Incremental HTTP Message Parser for Sticky Buffers
 *
 * Design: docs/IDS_RULES.md §11
 *
 * The rule engine matches `http_uri; content:"..."` style rules against a
 * *named buffer* of an HTTP message, not against raw stream bytes. This
 * turns the reassembled byte stream of one direction into messages:
 *
 *   - accumulate until the header block ends ("\r\n\r\n"), bounded by
 *     IDS_HTTP_HEADER_MAX;
 *   - parse the start line (request: METHOD SP URI SP VERSION, response:
 *     VERSION SP STATUS SP REASON) and the header fields the rule engine
 *     exposes (Host, User-Agent);
 *   - hand the caller pointers into a private copy of the header block and
 *     then skip the message body (Content-Length / chunked are not needed:
 *     body buffers are not offered to rules).
 *
 * Deliberately a header-only parser: request-body, multipart and transfer
 * decoding belong to the file-transfer path, and duplicating them here
 * would buy nothing for the rule set this engine supports.
 */

#ifndef IDS_HTTP_H
#define IDS_HTTP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * App-layer buffer provider for HTTP: the request line, URI, host, method,
 * User-Agent, Cookie, Content-Type, status code, header block and header
 * names of every parsed message.
 */
struct ids_app_provider;
extern const struct ids_app_provider ids_http_provider;

#define IDS_HTTP_HEADER_MAX     (8 * 1024)  /**< Per-message header cap */
#define IDS_HTTP_URI_MAX        (2 * 1024)
#define IDS_HTTP_METHOD_MAX     16
#define IDS_HTTP_VALUE_MAX      512
#define IDS_HTTP_NAMES_MAX      2048     /**< Header-name list buffer */
/**
 * Body bytes kept for rule matching (`http.request_body`,
 * `http.response_body`, `file.data`).
 *
 * Bounded on purpose: the buffer lives in the per-slot state, so its size is
 * paid per stream slot and direction. A body longer than this is matched up
 * to the limit and the truncation is reported, never silent.
 */
#define IDS_HTTP_BODY_MAX       4096

/** One parsed message, valid only during the callback */
struct ids_http_msg {
    bool is_request;
    char method[IDS_HTTP_METHOD_MAX];
    const uint8_t *uri;             /**< Request target (NULL for responses) */
    size_t uri_len;
    uint16_t status;                /**< Response status (0 for requests) */
    const uint8_t *host;
    size_t host_len;
    const uint8_t *user_agent;
    size_t user_agent_len;
    const uint8_t *cookie;          /**< Cookie header value */
    size_t cookie_len;
    const uint8_t *content_type;    /**< Content-Type header value */
    size_t content_type_len;
    const uint8_t *accept;          /**< Accept header value */
    size_t accept_len;
    const uint8_t *accept_lang;     /**< Accept-Language header value */
    size_t accept_lang_len;
    const uint8_t *accept_enc;      /**< Accept-Encoding header value */
    size_t accept_enc_len;
    const uint8_t *referer;         /**< Referer header value */
    size_t referer_len;
    const uint8_t *connection;      /**< Connection header value */
    size_t connection_len;
    const uint8_t *content_len;     /**< Content-Length header value (text) */
    size_t content_len_len;
    const uint8_t *start_line;      /**< Request/response line, no CRLF */
    size_t start_line_len;
    /** Header names only, each followed by CRLF (Suricata http_header_names) */
    const uint8_t *header_names;
    size_t header_names_len;
    const uint8_t *header;          /**< Whole header block, CRLF separated */
    size_t header_len;
    const uint8_t *body;            /**< Decoded body (chunking removed) */
    size_t body_len;
    bool body_truncated;            /**< The body did not fit the buffer */
};

/** Per-direction parser state (zeroed before the first feed) */
/** Where the parser is: header, body, or dropping a body it cannot keep */
enum ids_http_phase {
    IDS_HTTP_HDR = 0,
    IDS_HTTP_BODY,
    IDS_HTTP_SKIP,
};

/** Chunked-transfer decoding state */
enum ids_http_chunk {
    IDS_CHUNK_SIZE = 0,     /**< Reading the hex size */
    IDS_CHUNK_SIZE_CRLF,    /**< The CRLF that follows the size */
    IDS_CHUNK_DATA,         /**< Copying chunk bytes */
    IDS_CHUNK_CRLF,         /**< The CRLF that follows the data */
    IDS_CHUNK_TRAILER,      /**< Waiting for the blank line */
};

struct ids_http_stream {
    uint8_t hdr[IDS_HTTP_HEADER_MAX];
    uint8_t names[IDS_HTTP_NAMES_MAX];  /**< Scratch for the names buffer */
    uint32_t len;
    /* Bytes still to skip before the next message can start */
    uint64_t skip;
    bool in_message;
    uint64_t messages;
    uint64_t truncated;

    /* Message body retention */
    struct ids_http_msg pending;        /**< Message the body belongs to */
    /* Allocated after the struct when the ruleset asks for body buffers;
     * NULL and cap 0 when it does not (see ids_http_provider). */
    uint8_t *body;
    uint32_t body_cap;
    uint32_t body_len;
    uint32_t body_left;                 /**< Content-Length bytes still due */
    uint32_t chunk_left;                /**< Bytes left in the current chunk */
    uint8_t phase;                      /**< enum ids_http_phase */
    uint8_t chunk_state;                /**< enum ids_http_chunk */
    bool pending_chunked;
    bool body_overflow;                 /**< Body did not fit: reported once */
    uint64_t bodies;                    /**< Bodies offered to the matcher */
};

/**
 * Callback for one complete message.
 *
 * @return ignored (a negative value stops parsing)
 */
typedef int (*ids_http_msg_fn)(void *user, const struct ids_http_msg *msg);

/**
 * @brief Feed contiguous stream bytes of one direction
 *
 * @param st Parser state for that direction
 * @param buf Bytes (contiguous stream data)
 * @param len Byte count
 * @param fn Callback invoked once per complete message
 * @param user Callback context
 * @return Number of messages handed to the callback
 */
int ids_http_feed(struct ids_http_stream *st, const uint8_t *buf, size_t len,
                  ids_http_msg_fn fn, void *user);

/** @brief Forget the current message (e.g. when the direction restarts) */
void ids_http_reset(struct ids_http_stream *st);

#ifdef __cplusplus
}
#endif

#endif /* IDS_HTTP_H */
