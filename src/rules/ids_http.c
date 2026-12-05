/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ids_http.c - Incremental HTTP Message Parser for Sticky Buffers
 *
 * Header-only and intentionally small: the caller feeds contiguous stream
 * bytes, we cut them into messages at "\r\n\r\n", parse the start line and
 * the two header fields the rule engine exposes, then skip the body so the
 * next message can be found. Body handling (Content-Length, chunked) is
 * only used to *skip*: rules never see a body buffer, so decoding it would
 * be dead weight.
 *
 * Bounds, because the input is attacker-controlled: the header block is
 * capped (a message that never ends is dropped and counted, not buffered
 * forever), each field length is capped, and nothing is read past @p len.
 */

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ids_app.h"
#include "ids_http.h"

/* ============================================================================
 * Small Helpers
 * ============================================================================ */

static bool is_ows(uint8_t c)
{
    return c == ' ' || c == '\t';
}

/** Case-insensitive compare of a header name against @p name */
static bool name_is(const uint8_t *line, size_t len, const char *name)
{
    size_t n = strlen(name);

    if (len != n) {
        return false;
    }
    return strncasecmp((const char *)line, name, n) == 0;
}

/** Trim OWS on both ends of a value span */
static void trim_span(const uint8_t *buf, size_t *start, size_t *len)
{
    while (*len > 0 && is_ows(buf[*start])) {
        (*start)++;
        (*len)--;
    }
    while (*len > 0 && is_ows(buf[*start + *len - 1])) {
        (*len)--;
    }
}

/** Parse "Content-Length: N"; returns false when absent or malformed */
static bool content_length(const uint8_t *hdr, size_t hdr_len, uint64_t *out)
{
    size_t pos = 0;

    /* Skip the start line */
    while (pos + 1 < hdr_len && !(hdr[pos] == '\r' && hdr[pos + 1] == '\n')) {
        pos++;
    }
    pos += 2;

    while (pos < hdr_len) {
        size_t line_start = pos;
        size_t colon;

        while (pos + 1 < hdr_len && !(hdr[pos] == '\r' && hdr[pos + 1] == '\n')) {
            pos++;
        }
        colon = line_start;
        while (colon < pos && hdr[colon] != ':') {
            colon++;
        }
        if (colon < pos && name_is(hdr + line_start, colon - line_start,
                                   "content-length")) {
            size_t vstart = colon + 1;
            size_t vlen = pos - vstart;
            uint64_t value = 0;
            size_t i;

            trim_span(hdr, &vstart, &vlen);
            if (vlen == 0 || vlen > 20) {
                return false;
            }
            for (i = 0; i < vlen; i++) {
                if (!isdigit(hdr[vstart + i])) {
                    return false;
                }
                value = value * 10 + (uint64_t)(hdr[vstart + i] - '0');
            }
            *out = value;
            return true;
        }
        pos += 2;
    }
    return false;
}

/** Parse the start line and the header fields rules can address */
static void parse_message(const uint8_t *hdr, size_t hdr_len,
                          struct ids_http_msg *msg, uint64_t *body_len,
                          uint8_t *names, size_t names_cap)
{
    size_t pos = 0;
    size_t line_end = 0;
    size_t names_len = 0;

    memset(msg, 0, sizeof(*msg));
    msg->header = hdr;
    msg->header_len = hdr_len;

    while (line_end + 1 < hdr_len &&
           !(hdr[line_end] == '\r' && hdr[line_end + 1] == '\n')) {
        line_end++;
    }
    msg->start_line = hdr;
    msg->start_line_len = line_end;

    /* Request: METHOD SP target SP HTTP/x.y ; Response: HTTP/x.y SP code */
    if (hdr_len >= 5 && (memcmp(hdr, "HTTP/", 5) == 0)) {
        size_t p = 0;

        msg->is_request = false;
        while (p < line_end && !is_ows(hdr[p])) {
            p++;
        }
        while (p < line_end && is_ows(hdr[p])) {
            p++;
        }
        {
            unsigned code = 0;
            size_t digits = 0;

            while (p < line_end && isdigit(hdr[p]) && digits < 3) {
                code = code * 10 + (unsigned)(hdr[p] - '0');
                p++;
                digits++;
            }
            msg->status = (uint16_t)code;
        }
    } else {
        size_t p = 0;
        size_t start = 0;

        msg->is_request = true;
        while (p < line_end && !is_ows(hdr[p])) {
            p++;
        }
        if (p < line_end) {
            size_t mlen = p;

            if (mlen >= sizeof(msg->method)) {
                mlen = sizeof(msg->method) - 1;
            }
            memcpy(msg->method, hdr, mlen);
            msg->method[mlen] = '\0';
        }
        while (p < line_end && is_ows(hdr[p])) {
            p++;
        }
        start = p;
        while (p < line_end && !is_ows(hdr[p])) {
            p++;
        }
        if (p > start) {
            msg->uri = hdr + start;
            msg->uri_len = p - start;
            if (msg->uri_len > IDS_HTTP_URI_MAX) {
                msg->uri_len = IDS_HTTP_URI_MAX;
            }
        }
    }

    pos = line_end + 2;
    while (pos < hdr_len) {
        size_t line_start = pos;
        size_t colon;
        size_t vstart;
        size_t vlen;

        while (pos + 1 < hdr_len && !(hdr[pos] == '\r' && hdr[pos + 1] == '\n')) {
            pos++;
        }
        if (pos <= line_start) {
            break;                      /* end of header block */
        }
        colon = line_start;
        while (colon < pos && hdr[colon] != ':') {
            colon++;
        }
        if (colon < pos) {
            vstart = colon + 1;
            vlen = pos - vstart;
            trim_span(hdr, &vstart, &vlen);
            if (vlen > IDS_HTTP_VALUE_MAX) {
                vlen = IDS_HTTP_VALUE_MAX;
            }
            if (name_is(hdr + line_start, colon - line_start, "host")) {
                msg->host = hdr + vstart;
                msg->host_len = vlen;
            } else if (name_is(hdr + line_start, colon - line_start,
                               "user-agent")) {
                msg->user_agent = hdr + vstart;
                msg->user_agent_len = vlen;
            } else if (name_is(hdr + line_start, colon - line_start,
                               "cookie")) {
                msg->cookie = hdr + vstart;
                msg->cookie_len = vlen;
            } else if (name_is(hdr + line_start, colon - line_start,
                               "content-type")) {
                msg->content_type = hdr + vstart;
                msg->content_type_len = vlen;
            } else if (name_is(hdr + line_start, colon - line_start,
                               "accept")) {
                msg->accept = hdr + vstart;
                msg->accept_len = vlen;
            } else if (name_is(hdr + line_start, colon - line_start,
                               "accept-language")) {
                msg->accept_lang = hdr + vstart;
                msg->accept_lang_len = vlen;
            } else if (name_is(hdr + line_start, colon - line_start,
                               "accept-encoding")) {
                msg->accept_enc = hdr + vstart;
                msg->accept_enc_len = vlen;
            } else if (name_is(hdr + line_start, colon - line_start,
                               "referer")) {
                msg->referer = hdr + vstart;
                msg->referer_len = vlen;
            } else if (name_is(hdr + line_start, colon - line_start,
                               "connection")) {
                msg->connection = hdr + vstart;
                msg->connection_len = vlen;
            } else if (name_is(hdr + line_start, colon - line_start,
                               "content-length")) {
                msg->content_len = hdr + vstart;
                msg->content_len_len = vlen;
            }
            /* http_header_names: names only, each terminated by CRLF */
            if (names != NULL && colon > line_start) {
                size_t name_len = colon - line_start;
                size_t trimmed = name_len;

                while (trimmed > 0 && is_ows(hdr[line_start + trimmed - 1])) {
                    trimmed--;
                }
                if (names_len + trimmed + 2 <= names_cap) {
                    memcpy(names + names_len, hdr + line_start, trimmed);
                    names_len += trimmed;
                    names[names_len++] = '\r';
                    names[names_len++] = '\n';
                }
            }
        }
        pos += 2;
    }

    if (names != NULL) {
        msg->header_names = names;
        msg->header_names_len = names_len;
    }
    *body_len = 0;
    (void)content_length(hdr, hdr_len, body_len);
}

/**
 * Does header @p name exist with @p token somewhere in its value?
 *
 * Used for `Transfer-Encoding: chunked`, where the value may also list other
 * codings and may differ in case.
 */
static bool header_value_has(const uint8_t *hdr, size_t hdr_len,
                             const char *name, const char *token)
{
    size_t pos = 0;
    size_t token_len = strlen(token);

    while (pos + 1 < hdr_len && !(hdr[pos] == '\r' && hdr[pos + 1] == '\n')) {
        pos++;
    }
    pos += 2;
    while (pos < hdr_len) {
        size_t line_start = pos;
        size_t colon;

        while (pos + 1 < hdr_len && !(hdr[pos] == '\r' && hdr[pos + 1] == '\n')) {
            pos++;
        }
        colon = line_start;
        while (colon < pos && hdr[colon] != ':') {
            colon++;
        }
        if (colon < pos && name_is(hdr + line_start, colon - line_start, name)) {
            size_t vstart = colon + 1;
            size_t vlen = pos - vstart;
            size_t i;

            trim_span(hdr, &vstart, &vlen);
            for (i = 0; i + token_len <= vlen; i++) {
                if (strncasecmp((const char *)hdr + vstart + i, token,
                                token_len) == 0) {
                    return true;
                }
            }
            return false;
        }
        pos += 2;
    }
    return false;
}

/* ============================================================================
 * Interface
 * ============================================================================ */

void ids_http_reset(struct ids_http_stream *st)
{
    if (st == NULL) {
        return;
    }
    /* Body state is part of the message in flight: dropping it here is what
     * keeps a recycled slot from inheriting another flow's body. */
    st->body_len = 0;
    st->body_left = 0;
    st->chunk_left = 0;
    st->chunk_state = IDS_CHUNK_SIZE;
    st->phase = IDS_HTTP_HDR;
    st->pending_chunked = false;
    st->body_overflow = false;
    memset(&st->pending, 0, sizeof(st->pending));
    st->len = 0;
    st->skip = 0;
    st->in_message = false;
}

/** Emit the message held in @p st (header fields plus whatever body we have) */
static int emit_pending(struct ids_http_stream *st, ids_http_msg_fn fn,
                        void *user)
{
    struct ids_http_msg msg = st->pending;

    if (st->body_len > 0 && st->body != NULL) {
        msg.body = st->body;
        msg.body_len = st->body_len;
        msg.body_truncated = st->body_overflow;
        st->bodies++;
    }
    st->pending.body = NULL;
    st->pending.body_len = 0;
    st->body_len = 0;
    st->body_left = 0;
    st->body_overflow = false;
    st->phase = IDS_HTTP_HDR;
    st->len = 0;
    return fn(user, &msg);
}

/**
 * Consume body bytes.
 *
 * Handles both framings: Content-Length (count down) and chunked (decode the
 * size lines, drop the framing, keep the data). The decoded bytes land in
 * st->body; when it fills up the rest of the message is dropped but still
 * *parsed*, so the next message starts at the right place - an unattended
 * body would desynchronise the stream.
 *
 * @param consumed bytes taken from @p buf
 * @return true when the message is complete
 */
static bool body_feed(struct ids_http_stream *st, const uint8_t *buf, size_t len,
                      size_t *consumed)
{
    size_t off = 0;

    *consumed = 0;
    while (off < len) {
        if (st->pending_chunked) {
            switch (st->chunk_state) {
            case IDS_CHUNK_SIZE: {
                uint8_t c = buf[off];

                if (c == ';') {             /* chunk extension: ignore */
                    off++;
                    while (off < len && buf[off] != '\r') {
                        off++;
                    }
                    continue;
                }
                if (c == '\r') {
                    st->chunk_state = IDS_CHUNK_SIZE_CRLF;
                    break;                  /* consume it there */
                }
                if (c >= '0' && c <= '9') {
                    st->chunk_left = st->chunk_left * 16u + (uint32_t)(c - '0');
                } else if (c >= 'a' && c <= 'f') {
                    st->chunk_left = st->chunk_left * 16u +
                                     (uint32_t)(c - 'a' + 10);
                } else if (c >= 'A' && c <= 'F') {
                    st->chunk_left = st->chunk_left * 16u +
                                     (uint32_t)(c - 'A' + 10);
                } else {
                    *consumed = len;    /* framing gone: give up on it */
                    return true;
                }
                off++;
                break;
            }
            case IDS_CHUNK_SIZE_CRLF: {
                uint8_t c = buf[off++];

                if (c == '\r') {
                    break;                  /* tolerate a bare CR */
                }
                if (c == '\n') {
                    st->chunk_state = (st->chunk_left == 0)
                                          ? IDS_CHUNK_TRAILER
                                          : IDS_CHUNK_DATA;
                    break;
                }
                st->chunk_state = IDS_CHUNK_SIZE;   /* junk: resynchronise */
                break;
            }
            case IDS_CHUNK_DATA: {
                size_t take = len - off;
                size_t room;
                size_t copy;

                if (take > st->chunk_left) {
                    take = st->chunk_left;
                }
                room = (st->body_cap > st->body_len)
                           ? st->body_cap - st->body_len
                           : 0;
                copy = (take > room) ? room : take;
                if (copy < take) {
                    /* Body buffer full: keep parsing, drop the rest */
                    st->body_overflow = true;
                }
                if (copy > 0) {
                    memcpy(st->body + st->body_len, buf + off, copy);
                    st->body_len += (uint32_t)copy;
                }
                /* Progress first: a full buffer must never stall the parser */
                off += take;
                st->chunk_left -= (uint32_t)take;
                if (st->chunk_left == 0) {
                    st->chunk_state = IDS_CHUNK_CRLF;
                }
                break;
            }
            case IDS_CHUNK_CRLF: {
                uint8_t c = buf[off++];

                if (c == '\n') {
                    st->chunk_state = IDS_CHUNK_SIZE;
                    st->chunk_left = 0;
                } else if (c != '\r') {
                    st->chunk_state = IDS_CHUNK_SIZE;   /* tolerate junk */
                    st->chunk_left = 0;
                }
                break;
            }
            case IDS_CHUNK_TRAILER:
            default: {
                /* After the 0-sized chunk the message ends at the blank
                 * line; track the previous byte so a split "\r\n" still
                 * terminates. */
                uint8_t c = buf[off++];

                if (st->chunk_left == '\r' && c == '\n') {
                    *consumed = off;
                    return true;
                }
                st->chunk_left = c;
                break;
            }
            }
            continue;
        }

        /* Content-Length framing */
        {
            size_t take = len - off;
            size_t room;
            size_t copy;

            if (take > st->body_left) {
                take = st->body_left;
            }
            room = (st->body_cap > st->body_len)
                       ? st->body_cap - st->body_len
                       : 0;
            copy = (take > room) ? room : take;
            if (copy < take) {
                /* Body buffer full: keep parsing, drop the rest */
                st->body_overflow = true;
            }
            if (copy > 0) {
                memcpy(st->body + st->body_len, buf + off, copy);
                st->body_len += (uint32_t)copy;
            }
            /* Progress first: a full buffer must never stall the parser */
            off += take;
            st->body_left -= (uint32_t)take;
            if (st->body_left == 0) {
                *consumed = off;
                return true;
            }
        }
    }
    *consumed = off;
    return false;
}

int ids_http_feed(struct ids_http_stream *st, const uint8_t *buf, size_t len,
                  ids_http_msg_fn fn, void *user)
{
    int messages = 0;

    if (st == NULL || buf == NULL || len == 0 || fn == NULL) {
        return -DPI_EINVAL;
    }

    while (len > 0) {
        if (st->phase == IDS_HTTP_SKIP) {
            size_t take = (len > st->skip) ? (size_t)st->skip : len;

            st->skip -= take;
            buf += take;
            len -= take;
            if (st->skip == 0) {
                st->phase = IDS_HTTP_HDR;
                st->len = 0;
            }
            continue;
        }
        if (st->phase == IDS_HTTP_BODY) {
            size_t used = 0;

            if (!body_feed(st, buf, len, &used)) {
                return messages;        /* need more bytes */
            }
            buf += used;
            len -= used;
            messages++;
            if (emit_pending(st, fn, user) < 0) {
                return messages;
            }
            continue;
        }

        /* Accumulate header bytes until the CRLFCRLF terminator */
        while (len > 0) {
            uint8_t c = *buf++;

            len--;
            st->hdr[st->len++] = c;
            if (c == '\n' && st->len >= 4 &&
                memcmp(st->hdr + st->len - 4, "\r\n\r\n", 4) == 0) {
                struct ids_http_msg msg;
                uint64_t body_len = 0;
                bool chunked;

                memset(&msg, 0, sizeof(msg));
                parse_message(st->hdr, st->len, &msg, &body_len, st->names,
                              sizeof(st->names));
                chunked = header_value_has(st->hdr, st->len,
                                           "transfer-encoding", "chunked");
                st->messages++;
                if (body_len == 0 && !chunked) {
                    st->len = 0;
                    messages++;
                    if (fn(user, &msg) < 0) {
                        return messages;
                    }
                    break;
                }
                /* The body follows: keep the header fields (they point into
                 * st->hdr) and collect it before matching */
                st->pending = msg;
                st->body_len = 0;
                st->body_left = (uint32_t)body_len;
                st->body_overflow = false;
                st->pending_chunked = chunked;
                st->chunk_state = IDS_CHUNK_SIZE;
                st->chunk_left = 0;
                st->phase = IDS_HTTP_BODY;
                break;
            }
            if (st->len == sizeof(st->hdr)) {
                /* Header block never ended: drop it rather than buffer
                 * forever (attacker-controlled unbounded header) */
                st->truncated++;
                st->len = 0;
                break;
            }
        }
    }
    return messages;
}

/* ============================================================================
 * App-Layer Buffer Provider
 * ============================================================================ */

struct http_emit_ctx {
    ids_buffer_emit_fn emit;
    void *user;
};

/** Translate one parsed message into the buffer set the matcher understands */
static int http_buffer_cb(void *user, const struct ids_http_msg *msg)
{
    struct http_emit_ctx *ctx = user;
    struct ids_buffer_set set;
    char status[8];

    memset(&set, 0, sizeof(set));
    if (msg->status != 0) {
        snprintf(status, sizeof(status), "%u", (unsigned)msg->status);
        ids_buffer_put(&set, IDS_BUF_HTTP_STAT_CODE, (const uint8_t *)status,
                       strlen(status));
    }
    ids_buffer_put(&set, IDS_BUF_HTTP_COOKIE, msg->cookie, msg->cookie_len);
    ids_buffer_put(&set, IDS_BUF_HTTP_CONTENT_TYPE, msg->content_type,
                   msg->content_type_len);
    ids_buffer_put(&set, IDS_BUF_HTTP_ACCEPT, msg->accept, msg->accept_len);
    ids_buffer_put(&set, IDS_BUF_HTTP_ACCEPT_LANG, msg->accept_lang,
                   msg->accept_lang_len);
    ids_buffer_put(&set, IDS_BUF_HTTP_ACCEPT_ENC, msg->accept_enc,
                   msg->accept_enc_len);
    ids_buffer_put(&set, IDS_BUF_HTTP_REFERER, msg->referer,
                   msg->referer_len);
    ids_buffer_put(&set, IDS_BUF_HTTP_CONNECTION, msg->connection,
                   msg->connection_len);
    ids_buffer_put(&set, IDS_BUF_HTTP_CONTENT_LEN, msg->content_len,
                   msg->content_len_len);
    if (msg->body != NULL && msg->body_len > 0) {
        if (msg->is_request) {
            ids_buffer_put(&set, IDS_BUF_HTTP_REQUEST_BODY, msg->body,
                           msg->body_len);
        } else {
            ids_buffer_put(&set, IDS_BUF_HTTP_RESPONSE_BODY, msg->body,
                           msg->body_len);
        }
        /* file.data is the same bytes under the file-transfer name */
        ids_buffer_put(&set, IDS_BUF_FILE_DATA, msg->body, msg->body_len);
    }
    ids_buffer_put(&set, IDS_BUF_HTTP_REQUEST_LINE, msg->start_line,
                   msg->start_line_len);
    ids_buffer_put(&set, IDS_BUF_HTTP_HEADER_NAMES, msg->header_names,
                   msg->header_names_len);
    if (msg->is_request) {
        ids_buffer_put(&set, IDS_BUF_HTTP_METHOD, (const uint8_t *)msg->method,
                       strlen(msg->method));
        ids_buffer_put(&set, IDS_BUF_HTTP_URI, msg->uri, msg->uri_len);
    }
    ids_buffer_put(&set, IDS_BUF_HTTP_HOST, msg->host, msg->host_len);
    ids_buffer_put(&set, IDS_BUF_HTTP_UA, msg->user_agent,
                   msg->user_agent_len);
    ids_buffer_put(&set, IDS_BUF_HTTP_HEADER, msg->header, msg->header_len);
    return ctx->emit(ctx->user, &set);
}

/**
 * Feed stream bytes.
 *
 * The parser keeps the bytes it needs, so it is offered only the new tail;
 * the overlap exists for the matcher, which sees the whole contiguous slice
 * on its own pass.
 */
static int http_provider_feed(void *slot, bool from_client, const uint8_t *buf,
                             size_t len, size_t new_len,
                             ids_buffer_emit_fn emit, void *user)
{
    struct ids_http_stream *st = slot;
    struct http_emit_ctx ctx;
    int truncated;

    if (st == NULL) {
        return -DPI_EINVAL;     /* declared slot_size > 0 */
    }
    if (new_len > len) {
        new_len = len;
    }
    if (new_len == 0 || emit == NULL) {
        return 0;
    }
    ctx.emit = emit;
    ctx.user = user;
    if (ids_http_feed(st, buf + (len - new_len), new_len, http_buffer_cb,
                      &ctx) < 0) {
        return -DPI_EIO;
    }
    /* A message that did not fit is a detection gap worth counting */
    truncated = (st->truncated > 0);
    st->truncated = 0;
    return truncated ? IDS_APP_TRUNCATED : 0;
}

static void http_provider_reset(void *slot)
{
    if (slot != NULL) {
        ids_http_reset((struct ids_http_stream *)slot);
    }
}

/**
 * Body buffers are the one large optional part of the HTTP state: a ruleset
 * that only looks at headers should not pay 4 KiB per slot for them.
 */
static uint32_t http_body_mask(void)
{
    return (1u << IDS_BUF_HTTP_REQUEST_BODY) |
           (1u << IDS_BUF_HTTP_RESPONSE_BODY) | (1u << IDS_BUF_FILE_DATA);
}

static size_t http_slot_size_for(uint32_t used_mask)
{
    size_t size = sizeof(struct ids_http_stream);

    if ((used_mask & http_body_mask()) != 0) {
        size += IDS_HTTP_BODY_MAX;
    }
    return size;
}

static void http_slot_init(void *slot, size_t total_size)
{
    struct ids_http_stream *st = slot;

    memset(st, 0, sizeof(*st));
    if (total_size > sizeof(*st)) {
        st->body = (uint8_t *)st + sizeof(*st);
        st->body_cap = (uint32_t)(total_size - sizeof(*st));
    } else {
        st->body = NULL;
        st->body_cap = 0;
    }
}

const struct ids_app_provider ids_http_provider = {
    .name = "http",
    .proto = IDS_RULE_APP_HTTP,
    .owns_mask = (1u << IDS_BUF_HTTP_URI) | (1u << IDS_BUF_HTTP_HOST) |
                 (1u << IDS_BUF_HTTP_REQUEST_BODY) |
                 (1u << IDS_BUF_HTTP_RESPONSE_BODY) |
                 (1u << IDS_BUF_FILE_DATA) |
                 (1u << IDS_BUF_HTTP_ACCEPT) |
                 (1u << IDS_BUF_HTTP_ACCEPT_LANG) |
                 (1u << IDS_BUF_HTTP_ACCEPT_ENC) |
                 (1u << IDS_BUF_HTTP_REFERER) |
                 (1u << IDS_BUF_HTTP_CONNECTION) |
                 (1u << IDS_BUF_HTTP_CONTENT_LEN) |
                 (1u << IDS_BUF_HTTP_UA) | (1u << IDS_BUF_HTTP_METHOD) |
                 (1u << IDS_BUF_HTTP_HEADER) | (1u << IDS_BUF_HTTP_STAT_CODE) |
                 (1u << IDS_BUF_HTTP_COOKIE) |
                 (1u << IDS_BUF_HTTP_CONTENT_TYPE) |
                 (1u << IDS_BUF_HTTP_REQUEST_LINE) |
                 (1u << IDS_BUF_HTTP_HEADER_NAMES),
    .slot_size = sizeof(struct ids_http_stream),
    .slot_size_for = http_slot_size_for,
    .slot_init = http_slot_init,
    .feed = http_provider_feed,
    .reset = http_provider_reset,
};
