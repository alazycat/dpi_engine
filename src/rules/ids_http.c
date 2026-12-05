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

/* ============================================================================
 * Interface
 * ============================================================================ */

void ids_http_reset(struct ids_http_stream *st)
{
    if (st == NULL) {
        return;
    }
    st->len = 0;
    st->skip = 0;
    st->in_message = false;
}

int ids_http_feed(struct ids_http_stream *st, const uint8_t *buf, size_t len,
                  ids_http_msg_fn fn, void *user)
{
    int messages = 0;

    if (st == NULL || buf == NULL || len == 0 || fn == NULL) {
        return -DPI_EINVAL;
    }

    while (len > 0) {
        if (st->skip > 0) {
            /* Skipping a body: drop as much as we have, carry on */
            size_t take = (len > st->skip) ? (size_t)st->skip : len;

            st->skip -= take;
            buf += take;
            len -= take;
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

                parse_message(st->hdr, st->len, &msg, &body_len, st->names,
                              sizeof(st->names));
                st->messages++;
                st->len = 0;
                st->skip = body_len;
                messages++;
                if (fn(user, &msg) < 0) {
                    return messages;
                }
                break;              /* next message (or body skip) */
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
