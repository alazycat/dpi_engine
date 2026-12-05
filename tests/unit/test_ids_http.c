/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_ids_http.c - Incremental HTTP message parsing for sticky buffers
 *
 * The parser exists so `http_uri; content:"..."` rules can be matched
 * against a *named buffer* instead of raw bytes. The tests pin: message
 * framing across arbitrary chunk boundaries, request vs response start
 * lines, the two header fields rules address, body skipping via
 * Content-Length, the bounded header block, and the argument guards.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <cmocka.h>

#include "rules/ids_app.h"
#include "rules/ids_http.h"
#include "dpi_errno.h"

struct captured {
    unsigned messages;
    bool is_request;
    char method[32];
    char uri[256];
    char host[128];
    char ua[256];
    unsigned status;
    size_t header_len;
    char content_type[128];
    char start_line[256];
    char names[512];
};

static struct captured g_cap;

static int on_msg(void *user, const struct ids_http_msg *msg)
{
    struct captured *c = user;

    memset(c, 0, sizeof(*c));
    c->messages++;
    c->is_request = msg->is_request;
    c->status = msg->status;
    c->header_len = msg->header_len;
    if (msg->uri != NULL) {
        size_t n = msg->uri_len < sizeof(c->uri) - 1 ? msg->uri_len
                                                    : sizeof(c->uri) - 1;

        memcpy(c->uri, msg->uri, n);
        c->uri[n] = '\0';
    }
    if (msg->host != NULL && msg->host_len < sizeof(c->host)) {
        memcpy(c->host, msg->host, msg->host_len);
        c->host[msg->host_len] = '\0';
    }
    if (msg->user_agent != NULL && msg->user_agent_len < sizeof(c->ua)) {
        memcpy(c->ua, msg->user_agent, msg->user_agent_len);
        c->ua[msg->user_agent_len] = '\0';
    }
    snprintf(c->method, sizeof(c->method), "%s", msg->method);
    if (msg->content_type != NULL && msg->content_type_len < sizeof(c->content_type)) {
        memcpy(c->content_type, msg->content_type, msg->content_type_len);
        c->content_type[msg->content_type_len] = '\0';
    }
    if (msg->start_line != NULL &&
        msg->start_line_len < sizeof(c->start_line)) {
        memcpy(c->start_line, msg->start_line, msg->start_line_len);
        c->start_line[msg->start_line_len] = '\0';
    }
    if (msg->header_names != NULL &&
        msg->header_names_len < sizeof(c->names)) {
        memcpy(c->names, msg->header_names, msg->header_names_len);
        c->names[msg->header_names_len] = '\0';
    }
    return 0;
}

static void feed_all(struct ids_http_stream *st, const char *text,
                     struct captured *cap)
{
    assert_int_equal(ids_http_feed(st, (const uint8_t *)text, strlen(text),
                                   on_msg, cap), 1);
}

static void test_request_fields(void **state)
{
    struct ids_http_stream st;

    (void)state;

    memset(&st, 0, sizeof(st));
    memset(&g_cap, 0, sizeof(g_cap));
    feed_all(&st, "GET /admin/login.php?id=1 HTTP/1.1\r\n"
                  "Host: evil.example\r\n"
                  "User-Agent: curl/8.0\r\n"
                  "\r\n", &g_cap);
    assert_int_equal(g_cap.messages, 1);
    assert_true(g_cap.is_request);
    assert_string_equal(g_cap.method, "GET");
    assert_string_equal(g_cap.uri, "/admin/login.php?id=1");
    assert_string_equal(g_cap.host, "evil.example");
    assert_string_equal(g_cap.ua, "curl/8.0");
    assert_int_equal(g_cap.status, 0);
    assert_string_equal(g_cap.start_line, "GET /admin/login.php?id=1 HTTP/1.1");
    /* http_header_names: names only, CRLF separated, no values (Suricata
     * matches these with content:"User-Agent|0d 0a|", so no colon) */
    assert_non_null(strstr(g_cap.names, "Host"));
    assert_non_null(strstr(g_cap.names, "User-Agent"));
    assert_null(strstr(g_cap.names, "evil.example"));
}

static void test_response_fields(void **state)
{
    struct ids_http_stream st;

    (void)state;

    memset(&st, 0, sizeof(st));
    memset(&g_cap, 0, sizeof(g_cap));
    feed_all(&st, "HTTP/1.1 404 Not Found\r\n"
                  "Server: nginx\r\n"
                  "Content-Type: text/html; charset=utf-8\r\n"
                  "Host: ignored.example\r\n"
                  "\r\n", &g_cap);
    assert_int_equal(g_cap.messages, 1);
    assert_false(g_cap.is_request);
    assert_int_equal(g_cap.status, 404);
    assert_string_equal(g_cap.start_line, "HTTP/1.1 404 Not Found");
    assert_string_equal(g_cap.content_type, "text/html; charset=utf-8");
    assert_string_equal(g_cap.uri, "");
    /* Host is exposed for responses too (harmless, and rules may use it) */
    assert_string_equal(g_cap.host, "ignored.example");
}

static void test_framing_across_chunks(void **state)
{
    static const char req[] = "POST /x HTTP/1.0\r\nHost: h\r\n\r\n";
    struct ids_http_stream st;
    size_t i;

    (void)state;

    /* One byte at a time: the terminator must be found regardless of how
     * the stream is chopped (the reassembly hands us arbitrary runs) */
    memset(&st, 0, sizeof(st));
    memset(&g_cap, 0, sizeof(g_cap));
    for (i = 0; i < sizeof(req) - 1; i++) {
        (void)ids_http_feed(&st, (const uint8_t *)&req[i], 1, on_msg, &g_cap);
    }
    assert_int_equal(g_cap.messages, 1);
    assert_string_equal(g_cap.method, "POST");
    assert_string_equal(g_cap.uri, "/x");
}

static void test_body_is_skipped(void **state)
{
    struct ids_http_stream st;
    char buf[256];

    (void)state;

    /* Two messages back to back, the first with a body that happens to
     * contain a CRLFCRLF (it must be skipped, not parsed as headers) */
    memset(&st, 0, sizeof(st));
    memset(&g_cap, 0, sizeof(g_cap));
    snprintf(buf, sizeof(buf),
             "HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n"
             "aaaa\r\n\r\nbb"
             "GET /next HTTP/1.1\r\nHost: h\r\n\r\n");
    assert_int_equal(ids_http_feed(&st, (const uint8_t *)buf, strlen(buf),
                                   on_msg, &g_cap), 2);
    assert_int_equal(g_cap.messages, 1);
    assert_true(g_cap.is_request);
    assert_string_equal(g_cap.uri, "/next");
}

static void test_unterminated_header_is_dropped(void **state)
{
    struct ids_http_stream st;
    uint8_t *buf = malloc(IDS_HTTP_HEADER_MAX + 64);

    (void)state;

    assert_non_null(buf);
    memset(buf, 'A', IDS_HTTP_HEADER_MAX + 64);
    memset(&st, 0, sizeof(st));
    memset(&g_cap, 0, sizeof(g_cap));
    (void)ids_http_feed(&st, buf, IDS_HTTP_HEADER_MAX + 64, on_msg, &g_cap);
    assert_int_equal(g_cap.messages, 0);
    assert_true(st.truncated > 0);
    /* The parser recovers: the next real message is still parsed */
    assert_int_equal(ids_http_feed(&st, (const uint8_t *)"GET /a HTTP/1.1\r\n"
                                                       "Host: h\r\n\r\n",
                                   strlen("GET /a HTTP/1.1\r\nHost: h\r\n\r\n"),
                                   on_msg, &g_cap), 1);
    assert_string_equal(g_cap.uri, "/a");
    free(buf);
}

static void test_guards(void **state)
{
    struct ids_http_stream st;
    static const uint8_t b[] = "GET / HTTP/1.1\r\n\r\n";

    (void)state;

    memset(&st, 0, sizeof(st));
    assert_int_equal(ids_http_feed(NULL, b, sizeof(b), on_msg, &g_cap),
                     -DPI_EINVAL);
    assert_int_equal(ids_http_feed(&st, NULL, sizeof(b), on_msg, &g_cap),
                     -DPI_EINVAL);
    assert_int_equal(ids_http_feed(&st, b, 0, on_msg, &g_cap), -DPI_EINVAL);
    assert_int_equal(ids_http_feed(&st, b, sizeof(b), NULL, &g_cap),
                     -DPI_EINVAL);
    ids_http_reset(NULL);
    ids_http_reset(&st);
    assert_int_equal(st.len, 0);
}

/* The provider is the engine's only view of this parser: the buffers have
 * to arrive under the ids it declared, and nothing outside owns_mask. */
struct captured_http {
    struct ids_buffer_set set;
    int count;
};

static int capture_http(void *user, const struct ids_buffer_set *set)
{
    struct captured_http *cap = user;

    cap->set = *set;
    cap->count++;
    return 0;
}

/* Bodies: Content-Length framing is kept, chunked framing is decoded (the
 * rule must see "hello world", not "5\r\nhello\r\n6\r\n world\r\n0"), and a
 * body that does not fit is reported rather than silently dropped. */
struct body_capture {
    size_t len;
    bool truncated;
    int count;
    uint8_t body[IDS_HTTP_BODY_MAX];
};

static int capture_body(void *user, const struct ids_http_msg *msg)
{
    struct body_capture *c = user;

    c->count++;
    if (msg->body != NULL) {
        c->len = msg->body_len;
        memcpy(c->body, msg->body, msg->body_len);
        c->truncated = msg->body_truncated;
    }
    return 0;
}

static void test_body_content_length(void **state)
{
    struct ids_http_stream *st;
    struct body_capture cap;
    static const uint8_t req[] =
        "POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\n"
        "hello";

    (void)state;

    st = calloc(1, sizeof(*st) + IDS_HTTP_BODY_MAX);
    assert_non_null(st);
    ids_http_provider.slot_init(st, sizeof(*st) + IDS_HTTP_BODY_MAX);
    memset(&cap, 0, sizeof(cap));

    /* Header first, body second: nothing is emitted until the body is in */
    assert_int_equal(ids_http_feed(st, req, sizeof(req) - 1 - 3,
                                   capture_body, &cap), 0);
    assert_int_equal(cap.count, 0);
    assert_int_equal(ids_http_feed(st, req + sizeof(req) - 1 - 3, 3,
                                   capture_body, &cap), 1);
    assert_int_equal(cap.count, 1);
    assert_int_equal(cap.len, 5);
    assert_memory_equal(cap.body, "hello", 5);
    assert_false(cap.truncated);
    free(st);
}

static void test_body_chunked_decoded(void **state)
{
    struct ids_http_stream *st;
    struct body_capture cap;
    static const uint8_t resp[] =
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
        "Transfer-Encoding: chunked\r\n\r\n"
        "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";

    (void)state;

    st = calloc(1, sizeof(*st) + IDS_HTTP_BODY_MAX);
    assert_non_null(st);
    ids_http_provider.slot_init(st, sizeof(*st) + IDS_HTTP_BODY_MAX);
    memset(&cap, 0, sizeof(cap));
    assert_int_equal(ids_http_feed(st, resp, sizeof(resp) - 1, capture_body,
                                   &cap), 1);
    assert_int_equal(cap.len, 11);
    assert_memory_equal(cap.body, "hello world", 11);
    assert_false(cap.truncated);

    /* Byte-at-a-time must give the same result (framing split anywhere) */
    ids_http_reset(st);
    memset(&cap, 0, sizeof(cap));
    {
        size_t i;

        for (i = 0; i < sizeof(resp) - 1; i++) {
            (void)ids_http_feed(st, resp + i, 1, capture_body, &cap);
        }
    }
    assert_int_equal(cap.count, 1);
    assert_int_equal(cap.len, 11);
    assert_memory_equal(cap.body, "hello world", 11);

    free(st);
}

static void test_body_truncated_is_reported(void **state)
{
    struct ids_http_stream *st;
    struct body_capture cap;
    uint8_t *req;
    size_t hdr_len;
    static const char *hdr =
        "POST /x HTTP/1.1\r\nContent-Length: 6000\r\n\r\n";

    (void)state;

    hdr_len = strlen(hdr);
    req = malloc(hdr_len + 6000);
    assert_non_null(req);
    memcpy(req, hdr, hdr_len);
    memset(req + hdr_len, 'A', 6000);
    req[hdr_len + 10] = 'Z';            /* marker inside the kept prefix */

    st = calloc(1, sizeof(*st) + IDS_HTTP_BODY_MAX);
    assert_non_null(st);
    ids_http_provider.slot_init(st, sizeof(*st) + IDS_HTTP_BODY_MAX);
    memset(&cap, 0, sizeof(cap));
    /* fed in one go: the message completes, the body is capped */
    (void)ids_http_feed(st, req, hdr_len + 6000, capture_body, &cap);
    assert_int_equal(cap.count, 1);
    assert_int_equal(cap.len, IDS_HTTP_BODY_MAX);
    assert_true(cap.truncated);
    assert_int_equal(cap.body[hdr_len + 10 - hdr_len], 'Z');

    free(req);
    free(st);
}

static void test_no_body_no_buffer(void **state)
{
    struct ids_http_stream *st;
    struct body_capture cap;
    static const uint8_t req[] = "GET /x HTTP/1.1\r\nHost: h\r\n\r\n";

    (void)state;

    st = calloc(1, sizeof(*st));
    assert_non_null(st);
    memset(&cap, 0, sizeof(cap));
    assert_int_equal(ids_http_feed(st, req, sizeof(req) - 1, capture_body,
                                   &cap), 1);
    assert_int_equal(cap.count, 1);
    assert_int_equal(cap.len, 0);       /* no body: nothing offered */
    free(st);
}

/* The extra header value buffers are extracted from the same header block */
static void test_extra_header_values(void **state)
{
    struct ids_http_stream *st;
    struct captured_http cap;
    static const uint8_t req[] =
        "GET /x HTTP/1.1\r\n"
        "Host: evil.example\r\n"
        "Accept: application/json, text/plain\r\n"
        "Accept-Language: en-US\r\n"
        "Referer: http://evil.example/\r\n"
        "Connection: keep-alive\r\n"
        "Content-Length: 0\r\n\r\n";

    (void)state;

    st = calloc(1, sizeof(*st));
    assert_non_null(st);
    memset(&cap, 0, sizeof(cap));
    assert_int_equal(ids_http_provider.feed(st, true, req, sizeof(req) - 1,
                                            sizeof(req) - 1, capture_http,
                                            &cap), 0);
    assert_int_equal(cap.count, 1);

    assert_memory_equal(cap.set.buf[IDS_BUF_HTTP_ACCEPT], "application/json",
                        strlen("application/json"));
    assert_memory_equal(cap.set.buf[IDS_BUF_HTTP_ACCEPT_LANG], "en-US", 5);
    assert_memory_equal(cap.set.buf[IDS_BUF_HTTP_REFERER],
                        "http://evil.example/", strlen("http://evil.example/"));
    assert_memory_equal(cap.set.buf[IDS_BUF_HTTP_CONNECTION], "keep-alive", 10);
    assert_memory_equal(cap.set.buf[IDS_BUF_HTTP_CONTENT_LEN], "0", 1);

    free(st);
}

static void test_provider_emits_buffers(void **state)
{
    struct ids_http_stream *st;
    struct captured_http cap;
    static const uint8_t req[] = "GET /evil.php?id=1 HTTP/1.1\r\n"
                                 "Host: evil.example\r\n"
                                 "User-Agent: curl/8.0\r\n\r\n";

    (void)state;

    st = calloc(1, sizeof(*st));
    assert_non_null(st);

    memset(&cap, 0, sizeof(cap));
    assert_int_equal(ids_http_provider.slot_size, sizeof(struct ids_http_stream));
    assert_int_equal(ids_http_provider.feed(st, true, req, sizeof(req) - 1,
                                            sizeof(req) - 1, capture_http,
                                            &cap), 0);
    assert_int_equal(cap.count, 1);
    /* Only declared buffers, and never raw */
    assert_int_equal(cap.set.mask & ~ids_http_provider.owns_mask, 0);
    assert_int_equal(cap.set.mask & (1u << IDS_BUF_RAW), 0);
    assert_int_equal(cap.set.mask & (1u << IDS_BUF_HTTP_URI),
                     (1u << IDS_BUF_HTTP_URI));
    assert_int_equal(cap.set.mask & (1u << IDS_BUF_HTTP_HOST),
                     (1u << IDS_BUF_HTTP_HOST));
    assert_int_equal(cap.set.len[IDS_BUF_HTTP_URI], strlen("/evil.php?id=1"));
    assert_memory_equal(cap.set.buf[IDS_BUF_HTTP_URI], "/evil.php?id=1",
                        strlen("/evil.php?id=1"));

    /* A header block that never ends is dropped, and the provider says so
     * through its return value instead of a protocol-specific counter */
    memset(&cap, 0, sizeof(cap));
    {
        size_t chunk = IDS_HTTP_HEADER_MAX;
        uint8_t *huge = malloc(chunk + 1);

        assert_non_null(huge);
        memset(huge, 'a', chunk);
        huge[chunk] = '\0';
        assert_int_equal(ids_http_provider.feed(st, true, huge, chunk, chunk,
                                                capture_http, &cap),
                         IDS_APP_TRUNCATED);
        free(huge);
    }
    assert_int_equal(cap.count, 0);

    /* reset drops the half-parsed message */
    ids_http_provider.reset(st);
    assert_int_equal(ids_http_provider.feed(st, true, req, sizeof(req) - 1,
                                            sizeof(req) - 1, capture_http,
                                            &cap), 0);
    free(st);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_request_fields),
        cmocka_unit_test(test_response_fields),
        cmocka_unit_test(test_framing_across_chunks),
        cmocka_unit_test(test_body_is_skipped),
        cmocka_unit_test(test_unterminated_header_is_dropped),
        cmocka_unit_test(test_guards),
        cmocka_unit_test(test_body_content_length),
        cmocka_unit_test(test_body_chunked_decoded),
        cmocka_unit_test(test_body_truncated_is_reported),
        cmocka_unit_test(test_no_body_no_buffer),
        cmocka_unit_test(test_extra_header_values),
        cmocka_unit_test(test_provider_emits_buffers),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
