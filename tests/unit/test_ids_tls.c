/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_ids_tls.c - TLS buffers for IDS rules (SNI, certificate subject)
 *
 * The buffers are decoded fields, so the tests build real wire formats: a
 * ClientHello record with a server_name extension (split across feeds) and
 * a Certificate record carrying the OpenSSL chain fixture used by the
 * parser tests. Malformed hellos must yield no buffer, never a crash.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <cmocka.h>

#include "rules/ids_tls.h"
#include "dpi_errno.h"
#include "tls_cert_fixture.h"

struct captured {
    unsigned messages;
    char sni[128];
    char subject[256];
    char issuer[256];
    unsigned client_calls;
    unsigned server_calls;
    uint8_t cert_head[64];      /**< First bytes of tls.certs */
    size_t cert_head_len;
};

static int on_msg(void *user, bool from_client, const struct ids_tls_msg *msg)
{
    struct captured *c = user;

    c->messages++;
    if (msg->certs != NULL && msg->certs_len > 0) {
        c->cert_head_len = (msg->certs_len < sizeof(c->cert_head))
                               ? msg->certs_len
                               : sizeof(c->cert_head);
        memcpy(c->cert_head, msg->certs, c->cert_head_len);
    }
    if (from_client) {
        c->client_calls++;
        if (msg->sni != NULL && msg->sni_len < sizeof(c->sni)) {
            memcpy(c->sni, msg->sni, msg->sni_len);
            c->sni[msg->sni_len] = '\0';
        }
    } else {
        c->server_calls++;
        if (msg->cert_subject != NULL &&
            msg->cert_subject_len < sizeof(c->subject)) {
            memcpy(c->subject, msg->cert_subject, msg->cert_subject_len);
            c->subject[msg->cert_subject_len] = '\0';
        }
        if (msg->cert_issuer != NULL && msg->cert_issuer_len < sizeof(c->issuer)) {
            memcpy(c->issuer, msg->cert_issuer, msg->cert_issuer_len);
            c->issuer[msg->cert_issuer_len] = '\0';
        }
    }
    return 0;
}

/** Build a ClientHello record with one SNI entry; returns the record length */
static size_t build_client_hello(uint8_t *out, const char *host)
{
    uint8_t body[512];
    size_t pos = 0;
    size_t host_len = strlen(host);
    size_t sni_ext_len;
    size_t i;

    /* ClientHello body */
    body[pos++] = 0x03;                 /* version TLS 1.2 */
    body[pos++] = 0x03;
    for (i = 0; i < 32; i++) {          /* random */
        body[pos++] = (uint8_t)i;
    }
    body[pos++] = 0;                    /* session id length */
    body[pos++] = 0x00;                 /* cipher suites */
    body[pos++] = 0x02;
    body[pos++] = 0x13;
    body[pos++] = 0x01;
    body[pos++] = 1;                    /* compression */
    body[pos++] = 0;
    /* extensions */
    sni_ext_len = 2 + 3 + host_len;
    body[pos++] = (uint8_t)((sni_ext_len + 4) >> 8);
    body[pos++] = (uint8_t)((sni_ext_len + 4) & 0xFF);
    body[pos++] = 0x00;                 /* type 0 = server_name */
    body[pos++] = 0x00;
    body[pos++] = (uint8_t)(sni_ext_len >> 8);
    body[pos++] = (uint8_t)(sni_ext_len & 0xFF);
    body[pos++] = (uint8_t)((host_len + 3) >> 8);   /* list length */
    body[pos++] = (uint8_t)((host_len + 3) & 0xFF);
    body[pos++] = 0x00;                 /* host_name type */
    body[pos++] = (uint8_t)(host_len >> 8);
    body[pos++] = (uint8_t)(host_len & 0xFF);
    memcpy(body + pos, host, host_len);
    pos += host_len;

    /* Handshake header + record header */
    {
        size_t hs_len = pos + 4;
        size_t rec_len = 5 + hs_len;

        out[0] = 0x16;
        out[1] = 0x03;
        out[2] = 0x01;
        out[3] = (uint8_t)(hs_len >> 8);
        out[4] = (uint8_t)(hs_len & 0xFF);
        out[5] = 0x01;                  /* ClientHello */
        out[6] = (uint8_t)(pos >> 16);
        out[7] = (uint8_t)(pos >> 8);
        out[8] = (uint8_t)(pos & 0xFF);
        memcpy(out + 9, body, pos);
        return rec_len;
    }
}

/** Wrap a handshake message body in one TLS record */
static size_t wrap_cert_record(uint8_t *out)
{
    size_t body_len = sizeof(s_cert_message);
    size_t hs_len = 4 + body_len;
    size_t rec_len = 5 + hs_len;

    out[0] = 0x16;
    out[1] = 0x03;
    out[2] = 0x03;
    out[3] = (uint8_t)(hs_len >> 8);
    out[4] = (uint8_t)(hs_len & 0xFF);
    out[5] = 11;                        /* Certificate */
    out[6] = (uint8_t)(body_len >> 16);
    out[7] = (uint8_t)(body_len >> 8);
    out[8] = (uint8_t)(body_len & 0xFF);
    memcpy(out + 9, s_cert_message, body_len);
    return rec_len;
}

static void test_sni_single_feed(void **state)
{
    uint8_t rec[1024];
    size_t len = build_client_hello(rec, "evil.example");
    struct ids_tls_stream st;
    struct captured cap;

    (void)state;

    memset(&st, 0, sizeof(st));
    memset(&cap, 0, sizeof(cap));
    assert_int_equal(ids_tls_feed(&st, true, rec, len, on_msg, &cap), 1);
    assert_string_equal(cap.sni, "evil.example");
    assert_int_equal(cap.client_calls, 1);

    /* A second ClientHello is not processed (one per flow is the point) */
    assert_int_equal(ids_tls_feed(&st, true, rec, len, on_msg, &cap), 0);
}

static void test_sni_split_across_runs(void **state)
{
    uint8_t rec[1024];
    size_t len = build_client_hello(rec, "split.example");
    struct ids_tls_stream st;
    struct captured cap;
    size_t i;

    (void)state;

    /* Byte at a time: the record has to be reassembled before parsing */
    memset(&st, 0, sizeof(st));
    memset(&cap, 0, sizeof(cap));
    for (i = 0; i < len; i++) {
        (void)ids_tls_feed(&st, true, rec + i, 1, on_msg, &cap);
    }
    assert_int_equal(cap.messages, 1);
    assert_string_equal(cap.sni, "split.example");
}

static void test_certificate_chain(void **state)
{
    uint8_t rec[4096];
    size_t len = wrap_cert_record(rec);
    struct ids_tls_stream st;
    struct captured cap;

    (void)state;

    memset(&st, 0, sizeof(st));
    memset(&cap, 0, sizeof(cap));
    assert_int_equal(ids_tls_feed(&st, false, rec, len, on_msg, &cap), 1);
    assert_int_equal(cap.server_calls, 1);
    /* The fixture's leaf: CN=example.test, issued by the intermediate */
    assert_non_null(strstr(cap.subject, "example.test"));
    assert_non_null(strstr(cap.issuer, "DPI Test Intermediate CA"));

    /* tls.certs carries the head of the leaf certificate, which is the
     * DER sequence header a rule would match on */
    assert_true(cap.cert_head_len > 0);
    assert_int_equal(cap.cert_head[0], 0x30);   /* SEQUENCE */
    assert_true(st.certs.leaf_len >= cap.cert_head_len);
    assert_false(st.certs.leaf_truncated);

    /* Further server bytes are ignored once the chain is resolved */
    assert_int_equal(ids_tls_feed(&st, false, rec, len, on_msg, &cap), 0);
}

static void test_no_buffers_for_non_tls_and_truncation(void **state)
{
    uint8_t junk[512];
    struct ids_tls_stream st;
    struct captured cap;

    (void)state;

    /* Plain HTTP on the client side: no SNI, no callbacks, no crash */
    memset(&st, 0, sizeof(st));
    memset(&cap, 0, sizeof(cap));
    memset(junk, 'x', sizeof(junk));
    assert_int_equal(ids_tls_feed(&st, true, junk, 64, on_msg, &cap), 0);
    assert_int_equal(cap.messages, 0);

    /* Handshake record whose payload is not a ClientHello */
    memset(&st, 0, sizeof(st));
    memset(&cap, 0, sizeof(cap));
    memset(junk, 0, sizeof(junk));
    junk[0] = 0x16;
    junk[1] = 0x03;
    junk[2] = 0x01;
    junk[3] = 0x00;
    junk[4] = 0x04;
    junk[5] = 0x0B;                     /* Certificate, not ClientHello */
    assert_int_equal(ids_tls_feed(&st, true, junk, 9, on_msg, &cap), 0);
    assert_int_equal(cap.messages, 0);

    /* Truncated ClientHello: no buffers, state becomes "give up" */
    {
        uint8_t rec[1024];
        size_t len = build_client_hello(rec, "short.example");

        memset(&st, 0, sizeof(st));
        memset(&cap, 0, sizeof(cap));
        assert_int_equal(ids_tls_feed(&st, true, rec, len - 5, on_msg, &cap),
                         0);
        assert_int_equal(cap.messages, 0);
    }
}

static void test_guards(void **state)
{
    struct ids_tls_stream st;
    struct captured cap;
    uint8_t b = 0;

    (void)state;

    memset(&st, 0, sizeof(st));
    memset(&cap, 0, sizeof(cap));
    assert_int_equal(ids_tls_feed(NULL, true, &b, 1, on_msg, &cap),
                     -DPI_EINVAL);
    assert_int_equal(ids_tls_feed(&st, true, NULL, 1, on_msg, &cap),
                     -DPI_EINVAL);
    assert_int_equal(ids_tls_feed(&st, true, &b, 0, on_msg, &cap),
                     -DPI_EINVAL);
    assert_int_equal(ids_tls_feed(&st, true, &b, 1, NULL, &cap),
                     -DPI_EINVAL);
    ids_tls_reset(NULL);
    ids_tls_reset(&st);
    assert_int_equal(st.len, 0);
    assert_int_equal(st.state, 0);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_sni_single_feed),
        cmocka_unit_test(test_sni_split_across_runs),
        cmocka_unit_test(test_certificate_chain),
        cmocka_unit_test(test_no_buffers_for_non_tls_and_truncation),
        cmocka_unit_test(test_guards),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
