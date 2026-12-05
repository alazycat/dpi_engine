/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_tls_cert.c - Unit tests for the TLS certificate chain parser
 *
 * The parser eats attacker-controlled DER from a handshake message, so the
 * tests concentrate on two things: the fields of real certificates (the
 * fixtures below are OpenSSL EC certificates, so the expected subjects,
 * issuers and dates are known), and every truncation/inconsistency being
 * rejected without reading past the buffer.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

#include <cmocka.h>

#include "parser/tls_cert.h"
#include "dpi_errno.h"
#include "tls_cert_fixture.h"

#include "tls_cert_fixture.h"

/* Deadline sanity: the fixtures were created on 2026-12-05, the leaf is
 * valid for a year, the root for ten. */
#define NOW_BEFORE_LEAF   1000000000u      /* 2001-09-09 */
#define NOW_IN_LEAF       1790000000u      /* 2026-09-21, inside leaf */
#define NOW_AFTER_LEAF    1900000000u      /* 2030-03-17, leaf expired */

/* ============================================================================
 * Single certificate
 * ============================================================================ */

static void test_leaf_fields(void **state)
{
    struct tls_cert_entry e;

    (void)state;

    assert_int_equal(tls_cert_parse(s_cert_leaf, sizeof(s_cert_leaf),
                                    NOW_IN_LEAF, &e), DPI_SUCCESS);
    assert_string_equal(e.subject, "C=CN, O=DPI Test, CN=example.test");
    assert_string_equal(e.issuer,
                        "C=CN, O=DPI Test, CN=DPI Test Intermediate CA");
    assert_int_equal(e.flags & TLS_CERT_F_UNPARSED, 0);
    assert_int_equal(e.flags & TLS_CERT_F_SELF_SIGNED, 0);
    assert_int_equal(e.flags & TLS_CERT_F_EXPIRED, 0);
    assert_int_equal(e.der_len, sizeof(s_cert_leaf));
    assert_true(e.not_before > 1700000000u);   /* not a parse artefact */
    assert_true(e.not_after > e.not_before);
}

static void test_root_is_self_signed(void **state)
{
    struct tls_cert_entry e;

    (void)state;

    assert_int_equal(tls_cert_parse(s_cert_root, sizeof(s_cert_root),
                                    NOW_IN_LEAF, &e), DPI_SUCCESS);
    assert_int_equal(e.flags & TLS_CERT_F_SELF_SIGNED, TLS_CERT_F_SELF_SIGNED);
    assert_string_equal(e.subject, e.issuer);
    assert_string_equal(e.subject, "C=CN, O=DPI Test, CN=DPI Test Root CA");
}

static void test_validity_flags(void **state)
{
    struct tls_cert_entry e;

    (void)state;

    assert_int_equal(tls_cert_parse(s_cert_leaf, sizeof(s_cert_leaf),
                                    NOW_AFTER_LEAF, &e), DPI_SUCCESS);
    assert_int_equal(e.flags & TLS_CERT_F_EXPIRED, TLS_CERT_F_EXPIRED);

    assert_int_equal(tls_cert_parse(s_cert_leaf, sizeof(s_cert_leaf),
                                    NOW_BEFORE_LEAF, &e), DPI_SUCCESS);
    assert_int_equal(e.flags & TLS_CERT_F_NOT_YET, TLS_CERT_F_NOT_YET);
    assert_int_equal(e.flags & TLS_CERT_F_EXPIRED, 0);
}

static void test_parse_rejects_invalid(void **state)
{
    struct tls_cert_entry e;

    (void)state;

    assert_int_equal(tls_cert_parse(NULL, 100, 0, &e), -DPI_EINVAL);
    assert_int_equal(tls_cert_parse(s_cert_leaf, 0, 0, NULL), -DPI_EINVAL);

    /* Not a SEQUENCE: reported as unparsed, never as garbage fields */
    {
        uint8_t junk[16];

        memset(junk, 0x42, sizeof(junk));
        assert_int_equal(tls_cert_parse(junk, sizeof(junk), 0, &e),
                         DPI_SUCCESS);
        assert_int_equal(e.flags & TLS_CERT_F_UNPARSED,
                         TLS_CERT_F_UNPARSED);
        assert_string_equal(e.subject, "");
    }
}

/* Every prefix length must be handled: either the TBS fields are inside
 * the prefix (parsed) or the entry is flagged unparsed - never a crash and
 * never a read past the prefix. */
static void test_every_prefix_length(void **state)
{
    struct tls_cert_entry e;
    size_t len;

    (void)state;

    for (len = 0; len <= sizeof(s_cert_leaf); len++) {
        assert_int_equal(tls_cert_parse(s_cert_leaf, len, NOW_IN_LEAF, &e),
                         DPI_SUCCESS);
        if ((e.flags & TLS_CERT_F_UNPARSED) == 0) {
            /* A successful parse must have produced real fields */
            assert_true(e.subject[0] != '\0');
            assert_true(e.not_after > 0);
        }
    }
}

/* ============================================================================
 * Certificate message
 * ============================================================================ */

static void test_message_chain(void **state)
{
    struct tls_cert_chain chain;

    (void)state;

    assert_int_equal(tls_cert_parse_message(s_cert_message,
                                            sizeof(s_cert_message),
                                            NOW_IN_LEAF, &chain), DPI_SUCCESS);
    assert_int_equal(chain.count, 3);
    assert_int_equal(chain.more, 0);
    assert_int_equal(chain.partial, 0);

    assert_string_equal(chain.cert[0].subject, "C=CN, O=DPI Test, CN=example.test");
    assert_string_equal(chain.cert[1].subject,
                        "C=CN, O=DPI Test, CN=DPI Test Intermediate CA");
    assert_string_equal(chain.cert[2].subject, "C=CN, O=DPI Test, CN=DPI Test Root CA");
    assert_int_equal(chain.cert[2].flags & TLS_CERT_F_SELF_SIGNED,
                     TLS_CERT_F_SELF_SIGNED);
    assert_int_equal(chain.cert[0].der_len, sizeof(s_cert_leaf));
    assert_int_equal(chain.cert[1].der_len, sizeof(s_cert_intermediate));
    assert_int_equal(chain.cert[2].der_len, sizeof(s_cert_root));
}

static void test_message_rejects_inconsistent(void **state)
{
    struct tls_cert_chain chain;
    uint8_t buf[2048];

    (void)state;

    assert_int_equal(tls_cert_parse_message(NULL, 100, 0, &chain), -DPI_EINVAL);
    assert_int_equal(tls_cert_parse_message(s_cert_message, 2, 0, &chain),
                     -DPI_EINVAL);

    /* List length larger than the message */
    memcpy(buf, s_cert_message, sizeof(s_cert_message));
    buf[0] = 0x00;
    buf[1] = 0x10;
    buf[2] = 0x00;
    assert_int_equal(tls_cert_parse_message(buf, sizeof(s_cert_message), 0,
                                            &chain), -DPI_EINVAL);

    /* First certificate length larger than the list */
    memcpy(buf, s_cert_message, sizeof(s_cert_message));
    buf[3] = 0x00;
    buf[4] = 0x20;
    buf[5] = 0x00;
    assert_int_equal(tls_cert_parse_message(buf, sizeof(s_cert_message), 0,
                                            &chain), -DPI_EINVAL);

    /* Message truncated right after the list length */
    assert_int_equal(tls_cert_parse_message(s_cert_message, 3, 0, &chain),
                     -DPI_EINVAL);
}

static void test_message_truncated_by_one(void **state)
{
    struct tls_cert_chain chain;

    (void)state;

    /* One byte short of the full message must be rejected, not parsed
     * with a half-read certificate. */
    assert_int_equal(tls_cert_parse_message(s_cert_message,
                                            sizeof(s_cert_message) - 1, 0,
                                            &chain), -DPI_EINVAL);
}

/* ============================================================================
 * Record stream
 * ============================================================================ */

/** Wrap a handshake message body in one TLS record */
static size_t wrap_record(uint8_t hs_type, const uint8_t *body, size_t len,
                          uint8_t *out, size_t out_size)
{
    size_t total = 4 + len;

    assert_true(total + 5 <= out_size);
    out[0] = 0x16;                  /* handshake */
    out[1] = 0x03;
    out[2] = 0x03;
    out[3] = (uint8_t)(total >> 8);
    out[4] = (uint8_t)(total & 0xFF);
    out[5] = hs_type;
    out[6] = (uint8_t)(len >> 16);
    out[7] = (uint8_t)(len >> 8);
    out[8] = (uint8_t)(len & 0xFF);
    memcpy(out + 9, body, len);
    return total + 5;
}

/** Wrap a raw record payload (no handshake header: a message continuation) */
static size_t wrap_raw(uint8_t type, const uint8_t *payload, size_t len,
                       uint8_t *out, size_t out_size)
{
    assert_true(len + 5 <= out_size);
    out[0] = type;
    out[1] = 0x03;
    out[2] = 0x03;
    out[3] = (uint8_t)(len >> 8);
    out[4] = (uint8_t)(len & 0xFF);
    memcpy(out + 5, payload, len);
    return len + 5;
}

/* The Certificate message body is s_cert_message; the stream expects the
 * handshake message body (without the 4-byte header). */
static void test_stream_whole_message(void **state)
{
    struct tls_cert_stream st;
    uint8_t rec[4096];
    size_t rec_len;

    (void)state;

    memset(&st, 0, sizeof(st));
    rec_len = wrap_record(11, s_cert_message, sizeof(s_cert_message), rec,
                          sizeof(rec));

    assert_int_equal(tls_cert_stream_feed(&st, rec, rec_len, NOW_IN_LEAF),
                     TLS_CERT_SCAN_FOUND);
    assert_int_equal(st.chain.count, 3);
    assert_string_equal(st.chain.cert[0].subject, "C=CN, O=DPI Test, CN=example.test");
    assert_int_equal(st.chain.cert[2].flags & TLS_CERT_F_SELF_SIGNED,
                     TLS_CERT_F_SELF_SIGNED);
}

/* Same bytes delivered one at a time: the framing state machine must not
 * depend on segmentation. */
static void test_stream_byte_at_a_time(void **state)
{
    struct tls_cert_stream st;
    uint8_t rec[4096];
    size_t rec_len;
    size_t i;
    int r = TLS_CERT_SCAN_MORE;

    (void)state;

    memset(&st, 0, sizeof(st));
    rec_len = wrap_record(11, s_cert_message, sizeof(s_cert_message), rec,
                          sizeof(rec));

    for (i = 0; i < rec_len; i++) {
        r = tls_cert_stream_feed(&st, rec + i, 1, NOW_IN_LEAF);
        if (r != TLS_CERT_SCAN_MORE) {
            break;
        }
    }
    assert_int_equal(r, TLS_CERT_SCAN_FOUND);
    assert_int_equal(i, rec_len - 1);       /* found on the last byte */
    assert_int_equal(st.chain.count, 3);
    assert_int_equal(st.chain.partial, 0);
}

/* ServerHello record first, then the Certificate: the walker must skip the
 * message it does not want and keep the message state across records. */
static void test_stream_after_other_handshake(void **state)
{
    struct tls_cert_stream st;
    uint8_t buf[4096];
    size_t off = 0;
    static const uint8_t server_hello[] = { 0x03, 0x03, 0xAA, 0xBB };

    (void)state;

    memset(&st, 0, sizeof(st));
    off += wrap_record(2, server_hello, sizeof(server_hello), buf + off,
                       sizeof(buf) - off);
    off += wrap_record(11, s_cert_message, sizeof(s_cert_message), buf + off,
                       sizeof(buf) - off);

    assert_int_equal(tls_cert_stream_feed(&st, buf, off, NOW_IN_LEAF),
                     TLS_CERT_SCAN_FOUND);
    assert_int_equal(st.chain.count, 3);
}

/* The Certificate message split across two records: the message state has
 * to survive the record boundary (this is how TLS 1.2 servers with big
 * chains show up on the wire). */
static void test_stream_message_across_records(void **state)
{
    struct tls_cert_stream st;
    uint8_t buf[4096];
    size_t off = 0;
    size_t half = sizeof(s_cert_message) / 2;

    (void)state;

    memset(&st, 0, sizeof(st));

    /* First record: complete 4-byte handshake header + first half */
    {
        uint32_t hs_len = (uint32_t)sizeof(s_cert_message);
        size_t body = 4 + half;

        buf[off++] = 0x16;
        buf[off++] = 0x03;
        buf[off++] = 0x03;
        buf[off++] = (uint8_t)(body >> 8);
        buf[off++] = (uint8_t)(body & 0xFF);
        buf[off++] = 11;
        buf[off++] = (uint8_t)(hs_len >> 16);
        buf[off++] = (uint8_t)(hs_len >> 8);
        buf[off++] = (uint8_t)(hs_len & 0xFF);
        memcpy(buf + off, s_cert_message, half);
        off += half;
    }
    /* Second record: the rest of the same handshake message, so it must
     * NOT repeat the handshake header. */
    off += wrap_raw(0x16, s_cert_message + half,
                    sizeof(s_cert_message) - half, buf + off,
                    sizeof(buf) - off);

    assert_int_equal(tls_cert_stream_feed(&st, buf, off, NOW_IN_LEAF),
                     TLS_CERT_SCAN_FOUND);
    assert_int_equal(st.chain.count, 3);
}

/* TLS 1.3: ServerHello, then ChangeCipherSpec, then everything encrypted */
static void test_stream_tls13_absent(void **state)
{
    struct tls_cert_stream st;
    uint8_t buf[256];
    size_t off = 0;
    static const uint8_t server_hello[] = { 0x03, 0x03, 0xAA, 0xBB };
    static const uint8_t ccs[] = { 0x01 };

    (void)state;

    memset(&st, 0, sizeof(st));
    off += wrap_record(2, server_hello, sizeof(server_hello), buf + off,
                       sizeof(buf) - off);
    buf[off++] = 0x14;              /* ChangeCipherSpec */
    buf[off++] = 0x03;
    buf[off++] = 0x03;
    buf[off++] = 0x00;
    buf[off++] = 0x01;
    buf[off++] = ccs[0];

    assert_int_equal(tls_cert_stream_feed(&st, buf, off, NOW_IN_LEAF),
                     TLS_CERT_SCAN_ABSENT);
}

static void test_stream_rejects_non_tls(void **state)
{
    struct tls_cert_stream st;
    static const uint8_t junk[] = { 'G', 'E', 'T', ' ', '/', ' ', 'H', 'T' };

    (void)state;

    memset(&st, 0, sizeof(st));
    assert_int_equal(tls_cert_stream_feed(&st, junk, sizeof(junk), 0),
                     TLS_CERT_SCAN_ABSENT);

    /* A record whose version field is not 3.x */
    memset(&st, 0, sizeof(st));
    assert_int_equal(tls_cert_stream_feed(&st, s_cert_message,
                                          sizeof(s_cert_message), 0),
                     TLS_CERT_SCAN_ABSENT);
}

static void test_stream_stop_and_null(void **state)
{
    struct tls_cert_stream st;

    (void)state;

    assert_int_equal(tls_cert_stream_feed(NULL, s_cert_message, 10, 0),
                     TLS_CERT_SCAN_ABSENT);

    memset(&st, 0, sizeof(st));
    st.result = TLS_CERT_SCAN_MORE;
    tls_cert_stream_stop(&st, TLS_CERT_SCAN_ABSENT);
    assert_int_equal(st.result, TLS_CERT_SCAN_ABSENT);
    /* Feeding after stop keeps the verdict */
    assert_int_equal(tls_cert_stream_feed(&st, s_cert_message, 10, 0),
                     TLS_CERT_SCAN_ABSENT);

    /* Truncated record header alone: needs more bytes */
    memset(&st, 0, sizeof(st));
    assert_int_equal(tls_cert_stream_feed(&st, s_cert_message, 3, 0),
                     TLS_CERT_SCAN_MORE);
}

/* ============================================================================
 * Test Group
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_leaf_fields),
        cmocka_unit_test(test_root_is_self_signed),
        cmocka_unit_test(test_validity_flags),
        cmocka_unit_test(test_parse_rejects_invalid),
        cmocka_unit_test(test_every_prefix_length),
        cmocka_unit_test(test_message_chain),
        cmocka_unit_test(test_message_rejects_inconsistent),
        cmocka_unit_test(test_message_truncated_by_one),
        cmocka_unit_test(test_stream_whole_message),
        cmocka_unit_test(test_stream_byte_at_a_time),
        cmocka_unit_test(test_stream_after_other_handshake),
        cmocka_unit_test(test_stream_message_across_records),
        cmocka_unit_test(test_stream_tls13_absent),
        cmocka_unit_test(test_stream_rejects_non_tls),
        cmocka_unit_test(test_stream_stop_and_null),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
