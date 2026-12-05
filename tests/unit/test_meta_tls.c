/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_meta_tls.c - Unit tests for TLS metadata extraction
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <cmocka.h>

#include "metadata/meta_tls.h"
#include "metadata/metadata_types.h"
#include "common/utils.h"
#include "dpi_errno.h"
#include "tls_cert_fixture.h"

/* ============================================================================
 * Test Setup/Teardown
 * ============================================================================ */

static int test_setup(void **state)
{
    return 0;
}

static int test_teardown(void **state)
{
    return 0;
}

/* ============================================================================
 * Null Parameter Tests
 * ============================================================================ */

static void test_extract_null_flow(void **state)
{
    meta_tls_state_t tls;
    int ret;

    ret = meta_tls_extract(NULL, &tls, NULL);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_extract_null_tls(void **state)
{
    struct ndpi_flow_struct flow = {0};
    int ret;

    ret = meta_tls_extract(&flow, NULL, NULL);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_has_data_null(void **state)
{
    bool ret;

    ret = meta_tls_has_data(NULL);

    assert_false(ret);
}

static void test_to_json_null_tls(void **state)
{
    char buf[256];
    int ret;

    ret = meta_tls_to_json(NULL, buf, sizeof(buf));

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_to_json_null_buf(void **state)
{
    meta_tls_state_t tls = {0};
    int ret;

    ret = meta_tls_to_json(&tls, NULL, 256);

    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * TLS Version String Tests
 * ============================================================================ */

static void test_version_str_valid(void **state)
{
    assert_string_equal(meta_tls_version_str(0x00), "SSL 3.0");
    assert_string_equal(meta_tls_version_str(0x01), "TLS 1.0");
    assert_string_equal(meta_tls_version_str(0x02), "TLS 1.1");
    assert_string_equal(meta_tls_version_str(0x03), "TLS 1.2");
    assert_string_equal(meta_tls_version_str(0x04), "TLS 1.3");
}

static void test_version_str_unknown(void **state)
{
    assert_string_equal(meta_tls_version_str(0xFF), "UNKNOWN");
    assert_string_equal(meta_tls_version_str(100), "UNKNOWN");
}

/* ============================================================================
 * Cipher Suite Name Tests
 * ============================================================================ */

static void test_cipher_name_known(void **state)
{
    assert_string_equal(meta_tls_cipher_name(0x002F), "TLS_RSA_WITH_AES_128_CBC_SHA");
    assert_string_equal(meta_tls_cipher_name(0xC02F), "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
    assert_string_equal(meta_tls_cipher_name(0x1301), "TLS_AES_128_GCM_SHA256");
    assert_string_equal(meta_tls_cipher_name(0x1302), "TLS_AES_256_GCM_SHA384");
    assert_string_equal(meta_tls_cipher_name(0x1303), "TLS_CHACHA20_POLY1305_SHA256");
}

static void test_cipher_name_unknown(void **state)
{
    assert_string_equal(meta_tls_cipher_name(0x0000), "UNKNOWN");
    assert_string_equal(meta_tls_cipher_name(0xFFFF), "UNKNOWN");
}

/* ============================================================================
 * Empty Flow Tests
 * ============================================================================ */

static void test_extract_empty_flow(void **state)
{
    struct ndpi_flow_struct flow = {0};
    meta_tls_state_t tls;
    int ret;

    /* No handler state (batch call): never wait */
    ret = meta_tls_extract(&flow, &tls, NULL);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(tls.tls_version, 0);
    assert_int_equal(tls.cipher_suite, 0);
    assert_string_equal(tls.sni, "");
}

static void test_has_data_empty(void **state)
{
    struct ndpi_flow_struct flow = {0};

    assert_false(meta_tls_has_data(&flow));
}


/* ============================================================================
 * JA3 (client fingerprint)
 * ============================================================================ */

/* One ClientHello, built to match the JA3 vector below:
 *   ciphers 1301,1302,c02b / extensions 0,11,10,13,43 / groups 29,23 /
 *   point formats 0 */
static const uint8_t s_client_hello[] = {
    0x01, 0x00, 0x00, 0x50, 0x03, 0x03, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
    0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11,
    0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
    0x1e, 0x1f, 0x00, 0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0xc0, 0x2b, 0x01,
    0x00, 0x00, 0x21, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x0b, 0x00,
    0x02, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00,
    0x17, 0x00, 0x0d, 0x00, 0x02, 0x00, 0x00, 0x00, 0x2b, 0x00, 0x01, 0x00,
};

/* TLS record wrapping the handshake message above */
static void wrap_record(const uint8_t *hs, size_t hs_len, uint8_t *out,
                        size_t *out_len)
{
    out[0] = 0x16;              /* handshake */
    out[1] = 0x03;
    out[2] = 0x01;
    out[3] = (uint8_t)(hs_len >> 8);
    out[4] = (uint8_t)(hs_len & 0xFF);
    memcpy(out + 5, hs, hs_len);
    *out_len = hs_len + 5;
}

static void test_ja3_string_and_hash(void **state)
{
    char str[512];
    char hex[DPI_META_TLS_FINGERPRINT_LEN];
    uint8_t digest[DPI_MD5_DIGEST_SIZE];

    (void)state;

    assert_int_equal(meta_tls_ja3_string(s_client_hello,
                                         sizeof(s_client_hello), str,
                                         sizeof(str)), DPI_SUCCESS);
    assert_string_equal(str, "771,4865-4866-49195,0-11-10-13-43,29-23,0");

    /* Expected MD5 computed independently (md5sum of the string above) */
    dpi_md5(str, strlen(str), digest);
    dpi_digest_to_hex(digest, sizeof(digest), hex);
    assert_string_equal(hex, "bbd660035c16e9b9bb0c33e2899a44c1");
}

static void test_ja3_rejects_malformed(void **state)
{
    char str[512];
    uint8_t buf[128];
    size_t len = sizeof(s_client_hello);

    (void)state;

    assert_int_equal(meta_tls_ja3_string(NULL, 16, str, sizeof(str)),
                     -DPI_EINVAL);
    assert_int_equal(meta_tls_ja3_string(s_client_hello, 3, str, sizeof(str)),
                     -DPI_EINVAL);

    /* Wrong handshake type */
    memcpy(buf, s_client_hello, len);
    buf[0] = 2;
    assert_int_equal(meta_tls_ja3_string(buf, len, str, sizeof(str)),
                     -DPI_EINVAL);

    /* Every truncation must be rejected, never read past the end */
    {
        size_t cut;

        for (cut = 0; cut < len; cut++) {
            assert_int_equal(meta_tls_ja3_string(s_client_hello, cut, str,
                                                 sizeof(str)), -DPI_EINVAL);
        }
    }

    /* Output too small: must fail instead of producing a partial hash */
    assert_int_equal(meta_tls_ja3_string(s_client_hello, len, str, 8),
                     -DPI_ENOMEM);

    /* Inconsistent extension block: total length runs past the message
     * (offset 49 = extension-list length; the fixture has 33 bytes left) */
    memcpy(buf, s_client_hello, len);
    buf[49] = 0x00;
    buf[50] = 0xFF;
    assert_int_equal(meta_tls_ja3_string(buf, len, str, sizeof(str)),
                     -DPI_EINVAL);

    /* supported_groups list length (offset 67) claims more groups than the
     * extension carries: the curve list must not be read past its field */
    memcpy(buf, s_client_hello, len);
    buf[67] = 0x00;
    buf[68] = 0x10;
    assert_int_equal(meta_tls_ja3_string(buf, len, str, sizeof(str)),
                     -DPI_EINVAL);
}

static void test_ja3_from_incremental_state(void **state)
{
    struct ndpi_flow_struct flow = {0};
    meta_tls_state_t tls;
    uint8_t record[256];
    size_t rec_len;
    void *st;
    const metadata_handler_t *handler = meta_tls_get_handler();

    (void)state;

    assert_int_equal(handler->state_size > 0, 1);
    st = calloc(1, handler->state_size);
    assert_non_null(st);

    wrap_record(s_client_hello, sizeof(s_client_hello), record, &rec_len);

    /* Split across two TCP segments: the parser reassembles them */
    assert_int_equal(meta_tls_process_packet(record, 11, true, st),
                     DPI_SUCCESS);

    /* Nothing settles before the server had a chance to send the cert */
    assert_int_equal(meta_tls_extract(&flow, &tls, st), -DPI_EAGAIN);

    assert_int_equal(meta_tls_process_packet(record + 11,
                                             (uint16_t)(rec_len - 11), true,
                                             st), DPI_SUCCESS);

    /* Server side: first payload only -> still waiting */
    assert_int_equal(meta_tls_process_packet((const uint8_t *)"x", 1, false,
                                             st), DPI_SUCCESS);
    assert_int_equal(meta_tls_extract(&flow, &tls, st), -DPI_EAGAIN);

    /* Server side settles after the bounded wait */
    assert_int_equal(meta_tls_process_packet((const uint8_t *)"x", 1, false,
                                             st), DPI_SUCCESS);
    assert_int_equal(meta_tls_process_packet((const uint8_t *)"x", 1, false,
                                             st), DPI_SUCCESS);
    assert_int_equal(meta_tls_extract(&flow, &tls, st), DPI_SUCCESS);
    assert_string_equal(tls.ja3, "bbd660035c16e9b9bb0c33e2899a44c1");

    free(st);
}

static void test_ja3_absent_for_non_tls_client_bytes(void **state)
{
    struct ndpi_flow_struct flow = {0};
    meta_tls_state_t tls;
    void *st;
    const metadata_handler_t *handler = meta_tls_get_handler();

    (void)state;

    st = calloc(1, handler->state_size);
    assert_non_null(st);

    /* Plain HTTP request: the handler must not invent a fingerprint. It
     * still waits for the server (the flow was classified as TLS, so the
     * certificate may yet show up), and settles on the bounded wait. */
    assert_int_equal(meta_tls_process_packet((const uint8_t *)"GET / HTTP/1.1\r\n\r\n",
                                             18, true, st), DPI_SUCCESS);
    assert_int_equal(meta_tls_extract(&flow, &tls, st), -DPI_EAGAIN);

    assert_int_equal(meta_tls_process_packet((const uint8_t *)"x", 1, false,
                                             st), DPI_SUCCESS);
    assert_int_equal(meta_tls_process_packet((const uint8_t *)"x", 1, false,
                                             st), DPI_SUCCESS);
    assert_int_equal(meta_tls_process_packet((const uint8_t *)"x", 1, false,
                                             st), DPI_SUCCESS);
    assert_int_equal(meta_tls_extract(&flow, &tls, st), DPI_SUCCESS);
    assert_string_equal(tls.ja3, "");

    free(st);
}

/* ============================================================================
 * Certificate chain through the handler
 * ============================================================================ */

/** Wrap a handshake message body in one TLS record, append to @p buf */
static size_t append_record(uint8_t *buf, size_t off, size_t cap,
                            uint8_t hs_type, const uint8_t *body, size_t len)
{
    size_t total = 4 + len;

    assert_true(off + 5 + total <= cap);
    buf[off++] = 0x16;
    buf[off++] = 0x03;
    buf[off++] = 0x03;
    buf[off++] = (uint8_t)(total >> 8);
    buf[off++] = (uint8_t)(total & 0xFF);
    buf[off++] = hs_type;
    buf[off++] = (uint8_t)(len >> 16);
    buf[off++] = (uint8_t)(len >> 8);
    buf[off++] = (uint8_t)(len & 0xFF);
    memcpy(buf + off, body, len);
    return off + len;
}

static void test_chain_through_handler(void **state)
{
    struct ndpi_flow_struct flow = {0};
    meta_tls_state_t tls;
    void *st;
    const metadata_handler_t *handler = meta_tls_get_handler();
    uint8_t buf[4096];
    size_t len = 0;
    static const uint8_t server_hello[] = { 0x03, 0x03, 0xAA, 0xBB };
    char json[4096];

    (void)state;

    st = calloc(1, handler->state_size);
    assert_non_null(st);

    /* Server: ServerHello record, then the Certificate record */
    len = append_record(buf, len, sizeof(buf), 2, server_hello,
                        sizeof(server_hello));
    len = append_record(buf, len, sizeof(buf), 11, s_cert_message,
                        sizeof(s_cert_message));

    /* Deliver in two arbitrary chunks: the framing must not care */
    assert_int_equal(meta_tls_process_packet(buf, 700, false, st),
                     DPI_SUCCESS);
    assert_int_equal(meta_tls_process_packet(buf + 700,
                                             (uint16_t)(len - 700), false, st),
                     DPI_SUCCESS);

    /* The chain is enough to settle: no waiting for the bounded budget */
    assert_int_equal(meta_tls_extract(&flow, &tls, st), DPI_SUCCESS);
    assert_int_equal(tls.chain.count, 3);
    assert_string_equal(tls.chain.cert[0].subject,
                        "C=CN, O=DPI Test, CN=example.test");
    assert_string_equal(tls.chain.cert[2].subject,
                        "C=CN, O=DPI Test, CN=DPI Test Root CA");
    assert_int_equal(tls.chain.cert[2].flags & TLS_CERT_F_SELF_SIGNED,
                     TLS_CERT_F_SELF_SIGNED);

    assert_true(meta_tls_to_json(&tls, json, sizeof(json)) > 0);
    assert_non_null(strstr(json, "\"chain\":["));
    assert_non_null(strstr(json, "CN=DPI Test Root CA"));

    /* TLS 1.3 (certificate encrypted): verdict ABSENT still settles */
    memset(st, 0, handler->state_size);
    {
        size_t off = 0;

        off = append_record(buf, off, sizeof(buf), 2, server_hello,
                            sizeof(server_hello));
        buf[off++] = 0x14;          /* ChangeCipherSpec */
        buf[off++] = 0x03;
        buf[off++] = 0x03;
        buf[off++] = 0x00;
        buf[off++] = 0x01;
        buf[off++] = 0x01;
        assert_int_equal(meta_tls_process_packet(buf, (uint16_t)off, false,
                                                 st), DPI_SUCCESS);
    }
    assert_int_equal(meta_tls_extract(&flow, &tls, st), DPI_SUCCESS);
    assert_int_equal(tls.chain.count, 0);
    assert_true(meta_tls_to_json(&tls, json, sizeof(json)) > 0);
    assert_null(strstr(json, "\"chain\""));

    free(st);
}

/* ============================================================================
 * Certificate facts and JSON
 * ============================================================================ */

static void test_cert_flags_and_json(void **state)
{
    struct ndpi_flow_struct flow = {0};
    meta_tls_state_t tls;
    char json[1024];

    (void)state;

    flow.protos.tls_quic.issuerDN = (char *)"CN=Acme Root";
    flow.protos.tls_quic.subjectDN = (char *)"CN=Acme Root";
    flow.protos.tls_quic.notBefore = 1000;
    flow.protos.tls_quic.notAfter = 2000;      /* long past */
    flow.protos.tls_quic.sha1_certificate_fingerprint[0] = 0xAA;
    snprintf(flow.protos.tls_quic.ja3_server,
             sizeof(flow.protos.tls_quic.ja3_server), "%s",
             "ec74a5c51106f0419184d0dd08fb05bc");
    snprintf(flow.protos.tls_quic.ja4_client,
             sizeof(flow.protos.tls_quic.ja4_client), "%s",
             "t13d1516h2_8daaf6152771_b186095e22b6");
    flow.protos.tls_quic.negotiated_alpn = (char *)"h2";
    snprintf(flow.host_server_name, sizeof(flow.host_server_name), "%s",
             "example.com");

    assert_int_equal(meta_tls_extract(&flow, &tls, NULL), DPI_SUCCESS);
    assert_int_equal(tls.cert_flags,
                     DPI_TLS_CERT_SELF_SIGNED | DPI_TLS_CERT_EXPIRED |
                     DPI_TLS_CERT_SHA1_KNOWN);
    assert_string_equal(tls.ja3s, "ec74a5c51106f0419184d0dd08fb05bc");
    assert_string_equal(tls.ja4, "t13d1516h2_8daaf6152771_b186095e22b6");
    assert_string_equal(tls.alpn, "h2");

    assert_true(meta_tls_to_json(&tls, json, sizeof(json)) > 0);
    assert_non_null(strstr(json, "\"ja3s\":\"ec74a5c51106f0419184d0dd08fb05bc\""));
    assert_non_null(strstr(json, "\"ja4\":\"t13d1516h2_8daaf6152771_b186095e22b6\""));
    assert_non_null(strstr(json, "\"alpn\":\"h2\""));
    assert_non_null(strstr(json, "\"cert_flags\":7"));
    /* Empty JA3 must not appear as an empty member */
    assert_null(strstr(json, "\"ja3\""));

    /* A JSON buffer that cannot hold the event must fail, not truncate */
    assert_int_equal(meta_tls_to_json(&tls, json, 64), -DPI_ENOMEM);
}

/* ============================================================================
 * Test Group
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* Null parameter tests */
        cmocka_unit_test_setup_teardown(test_extract_null_flow, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_extract_null_tls, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_has_data_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_to_json_null_tls, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_to_json_null_buf, test_setup, test_teardown),

        /* Version string tests */
        cmocka_unit_test_setup_teardown(test_version_str_valid, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_version_str_unknown, test_setup, test_teardown),

        /* Cipher suite tests */
        cmocka_unit_test_setup_teardown(test_cipher_name_known, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_cipher_name_unknown, test_setup, test_teardown),

        /* JA3 */
        cmocka_unit_test_setup_teardown(test_ja3_string_and_hash, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ja3_rejects_malformed, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ja3_from_incremental_state, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ja3_absent_for_non_tls_client_bytes, test_setup, test_teardown),

        /* Certificate chain through the handler */
        cmocka_unit_test_setup_teardown(test_chain_through_handler, test_setup, test_teardown),

        /* Certificate facts and JSON */
        cmocka_unit_test_setup_teardown(test_cert_flags_and_json, test_setup, test_teardown),

        /* Empty flow tests */
        cmocka_unit_test_setup_teardown(test_extract_empty_flow, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_has_data_empty, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
