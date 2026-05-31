/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_meta_tls.c - Unit tests for TLS metadata extraction
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>

#include <cmocka.h>

#include "metadata/meta_tls.h"
#include "include/dpi_errno.h"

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
    struct dpi_meta_tls tls;
    int ret;

    ret = meta_tls_extract(NULL, &tls);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_extract_null_tls(void **state)
{
    struct ndpi_flow_struct flow = {0};
    int ret;

    ret = meta_tls_extract(&flow, NULL);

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
    struct dpi_meta_tls tls = {0};
    int ret;

    ret = meta_tls_to_json(&tls, NULL, 256);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_to_log_null_tls(void **state)
{
    char buf[256];
    int ret;

    ret = meta_tls_to_log(NULL, buf, sizeof(buf));

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_to_log_null_buf(void **state)
{
    struct dpi_meta_tls tls = {0};
    int ret;

    ret = meta_tls_to_log(&tls, NULL, 256);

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
    struct dpi_meta_tls tls;
    int ret;

    ret = meta_tls_extract(&flow, &tls);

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
        cmocka_unit_test_setup_teardown(test_to_log_null_tls, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_to_log_null_buf, test_setup, test_teardown),

        /* Version string tests */
        cmocka_unit_test_setup_teardown(test_version_str_valid, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_version_str_unknown, test_setup, test_teardown),

        /* Cipher suite tests */
        cmocka_unit_test_setup_teardown(test_cipher_name_known, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_cipher_name_unknown, test_setup, test_teardown),

        /* Empty flow tests */
        cmocka_unit_test_setup_teardown(test_extract_empty_flow, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_has_data_empty, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}