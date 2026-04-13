/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_metadata_extract.c - Unit tests for metadata extraction
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>

#include "metadata/metadata_extract.h"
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
 * metadata_has_extractable Tests
 * ============================================================================ */

static void test_metadata_has_extractable_http(void **state)
{
    bool result = metadata_has_extractable(NDPI_PROTOCOL_HTTP);
    assert_true(result);
}

static void test_metadata_has_extractable_tls(void **state)
{
    bool result = metadata_has_extractable(NDPI_PROTOCOL_TLS);
    assert_true(result);
}

static void test_metadata_has_extractable_dns(void **state)
{
    bool result = metadata_has_extractable(NDPI_PROTOCOL_DNS);
    assert_true(result);
}

static void test_metadata_has_extractable_smtp(void **state)
{
    bool result = metadata_has_extractable(NDPI_PROTOCOL_MAIL_SMTP);
    assert_true(result);
}

static void test_metadata_has_extractable_ftp(void **state)
{
    bool result = metadata_has_extractable(NDPI_PROTOCOL_FTP_CONTROL);
    assert_true(result);
}

static void test_metadata_has_extractable_unknown(void **state)
{
    bool result = metadata_has_extractable(9999);
    assert_false(result);
}

/* ============================================================================
 * metadata_type_for_protocol Tests
 * ============================================================================ */

static void test_metadata_type_for_http(void **state)
{
    enum dpi_meta_type type = metadata_type_for_protocol(NDPI_PROTOCOL_HTTP);
    assert_int_equal(type, DPI_META_HTTP);
}

static void test_metadata_type_for_tls(void **state)
{
    enum dpi_meta_type type = metadata_type_for_protocol(NDPI_PROTOCOL_TLS);
    assert_int_equal(type, DPI_META_TLS);
}

static void test_metadata_type_for_dns(void **state)
{
    enum dpi_meta_type type = metadata_type_for_protocol(NDPI_PROTOCOL_DNS);
    assert_int_equal(type, DPI_META_DNS);
}

static void test_metadata_type_for_unknown(void **state)
{
    enum dpi_meta_type type = metadata_type_for_protocol(9999);
    assert_int_equal(type, 0);
}

/* ============================================================================
 * metadata_type_name Tests
 * ============================================================================ */

static void test_metadata_type_name_http(void **state)
{
    const char *name = metadata_type_name(DPI_META_HTTP);
    assert_non_null(name);
    assert_string_equal(name, "HTTP");
}

static void test_metadata_type_name_tls(void **state)
{
    const char *name = metadata_type_name(DPI_META_TLS);
    assert_non_null(name);
    assert_string_equal(name, "TLS");
}

static void test_metadata_type_name_dns(void **state)
{
    const char *name = metadata_type_name(DPI_META_DNS);
    assert_non_null(name);
    assert_string_equal(name, "DNS");
}

static void test_metadata_type_name_invalid(void **state)
{
    const char *name = metadata_type_name(0);
    assert_non_null(name);
    assert_string_equal(name, "UNKNOWN");

    name = metadata_type_name(999);
    assert_string_equal(name, "UNKNOWN");
}

/* ============================================================================
 * metadata_extract Tests (API validation)
 * ============================================================================ */

static void test_metadata_extract_null_params(void **state)
{
    metadata_result_t result;
    struct ndpi_flow_struct flow;
    int ret;

    ret = metadata_extract(NULL, &flow, NDPI_PROTOCOL_HTTP, &result);
    assert_int_equal(ret, -DPI_EINVAL);

    ret = metadata_extract((dpi_engine_ctx_t *)1, NULL, NDPI_PROTOCOL_HTTP, &result);
    assert_int_equal(ret, -DPI_EINVAL);

    ret = metadata_extract((dpi_engine_ctx_t *)1, &flow, NDPI_PROTOCOL_HTTP, NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * metadata_extract_http Tests (API validation)
 * ============================================================================ */

static void test_metadata_extract_http_null_params(void **state)
{
    struct dpi_meta_http http;
    int ret;

    ret = metadata_extract_http(NULL, &http);
    assert_int_equal(ret, -DPI_EINVAL);

    ret = metadata_extract_http((struct ndpi_flow_struct *)1, NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * metadata_extract_tls Tests (API validation)
 * ============================================================================ */

static void test_metadata_extract_tls_null_params(void **state)
{
    struct dpi_meta_tls tls;
    int ret;

    ret = metadata_extract_tls(NULL, &tls);
    assert_int_equal(ret, -DPI_EINVAL);

    ret = metadata_extract_tls((struct ndpi_flow_struct *)1, NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * metadata_extract_dns Tests (API validation)
 * ============================================================================ */

static void test_metadata_extract_dns_null_params(void **state)
{
    struct dpi_meta_dns dns;
    int ret;

    ret = metadata_extract_dns(NULL, &dns);
    assert_int_equal(ret, -DPI_EINVAL);

    ret = metadata_extract_dns((struct ndpi_flow_struct *)1, NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * metadata_to_json Tests
 * ============================================================================ */

static void test_metadata_to_json_null_params(void **state)
{
    char buf[256];
    metadata_result_t result;
    int ret;

    ret = metadata_to_json(NULL, buf, sizeof(buf));
    assert_int_equal(ret, -DPI_EINVAL);

    ret = metadata_to_json(&result, NULL, 0);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_metadata_to_json_http(void **state)
{
    metadata_result_t result = {
        .type = DPI_META_HTTP,
        .data.http = {
            .hdr = {.type = DPI_META_HTTP, .timestamp = 1234567890},
            .method = "GET",
            .url = "/index.html",
            .host = "example.com",
            .user_agent = "Test/1.0",
            .content_type = "text/html",
            .status_code = 200,
        },
    };

    char buf[512];
    int ret = metadata_to_json(&result, buf, sizeof(buf));

    assert_true(ret > 0);
    assert_non_null(strstr(buf, "HTTP"));
    assert_non_null(strstr(buf, "GET"));
    assert_non_null(strstr(buf, "example.com"));
}

static void test_metadata_to_json_tls(void **state)
{
    metadata_result_t result = {
        .type = DPI_META_TLS,
        .data.tls = {
            .hdr = {.type = DPI_META_TLS, .timestamp = 1234567890},
            .sni = "example.com",
            .tls_version = 0x13,
            .cipher_suite = 0x1301,
        },
    };

    char buf[512];
    int ret = metadata_to_json(&result, buf, sizeof(buf));

    assert_true(ret > 0);
    assert_non_null(strstr(buf, "TLS"));
    assert_non_null(strstr(buf, "example.com"));
}

static void test_metadata_to_json_dns(void **state)
{
    metadata_result_t result = {
        .type = DPI_META_DNS,
        .data.dns = {
            .hdr = {.type = DPI_META_DNS, .timestamp = 1234567890},
            .query_name = "example.com",
            .query_type = 1,
            .response_code = 0,
            .response_ip_count = 1,
        },
    };

    char buf[512];
    int ret = metadata_to_json(&result, buf, sizeof(buf));

    assert_true(ret > 0);
    assert_non_null(strstr(buf, "DNS"));
    assert_non_null(strstr(buf, "example.com"));
}

/* ============================================================================
 * metadata_to_log Tests
 * ============================================================================ */

static void test_metadata_to_log_null_params(void **state)
{
    char buf[256];
    metadata_result_t result;
    int ret;

    ret = metadata_to_log(NULL, buf, sizeof(buf));
    assert_int_equal(ret, -DPI_EINVAL);

    ret = metadata_to_log(&result, NULL, 0);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_metadata_to_log_http(void **state)
{
    metadata_result_t result = {
        .type = DPI_META_HTTP,
        .data.http = {
            .hdr = {.type = DPI_META_HTTP, .timestamp = 1234567890},
            .method = "GET",
            .url = "/test",
            .host = "example.com",
            .status_code = 200,
        },
    };

    char buf[512];
    int ret = metadata_to_log(&result, buf, sizeof(buf));

    assert_true(ret > 0);
    assert_non_null(strstr(buf, "HTTP"));
    assert_non_null(strstr(buf, "GET"));
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* metadata_has_extractable tests */
        cmocka_unit_test_setup_teardown(test_metadata_has_extractable_http, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_metadata_has_extractable_tls, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_metadata_has_extractable_dns, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_metadata_has_extractable_smtp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_metadata_has_extractable_ftp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_metadata_has_extractable_unknown, test_setup, test_teardown),

        /* metadata_type_for_protocol tests */
        cmocka_unit_test_setup_teardown(test_metadata_type_for_http, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_metadata_type_for_tls, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_metadata_type_for_dns, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_metadata_type_for_unknown, test_setup, test_teardown),

        /* metadata_type_name tests */
        cmocka_unit_test_setup_teardown(test_metadata_type_name_http, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_metadata_type_name_tls, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_metadata_type_name_dns, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_metadata_type_name_invalid, test_setup, test_teardown),

        /* metadata_extract tests */
        cmocka_unit_test_setup_teardown(test_metadata_extract_null_params, test_setup, test_teardown),

        /* metadata_extract_http tests */
        cmocka_unit_test_setup_teardown(test_metadata_extract_http_null_params, test_setup, test_teardown),

        /* metadata_extract_tls tests */
        cmocka_unit_test_setup_teardown(test_metadata_extract_tls_null_params, test_setup, test_teardown),

        /* metadata_extract_dns tests */
        cmocka_unit_test_setup_teardown(test_metadata_extract_dns_null_params, test_setup, test_teardown),

        /* metadata_to_json tests */
        cmocka_unit_test_setup_teardown(test_metadata_to_json_null_params, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_metadata_to_json_http, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_metadata_to_json_tls, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_metadata_to_json_dns, test_setup, test_teardown),

        /* metadata_to_log tests */
        cmocka_unit_test_setup_teardown(test_metadata_to_log_null_params, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_metadata_to_log_http, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
