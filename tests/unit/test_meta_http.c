/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_meta_http.c - Unit tests for HTTP metadata extraction
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>

#include <cmocka.h>

#include "metadata/meta_http.h"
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
    struct dpi_meta_http http;
    int ret;

    ret = meta_http_extract(NULL, &http);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_extract_null_http(void **state)
{
    struct ndpi_flow_struct flow = {0};
    int ret;

    ret = meta_http_extract(&flow, NULL);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_has_data_null(void **state)
{
    bool ret;

    ret = meta_http_has_data(NULL);

    assert_false(ret);
}

static void test_to_json_null_http(void **state)
{
    char buf[256];
    int ret;

    ret = meta_http_to_json(NULL, buf, sizeof(buf));

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_to_json_null_buf(void **state)
{
    struct dpi_meta_http http = {0};
    int ret;

    ret = meta_http_to_json(&http, NULL, 256);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_to_log_null_http(void **state)
{
    char buf[256];
    int ret;

    ret = meta_http_to_log(NULL, buf, sizeof(buf));

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_to_log_null_buf(void **state)
{
    struct dpi_meta_http http = {0};
    int ret;

    ret = meta_http_to_log(&http, NULL, 256);

    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * Method String Tests
 * ============================================================================ */

static void test_method_str_valid(void **state)
{
    assert_string_equal(meta_http_method_str(NDPI_HTTP_METHOD_GET), "GET");
    assert_string_equal(meta_http_method_str(NDPI_HTTP_METHOD_POST), "POST");
    assert_string_equal(meta_http_method_str(NDPI_HTTP_METHOD_PUT), "PUT");
    assert_string_equal(meta_http_method_str(NDPI_HTTP_METHOD_DELETE), "DELETE");
    assert_string_equal(meta_http_method_str(NDPI_HTTP_METHOD_HEAD), "HEAD");
    assert_string_equal(meta_http_method_str(NDPI_HTTP_METHOD_OPTIONS), "OPTIONS");
    assert_string_equal(meta_http_method_str(NDPI_HTTP_METHOD_PATCH), "PATCH");
    assert_string_equal(meta_http_method_str(NDPI_HTTP_METHOD_CONNECT), "CONNECT");
    assert_string_equal(meta_http_method_str(NDPI_HTTP_METHOD_TRACE), "TRACE");
}

static void test_method_str_unknown(void **state)
{
    assert_string_equal(meta_http_method_str(NDPI_HTTP_METHOD_UNKNOWN), "UNKNOWN");
    assert_string_equal(meta_http_method_str(999), "UNKNOWN");
}

/* ============================================================================
 * Empty Flow Tests
 * ============================================================================ */

static void test_extract_empty_flow(void **state)
{
    struct ndpi_flow_struct flow = {0};
    struct dpi_meta_http http;
    int ret;

    ret = meta_http_extract(&flow, &http);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_string_equal(http.method, "UNKNOWN");
    assert_int_equal(http.status_code, 0);
}

static void test_has_data_empty(void **state)
{
    struct ndpi_flow_struct flow = {0};

    assert_false(meta_http_has_data(&flow));
}

/* ============================================================================
 * Test Group
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* Null parameter tests */
        cmocka_unit_test_setup_teardown(test_extract_null_flow, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_extract_null_http, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_has_data_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_to_json_null_http, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_to_json_null_buf, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_to_log_null_http, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_to_log_null_buf, test_setup, test_teardown),

        /* Method string tests */
        cmocka_unit_test_setup_teardown(test_method_str_valid, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_method_str_unknown, test_setup, test_teardown),

        /* Empty flow tests */
        cmocka_unit_test_setup_teardown(test_extract_empty_flow, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_has_data_empty, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}