/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_meta_dns.c - Unit tests for DNS metadata extraction
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>

#include <cmocka.h>

#include "metadata/meta_dns.h"
#include "metadata/metadata_types.h"
#include "include/dpi_errno.h"

/* ============================================================================
 * DNS Type Constants (Standard DNS Values)
 * ============================================================================ */

#define DNS_TYPE_A      1
#define DNS_TYPE_NS     2
#define DNS_TYPE_CNAME  5
#define DNS_TYPE_SOA    6
#define DNS_TYPE_PTR    12
#define DNS_TYPE_MX     15
#define DNS_TYPE_TXT    16
#define DNS_TYPE_AAAA   28
#define DNS_TYPE_SRV    33
#define DNS_TYPE_ANY    255

/* ============================================================================
 * DNS RCODE Constants (Standard DNS Values)
 * ============================================================================ */

#define DNS_RCODE_NOERROR   0
#define DNS_RCODE_FORMERR   1
#define DNS_RCODE_SERVFAIL  2
#define DNS_RCODE_NXDOMAIN  3
#define DNS_RCODE_NOTIMP    4
#define DNS_RCODE_REFUSED   5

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
    meta_dns_state_t dns;
    int ret;

    ret = meta_dns_extract(NULL, &dns, NULL);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_extract_null_dns(void **state)
{
    struct ndpi_flow_struct flow = {0};
    int ret;

    ret = meta_dns_extract(&flow, NULL, NULL);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_has_data_null(void **state)
{
    bool ret;

    ret = meta_dns_has_data(NULL);

    assert_false(ret);
}

static void test_to_json_null_dns(void **state)
{
    char buf[256];
    int ret;

    ret = meta_dns_to_json(NULL, buf, sizeof(buf));

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_to_json_null_buf(void **state)
{
    meta_dns_state_t dns = {0};
    int ret;

    ret = meta_dns_to_json(&dns, NULL, 256);

    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * DNS Type String Tests
 * ============================================================================ */

static void test_type_str_valid(void **state)
{
    assert_string_equal(meta_dns_type_str(DNS_TYPE_A), "A");
    assert_string_equal(meta_dns_type_str(DNS_TYPE_NS), "NS");
    assert_string_equal(meta_dns_type_str(DNS_TYPE_CNAME), "CNAME");
    assert_string_equal(meta_dns_type_str(DNS_TYPE_SOA), "SOA");
    assert_string_equal(meta_dns_type_str(DNS_TYPE_PTR), "PTR");
    assert_string_equal(meta_dns_type_str(DNS_TYPE_MX), "MX");
    assert_string_equal(meta_dns_type_str(DNS_TYPE_TXT), "TXT");
    assert_string_equal(meta_dns_type_str(DNS_TYPE_AAAA), "AAAA");
    assert_string_equal(meta_dns_type_str(DNS_TYPE_SRV), "SRV");
    assert_string_equal(meta_dns_type_str(DNS_TYPE_ANY), "ANY");
}

static void test_type_str_unknown(void **state)
{
    assert_string_equal(meta_dns_type_str(0), "UNKNOWN");
    assert_string_equal(meta_dns_type_str(9999), "UNKNOWN");
}

/* ============================================================================
 * DNS RCODE String Tests
 * ============================================================================ */

static void test_rcode_str_valid(void **state)
{
    assert_string_equal(meta_dns_rcode_str(DNS_RCODE_NOERROR), "NOERROR");
    assert_string_equal(meta_dns_rcode_str(DNS_RCODE_FORMERR), "FORMERR");
    assert_string_equal(meta_dns_rcode_str(DNS_RCODE_SERVFAIL), "SERVFAIL");
    assert_string_equal(meta_dns_rcode_str(DNS_RCODE_NXDOMAIN), "NXDOMAIN");
    assert_string_equal(meta_dns_rcode_str(DNS_RCODE_NOTIMP), "NOTIMP");
    assert_string_equal(meta_dns_rcode_str(DNS_RCODE_REFUSED), "REFUSED");
}

static void test_rcode_str_unknown(void **state)
{
    assert_string_equal(meta_dns_rcode_str(100), "UNKNOWN");
}

/* ============================================================================
 * Empty Flow Tests
 * ============================================================================ */

static void test_extract_empty_flow(void **state)
{
    struct ndpi_flow_struct flow = {0};
    meta_dns_state_t dns;
    int ret;

    ret = meta_dns_extract(&flow, &dns, NULL);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_string_equal(dns.query_name, "");
    assert_int_equal(dns.query_type, 0);
    assert_int_equal(dns.response_code, 0);
    assert_int_equal(dns.response_ip_count, 0);
}

static void test_has_data_empty(void **state)
{
    struct ndpi_flow_struct flow = {0};

    assert_false(meta_dns_has_data(&flow));
}

/* ============================================================================
 * Test Group
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* Null parameter tests */
        cmocka_unit_test_setup_teardown(test_extract_null_flow, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_extract_null_dns, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_has_data_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_to_json_null_dns, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_to_json_null_buf, test_setup, test_teardown),

        /* Type string tests */
        cmocka_unit_test_setup_teardown(test_type_str_valid, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_type_str_unknown, test_setup, test_teardown),

        /* Rcode string tests */
        cmocka_unit_test_setup_teardown(test_rcode_str_valid, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_rcode_str_unknown, test_setup, test_teardown),

        /* Empty flow tests */
        cmocka_unit_test_setup_teardown(test_extract_empty_flow, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_has_data_empty, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}