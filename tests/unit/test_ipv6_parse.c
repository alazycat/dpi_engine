/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_ipv6_parse.c - Unit tests for IPv6 packet parsing
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#endif

#include <cmocka.h>

#include "dpi_ip_types.h"
#include "dpi_flow_types.h"
#include "dpi_ipc_types.h"
#include "dpi_file_types.h"
#include "common/utils.h"
#include "dpi_errno.h"

/* Forward declaration to avoid DPDK/cmocka macro conflict */
extern char *flow_key_to_string(const struct flow_key *key, char *buf, size_t size);

/* ============================================================================
 * Test Data
 * ============================================================================ */

/* Valid IPv6 address: 2001:db8::1 */
static const uint8_t test_ipv6_addr1[16] = {
    0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
};

/* Valid IPv6 address: 2001:db8::2 */
static const uint8_t test_ipv6_addr2[16] = {
    0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02
};

/* Link-local IPv6 address: fe80::1 */
static const uint8_t test_ipv6_linklocal[16] = {
    0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
};

/* Loopback IPv6 address: ::1 */
static const uint8_t test_ipv6_loopback[16] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
};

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
 * dpi_ip_addr IPv6 Tests
 * ============================================================================ */

static void test_ip_addr_set_v6_basic(void **state)
{
    struct dpi_ip_addr addr;
    char buf[INET6_ADDRSTRLEN];

    dpi_ip_addr_set_v6(&addr, test_ipv6_addr1);

    assert_int_equal(addr.family, DPI_IP_FAMILY_IPV6);
    assert_memory_equal(addr.v6, test_ipv6_addr1, 16);
    assert_true(dpi_ip_addr_is_v6(&addr));
    assert_false(dpi_ip_addr_is_v4(&addr));

    /* Test string conversion */
    assert_non_null(dpi_ip_addr_str(&addr, buf, sizeof(buf)));
    assert_string_equal(buf, "2001:db8::1");
}

static void test_ip_addr_set_v6_linklocal(void **state)
{
    struct dpi_ip_addr addr;
    char buf[INET6_ADDRSTRLEN];

    dpi_ip_addr_set_v6(&addr, test_ipv6_linklocal);

    assert_int_equal(addr.family, DPI_IP_FAMILY_IPV6);
    assert_non_null(dpi_ip_addr_str(&addr, buf, sizeof(buf)));
    assert_string_equal(buf, "fe80::1");
}

static void test_ip_addr_set_v6_loopback(void **state)
{
    struct dpi_ip_addr addr;
    char buf[INET6_ADDRSTRLEN];

    dpi_ip_addr_set_v6(&addr, test_ipv6_loopback);

    assert_int_equal(addr.family, DPI_IP_FAMILY_IPV6);
    assert_non_null(dpi_ip_addr_str(&addr, buf, sizeof(buf)));
    assert_string_equal(buf, "::1");
}

static void test_ip_addr_cmp_v6_equal(void **state)
{
    struct dpi_ip_addr addr1, addr2;

    dpi_ip_addr_set_v6(&addr1, test_ipv6_addr1);
    dpi_ip_addr_set_v6(&addr2, test_ipv6_addr1);

    assert_int_equal(dpi_ip_addr_cmp(&addr1, &addr2), 0);
}

static void test_ip_addr_cmp_v6_different(void **state)
{
    struct dpi_ip_addr addr1, addr2;

    dpi_ip_addr_set_v6(&addr1, test_ipv6_addr1);
    dpi_ip_addr_set_v6(&addr2, test_ipv6_addr2);

    assert_int_not_equal(dpi_ip_addr_cmp(&addr1, &addr2), 0);
}

static void test_ip_addr_cmp_v6_v4_mixed(void **state)
{
    struct dpi_ip_addr addr_v4, addr_v6;

    dpi_ip_addr_set_v4(&addr_v4, htonl(0x0a000001));
    dpi_ip_addr_set_v6(&addr_v6, test_ipv6_addr1);

    /* Different families should compare unequal */
    assert_int_not_equal(dpi_ip_addr_cmp(&addr_v4, &addr_v6), 0);
    assert_int_not_equal(dpi_ip_addr_cmp(&addr_v6, &addr_v4), 0);
}

static void test_ip_addr_str_v6_null(void **state)
{
    struct dpi_ip_addr addr;
    char buf[INET6_ADDRSTRLEN];

    dpi_ip_addr_set_v6(&addr, test_ipv6_addr1);

    /* Null buffer should return NULL */
    assert_null(dpi_ip_addr_str(&addr, NULL, 0));

    /* Zero size should return NULL */
    assert_null(dpi_ip_addr_str(&addr, buf, 0));
}

static void test_ip_addr_str_v6_truncate(void **state)
{
    struct dpi_ip_addr addr;
    char buf[4];  /* Too small */

    dpi_ip_addr_set_v6(&addr, test_ipv6_addr1);

    /* Small buffer should return NULL for IPv6 */
    assert_null(dpi_ip_addr_str(&addr, buf, sizeof(buf)));
}

/* ============================================================================
 * flow_key IPv6 Tests
 * ============================================================================ */

static void test_flow_key_v6_basic(void **state)
{
    struct flow_key key;
    char buf[256];

    memset(&key, 0, sizeof(key));
    dpi_ip_addr_set_v6(&key.src_ip, test_ipv6_addr1);
    dpi_ip_addr_set_v6(&key.dst_ip, test_ipv6_addr2);
    key.src_port = htons(12345);
    key.dst_port = htons(80);
    key.protocol = IPPROTO_TCP;
    key.vlan_id = 100;

    /* Verify family is set correctly */
    assert_int_equal(key.src_ip.family, DPI_IP_FAMILY_IPV6);
    assert_int_equal(key.dst_ip.family, DPI_IP_FAMILY_IPV6);

    /* Verify addresses */
    assert_memory_equal(key.src_ip.v6, test_ipv6_addr1, 16);
    assert_memory_equal(key.dst_ip.v6, test_ipv6_addr2, 16);

    /* Test string representation */
    assert_non_null(flow_key_to_string(&key, buf, sizeof(buf)));
    assert_non_null(strstr(buf, "2001:db8::1"));
    assert_non_null(strstr(buf, "2001:db8::2"));
    assert_non_null(strstr(buf, "12345"));
    assert_non_null(strstr(buf, "80"));
}

static void test_flow_key_v6_udp(void **state)
{
    struct flow_key key;

    memset(&key, 0, sizeof(key));
    dpi_ip_addr_set_v6(&key.src_ip, test_ipv6_addr1);
    dpi_ip_addr_set_v6(&key.dst_ip, test_ipv6_addr2);
    key.src_port = htons(53);
    key.dst_port = htons(12345);
    key.protocol = IPPROTO_UDP;

    assert_int_equal(key.protocol, IPPROTO_UDP);
    assert_int_equal(key.src_ip.family, DPI_IP_FAMILY_IPV6);
}

static void test_flow_key_v6_loopback(void **state)
{
    struct flow_key key;

    memset(&key, 0, sizeof(key));
    dpi_ip_addr_set_v6(&key.src_ip, test_ipv6_loopback);
    dpi_ip_addr_set_v6(&key.dst_ip, test_ipv6_loopback);
    key.src_port = htons(8080);
    key.dst_port = htons(80);
    key.protocol = IPPROTO_TCP;

    /* Both should be loopback */
    assert_memory_equal(key.src_ip.v6, test_ipv6_loopback, 16);
    assert_memory_equal(key.dst_ip.v6, test_ipv6_loopback, 16);
}

/* ============================================================================
 * Mixed IPv4/IPv6 Tests
 * ============================================================================ */

static void test_flow_key_mixed_families(void **state)
{
    struct flow_key key_v4, key_v6;

    /* IPv4 key */
    memset(&key_v4, 0, sizeof(key_v4));
    dpi_ip_addr_set_v4(&key_v4.src_ip, htonl(0x0a000001));
    dpi_ip_addr_set_v4(&key_v4.dst_ip, htonl(0x0a000002));
    key_v4.src_port = htons(12345);
    key_v4.dst_port = htons(80);
    key_v4.protocol = IPPROTO_TCP;

    /* IPv6 key */
    memset(&key_v6, 0, sizeof(key_v6));
    dpi_ip_addr_set_v6(&key_v6.src_ip, test_ipv6_addr1);
    dpi_ip_addr_set_v6(&key_v6.dst_ip, test_ipv6_addr2);
    key_v6.src_port = htons(12345);
    key_v6.dst_port = htons(80);
    key_v6.protocol = IPPROTO_TCP;

    /* Same ports/protocol, different IP families */
    assert_int_equal(key_v4.src_ip.family, DPI_IP_FAMILY_IPV4);
    assert_int_equal(key_v6.src_ip.family, DPI_IP_FAMILY_IPV6);

    /* Flow keys should be different */
    assert_int_not_equal(dpi_flow_key_cmp(&key_v4, &key_v6), 0);
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* dpi_ip_addr IPv6 tests */
        cmocka_unit_test_setup_teardown(test_ip_addr_set_v6_basic, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ip_addr_set_v6_linklocal, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ip_addr_set_v6_loopback, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ip_addr_cmp_v6_equal, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ip_addr_cmp_v6_different, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ip_addr_cmp_v6_v4_mixed, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ip_addr_str_v6_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ip_addr_str_v6_truncate, test_setup, test_teardown),

        /* flow_key IPv6 tests */
        cmocka_unit_test_setup_teardown(test_flow_key_v6_basic, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_flow_key_v6_udp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_flow_key_v6_loopback, test_setup, test_teardown),

        /* Mixed IPv4/IPv6 tests */
        cmocka_unit_test_setup_teardown(test_flow_key_mixed_families, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
