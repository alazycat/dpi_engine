/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_dpdk_mbuf.c - Unit tests for DPDK mbuf processing
 *
 * Note: These tests focus on utility functions and edge cases.
 * Full packet parsing tests require DPDK environment and are
 * better suited for integration tests.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>

#include <cmocka.h>

#include "dpdk/dpdk_mbuf.h"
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

static void test_parse_null_mbuf(void **state)
{
    struct dpi_pkt_info info;
    int ret;

    ret = dpi_mbuf_parse(NULL, &info);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_parse_null_info(void **state)
{
    struct rte_mbuf mbuf = {0};
    int ret;

    ret = dpi_mbuf_parse(&mbuf, NULL);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_get_flow_key_null_mbuf(void **state)
{
    struct flow_key key;
    int ret;

    ret = dpi_mbuf_get_flow_key(NULL, &key);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_get_flow_key_null_key(void **state)
{
    struct rte_mbuf mbuf = {0};
    int ret;

    ret = dpi_mbuf_get_flow_key(&mbuf, NULL);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_get_payload_null_mbuf(void **state)
{
    const uint8_t *payload;
    uint32_t len;
    int ret;

    ret = dpi_mbuf_get_payload(NULL, &payload, &len);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_get_payload_null_output(void **state)
{
    struct rte_mbuf mbuf = {0};
    int ret;

    ret = dpi_mbuf_get_payload(&mbuf, NULL, NULL);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_eth_hdr_null(void **state)
{
    const struct rte_ether_hdr *hdr;

    hdr = dpi_mbuf_eth_hdr(NULL);

    assert_null(hdr);
}

static void test_ipv4_hdr_null(void **state)
{
    const struct rte_ipv4_hdr *hdr;
    uint16_t vlan_len;

    hdr = dpi_mbuf_ipv4_hdr(NULL, &vlan_len);

    assert_null(hdr);
}

static void test_ipv6_hdr_null(void **state)
{
    const struct rte_ipv6_hdr *hdr;
    uint16_t vlan_len;

    hdr = dpi_mbuf_ipv6_hdr(NULL, &vlan_len);

    assert_null(hdr);
}

static void test_tcp_hdr_null(void **state)
{
    const struct rte_tcp_hdr *hdr;
    uint16_t l4_len;

    hdr = dpi_mbuf_tcp_hdr(NULL, &l4_len);

    assert_null(hdr);
}

static void test_udp_hdr_null(void **state)
{
    const struct rte_udp_hdr *hdr;

    hdr = dpi_mbuf_udp_hdr(NULL);

    assert_null(hdr);
}

static void test_copy_data_null_mbuf(void **state)
{
    char buf[64];
    int ret;

    ret = dpi_mbuf_copy_data(NULL, buf, sizeof(buf));

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_copy_data_null_buf(void **state)
{
    struct rte_mbuf mbuf = {0};
    int ret;

    ret = dpi_mbuf_copy_data(&mbuf, NULL, 64);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_get_contiguous_null_mbuf(void **state)
{
    const uint8_t *data;
    uint8_t temp[64];
    int ret;

    ret = dpi_mbuf_get_contiguous(NULL, &data, temp, sizeof(temp));

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_get_contiguous_null_data(void **state)
{
    struct rte_mbuf mbuf = {0};
    uint8_t temp[64];
    int ret;

    ret = dpi_mbuf_get_contiguous(&mbuf, NULL, temp, sizeof(temp));

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_linearize_null(void **state)
{
    int ret;

    ret = dpi_mbuf_linearize(NULL);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_deep_copy_null_mbuf(void **state)
{
    struct rte_mempool pool = {0};
    struct rte_mbuf *ret;

    ret = dpi_mbuf_deep_copy(NULL, &pool);

    assert_null(ret);
}

static void test_deep_copy_null_pool(void **state)
{
    struct rte_mbuf mbuf = {0};
    struct rte_mbuf *ret;

    ret = dpi_mbuf_deep_copy(&mbuf, NULL);

    assert_null(ret);
}

static void test_get_type_null(void **state)
{
    enum dpi_pkt_type type;

    type = dpi_mbuf_get_type(NULL);

    assert_int_equal(type, DPI_PKT_UNKNOWN);
}

/* ============================================================================
 * Inline Function Tests
 * ============================================================================ */

static void test_is_multi_seg_null(void **state)
{
    bool ret;

    ret = dpi_mbuf_is_multi_seg(NULL);

    assert_false(ret);
}

static void test_total_len_null(void **state)
{
    uint32_t len;

    len = dpi_mbuf_total_len(NULL);

    assert_int_equal(len, 0);
}

static void test_seg_len_null(void **state)
{
    uint16_t len;

    len = dpi_mbuf_seg_len(NULL);

    assert_int_equal(len, 0);
}

static void test_data_null(void **state)
{
    const uint8_t *data;

    data = dpi_mbuf_data(NULL);

    assert_null(data);
}

static void test_headroom_null(void **state)
{
    uint16_t len;

    len = dpi_mbuf_headroom(NULL);

    assert_int_equal(len, 0);
}

static void test_tailroom_null(void **state)
{
    uint16_t len;

    len = dpi_mbuf_tailroom(NULL);

    assert_int_equal(len, 0);
}

/* ============================================================================
 * Checksum Function Tests
 * ============================================================================ */

static void test_ipv4_cksum_valid_null(void **state)
{
    bool ret;

    ret = dpi_mbuf_ipv4_cksum_valid(NULL);

    assert_false(ret);
}

static void test_l4_cksum_valid_null(void **state)
{
    bool ret;

    ret = dpi_mbuf_l4_cksum_valid(NULL);

    assert_false(ret);
}

static void test_ipv4_cksum_calc_null(void **state)
{
    uint16_t cksum;

    cksum = dpi_mbuf_ipv4_cksum_calc(NULL);

    assert_int_equal(cksum, 0);
}

static void test_tcp_udp_cksum_calc_null(void **state)
{
    struct rte_ipv4_hdr ip_hdr = {0};
    uint16_t cksum;

    cksum = dpi_mbuf_tcp_udp_cksum_calc(NULL, &ip_hdr, 20);

    assert_int_equal(cksum, 0);
}

/* ============================================================================
 * Packet Type String Tests
 * ============================================================================ */

static void test_pkt_type_str_valid(void **state)
{
    assert_string_equal(dpi_pkt_type_str(DPI_PKT_UNKNOWN), "UNKNOWN");
    assert_string_equal(dpi_pkt_type_str(DPI_PKT_IPV4_TCP), "IPv4/TCP");
    assert_string_equal(dpi_pkt_type_str(DPI_PKT_IPV4_UDP), "IPv4/UDP");
    assert_string_equal(dpi_pkt_type_str(DPI_PKT_IPV4_ICMP), "IPv4/ICMP");
    assert_string_equal(dpi_pkt_type_str(DPI_PKT_IPV4_OTHER), "IPv4/OTHER");
    assert_string_equal(dpi_pkt_type_str(DPI_PKT_IPV6_TCP), "IPv6/TCP");
    assert_string_equal(dpi_pkt_type_str(DPI_PKT_IPV6_UDP), "IPv6/UDP");
    assert_string_equal(dpi_pkt_type_str(DPI_PKT_IPV6_ICMPV6), "IPv6/ICMPv6");
    assert_string_equal(dpi_pkt_type_str(DPI_PKT_IPV6_OTHER), "IPv6/OTHER");
    assert_string_equal(dpi_pkt_type_str(DPI_PKT_ARP), "ARP");
    assert_string_equal(dpi_pkt_type_str(DPI_PKT_VLAN), "VLAN");
}

static void test_pkt_type_str_invalid(void **state)
{
    const char *str;

    str = dpi_pkt_type_str(100);

    assert_string_equal(str, "INVALID");
}

static void test_pkt_type_str_boundary(void **state)
{
    const char *str;

    str = dpi_pkt_type_str(DPI_PKT_MAX);

    assert_string_equal(str, "INVALID");
}

/* ============================================================================
 * Dump Function Tests (should not crash)
 * ============================================================================ */

static void test_dump_null(void **state)
{
    /* Should not crash */
    dpi_mbuf_dump(NULL, "test");
    dpi_mbuf_dump(NULL, NULL);
}

static void test_dump_null_prefix(void **state)
{
    struct rte_mbuf mbuf = {0};

    /* Should not crash */
    dpi_mbuf_dump(&mbuf, NULL);
}

/* ============================================================================
 * Test Group
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* Null parameter tests */
        cmocka_unit_test_setup_teardown(test_parse_null_mbuf, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_null_info, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_flow_key_null_mbuf, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_flow_key_null_key, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_payload_null_mbuf, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_payload_null_output, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_eth_hdr_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ipv4_hdr_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ipv6_hdr_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_tcp_hdr_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_udp_hdr_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_copy_data_null_mbuf, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_copy_data_null_buf, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_contiguous_null_mbuf, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_contiguous_null_data, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_linearize_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deep_copy_null_mbuf, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deep_copy_null_pool, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_type_null, test_setup, test_teardown),

        /* Inline function tests */
        cmocka_unit_test_setup_teardown(test_is_multi_seg_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_total_len_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_seg_len_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_data_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_headroom_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_tailroom_null, test_setup, test_teardown),

        /* Checksum tests */
        cmocka_unit_test_setup_teardown(test_ipv4_cksum_valid_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_l4_cksum_valid_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ipv4_cksum_calc_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_tcp_udp_cksum_calc_null, test_setup, test_teardown),

        /* Packet type string tests */
        cmocka_unit_test_setup_teardown(test_pkt_type_str_valid, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_pkt_type_str_invalid, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_pkt_type_str_boundary, test_setup, test_teardown),

        /* Dump tests */
        cmocka_unit_test_setup_teardown(test_dump_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_dump_null_prefix, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
