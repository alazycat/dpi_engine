/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_dpi_engine.c - Unit tests for DPI engine module
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <netinet/in.h>
#include <cmocka.h>
#include <rte_byteorder.h>

#include "dpi/dpi_engine.h"
#include "dpdk/dpdk_mbuf.h"
#include "dpi_errno.h"

/* ============================================================================
 * Test Setup/Teardown
 * ============================================================================ */

static dpi_engine_ctx_t *g_ctx = NULL;

static int test_setup(void **state)
{
    dpi_engine_config_t config = {
        .detection_tick_resolution = 1000,
        .enable_protocol_guess = true,
        .enable_ja3_plus = false,
        .enabled_protocols = NULL,
    };

    int ret = dpi_engine_init(&config, &g_ctx);
    if (ret != DPI_SUCCESS || g_ctx == NULL) {
        return -1;
    }

    *state = g_ctx;
    return 0;
}

static int test_teardown(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;

    if (ctx != NULL) {
        dpi_engine_cleanup(ctx);
    }

    return 0;
}

/* ============================================================================
 * dpi_engine_init Tests
 * ============================================================================ */

static void test_engine_init_normal(void **state)
{
    dpi_engine_config_t config = {
        .detection_tick_resolution = 1000,
        .enable_protocol_guess = true,
        .enable_ja3_plus = false,
        .enabled_protocols = NULL,
    };

    dpi_engine_ctx_t *ctx = NULL;
    int ret = dpi_engine_init(&config, &ctx);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_non_null(ctx);

    dpi_engine_cleanup(ctx);
}

static void test_engine_init_null_config(void **state)
{
    dpi_engine_ctx_t *ctx = NULL;
    int ret = dpi_engine_init(NULL, &ctx);
    /* Should either fail or create with defaults */
    if (ret == DPI_SUCCESS && ctx != NULL) {
        dpi_engine_cleanup(ctx);
    }
}

static void test_engine_init_null_ctx(void **state)
{
    dpi_engine_config_t config = {
        .detection_tick_resolution = 1000,
    };

    int ret = dpi_engine_init(&config, NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * dpi_flow_alloc Tests
 * ============================================================================ */

static void test_flow_alloc_normal(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;

    struct ndpi_flow_struct *flow = dpi_flow_alloc(ctx);
    assert_non_null(flow);

    dpi_flow_free(ctx, flow);
}

static void test_flow_alloc_null_ctx(void **state)
{
    struct ndpi_flow_struct *flow = dpi_flow_alloc(NULL);
    assert_null(flow);
}

/* ============================================================================
 * dpi_flow_reset Tests
 * ============================================================================ */

static void test_flow_reset_normal(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;

    struct ndpi_flow_struct *flow = dpi_flow_alloc(ctx);
    assert_non_null(flow);

    /* Reset should not crash */
    dpi_flow_reset(flow);

    dpi_flow_free(ctx, flow);
}

static void test_flow_reset_null(void **state)
{
    /* Should not crash */
    dpi_flow_reset(NULL);
}

/* ============================================================================
 * dpi_process_packet Tests
 * ============================================================================ */

/* Note: Real packet processing tests require mbuf which needs DPDK setup.
 * These tests verify API contracts without actual packet processing. */

static void test_process_packet_null_params(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;
    dpi_proto_result_t result;
    int ret;

    ret = dpi_process_packet(NULL, NULL, NULL, &result);
    assert_int_equal(ret, -DPI_EINVAL);

    struct ndpi_flow_struct *flow = dpi_flow_alloc(ctx);
    ret = dpi_process_packet(ctx, flow, NULL, &result);
    assert_int_equal(ret, -DPI_EINVAL);

    dpi_flow_free(ctx, flow);
}

/* ============================================================================
 * dpi_process_packet Tests (synthetic mbufs, no EAL required)
 * ============================================================================ */

struct test_pkt {
    struct rte_mbuf mbuf;
    uint8_t data[512];
};

static struct rte_mbuf *make_mbuf(struct test_pkt *pkt, uint16_t captured_len)
{
    memset(pkt, 0, sizeof(*pkt));
    pkt->mbuf.buf_addr = (char *)pkt->data;
    pkt->mbuf.data_off = 0;
    pkt->mbuf.data_len = captured_len;
    pkt->mbuf.pkt_len = captured_len;
    pkt->mbuf.nb_segs = 1;
    return &pkt->mbuf;
}

static uint16_t build_eth(uint8_t *p, uint16_t ethertype)
{
    struct rte_ether_hdr *eth = (struct rte_ether_hdr *)p;

    memset(p, 0, sizeof(struct rte_ether_hdr));
    memset(eth->dst_addr.addr_bytes, 0x11, 6);
    memset(eth->src_addr.addr_bytes, 0x22, 6);
    eth->ether_type = rte_cpu_to_be_16(ethertype);

    return (uint16_t)sizeof(struct rte_ether_hdr);
}

static uint16_t build_vlan(uint8_t *p, uint16_t vid, uint16_t inner_type)
{
    struct rte_vlan_hdr *vlan = (struct rte_vlan_hdr *)p;

    vlan->vlan_tci = rte_cpu_to_be_16(vid);
    vlan->eth_proto = rte_cpu_to_be_16(inner_type);

    return (uint16_t)sizeof(struct rte_vlan_hdr);
}

static uint16_t build_ipv4(uint8_t *p, uint8_t proto, uint16_t total_len)
{
    struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)p;

    memset(p, 0, 20);
    ip->version_ihl = 0x45;
    ip->total_length = rte_cpu_to_be_16(total_len);
    ip->packet_id = rte_cpu_to_be_16(1);
    ip->time_to_live = 64;
    ip->next_proto_id = proto;
    ip->src_addr = rte_cpu_to_be_32(0xC0A80001);
    ip->dst_addr = rte_cpu_to_be_32(0xC0A80002);

    return 20;
}

static uint16_t build_tcp(uint8_t *p, uint16_t sport, uint16_t dport)
{
    struct rte_tcp_hdr *tcp = (struct rte_tcp_hdr *)p;

    memset(p, 0, 20);
    tcp->src_port = rte_cpu_to_be_16(sport);
    tcp->dst_port = rte_cpu_to_be_16(dport);
    tcp->data_off = (5 << 4);
    tcp->tcp_flags = 0x18;

    return 20;
}

static void test_process_packet_ipv4_http(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct ndpi_flow_struct *flow;
    dpi_proto_result_t result;
    static const char req[] = "GET /test HTTP/1.1\r\nHost: www.example.com\r\n\r\n";
    uint16_t off = 0;
    int ret;

    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV4);
    off += build_ipv4(pkt.data + off, IPPROTO_TCP, 20 + 20 + sizeof(req) - 1);
    off += build_tcp(pkt.data + off, 40000, 80);
    memcpy(pkt.data + off, req, sizeof(req) - 1);
    off += sizeof(req) - 1;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    flow = dpi_flow_alloc(ctx);
    assert_non_null(flow);

    ret = dpi_process_packet(ctx, flow, mbuf, &result);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(result.protocol_id, NDPI_PROTOCOL_HTTP);

    dpi_flow_free(ctx, flow);
}

static void test_process_packet_vlan_ipv4_http(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct ndpi_flow_struct *flow;
    dpi_proto_result_t result;
    static const char req[] = "GET /vlan HTTP/1.1\r\nHost: www.example.com\r\n\r\n";
    uint16_t off = 0;
    int ret;

    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_VLAN);
    off += build_vlan(pkt.data + off, 10, RTE_ETHER_TYPE_IPV4);
    off += build_ipv4(pkt.data + off, IPPROTO_TCP, 20 + 20 + sizeof(req) - 1);
    off += build_tcp(pkt.data + off, 40001, 80);
    memcpy(pkt.data + off, req, sizeof(req) - 1);
    off += sizeof(req) - 1;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    flow = dpi_flow_alloc(ctx);
    assert_non_null(flow);

    /* VLAN-tagged packets must reach nDPI with the correct L4 payload */
    ret = dpi_process_packet(ctx, flow, mbuf, &result);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(result.protocol_id, NDPI_PROTOCOL_HTTP);

    dpi_flow_free(ctx, flow);
}

static void test_process_packet_malformed_lengths(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct ndpi_flow_struct *flow;
    dpi_proto_result_t result;
    uint16_t off = 0;
    int ret;

    /* IP total_length far beyond the captured data: must not crash or
     * feed out-of-bounds lengths to nDPI. */
    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV4);
    off += build_ipv4(pkt.data + off, IPPROTO_TCP, 60000);
    off += build_tcp(pkt.data + off, 1000, 2000);
    memcpy(pkt.data + off, "short", 5);
    off += 5;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    flow = dpi_flow_alloc(ctx);
    assert_non_null(flow);

    ret = dpi_process_packet(ctx, flow, mbuf, &result);

    assert_int_equal(ret, DPI_SUCCESS);
    /* No protocol detectable from 5 bytes of junk */
    assert_int_equal(result.protocol_id, 0);

    dpi_flow_free(ctx, flow);
}

static void test_process_packet_truncated_eth(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct ndpi_flow_struct *flow;
    dpi_proto_result_t result;
    int ret;

    /* Shorter than an Ethernet header: rejected by the parser */
    mbuf = make_mbuf(&pkt, 8);
    memset(pkt.data, 0xAB, 8);

    flow = dpi_flow_alloc(ctx);
    assert_non_null(flow);

    ret = dpi_process_packet(ctx, flow, mbuf, &result);

    assert_int_equal(ret, -DPI_E_DPI_DETECT);

    dpi_flow_free(ctx, flow);
}

/* ============================================================================
 * dpi_get_protocol_name Tests
 * ============================================================================ */

static void test_get_protocol_name_known(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;
    const char *name;

    name = dpi_get_protocol_name(ctx, NDPI_PROTOCOL_HTTP);
    assert_non_null(name);

    name = dpi_get_protocol_name(ctx, NDPI_PROTOCOL_DNS);
    assert_non_null(name);

    name = dpi_get_protocol_name(ctx, NDPI_PROTOCOL_TLS);
    assert_non_null(name);
}

static void test_get_protocol_name_unknown(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;
    const char *name = dpi_get_protocol_name(ctx, 9999);
    assert_non_null(name);
}

/* ============================================================================
 * dpi_get_protocol_category Tests
 * ============================================================================ */

static void test_get_protocol_category_known(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;
    uint8_t cat;

    cat = dpi_get_protocol_category(ctx, NDPI_PROTOCOL_HTTP);
    /* HTTP must resolve to some category inside the known set (255 is
     * nDPI's "unrated" sentinel, UNSPECIFIED is 0) */
    assert_true(cat != NDPI_PROTOCOL_CATEGORY_UNSPECIFIED);
}

static void test_get_protocol_category_unknown(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;
    uint8_t cat;

    /* An id outside the compiled protocol table: nDPI itself would index
     * out of bounds here, so the wrapper must return UNSPECIFIED */
    cat = dpi_get_protocol_category(ctx, 9999);
    assert_int_equal(cat, NDPI_PROTOCOL_CATEGORY_UNSPECIFIED);

    /* The same guard covers the far end of the uint16_t range */
    cat = dpi_get_protocol_category(ctx, 65535);
    assert_int_equal(cat, NDPI_PROTOCOL_CATEGORY_UNSPECIFIED);
}

/* ============================================================================
 * Engine Statistics Tests
 * ============================================================================ */

static void test_engine_get_stats(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;
    dpi_stats_t stats;
    int ret;

    ret = dpi_get_stats(ctx, &stats);
    assert_int_equal(ret, DPI_SUCCESS);
}

static void test_engine_get_stats_null_params(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;
    dpi_stats_t stats;
    int ret;

    ret = dpi_get_stats(NULL, &stats);
    assert_int_equal(ret, -DPI_EINVAL);

    ret = dpi_get_stats(ctx, NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* dpi_engine_init tests */
        cmocka_unit_test(test_engine_init_normal),
        cmocka_unit_test(test_engine_init_null_config),
        cmocka_unit_test(test_engine_init_null_ctx),

        /* dpi_flow_alloc tests */
        cmocka_unit_test_setup_teardown(test_flow_alloc_normal, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_flow_alloc_null_ctx, test_setup, test_teardown),

        /* dpi_flow_reset tests */
        cmocka_unit_test_setup_teardown(test_flow_reset_normal, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_flow_reset_null, test_setup, test_teardown),

        /* dpi_process_packet tests */
        cmocka_unit_test_setup_teardown(test_process_packet_null_params, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_process_packet_ipv4_http, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_process_packet_vlan_ipv4_http, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_process_packet_malformed_lengths, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_process_packet_truncated_eth, test_setup, test_teardown),

        /* Protocol info tests */
        cmocka_unit_test_setup_teardown(test_get_protocol_name_known, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_protocol_name_unknown, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_protocol_category_known, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_protocol_category_unknown, test_setup, test_teardown),

        /* Statistics tests */
        cmocka_unit_test_setup_teardown(test_engine_get_stats, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_engine_get_stats_null_params, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}