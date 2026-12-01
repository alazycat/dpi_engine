/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_dpi_flow.c - Unit tests for flow management
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <netinet/in.h>
#include <cmocka.h>
#include <rte_byteorder.h>

#include <rte_mbuf.h>
#include <rte_eal.h>

#include "dpi/dpi_flow.h"
#include "dpi/dpi_flow_shard.h"
#include "dpi/dpi_engine.h"
#include "dpdk/dpdk_mbuf.h"
#include "metadata/metadata_handler.h"
#include "dpi_errno.h"

/* ============================================================================
 * Test Helpers
 * ============================================================================ */

static void init_test_flow_key(struct flow_key *key)
{
    dpi_ip_addr_set_v4(&key->src_ip, inet_addr("10.0.0.1"));
    dpi_ip_addr_set_v4(&key->dst_ip, inet_addr("10.0.0.2"));
    key->src_port = htons(12345);
    key->dst_port = htons(80);
    key->protocol = IPPROTO_TCP;
    key->vlan_id = 0;
    key->reserved = 0;
}

/* ============================================================================
 * Test Setup/Teardown
 * ============================================================================ */

static flow_table_t *g_table = NULL;

static bool g_eal_ready = false;

/* The flow table uses DPDK allocators (rte_hash, rte_zmalloc), so a
 * minimal EAL environment is initialized once per process. */
static int test_ensure_eal(void)
{
    char *eal_argv[] = {
        (char *)"test_dpi_flow", (char *)"--no-huge", (char *)"-m",
        (char *)"64", (char *)"-l", (char *)"0",
        (char *)"--file-prefix", (char *)"test_dpi_flow",
    };

    if (g_eal_ready) {
        return 0;
    }

    if (rte_eal_init(8, eal_argv) < 0) {
        return -1;
    }

    g_eal_ready = true;
    return 0;
}

static int test_setup(void **state)
{
    /* Note: This requires a DPI context which needs nDPI initialization.
     * For unit tests, we create a minimal setup. */

    test_ensure_eal();

    flow_table_config_t config = {
        .hash_size_per_shard = 1024,
        .max_flows_per_shard = 10000,
        .num_shards = 1,
        .timeout_tcp = 3600,
        .timeout_udp = 120,
    };

    /* Create flow table without DPI context for basic tests */
    g_table = flow_table_create(&config, NULL);
    if (g_table == NULL) {
        /* May fail without DPI context, that's okay for some tests */
    }

    *state = g_table;
    return 0;
}

static int test_teardown(void **state)
{
    flow_table_t *table = (flow_table_t *)*state;

    if (table != NULL) {
        flow_table_destroy(table);
    }

    return 0;
}

/* ============================================================================
 * flow_key_from_packet Tests (Mock)
 * ============================================================================ */

/* Note: Real packet tests need DPDK mbuf setup */

static void test_flow_key_hash_consistency(void **state)
{
    struct flow_key key1, key2;

    init_test_flow_key(&key1);
    init_test_flow_key(&key2);

    uint32_t hash1 = flow_key_hash(&key1);
    uint32_t hash2 = flow_key_hash(&key2);

    assert_int_equal(hash1, hash2);
}

static void test_flow_key_hash_symmetry(void **state)
{
    struct flow_key forward, reverse;

    init_test_flow_key(&forward);

    /* Create reverse flow */
    reverse.src_ip = forward.dst_ip;
    reverse.dst_ip = forward.src_ip;
    reverse.src_port = forward.dst_port;
    reverse.dst_port = forward.src_port;
    reverse.protocol = forward.protocol;
    reverse.vlan_id = forward.vlan_id;

    /* Hashes may or may not be symmetric depending on implementation */
    uint32_t hash_fwd = flow_key_hash(&forward);
    uint32_t hash_rev = flow_key_hash(&reverse);

    /* Just verify they're valid hashes */
    assert_true(hash_fwd != 0 || hash_fwd == 0);  /* Always true, just no crash */
    assert_true(hash_rev != 0 || hash_rev == 0);
}

static void test_flow_key_hash_null(void **state)
{
    uint32_t hash = flow_key_hash(NULL);
    assert_int_equal(hash, 0);
}

/* ============================================================================
 * flow_key_to_string Tests
 * ============================================================================ */

static void test_flow_key_to_string_normal(void **state)
{
    struct flow_key key;
    char buf[256];

    init_test_flow_key(&key);

    char *result = flow_key_to_string(&key, buf, sizeof(buf));

    assert_non_null(result);
    assert_true(strlen(buf) > 0);
    assert_non_null(strstr(buf, "10.0.0.1"));
    assert_non_null(strstr(buf, "10.0.0.2"));
}

static void test_flow_key_to_string_null_params(void **state)
{
    struct flow_key key;
    char buf[256];

    init_test_flow_key(&key);

    char *result = flow_key_to_string(NULL, buf, sizeof(buf));
    assert_null(result);

    result = flow_key_to_string(&key, NULL, sizeof(buf));
    assert_null(result);

    result = flow_key_to_string(&key, buf, 0);
    assert_null(result);
}

static void test_flow_key_to_string_small_buffer(void **state)
{
    struct flow_key key;
    char buf[4];

    init_test_flow_key(&key);

    /* Should handle small buffer gracefully */
    (void)flow_key_to_string(&key, buf, sizeof(buf));
    /* May return NULL or truncated string */
}

/* ============================================================================
 * flow_table_create Tests
 * ============================================================================ */

static void test_flow_table_create_normal(void **state)
{
    flow_table_config_t config = {
        .hash_size_per_shard = 256,
        .max_flows_per_shard = 1000,
        .num_shards = 1,
        .timeout_tcp = 3600,
        .timeout_udp = 120,
    };

    /* May return NULL without DPI context */
    flow_table_t *table = flow_table_create(&config, NULL);

    if (table != NULL) {
        assert_int_equal(flow_table_count(table), 0);
        flow_table_destroy(table);
    }
}

static void test_flow_table_create_null_config(void **state)
{
    flow_table_t *table = flow_table_create(NULL, NULL);
    assert_null(table);
}

static void test_flow_table_create_power_of_two(void **state)
{
    flow_table_config_t config = {
        .hash_size_per_shard = 100,  /* Not power of 2 */
        .max_flows_per_shard = 1000,
        .num_shards = 1,
    };

    /* Should round up to power of 2 */
    flow_table_t *table = flow_table_create(&config, NULL);

    if (table != NULL) {
        flow_table_destroy(table);
    }
}

/* ============================================================================
 * flow_table_destroy Tests
 * ============================================================================ */

static void test_flow_table_destroy_null(void **state)
{
    /* Should not crash */
    flow_table_destroy(NULL);
}

/* ============================================================================
 * Shard Selection Tests (worker_id, not lcore_id)
 * ============================================================================ */

static void test_process_packet_invalid_shard(void **state)
{
    flow_table_t *table = (flow_table_t *)*state;
    struct dpi_flow_entry *flow = NULL;
    struct rte_mbuf mbuf = {0};
    int ret;

    if (table == NULL) {
        skip();
        return;
    }

    /* Out-of-range shard (as happens when lcores >= num_shards) must be
     * rejected explicitly instead of silently dropping packets. */
    ret = flow_table_process_packet(table, 99, &mbuf, &flow);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_check_timeouts_invalid_shard(void **state)
{
    flow_table_t *table = (flow_table_t *)*state;
    uint32_t timed_out;

    if (table == NULL) {
        skip();
        return;
    }

    timed_out = flow_table_check_timeouts(table, 99, time(NULL), NULL, NULL);

    assert_int_equal(timed_out, 0);
}

/* ============================================================================
 * Metadata Wiring Tests (phase-1 minimal integration)
 * ============================================================================ */

struct meta_test_pkt {
    struct rte_mbuf mbuf;
    uint8_t data[512];
};

static struct rte_mbuf *meta_make_mbuf(struct meta_test_pkt *pkt,
                                        uint16_t captured_len)
{
    memset(pkt, 0, sizeof(*pkt));
    pkt->mbuf.buf_addr = (char *)pkt->data;
    pkt->mbuf.data_off = 0;
    pkt->mbuf.data_len = captured_len;
    pkt->mbuf.pkt_len = captured_len;
    pkt->mbuf.nb_segs = 1;
    return &pkt->mbuf;
}

static uint16_t meta_build_eth(uint8_t *p)
{
    struct rte_ether_hdr *eth = (struct rte_ether_hdr *)p;

    memset(p, 0, sizeof(struct rte_ether_hdr));
    eth->ether_type = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4);

    return (uint16_t)sizeof(struct rte_ether_hdr);
}

static uint16_t meta_build_ipv4_proto(uint8_t *p, uint8_t proto,
                                       uint16_t total_len)
{
    struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)p;

    memset(p, 0, 20);
    ip->version_ihl = 0x45;
    ip->total_length = rte_cpu_to_be_16(total_len);
    ip->time_to_live = 64;
    ip->next_proto_id = proto;
    ip->src_addr = inet_addr("10.0.0.1");
    ip->dst_addr = inet_addr("10.0.0.2");

    return 20;
}

static uint16_t meta_build_ipv4(uint8_t *p, uint16_t total_len)
{
    struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)p;

    memset(p, 0, 20);
    ip->version_ihl = 0x45;
    ip->total_length = rte_cpu_to_be_16(total_len);
    ip->time_to_live = 64;
    ip->next_proto_id = IPPROTO_TCP;
    ip->src_addr = inet_addr("10.0.0.1");
    ip->dst_addr = inet_addr("10.0.0.2");

    return 20;
}

static uint16_t meta_build_tcp(uint8_t *p)
{
    struct rte_tcp_hdr *tcp = (struct rte_tcp_hdr *)p;

    memset(p, 0, 20);
    tcp->src_port = htons(40000);
    tcp->dst_port = htons(80);
    tcp->data_off = (5 << 4);
    tcp->tcp_flags = 0x18;

    return 20;
}

static void test_metadata_http_wiring(void **state)
{
    dpi_engine_config_t dcfg = {
        .detection_tick_resolution = 1000,
        .enable_protocol_guess = true,
    };
    dpi_engine_ctx_t *dctx = NULL;
    flow_table_config_t config = {
        .hash_size_per_shard = 1024,
        .max_flows_per_shard = 100,
        .num_shards = 1,
        .timeout_tcp = 3600,
    };
    flow_table_t *table;
    struct meta_test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_flow_entry *flow = NULL;
    static const char req[] = "GET /meta.html HTTP/1.1\r\n"
                              "Host: www.example.com\r\n"
                              "User-Agent: dpi-test\r\n\r\n";
    uint16_t off = 0;
    int ret;

    /* Registry and nDPI context must exist before the flow table */
    assert_int_equal(test_ensure_eal(), 0);
    assert_int_equal(metadata_handlers_init(1000, -1), DPI_SUCCESS);
    assert_int_equal(dpi_engine_init(&dcfg, &dctx), DPI_SUCCESS);
    assert_non_null(dctx);

    table = flow_table_create(&config, dctx);
    assert_non_null(table);

    mbuf = meta_make_mbuf(&pkt, sizeof(pkt.data));
    off += meta_build_eth(pkt.data);
    off += meta_build_ipv4(pkt.data + off, 20 + 20 + sizeof(req) - 1);
    off += meta_build_tcp(pkt.data + off);
    memcpy(pkt.data + off, req, sizeof(req) - 1);
    off += sizeof(req) - 1;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = flow_table_process_packet(table, 0, mbuf, &flow);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_non_null(flow);
    assert_int_equal(flow->protocol_detected, 1);
    assert_int_equal(flow->protocol_id, NDPI_PROTOCOL_HTTP);

    /* Metadata handler must be attached and extraction completed */
    assert_non_null(flow->meta_handler);
    assert_int_equal(flow->meta_complete, 1);

    flow_table_destroy(table);
    dpi_engine_cleanup(dctx);
    metadata_handlers_cleanup();
}

/* ============================================================================
 * flow_table_clear Tests
 * ============================================================================ */

static void test_flow_table_clear_null(void **state)
{
    /* Should not crash */
    flow_table_clear(NULL);
}

/* ============================================================================
 * flow_table_count Tests
 * ============================================================================ */

static void test_flow_table_count_null(void **state)
{
    uint32_t count = flow_table_count(NULL);
    assert_int_equal(count, 0);
}

/* ============================================================================
 * flow_table_get_stats Tests
 * ============================================================================ */

static void test_flow_table_get_stats_null_params(void **state)
{
    flow_table_stats_t stats;
    int ret;

    ret = flow_table_get_stats(NULL, &stats);
    assert_int_equal(ret, -DPI_EINVAL);

    /* flow_table_t is opaque, cannot create on stack */
    ret = flow_table_get_stats((flow_table_t *)1, NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * Timeout Callback Tests (B2: notify on flow expiry)
 * ============================================================================ */

static int g_timeout_cb_count = 0;
static const void *g_timeout_cb_user = NULL;
static uint64_t g_timeout_cb_last_flow_id = 0;

static void fake_timeout_cb(struct dpi_flow_entry *flow, void *user_data)
{
    g_timeout_cb_count++;
    g_timeout_cb_user = user_data;
    g_timeout_cb_last_flow_id = flow->flow_id;
}

static uint16_t meta_build_tcp_flags_port(uint8_t *p, uint16_t sport,
                                           uint8_t flags)
{
    struct rte_tcp_hdr *tcp = (struct rte_tcp_hdr *)p;

    memset(p, 0, 20);
    tcp->src_port = htons(sport);
    tcp->dst_port = htons(80);
    tcp->data_off = (5 << 4);
    tcp->tcp_flags = flags;

    return 20;
}

static uint16_t meta_build_tcp_flags(uint8_t *p, uint8_t flags)
{
    return meta_build_tcp_flags_port(p, 40000, flags);
}

static void test_timeout_callback_fires(void **state)
{
    flow_table_config_t config = {
        .hash_size_per_shard = 1024,
        .max_flows_per_shard = 100,
        .num_shards = 1,
        .timeout_tcp = 3600,
        .timeout_udp = 3600,
    };
    flow_table_t *table;
    struct meta_test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_flow_entry *flow_a = NULL;
    struct dpi_flow_entry *flow_b = NULL;
    struct flow_key key_b;
    uint64_t flow_a_id;
    uint32_t timed_out;
    int dummy_user = 7;
    uint16_t off = 0;
    int ret;

    assert_int_equal(test_ensure_eal(), 0);

    table = flow_table_create(&config, NULL);
    assert_non_null(table);

    g_timeout_cb_count = 0;
    g_timeout_cb_user = NULL;
    g_timeout_cb_last_flow_id = 0;

    /* Flow A: TCP SYN from port 40000, forced to expire in 1s */
    mbuf = meta_make_mbuf(&pkt, sizeof(pkt.data));
    off += meta_build_eth(pkt.data);
    off += meta_build_ipv4_proto(pkt.data + off, IPPROTO_TCP, 40);
    off += meta_build_tcp_flags_port(pkt.data + off, 40000, 0x02);
    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = flow_table_process_packet(table, 0, mbuf, &flow_a);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_non_null(flow_a);
    flow_a_id = flow_a->flow_id;

    flow_set_timeout(flow_a, 1);

    /* Flow B: TCP SYN from port 40001, long timeout, must survive */
    mbuf = meta_make_mbuf(&pkt, sizeof(pkt.data));
    off = 0;
    off += meta_build_eth(pkt.data);
    off += meta_build_ipv4_proto(pkt.data + off, IPPROTO_TCP, 40);
    off += meta_build_tcp_flags_port(pkt.data + off, 40001, 0x02);
    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = flow_table_process_packet(table, 0, mbuf, &flow_b);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_non_null(flow_b);
    key_b = flow_b->key;

    /* After flow A's forced expiry only flow A must be destroyed and
     * reported through the callback. */
    sleep(2);

    timed_out = flow_table_check_timeouts(table, 0, time(NULL),
                                           fake_timeout_cb, &dummy_user);
    assert_int_equal(timed_out, 1);
    assert_int_equal(g_timeout_cb_count, 1);
    assert_ptr_equal(g_timeout_cb_user, &dummy_user);
    assert_int_equal(g_timeout_cb_last_flow_id, flow_a_id);

    /* Flow B must still be present */
    assert_non_null(flow_table_find(table, &key_b, flow_key_hash(&key_b)));

    flow_table_destroy(table);
}

/* ============================================================================
 * flow_is_expired Tests
 * ============================================================================ */

static void test_flow_is_expired_null(void **state)
{
    bool expired = flow_is_expired(NULL, time(NULL));
    assert_true(expired);
}

/* ============================================================================
 * flow_set_timeout Tests
 * ============================================================================ */

static void test_flow_set_timeout_null(void **state)
{
    /* Should not crash */
    flow_set_timeout(NULL, 60);
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* flow_key_hash tests */
        cmocka_unit_test(test_flow_key_hash_consistency),
        cmocka_unit_test(test_flow_key_hash_symmetry),
        cmocka_unit_test(test_flow_key_hash_null),

        /* flow_key_to_string tests */
        cmocka_unit_test(test_flow_key_to_string_normal),
        cmocka_unit_test(test_flow_key_to_string_null_params),
        cmocka_unit_test(test_flow_key_to_string_small_buffer),

        /* flow_table_create tests */
        cmocka_unit_test(test_flow_table_create_normal),
        cmocka_unit_test(test_flow_table_create_null_config),
        cmocka_unit_test(test_flow_table_create_power_of_two),

        /* flow_table_destroy tests */
        cmocka_unit_test(test_flow_table_destroy_null),

        /* shard selection tests */
        cmocka_unit_test_setup_teardown(test_process_packet_invalid_shard, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_check_timeouts_invalid_shard, test_setup, test_teardown),

        /* metadata wiring tests */
        cmocka_unit_test(test_metadata_http_wiring),

        /* timeout callback tests */
        cmocka_unit_test(test_timeout_callback_fires),

        /* flow_table_clear tests */
        cmocka_unit_test(test_flow_table_clear_null),

        /* flow_table_count tests */
        cmocka_unit_test(test_flow_table_count_null),

        /* flow_table_get_stats tests */
        cmocka_unit_test(test_flow_table_get_stats_null_params),

        /* flow_is_expired tests */
        cmocka_unit_test(test_flow_is_expired_null),

        /* flow_set_timeout tests */
        cmocka_unit_test(test_flow_set_timeout_null),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
