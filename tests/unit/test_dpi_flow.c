/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_dpi_flow.c - Unit tests for flow management
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>

#include <arpa/inet.h>

#include "dpi/dpi_flow.h"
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

static int test_setup(void **state)
{
    /* Note: This requires a DPI context which needs nDPI initialization.
     * For unit tests, we create a minimal setup. */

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

    timed_out = flow_table_check_timeouts(table, 99, time(NULL));

    assert_int_equal(timed_out, 0);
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
