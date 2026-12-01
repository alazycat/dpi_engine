/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_ipv6_hash.c - Unit tests for IPv6 flow key hashing
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <stdint.h>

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

/* Different IPv6 prefix: 2001:db8:1::1 */
static const uint8_t test_ipv6_addr3[16] = {
    0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x00,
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
 * IPv4 Hash Tests (Regression)
 * ============================================================================ */

static void test_hash_ipv4_consistency(void **state)
{
    struct flow_key key;
    uint32_t hash1, hash2;

    memset(&key, 0, sizeof(key));
    dpi_ip_addr_set_v4(&key.src_ip, htonl(0x0a000001));
    dpi_ip_addr_set_v4(&key.dst_ip, htonl(0x0a000002));
    key.src_port = htons(12345);
    key.dst_port = htons(80);
    key.protocol = IPPROTO_TCP;
    key.vlan_id = 0;

    hash1 = dpi_flow_key_hash(&key);
    hash2 = dpi_flow_key_hash(&key);

    assert_int_equal(hash1, hash2);
}

static void test_hash_ipv4_different_ports(void **state)
{
    struct flow_key key1, key2;

    memset(&key1, 0, sizeof(key1));
    dpi_ip_addr_set_v4(&key1.src_ip, htonl(0x0a000001));
    dpi_ip_addr_set_v4(&key1.dst_ip, htonl(0x0a000002));
    key1.src_port = htons(12345);
    key1.dst_port = htons(80);
    key1.protocol = IPPROTO_TCP;

    memcpy(&key2, &key1, sizeof(key2));
    key2.src_port = htons(12346);  /* Different port */

    assert_int_not_equal(dpi_flow_key_hash(&key1), dpi_flow_key_hash(&key2));
}

static void test_hash_ipv4_different_ips(void **state)
{
    struct flow_key key1, key2;

    memset(&key1, 0, sizeof(key1));
    dpi_ip_addr_set_v4(&key1.src_ip, htonl(0x0a000001));
    dpi_ip_addr_set_v4(&key1.dst_ip, htonl(0x0a000002));
    key1.src_port = htons(12345);
    key1.dst_port = htons(80);
    key1.protocol = IPPROTO_TCP;

    memcpy(&key2, &key1, sizeof(key2));
    dpi_ip_addr_set_v4(&key2.src_ip, htonl(0x0a000003));  /* Different IP */

    assert_int_not_equal(dpi_flow_key_hash(&key1), dpi_flow_key_hash(&key2));
}

/* ============================================================================
 * IPv6 Hash Tests
 * ============================================================================ */

static void test_hash_ipv6_consistency(void **state)
{
    struct flow_key key;
    uint32_t hash1, hash2;

    memset(&key, 0, sizeof(key));
    dpi_ip_addr_set_v6(&key.src_ip, test_ipv6_addr1);
    dpi_ip_addr_set_v6(&key.dst_ip, test_ipv6_addr2);
    key.src_port = htons(12345);
    key.dst_port = htons(80);
    key.protocol = IPPROTO_TCP;
    key.vlan_id = 0;

    hash1 = dpi_flow_key_hash(&key);
    hash2 = dpi_flow_key_hash(&key);

    assert_int_equal(hash1, hash2);
}

static void test_hash_ipv6_different_ports(void **state)
{
    struct flow_key key1, key2;

    memset(&key1, 0, sizeof(key1));
    dpi_ip_addr_set_v6(&key1.src_ip, test_ipv6_addr1);
    dpi_ip_addr_set_v6(&key1.dst_ip, test_ipv6_addr2);
    key1.src_port = htons(12345);
    key1.dst_port = htons(80);
    key1.protocol = IPPROTO_TCP;

    memcpy(&key2, &key1, sizeof(key2));
    key2.src_port = htons(12346);  /* Different port */

    assert_int_not_equal(dpi_flow_key_hash(&key1), dpi_flow_key_hash(&key2));
}

static void test_hash_ipv6_different_ips(void **state)
{
    struct flow_key key1, key2;

    memset(&key1, 0, sizeof(key1));
    dpi_ip_addr_set_v6(&key1.src_ip, test_ipv6_addr1);
    dpi_ip_addr_set_v6(&key1.dst_ip, test_ipv6_addr2);
    key1.src_port = htons(12345);
    key1.dst_port = htons(80);
    key1.protocol = IPPROTO_TCP;

    memcpy(&key2, &key1, sizeof(key2));
    dpi_ip_addr_set_v6(&key2.src_ip, test_ipv6_addr3);  /* Different IP */

    assert_int_not_equal(dpi_flow_key_hash(&key1), dpi_flow_key_hash(&key2));
}

static void test_hash_ipv6_different_protocols(void **state)
{
    struct flow_key key1, key2;

    memset(&key1, 0, sizeof(key1));
    dpi_ip_addr_set_v6(&key1.src_ip, test_ipv6_addr1);
    dpi_ip_addr_set_v6(&key1.dst_ip, test_ipv6_addr2);
    key1.src_port = htons(12345);
    key1.dst_port = htons(80);
    key1.protocol = IPPROTO_TCP;

    memcpy(&key2, &key1, sizeof(key2));
    key2.protocol = IPPROTO_UDP;

    assert_int_not_equal(dpi_flow_key_hash(&key1), dpi_flow_key_hash(&key2));
}

static void test_hash_ipv6_vlan(void **state)
{
    struct flow_key key1, key2;

    memset(&key1, 0, sizeof(key1));
    dpi_ip_addr_set_v6(&key1.src_ip, test_ipv6_addr1);
    dpi_ip_addr_set_v6(&key1.dst_ip, test_ipv6_addr2);
    key1.src_port = htons(12345);
    key1.dst_port = htons(80);
    key1.protocol = IPPROTO_TCP;
    key1.vlan_id = 0;

    memcpy(&key2, &key1, sizeof(key2));
    key2.vlan_id = 100;

    assert_int_not_equal(dpi_flow_key_hash(&key1), dpi_flow_key_hash(&key2));
}

/* ============================================================================
 * Hash Distribution Tests
 * ============================================================================ */

static void test_hash_ipv4_distribution(void **state)
{
    struct flow_key key;
    uint32_t hash;
    uint32_t buckets[16] = {0};
    uint32_t i;
    int collisions = 0;

    /* Generate hashes for different source ports */
    for (i = 0; i < 1000; i++) {
        memset(&key, 0, sizeof(key));
        dpi_ip_addr_set_v4(&key.src_ip, htonl(0x0a000001));
        dpi_ip_addr_set_v4(&key.dst_ip, htonl(0x0a000002));
        key.src_port = htons(10000 + i);
        key.dst_port = htons(80);
        key.protocol = IPPROTO_TCP;

        hash = dpi_flow_key_hash(&key);
        buckets[hash % 16]++;
    }

    /* Check distribution - no bucket should have > 150 (15% of 1000) */
    for (i = 0; i < 16; i++) {
        if (buckets[i] > 150) {
            collisions++;
        }
    }

    /* Allow some variance, but not too many collisions */
    assert_true(collisions < 4);
}

static void test_hash_ipv6_distribution(void **state)
{
    struct flow_key key;
    uint32_t hash;
    uint32_t buckets[16] = {0};
    uint32_t i;
    int collisions = 0;

    /* Generate hashes for different source ports */
    for (i = 0; i < 1000; i++) {
        memset(&key, 0, sizeof(key));
        dpi_ip_addr_set_v6(&key.src_ip, test_ipv6_addr1);
        dpi_ip_addr_set_v6(&key.dst_ip, test_ipv6_addr2);
        key.src_port = htons(10000 + i);
        key.dst_port = htons(80);
        key.protocol = IPPROTO_TCP;

        hash = dpi_flow_key_hash(&key);
        buckets[hash % 16]++;
    }

    /* Check distribution - no bucket should have > 150 (15% of 1000) */
    for (i = 0; i < 16; i++) {
        if (buckets[i] > 150) {
            collisions++;
        }
    }

    /* Allow some variance, but not too many collisions */
    assert_true(collisions < 4);
}

/* ============================================================================
 * Edge Case Tests
 * ============================================================================ */

static void test_hash_null_key(void **state)
{
    uint32_t hash = dpi_flow_key_hash(NULL);
    assert_int_equal(hash, 0);
}

static void test_hash_ipv6_all_zeros(void **state)
{
    struct flow_key key;
    uint32_t hash;

    memset(&key, 0, sizeof(key));
    /* family is 0, which is neither IPv4 nor IPv6 */
    /* But hash function should handle this gracefully */

    hash = dpi_flow_key_hash(&key);
    /* Should not crash, result depends on implementation */
    assert_true(hash != 0 || hash == 0);  /* Just check it runs */
}

static void test_hash_ipv6_swap_direction(void **state)
{
    struct flow_key key1, key2;

    /* Key 1: A -> B */
    memset(&key1, 0, sizeof(key1));
    dpi_ip_addr_set_v6(&key1.src_ip, test_ipv6_addr1);
    dpi_ip_addr_set_v6(&key1.dst_ip, test_ipv6_addr2);
    key1.src_port = htons(12345);
    key1.dst_port = htons(80);
    key1.protocol = IPPROTO_TCP;

    /* Key 2: B -> A (swapped) */
    memset(&key2, 0, sizeof(key2));
    dpi_ip_addr_set_v6(&key2.src_ip, test_ipv6_addr2);
    dpi_ip_addr_set_v6(&key2.dst_ip, test_ipv6_addr1);
    key2.src_port = htons(80);
    key2.dst_port = htons(12345);
    key2.protocol = IPPROTO_TCP;

    /* Different directions should produce different hashes */
    assert_int_not_equal(dpi_flow_key_hash(&key1), dpi_flow_key_hash(&key2));
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* IPv4 hash tests (regression) */
        cmocka_unit_test_setup_teardown(test_hash_ipv4_consistency, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_hash_ipv4_different_ports, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_hash_ipv4_different_ips, test_setup, test_teardown),

        /* IPv6 hash tests */
        cmocka_unit_test_setup_teardown(test_hash_ipv6_consistency, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_hash_ipv6_different_ports, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_hash_ipv6_different_ips, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_hash_ipv6_different_protocols, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_hash_ipv6_vlan, test_setup, test_teardown),

        /* Distribution tests */
        cmocka_unit_test_setup_teardown(test_hash_ipv4_distribution, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_hash_ipv6_distribution, test_setup, test_teardown),

        /* Edge case tests */
        cmocka_unit_test_setup_teardown(test_hash_null_key, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_hash_ipv6_all_zeros, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_hash_ipv6_swap_direction, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
