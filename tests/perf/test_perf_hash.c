/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_perf_hash.c - Hash Performance Benchmark
 *
 * Tests performance of:
 * 1. Custom chain hash (src/common/hash.c)
 * 2. DPDK cuckoo hash (src/dpdk/dpdk_hash.c)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>

#include <rte_eal.h>
#include <rte_malloc.h>

#include "../src/common/hash.h"
#include "../src/dpdk/dpdk_hash.h"

/* Test configuration */
#define TEST_ITERATIONS    1000000
#define TEST_KEY_LEN       sizeof(uint64_t)
#define WARMUP_ITERATIONS  10000

static uint64_t
get_time_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static void
print_results(const char *name, uint64_t ops, uint64_t duration_ns)
{
    double ops_per_sec = (double)ops / (duration_ns / 1e9);
    double ns_per_op = (double)duration_ns / ops;

    printf("%-30s: %12.2f Mops/s, %8.2f ns/op\n",
           name, ops_per_sec / 1e6, ns_per_op);
}

/* Test 1: Custom hash performance */
static void
test_custom_hash(void)
{
    hash_config_t config = {
        .entries = TEST_ITERATIONS,
        .key_len = TEST_KEY_LEN,
    };
    dpi_hash_t *hash = dpi_hash_create(&config);
    if (hash == NULL) {
        printf("Custom hash creation failed\n");
        return;
    }

    uint64_t *keys = malloc(TEST_ITERATIONS * sizeof(uint64_t));
    uint64_t start, end;
    void *value;

    /* Generate unique keys */
    for (uint64_t i = 0; i < TEST_ITERATIONS; i++) {
        keys[i] = i + 1;
    }

    /* Warmup */
    for (uint64_t i = 0; i < WARMUP_ITERATIONS; i++) {
        dpi_hash_add(hash, &keys[i], (void *)i);
    }
    dpi_hash_clear(hash);

    /* Test add */
    start = get_time_ns();
    for (uint64_t i = 0; i < TEST_ITERATIONS; i++) {
        dpi_hash_add(hash, &keys[i], (void *)i);
    }
    end = get_time_ns();
    print_results("Custom hash add", TEST_ITERATIONS, end - start);

    /* Test lookup */
    start = get_time_ns();
    for (uint64_t i = 0; i < TEST_ITERATIONS; i++) {
        dpi_hash_lookup(hash, &keys[i], &value);
    }
    end = get_time_ns();
    print_results("Custom hash lookup (hit)", TEST_ITERATIONS, end - start);

    /* Test delete */
    start = get_time_ns();
    for (uint64_t i = 0; i < TEST_ITERATIONS; i++) {
        dpi_hash_del(hash, &keys[i]);
    }
    end = get_time_ns();
    print_results("Custom hash delete", TEST_ITERATIONS, end - start);

    /* Test lookup miss */
    dpi_hash_clear(hash);
    start = get_time_ns();
    for (uint64_t i = 0; i < TEST_ITERATIONS; i++) {
        dpi_hash_lookup(hash, &keys[i], &value);
    }
    end = get_time_ns();
    print_results("Custom hash lookup (miss)", TEST_ITERATIONS, end - start);

    dpi_hash_destroy(hash);
    free(keys);
}

/* Test 2: DPDK hash performance */
static void
test_dpdk_hash(void)
{
    dpdk_hash_config_t config = {
        .name = "perf_test",
        .entries = TEST_ITERATIONS,
        .key_len = TEST_KEY_LEN,
        .socket_id = -1,
        .extra_flag = 0,
    };
    dpdk_hash_t *hash = dpdk_hash_create(&config);
    if (hash == NULL) {
        printf("DPDK hash creation failed\n");
        return;
    }

    uint64_t *keys = malloc(TEST_ITERATIONS * sizeof(uint64_t));
    uint64_t start, end;
    void *value;

    /* Generate unique keys */
    for (uint64_t i = 0; i < TEST_ITERATIONS; i++) {
        keys[i] = i + 1;
    }

    /* Warmup */
    for (uint64_t i = 0; i < WARMUP_ITERATIONS; i++) {
        dpdk_hash_add(hash, &keys[i], (void *)i);
    }
    dpdk_hash_clear(hash);

    /* Test add */
    start = get_time_ns();
    for (uint64_t i = 0; i < TEST_ITERATIONS; i++) {
        dpdk_hash_add(hash, &keys[i], (void *)i);
    }
    end = get_time_ns();
    print_results("DPDK hash add", TEST_ITERATIONS, end - start);

    /* Test lookup */
    start = get_time_ns();
    for (uint64_t i = 0; i < TEST_ITERATIONS; i++) {
        dpdk_hash_lookup(hash, &keys[i], &value);
    }
    end = get_time_ns();
    print_results("DPDK hash lookup (hit)", TEST_ITERATIONS, end - start);

    /* Test delete */
    start = get_time_ns();
    for (uint64_t i = 0; i < TEST_ITERATIONS; i++) {
        dpdk_hash_del(hash, &keys[i]);
    }
    end = get_time_ns();
    print_results("DPDK hash delete", TEST_ITERATIONS, end - start);

    /* Test lookup miss */
    dpdk_hash_clear(hash);
    start = get_time_ns();
    for (uint64_t i = 0; i < TEST_ITERATIONS; i++) {
        dpdk_hash_lookup(hash, &keys[i], &value);
    }
    end = get_time_ns();
    print_results("DPDK hash lookup (miss)", TEST_ITERATIONS, end - start);

    dpdk_hash_destroy(hash);
    free(keys);
}

/* Test 3: Bulk operations */
static void
test_bulk_operations(void)
{
    #define BULK_SIZE 64

    dpdk_hash_config_t config = {
        .name = "bulk_test",
        .entries = TEST_ITERATIONS,
        .key_len = TEST_KEY_LEN,
        .socket_id = -1,
        .extra_flag = 0,
    };
    dpdk_hash_t *hash = dpdk_hash_create(&config);
    if (hash == NULL) {
        printf("DPDK hash (bulk) creation failed\n");
        return;
    }

    uint64_t *keys = malloc(TEST_ITERATIONS * sizeof(uint64_t));
    void *values[BULK_SIZE];
    const void *key_ptrs[BULK_SIZE];
    bool hits[BULK_SIZE];
    uint64_t start, end;
    uint64_t total_ops = 0;

    for (uint64_t i = 0; i < TEST_ITERATIONS; i++) {
        keys[i] = i + 1;
    }

    /* Populate hash */
    for (uint64_t i = 0; i < TEST_ITERATIONS; i++) {
        dpdk_hash_add(hash, &keys[i], (void *)i);
    }

    /* Bulk lookup */
    start = get_time_ns();
    for (uint64_t i = 0; i < TEST_ITERATIONS; i += BULK_SIZE) {
        for (int j = 0; j < BULK_SIZE && (i + j) < TEST_ITERATIONS; j++) {
            key_ptrs[j] = &keys[i + j];
        }
        dpdk_hash_lookup_bulk(hash, key_ptrs, values, BULK_SIZE, hits);
        total_ops += BULK_SIZE;
    }
    end = get_time_ns();
    print_results("DPDK hash lookup_bulk", total_ops, end - start);

    dpdk_hash_destroy(hash);
    free(keys);
}

int
main(int argc, char *argv[])
{
    int ret;

    /* Initialize DPDK EAL */
    ret = rte_eal_init(argc, argv);
    if (ret < 0) {
        printf("DPDK EAL init failed (running without DPDK)\n");
    }

    printf("\n=== Hash Performance Benchmark ===\n");
    printf("Iterations: %d\n\n", TEST_ITERATIONS);

    printf("--- Custom Chain Hash ---\n");
    test_custom_hash();

    if (ret >= 0) {
        printf("\n--- DPDK Cuckoo Hash ---\n");
        test_dpdk_hash();

        printf("\n--- Bulk Operations ---\n");
        test_bulk_operations();
    }

    if (ret >= 0) {
        rte_eal_cleanup();
    }

    printf("\n=== Benchmark Complete ===\n");
    return 0;
}
