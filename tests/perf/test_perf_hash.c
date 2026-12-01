/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_perf_hash.c - Hash Performance Benchmark
 *
 * Tests performance of the custom chain hash (src/common/hash.c).
 *
 * Historical note: this benchmark previously also measured the DPDK cuckoo
 * hash wrapper (src/dpdk/dpdk_hash.c) and showed it ~2x faster for flow
 * tables; that wrapper was removed as unwired dead code.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>

#include "common/hash.h"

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
    if (keys == NULL) {
        printf("Key allocation failed\n");
        dpi_hash_destroy(hash);
        return;
    }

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

int
main(int argc, char *argv[])
{
    (void)argc;
    (void)argv;

    printf("\n=== Hash Performance Benchmark ===\n");
    printf("Iterations: %d\n\n", TEST_ITERATIONS);

    printf("--- Custom Chain Hash ---\n");
    test_custom_hash();

    printf("\n=== Benchmark Complete ===\n");
    return 0;
}
