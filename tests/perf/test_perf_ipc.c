/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_perf_ipc.c - IPC Ring Performance Benchmark
 *
 * Tests throughput and latency of DPDK Ring IPC
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>
#include <stdatomic.h>
#include <pthread.h>
#include <unistd.h>

#include <rte_eal.h>
#include <rte_ring.h>
#include <rte_malloc.h>
#include <rte_mempool.h>
#include <rte_pause.h>

#include "../src/ipc/ipc_msg.h"

/* Test configuration */
#define TEST_DURATION_SEC    5
#define MESSAGE_SIZE          64
#define BULK_SIZE            32
#define MEMPOOL_SIZE         65536  /* Increased to avoid exhaustion */
#define MEMPOOL_CACHE_SIZE   256

static volatile int stop_test = 0;
static _Atomic uint64_t producer_count = 0;
static _Atomic uint64_t consumer_count = 0;
static _Atomic uint64_t prod_fail_count = 0;
static _Atomic uint64_t cons_empty_count = 0;

/* Optimized mempool for messages */
static struct rte_mempool *msg_pool;

static uint64_t
get_time_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

/* Producer thread - optimized with mempool */
static void *
producer_thread(void *arg)
{
    struct rte_ring *ring = (struct rte_ring *)arg;
    struct ipc_msg_header *msgs[BULK_SIZE];
    uint64_t count = 0;
    uint64_t fail_count = 0;
    void *objs[BULK_SIZE];
    int ret;

    while (!stop_test) {
        /* Bulk allocate from mempool */
        ret = rte_mempool_get_bulk(msg_pool, objs, BULK_SIZE);
        if (ret != 0) {
            /* Mempool empty - backoff */
            rte_delay_us(1);
            fail_count++;
            continue;
        }

        /* Initialize messages */
        for (int i = 0; i < BULK_SIZE; i++) {
            msgs[i] = (struct ipc_msg_header *)objs[i];
            msgs[i]->type = IPC_MSG_FILE_DATA;
            msgs[i]->length = MESSAGE_SIZE;
        }

        /* Enqueue bulk */
        if (rte_ring_sp_enqueue_bulk(ring, (void **)msgs, BULK_SIZE, NULL) == 0) {
            count += BULK_SIZE;
        } else {
            /* Ring full - return to pool */
            rte_mempool_put_bulk(msg_pool, objs, BULK_SIZE);
            fail_count++;
        }
    }

    atomic_store(&producer_count, count);
    atomic_store(&prod_fail_count, fail_count);
    return NULL;
}

/* Consumer thread - optimized with adaptive backoff */
static void *
consumer_thread(void *arg)
{
    struct rte_ring *ring = (struct rte_ring *)arg;
    void *msgs[BULK_SIZE];
    uint64_t count = 0;
    uint64_t empty_count = 0;
    uint32_t spin_cycles = 0;
    const uint32_t max_spin = 100;
    unsigned int retrieved;

    while (!stop_test) {
        /* Dequeue bulk */
        retrieved = rte_ring_sc_dequeue_burst(ring, msgs, BULK_SIZE, NULL);
        if (retrieved > 0) {
            count += retrieved;
            /* Return to pool */
            rte_mempool_put_bulk(msg_pool, msgs, retrieved);
            spin_cycles = 0;  /* Reset backoff on success */
        } else {
            /* Adaptive backoff: spin first, then yield */
            empty_count++;
            spin_cycles++;
            if (spin_cycles < max_spin) {
                rte_pause();
            } else {
                rte_delay_us(1);
                spin_cycles = max_spin;  /* Cap */
            }
        }
    }

    atomic_store(&consumer_count, count);
    atomic_store(&cons_empty_count, empty_count);
    return NULL;
}

/* Test 1: Single producer, single consumer throughput */
static void
test_spsc_throughput(void)
{
    struct rte_ring *ring;
    pthread_t prod_tid, cons_tid;
    uint64_t start_time, duration_ns;
    double prod_rate, cons_rate;

    printf("\n--- SPSC Throughput Test ---\n");

    /* Create mempool for messages */
    msg_pool = rte_mempool_create("msg_pool",
                                   MEMPOOL_SIZE,
                                   MESSAGE_SIZE,
                                   MEMPOOL_CACHE_SIZE,
                                   0,
                                   NULL,
                                   NULL,
                                   NULL,
                                   NULL,
                                   rte_socket_id(),
                                   MEMPOOL_F_SP_PUT | MEMPOOL_F_SC_GET);
    if (msg_pool == NULL) {
        printf("Failed to create mempool\n");
        return;
    }

    /* Create ring */
    ring = rte_ring_create("perf_test", 8192, rte_socket_id(),
                           RING_F_SP_ENQ | RING_F_SC_DEQ);
    if (ring == NULL) {
        printf("Failed to create ring\n");
        rte_mempool_free(msg_pool);
        return;
    }

    stop_test = 0;
    atomic_store(&producer_count, 0);
    atomic_store(&consumer_count, 0);
    atomic_store(&prod_fail_count, 0);
    atomic_store(&cons_empty_count, 0);

    /* Start threads */
    pthread_create(&prod_tid, NULL, producer_thread, ring);
    pthread_create(&cons_tid, NULL, consumer_thread, ring);

    /* Run for test duration */
    start_time = get_time_ns();
    sleep(TEST_DURATION_SEC);
    stop_test = 1;
    duration_ns = get_time_ns() - start_time;

    /* Wait for threads */
    pthread_join(prod_tid, NULL);
    pthread_join(cons_tid, NULL);

    /* Calculate rates */
    prod_rate = (double)atomic_load(&producer_count) / (duration_ns / 1e9);
    cons_rate = (double)atomic_load(&consumer_count) / (duration_ns / 1e9);

    printf("Duration:         %8.3f s\n", duration_ns / 1e9);
    printf("Producer rate:    %8.2f Mmsgs/s (%8.2f MB/s)\n",
           prod_rate / 1e6, prod_rate * MESSAGE_SIZE / 1e6);
    printf("Consumer rate:    %8.2f Mmsgs/s (%8.2f MB/s)\n",
           cons_rate / 1e6, cons_rate * MESSAGE_SIZE / 1e6);
    printf("Ring peak usage:  %8u / 8192\n",
           rte_ring_count(ring));
    printf("Producer failures: %8lu (ring full/mempool empty)\n",
           atomic_load(&prod_fail_count));
    printf("Consumer empties:  %8lu (ring empty polls)\n",
           atomic_load(&cons_empty_count));
    printf("P/C ratio:        %8.2f%%\n",
           100.0 * cons_rate / prod_rate);

    rte_ring_free(ring);
    rte_mempool_free(msg_pool);
}

/* Test 2: Latency measurement */
static void
test_latency(void)
{
    struct rte_ring *ring;
    struct rte_mempool *local_pool;
    struct ipc_msg_header *msg;
    uint64_t start, end;
    uint64_t total_latency = 0;
    uint64_t min_latency = UINT64_MAX;
    uint64_t max_latency = 0;
    const int iterations = 10000;

    printf("\n--- Latency Test ---\n");

    /* Create local mempool */
    local_pool = rte_mempool_create("latency_pool",
                                     1024,
                                     MESSAGE_SIZE,
                                     MEMPOOL_CACHE_SIZE,
                                     0,
                                     NULL,
                                     NULL,
                                     NULL,
                                     NULL,
                                     rte_socket_id(),
                                     MEMPOOL_F_SP_PUT | MEMPOOL_F_SC_GET);
    if (local_pool == NULL) {
        printf("Failed to create mempool\n");
        return;
    }

    /* Create ring */
    ring = rte_ring_create("latency_test", 1024, rte_socket_id(),
                           RING_F_SP_ENQ | RING_F_SC_DEQ);
    if (ring == NULL) {
        printf("Failed to create ring\n");
        rte_mempool_free(local_pool);
        return;
    }

    /* Measure round-trip latency */
    for (int i = 0; i < iterations; i++) {
        if (rte_mempool_get(local_pool, (void **)&msg) != 0) {
            continue;
        }

        msg->type = IPC_MSG_FILE_DATA;
        msg->length = MESSAGE_SIZE;

        start = get_time_ns();
        rte_ring_sp_enqueue(ring, msg);
        rte_ring_sc_dequeue(ring, (void **)&msg);
        end = get_time_ns();

        uint64_t latency = end - start;
        total_latency += latency;
        if (latency < min_latency) min_latency = latency;
        if (latency > max_latency) max_latency = latency;

        rte_mempool_put(local_pool, msg);
    }

    printf("Round-trip latency:\n");
    printf("  Average: %8.2f ns\n", (double)total_latency / iterations);
    printf("  Min:      %8lu ns\n", min_latency);
    printf("  Max:      %8lu ns\n", max_latency);

    rte_ring_free(ring);
    rte_mempool_free(local_pool);
}

/* Test 3: Bulk size impact */
static void
test_bulk_sizes(void)
{
    struct rte_ring *ring;
    struct rte_mempool *local_pool;
    void *msgs[256];
    uint64_t start, end;
    const int iterations = 100000;

    printf("\n--- Bulk Size Impact ---\n");

    /* Create local mempool */
    local_pool = rte_mempool_create("bulk_pool",
                                     4096,
                                     MESSAGE_SIZE,
                                     MEMPOOL_CACHE_SIZE,
                                     0,
                                     NULL,
                                     NULL,
                                     NULL,
                                     NULL,
                                     rte_socket_id(),
                                     MEMPOOL_F_SP_PUT | MEMPOOL_F_SC_GET);
    if (local_pool == NULL) {
        printf("Failed to create mempool\n");
        return;
    }

    ring = rte_ring_create("bulk_test", 65536, rte_socket_id(),
                           RING_F_SP_ENQ | RING_F_SC_DEQ);
    if (ring == NULL) {
        printf("Failed to create ring\n");
        rte_mempool_free(local_pool);
        return;
    }

    int bulk_sizes[] = {1, 4, 8, 16, 32, 64, 128};
    int num_sizes = sizeof(bulk_sizes) / sizeof(bulk_sizes[0]);

    for (int i = 0; i < num_sizes; i++) {
        int bulk = bulk_sizes[i];
        uint64_t count = 0;

        /* Pre-allocate messages for bulk operations */
        for (int j = 0; j < bulk; j++) {
            rte_mempool_get(local_pool, &msgs[j]);
        }

        start = get_time_ns();
        while (count < iterations) {
            rte_ring_sp_enqueue_bulk(ring, msgs, bulk, NULL);
            rte_ring_sc_dequeue_bulk(ring, msgs, bulk, NULL);
            count += bulk;
        }
        end = get_time_ns();

        double rate = (double)count / ((end - start) / 1e9);
        printf("Bulk size %3d: %10.2f Mmsgs/s\n", bulk, rate / 1e6);

        /* Return messages */
        for (int j = 0; j < bulk; j++) {
            rte_mempool_put(local_pool, msgs[j]);
        }
    }

    rte_ring_free(ring);
    rte_mempool_free(local_pool);
}

/* Test 4: Consumer bottleneck analysis */
static void
test_consumer_bottleneck(void)
{
    struct rte_ring *ring;
    struct rte_mempool *local_pool;
    pthread_t prod_tid, cons_tid;
    uint64_t start_time, duration_ns;
    double prod_rate, cons_rate;
    int ring_sizes[] = {1024, 4096, 8192, 16384};
    int num_sizes = sizeof(ring_sizes) / sizeof(ring_sizes[0]);

    printf("\n--- Consumer Bottleneck Analysis ---\n");
    printf("Testing ring size impact on consumer throughput\n");

    for (int i = 0; i < num_sizes; i++) {
        int ring_size = ring_sizes[i];

        /* Create fresh mempool for each test */
        char pool_name[64];
        snprintf(pool_name, sizeof(pool_name), "bottleneck_pool_%d", ring_size);

        local_pool = rte_mempool_create(pool_name,
                                         MEMPOOL_SIZE,
                                         MESSAGE_SIZE,
                                         MEMPOOL_CACHE_SIZE,
                                         0,
                                         NULL,
                                         NULL,
                                         NULL,
                                         NULL,
                                         rte_socket_id(),
                                         MEMPOOL_F_SP_PUT | MEMPOOL_F_SC_GET);
        if (local_pool == NULL) {
            printf("Failed to create mempool for ring_size=%d\n", ring_size);
            continue;
        }

        char ring_name[64];
        snprintf(ring_name, sizeof(ring_name), "bottleneck_test_%d", ring_size);

        ring = rte_ring_create(ring_name, ring_size, rte_socket_id(),
                               RING_F_SP_ENQ | RING_F_SC_DEQ);
        if (ring == NULL) {
            printf("Failed to create ring (size=%d)\n", ring_size);
            rte_mempool_free(local_pool);
            continue;
        }

        /* Set global msg_pool for thread functions */
        msg_pool = local_pool;
        stop_test = 0;
        atomic_store(&producer_count, 0);
        atomic_store(&consumer_count, 0);
        atomic_store(&prod_fail_count, 0);
        atomic_store(&cons_empty_count, 0);

        /* Reduce test duration for this test */
        start_time = get_time_ns();
        pthread_create(&prod_tid, NULL, producer_thread, ring);
        pthread_create(&cons_tid, NULL, consumer_thread, ring);

        sleep(3);  /* Shorter duration for multiple tests */
        stop_test = 1;
        duration_ns = get_time_ns() - start_time;

        pthread_join(prod_tid, NULL);
        pthread_join(cons_tid, NULL);

        prod_rate = (double)atomic_load(&producer_count) / (duration_ns / 1e9);
        cons_rate = (double)atomic_load(&consumer_count) / (duration_ns / 1e9);

        double ratio = (prod_rate > 0) ? (100.0 * cons_rate / prod_rate) : 0.0;

        printf("Ring size %5d: Prod=%8.2f Mmsgs/s Cons=%8.2f Mmsgs/s "
               "Ratio=%5.1f%% Empty=%8lu Fail=%8lu\n",
               ring_size, prod_rate / 1e6, cons_rate / 1e6,
               ratio,
               atomic_load(&cons_empty_count),
               atomic_load(&prod_fail_count));

        rte_ring_free(ring);
        rte_mempool_free(local_pool);
    }
}

int
main(int argc, char *argv[])
{
    int ret;

    /* Initialize DPDK EAL */
    ret = rte_eal_init(argc, argv);
    if (ret < 0) {
        printf("DPDK EAL init failed\n");
        return 1;
    }

    printf("\n=== IPC Ring Performance Benchmark ===\n");
    printf("Message size: %d bytes\n", MESSAGE_SIZE);
    printf("Bulk size:    %d\n", BULK_SIZE);
    printf("Test duration: %d seconds\n", TEST_DURATION_SEC);

    test_spsc_throughput();
    test_latency();
    test_bulk_sizes();
    test_consumer_bottleneck();

    printf("\n=== Benchmark Complete ===\n");
    printf("\nRecommendations:\n");
    printf("1. Use mempool for message allocation (avoid rte_zmalloc per packet)\n");
    printf("2. Use bulk operations (>=32) to reduce memory barrier overhead\n");
    printf("3. Consumer backoff: spin briefly then yield to avoid CPU burn\n");
    printf("4. Ring size >=8192 for high-throughput scenarios\n");

    rte_eal_cleanup();
    return 0;
}
