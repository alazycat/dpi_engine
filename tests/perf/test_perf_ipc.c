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

#include "../src/ipc/ipc_msg.h"

/* Test configuration */
#define TEST_DURATION_SEC    5
#define MESSAGE_SIZE          64
#define BULK_SIZE            32

static volatile int stop_test = 0;
static _Atomic uint64_t producer_count = 0;
static _Atomic uint64_t consumer_count = 0;

static uint64_t
get_time_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

/* Producer thread */
static void *
producer_thread(void *arg)
{
    struct rte_ring *ring = (struct rte_ring *)arg;
    struct ipc_msg_header *msgs[BULK_SIZE];
    uint64_t count = 0;

    while (!stop_test) {
        /* Allocate messages */
        for (int i = 0; i < BULK_SIZE; i++) {
            msgs[i] = rte_zmalloc("msg", MESSAGE_SIZE, 0);
            if (msgs[i] == NULL) {
                msgs[i] = msgs[0]; /* Reuse first if allocation fails */
            } else {
                msgs[i]->type = IPC_MSG_FILE_DATA;
                msgs[i]->length = MESSAGE_SIZE;
            }
        }

        /* Enqueue bulk */
        rte_ring_sp_enqueue_bulk(ring, (void **)msgs, BULK_SIZE, NULL);
        count += BULK_SIZE;
    }

    atomic_store(&producer_count, count);
    return NULL;
}

/* Consumer thread */
static void *
consumer_thread(void *arg)
{
    struct rte_ring *ring = (struct rte_ring *)arg;
    void *msgs[BULK_SIZE];
    uint64_t count = 0;
    unsigned int retrieved;

    while (!stop_test) {
        /* Dequeue bulk */
        retrieved = rte_ring_sc_dequeue_burst(ring, msgs, BULK_SIZE, NULL);
        if (retrieved > 0) {
            count += retrieved;
            /* Free messages */
            for (unsigned int i = 0; i < retrieved; i++) {
                rte_free(msgs[i]);
            }
        }
    }

    atomic_store(&consumer_count, count);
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

    /* Create ring */
    ring = rte_ring_create("perf_test", 8192, rte_socket_id(),
                           RING_F_SP_ENQ | RING_F_SC_DEQ);
    if (ring == NULL) {
        printf("Failed to create ring\n");
        return;
    }

    stop_test = 0;
    atomic_store(&producer_count, 0);
    atomic_store(&consumer_count, 0);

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

    rte_ring_free(ring);
}

/* Test 2: Latency measurement */
static void
test_latency(void)
{
    struct rte_ring *ring;
    struct ipc_msg_header *msg;
    uint64_t start, end;
    uint64_t total_latency = 0;
    uint64_t min_latency = UINT64_MAX;
    uint64_t max_latency = 0;
    const int iterations = 10000;

    printf("\n--- Latency Test ---\n");

    /* Create ring */
    ring = rte_ring_create("latency_test", 1024, rte_socket_id(),
                           RING_F_SP_ENQ | RING_F_SC_DEQ);
    if (ring == NULL) {
        printf("Failed to create ring\n");
        return;
    }

    /* Measure round-trip latency */
    for (int i = 0; i < iterations; i++) {
        msg = rte_zmalloc("msg", MESSAGE_SIZE, 0);
        if (msg == NULL) continue;

        start = get_time_ns();
        rte_ring_sp_enqueue(ring, msg);
        rte_ring_sc_dequeue(ring, (void **)&msg);
        end = get_time_ns();

        uint64_t latency = end - start;
        total_latency += latency;
        if (latency < min_latency) min_latency = latency;
        if (latency > max_latency) max_latency = latency;

        rte_free(msg);
    }

    printf("Round-trip latency:\n");
    printf("  Average: %8.2f ns\n", (double)total_latency / iterations);
    printf("  Min:      %8lu ns\n", min_latency);
    printf("  Max:      %8lu ns\n", max_latency);

    rte_ring_free(ring);
}

/* Test 3: Bulk size impact */
static void
test_bulk_sizes(void)
{
    struct rte_ring *ring;
    void *msgs[256];
    uint64_t start, end;
    const int iterations = 100000;

    printf("\n--- Bulk Size Impact ---\n");

    ring = rte_ring_create("bulk_test", 65536, rte_socket_id(),
                           RING_F_SP_ENQ | RING_F_SC_DEQ);
    if (ring == NULL) {
        printf("Failed to create ring\n");
        return;
    }

    int bulk_sizes[] = {1, 4, 8, 16, 32, 64, 128};
    int num_sizes = sizeof(bulk_sizes) / sizeof(bulk_sizes[0]);

    for (int i = 0; i < num_sizes; i++) {
        int bulk = bulk_sizes[i];
        uint64_t count = 0;

        start = get_time_ns();
        while (count < iterations) {
            rte_ring_sp_enqueue_bulk(ring, msgs, bulk, NULL);
            rte_ring_sc_dequeue_bulk(ring, msgs, bulk, NULL);
            count += bulk;
        }
        end = get_time_ns();

        double rate = (double)count / ((end - start) / 1e9);
        printf("Bulk size %3d: %10.2f Mmsgs/s\n", bulk, rate / 1e6);
    }

    rte_ring_free(ring);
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
    printf("Test duration: %d seconds\n", TEST_DURATION_SEC);

    test_spsc_throughput();
    test_latency();
    test_bulk_sizes();

    printf("\n=== Benchmark Complete ===\n");

    rte_eal_cleanup();
    return 0;
}
