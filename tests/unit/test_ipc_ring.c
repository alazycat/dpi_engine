/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_ipc_ring.c - IPC ring lifecycle tests
 *
 * Verifies the send-copies/recv-frees ownership model of the worker ->
 * file-restore rings using real DPDK ring/mempool objects in a single
 * process (no hugepage needed). The stress case detects pool leakage:
 * with the fixed pool size, leaking objects fails the final send.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <netinet/in.h>

#include <cmocka.h>
#include <rte_eal.h>

#include "ipc/ipc_ring.h"
#include "ipc/ipc_msg.h"
#include "dpi_errno.h"

static ipc_multi_ctx_t *g_ipc = NULL;
static bool g_eal_ready = false;

static int test_ensure_eal(void)
{
    char *eal_argv[] = {
        /* The IPC message pool alone needs 16*256*64KB = 256MB.
         * A dedicated file-prefix avoids EAL config lock clashes when
         * meson runs other EAL-based tests in parallel. */
        (char *)"test_ipc_ring", (char *)"--no-huge", (char *)"-m",
        (char *)"512", (char *)"-l", (char *)"0",
        (char *)"--file-prefix", (char *)"test_ipc_ring",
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
    ipc_ring_config_t config = {
        .num_workers = 2,
        .ring_size = 128,
        .socket_id = -1,
    };

    (void)state;

    assert_int_equal(test_ensure_eal(), 0);

    if (g_ipc == NULL) {
        assert_int_equal(ipc_multi_ring_init_primary(&config, &g_ipc),
                         DPI_SUCCESS);
        assert_non_null(g_ipc);
    }

    return 0;
}

static int test_teardown(void **state)
{
    (void)state;
    /* Keep the context: EAL objects cannot be re-created per test */
    return 0;
}

/* Build a file-start message with a known flow key */
static void make_file_start(struct ipc_msg_file_start *msg, uint64_t file_id,
                             uint16_t sport)
{
    struct flow_key key;

    memset(&key, 0, sizeof(key));
    key.src_port = htons(sport);
    key.dst_port = htons(80);
    key.protocol = IPPROTO_TCP;
    dpi_ip_addr_set_v4(&key.src_ip, inet_addr("10.0.0.1"));
    dpi_ip_addr_set_v4(&key.dst_ip, inet_addr("10.0.0.2"));

    ipc_msg_file_start_init(msg, 1, (uint64_t)sport * 10, &key,
                             "test.bin", "application/octet-stream",
                             file_id);
}

static void test_ring_send_recv_roundtrip(void **state)
{
    ipc_ctx_t *ring;
    struct ipc_msg_file_start sent;
    static uint8_t recv_buf[DPI_IPC_MAX_MSG_SIZE];
    struct ipc_msg_header *hdr;
    struct ipc_msg_file_start *got;
    int ret;

    (void)state;

    ring = ipc_multi_ring_get(g_ipc, 0);
    assert_non_null(ring);

    make_file_start(&sent, 777, 40000);
    ret = ipc_ring_send(ring, &sent.hdr, 100);
    assert_int_equal(ret, DPI_SUCCESS);

    /* The sender may reuse its stack buffer immediately */
    memset(&sent, 0, sizeof(sent));

    hdr = (struct ipc_msg_header *)recv_buf;
    ret = ipc_multi_ring_recv_any(g_ipc, hdr, 100);
    assert_int_equal(ret, DPI_SUCCESS);

    assert_int_equal(hdr->type, IPC_MSG_FILE_START);
    assert_int_equal(hdr->msg_id, 1);
    assert_int_equal(hdr->flow_id, (uint64_t)40000 * 10);

    got = (struct ipc_msg_file_start *)recv_buf;
    assert_int_equal(got->file_id, 777);
    assert_string_equal(got->filename, "test.bin");
    assert_string_equal(got->content_type, "application/octet-stream");
    /* Flow key copied by value */
    assert_int_equal(got->key.src_port, htons(40000));
    assert_int_equal(got->key.dst_port, htons(80));
    assert_int_equal(got->key.protocol, IPPROTO_TCP);
    assert_int_equal(got->key.src_ip.family, DPI_IP_FAMILY_IPV4);
    assert_int_equal(got->key.src_ip.v4, inet_addr("10.0.0.1"));
}

static void test_ring_empty_timeout(void **state)
{
    static uint8_t recv_buf[DPI_IPC_MAX_MSG_SIZE];
    int ret;

    (void)state;

    /* Ring 1 has nothing queued: recv must time out, not block forever */
    ret = ipc_multi_ring_recv_any(g_ipc, (struct ipc_msg_header *)recv_buf, 10);
    assert_int_equal(ret, -DPI_E_IPC_TIMEOUT);
}

static void test_ring_multi_worker_rotation(void **state)
{
    ipc_ctx_t *ring0 = ipc_multi_ring_get(g_ipc, 0);
    ipc_ctx_t *ring1 = ipc_multi_ring_get(g_ipc, 1);
    struct ipc_msg_file_start msg;
    struct ipc_msg_file_start *got;
    static uint8_t recv_buf[DPI_IPC_MAX_MSG_SIZE];
    struct ipc_msg_header *hdr;
    int seen_ring0 = 0;
    int seen_ring1 = 0;
    int i;
    int ret;

    assert_non_null(ring0);
    assert_non_null(ring1);

    /* One message on each ring */
    make_file_start(&msg, 1, 40001);
    assert_int_equal(ipc_ring_send(ring0, &msg.hdr, 100), DPI_SUCCESS);
    make_file_start(&msg, 2, 40002);
    assert_int_equal(ipc_ring_send(ring1, &msg.hdr, 100), DPI_SUCCESS);

    /* recv_any must drain both rings regardless of order */
    for (i = 0; i < 2; i++) {
        hdr = (struct ipc_msg_header *)recv_buf;
        ret = ipc_multi_ring_recv_any(g_ipc, hdr, 100);
        assert_int_equal(ret, DPI_SUCCESS);
        assert_int_equal(hdr->type, IPC_MSG_FILE_START);

        got = (struct ipc_msg_file_start *)recv_buf;
        if (got->file_id == 1) {
            seen_ring0++;
        } else if (got->file_id == 2) {
            seen_ring1++;
        }
    }

    assert_int_equal(seen_ring0, 1);
    assert_int_equal(seen_ring1, 1);
}

/* Leak detector: if receivers failed to release pool objects, the pool
 * (bounded, see MSG_POOL_SIZE) drains and the final sends fail. */
static void test_ring_pool_no_leak(void **state)
{
    ipc_ctx_t *ring0 = ipc_multi_ring_get(g_ipc, 0);
    struct ipc_msg_file_data *msg;
    size_t msg_size;
    uint32_t payload_len = 14; /* strlen("payloadpayload") */
    int i;
    int ret;

    (void)state;
    assert_non_null(ring0);

    msg_size = sizeof(struct ipc_msg_file_data) + payload_len;

    for (i = 0; i < 6000; i++) {
        msg = calloc(1, msg_size);
        assert_non_null(msg);

        ipc_msg_file_data_init(msg, (uint64_t)i, 42, 7, (uint32_t)i,
                                (const uint8_t *)"payloadpayload", payload_len);

        ret = ipc_ring_send(ring0, &msg->hdr, 100);
        free(msg);
        if (ret != DPI_SUCCESS) {
            fail_msg("send %d failed (ret=%d): pool leaked or ring stuck", i,
                     ret);
        }

        /* Drain every few messages so the ring does not fill up */
        if (i % 8 == 7) {
            static uint8_t recv_buf[DPI_IPC_MAX_MSG_SIZE];
            struct ipc_msg_header *hdr = (struct ipc_msg_header *)recv_buf;

            while (ipc_multi_ring_recv_any(g_ipc, hdr, 0) == DPI_SUCCESS) {
                /* receiver releases the pool object */
            }
        }
    }

    /* Drain everything */
    {
        static uint8_t recv_buf[DPI_IPC_MAX_MSG_SIZE];
        struct ipc_msg_header *hdr = (struct ipc_msg_header *)recv_buf;

        while (ipc_multi_ring_recv_any(g_ipc, hdr, 0) == DPI_SUCCESS) {
            /* nothing */
        }
    }

    /* Pool must still have room: send one more */
    {
        struct ipc_msg_file_start final_msg;
        static uint8_t recv_buf[DPI_IPC_MAX_MSG_SIZE];
        struct ipc_msg_header *hdr = (struct ipc_msg_header *)recv_buf;

        make_file_start(&final_msg, 99999, 40009);
        ret = ipc_ring_send(ring0, &final_msg.hdr, 100);
        assert_int_equal(ret, DPI_SUCCESS);

        ret = ipc_multi_ring_recv_any(g_ipc, hdr, 100);
        assert_int_equal(ret, DPI_SUCCESS);
        assert_int_equal(hdr->type, IPC_MSG_FILE_START);
    }
}

static void test_ring_send_invalid_length(void **state)
{
    ipc_ctx_t *ring = ipc_multi_ring_get(g_ipc, 0);
    struct ipc_msg_header bad;
    int ret;

    (void)state;
    assert_non_null(ring);

    memset(&bad, 0, sizeof(bad));
    bad.type = IPC_MSG_FILE_START;
    bad.length = 0; /* invalid */
    bad.msg_id = 1;

    ret = ipc_ring_send(ring, &bad, 10);
    assert_int_equal(ret, -DPI_EINVAL);

    bad.length = DPI_IPC_MAX_MSG_SIZE + 1;
    ret = ipc_ring_send(ring, &bad, 10);
    assert_int_equal(ret, -DPI_EINVAL);

    ret = ipc_ring_send(NULL, &bad, 10);
    assert_int_equal(ret, -DPI_EINVAL);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_ring_send_recv_roundtrip,
                                         test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ring_empty_timeout,
                                         test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ring_multi_worker_rotation,
                                         test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ring_pool_no_leak,
                                         test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ring_send_invalid_length,
                                         test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
