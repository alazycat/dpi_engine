/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_fr_stream.c - Unit tests for TCP Fast Retransmit Detection
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>

#include <cmocka.h>

#include "file_restore/fr_stream.h"
#include "include/dpi_errno.h"

/* ============================================================================
 * Test Setup/Teardown
 * ============================================================================ */

static struct tcp_stream *g_stream = NULL;

static int test_setup(void **state)
{
    struct flow_key key = {0};
    int ret;

    /* Ensure clean state before each test */
    if (g_stream != NULL) {
        fr_stream_destroy(g_stream);
        g_stream = NULL;
    }

    ret = fr_stream_init();
    assert_int_equal(ret, DPI_SUCCESS);

    dpi_ip_addr_set_v4(&key.src_ip, 0x0A000001);  /* 10.0.0.1 */
    dpi_ip_addr_set_v4(&key.dst_ip, 0x0A000002);  /* 10.0.0.2 */
    key.src_port = 12345;
    key.dst_port = 80;
    key.protocol = 6;  /* TCP */

    g_stream = fr_stream_create(&key);
    assert_non_null(g_stream);

    return 0;
}

static int test_teardown(void **state)
{
    if (g_stream != NULL) {
        fr_stream_destroy(g_stream);
        g_stream = NULL;
    }

    return 0;
}

/* ============================================================================
 * Basic Stream Tests
 * ============================================================================ */

static void test_stream_create(void **state)
{
    assert_non_null(g_stream);
    assert_int_equal(fr_stream_get_state(g_stream), TCP_STATE_CLOSED);
}

static void test_process_in_order_segment(void **state)
{
    uint8_t data[] = "Hello, World!";
    uint32_t len = sizeof(data) - 1;
    int ret;

    ret = fr_stream_process_tcp(g_stream, data, len, 1000, 0, TCP_FLAG_ACK);
    assert_int_equal(ret, DPI_SUCCESS);

    /* Verify data was stored */
    uint8_t *out_data;
    uint32_t out_len;
    ret = fr_stream_get_data(g_stream, &out_data, &out_len);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(out_len, len);
    assert_memory_equal(out_data, data, len);
}

static void test_process_multiple_segments(void **state)
{
    uint8_t data1[] = "Hello, ";
    uint8_t data2[] = "World!";
    int ret;

    /* Process first segment */
    ret = fr_stream_process_tcp(g_stream, data1, sizeof(data1) - 1,
                                  1000, 0, TCP_FLAG_ACK);
    assert_int_equal(ret, DPI_SUCCESS);

    /* Process second segment (in sequence) */
    ret = fr_stream_process_tcp(g_stream, data2, sizeof(data2) - 1,
                                  1000 + sizeof(data1) - 1, 0, TCP_FLAG_ACK);
    assert_int_equal(ret, DPI_SUCCESS);

    /* Verify combined data */
    uint8_t *out_data;
    uint32_t out_len;
    ret = fr_stream_get_data(g_stream, &out_data, &out_len);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(out_len, sizeof(data1) + sizeof(data2) - 2);
}

/* ============================================================================
 * Fast Retransmit Detection Tests
 * ============================================================================ */

static int g_fr_callback_count = 0;
static fr_result_t g_last_fr_result = FR_RESULT_NONE;

static void test_fr_callback(struct tcp_stream *stream,
                              fr_result_t result,
                              uint32_t seq,
                              void *user_data)
{
    g_fr_callback_count++;
    g_last_fr_result = result;
    (void)seq;
    (void)user_data;
}

static void test_duplicate_ack_detection(void **state)
{
    int ret;
    uint8_t data[] = "Test";

    /* Reset callback counter */
    g_fr_callback_count = 0;
    g_last_fr_result = FR_RESULT_NONE;

    fr_stream_set_callback(g_stream, test_fr_callback, NULL);

    /* First ACK */
    ret = fr_stream_process_tcp(g_stream, data, sizeof(data) - 1,
                                  1000, 5000, TCP_FLAG_ACK);
    assert_int_equal(ret, DPI_SUCCESS);

    /* Duplicate ACK #1 */
    ret = fr_stream_process_tcp(g_stream, NULL, 0, 0, 5000, TCP_FLAG_ACK);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(fr_stream_dup_ack_count(g_stream), 1);

    /* Duplicate ACK #2 */
    ret = fr_stream_process_tcp(g_stream, NULL, 0, 0, 5000, TCP_FLAG_ACK);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(fr_stream_dup_ack_count(g_stream), 2);

    /* Duplicate ACK #3 - should trigger fast retransmit */
    ret = fr_stream_process_tcp(g_stream, NULL, 0, 0, 5000, TCP_FLAG_ACK);
    assert_int_equal(ret, DPI_SUCCESS);

    /* Should have detected fast retransmit */
    assert_true(fr_stream_has_fast_rexmit(g_stream));
    assert_int_equal(g_last_fr_result, FR_RESULT_FAST_REXMIT);
}

static void test_fast_rexmit_threshold(void **state)
{
    int ret;

    /* Reset state */
    fr_stream_reset_fr_state(g_stream);
    assert_int_equal(fr_stream_dup_ack_count(g_stream), 0);
    assert_false(fr_stream_has_fast_rexmit(g_stream));

    /* Send data with ACK */
    ret = fr_stream_process_tcp(g_stream, (uint8_t *)"Data", 4,
                                  1000, 5000, TCP_FLAG_ACK);
    assert_int_equal(ret, DPI_SUCCESS);

    /* Send 2 duplicate ACKs */
    fr_stream_process_tcp(g_stream, NULL, 0, 0, 5000, TCP_FLAG_ACK);
    fr_stream_process_tcp(g_stream, NULL, 0, 0, 5000, TCP_FLAG_ACK);

    /* Should NOT trigger fast retransmit yet */
    assert_int_equal(fr_stream_dup_ack_count(g_stream), 2);
    assert_false(fr_stream_has_fast_rexmit(g_stream));

    /* 3rd duplicate ACK */
    fr_stream_process_tcp(g_stream, NULL, 0, 0, 5000, TCP_FLAG_ACK);

    /* NOW should trigger */
    assert_int_equal(fr_stream_dup_ack_count(g_stream), 3);
    assert_true(fr_stream_has_fast_rexmit(g_stream));
}

static void test_new_ack_resets_counter(void **state)
{
    int ret;

    /* Reset and set up */
    fr_stream_reset_fr_state(g_stream);

    /* Send data */
    ret = fr_stream_process_tcp(g_stream, (uint8_t *)"Data", 4,
                                  1000, 5000, TCP_FLAG_ACK);
    assert_int_equal(ret, DPI_SUCCESS);

    /* Send 2 duplicate ACKs */
    fr_stream_process_tcp(g_stream, NULL, 0, 0, 5000, TCP_FLAG_ACK);
    fr_stream_process_tcp(g_stream, NULL, 0, 0, 5000, TCP_FLAG_ACK);
    assert_int_equal(fr_stream_dup_ack_count(g_stream), 2);

    /* Send NEW ACK - should reset counter */
    ret = fr_stream_process_tcp(g_stream, NULL, 0, 0, 6000, TCP_FLAG_ACK);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(fr_stream_dup_ack_count(g_stream), 0);
    assert_false(fr_stream_has_fast_rexmit(g_stream));
}

static void test_out_of_order_detection(void **state)
{
    int ret;
    uint8_t data[] = "Test data";

    /* Initialize sequence */
    ret = fr_stream_process_tcp(g_stream, data, 4, 1000, 0, TCP_FLAG_ACK);
    assert_int_equal(ret, DPI_SUCCESS);

    /* Send out-of-order segment */
    ret = fr_stream_process_tcp(g_stream, data + 4, 5,
                                  1100,  /* Gap in sequence */
                                  0, TCP_FLAG_ACK);
    assert_int_equal(ret, DPI_SUCCESS);

    /* Check stats show OOO segment */
    struct tcp_stats stats;
    fr_stream_get_stats(g_stream, &stats);
    assert_int_equal(stats.ooo_segments, 1);
}

static void test_retransmit_detection(void **state)
{
    int ret;
    uint8_t data[] = "Test data for retransmit";
    uint32_t len = sizeof(data) - 1;

    /* Initialize and send data */
    ret = fr_stream_process_tcp(g_stream, data, len, 1000, 0, TCP_FLAG_ACK);
    assert_int_equal(ret, DPI_SUCCESS);

    /* Send same data again (retransmit) */
    ret = fr_stream_process_tcp(g_stream, data, len, 1000, 0, TCP_FLAG_ACK);
    assert_int_equal(ret, DPI_SUCCESS);

    /* Check stats show retransmit */
    struct tcp_stats stats;
    fr_stream_get_stats(g_stream, &stats);
    assert_true(stats.retransmits > 0);
}

static void test_tcp_state_machine(void **state)
{
    int ret;
    tcp_state_t tcp_state;

    (void)state;  /* Suppress unused parameter warning */

    /* SYN */
    ret = fr_stream_process_tcp(g_stream, NULL, 0, 1000, 0, TCP_FLAG_SYN);
    assert_int_equal(ret, DPI_SUCCESS);
    tcp_state = fr_stream_get_state(g_stream);
    assert_int_equal(tcp_state, TCP_STATE_SYN_SENT);

    /* SYN-ACK */
    ret = fr_stream_process_tcp(g_stream, NULL, 0, 0, 1001,
                                  TCP_FLAG_SYN | TCP_FLAG_ACK);
    assert_int_equal(ret, DPI_SUCCESS);
    tcp_state = fr_stream_get_state(g_stream);
    assert_int_equal(tcp_state, TCP_STATE_ESTABLISHED);

    /* FIN */
    ret = fr_stream_process_tcp(g_stream, NULL, 0, 2000, 0, TCP_FLAG_FIN);
    assert_int_equal(ret, DPI_SUCCESS);
    tcp_state = fr_stream_get_state(g_stream);
    assert_int_equal(tcp_state, TCP_STATE_FIN_WAIT_1);
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* Basic tests */
        cmocka_unit_test_setup_teardown(test_stream_create,
                                          test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_process_in_order_segment,
                                          test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_process_multiple_segments,
                                          test_setup, test_teardown),

        /* Fast retransmit tests */
        cmocka_unit_test_setup_teardown(test_duplicate_ack_detection,
                                          test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_fast_rexmit_threshold,
                                          test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_new_ack_resets_counter,
                                          test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_out_of_order_detection,
                                          test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_retransmit_detection,
                                          test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_tcp_state_machine,
                                          test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
