/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_meta_modbus.c - Unit tests for Modbus/TCP metadata extraction
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <cmocka.h>

#include "metadata/meta_modbus.h"
#include "dpi_errno.h"

/* ============================================================================
 * Helpers
 * ============================================================================ */

static void state_init(meta_modbus_state_t *st)
{
    memset(st, 0, sizeof(*st));
}

/* Build an MBAP header: returns bytes written (7). */
static uint16_t build_mbap(uint8_t *p, uint16_t tid, uint16_t len, uint8_t uid)
{
    p[0] = (uint8_t)(tid >> 8);
    p[1] = (uint8_t)(tid & 0xFF);
    p[2] = 0;   /* protocol id high */
    p[3] = 0;   /* protocol id low */
    p[4] = (uint8_t)(len >> 8);
    p[5] = (uint8_t)(len & 0xFF);
    p[6] = uid;
    return 7;
}

/* Feed a buffer through the incremental parser. */
static void feed(meta_modbus_state_t *st, const uint8_t *data, uint16_t len,
                 bool from_client)
{
    assert_int_equal(meta_modbus_process_packet(data, len, from_client, st),
                     DPI_SUCCESS);
}

/* ============================================================================
 * Frame Parsing Tests
 * ============================================================================ */

static void test_modbus_read_holding_registers(void **state)
{
    meta_modbus_state_t st, out;
    uint8_t req[12], resp[29];

    /* Request: fc=03, start=0x0000, qty=10 */
    build_mbap(req, 0x1234, 6, 1);
    req[7] = 0x03;
    req[8] = 0x00; req[9] = 0x00;
    req[10] = 0x00; req[11] = 0x0A;

    state_init(&st);
    feed(&st, req, sizeof(req), true);
    assert_int_equal(st.request_count, 1);
    assert_int_equal(st.response_count, 0);
    assert_int_equal(st.transaction_id, 0x1234);
    assert_int_equal(st.unit_id, 1);
    assert_int_equal(st.function_code, 0x03);
    assert_int_equal(st.start_addr, 0x0000);
    assert_int_equal(st.quantity, 10);
    assert_int_equal(st.is_request, 1);
    assert_int_equal(st.is_exception, 0);

    /* Request-only state must NOT complete extraction: the framework
     * keeps feeding packets until a response frame is seen. */
    meta_modbus_state_t probe;
    assert_int_equal(meta_modbus_extract(NULL, &probe, &st), -DPI_EINVAL);

    /* Response: fc=03, byte_count=20, 20 data bytes.
     * len covers uid(1) + PDU(22) = 23; total frame = 6 + 23 = 29. */
    build_mbap(resp, 0x1234, 23, 1);
    resp[7] = 0x03;
    resp[8] = 20;
    memset(resp + 9, 0xAB, 20);

    feed(&st, resp, sizeof(resp), false);
    assert_int_equal(st.request_count, 1);
    assert_int_equal(st.response_count, 1);
    assert_int_equal(st.is_request, 0);
    assert_int_equal(st.is_exception, 0);
    assert_int_equal(st.function_code, 0x03);

    /* Extract returns the accumulated metadata */
    assert_int_equal(meta_modbus_extract(NULL, &out, &st), DPI_SUCCESS);
    assert_int_equal(out.transaction_id, 0x1234);
    assert_int_equal(out.response_count, 1);
}

static void test_modbus_split_across_packets(void **state)
{
    meta_modbus_state_t st;
    uint8_t frame[12];
    uint16_t frame_len = sizeof(frame);

    build_mbap(frame, 7, 6, 2);
    frame[7] = 0x03;
    frame[8] = 0x10; frame[9] = 0x00;
    frame[10] = 0x00; frame[11] = 0x05;

    state_init(&st);
    feed(&st, frame, 5, true);            /* half MBAP header */
    assert_int_equal(st.request_count, 0);
    feed(&st, frame + 5, frame_len - 5, true); /* rest of the frame */
    assert_int_equal(st.request_count, 1);
    assert_int_equal(st.transaction_id, 7);
    assert_int_equal(st.unit_id, 2);
    assert_int_equal(st.start_addr, 0x1000);
    assert_int_equal(st.quantity, 5);

    /* No response seen yet: extraction keeps waiting */
    {
        meta_modbus_state_t probe;
        assert_int_equal(meta_modbus_extract(NULL, &probe, &st), -DPI_EINVAL);
    }
}

static void test_modbus_write_single_coil(void **state)
{
    meta_modbus_state_t st;
    uint8_t req[12];

    /* fc=05: addr=0x00AC, value=0xFF00 (ON) */
    build_mbap(req, 2, 6, 5);
    req[7] = 0x05;
    req[8] = 0x00; req[9] = 0xAC;
    req[10] = 0xFF; req[11] = 0x00;

    state_init(&st);
    feed(&st, req, sizeof(req), true);
    assert_int_equal(st.function_code, 0x05);
    assert_int_equal(st.start_addr, 0x00AC);
    assert_int_equal(st.quantity, 0xFF00); /* value stored in quantity */
}

static void test_modbus_exception_response(void **state)
{
    meta_modbus_state_t st, out;
    uint8_t resp[9];

    /* Exception: fc=0x83 (0x03|0x80), code=0x02 ILLEGAL_DATA_ADDRESS */
    build_mbap(resp, 9, 3, 1);
    resp[7] = 0x83;
    resp[8] = 0x02;

    state_init(&st);
    feed(&st, resp, sizeof(resp), false);
    assert_int_equal(st.response_count, 1);
    assert_int_equal(st.is_exception, 1);
    assert_int_equal(st.exception_code, 0x02);
    assert_int_equal(st.function_code, 0x03); /* low 7 bits */

    assert_int_equal(meta_modbus_extract(NULL, &out, &st), DPI_SUCCESS);
    assert_int_equal(out.is_exception, 1);
    assert_int_equal(out.exception_code, 0x02);
}

static void test_modbus_reject_bad_protocol_id(void **state)
{
    meta_modbus_state_t st;
    uint8_t junk[12];

    state_init(&st);

    /* MBAP with protocol id != 0 must be dropped, not parsed */
    build_mbap(junk, 1, 6, 1);
    junk[3] = 1;
    junk[7] = 0x03;
    feed(&st, junk, sizeof(junk), true);
    assert_int_equal(st.request_count, 0);
    assert_int_equal(st.response_count, 0);
}

static void test_modbus_extract_without_data_fails(void **state)
{
    meta_modbus_state_t st, out;

    state_init(&st);
    assert_int_equal(meta_modbus_extract(NULL, &out, &st), -DPI_EINVAL);
    assert_int_equal(meta_modbus_extract(NULL, &out, NULL), -DPI_EINVAL);
    assert_int_equal(meta_modbus_extract(NULL, NULL, &st), -DPI_EINVAL);
}

static void test_modbus_to_json(void **state)
{
    meta_modbus_state_t st;
    char json[512];
    int n;

    state_init(&st);
    st.transaction_id = 0x1234;
    st.unit_id = 1;
    st.function_code = 0x03;
    st.start_addr = 0;
    st.quantity = 10;
    st.is_request = 1;
    st.request_count = 1;

    n = meta_modbus_to_json(&st, json, sizeof(json));
    assert_true(n > 0);
    assert_non_null(strstr(json, "\"type\":\"Modbus\""));
    assert_non_null(strstr(json, "\"transaction_id\":4660"));
    assert_non_null(strstr(json, "\"function\":\"READ_HOLDING_REGISTERS\""));
    assert_non_null(strstr(json, "\"quantity\":10"));

    /* Truncated buffer: returns positive (clipped output), no crash */
    assert_true(meta_modbus_to_json(&st, json, 8) > 0);
    assert_int_equal(meta_modbus_to_json(NULL, json, sizeof(json)), -DPI_EINVAL);
}

static void test_modbus_names(void **state)
{
    assert_string_equal(meta_modbus_function_name(0x03), "READ_HOLDING_REGISTERS");
    assert_string_equal(meta_modbus_function_name(0x10), "WRITE_MULTIPLE_REGISTERS");
    assert_string_equal(meta_modbus_function_name(0x63), "UNKNOWN");

    assert_string_equal(meta_modbus_exception_name(0), "NONE");
    assert_string_equal(meta_modbus_exception_name(0x02), "ILLEGAL_DATA_ADDRESS");
    assert_string_equal(meta_modbus_exception_name(0x63), "UNKNOWN");
}

/* ============================================================================
 * Test Entry
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_modbus_read_holding_registers),
        cmocka_unit_test(test_modbus_split_across_packets),
        cmocka_unit_test(test_modbus_write_single_coil),
        cmocka_unit_test(test_modbus_exception_response),
        cmocka_unit_test(test_modbus_reject_bad_protocol_id),
        cmocka_unit_test(test_modbus_extract_without_data_fails),
        cmocka_unit_test(test_modbus_to_json),
        cmocka_unit_test(test_modbus_names),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
