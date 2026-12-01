/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_meta_mqtt.c - Unit tests for MQTT metadata extraction
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <cmocka.h>

#include "metadata/meta_mqtt.h"
#include "dpi_errno.h"

/* ============================================================================
 * Helpers
 * ============================================================================ */

static void state_init(meta_mqtt_state_t *st)
{
    memset(st, 0, sizeof(*st));
}

static void feed(meta_mqtt_state_t *st, const uint8_t *data, uint16_t len)
{
    assert_int_equal(meta_mqtt_process_packet(data, len, true, st),
                     DPI_SUCCESS);
}

static uint16_t put_varint(uint8_t *p, uint32_t v)
{
    uint16_t n = 0;

    do {
        uint8_t b = (uint8_t)(v % 128);

        v /= 128;
        if (v > 0) b |= 0x80;
        p[n++] = b;
    } while (v > 0);
    return n;
}

static uint16_t put_hdr(uint8_t *p, uint8_t type, uint8_t flags,
                        uint32_t remaining)
{
    p[0] = (uint8_t)((type << 4) | flags);
    return (uint16_t)(1 + put_varint(p + 1, remaining));
}

static void put_str16(uint8_t *p, uint16_t *off, const char *s)
{
    uint16_t len = (uint16_t)strlen(s);

    p[(*off)++] = (uint8_t)(len >> 8);
    p[(*off)++] = (uint8_t)(len & 0xFF);
    memcpy(p + *off, s, len);
    *off += len;
}

/* Build a CONNECT frame; returns total frame length. */
static uint16_t build_connect(uint8_t *f, uint8_t conn_flags,
                              const char *cid, const char *user)
{
    uint16_t off = 0, remaining;

    remaining = (uint16_t)(10 + 2 + strlen(cid));
    if (conn_flags & 0x80) {
        remaining = (uint16_t)(remaining + 2 + strlen(user));
    }

    off = put_hdr(f, 1, 0x00, remaining); /* fixed-header flags are 0 for CONNECT */
    put_str16(f, &off, "MQTT");
    f[off++] = 4;               /* protocol level (3.1.1) */
    f[off++] = conn_flags;
    f[off++] = 0;               /* keepalive */
    f[off++] = 60;
    put_str16(f, &off, cid);
    if (conn_flags & 0x80) {
        put_str16(f, &off, user);
    }
    return off;
}

/* ============================================================================
 * CONNECT Tests
 * ============================================================================ */

static void test_mqtt_connect_with_username(void **state)
{
    meta_mqtt_state_t st, out;
    uint8_t f[64];
    uint16_t len;

    len = build_connect(f, 0x82 /* username | clean session */,
                        "sensor-01", "admin");

    state_init(&st);
    feed(&st, f, len);

    assert_int_equal(st.message_type, 1);
    assert_int_equal(st.protocol_version, 4);
    assert_int_equal(st.is_anonymous, 0);
    assert_string_equal(st.client_id, "sensor-01");
    assert_string_equal(st.username, "admin");

    assert_int_equal(meta_mqtt_extract(NULL, &out, &st), DPI_SUCCESS);
    assert_string_equal(out.client_id, "sensor-01");
}

static void test_mqtt_connect_anonymous(void **state)
{
    meta_mqtt_state_t st, out;
    uint8_t f[64];
    uint16_t len;

    len = build_connect(f, 0x02 /* clean session only */, "dev-42", "x");

    state_init(&st);
    feed(&st, f, len);

    assert_int_equal(st.message_type, 1);
    assert_int_equal(st.is_anonymous, 1);
    assert_int_equal(st.username[0], '\0');
    assert_string_equal(st.client_id, "dev-42");

    assert_int_equal(meta_mqtt_extract(NULL, &out, &st), DPI_SUCCESS);
    assert_int_equal(out.is_anonymous, 1);
}

static void test_mqtt_connect_split_across_packets(void **state)
{
    meta_mqtt_state_t st;
    uint8_t f[64];
    uint16_t len;

    len = build_connect(f, 0x82, "sensor-01", "admin");

    state_init(&st);
    feed(&st, f, 7);                /* fixed header + partial CONNECT */
    assert_int_equal(st.message_type, 0);
    feed(&st, f + 7, (uint16_t)(len - 7));
    assert_int_equal(st.message_type, 1);
    assert_string_equal(st.client_id, "sensor-01");
    assert_string_equal(st.username, "admin");
}

/* ============================================================================
 * PUBLISH Tests
 * ============================================================================ */

static void test_mqtt_publish_qos1(void **state)
{
    meta_mqtt_state_t st, out;
    uint8_t f[64];
    uint16_t off;

    /* PUBLISH qos1: flags = type3<<4 | dup0 | qos1<<1 | retain0 = 0x32 */
    off = put_hdr(f, 3, 0x32, (uint32_t)(2 + 12 + 2)); /* topic + packet id */
    put_str16(f, &off, "sensors/temp");
    f[off++] = 0x00;
    f[off++] = 0x01;

    state_init(&st);
    feed(&st, f, off);

    assert_int_equal(st.message_type, 3);
    assert_int_equal(st.qos, 1);
    assert_int_equal(st.publish_count, 1);
    assert_string_equal(st.topic, "sensors/temp");

    assert_int_equal(meta_mqtt_extract(NULL, &out, &st), DPI_SUCCESS);
    assert_string_equal(out.topic, "sensors/temp");
}

static void test_mqtt_publish_qos0(void **state)
{
    meta_mqtt_state_t st;
    uint8_t f[64];
    uint16_t off;

    /* PUBLISH qos0: no packet id */
    off = put_hdr(f, 3, 0x30, (uint32_t)(2 + 4));
    put_str16(f, &off, "temp");

    state_init(&st);
    feed(&st, f, off);

    assert_int_equal(st.qos, 0);
    assert_int_equal(st.publish_count, 1);
    assert_string_equal(st.topic, "temp");
}

/* ============================================================================
 * Other Packet Types / Robustness
 * ============================================================================ */

static void test_mqtt_pingreq(void **state)
{
    meta_mqtt_state_t st, out;
    uint8_t f[] = { 0xC0, 0x00 }; /* PINGREQ, remaining 0 */

    state_init(&st);
    feed(&st, f, sizeof(f));

    assert_int_equal(st.message_type, 12);

    assert_int_equal(meta_mqtt_extract(NULL, &out, &st), DPI_SUCCESS);
    assert_int_equal(out.message_type, 12);
}

static void test_mqtt_oversized_frame_dropped(void **state)
{
    meta_mqtt_state_t st, out;
    uint8_t f[8];
    uint16_t off;

    /* CONNECT declaring remaining length 600 (> 512 buffer capacity).
     * Only the header is fed: the frame must be dropped as a whole. */
    off = put_hdr(f, 1, 0x02, 600);
    assert_int_equal(off, 3); /* type byte + 2-byte varint */

    state_init(&st);
    feed(&st, f, off);

    assert_int_equal(st.message_type, 0);
    assert_int_equal(st.frame_need, 0);
    assert_int_equal(st.pending_len, 0);
    assert_int_equal(meta_mqtt_extract(NULL, &out, &st), -DPI_EINVAL);
}

static void test_mqtt_extract_without_data_fails(void **state)
{
    meta_mqtt_state_t st, out;

    state_init(&st);
    assert_int_equal(meta_mqtt_extract(NULL, &out, &st), -DPI_EINVAL);
    assert_int_equal(meta_mqtt_extract(NULL, &out, NULL), -DPI_EINVAL);
    assert_int_equal(meta_mqtt_extract(NULL, NULL, &st), -DPI_EINVAL);
}

static void test_mqtt_to_json(void **state)
{
    meta_mqtt_state_t st;
    char json[512];
    int n;

    state_init(&st);
    st.message_type = 3;
    st.protocol_version = 4;
    strcpy(st.client_id, "sensor-01");
    strcpy(st.topic, "sensors/temp");
    st.qos = 1;
    st.publish_count = 1;

    n = meta_mqtt_to_json(&st, json, sizeof(json));
    assert_true(n > 0);
    assert_non_null(strstr(json, "\"type\":\"MQTT\""));
    assert_non_null(strstr(json, "\"message\":\"PUBLISH\""));
    assert_non_null(strstr(json, "\"client_id\":\"sensor-01\""));
    assert_non_null(strstr(json, "\"topic\":\"sensors/temp\""));

    assert_int_equal(meta_mqtt_to_json(NULL, json, sizeof(json)), -DPI_EINVAL);
}

static void test_mqtt_packet_type_names(void **state)
{
    assert_string_equal(meta_mqtt_packet_type_name(1), "CONNECT");
    assert_string_equal(meta_mqtt_packet_type_name(3), "PUBLISH");
    assert_string_equal(meta_mqtt_packet_type_name(14), "DISCONNECT");
    assert_string_equal(meta_mqtt_packet_type_name(0), "UNKNOWN");
}

/* ============================================================================
 * Test Entry
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_mqtt_connect_with_username),
        cmocka_unit_test(test_mqtt_connect_anonymous),
        cmocka_unit_test(test_mqtt_connect_split_across_packets),
        cmocka_unit_test(test_mqtt_publish_qos1),
        cmocka_unit_test(test_mqtt_publish_qos0),
        cmocka_unit_test(test_mqtt_pingreq),
        cmocka_unit_test(test_mqtt_oversized_frame_dropped),
        cmocka_unit_test(test_mqtt_extract_without_data_fails),
        cmocka_unit_test(test_mqtt_to_json),
        cmocka_unit_test(test_mqtt_packet_type_names),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
