/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_ids_stream.c - Bounded TCP stream reassembly for IDS matching
 *
 * The point of this module is that a content pattern split across TCP
 * segments becomes visible, with a hard memory ceiling. So the tests cover
 * the sequence arithmetic (in order, retransmit, partial overlap, gap hold,
 * gap abandon), the overlap offered to the matcher, window rolling, per
 * direction state, slot recycling and the argument guards.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <cmocka.h>

#include "rules/ids_stream.h"
#include "dpi_errno.h"

/* What the callback saw, in order */
struct captured {
    unsigned runs;
    uint8_t data[8192];
    size_t len;
    size_t offset_of_first;
    unsigned client_runs;
    unsigned server_runs;
};

static int on_emit(void *user, bool from_client, const uint8_t *buf,
                   size_t len, size_t stream_offset, size_t new_len)
{
    struct captured *c = user;

    /* The caller must be able to tell the new bytes from the overlap */
    assert_true(new_len <= len);
    if (from_client) {
        c->client_runs++;
    } else {
        c->server_runs++;
    }
    if (c->runs == 0) {
        c->offset_of_first = stream_offset;
    }
    assert_true(c->len + len <= sizeof(c->data));
    memcpy(c->data + c->len, buf, len);
    c->len += len;
    c->runs++;
    return (int)len;
}

static struct flow_key key_of(uint32_t a, uint16_t b)
{
    struct flow_key key;

    memset(&key, 0, sizeof(key));
    key.src_ip.family = DPI_IP_FAMILY_IPV4;
    key.dst_ip.family = DPI_IP_FAMILY_IPV4;
    key.src_ip.v4 = a;
    key.src_port = b;
    key.protocol = 6;
    return key;
}

static struct ids_stream_table *make_table(uint32_t slots, uint32_t window)
{
    struct ids_stream_config cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.slots = slots;
    cfg.window = window;
    cfg.overlap = 8;
    return ids_stream_create(&cfg);
}

static void test_in_order_and_overlap(void **state)
{
    struct ids_stream_table *t = make_table(16, 512);
    struct flow_key key = key_of(0x01020304u, 1234);
    struct captured cap;
    static const uint8_t s1[] = "GET /index";
    static const uint8_t s2[] = ".html HTTP/1.1\r\n";

    (void)state;

    memset(&cap, 0, sizeof(cap));
    assert_non_null(t);

    /* First segment: no overlap available yet */
    assert_int_equal(ids_stream_feed(t, &key, true, 1000, s1, sizeof(s1) - 1,
                                     on_emit, &cap, NULL, NULL), (int)(sizeof(s1) - 1));
    assert_int_equal(cap.runs, 1);
    assert_int_equal(cap.offset_of_first, 0);

    /* Second segment must be offered with the overlap prepended, so a
     * pattern spanning the boundary is inside one buffer */
    cap.len = 0;
    cap.runs = 0;
    assert_int_equal(ids_stream_feed(t, &key, true, 1000 + sizeof(s1) - 1, s2,
                                     sizeof(s2) - 1, on_emit, &cap, NULL, NULL),
                     (int)(sizeof(s2) - 1));
    assert_int_equal(cap.runs, 1);
    /* 8 bytes of overlap + the new bytes */
    assert_int_equal(cap.len, sizeof(s2) - 1 + 8);
    /* The point of the overlap: the text that straddles the segment
     * boundary is contiguous in one buffer */
    assert_non_null(strstr((const char *)cap.data, "index.html"));
    assert_int_equal(cap.offset_of_first, (sizeof(s1) - 1) - 8);

    ids_stream_destroy(t);
}

static void test_retransmit_and_overlap(void **state)
{
    struct ids_stream_table *t = make_table(16, 512);
    struct flow_key key = key_of(0x01020305u, 1234);
    struct captured cap;
    struct ids_stream_stats st;
    static const uint8_t s1[] = "abcdefghij";
    static const uint8_t dup[] = "abcdefghij";       /* full retransmission */
    static const uint8_t part[] = "ijKLMN";          /* partial overlap */

    (void)state;

    memset(&cap, 0, sizeof(cap));
    assert_int_equal(ids_stream_feed(t, &key, true, 100, s1, 10, on_emit, &cap, NULL, NULL), 10);

    /* A pure retransmission emits nothing */
    cap.len = 0;
    cap.runs = 0;
    assert_int_equal(ids_stream_feed(t, &key, true, 100, dup, 10, on_emit, &cap, NULL, NULL), 0);
    assert_int_equal(cap.runs, 0);

    /* Overlapping data: only the new tail is offered */
    cap.len = 0;
    cap.runs = 0;
    assert_int_equal(ids_stream_feed(t, &key, true, 108, part, 6, on_emit, &cap, NULL, NULL), 4);
    assert_int_equal(cap.data[cap.len - 4], 'K');

    ids_stream_get_stats(t, &st);
    assert_int_equal(st.retransmits, 2);

    ids_stream_destroy(t);
}

static void test_gap_hold_then_skip(void **state)
{
    struct ids_stream_table *t = make_table(16, 512);
    struct flow_key key = key_of(0x01020306u, 1234);
    struct captured cap;
    struct ids_stream_stats st;
    static const uint8_t a[] = "AAAA";
    static const uint8_t c[] = "CCCC";
    static const uint8_t d[] = "DDDD";

    (void)state;

    memset(&cap, 0, sizeof(cap));
    assert_int_equal(ids_stream_feed(t, &key, true, 0, a, 4, on_emit, &cap, NULL, NULL), 4);

    /* Gap (B is missing): the segment is held, nothing is emitted */
    assert_int_equal(ids_stream_feed(t, &key, true, 8, c, 4, on_emit, &cap, NULL, NULL), 0);
    /* A second gap abandons the missing bytes: the held segment is
     * emitted, then this packet is skipped as still-beyond (DDDD starts at
     * 8 as well, so it is the same offset: treated as duplicate). */
    assert_int_equal(ids_stream_feed(t, &key, true, 12, d, 4, on_emit, &cap, NULL, NULL),
                     8);
    /* No bytes are lost on the wire side: the held segment and this one
     * are both delivered (the missing gap is what was skipped) */
    assert_non_null(strstr((const char *)cap.data, "CCCCDDDD"));

    ids_stream_get_stats(t, &st);
    assert_int_equal(st.gaps, 2);
    assert_int_equal(st.gap_skips, 1);
    assert_int_equal(st.ooo_held, 1);

    ids_stream_destroy(t);
}

static void test_per_direction_state(void **state)
{
    struct ids_stream_table *t = make_table(16, 512);
    struct flow_key key = key_of(0x01020307u, 1234);
    struct captured cap;
    static const uint8_t req[] = "REQUEST";
    static const uint8_t resp[] = "RESPONSE";

    (void)state;

    memset(&cap, 0, sizeof(cap));
    /* Client and server bytes have independent sequence spaces */
    assert_int_equal(ids_stream_feed(t, &key, true, 5000, req, 7, on_emit, &cap, NULL, NULL), 7);
    assert_int_equal(ids_stream_feed(t, &key, false, 9000, resp, 8, on_emit, &cap, NULL, NULL), 8);
    /* Each direction has its own window and sequence space */
    assert_int_equal(cap.client_runs, 1);
    assert_int_equal(cap.server_runs, 1);

    ids_stream_destroy(t);
}

static void test_window_rolls(void **state)
{
    struct ids_stream_table *t = make_table(8, 512);
    struct flow_key key = key_of(0x01020308u, 1234);
    struct captured cap;
    struct ids_stream_stats st;
    uint8_t chunk[256];
    uint32_t seq = 0;
    int i;

    (void)state;

    memset(&cap, 0, sizeof(cap));
    memset(chunk, 'x', sizeof(chunk));
    for (i = 0; i < 8; i++) {
        assert_int_equal(ids_stream_feed(t, &key, true, seq, chunk,
                                         sizeof(chunk), on_emit, &cap, NULL, NULL), 256);
        seq += sizeof(chunk);
    }
    ids_stream_get_stats(t, &st);
    assert_true(st.rolls > 0);

    ids_stream_destroy(t);
}

static void test_slot_recycling_is_bounded(void **state)
{
    struct ids_stream_table *t = make_table(4, 512);
    struct captured cap;
    struct ids_stream_stats st;
    uint8_t chunk[64];
    uint32_t i;

    (void)state;

    memset(&cap, 0, sizeof(cap));
    memset(chunk, 'y', sizeof(chunk));
    assert_int_equal(ids_stream_slot_count(t), 4);

    /* Many more flows than slots: every packet must still be handled, and
     * the pool must recycle rather than grow */
    for (i = 0; i < 64; i++) {
        struct flow_key key = key_of(0x0A000000u + i, 1000);

        assert_true(ids_stream_feed(t, &key, true, 0, chunk, sizeof(chunk),
                                    on_emit, &cap, NULL, NULL) > 0);
    }
    ids_stream_get_stats(t, &st);
    assert_true(st.evictions > 0);

    ids_stream_destroy(t);
}

static void test_guards(void **state)
{
    struct ids_stream_table *t = make_table(4, 512);
    struct flow_key key = key_of(1, 2);
    struct captured cap;
    static const uint8_t b[] = "x";

    (void)state;

    memset(&cap, 0, sizeof(cap));
    assert_int_equal(ids_stream_feed(NULL, &key, true, 0, b, 1, on_emit, &cap, NULL, NULL), -DPI_EINVAL);
    assert_int_equal(ids_stream_feed(t, NULL, true, 0, b, 1, on_emit, &cap, NULL, NULL),
                     -DPI_EINVAL);
    assert_int_equal(ids_stream_feed(t, &key, true, 0, NULL, 1, on_emit, &cap, NULL, NULL), -DPI_EINVAL);
    assert_int_equal(ids_stream_feed(t, &key, true, 0, b, 0, on_emit, &cap, NULL, NULL),
                     -DPI_EINVAL);
    assert_int_equal(ids_stream_feed(t, &key, true, 0, b, 1, NULL, &cap,
                                     NULL, NULL), -DPI_EINVAL);
    ids_stream_get_stats(NULL, NULL);
    ids_stream_get_stats(t, NULL);
    ids_stream_destroy(NULL);
    assert_int_equal(ids_stream_slot_count(NULL), 0);

    /* Invalid configuration is refused, not silently clamped */
    {
        struct ids_stream_config cfg;

        memset(&cfg, 0, sizeof(cfg));
        cfg.window = 8;                 /* below the minimum */
        assert_null(ids_stream_create(&cfg));
    }

    ids_stream_destroy(t);
}

/* Per-slot state (app-layer parsers) is keyed to the slot index, so the
 * table must announce both creation and recycling, or the next flow reads
 * the previous flow's half-parsed bytes. */
struct slot_log {
    unsigned calls;
    uint32_t last;
};

static void on_slot(void *user, uint32_t slot)
{
    struct slot_log *log = user;

    log->calls++;
    log->last = slot;
}

static void test_slot_listener(void **state)
{
    struct ids_stream_config cfg;
    struct ids_stream_table *t;
    struct slot_log log = { 0, UINT32_MAX };
    struct captured cap;
    struct flow_key a = key_of(1, 80);
    struct flow_key b = key_of(2, 80);
    struct flow_key c = key_of(3, 80);
    static const uint8_t data[] = "hello";
    uint32_t slot = UINT32_MAX;

    (void)state;

    memset(&cfg, 0, sizeof(cfg));
    cfg.slots = 2;
    cfg.window = 4096;
    memset(&cap, 0, sizeof(cap));
    t = ids_stream_create(&cfg);
    assert_non_null(t);
    ids_stream_set_slot_listener(t, on_slot, &log);

    assert_int_equal(ids_stream_feed(t, &a, true, 1, data, sizeof(data) - 1,
                                     on_emit, &cap, &slot, NULL), 5);
    assert_int_equal(log.calls, 1);
    assert_int_equal(log.last, slot);
    uint32_t slot_a = slot;

    /* Second flow takes the other slot: another announcement */
    assert_int_equal(ids_stream_feed(t, &b, true, 1, data, sizeof(data) - 1,
                                     on_emit, &cap, &slot, NULL), 5);
    assert_int_equal(log.calls, 2);
    uint32_t slot_b = slot;

    /* Third flow recycles the least recently used slot: that index is
     * announced again so its per-slot state can be dropped */
    assert_int_equal(ids_stream_feed(t, &c, true, 1, data, sizeof(data) - 1,
                                     on_emit, &cap, &slot, NULL), 5);
    assert_int_equal(log.calls, 3);
    assert_int_equal(log.last, slot);
    assert_int_equal(slot, slot_a);     /* A's slot was the oldest */
    assert_true(slot != slot_b);        /* ... and it is not B's */

    ids_stream_destroy(t);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_in_order_and_overlap),
        cmocka_unit_test(test_retransmit_and_overlap),
        cmocka_unit_test(test_gap_hold_then_skip),
        cmocka_unit_test(test_per_direction_state),
        cmocka_unit_test(test_window_rolls),
        cmocka_unit_test(test_slot_recycling_is_bounded),
        cmocka_unit_test(test_slot_listener),
        cmocka_unit_test(test_guards),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
