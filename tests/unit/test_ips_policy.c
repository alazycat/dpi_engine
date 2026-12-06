/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_ips_policy.c - Inline verdict policy
 *
 * Two properties decide whether this feature can be trusted:
 *   1. With `[ips] enabled = false` (the default) nothing is ever dropped,
 *      whatever the rules say.
 *   2. A broken egress path must not turn the sensor into a black hole: after
 *      repeated TX failures dropping is suspended, and restored when TX works
 *      again.
 * Everything else is bookkeeping.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

#include <cmocka.h>

#include "ips/ips_policy.h"
#include "ips/ips_reset.h"

static void test_disabled_never_drops(void **state)
{
    struct ips_policy p;

    (void)state;

    ips_policy_init(&p, false, 0);
    assert_int_equal(ips_policy_decide(&p, false), IPS_ACTION_FORWARD);
    assert_int_equal(ips_policy_decide(&p, true), IPS_ACTION_FORWARD);
    assert_int_equal(p.dropped, 0);
    assert_int_equal(p.forwarded, 2);
}

static void test_enabled_drops_on_verdict(void **state)
{
    struct ips_policy p;

    (void)state;

    ips_policy_init(&p, true, 0);
    assert_int_equal(ips_policy_decide(&p, false), IPS_ACTION_FORWARD);
    assert_int_equal(ips_policy_decide(&p, true), IPS_ACTION_DROP);
    assert_int_equal(p.dropped, 1);
    assert_int_equal(p.forwarded, 1);
}

/* Fail-open: repeated TX loss suspends dropping, recovery restores it. */
static void test_fail_open_on_broken_egress(void **state)
{
    struct ips_policy p;
    uint32_t i;

    (void)state;

    ips_policy_init(&p, true, 4);
    for (i = 0; i < 3; i++) {
        ips_policy_tx_result(&p, 1, 0);     /* burst lost one packet */
        assert_false(p.degraded);
        assert_int_equal(ips_policy_decide(&p, true), IPS_ACTION_DROP);
    }
    ips_policy_tx_result(&p, 1, 0);         /* fourth failure: limit reached */
    assert_true(p.degraded);
    assert_int_equal(p.tx_unsent, 4);

    /* Degraded: verdicts no longer drop anything */
    assert_int_equal(ips_policy_decide(&p, true), IPS_ACTION_FORWARD);

    /* One clean burst restores normal behaviour */
    ips_policy_tx_result(&p, 4, 4);
    assert_false(p.degraded);
    assert_int_equal(ips_policy_decide(&p, true), IPS_ACTION_DROP);
}

/* A partial burst counts as a failure; nothing is silently ignored. */
static void test_partial_burst_accounting(void **state)
{
    struct ips_policy p;

    (void)state;

    ips_policy_init(&p, true, 0);
    assert_int_equal(p.tx_fail_limit, IPS_TX_FAIL_LIMIT_DEFAULT);
    ips_policy_tx_result(&p, 10, 7);
    assert_int_equal(p.tx_failures, 1);
    assert_int_equal(p.tx_unsent, 3);
    assert_int_equal(p.tx_fail_streak, 1);

    ips_policy_tx_result(&p, 10, 10);
    assert_int_equal(p.tx_fail_streak, 0);
    assert_int_equal(p.tx_failures, 1);
}

static void test_null_safety(void **state)
{
    (void)state;

    ips_policy_init(NULL, true, 0);
    assert_int_equal(ips_policy_decide(NULL, true), IPS_ACTION_FORWARD);
    ips_policy_tx_result(NULL, 1, 0);
    assert_string_equal(ips_action_name(IPS_ACTION_DROP), "drop");
    assert_string_equal(ips_action_name(IPS_ACTION_FORWARD), "forward");
}

/* The reset packet: header layout and both checksums. A wrong checksum is
 * silent in a capture and fatal on the wire, so it is verified by recomputing
 * over the finished frame. */
/* A reset is only sent when the block itself is active: disabled and
 * fail-open modes must not spray resets either. */
static void test_reset_gate(void **state)
{
    struct ips_policy p;

    (void)state;

    ips_policy_init(&p, false, 0);
    assert_false(ips_policy_send_reset(&p, true));

    ips_policy_init(&p, true, 2);
    assert_false(ips_policy_send_reset(&p, false));   /* not a reject */
    assert_true(ips_policy_send_reset(&p, true));

    ips_policy_tx_result(&p, 1, 0);
    ips_policy_tx_result(&p, 1, 0);                   /* degraded */
    assert_true(p.degraded);
    assert_false(ips_policy_send_reset(&p, true));

    assert_false(ips_policy_send_reset(NULL, true));
}

static void test_reset_frame(void **state)
{
    static const uint8_t src[6] = { 0x02, 0, 0, 0, 0, 0x01 };
    static const uint8_t dst[6] = { 0x02, 0, 0, 0, 0, 0x02 };
    struct ips_reset_params p;
    uint8_t frame[64];
    size_t len;
    uint16_t csum;
    uint8_t pseudo[12];

    (void)state;

    memset(&p, 0, sizeof(p));
    p.eth_src = src;
    p.eth_dst = dst;
    p.src_ip = 0xC0A80102u;             /* 192.168.1.2 (network order bytes) */
    p.dst_ip = 0xC0A80101u;
    p.src_port = 80;
    p.dst_port = 40000;
    p.seq = 0x11223344u;
    p.ack = 0x55667788u;
    p.ack_valid = true;

    len = ips_reset_build_tcp(&p, frame, sizeof(frame));
    assert_int_equal(len, IPS_RESET_L2_LEN + IPS_RESET_L3_LEN + IPS_RESET_L4_LEN);
    assert_int_equal(frame[12], 0x08);          /* EtherType IP */
    assert_int_equal(frame[13], 0x00);
    assert_memory_equal(frame, dst, 6);
    assert_memory_equal(frame + 6, src, 6);

    {
        const uint8_t *ip = frame + 14;
        const uint8_t *tcp = ip + 20;

        assert_int_equal(ip[0], 0x45);
        assert_int_equal(ip[9], 6);
        assert_int_equal((ip[2] << 8) | ip[3], 40);   /* no payload */
        assert_int_equal(ips_reset_checksum(ip, 20), 0);
        assert_int_equal(tcp[12], 0x50);              /* data offset 5 */
        assert_int_equal(tcp[13], 0x14);              /* RST|ACK */
        assert_int_equal((tcp[0] << 8) | tcp[1], 80);
        assert_int_equal((tcp[2] << 8) | tcp[3], 40000);
        assert_int_equal((tcp[4] << 24) | (tcp[5] << 16) | (tcp[6] << 8) |
                             tcp[7], 0x11223344u);
        assert_int_equal((tcp[8] << 24) | (tcp[9] << 16) | (tcp[10] << 8) |
                             tcp[11], 0x55667788u);

        /* Recompute the TCP checksum the way a receiver would */
        memcpy(pseudo, ip + 12, 8);
        pseudo[8] = 0;
        pseudo[9] = 6;
        pseudo[10] = 0;
        pseudo[11] = 20;
        {
            uint32_t sum = 0;
            size_t i;

            for (i = 0; i < 12; i += 2) {
                sum += ((uint32_t)pseudo[i] << 8) | pseudo[i + 1];
            }
            for (i = 0; i < 20; i += 2) {
                sum += ((uint32_t)tcp[i] << 8) | tcp[i + 1];
            }
            while ((sum >> 16) != 0) {
                sum = (sum & 0xFFFFu) + (sum >> 16);
            }
            csum = (uint16_t)~sum;
        }
        assert_int_equal(csum, 0);       /* includes the stored checksum */
    }

    /* RST only when there is no ACK to give */
    p.ack_valid = false;
    len = ips_reset_build_tcp(&p, frame, sizeof(frame));
    assert_int_equal(len, 54);
    assert_int_equal(frame[14 + 20 + 13], 0x04);

    /* VLAN-tagged variant shifts everything by four bytes */
    p.ack_valid = true;
    p.vlan = true;
    p.vlan_tci = 0x0064;
    len = ips_reset_build_tcp(&p, frame, sizeof(frame));
    assert_int_equal(len, 58);
    assert_int_equal(frame[12], 0x81);
    assert_int_equal(frame[13], 0x00);
    assert_int_equal(frame[16], 0x08);           /* inner EtherType */
    assert_int_equal(frame[18 + 20 + 13], 0x14); /* RST|ACK in TCP */
    assert_int_equal(ips_reset_checksum(frame + 18, 20), 0);

    /* Too small a buffer, or missing MACs: refuse rather than truncate */
    assert_int_equal(ips_reset_build_tcp(&p, frame, 40), 0);
    p.eth_dst = NULL;
    assert_int_equal(ips_reset_build_tcp(&p, frame, sizeof(frame)), 0);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_disabled_never_drops),
        cmocka_unit_test(test_enabled_drops_on_verdict),
        cmocka_unit_test(test_fail_open_on_broken_egress),
        cmocka_unit_test(test_partial_burst_accounting),
        cmocka_unit_test(test_null_safety),
        cmocka_unit_test(test_reset_gate),
        cmocka_unit_test(test_reset_frame),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
