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

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_disabled_never_drops),
        cmocka_unit_test(test_enabled_drops_on_verdict),
        cmocka_unit_test(test_fail_open_on_broken_egress),
        cmocka_unit_test(test_partial_burst_accounting),
        cmocka_unit_test(test_null_safety),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
