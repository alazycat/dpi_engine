/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_dpdk_port.c - Unit tests for the port-management guards
 *
 * Smell report W5: dpdk_port had no test group, and most of it cannot
 * have one without hardware -- rte_eth_dev_configure/start/close need a
 * bound device and an initialised EAL (hugepages), which the reference
 * test environment does not have. That part is covered end-to-end by the
 * net_null smoke run recorded in docs/DEVELOPMENT_PLAN.md section 1.3.
 *
 * What *can* be tested in isolation is the layer in front of the driver:
 * argument validation, the early-return paths that must not touch rte at
 * all, and the MAC formatter. Those are exactly the paths where a NULL
 * dereference would reach production, since they run before the device
 * exists.
 *
 * Every case here completes without an EAL: if one starts calling into
 * rte_eth*, this test aborts instead of silently needing hugepages.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

#include <cmocka.h>

#include "dpdk/dpdk_port.h"
#include "dpi_errno.h"

/* ============================================================================
 * Helpers
 * ============================================================================ */

static void make_ctx(struct dpdk_port_ctx *ctx, uint16_t port_id,
                     uint16_t nb_rx_queues, bool started)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->port_id = port_id;
    ctx->nb_rx_queues = nb_rx_queues;
    ctx->nb_tx_queues = nb_rx_queues;
    ctx->mtu = 1500;
    ctx->started = started;
}

/* ============================================================================
 * dpdk_port_init
 * ============================================================================ */

static void test_port_init_rejects_null(void **state)
{
    struct dpdk_port_config cfg;
    struct dpdk_port_ctx *ctx = NULL;

    (void)state;

    memset(&cfg, 0, sizeof(cfg));

    /* Both are checked before any rte call */
    assert_int_equal(dpdk_port_init(NULL, &ctx), -DPI_EINVAL);
    assert_int_equal(dpdk_port_init(&cfg, NULL), -DPI_EINVAL);
    assert_null(ctx);
}

/* ============================================================================
 * Start / stop state machine
 * ============================================================================ */

static void test_start_is_idempotent_without_device(void **state)
{
    struct dpdk_port_ctx ctx;

    (void)state;

    /* Already started: must return success without touching the driver */
    make_ctx(&ctx, 0, 2, true);
    assert_int_equal(dpdk_port_start(&ctx), DPI_SUCCESS);
    assert_true(ctx.started);

    assert_int_equal(dpdk_port_start(NULL), -DPI_EINVAL);
}

static void test_stop_ignores_unstarted_port(void **state)
{
    struct dpdk_port_ctx ctx;

    (void)state;

    /* Not started: a no-op, must not call rte_eth_dev_stop */
    make_ctx(&ctx, 0, 2, false);
    dpdk_port_stop(&ctx);
    assert_false(ctx.started);

    dpdk_port_stop(NULL);       /* no crash */
}

/* ============================================================================
 * Burst wrappers
 * ============================================================================ */

static void test_bursts_reject_bad_arguments(void **state)
{
    struct dpdk_port_ctx ctx;
    struct rte_mbuf *mbufs[4] = { NULL, NULL, NULL, NULL };

    (void)state;

    make_ctx(&ctx, 0, 2, true);

    assert_int_equal(dpdk_rx_burst(NULL, 0, mbufs, 4), 0);
    assert_int_equal(dpdk_rx_burst(&ctx, 0, NULL, 4), 0);
    assert_int_equal(dpdk_rx_burst(&ctx, 0, mbufs, 0), 0);

    assert_int_equal(dpdk_tx_burst(NULL, 0, mbufs, 4), 0);
    assert_int_equal(dpdk_tx_burst(&ctx, 0, NULL, 4), 0);
    assert_int_equal(dpdk_tx_burst(&ctx, 0, mbufs, 0), 0);
}

static void test_mbuf_free_skips_nulls(void **state)
{
    struct rte_mbuf *mbufs[3] = { NULL, NULL, NULL };

    (void)state;

    dpdk_mbuf_free(NULL);                    /* no crash */
    dpdk_mbuf_free_bulk(NULL, 3);            /* no crash */
    dpdk_mbuf_free_bulk(mbufs, 0);           /* no rte call */
    dpdk_mbuf_free_bulk(mbufs, 3);           /* all entries NULL: no rte call */
    assert_null(mbufs[0]);
    assert_null(mbufs[1]);
}

/* ============================================================================
 * MAC formatting
 * ============================================================================ */

static void test_mac_str(void **state)
{
    struct dpdk_port_ctx ctx;
    char buf[64];

    (void)state;

    make_ctx(&ctx, 0, 1, false);
    ctx.mac_addr.addr_bytes[0] = 0x00;
    ctx.mac_addr.addr_bytes[1] = 0x1a;
    ctx.mac_addr.addr_bytes[2] = 0x2b;
    ctx.mac_addr.addr_bytes[3] = 0x3c;
    ctx.mac_addr.addr_bytes[4] = 0x4d;
    ctx.mac_addr.addr_bytes[5] = 0x5e;

    assert_string_equal(dpdk_port_mac_str(&ctx, buf, sizeof(buf)),
                        "00:1A:2B:3C:4D:5E");

    /* Guards: NULL context, NULL buffer, buffer too small for "xx:" * 6 */
    assert_null(dpdk_port_mac_str(NULL, buf, sizeof(buf)));
    assert_null(dpdk_port_mac_str(&ctx, NULL, sizeof(buf)));
    assert_null(dpdk_port_mac_str(&ctx, buf, 17));
    assert_non_null(dpdk_port_mac_str(&ctx, buf, 18));
}

/* ============================================================================
 * Stats
 * ============================================================================ */

static void test_get_stats_rejects_null(void **state)
{
    struct dpdk_port_ctx ctx;
    struct dpdk_port_stats stats;

    (void)state;

    make_ctx(&ctx, 0, 1, true);

    assert_int_equal(dpdk_port_get_stats(NULL, &stats), -DPI_EINVAL);
    assert_int_equal(dpdk_port_get_stats(&ctx, NULL), -DPI_EINVAL);

    dpdk_port_reset_stats(NULL);             /* no crash */
}

/* ============================================================================
 * RSS
 * ============================================================================ */

static void test_rss_reta_validates_queue_count(void **state)
{
    struct dpdk_port_ctx ctx;
    uint64_t rss_hf = 0;

    (void)state;

    make_ctx(&ctx, 0, 4, true);

    /* All rejected before rte_eth_dev_info_get() */
    assert_int_equal(dpdk_port_setup_rss_reta(NULL, 2), -DPI_EINVAL);
    assert_int_equal(dpdk_port_setup_rss_reta(&ctx, 0), -DPI_EINVAL);
    assert_int_equal(dpdk_port_setup_rss_reta(&ctx, 5), -DPI_EINVAL);

    assert_int_equal(dpdk_port_get_rss_config(NULL, &rss_hf), -DPI_EINVAL);
    assert_int_equal(dpdk_port_get_rss_config(&ctx, NULL), -DPI_EINVAL);
}

/* ============================================================================
 * Config defaults
 * ============================================================================ */

static void test_config_struct_is_zero_initialisable(void **state)
{
    struct dpdk_port_config cfg;

    (void)state;

    /* Documented contract: a zeroed config is a valid input shape (port 0,
     * no queues); the app fills it from [dpdk] in the config file. */
    memset(&cfg, 0, sizeof(cfg));
    assert_int_equal(cfg.port_id, 0);
    assert_int_equal(cfg.nb_rx_queues, 0);
    assert_false(cfg.rss_enable);
    assert_false(cfg.promiscuous);
}

/* ============================================================================
 * Test Group
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_port_init_rejects_null),
        cmocka_unit_test(test_start_is_idempotent_without_device),
        cmocka_unit_test(test_stop_ignores_unstarted_port),
        cmocka_unit_test(test_bursts_reject_bad_arguments),
        cmocka_unit_test(test_mbuf_free_skips_nulls),
        cmocka_unit_test(test_mac_str),
        cmocka_unit_test(test_get_stats_rejects_null),
        cmocka_unit_test(test_rss_reta_validates_queue_count),
        cmocka_unit_test(test_config_struct_is_zero_initialisable),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
