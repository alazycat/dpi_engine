/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_dpi_engine.c - Unit tests for DPI engine module
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>

#include "dpi/dpi_engine.h"
#include "include/dpi_errno.h"

/* ============================================================================
 * Test Setup/Teardown
 * ============================================================================ */

static dpi_engine_ctx_t *g_ctx = NULL;

static int test_setup(void **state)
{
    dpi_engine_config_t config = {
        .detection_tick_resolution = 1000,
        .enable_protocol_guess = true,
        .enable_ja3_plus = false,
        .enabled_protocols = NULL,
    };

    int ret = dpi_engine_init(&config, &g_ctx);
    if (ret != DPI_SUCCESS || g_ctx == NULL) {
        return -1;
    }

    *state = g_ctx;
    return 0;
}

static int test_teardown(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;

    if (ctx != NULL) {
        dpi_engine_cleanup(ctx);
    }

    return 0;
}

/* ============================================================================
 * dpi_engine_init Tests
 * ============================================================================ */

static void test_engine_init_normal(void **state)
{
    dpi_engine_config_t config = {
        .detection_tick_resolution = 1000,
        .enable_protocol_guess = true,
        .enable_ja3_plus = false,
        .enabled_protocols = NULL,
    };

    dpi_engine_ctx_t *ctx = NULL;
    int ret = dpi_engine_init(&config, &ctx);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_non_null(ctx);

    dpi_engine_cleanup(ctx);
}

static void test_engine_init_null_config(void **state)
{
    dpi_engine_ctx_t *ctx = NULL;
    int ret = dpi_engine_init(NULL, &ctx);
    /* Should either fail or create with defaults */
    if (ret == DPI_SUCCESS && ctx != NULL) {
        dpi_engine_cleanup(ctx);
    }
}

static void test_engine_init_null_ctx(void **state)
{
    dpi_engine_config_t config = {
        .detection_tick_resolution = 1000,
    };

    int ret = dpi_engine_init(&config, NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * dpi_flow_alloc Tests
 * ============================================================================ */

static void test_flow_alloc_normal(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;

    struct ndpi_flow_struct *flow = dpi_flow_alloc(ctx);
    assert_non_null(flow);

    dpi_flow_free(ctx, flow);
}

static void test_flow_alloc_null_ctx(void **state)
{
    struct ndpi_flow_struct *flow = dpi_flow_alloc(NULL);
    assert_null(flow);
}

/* ============================================================================
 * dpi_flow_reset Tests
 * ============================================================================ */

static void test_flow_reset_normal(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;

    struct ndpi_flow_struct *flow = dpi_flow_alloc(ctx);
    assert_non_null(flow);

    /* Reset should not crash */
    dpi_flow_reset(flow);

    dpi_flow_free(ctx, flow);
}

static void test_flow_reset_null(void **state)
{
    /* Should not crash */
    dpi_flow_reset(NULL);
}

/* ============================================================================
 * dpi_process_packet Tests
 * ============================================================================ */

/* Note: Real packet processing tests require mbuf which needs DPDK setup.
 * These tests verify API contracts without actual packet processing. */

static void test_process_packet_null_params(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;
    dpi_proto_result_t result;
    int ret;

    ret = dpi_process_packet(NULL, NULL, NULL, &result);
    assert_int_equal(ret, -DPI_EINVAL);

    struct ndpi_flow_struct *flow = dpi_flow_alloc(ctx);
    ret = dpi_process_packet(ctx, flow, NULL, &result);
    assert_int_equal(ret, -DPI_EINVAL);

    dpi_flow_free(ctx, flow);
}

/* ============================================================================
 * dpi_get_protocol_name Tests
 * ============================================================================ */

static void test_get_protocol_name_known(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;
    const char *name;

    name = dpi_get_protocol_name(ctx, NDPI_PROTOCOL_HTTP);
    assert_non_null(name);

    name = dpi_get_protocol_name(ctx, NDPI_PROTOCOL_DNS);
    assert_non_null(name);

    name = dpi_get_protocol_name(ctx, NDPI_PROTOCOL_TLS);
    assert_non_null(name);
}

static void test_get_protocol_name_unknown(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;
    const char *name = dpi_get_protocol_name(ctx, 9999);
    assert_non_null(name);
}

/* ============================================================================
 * dpi_get_protocol_category Tests
 * ============================================================================ */

static void test_get_protocol_category_known(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;
    uint8_t cat;

    cat = dpi_get_protocol_category(ctx, NDPI_PROTOCOL_HTTP);
    /* HTTP should have a defined category */
    (void)cat;  /* Suppress unused warning */
}

static void test_get_protocol_category_unknown(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;
    uint8_t cat = dpi_get_protocol_category(ctx, 9999);
    /* Should return a default category */
    (void)cat;  /* Suppress unused warning */
}

/* ============================================================================
 * Engine Statistics Tests
 * ============================================================================ */

static void test_engine_get_stats(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;
    dpi_stats_t stats;
    int ret;

    ret = dpi_get_stats(ctx, &stats);
    assert_int_equal(ret, DPI_SUCCESS);
}

static void test_engine_get_stats_null_params(void **state)
{
    dpi_engine_ctx_t *ctx = (dpi_engine_ctx_t *)*state;
    dpi_stats_t stats;
    int ret;

    ret = dpi_get_stats(NULL, &stats);
    assert_int_equal(ret, -DPI_EINVAL);

    ret = dpi_get_stats(ctx, NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* dpi_engine_init tests */
        cmocka_unit_test(test_engine_init_normal),
        cmocka_unit_test(test_engine_init_null_config),
        cmocka_unit_test(test_engine_init_null_ctx),

        /* dpi_flow_alloc tests */
        cmocka_unit_test_setup_teardown(test_flow_alloc_normal, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_flow_alloc_null_ctx, test_setup, test_teardown),

        /* dpi_flow_reset tests */
        cmocka_unit_test_setup_teardown(test_flow_reset_normal, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_flow_reset_null, test_setup, test_teardown),

        /* dpi_process_packet tests */
        cmocka_unit_test_setup_teardown(test_process_packet_null_params, test_setup, test_teardown),

        /* Protocol info tests */
        cmocka_unit_test_setup_teardown(test_get_protocol_name_known, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_protocol_name_unknown, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_protocol_category_known, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_protocol_category_unknown, test_setup, test_teardown),

        /* Statistics tests */
        cmocka_unit_test_setup_teardown(test_engine_get_stats, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_engine_get_stats_null_params, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}