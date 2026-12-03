/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_scan_stage.c - Unit tests for the detection stage registry
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <cmocka.h>

#include "scan/scan.h"
#include "scan/scan_l0.h"
#include "filexfer/file_magic.h"
#include "dpi_errno.h"

/* ============================================================================
 * Fake Stages (record invocation order and inject results/errors)
 * ============================================================================ */

static int g_call_order[8];
static int g_call_count;
static int g_stage_err[8];   /* per-fake-stage injected return code */

static int fake_a(const struct scan_file_ctx *ctx, struct scan_file_result *r)
{
    (void)ctx;
    g_call_order[g_call_count++] = 'a';
    if (g_stage_err[0] != 0) {
        return g_stage_err[0];
    }
    scan_result_add_reason(r, "from_a");
    return DPI_SUCCESS;
}

static int fake_b(const struct scan_file_ctx *ctx, struct scan_file_result *r)
{
    (void)ctx;
    g_call_order[g_call_count++] = 'b';
    if (g_stage_err[1] != 0) {
        return g_stage_err[1];
    }
    scan_result_add_reason(r, "from_b");
    return DPI_SUCCESS;
}

static int fake_c(const struct scan_file_ctx *ctx, struct scan_file_result *r)
{
    (void)ctx;
    g_call_order[g_call_count++] = 'c';
    if (g_stage_err[2] != 0) {
        return g_stage_err[2];
    }
    scan_result_add_reason(r, "from_c");
    return DPI_SUCCESS;
}

/* Registration helper: register the three fakes fresh for each test */
static void setup_fakes(void)
{
    scan_stage_reset();
    memset(g_call_order, 0, sizeof(g_call_order));
    g_call_count = 0;
    memset(g_stage_err, 0, sizeof(g_stage_err));

    assert_int_equal(scan_stage_register("a", fake_a), 1);
    assert_int_equal(scan_stage_register("b", fake_b), 2);
    assert_int_equal(scan_stage_register("c", fake_c), 3);
}

/* ============================================================================
 * Tests
 * ============================================================================ */

static void test_register_invalid_args(void **state)
{
    (void)state;

    scan_stage_reset();
    g_call_count = 0;

    assert_int_equal(scan_stage_register(NULL, fake_a), -DPI_EINVAL);
    assert_int_equal(scan_stage_register("", fake_a), -DPI_EINVAL);
    assert_int_equal(scan_stage_register("a", NULL), -DPI_EINVAL);
    assert_int_equal(scan_stage_count(), 0);
}

static void test_registry_full_rejected(void **state)
{
    int i;

    (void)state;

    scan_stage_reset();

    /* Fill the registry up to SCAN_STAGE_MAX, then one more is denied */
    for (i = 0; i < SCAN_STAGE_MAX; i++) {
        assert_int_equal(scan_stage_register("s", fake_a), i + 1);
    }
    assert_int_equal(scan_stage_register("overflow", fake_a), -DPI_ENOMEM);
    assert_int_equal(scan_stage_count(), SCAN_STAGE_MAX);
}

static void test_run_all_order_and_aggregation(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;

    (void)state;

    setup_fakes();
    memset(&ctx, 0, sizeof(ctx));
    memset(&result, 0, sizeof(result));

    /* Stages run in registration order and append reasons into the
     * shared result */
    assert_int_equal(scan_stage_run_all(&ctx, &result), DPI_SUCCESS);
    assert_int_equal(g_call_count, 3);
    assert_int_equal(g_call_order[0], 'a');
    assert_int_equal(g_call_order[1], 'b');
    assert_int_equal(g_call_order[2], 'c');
    assert_int_equal(result.reason_count, 3);
    assert_string_equal(result.reasons[0], "from_a");
    assert_string_equal(result.reasons[1], "from_b");
    assert_string_equal(result.reasons[2], "from_c");
}

static void test_run_all_short_circuits_on_error(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;

    (void)state;

    setup_fakes();

    /* Middle stage fails: the chain stops, later stages never run and
     * the error propagates to the caller (partial result is intact) */
    g_stage_err[1] = -DPI_EIO;

    memset(&ctx, 0, sizeof(ctx));
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_stage_run_all(&ctx, &result), -DPI_EIO);
    assert_int_equal(g_call_count, 2);
    assert_int_equal(g_call_order[0], 'a');
    assert_int_equal(g_call_order[1], 'b');
    assert_int_equal(result.reason_count, 1);
    assert_string_equal(result.reasons[0], "from_a");
}

static void test_run_all_empty_registry_succeeds(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;

    (void)state;

    /* Isolation from earlier cases: the fake invocation counter is
     * global static state shared by all tests in this binary */
    scan_stage_reset();
    g_call_count = 0;
    memset(&ctx, 0, sizeof(ctx));
    memset(&result, 0, sizeof(result));

    /* No stages: vacuous success (e.g. scan pipeline built but no
     * stage enabled) */
    assert_int_equal(scan_stage_run_all(&ctx, &result), DPI_SUCCESS);
    assert_int_equal(g_call_count, 0);
}

static void test_run_all_invalid_args(void **state)
{
    (void)state;

    assert_int_equal(scan_stage_run_all(NULL, NULL), -DPI_EINVAL);
}

static void test_reset_clears_registry(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;

    (void)state;

    setup_fakes();
    assert_int_equal(scan_stage_count(), 3);

    scan_stage_reset();
    assert_int_equal(scan_stage_count(), 0);

    memset(&ctx, 0, sizeof(ctx));
    memset(&result, 0, sizeof(result));
    assert_int_equal(scan_stage_run_all(&ctx, &result), DPI_SUCCESS);
    assert_int_equal(g_call_count, 0);
}

static void test_l0_compatible_signature(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[512];
    FILE *fp;

    (void)state;

    /* The real L0 stage entry point matches scan_stage_fn: register it
     * and run it through the chain over a PNG file (needs magic init) */
    assert_int_equal(file_magic_init(), DPI_SUCCESS);

    scan_stage_reset();
    assert_int_equal(scan_stage_register("l0", scan_l0_run), 1);

    snprintf(path, sizeof(path), "/tmp/dpi_stage_l0_%d.png", (int)getpid());
    fp = fopen(path, "wb");
    assert_non_null(fp);
    fwrite("\x89PNG\r\n\x1a\n", 1, 8, fp);
    fwrite("ABABABAB", 1, 8, fp);
    fclose(fp);

    memset(&ctx, 0, sizeof(ctx));
    snprintf(ctx.path, sizeof(ctx.path), "%s", path);
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_stage_run_all(&ctx, &result), DPI_SUCCESS);
    assert_string_equal(result.magic_name, "PNG");

    unlink(path);
    file_magic_cleanup();
}

/* ============================================================================
 * Test Group
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_register_invalid_args),
        cmocka_unit_test(test_registry_full_rejected),
        cmocka_unit_test(test_run_all_order_and_aggregation),
        cmocka_unit_test(test_run_all_short_circuits_on_error),
        cmocka_unit_test(test_run_all_empty_registry_succeeds),
        cmocka_unit_test(test_run_all_invalid_args),
        cmocka_unit_test(test_reset_clears_registry),
        cmocka_unit_test(test_l0_compatible_signature),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
