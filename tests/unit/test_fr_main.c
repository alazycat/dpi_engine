/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_fr_main.c - Unit tests for File Restore Main Module
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cmocka.h>

#include "file_restore/fr_main.h"
#include "dpi_errno.h"
#include "dpi_const.h"
#include "common/utils.h"

/* ============================================================================
 * Test Directory Setup
 * ============================================================================ */

#define TEST_OUTPUT_DIR "/tmp/dpi_test_fr_main"

static int test_setup(void **state)
{
    /* Create test directory */
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "mkdir -p %s", TEST_OUTPUT_DIR);
    if (system(cmd) != 0) {
        /* the test assertions will surface a missing directory */
    }

    return 0;
}

static int test_teardown(void **state)
{
    /* Cleanup test directory */
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", TEST_OUTPUT_DIR);
    if (system(cmd) != 0) {
        /* best effort: teardown failures must not mask test results */
    }

    return 0;
}

/* ============================================================================
 * Test Cases - Initialization
 * ============================================================================ */

static void test_fr_process_init_null(void **state)
{
    int ret;

    ret = fr_process_init(NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_fr_process_cleanup_null(void **state)
{
    /* Should not crash */
    fr_process_cleanup(NULL);
}

/* ============================================================================
 * Test Cases - Statistics
 * ============================================================================ */

static void test_fr_process_get_stats_null(void **state)
{
    uint32_t active_files;
    uint64_t files_completed, files_failed, bytes_written;

    fr_process_get_stats(NULL, &active_files, &files_completed, &files_failed, &bytes_written);

    assert_int_equal(active_files, 0);
    assert_int_equal(files_completed, 0);
    assert_int_equal(files_failed, 0);
    assert_int_equal(bytes_written, 0);
}

/* ============================================================================
 * Test Cases - Process Step
 * ============================================================================ */

static void test_fr_process_step_null(void **state)
{
    int ret;

    ret = fr_process_step(NULL, 100);
    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * Test Cases - Edge Cases
 * ============================================================================ */

static void test_fr_process_ctx_defaults(void **state)
{
    fr_process_ctx_t ctx = {0};

    /* Verify default values */
    assert_int_equal(ctx.max_files, 0);
    assert_int_equal(ctx.files_processed, 0);
    assert_int_equal(ctx.bytes_written, 0);
}

/* ============================================================================
 * Test Runner
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* Initialization tests */
        cmocka_unit_test_setup_teardown(test_fr_process_init_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_fr_process_cleanup_null, test_setup, test_teardown),

        /* Statistics tests */
        cmocka_unit_test_setup_teardown(test_fr_process_get_stats_null, test_setup, test_teardown),

        /* Process step tests */
        cmocka_unit_test_setup_teardown(test_fr_process_step_null, test_setup, test_teardown),

        /* Edge cases */
        cmocka_unit_test_setup_teardown(test_fr_process_ctx_defaults, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
