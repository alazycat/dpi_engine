/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_metadata_output.c - Unit tests for metadata JSONL output
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cmocka.h>

#include "metadata/metadata_output.h"
#include "dpi_errno.h"

/* ============================================================================
 * Test Fixtures
 * ============================================================================ */

static char g_test_dir[256];

static int test_setup(void **state)
{
    (void)state;
    return 0;
}

static int test_teardown(void **state)
{
    (void)state;
    return 0;
}

/* Create a fresh temp directory; g_test_dir holds its path */
static int dir_setup(void **state)
{
    (void)state;

    snprintf(g_test_dir, sizeof(g_test_dir), "/tmp/dpi_meta_out_test_%d",
             (int)getpid());
    assert_return_code(mkdir(g_test_dir, 0755), 0);

    return 0;
}

static int dir_teardown(void **state)
{
    char path[512];

    (void)state;

    metadata_output_cleanup();

    /* Best effort: remove files then the directory */
    snprintf(path, sizeof(path), "rm -rf %s", g_test_dir);
    if (system(path) != 0) {
        /* ignore */
    }
    g_test_dir[0] = '\0';

    return 0;
}

/* ============================================================================
 * Tests
 * ============================================================================ */

static void test_init_null_dir_disabled(void **state)
{
    (void)state;

    assert_int_equal(metadata_output_init(NULL, 2), DPI_SUCCESS);
    assert_false(metadata_output_enabled());

    assert_int_equal(metadata_output_init("", 2), DPI_SUCCESS);
    assert_false(metadata_output_enabled());
}

static void test_init_zero_workers(void **state)
{
    (void)state;

    assert_int_equal(metadata_output_init("/tmp", 0), -DPI_EINVAL);
    assert_false(metadata_output_enabled());
}

static void test_init_bad_dir_fails(void **state)
{
    (void)state;

    assert_int_equal(metadata_output_init("/nonexistent_dir_for_dpi_test", 1),
                     -DPI_EINVAL);
    assert_false(metadata_output_enabled());
}

static void test_write_before_init_noop(void **state)
{
    (void)state;

    /* Disabled channels must ignore writes without crashing */
    metadata_output_write(0, "{\"type\":\"DNS\"}");
    metadata_output_flush(0);
    metadata_output_flush_all();
    assert_false(metadata_output_enabled());
}

static void test_write_and_flush(void **state)
{
    char path[512];
    char content[256];
    FILE *fp;
    size_t n;

    (void)state;

    assert_int_equal(metadata_output_init(g_test_dir, 1), DPI_SUCCESS);
    assert_true(metadata_output_enabled());

    metadata_output_write(0, "{\"type\":\"DNS\",\"query_name\":\"a.com\"}");
    metadata_output_flush(0);

    assert_true(metadata_output_get_path(0, path, sizeof(path)));
    fp = fopen(path, "r");
    assert_non_null(fp);
    n = fread(content, 1, sizeof(content) - 1, fp);
    fclose(fp);
    content[n] = '\0';

    assert_string_equal(content, "{\"type\":\"DNS\",\"query_name\":\"a.com\"}\n");
}

static void test_worker_isolation(void **state)
{
    char w0[512], w1[512];
    char content[256];
    FILE *fp;
    size_t n;

    (void)state;

    assert_int_equal(metadata_output_init(g_test_dir, 2), DPI_SUCCESS);

    metadata_output_write(0, "{\"rec\":0}");
    metadata_output_write(1, "{\"rec\":1}");
    metadata_output_flush_all();

    assert_true(metadata_output_get_path(0, w0, sizeof(w0)));
    assert_true(metadata_output_get_path(1, w1, sizeof(w1)));
    assert_string_not_equal(w0, w1);

    fp = fopen(w0, "r");
    assert_non_null(fp);
    n = fread(content, 1, sizeof(content) - 1, fp);
    fclose(fp);
    content[n] = '\0';
    assert_string_equal(content, "{\"rec\":0}\n");

    fp = fopen(w1, "r");
    assert_non_null(fp);
    n = fread(content, 1, sizeof(content) - 1, fp);
    fclose(fp);
    content[n] = '\0';
    assert_string_equal(content, "{\"rec\":1}\n");
}

static void test_invalid_worker_ignored(void **state)
{
    (void)state;

    assert_int_equal(metadata_output_init(g_test_dir, 1), DPI_SUCCESS);

    /* Out-of-range worker ids must be ignored */
    metadata_output_write(1, "{\"rec\":1}");
    metadata_output_write(9999, "{\"rec\":9999}");
    metadata_output_flush(1);
    metadata_output_flush(9999);
    metadata_output_flush_all();

    assert_false(metadata_output_get_path(1, NULL, 0));
}

static void test_cleanup_disables(void **state)
{
    char path[512];

    (void)state;

    assert_int_equal(metadata_output_init(g_test_dir, 1), DPI_SUCCESS);
    assert_true(metadata_output_enabled());
    assert_true(metadata_output_get_path(0, path, sizeof(path)));

    metadata_output_cleanup();

    assert_false(metadata_output_enabled());
    assert_false(metadata_output_get_path(0, path, sizeof(path)));

    /* Writes after cleanup are no-ops */
    metadata_output_write(0, "{\"late\":1}");
    metadata_output_flush_all();
}

static void test_reinit_after_cleanup(void **state)
{
    char path[512];

    (void)state;

    assert_int_equal(metadata_output_init(g_test_dir, 1), DPI_SUCCESS);
    metadata_output_cleanup();

    assert_int_equal(metadata_output_init(g_test_dir, 1), DPI_SUCCESS);
    assert_true(metadata_output_enabled());

    metadata_output_write(0, "{\"after\":1}");
    metadata_output_flush(0);

    assert_true(metadata_output_get_path(0, path, sizeof(path)));
    {
        FILE *fp = fopen(path, "r");
        char content[64];
        size_t n;

        assert_non_null(fp);
        n = fread(content, 1, sizeof(content) - 1, fp);
        fclose(fp);
        content[n] = '\0';
        assert_string_equal(content, "{\"after\":1}\n");
    }
}

static void test_write_null_json_ignored(void **state)
{
    (void)state;

    assert_int_equal(metadata_output_init(g_test_dir, 1), DPI_SUCCESS);

    metadata_output_write(0, NULL);
    metadata_output_flush(0);
}

/* ============================================================================
 * Test Group
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* These run before any directory setup */
        cmocka_unit_test_setup_teardown(test_init_null_dir_disabled, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_init_zero_workers, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_init_bad_dir_fails, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_write_before_init_noop, test_setup, test_teardown),

        /* These use the temp directory */
        cmocka_unit_test_setup_teardown(test_write_and_flush, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_worker_isolation, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_invalid_worker_ignored, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_cleanup_disables, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_reinit_after_cleanup, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_write_null_json_ignored, dir_setup, dir_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
