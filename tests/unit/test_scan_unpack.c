/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_scan_unpack.c - Unit tests for the L2 unpacking stage skeleton
 *
 * Step 1 scope (design §11): temp-area lifecycle, configuration
 * validation, submit injection, release/cleanup safety and the silent
 * no-op stage contract. Extraction behaviour lands with step 2.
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

#include "scan/scan_unpack.h"
#include "dpi_errno.h"

/* ============================================================================
 * Helpers
 * ============================================================================ */

static char s_temp_dir[256];

static void make_config(struct scan_unpack_config *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->temp_dir = s_temp_dir;
    cfg->max_depth = 3;
    cfg->max_entries = 256;
    cfg->max_bytes = 64ull * 1024 * 1024;
    cfg->max_entry_bytes = 16ull * 1024 * 1024;
    cfg->max_ratio = 200;
    cfg->flag_encrypted = true;
    cfg->scan_timeout_ms = 10000;
}

static bool dir_exists(const char *path)
{
    struct stat st;

    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static void remove_tree(void)
{
    char cmd[512];

    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", s_temp_dir);
    if (system(cmd) != 0) {
        /* best effort: the test asserts existence separately */
    }
}

/* ============================================================================
 * Fixtures
 * ============================================================================ */

static int setup(void **state)
{
    (void)state;

    snprintf(s_temp_dir, sizeof(s_temp_dir), "/tmp/test_scan_unpack_%ld",
             (long)getpid());
    remove_tree();

    return 0;
}

static int teardown(void **state)
{
    (void)state;

    scan_unpack_cleanup();
    remove_tree();

    return 0;
}

/* ============================================================================
 * Tests
 * ============================================================================ */

static void test_init_rejects_bad_args(void **state)
{
    struct scan_unpack_config cfg;

    (void)state;

    assert_int_equal(scan_unpack_init(NULL), -DPI_EINVAL);

    make_config(&cfg);
    cfg.temp_dir = NULL;
    assert_int_equal(scan_unpack_init(&cfg), -DPI_EINVAL);

    cfg.temp_dir = "";
    assert_int_equal(scan_unpack_init(&cfg), -DPI_EINVAL);
}

static void test_init_creates_temp_root(void **state)
{
    struct scan_unpack_config cfg;

    (void)state;

    make_config(&cfg);
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);
    assert_true(dir_exists(s_temp_dir));
}

static void test_init_is_idempotent(void **state)
{
    struct scan_unpack_config cfg;

    (void)state;

    make_config(&cfg);
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);
    /* Re-init must not fail on the directory the first call created */
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);
    assert_true(dir_exists(s_temp_dir));
}

static void test_cleanup_removes_empty_root(void **state)
{
    struct scan_unpack_config cfg;

    (void)state;

    make_config(&cfg);
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);

    scan_unpack_cleanup();
    assert_false(dir_exists(s_temp_dir));

    /* Idempotent: a second call after the dir is gone must not crash */
    scan_unpack_cleanup();
}

static void test_cleanup_keeps_non_empty_root(void **state)
{
    struct scan_unpack_config cfg;
    char child[512];
    FILE *fp;

    (void)state;

    make_config(&cfg);
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);

    snprintf(child, sizeof(child), "%s/leftover.bin", s_temp_dir);
    fp = fopen(child, "wb");
    assert_non_null(fp);
    fclose(fp);

    /* A non-empty tree is reported, never silently deleted (design §8) */
    scan_unpack_cleanup();
    assert_true(dir_exists(s_temp_dir));
}

static void test_run_is_silent(void **state)
{
    struct scan_unpack_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;

    (void)state;

    make_config(&cfg);
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);

    assert_int_equal(scan_unpack_run(NULL, &result), -DPI_EINVAL);

    memset(&ctx, 0, sizeof(ctx));
    ctx.file_id = 7;
    snprintf(ctx.path, sizeof(ctx.path), "%s/whatever.zip", s_temp_dir);
    assert_int_equal(scan_unpack_run(&ctx, NULL), -DPI_EINVAL);

    memset(&result, 0, sizeof(result));
    assert_int_equal(scan_unpack_run(&ctx, &result), DPI_SUCCESS);

    /* Step 1 must not produce reasons or change the verdict: the stage
     * is registered as "l2" from step 2 onwards */
    assert_int_equal(result.reason_count, 0);
    assert_int_equal(result.verdict, SCAN_VERDICT_CLEAN);
    assert_int_equal(result.magic_type_id, 0);
}

static void test_run_without_init_is_silent(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;

    (void)state;

    memset(&ctx, 0, sizeof(ctx));
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_unpack_run(&ctx, &result), DPI_SUCCESS);
    assert_int_equal(result.reason_count, 0);
}

static void test_set_submit_accepts_null(void **state)
{
    (void)state;

    /* NULL disables submission; must not crash or require init */
    scan_unpack_set_submit(NULL, NULL);
}

static void test_release_null_safety(void **state)
{
    struct scan_file_ctx ctx;

    (void)state;

    scan_unpack_release(NULL);

    /* Top-level context: no budget pointer, nothing to release */
    memset(&ctx, 0, sizeof(ctx));
    ctx.file_id = 11;
    scan_unpack_release(&ctx);
    scan_unpack_release(&ctx);
}

static void test_stats_snapshot(void **state)
{
    struct scan_unpack_config cfg;
    struct scan_unpack_stats stats;

    (void)state;

    make_config(&cfg);
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);

    scan_unpack_get_stats(NULL);

    memset(&stats, 0xff, sizeof(stats));
    scan_unpack_get_stats(&stats);
    assert_int_equal(stats.archives_identified, 0);
    assert_int_equal(stats.children_queued, 0);
    assert_int_equal(stats.tmp_dirs_removed, 0);
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_init_rejects_bad_args,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_init_creates_temp_root,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_init_is_idempotent,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_cleanup_removes_empty_root,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_cleanup_keeps_non_empty_root,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_run_is_silent, setup, teardown),
        cmocka_unit_test_setup_teardown(test_run_without_init_is_silent,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_set_submit_accepts_null,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_release_null_safety,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_stats_snapshot, setup, teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
