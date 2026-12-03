/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_scan_sandbox.c - Unit tests for the L4 sandbox stage
 *
 * No network is required: the interesting local behaviour is the dedupe
 * cache, the queue accounting and the "sandbox is down" path, which is
 * exercised by pointing the stage at 127.0.0.1:1 (connection refused).
 * The submit/poll happy path is covered by the integration script, which
 * runs a fake sandbox.
 */

#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <cmocka.h>

#include "scan/scan_sandbox.h"
#include "dpi_errno.h"

/* ============================================================================
 * Helpers
 * ============================================================================ */

static char s_work_dir[256];
static char s_work_file[320];

static void base_config(struct scan_sandbox_config *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->base_url = "http://127.0.0.1:1";   /* nothing listens here */
    cfg->queue_depth = 8;
    cfg->timeout_ms = 200;
    cfg->verdict_timeout_ms = 1000;
    cfg->poll_ms = 100;
    cfg->retries = 0;
    cfg->cache_entries = 64;
    cfg->cache_ttl_s = 60;
    cfg->upload_files = false;
}

static void make_ctx(struct scan_file_ctx *ctx, uint64_t file_id,
                     const char *sha256)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->file_id = file_id;
    ctx->size = 16;
    snprintf(ctx->path, sizeof(ctx->path), "%s", s_work_file);
    snprintf(ctx->sha256_hex, sizeof(ctx->sha256_hex), "%s", sha256);
}

/* Poll with a deadline so a slow CI box does not turn into a flaky test */
static bool wait_result(struct scan_sandbox_result *out, int timeout_ms)
{
    struct timespec ts = { 0, 5 * 1000 * 1000 };
    int waited = 0;

    while (waited < timeout_ms) {
        if (scan_sandbox_poll(out)) {
            return true;
        }
        nanosleep(&ts, NULL);
        waited += 5;
    }
    return false;
}

/* ============================================================================
 * Fixtures
 * ============================================================================ */

static int setup(void **state)
{
    FILE *fp;

    (void)state;

    snprintf(s_work_dir, sizeof(s_work_dir), "/tmp/test_scan_sandbox_%ld",
             (long)getpid());
    snprintf(s_work_file, sizeof(s_work_file), "%s/sample.bin", s_work_dir);

    if (mkdir(s_work_dir, 0700) != 0 && errno != EEXIST) {
        fail_msg("cannot create %s", s_work_dir);
    }

    fp = fopen(s_work_file, "wb");
    assert_non_null(fp);
    fputs("0123456789abcdef", fp);
    fclose(fp);

    return 0;
}

static int teardown(void **state)
{
    char cmd[600];

    (void)state;

    scan_sandbox_cleanup();
    snprintf(cmd, sizeof(cmd), "rm -rf %s", s_work_dir);
    if (system(cmd) != 0) {
        /* best effort */
    }

    return 0;
}

/* ============================================================================
 * Configuration
 * ============================================================================ */

static void test_unconfigured_is_disabled(void **state)
{
    struct scan_sandbox_config cfg;
    struct scan_sandbox_stats stats;

    (void)state;

    memset(&cfg, 0, sizeof(cfg));
    cfg.base_url = NULL;
    assert_int_equal(scan_sandbox_init(&cfg), DPI_SUCCESS);
    assert_false(scan_sandbox_enabled());

    /* Stage calls must be inert, not crash */
    {
        struct scan_file_ctx ctx;
        struct scan_file_result result;

        make_ctx(&ctx, 1, "aa");
        memset(&result, 0, sizeof(result));
        assert_int_equal(scan_sandbox_run(&ctx, &result), DPI_SUCCESS);
        assert_false(scan_sandbox_poll(NULL));
    }

    scan_sandbox_get_stats(&stats);
    assert_int_equal(stats.submitted, 0);

    /* cleanup of a disabled stage is a no-op and idempotent */
    scan_sandbox_cleanup();
    scan_sandbox_cleanup();
}

static void test_rejects_null_cfg(void **state)
{
    (void)state;

    assert_int_equal(scan_sandbox_init(NULL), DPI_SUCCESS); /* disabled */
    assert_false(scan_sandbox_enabled());
}

/* ============================================================================
 * Dedupe cache and queue accounting
 * ============================================================================ */

static void test_dedupe_suppresses_second_submit(void **state)
{
    struct scan_sandbox_config cfg;
    struct scan_sandbox_stats stats;
    struct scan_file_ctx ctx;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    assert_int_equal(scan_sandbox_init(&cfg), DPI_SUCCESS);
    assert_true(scan_sandbox_enabled());

    memset(&result, 0, sizeof(result));
    make_ctx(&ctx, 7, "0123456789abcdef0123456789abcdef");

    assert_int_equal(scan_sandbox_run(&ctx, &result), DPI_SUCCESS);
    assert_int_equal(scan_sandbox_run(&ctx, &result), DPI_SUCCESS);
    assert_int_equal(scan_sandbox_run(&ctx, &result), DPI_SUCCESS);

    scan_sandbox_get_stats(&stats);
    assert_int_equal(stats.submitted, 1);
    assert_int_equal(stats.cache_hits, 2);
    assert_true(stats.cache_size >= 1);
}

static void test_missing_hash_is_skipped(void **state)
{
    struct scan_sandbox_config cfg;
    struct scan_sandbox_stats stats;
    struct scan_file_ctx ctx;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    assert_int_equal(scan_sandbox_init(&cfg), DPI_SUCCESS);

    memset(&result, 0, sizeof(result));
    make_ctx(&ctx, 9, "");            /* no sha256: cannot dedupe */
    assert_int_equal(scan_sandbox_run(&ctx, &result), DPI_SUCCESS);

    scan_sandbox_get_stats(&stats);
    assert_int_equal(stats.submitted, 0);
    assert_int_equal(stats.skipped_no_hash, 1);
}

static void test_queue_full_drops(void **state)
{
    struct scan_sandbox_config cfg;
    struct scan_sandbox_stats stats;
    struct scan_file_result result;
    char sha[SCAN_SHA256_HEX_LEN];
    int i;

    (void)state;

    base_config(&cfg);
    cfg.queue_depth = 1;
    cfg.timeout_ms = 5000;   /* keep the worker busy on the dead port */
    assert_int_equal(scan_sandbox_init(&cfg), DPI_SUCCESS);

    memset(&result, 0, sizeof(result));
    for (i = 0; i < 20; i++) {
        struct scan_file_ctx ctx;

        snprintf(sha, sizeof(sha), "%064x", i + 1);
        make_ctx(&ctx, (uint64_t)(100 + i), sha);
        assert_int_equal(scan_sandbox_run(&ctx, &result), DPI_SUCCESS);
    }

    scan_sandbox_get_stats(&stats);
    assert_true(stats.submitted + stats.dropped == 20);
    assert_true(stats.submitted <= 1);
}

/* ============================================================================
 * Failure path (dead port)
 * ============================================================================ */

static void test_unreachable_produces_result(void **state)
{
    struct scan_sandbox_config cfg;
    struct scan_sandbox_stats stats;
    struct scan_sandbox_result res;
    struct scan_file_ctx ctx;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    cfg.cache_entries = 16;
    assert_int_equal(scan_sandbox_init(&cfg), DPI_SUCCESS);

    memset(&result, 0, sizeof(result));
    make_ctx(&ctx, 42, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    assert_int_equal(scan_sandbox_run(&ctx, &result), DPI_SUCCESS);

    /* The stage itself must not block or change the verdict (design D8) */
    assert_int_equal(result.verdict, SCAN_VERDICT_CLEAN);
    assert_int_equal(result.reason_count, 0);

    assert_true(wait_result(&res, 5000));
    assert_int_equal(res.kind, SANDBOX_RESULT_UNREACHABLE);
    assert_int_equal(res.file_id, 42);
    assert_string_equal(res.sha256,
                        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");

    scan_sandbox_get_stats(&stats);
    assert_int_equal(stats.unreachable, 1);
}

static void test_cleanup_joins_worker(void **state)
{
    struct scan_sandbox_config cfg;
    struct scan_sandbox_stats stats;
    struct scan_file_ctx ctx;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    cfg.timeout_ms = 3000;   /* worker is stuck in connect while we exit */
    assert_int_equal(scan_sandbox_init(&cfg), DPI_SUCCESS);

    memset(&result, 0, sizeof(result));
    make_ctx(&ctx, 5, "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd");
    assert_int_equal(scan_sandbox_run(&ctx, &result), DPI_SUCCESS);

    /* Must return even with an in-flight job */
    scan_sandbox_cleanup();
    assert_false(scan_sandbox_enabled());
    assert_false(scan_sandbox_poll(NULL));

    scan_sandbox_get_stats(&stats);
    assert_int_equal(stats.submitted, 0); /* reset by cleanup */

    /* Idempotent second cleanup */
    scan_sandbox_cleanup();
}

static void test_run_null_safety(void **state)
{
    struct scan_sandbox_config cfg;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    assert_int_equal(scan_sandbox_init(&cfg), DPI_SUCCESS);

    memset(&result, 0, sizeof(result));
    assert_int_equal(scan_sandbox_run(NULL, &result), -DPI_EINVAL);
    assert_false(scan_sandbox_poll(NULL));
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_unconfigured_is_disabled, setup, teardown),
        cmocka_unit_test_setup_teardown(test_rejects_null_cfg, setup, teardown),
        cmocka_unit_test_setup_teardown(test_dedupe_suppresses_second_submit, setup, teardown),
        cmocka_unit_test_setup_teardown(test_missing_hash_is_skipped, setup, teardown),
        cmocka_unit_test_setup_teardown(test_queue_full_drops, setup, teardown),
        cmocka_unit_test_setup_teardown(test_unreachable_produces_result, setup, teardown),
        cmocka_unit_test_setup_teardown(test_cleanup_joins_worker, setup, teardown),
        cmocka_unit_test_setup_teardown(test_run_null_safety, setup, teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
