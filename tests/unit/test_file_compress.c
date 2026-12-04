/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_file_compress.c - Rotation compression (gzip) helper
 *
 * Verifies the round-trip (gzip output really inflates back to the input),
 * the atomic tmp+rename behaviour, the async queue's drop/skip accounting
 * and the shutdown drain.
 */

#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <zlib.h>
#include <cmocka.h>

#include "common/file_compress.h"
#include "dpi_errno.h"

/* ============================================================================
 * Helpers
 * ============================================================================ */

static char s_dir[256];
static char s_src[320];
static char s_gz[352];

static void write_text(const char *path, size_t lines)
{
    FILE *fp = fopen(path, "wb");
    size_t i;

    assert_non_null(fp);
    for (i = 0; i < lines; i++) {
        fprintf(fp, "{\"line\":%zu,\"payload\":\"%s\"}\n", i,
                "the quick brown fox jumps over the lazy dog");
    }
    fclose(fp);
}

static size_t file_size(const char *path)
{
    struct stat st;

    if (stat(path, &st) != 0) {
        return 0;
    }
    return (size_t)st.st_size;
}

/** Read a whole (small) file into a malloc'ed buffer */
static char *read_all(const char *path, size_t *len)
{
    FILE *fp = fopen(path, "rb");
    char *buf;
    long size;

    assert_non_null(fp);
    assert_int_equal(fseek(fp, 0, SEEK_END), 0);
    size = ftell(fp);
    assert_true(size >= 0);
    fseek(fp, 0, SEEK_SET);

    buf = malloc((size_t)size + 1);
    assert_non_null(buf);
    assert_int_equal(fread(buf, 1, (size_t)size, fp), (size_t)size);
    fclose(fp);
    buf[size] = '\0';
    *len = (size_t)size;
    return buf;
}

/** Inflate a .gz file into a malloc'ed buffer (proves it is real gzip) */
static char *gunzip_all(const char *path, size_t *len, size_t cap)
{
    gzFile gz = gzopen(path, "rb");
    char *buf = malloc(cap + 1);
    size_t total = 0;

    assert_non_null(gz);
    assert_non_null(buf);
    for (;;) {
        int n = gzread(gz, buf + total, (unsigned int)(cap - total));

        if (n <= 0) {
            break;
        }
        total += (size_t)n;
        if (total >= cap) {
            break;
        }
    }
    gzclose(gz);
    buf[total] = '\0';
    *len = total;
    return buf;
}

/* The queue draining is not completion: the worker pops a job (making the
 * queue idle) and only then compresses it. Wait on the result counters. */
static bool wait_completed(uint64_t expected, int timeout_ms)
{
    struct timespec ts = { 0, 5 * 1000 * 1000 };
    int waited = 0;

    while (waited < timeout_ms) {
        struct file_compress_stats stats;

        file_compress_get_stats(&stats);
        if (stats.compressed + stats.failed >= expected) {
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
    (void)state;

    snprintf(s_dir, sizeof(s_dir), "/tmp/test_file_compress_%ld", (long)getpid());
    snprintf(s_src, sizeof(s_src), "%s/out.jsonl", s_dir);
    snprintf(s_gz, sizeof(s_gz), "%s.gz", s_src);

    if (mkdir(s_dir, 0700) != 0 && errno != EEXIST) {
        fail_msg("cannot create %s", s_dir);
    }

    return 0;
}

static int teardown(void **state)
{
    char cmd[600];

    (void)state;

    file_compress_async_shutdown();
    snprintf(cmd, sizeof(cmd), "rm -rf %s", s_dir);
    if (system(cmd) != 0) {
        /* best effort */
    }

    return 0;
}

/* ============================================================================
 * Synchronous compression
 * ============================================================================ */

static void test_gzip_round_trip(void **state)
{
    char *orig;
    char *inflated;
    size_t orig_len = 0;
    size_t out_len = 0;

    (void)state;

    write_text(s_src, 200);
    orig = read_all(s_src, &orig_len);
    assert_true(orig_len > 1000);

    assert_int_equal(file_compress_gzip(s_src), DPI_SUCCESS);

    /* Source replaced by the .gz, no temp file left behind */
    assert_int_equal(file_size(s_src), 0);
    assert_int_equal(access(s_gz, R_OK), 0);
    {
        char tmp[400];

        snprintf(tmp, sizeof(tmp), "%s.tmp", s_gz);
        assert_int_not_equal(access(tmp, F_OK), 0);
    }

    /* Real gzip: inflates back byte-for-byte, and is actually smaller */
    inflated = gunzip_all(s_gz, &out_len, orig_len + 64);
    assert_int_equal(out_len, orig_len);
    assert_memory_equal(inflated, orig, orig_len);
    assert_true(file_size(s_gz) < orig_len);

    free(inflated);
    free(orig);
}

static void test_gzip_missing_source(void **state)
{
    (void)state;

    assert_int_equal(file_compress_gzip(s_src), -DPI_ENOENT);
    assert_int_equal(file_compress_gzip(NULL), -DPI_EINVAL);
    assert_int_equal(file_compress_gzip(""), -DPI_EINVAL);
}

/* ============================================================================
 * Async compressor
 * ============================================================================ */

static void test_async_compresses_and_reports(void **state)
{
    struct file_compress_stats stats;

    (void)state;

    assert_int_equal(file_compress_async_init(8, 0), DPI_SUCCESS);
    write_text(s_src, 100);

    assert_int_equal(file_compress_async(s_src), DPI_SUCCESS);
    assert_true(wait_completed(1, 5000));

    assert_int_equal(access(s_src, F_OK), -1);  /* source replaced by .gz */
    assert_int_equal(access(s_gz, R_OK), 0);

    file_compress_get_stats(&stats);
    assert_int_equal(stats.compressed, 1);
    assert_int_equal(stats.failed, 0);
    assert_true(stats.bytes_in > 0);
    assert_true(stats.bytes_out > 0);
    assert_true(stats.bytes_out < stats.bytes_in);
}

static void test_async_min_age_skips_young_file(void **state)
{
    struct file_compress_stats stats;

    (void)state;

    /* One hour minimum age: the freshly written file must be refused */
    assert_int_equal(file_compress_async_init(8, 3600), DPI_SUCCESS);
    write_text(s_src, 10);

    assert_int_equal(file_compress_async(s_src), -DPI_EAGAIN);
    file_compress_get_stats(&stats);
    assert_int_equal(stats.skipped_young, 1);
    assert_int_equal(stats.compressed, 0);

    /* The file is untouched, which is the point: a reader may still be
     * reading it */
    assert_true(file_size(s_src) > 0);
    assert_int_not_equal(access(s_gz, F_OK), 0);
}

static void test_async_requires_init(void **state)
{
    (void)state;

    file_compress_async_shutdown();   /* make sure it is not initialised */

    write_text(s_src, 1);
    assert_int_equal(file_compress_async(s_src), -DPI_EAGAIN);
    assert_int_equal(file_compress_async(NULL), -DPI_EINVAL);
    assert_true(file_compress_async_idle());
}

static void test_async_shutdown_drains_queue(void **state)
{
    char second[320];
    struct file_compress_stats stats;

    (void)state;

    snprintf(second, sizeof(second), "%s/second.jsonl", s_dir);

    assert_int_equal(file_compress_async_init(8, 0), DPI_SUCCESS);
    write_text(s_src, 50);
    write_text(second, 50);

    assert_int_equal(file_compress_async(s_src), DPI_SUCCESS);
    assert_int_equal(file_compress_async(second), DPI_SUCCESS);

    /* shutdown() must process what is queued before joining */
    file_compress_async_shutdown();

    assert_int_equal(access(s_gz, R_OK), 0);
    {
        char second_gz[400];

        snprintf(second_gz, sizeof(second_gz), "%s.gz", second);
        assert_int_equal(access(second_gz, R_OK), 0);
    }

    file_compress_get_stats(&stats);
    assert_int_equal(stats.compressed, 0);  /* counters reset by shutdown */
    assert_true(file_compress_async_idle());
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_gzip_round_trip, setup, teardown),
        cmocka_unit_test_setup_teardown(test_gzip_missing_source, setup, teardown),
        cmocka_unit_test_setup_teardown(test_async_compresses_and_reports,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_async_min_age_skips_young_file,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_async_requires_init, setup, teardown),
        cmocka_unit_test_setup_teardown(test_async_shutdown_drains_queue,
                                        setup, teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
