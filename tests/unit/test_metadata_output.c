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

    assert_int_equal(metadata_output_init(NULL, 2, 0), DPI_SUCCESS);
    assert_false(metadata_output_enabled());

    assert_int_equal(metadata_output_init("", 2, 0), DPI_SUCCESS);
    assert_false(metadata_output_enabled());
}

static void test_init_zero_workers(void **state)
{
    (void)state;

    assert_int_equal(metadata_output_init("/tmp", 0, 0), -DPI_EINVAL);
    assert_false(metadata_output_enabled());
}

static void test_init_bad_dir_fails(void **state)
{
    (void)state;

    assert_int_equal(metadata_output_init("/nonexistent_dir_for_dpi_test", 1, 0),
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

    assert_int_equal(metadata_output_init(g_test_dir, 1, 0), DPI_SUCCESS);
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

    assert_int_equal(metadata_output_init(g_test_dir, 2, 0), DPI_SUCCESS);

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

    assert_int_equal(metadata_output_init(g_test_dir, 1, 0), DPI_SUCCESS);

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

    assert_int_equal(metadata_output_init(g_test_dir, 1, 0), DPI_SUCCESS);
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

    assert_int_equal(metadata_output_init(g_test_dir, 1, 0), DPI_SUCCESS);
    metadata_output_cleanup();

    assert_int_equal(metadata_output_init(g_test_dir, 1, 0), DPI_SUCCESS);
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

    assert_int_equal(metadata_output_init(g_test_dir, 1, 0), DPI_SUCCESS);

    metadata_output_write(0, NULL);
    metadata_output_flush(0);
}

/* Strip cur_suffix from path and append new_suffix (e.g. derive the
 * original ".jsonl" path or the ".r0001.jsonl" path from a ".r0002.jsonl") */
static void build_rotated_path(const char *path, const char *cur_suffix,
                               const char *new_suffix, char *buf, size_t size)
{
    size_t base_len = strlen(path) - strlen(cur_suffix);

    assert_true(base_len + strlen(new_suffix) + 1 <= size);
    memcpy(buf, path, base_len);
    memcpy(buf + base_len, new_suffix, strlen(new_suffix) + 1);
}

static void read_file(const char *path, char *buf, size_t size)
{
    FILE *fp;
    size_t n;

    fp = fopen(path, "r");
    assert_non_null(fp);
    n = fread(buf, 1, size - 1, fp);
    fclose(fp);
    buf[n] = '\0';
}

/* Records are 10 bytes each (9 + newline); threshold 20 rotates on the
 * 3rd record, and again on the 5th */
static void test_rotate_on_size_limit(void **state)
{
    char path[512];
    char rotated[512];
    char content[256];

    (void)state;

    assert_int_equal(metadata_output_init(g_test_dir, 1, 20), DPI_SUCCESS);
    assert_true(metadata_output_get_path(0, path, sizeof(path)));
    assert_null(strstr(path, ".r"));

    /* Fill the first file up to the threshold exactly (2 x 10 bytes) */
    metadata_output_write(0, "{\"rec\":0}");
    metadata_output_write(0, "{\"rec\":1}");

    /* 20 + 10 > 20: rotate before writing */
    metadata_output_write(0, "{\"rec\":2}");
    metadata_output_write(0, "{\"rec\":3}");
    metadata_output_flush(0);

    assert_true(metadata_output_get_path(0, path, sizeof(path)));
    assert_non_null(strstr(path, ".r0001.jsonl"));

    /* 20 + 10 > 20: second rotation */
    metadata_output_write(0, "{\"rec\":4}");
    metadata_output_flush(0);

    assert_true(metadata_output_get_path(0, path, sizeof(path)));
    assert_non_null(strstr(path, ".r0002.jsonl"));

    /* First file keeps its original name and contents */
    build_rotated_path(path, ".r0002.jsonl", ".jsonl", rotated, sizeof(rotated));
    read_file(rotated, content, sizeof(content));
    assert_string_equal(content, "{\"rec\":0}\n{\"rec\":1}\n");

    build_rotated_path(path, ".r0002.jsonl", ".r0001.jsonl", rotated, sizeof(rotated));
    read_file(rotated, content, sizeof(content));
    assert_string_equal(content, "{\"rec\":2}\n{\"rec\":3}\n");

    read_file(path, content, sizeof(content));
    assert_string_equal(content, "{\"rec\":4}\n");
}

static void test_rotate_disabled_zero(void **state)
{
    char path[512];
    char content[512];

    (void)state;

    /* rotate_bytes = 0 must never rotate, regardless of volume */
    assert_int_equal(metadata_output_init(g_test_dir, 1, 0), DPI_SUCCESS);
    assert_true(metadata_output_get_path(0, path, sizeof(path)));

    metadata_output_write(0, "{\"rec\":0}");
    metadata_output_write(0, "{\"rec\":1}");
    metadata_output_write(0, "{\"rec\":2}");
    metadata_output_write(0, "{\"rec\":3}");
    metadata_output_write(0, "{\"rec\":4}");
    metadata_output_flush(0);

    assert_true(metadata_output_get_path(0, path, sizeof(path)));
    assert_null(strstr(path, ".r"));
    read_file(path, content, sizeof(content));
    assert_string_equal(content,
        "{\"rec\":0}\n{\"rec\":1}\n{\"rec\":2}\n{\"rec\":3}\n{\"rec\":4}\n");
}

/* Oversized single record: rotates first, then the record lands whole
 * in the fresh file */
static void test_rotate_oversized_single_record(void **state)
{
    char path[512];
    char content[256];

    (void)state;

    assert_int_equal(metadata_output_init(g_test_dir, 1, 20), DPI_SUCCESS);

    metadata_output_write(0, "{\"rec\":0}");
    metadata_output_write(0,
        "{\"big\":\"0123456789012345678901234567890123456789\"}");
    metadata_output_flush(0);

    assert_true(metadata_output_get_path(0, path, sizeof(path)));
    assert_non_null(strstr(path, ".r0001.jsonl"));

    read_file(path, content, sizeof(content));
    assert_string_equal(content,
        "{\"big\":\"0123456789012345678901234567890123456789\"}\n");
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
        cmocka_unit_test_setup_teardown(test_rotate_on_size_limit, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_rotate_disabled_zero, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_rotate_oversized_single_record, dir_setup, dir_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
