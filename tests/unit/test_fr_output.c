/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_fr_output.c - Unit tests for file restore JSONL output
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

#include "file_restore/fr_output.h"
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

    snprintf(g_test_dir, sizeof(g_test_dir), "/tmp/dpi_fr_out_test_%d",
             (int)getpid());
    assert_return_code(mkdir(g_test_dir, 0755), 0);

    return 0;
}

static int dir_teardown(void **state)
{
    char cmd[512];

    (void)state;

    fr_output_cleanup();

    /* Best effort: remove files then the directory */
    snprintf(cmd, sizeof(cmd), "rm -rf %s", g_test_dir);
    if (system(cmd) != 0) {
        /* ignore */
    }
    g_test_dir[0] = '\0';

    return 0;
}

/* Read the whole output file into buf (NUL-terminated) */
static void read_output(const char *path, char *buf, size_t size)
{
    FILE *fp;
    size_t n;

    fp = fopen(path, "r");
    assert_non_null(fp);
    n = fread(buf, 1, size - 1, fp);
    fclose(fp);
    buf[n] = '\0';
}

/* ============================================================================
 * Tests
 * ============================================================================ */

static void test_init_null_dir_disabled(void **state)
{
    char path[512];

    (void)state;

    assert_int_equal(fr_output_init(NULL), DPI_SUCCESS);
    assert_false(fr_output_enabled());

    assert_int_equal(fr_output_init(""), DPI_SUCCESS);
    assert_false(fr_output_enabled());
    assert_false(fr_output_get_path(path, sizeof(path)));
}

static void test_init_bad_dir_fails(void **state)
{
    (void)state;

    assert_int_equal(fr_output_init("/nonexistent_dir_for_dpi_test"),
                     -DPI_EINVAL);
    assert_false(fr_output_enabled());
}

static void test_disabled_event_noop(void **state)
{
    const uint8_t md5[16] = {0};
    const uint8_t sha256[32] = {0};

    (void)state;

    /* Disabled channels must ignore events without crashing */
    fr_output_file_event(1, 2, NULL, 0, "/tmp/x.bin", "application/pdf", 100,
                         true, true,
                         FR_OUTPUT_REASON_END, md5, sha256);
    fr_output_flush();
    assert_false(fr_output_enabled());
}

static void test_complete_event_content(void **state)
{
    char path[512];
    char content[1024];
    uint8_t md5[16];
    uint8_t sha256[32];
    int i;

    (void)state;

    /* Digests 0x00..0x0f and 0x20..0x3f for stable hex expectations */
    for (i = 0; i < 16; i++) {
        md5[i] = (uint8_t)i;
    }
    for (i = 0; i < 32; i++) {
        sha256[i] = (uint8_t)(0x20 + i);
    }

    assert_int_equal(fr_output_init(g_test_dir), DPI_SUCCESS);
    assert_true(fr_output_enabled());
    assert_true(fr_output_get_path(path, sizeof(path)));
    assert_non_null(strstr(path, "/file_restore_"));
    assert_non_null(strstr(path, ".jsonl"));

    fr_output_file_event(42, 7, NULL, 0, "/var/dpi/files/doc.pdf", "application/pdf",
                         2048, true, true, FR_OUTPUT_REASON_END, md5, sha256);
    fr_output_flush();

    read_output(path, content, sizeof(content));
    assert_non_null(strstr(content,
        "{\"ts\":\""));
    assert_non_null(strstr(content,
        "\"event\":\"complete\",\"reason\":\"end\""));
    assert_non_null(strstr(content, "\"file_id\":42"));
    assert_non_null(strstr(content, "\"flow_id\":7"));
    assert_non_null(strstr(content, "\"path\":\"/var/dpi/files/doc.pdf\""));
    assert_non_null(strstr(content, "\"content_type\":\"application/pdf\""));
    assert_non_null(strstr(content, "\"size\":2048"));
    assert_non_null(strstr(content, "\"integrity_ok\":true"));
    /* md5 = 000102...0f, sha256 = 2021...3f */
    assert_non_null(strstr(content,
        "\"md5\":\"000102030405060708090a0b0c0d0e0f\""));
    assert_non_null(strstr(content,
        "\"sha256\":\"202122232425262728292a2b2c2d2e2f30313233343536373839"
        "3a3b3c3d3e3f\""));
}

/* Rotation: a rotated file must appear with the zero-padded .rNNNN suffix
 * the file_scan tail's lexical ordering depends on. */
static void test_rotation_creates_sequenced_file(void **state)
{
    char path[700];
    char rotated[600];
    char content[1024];
    struct stat st;
    int i;

    char base[600];
    size_t base_len;

    (void)state;

    assert_int_equal(fr_output_init(g_test_dir), DPI_SUCCESS);
    assert_true(fr_output_get_path(path, sizeof(path)));

    /* Remember the un-rotated base name to predict the rotated path */
    dpi_strlcpy(base, path, sizeof(base));
    base_len = strlen(base);
    assert_true(base_len > 6);
    base[base_len - 6] = '\0';   /* strip ".jsonl" */

    /* Rotate as soon as the next line would exceed 200 bytes */
    fr_output_set_rotation(200, false, 0);

    for (i = 0; i < 4; i++) {
        fr_output_file_event((uint64_t)(100 + i), 7, NULL, 0,
                             "/var/dpi/files/a.bin",
                             "application/octet-stream", 1024, true, true,
                             FR_OUTPUT_REASON_END, NULL, NULL);
    }
    fr_output_flush();

    /* The current file was rotated at least once */
    assert_true(fr_output_get_path(rotated, sizeof(rotated)) > 0);
    assert_non_null(strstr(rotated, ".r"));
    assert_non_null(strstr(rotated, ".jsonl"));

    /* The first rotated file exists and holds the earlier events */
    {
        char first_rotated[900];

        snprintf(first_rotated, sizeof(first_rotated), "%s.r0001.jsonl",
                 base);
        assert_int_equal(stat(first_rotated, &st), 0);
        assert_true(st.st_size > 0);
        read_output(first_rotated, content, sizeof(content));
        /* The first line went to the initial file; rotation starts
         * with the second one */
        assert_non_null(strstr(content, "\"file_id\":101"));
    }


    /* Rotation must not lose or duplicate the current file's content */
    assert_int_equal(fr_output_get_path(rotated, sizeof(rotated)), 1);
    read_output(rotated, content, sizeof(content));
    assert_non_null(strstr(content, "\"file_id\":103"));
}

static void test_failed_events_no_digests(void **state)
{
    char path[512];
    char content[1024];

    (void)state;

    assert_int_equal(fr_output_init(g_test_dir), DPI_SUCCESS);
    assert_true(fr_output_get_path(path, sizeof(path)));

    fr_output_file_event(9, 3, NULL, 0, "/var/dpi/files/partial.bin", "application/zip",
                         512, false, false, FR_OUTPUT_REASON_TIMEOUT,
                         NULL, NULL);
    fr_output_file_event(10, 4, NULL, 0, "",
                         "", 0,
                         false, false, FR_OUTPUT_REASON_FLOW_EXPIRE,
                         NULL, NULL);
    fr_output_flush();

    read_output(path, content, sizeof(content));
    assert_non_null(strstr(content,
        "\"event\":\"failed\",\"reason\":\"timeout\""));
    assert_non_null(strstr(content,
        "\"event\":\"failed\",\"reason\":\"flow_expire\""));
    assert_null(strstr(content, "\"md5\""));
    assert_null(strstr(content, "\"sha256\""));
    /* NULL path renders as empty string */
    assert_non_null(strstr(content, "\"path\":\"\""));
    /* Failed events still carry the declared content type when known */
    assert_non_null(strstr(content,
        "\"content_type\":\"application/zip\""));
    /* NULL content type renders as empty string */
    assert_non_null(strstr(content, "\"content_type\":\"\""));
}

static void test_path_json_escaped(void **state)
{
    char path[512];
    char content[1024];

    (void)state;

    assert_int_equal(fr_output_init(g_test_dir), DPI_SUCCESS);
    assert_true(fr_output_get_path(path, sizeof(path)));

    /* Filename comes from the network: quotes and backslashes must be
     * escaped so the line stays valid JSON */
    fr_output_file_event(1, 1, NULL, 0, "/tmp/we\"ird\\name.bin", "text/plain", 10,
                         true, true, FR_OUTPUT_REASON_END, NULL, NULL);
    fr_output_flush();

    read_output(path, content, sizeof(content));
    assert_non_null(strstr(content, "\"path\":\"/tmp/we\\\"ird\\\\name.bin\""));
}

static void test_content_type_json_escaped(void **state)
{
    char path[512];
    char content[1024];

    (void)state;

    assert_int_equal(fr_output_init(g_test_dir), DPI_SUCCESS);
    assert_true(fr_output_get_path(path, sizeof(path)));

    /* Content type is transport-declared and may carry junk: must be
     * escaped the same way as path */
    fr_output_file_event(2, 2, NULL, 0, "/tmp/a.bin", "text/plain\"; charset=\"x\\y",
                         10, true, true, FR_OUTPUT_REASON_END, NULL, NULL);
    fr_output_flush();

    read_output(path, content, sizeof(content));
    assert_non_null(strstr(content,
        "\"content_type\":\"text/plain\\\"; charset=\\\"x\\\\y\""));
}

static void test_reinit_after_cleanup(void **state)
{
    char path[512];
    char content[256];

    (void)state;

    assert_int_equal(fr_output_init(g_test_dir), DPI_SUCCESS);
    fr_output_cleanup();

    assert_int_equal(fr_output_init(g_test_dir), DPI_SUCCESS);
    assert_true(fr_output_enabled());

    fr_output_file_event(5, 5, NULL, 0, "/tmp/a.txt", "text/plain", 3,
                         true, true, FR_OUTPUT_REASON_END, NULL, NULL);
    fr_output_flush();

    assert_true(fr_output_get_path(path, sizeof(path)));
    read_output(path, content, sizeof(content));
    assert_non_null(strstr(content, "\"file_id\":5"));
    assert_null(strstr(content, "\"md5\""));
}

/* ============================================================================
 * Test Group
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* These run before any directory setup */
        cmocka_unit_test_setup_teardown(test_init_null_dir_disabled, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_init_bad_dir_fails, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_disabled_event_noop, test_setup, test_teardown),

        /* These use the temp directory */
        cmocka_unit_test_setup_teardown(test_complete_event_content, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_rotation_creates_sequenced_file,
                                        dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_failed_events_no_digests, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_path_json_escaped, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_content_type_json_escaped, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_reinit_after_cleanup, dir_setup, dir_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
