/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_scan_repute.c - Unit tests for the local hash reputation lists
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

#include "scan/scan_repute.h"
#include "dpi_errno.h"

#define MD5_A  "000102030405060708090a0b0c0d0e0f"
#define SHA_A  "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"

static char g_dir[256];
static char g_black[512];
static char g_white[512];

static int group_setup(void **state)
{
    (void)state;
    snprintf(g_dir, sizeof(g_dir), "/tmp/dpi_scan_repute_test_%d", (int)getpid());
    snprintf(g_black, sizeof(g_black), "%s/black.txt", g_dir);
    snprintf(g_white, sizeof(g_white), "%s/white.txt", g_dir);
    return 0;
}

static int dir_setup(void **state)
{
    (void)state;
    assert_return_code(mkdir(g_dir, 0755), 0);
    return 0;
}

static int dir_teardown(void **state)
{
    char cmd[512];

    (void)state;

    scan_repute_cleanup();

    snprintf(cmd, sizeof(cmd), "rm -rf %s", g_dir);
    if (system(cmd) != 0) {
        /* ignore */
    }
    return 0;
}

static void write_file(const char *path, const char *content)
{
    FILE *fp = fopen(path, "w");

    assert_non_null(fp);
    assert_int_not_equal(fputs(content, fp), EOF);
    fclose(fp);
}

/* ============================================================================
 * Tests
 * ============================================================================ */

static void test_none_when_not_configured(void **state)
{
    (void)state;

    assert_int_equal(scan_repute_init(NULL, NULL, 1000), DPI_SUCCESS);
    assert_int_equal(scan_repute_check(MD5_A, SHA_A, NULL), SCAN_TI_NONE);
}

static void test_blacklist_hits(void **state)
{
    const char *label = NULL;
    struct scan_repute_stats stats;

    (void)state;

    write_file(g_black, "# comment\n"
                        MD5_A " evil.md5\n"
                        SHA_A " evil.sha256\n");
    assert_int_equal(scan_repute_init(g_black, NULL, 1000), DPI_SUCCESS);

    assert_int_equal(scan_repute_check(MD5_A, NULL, &label), SCAN_TI_BLACK);
    assert_string_equal(label, "evil.md5");

    assert_int_equal(scan_repute_check(NULL, SHA_A, &label), SCAN_TI_BLACK);
    assert_string_equal(label, "evil.sha256");

    assert_int_equal(scan_repute_check(MD5_A, SHA_A, NULL), SCAN_TI_BLACK);

    scan_repute_get_stats(&stats);
    assert_int_equal(stats.black_md5, 1);
    assert_int_equal(stats.black_sha256, 1);
    assert_int_equal(stats.white_md5, 0);
    assert_int_equal(stats.white_sha256, 0);
}

static void test_whitelist_hit(void **state)
{
    const char *label = NULL;

    (void)state;

    write_file(g_white, SHA_A " vendor-signed\n");
    assert_int_equal(scan_repute_init(NULL, g_white, 1000), DPI_SUCCESS);

    assert_int_equal(scan_repute_check(NULL, SHA_A, &label), SCAN_TI_WHITE);
    assert_string_equal(label, "vendor-signed");
    assert_int_equal(scan_repute_check(MD5_A, NULL, &label), SCAN_TI_NONE);
}

static void test_black_wins_over_white(void **state)
{
    (void)state;

    write_file(g_black, SHA_A " bad\n");
    write_file(g_white, SHA_A " good\n");
    assert_int_equal(scan_repute_init(g_black, g_white, 1000), DPI_SUCCESS);

    assert_int_equal(scan_repute_check(NULL, SHA_A, NULL), SCAN_TI_BLACK);
}

static void test_hex_case_normalized(void **state)
{
    (void)state;

    write_file(g_black, "000102030405060708090A0B0C0D0E0F upper\n");
    assert_int_equal(scan_repute_init(g_black, NULL, 1000), DPI_SUCCESS);

    assert_int_equal(scan_repute_check(MD5_A, NULL, NULL), SCAN_TI_BLACK);
}

static void test_bad_lines_skipped(void **state)
{
    struct scan_repute_stats stats;

    (void)state;

    write_file(g_black,
               "# header comment\n"
               "\n"
               "tooshort label\n"
               "12345\n"
               MD5_A "\n"                /* no label: skipped */
               MD5_A " good label\n"     /* proper line: loaded */
               );
    assert_int_equal(scan_repute_init(g_black, NULL, 1000), DPI_SUCCESS);

    scan_repute_get_stats(&stats);
    /* Only the line with a proper label loads */
    assert_int_equal(stats.black_md5, 1);
}

static void test_max_entries_truncation(void **state)
{
    FILE *fp;
    int i;
    struct scan_repute_stats stats;

    (void)state;

    fp = fopen(g_black, "w");
    assert_non_null(fp);
    for (i = 0; i < 10; i++) {
        fprintf(fp, "%032x entry%d\n", i, i);
    }
    fclose(fp);

    assert_int_equal(scan_repute_init(g_black, NULL, 5), DPI_SUCCESS);

    scan_repute_get_stats(&stats);
    assert_int_equal(stats.black_md5, 5);

    /* First five entries present, later ones dropped */
    {
        char hex[33];
        snprintf(hex, sizeof(hex), "%032x", 4);
        assert_int_equal(scan_repute_check(hex, NULL, NULL), SCAN_TI_BLACK);
        snprintf(hex, sizeof(hex), "%032x", 5);
        assert_int_equal(scan_repute_check(hex, NULL, NULL), SCAN_TI_NONE);
    }
}

static void test_missing_file_no_fatal(void **state)
{
    (void)state;

    /* Unreadable list disables only the lookup, init still succeeds */
    assert_int_equal(scan_repute_init("/nonexistent_ti_black.txt",
                                      "/nonexistent_ti_white.txt", 1000),
                     DPI_SUCCESS);
    assert_int_equal(scan_repute_check(MD5_A, SHA_A, NULL), SCAN_TI_NONE);
}

static void test_reload_picks_new_content(void **state)
{
    (void)state;

    write_file(g_black, MD5_A " old\n");
    assert_int_equal(scan_repute_init(g_black, NULL, 1000), DPI_SUCCESS);
    assert_int_equal(scan_repute_check(MD5_A, NULL, NULL), SCAN_TI_BLACK);

    write_file(g_black, "11111111111111111111111111111111 new\n");
    assert_int_equal(scan_repute_reload(), DPI_SUCCESS);

    assert_int_equal(scan_repute_check(MD5_A, NULL, NULL), SCAN_TI_NONE);
    assert_int_equal(
        scan_repute_check("11111111111111111111111111111111", NULL, NULL),
        SCAN_TI_BLACK);
}

/* ============================================================================
 * Test Group
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_none_when_not_configured, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_blacklist_hits, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_whitelist_hit, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_black_wins_over_white, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_hex_case_normalized, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_bad_lines_skipped, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_max_entries_truncation, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_missing_file_no_fatal, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_reload_picks_new_content, dir_setup, dir_teardown),
    };

    return cmocka_run_group_tests(tests, group_setup, NULL);
}
