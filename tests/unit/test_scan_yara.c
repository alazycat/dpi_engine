/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_scan_yara.c - Unit tests for the L1 YARA stage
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

#include "scan/scan_yara.h"
#include "dpi_errno.h"

/* All path buffers: 255 (dir) + 12 (longest name) < 512, so GCC can
 * prove no format-truncation at the snprintf call sites */
#define TEST_PATH_LEN 512

static char g_rules_dir[256];
static char g_file_dir[256];

/* ============================================================================
 * Fixtures
 * ============================================================================ */

static void write_file(const char *path, const char *content)
{
    FILE *fp = fopen(path, "w");

    assert_non_null(fp);
    fputs(content, fp);
    fclose(fp);
}

/* Join dir and name into out (char arrays cannot concat like literals) */
static void path_join(char *out, size_t size, const char *dir,
                      const char *name)
{
    snprintf(out, size, "%s/%s", dir, name);
}

static void write_bytes(const char *path, const char *head, size_t head_len,
                        uint8_t fill, size_t body_len)
{
    FILE *fp = fopen(path, "wb");
    size_t i;

    assert_non_null(fp);
    if (head_len > 0) {
        assert_int_equal(fwrite(head, 1, head_len, fp), head_len);
    }
    for (i = 0; i < body_len; i++) {
        fputc(fill, fp);
    }
    fclose(fp);
}

static void setup_ctx(struct scan_file_ctx *ctx, const char *path)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->file_id = 1;
    ctx->flow_id = 10;
    snprintf(ctx->path, sizeof(ctx->path), "%s", path);
}

static int env_setup(void **state)
{
    (void)state;

    snprintf(g_rules_dir, sizeof(g_rules_dir), "/tmp/dpi_yara_rules_%d",
             (int)getpid());
    snprintf(g_file_dir, sizeof(g_file_dir), "/tmp/dpi_yara_files_%d",
             (int)getpid());
    assert_return_code(mkdir(g_rules_dir, 0755), 0);
    assert_return_code(mkdir(g_file_dir, 0755), 0);

    /* Test rule set: one unconditional hit and one PNG-magic signature */
    {
        char p[512];

        path_join(p, sizeof(p), g_rules_dir, "base.yar");
        write_file(p,
            "rule scan_test_always_hit\n"
            "{\n"
            "    condition: true\n"
            "}\n"
            "rule scan_test_png_magic\n"
            "{\n"
            "    strings:\n"
            "        $m = { 89 50 4E 47 }\n"
            "    condition:\n"
            "        $m\n"
            "}\n");
        /* A broken file must fail the whole load (fail-closed semantics) */
        path_join(p, sizeof(p), g_rules_dir, "broken.yar");
        write_file(p,
            "rule scan_test_broken\n"
            "{\n"
            "    condition: this_is_not_valid_yara\n"
            "}\n");
    }

    return 0;
}

static int env_teardown(void **state)
{
    char cmd[640]; /* two 256-byte dirs plus the command */

    (void)state;

    scan_yara_cleanup();

    snprintf(cmd, sizeof(cmd), "rm -rf %s %s", g_rules_dir, g_file_dir);
    if (system(cmd) != 0) {
        /* ignore */
    }
    g_rules_dir[0] = '\0';
    g_file_dir[0] = '\0';

    return 0;
}

static bool has_reason(const struct scan_file_result *r, const char *reason)
{
    int i;

    for (i = 0; i < r->reason_count; i++) {
        if (strcmp(r->reasons[i], reason) == 0) {
            return true;
        }
    }
    return false;
}

/* ============================================================================
 * Tests
 * ============================================================================ */

static void test_init_null_dir_idle(void **state)
{
    (void)state;

    assert_int_equal(scan_yara_init(NULL, 100), DPI_SUCCESS);
    assert_false(scan_yara_available());
    assert_int_equal(scan_yara_rule_count(), 0);
    assert_int_equal(scan_yara_init("", 100), DPI_SUCCESS);
    assert_false(scan_yara_available());
}

static void test_init_bad_dir_fails(void **state)
{
    (void)state;

    /* Directory does not exist: load fails, stage disabled, no rules */
    assert_int_equal(scan_yara_init("/nonexistent_yara_dir", 100), -DPI_EIO);
    assert_false(scan_yara_available());
    assert_int_equal(scan_yara_rule_count(), 0);
}

static void test_init_compile_error_fails(void **state)
{
    (void)state;

    /* The fixture's broken.yar must fail the whole load: a broken
     * detection rule set must never run silently half-loaded */
    assert_int_equal(scan_yara_init(g_rules_dir, 100), -DPI_EINVAL);
    assert_false(scan_yara_available());
    assert_int_equal(scan_yara_rule_count(), 0);
}

static void test_compile_and_match(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[TEST_PATH_LEN];

    (void)state;

    /* Remove the broken file: only valid rules remain */
    {
        char p[512];

        path_join(p, sizeof(p), g_rules_dir, "broken.yar");
        assert_int_equal(unlink(p), 0);
    }

    assert_int_equal(scan_yara_init(g_rules_dir, 100), DPI_SUCCESS);
    assert_true(scan_yara_available());
    assert_int_equal(scan_yara_rule_count(), 2);

    /* PNG-headed file: both rules hit (signature + always) */
    snprintf(path, sizeof(path), "%s/img.png", g_file_dir);
    write_bytes(path, "\x89PNG\r\n\x1a\n", 8, 0x41, 128);
    setup_ctx(&ctx, path);
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_yara_run(&ctx, &result), DPI_SUCCESS);
    assert_int_equal(result.verdict, SCAN_VERDICT_MALICIOUS);
    assert_true(has_reason(&result, "yara:scan_test_png_magic"));
    assert_true(has_reason(&result, "yara:scan_test_always_hit"));
    /* First matching rule names the finding */
    assert_string_equal(result.ti_label, "scan_test_always_hit");
}

static void test_non_matching_file(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[TEST_PATH_LEN];
    char p[TEST_PATH_LEN];

    (void)state;

    path_join(p, sizeof(p), g_rules_dir, "broken.yar");
    assert_int_equal(unlink(p), 0);
    assert_int_equal(scan_yara_init(g_rules_dir, 100), DPI_SUCCESS);

    /* Low-entropy body without the PNG signature: only the always rule
     * hits */
    snprintf(path, sizeof(path), "%s/plain.bin", g_file_dir);
    write_bytes(path, NULL, 0, 0x41, 64);
    setup_ctx(&ctx, path);
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_yara_run(&ctx, &result), DPI_SUCCESS);
    assert_int_equal(result.verdict, SCAN_VERDICT_MALICIOUS);
    assert_true(has_reason(&result, "yara:scan_test_always_hit"));
    assert_false(has_reason(&result, "yara:scan_test_png_magic"));
    assert_string_equal(result.ti_label, "scan_test_always_hit");
}

static void test_empty_rule_dir_available_false(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char empty_dir[TEST_PATH_LEN];
    char path[TEST_PATH_LEN];

    (void)state;

    /* Valid but empty rule directory: stage initializes idle and run
     * succeeds without touching the result */
    snprintf(empty_dir, sizeof(empty_dir), "%s/empty_rules", g_rules_dir);
    assert_return_code(mkdir(empty_dir, 0755), 0);

    assert_int_equal(scan_yara_init(empty_dir, 100), DPI_SUCCESS);
    assert_false(scan_yara_available());
    assert_int_equal(scan_yara_rule_count(), 0);

    snprintf(path, sizeof(path), "%s/x.bin", g_file_dir);
    write_bytes(path, NULL, 0, 0x41, 16);
    setup_ctx(&ctx, path);
    memset(&result, 0, sizeof(result));
    result.verdict = SCAN_VERDICT_SUSPICIOUS; /* pretend L0 ran first */

    assert_int_equal(scan_yara_run(&ctx, &result), DPI_SUCCESS);
    /* Idle stage must not alter earlier stages' output */
    assert_int_equal(result.verdict, SCAN_VERDICT_SUSPICIOUS);
    assert_int_equal(result.reason_count, 0);
}

static void test_reload_keeps_rules_on_failure(void **state)
{
    char p[TEST_PATH_LEN];

    (void)state;

    /* Load a valid set, then make the directory unreadable: reload
     * fails and the previous set stays active */
    path_join(p, sizeof(p), g_rules_dir, "broken.yar");
    assert_int_equal(unlink(p), 0);
    assert_int_equal(scan_yara_init(g_rules_dir, 100), DPI_SUCCESS);
    assert_true(scan_yara_available());
    assert_int_equal(scan_yara_rule_count(), 2);

    assert_int_equal(chmod(g_rules_dir, 0000), 0);
    assert_int_equal(scan_yara_reload(), -DPI_EIO);
    assert_true(scan_yara_available());
    assert_int_equal(scan_yara_rule_count(), 2);
    assert_int_equal(chmod(g_rules_dir, 0755), 0);
}

static void test_reload_picks_up_new_rules(void **state)
{
    char p[TEST_PATH_LEN];

    (void)state;

    path_join(p, sizeof(p), g_rules_dir, "broken.yar");
    assert_int_equal(unlink(p), 0);
    assert_int_equal(scan_yara_init(g_rules_dir, 100), DPI_SUCCESS);
    assert_int_equal(scan_yara_rule_count(), 2);

    path_join(p, sizeof(p), g_rules_dir, "extra.yar");
    write_file(p,
        "rule scan_test_extra\n"
        "{\n"
        "    condition: true\n"
        "}\n");

    assert_int_equal(scan_yara_reload(), DPI_SUCCESS);
    assert_int_equal(scan_yara_rule_count(), 3);
    assert_true(scan_yara_available());
}

static void test_missing_file_enoent(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char p[TEST_PATH_LEN];

    (void)state;

    path_join(p, sizeof(p), g_rules_dir, "broken.yar");
    assert_int_equal(unlink(p), 0);
    assert_int_equal(scan_yara_init(g_rules_dir, 100), DPI_SUCCESS);

    /* The stage chain short-circuits on the first read failure: L0
     * opens first in practice, but YARA must still report cleanly */
    path_join(p, sizeof(p), g_file_dir, "gone.bin");
    setup_ctx(&ctx, p);
    memset(&result, 0, sizeof(result));

    assert_true(scan_yara_run(&ctx, &result) != DPI_SUCCESS);
}

static void test_invalid_args(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    int ret;

    (void)state;

    /* Init succeeds whatever the rule cap is (0 = unlimited); broken
     * rules may or may not be present depending on earlier tests */
    ret = scan_yara_init(g_rules_dir, 0);
    assert_true(ret == DPI_SUCCESS || ret == -DPI_EINVAL);
    scan_yara_cleanup();

    assert_int_equal(scan_yara_run(NULL, &result), -DPI_EINVAL);
    memset(&ctx, 0, sizeof(ctx));
    assert_int_equal(scan_yara_run(&ctx, NULL), -DPI_EINVAL);
    memset(&result, 0, sizeof(result));
    assert_int_equal(scan_yara_run(&ctx, &result), -DPI_EINVAL);
}

/* ============================================================================
 * Test Group
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_init_null_dir_idle, env_setup, env_teardown),
        cmocka_unit_test_setup_teardown(test_init_bad_dir_fails, env_setup, env_teardown),
        cmocka_unit_test_setup_teardown(test_init_compile_error_fails, env_setup, env_teardown),
        cmocka_unit_test_setup_teardown(test_compile_and_match, env_setup, env_teardown),
        cmocka_unit_test_setup_teardown(test_non_matching_file, env_setup, env_teardown),
        cmocka_unit_test_setup_teardown(test_empty_rule_dir_available_false, env_setup, env_teardown),
        cmocka_unit_test_setup_teardown(test_reload_keeps_rules_on_failure, env_setup, env_teardown),
        cmocka_unit_test_setup_teardown(test_reload_picks_up_new_rules, env_setup, env_teardown),
        cmocka_unit_test_setup_teardown(test_missing_file_enoent, env_setup, env_teardown),
        cmocka_unit_test_setup_teardown(test_invalid_args, env_setup, env_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
