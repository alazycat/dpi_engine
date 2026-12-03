/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_scan_output.c - Unit tests for the scan result JSONL output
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

#include "scan/scan_output.h"
#include "dpi_errno.h"

/* ============================================================================
 * Test Fixtures
 * ============================================================================ */

static char g_test_dir[256];

/* Create a fresh temp directory; g_test_dir holds its path */
static int dir_setup(void **state)
{
    (void)state;

    snprintf(g_test_dir, sizeof(g_test_dir), "/tmp/dpi_scan_out_test_%d",
             (int)getpid());
    assert_return_code(mkdir(g_test_dir, 0755), 0);

    return 0;
}

static int dir_teardown(void **state)
{
    char cmd[512];

    (void)state;

    scan_output_cleanup();

    snprintf(cmd, sizeof(cmd), "rm -rf %s", g_test_dir);
    if (system(cmd) != 0) {
        /* ignore */
    }
    g_test_dir[0] = '\0';

    return 0;
}

/* Glob the directory for the first file matching "scan_result_<prefix>"
 * (the timestamp is not predictable; only one file exists per test) */
static void find_output(char *buf, size_t size, const char *suffix)
{
    char pattern[300];
    FILE *fp;
    char line[512];

    snprintf(pattern, sizeof(pattern),
             "ls %s/scan_result_*%s 2>/dev/null | head -1", g_test_dir,
             suffix);
    fp = popen(pattern, "r");
    assert_non_null(fp);
    assert_non_null(fgets(line, sizeof(line), fp));
    pclose(fp);
    line[strcspn(line, "\n")] = '\0';
    snprintf(buf, size, "%s", line);
}

/* Read a file into buf (NUL-terminated) */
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

/* Count lines in a file */
static long count_lines(const char *path)
{
    FILE *fp;
    char line[512];
    long count = 0;

    fp = fopen(path, "r");
    assert_non_null(fp);
    while (fgets(line, sizeof(line), fp) != NULL) {
        count++;
    }
    fclose(fp);
    return count;
}

/* Whether any file matching scan_result_*<suffix> exists in the dir */
static bool pattern_exists(const char *suffix)
{
    char pattern[512];
    char result[512];
    FILE *fp;
    bool found;

    snprintf(pattern, sizeof(pattern),
             "ls %s/scan_result_*%s 2>/dev/null | head -1", g_test_dir,
             suffix);
    fp = popen(pattern, "r");
    assert_non_null(fp);
    found = fgets(result, sizeof(result), fp) != NULL;
    pclose(fp);
    return found;
}

/* Standard scan event inputs */
static struct scan_file_ctx make_ctx(uint64_t file_id, const char *path)
{
    struct scan_file_ctx ctx;

    memset(&ctx, 0, sizeof(ctx));
    ctx.file_id = file_id;
    ctx.flow_id = file_id * 10;
    snprintf(ctx.path, sizeof(ctx.path), "%s", path);
    snprintf(ctx.declared_type, sizeof(ctx.declared_type),
             "application/zip");
    snprintf(ctx.md5_hex, sizeof(ctx.md5_hex),
             "d41d8cd98f00b204e9800998ecf8427e");
    snprintf(ctx.sha256_hex, sizeof(ctx.sha256_hex),
             "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b785"
             "2b855");
    ctx.size = 1024;

    return ctx;
}

static struct scan_file_result make_result(scan_verdict_t verdict)
{
    struct scan_file_result result;

    memset(&result, 0, sizeof(result));
    result.verdict = verdict;
    result.entropy = 7.82;
    result.scan_us = 1830;
    snprintf(result.magic_name, sizeof(result.magic_name), "ZIP archive");

    return result;
}

/* ============================================================================
 * Tests
 * ============================================================================ */

static void test_init_null_dir_disabled(void **state)
{
    char path[512];

    (void)state;

    assert_int_equal(scan_output_init(NULL, 0), DPI_SUCCESS);
    assert_false(scan_output_enabled());

    assert_int_equal(scan_output_init("", 0), DPI_SUCCESS);
    assert_false(scan_output_enabled());
    assert_false(scan_output_get_path(path, sizeof(path)));
}

static void test_init_bad_dir_fails(void **state)
{
    (void)state;

    assert_int_equal(scan_output_init("/nonexistent_dir_for_dpi_test", 0),
                     -DPI_EINVAL);
    assert_false(scan_output_enabled());
}

static void test_disabled_events_noop(void **state)
{
    struct scan_file_ctx ctx = make_ctx(1, "/tmp/x.bin");
    struct scan_file_result result = make_result(SCAN_VERDICT_CLEAN);

    (void)state;

    /* Disabled channels must ignore events without crashing */
    scan_output_scan_event(&ctx, &result);
    scan_output_error_event(2, "enoent", 10);
    scan_output_timeout_event(3, "budget_exceeded", NULL);
    scan_output_flush();
    assert_false(scan_output_enabled());
}

static void test_scan_event_full(void **state)
{
    char path[512];
    char content[2048];
    struct scan_file_ctx ctx;
    struct scan_file_result result;

    (void)state;

    assert_int_equal(scan_output_init(g_test_dir, 0), DPI_SUCCESS);
    assert_true(scan_output_enabled());
    assert_true(scan_output_get_path(path, sizeof(path)));
    assert_non_null(strstr(path, "/scan_result_"));
    assert_non_null(strstr(path, ".jsonl"));

    ctx = make_ctx(42, "/var/dpi/files/doc.zip");
    result = make_result(SCAN_VERDICT_CLEAN);
    scan_result_add_reason(&result, "type_mismatch");
    scan_output_scan_event(&ctx, &result);
    scan_output_flush();

    read_file(path, content, sizeof(content));
    assert_non_null(strstr(content, "\"event\":\"scan\""));
    assert_non_null(strstr(content, "\"file_id\":42"));
    assert_non_null(strstr(content, "\"flow_id\":420"));
    assert_non_null(strstr(content, "\"path\":\"/var/dpi/files/doc.zip\""));
    assert_non_null(strstr(content, "\"size\":1024"));
    assert_non_null(strstr(content,
        "\"md5\":\"d41d8cd98f00b204e9800998ecf8427e\""));
    assert_non_null(strstr(content,
        "\"sha256\":\"e3b0c44298fc1c149afbf4c8996fb924"
        "27ae41e4649b934ca495991b7852b855\""));
    assert_non_null(strstr(content,
        "\"declared_type\":\"application/zip\""));
    assert_non_null(strstr(content, "\"magic_type\":\"ZIP archive\""));
    assert_non_null(strstr(content, "\"entropy\":7.82"));
    assert_non_null(strstr(content, "\"verdict\":\"clean\""));
    assert_non_null(strstr(content, "\"reasons\":[\"type_mismatch\"]"));
    assert_non_null(strstr(content, "\"scanner\":\"l0\""));
    assert_non_null(strstr(content, "\"scan_us\":1830"));
    /* No TI label on non-malicious verdicts */
    assert_null(strstr(content, "ti_label"));
}

static void test_scan_event_escapes(void **state)
{
    char path[512];
    char content[2048];
    struct scan_file_ctx ctx;
    struct scan_file_result result;

    (void)state;

    assert_int_equal(scan_output_init(g_test_dir, 0), DPI_SUCCESS);

    /* Network-originated filename: quotes and backslashes must be
     * escaped so the line stays valid JSON */
    ctx = make_ctx(1, "/tmp/we\"ird\\name.bin");
    snprintf(ctx.declared_type, sizeof(ctx.declared_type),
             "text/plain\"; charset=\"x\\y");
    result = make_result(SCAN_VERDICT_SUSPICIOUS);
    scan_output_scan_event(&ctx, &result);
    scan_output_flush();

    assert_true(scan_output_get_path(path, sizeof(path)));
    read_file(path, content, sizeof(content));
    assert_non_null(strstr(content,
        "\"path\":\"/tmp/we\\\"ird\\\\name.bin\""));
    assert_non_null(strstr(content,
        "\"declared_type\":\"text/plain\\\"; charset=\\\"x\\\\y\""));
}


static void test_scan_event_archive_child_fields(void **state)
{
    char path[512];
    char content[2048];
    struct scan_file_ctx ctx;
    struct scan_file_result result;

    (void)state;

    assert_int_equal(scan_output_init(g_test_dir, 0), DPI_SUCCESS);
    assert_true(scan_output_get_path(path, sizeof(path)));

    /* L2 child (design §4.5): tree coordinates are appended after size */
    ctx = make_ctx(42, "/var/dpi/files/l2_unpack/42/e00003_payload.exe");
    ctx.depth = 2;
    ctx.sub_id = 3;
    ctx.parent_file_id = 42;
    snprintf(ctx.parent_entry, sizeof(ctx.parent_entry), "e00003_payload.exe");
    result = make_result(SCAN_VERDICT_CLEAN);
    scan_output_scan_event(&ctx, &result);
    scan_output_flush();

    read_file(path, content, sizeof(content));
    assert_non_null(strstr(content, "\"sub_id\":3"));
    assert_non_null(strstr(content, "\"depth\":2"));
    assert_non_null(strstr(content, "\"parent_file_id\":42"));
    assert_non_null(strstr(content,
        "\"parent_entry\":\"e00003_payload.exe\""));
}

static void test_scan_event_top_level_has_no_child_fields(void **state)
{
    char path[512];
    char content[2048];
    struct scan_file_ctx ctx;
    struct scan_file_result result;

    (void)state;

    assert_int_equal(scan_output_init(g_test_dir, 0), DPI_SUCCESS);
    assert_true(scan_output_get_path(path, sizeof(path)));

    /* Top-level events stay byte-for-byte compatible: sub_id == 0 (root)
     * must not emit any of the archive fields */
    ctx = make_ctx(7, "/var/dpi/files/top.bin");
    result = make_result(SCAN_VERDICT_CLEAN);
    scan_output_scan_event(&ctx, &result);
    scan_output_flush();

    read_file(path, content, sizeof(content));
    assert_null(strstr(content, "\"sub_id\""));
    assert_null(strstr(content, "\"depth\""));
    assert_null(strstr(content, "\"parent_entry\""));
}

static void test_scan_event_minimal(void **state)
{
    char path[512];
    char content[1024];
    struct scan_file_ctx ctx;
    struct scan_file_result result;

    (void)state;

    assert_int_equal(scan_output_init(g_test_dir, 0), DPI_SUCCESS);

    /* Empty optional fields are omitted; zero reasons -> empty array */
    ctx = make_ctx(7, "/tmp/a.bin");
    ctx.md5_hex[0] = '\0';
    ctx.sha256_hex[0] = '\0';
    ctx.declared_type[0] = '\0';
    result = make_result(SCAN_VERDICT_SUSPICIOUS);
    result.magic_name[0] = '\0';
    scan_output_scan_event(&ctx, &result);
    scan_output_flush();

    assert_true(scan_output_get_path(path, sizeof(path)));
    read_file(path, content, sizeof(content));
    assert_null(strstr(content, "\"md5\""));
    assert_null(strstr(content, "\"sha256\""));
    assert_null(strstr(content, "\"declared_type\""));
    assert_null(strstr(content, "\"magic_type\""));
    assert_non_null(strstr(content, "\"reasons\":[]"));
    assert_non_null(strstr(content, "\"verdict\":\"suspicious\""));
}

static void test_scan_event_malicious_ti_label(void **state)
{
    char path[512];
    char content[1024];
    struct scan_file_ctx ctx;
    struct scan_file_result result;

    (void)state;

    assert_int_equal(scan_output_init(g_test_dir, 0), DPI_SUCCESS);

    ctx = make_ctx(9, "/tmp/bad.exe");
    result = make_result(SCAN_VERDICT_MALICIOUS);
    snprintf(result.ti_label, sizeof(result.ti_label), "ransom_2026");
    scan_output_scan_event(&ctx, &result);
    scan_output_flush();

    assert_true(scan_output_get_path(path, sizeof(path)));
    read_file(path, content, sizeof(content));
    assert_non_null(strstr(content, "\"verdict\":\"malicious\""));
    assert_non_null(strstr(content, "\"ti_label\":\"ransom_2026\""));
}

static void test_scan_error_and_timeout_events(void **state)
{
    char path[512];
    char content[1024];

    (void)state;

    assert_int_equal(scan_output_init(g_test_dir, 0), DPI_SUCCESS);

    scan_output_error_event(43, "enoent", 95);
    scan_output_timeout_event(44, "budget_exceeded", NULL);
    scan_output_flush();

    assert_true(scan_output_get_path(path, sizeof(path)));
    read_file(path, content, sizeof(content));
    assert_non_null(strstr(content,
        "\"event\":\"scan_error\",\"file_id\":43,"
        "\"reason\":\"enoent\",\"scan_us\":95"));
    assert_non_null(strstr(content,
        "\"event\":\"scan_timeout\",\"file_id\":44,"
        "\"reason\":\"budget_exceeded\""));
}

static void test_size_rotation(void **state)
{
    char path[512];
    char rot_path[512];
    char content[512];
    long i;
    struct stat st;

    (void)state;

    /* 1 MB rotation: write scan_error lines (~100 B each) until the
     * threshold is crossed several times */
    assert_int_equal(scan_output_init(g_test_dir, 1), DPI_SUCCESS);

    for (i = 0; i < 14000; i++) {
        scan_output_error_event((uint64_t)i, "enoent", 1);
    }
    scan_output_flush();

    /* Sequence 0 file keeps its plain name and holds the early lines */
    find_output(path, sizeof(path), ".jsonl");
    assert_int_equal(stat(path, &st), 0);
    assert_true(S_ISREG(st.st_mode));
    assert_true(st.st_size <= 1024 * 1024);

    /* Sequence 1 file uses the .r1.jsonl suffix and holds later lines */
    find_output(rot_path, sizeof(rot_path), ".r1.jsonl");
    assert_non_null(strstr(rot_path, ".r1.jsonl"));
    assert_true(count_lines(path) > 0);
    assert_true(count_lines(rot_path) > 0);

    read_file(rot_path, content, sizeof(content));
    assert_non_null(strstr(content, "\"event\":\"scan_error\""));

    /* ~10.5k events fit into 1 MB: the first line of the rotated file
     * must carry an id well past 10000 */
    {
        const char *id = strstr(content, "\"file_id\":");
        long first_id;

        assert_non_null(id);
        first_id = atol(id + strlen("\"file_id\":"));
        assert_true(first_id >= 10000);
    }
}

static void test_reinit_after_cleanup(void **state)
{
    char path[512];
    char content[512];

    (void)state;

    assert_int_equal(scan_output_init(g_test_dir, 0), DPI_SUCCESS);
    scan_output_error_event(1, "io", 5);
    scan_output_cleanup();
    assert_false(scan_output_enabled());

    assert_int_equal(scan_output_init(g_test_dir, 0), DPI_SUCCESS);
    assert_true(scan_output_enabled());

    scan_output_error_event(2, "io", 6);
    scan_output_flush();

    assert_true(scan_output_get_path(path, sizeof(path)));
    read_file(path, content, sizeof(content));
    assert_non_null(strstr(content, "\"file_id\":2"));
    assert_null(strstr(content, "\"file_id\":1"));
}

static void test_get_path_invalid_args(void **state)
{
    char path[512];

    (void)state;

    assert_int_equal(scan_output_init(g_test_dir, 0), DPI_SUCCESS);
    assert_true(scan_output_enabled());

    /* Invalid buffers are rejected even when enabled */
    assert_false(scan_output_get_path(NULL, sizeof(path)));
    assert_false(scan_output_get_path(path, 0));

    assert_true(scan_output_get_path(path, sizeof(path)));
}

static void test_scan_event_null_args_noop(void **state)
{
    struct scan_file_ctx ctx = make_ctx(1, "/tmp/x.bin");
    struct scan_file_result result = make_result(SCAN_VERDICT_CLEAN);

    (void)state;

    /* Either argument NULL: no crash, no partial output */
    assert_int_equal(scan_output_init(g_test_dir, 0), DPI_SUCCESS);
    scan_output_scan_event(NULL, &result);
    scan_output_scan_event(&ctx, NULL);
    scan_output_flush();
}

static void test_multiple_reasons_order(void **state)
{
    char path[512];
    char content[1024];
    struct scan_file_ctx ctx;
    struct scan_file_result result;

    (void)state;

    assert_int_equal(scan_output_init(g_test_dir, 0), DPI_SUCCESS);

    ctx = make_ctx(5, "/tmp/multi.bin");
    result = make_result(SCAN_VERDICT_SUSPICIOUS);
    result.magic_name[0] = '\0';
    scan_result_add_reason(&result, "type_mismatch");
    scan_result_add_reason(&result, "ext_mismatch");
    scan_result_add_reason(&result, "high_entropy");
    scan_output_scan_event(&ctx, &result);
    scan_output_flush();

    assert_true(scan_output_get_path(path, sizeof(path)));
    read_file(path, content, sizeof(content));
    assert_non_null(strstr(content,
        "\"reasons\":[\"type_mismatch\",\"ext_mismatch\",\"high_entropy\"]"));
}

static void test_malicious_empty_label_omits_field(void **state)
{
    char path[512];
    char content[1024];
    struct scan_file_ctx ctx;
    struct scan_file_result result;

    (void)state;

    assert_int_equal(scan_output_init(g_test_dir, 0), DPI_SUCCESS);

    /* Malicious verdict without a TI label (list hit found by digest
     * but the list line carried no label): field omitted */
    ctx = make_ctx(11, "/tmp/no_label.bin");
    result = make_result(SCAN_VERDICT_MALICIOUS);
    result.ti_label[0] = '\0';
    scan_output_scan_event(&ctx, &result);
    scan_output_flush();

    assert_true(scan_output_get_path(path, sizeof(path)));
    read_file(path, content, sizeof(content));
    assert_non_null(strstr(content, "\"verdict\":\"malicious\""));
    assert_null(strstr(content, "ti_label"));
}

static void test_null_reason_defaults(void **state)
{
    char path[512];
    char content[1024];

    (void)state;

    assert_int_equal(scan_output_init(g_test_dir, 0), DPI_SUCCESS);

    scan_output_error_event(20, NULL, 1);
    scan_output_timeout_event(21, NULL, NULL);
    scan_output_flush();

    assert_true(scan_output_get_path(path, sizeof(path)));
    read_file(path, content, sizeof(content));
    assert_non_null(strstr(content, "\"event\":\"scan_error\","
                              "\"file_id\":20,\"reason\":\"unknown\""));
    assert_non_null(strstr(content, "\"event\":\"scan_timeout\","
                              "\"file_id\":21,"
                              "\"reason\":\"budget_exceeded\""));
}

static void test_timeout_event_magic_preserved(void **state)
{
    char path[512];
    char content[1024];
    struct scan_file_result partial;

    (void)state;

    assert_int_equal(scan_output_init(g_test_dir, 0), DPI_SUCCESS);

    /* Budget ran out after the magic check: the identified type is
     * kept in the timeout event (design §8) */
    memset(&partial, 0, sizeof(partial));
    snprintf(partial.magic_name, sizeof(partial.magic_name), "PNG");
    scan_output_timeout_event(44, "budget_exceeded", &partial);

    /* No partial result: no magic_type field */
    scan_output_timeout_event(45, "budget_exceeded", NULL);
    scan_output_flush();

    assert_true(scan_output_get_path(path, sizeof(path)));
    read_file(path, content, sizeof(content));
    assert_non_null(strstr(content, "\"event\":\"scan_timeout\","
                              "\"file_id\":44,\"reason\":\"budget_exceeded\","
                              "\"magic_type\":\"PNG\""));
    assert_non_null(strstr(content, "\"event\":\"scan_timeout\","
                              "\"file_id\":45,"
                              "\"reason\":\"budget_exceeded\""));
}

static void test_no_rotation_when_disabled(void **state)
{
    long i;

    (void)state;

    /* rotate_mb = 0: no size rotation. Write ~1.5 MB (past the 1 MB
     * threshold a rotation would trigger on) into the single file */
    assert_int_equal(scan_output_init(g_test_dir, 0), DPI_SUCCESS);

    for (i = 0; i < 15000; i++) {
        scan_output_error_event((uint64_t)i, "enoent", 1);
    }
    scan_output_flush();

    assert_false(pattern_exists(".r1.jsonl"));
}

static void test_multi_rotation_seq2(void **state)
{
    char rot1[512];
    char rot2[512];
    long i;

    (void)state;

    /* 2.8 MB of events against a 1 MB threshold: two rotations */
    assert_int_equal(scan_output_init(g_test_dir, 1), DPI_SUCCESS);

    for (i = 0; i < 28000; i++) {
        scan_output_error_event((uint64_t)i, "enoent", 1);
    }
    scan_output_flush();

    find_output(rot1, sizeof(rot1), ".r1.jsonl");
    find_output(rot2, sizeof(rot2), ".r2.jsonl");
    assert_non_null(strstr(rot1, ".r1.jsonl"));
    assert_non_null(strstr(rot2, ".r2.jsonl"));
    assert_true(count_lines(rot1) > 0);
    assert_true(count_lines(rot2) > 0);
}

static void test_rotate_open_failure_disables(void **state)
{
    char path[512];
    char base[512];
    char blocked[600];
    size_t base_len;
    long i;

    (void)state;

    /* Occupy the .r1 rotate target with a directory: fopen("w") on a
     * directory fails at rotation time and the channel degrades to
     * disabled (warn-once, detection keeps running) */
    assert_int_equal(scan_output_init(g_test_dir, 1), DPI_SUCCESS);
    assert_true(scan_output_get_path(path, sizeof(path)));

    /* Derive the rotate target from the live path: strip .jsonl */
    base_len = strlen(path) - strlen(".jsonl");
    assert_true(base_len < sizeof(base));
    memcpy(base, path, base_len);
    base[base_len] = '\0';
    snprintf(blocked, sizeof(blocked), "%s.r1.jsonl", base);
    assert_return_code(mkdir(blocked, 0755), 0);

    for (i = 0; i < 12000; i++) {
        scan_output_error_event((uint64_t)i, "enoent", 1);
    }

    /* Rotation failed: channel disabled, further events are no-ops */
    assert_false(scan_output_enabled());
    scan_output_error_event(999, "enoent", 1);
    scan_output_flush();
    assert_false(scan_output_get_path(path, sizeof(path)));
}

/* ============================================================================
 * Test Group
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_init_null_dir_disabled),
        cmocka_unit_test(test_init_bad_dir_fails),
        cmocka_unit_test(test_disabled_events_noop),
        cmocka_unit_test_setup_teardown(test_scan_event_full, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_scan_event_archive_child_fields,
                                        dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_scan_event_top_level_has_no_child_fields,
                                        dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_scan_event_escapes, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_scan_event_minimal, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_scan_event_malicious_ti_label, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_scan_error_and_timeout_events, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_size_rotation, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_reinit_after_cleanup, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_get_path_invalid_args, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_scan_event_null_args_noop, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_multiple_reasons_order, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_malicious_empty_label_omits_field, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_null_reason_defaults, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_timeout_event_magic_preserved, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_no_rotation_when_disabled, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_multi_rotation_seq2, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_rotate_open_failure_disables, dir_setup, dir_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
