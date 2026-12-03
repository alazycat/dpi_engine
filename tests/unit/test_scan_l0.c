/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_scan_l0.c - Unit tests for the L0 lightweight detection stage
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

#include "scan/scan_l0.h"
#include "scan/scan_repute.h"
#include "filexfer/file_magic.h"
#include "dpi_errno.h"

static char g_dir[256];

/* PNG: 89 50 4E 47 0D 0A 1A 0A */
static const uint8_t png_head[8] = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
/* ZIP: 50 4B 03 04 */
static const uint8_t zip_head[4] = {'P', 'K', 0x03, 0x04};

static int group_setup(void **state)
{
    (void)state;
    snprintf(g_dir, sizeof(g_dir), "/tmp/dpi_scan_l0_test_%d", (int)getpid());
    assert_int_equal(file_magic_init(), DPI_SUCCESS);
    return 0;
}

static int group_teardown(void **state)
{
    (void)state;
    file_magic_cleanup();
    scan_repute_cleanup();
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

static void write_bytes(const char *path, const uint8_t *head, size_t head_len,
                        const uint8_t fill, size_t fill_len)
{
    FILE *fp = fopen(path, "wb");
    size_t i;

    assert_non_null(fp);
    if (head_len > 0) {
        assert_int_equal(fwrite(head, 1, head_len, fp), head_len);
    }
    for (i = 0; i < fill_len; i++) {
        assert_int_equal(fputc(fill, fp), fill);
    }
    fclose(fp);
}

static void write_lcg(const char *path, const uint8_t *head, size_t head_len,
                      size_t body_len)
{
    FILE *fp = fopen(path, "wb");
    uint32_t xs = 0x9e3779b9u;
    size_t i;

    assert_non_null(fp);
    if (head_len > 0) {
        assert_int_equal(fwrite(head, 1, head_len, fp), head_len);
    }
    /* xorshift32, all 32 bits per step: near-uniform bytes -> entropy
     * close to 8 (an LCG's single low byte does not reach 7.5) */
    for (i = 0; i < body_len / 4; i++) {
        int b;
        xs ^= xs << 13;
        xs ^= xs >> 17;
        xs ^= xs << 5;
        for (b = 0; b < 4 && i * 4 + (size_t)b < body_len; b++) {
            uint8_t byte = (uint8_t)(xs >> (b * 8));
            assert_int_equal(fputc(byte, fp), byte);
        }
    }
    fclose(fp);
}

static void fill_ctx(struct scan_file_ctx *ctx, const char *name,
                     const char *declared)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->file_id = 1;
    ctx->flow_id = 2;
    snprintf(ctx->path, sizeof(ctx->path), "%s/%s", g_dir, name);
    snprintf(ctx->declared_type, sizeof(ctx->declared_type), "%s",
             declared != NULL ? declared : "");
    snprintf(ctx->md5_hex, sizeof(ctx->md5_hex),
             "11111111111111111111111111111111");
    snprintf(ctx->sha256_hex, sizeof(ctx->sha256_hex),
             "22222222222222222222222222222222"
             "22222222222222222222222222222222");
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

static void test_magic_match_clean(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[512];

    (void)state;

    snprintf(path, sizeof(path), "%s/img.png", g_dir);
    write_bytes(path, png_head, sizeof(png_head), 0xAB, 512);

    fill_ctx(&ctx, "img.png", "image/png");
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_l0_run(&ctx, &result), DPI_SUCCESS);
    assert_int_equal(result.verdict, SCAN_VERDICT_CLEAN);
    assert_int_equal(result.reason_count, 0);
    assert_string_equal(result.magic_name, "PNG");
}

static void test_type_mismatch_suspicious(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[512];

    (void)state;

    /* Actual PNG declared as a ZIP archive */
    snprintf(path, sizeof(path), "%s/doc.zip", g_dir);
    write_bytes(path, png_head, sizeof(png_head), 0x41, 512);

    fill_ctx(&ctx, "doc.zip", "application/zip");
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_l0_run(&ctx, &result), DPI_SUCCESS);
    assert_true(has_reason(&result, "type_mismatch"));
    assert_true(has_reason(&result, "ext_mismatch"));
    assert_int_equal(result.verdict, SCAN_VERDICT_SUSPICIOUS);
}

static void test_generic_declared_skips_mime_check(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[512];

    (void)state;

    snprintf(path, sizeof(path), "%s/img.png", g_dir);
    write_bytes(path, png_head, sizeof(png_head), 0x41, 512);

    fill_ctx(&ctx, "img.png", "application/octet-stream");
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_l0_run(&ctx, &result), DPI_SUCCESS);
    assert_false(has_reason(&result, "type_mismatch"));
    assert_int_equal(result.verdict, SCAN_VERDICT_CLEAN);
}

static void test_high_entropy_suspicious(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[512];

    (void)state;

    /* Unidentifiable random content: high entropy, no exempt category */
    snprintf(path, sizeof(path), "%s/payload.bin", g_dir);
    write_lcg(path, NULL, 0, 64 * 1024);

    fill_ctx(&ctx, "payload.bin", "application/octet-stream");
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_l0_run(&ctx, &result), DPI_SUCCESS);
    assert_true(has_reason(&result, "high_entropy"));
    assert_true(result.entropy > 7.5);
    assert_int_equal(result.verdict, SCAN_VERDICT_SUSPICIOUS);
}

static void test_high_entropy_archive_exempt(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[512];

    (void)state;

    /* Identified as ZIP (archive): high entropy is legitimate */
    snprintf(path, sizeof(path), "%s/pack.zip", g_dir);
    write_lcg(path, zip_head, sizeof(zip_head), 64 * 1024);

    fill_ctx(&ctx, "pack.zip", "application/zip");
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_l0_run(&ctx, &result), DPI_SUCCESS);
    assert_false(has_reason(&result, "high_entropy"));
}

static void test_low_entropy_binary(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[512];

    (void)state;

    /* All-zero unidentifiable content: padding-like */
    snprintf(path, sizeof(path), "%s/padded.bin", g_dir);
    write_bytes(path, NULL, 0, 0x00, 4096);

    fill_ctx(&ctx, "padded.bin", "application/octet-stream");
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_l0_run(&ctx, &result), DPI_SUCCESS);
    assert_true(has_reason(&result, "low_entropy"));
    assert_double_equal(result.entropy, 0.0, 0.001);
    assert_int_equal(result.verdict, SCAN_VERDICT_SUSPICIOUS);
}

static void test_blacklist_malicious(void **state)
{
    char black[512];
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[512];

    (void)state;

    snprintf(black, sizeof(black), "%s/black.txt", g_dir);
    {
        FILE *fp = fopen(black, "w");
        assert_non_null(fp);
        fprintf(fp, "11111111111111111111111111111111 known.trojan\n");
        fclose(fp);
    }
    assert_int_equal(scan_repute_init(black, NULL, 1000), DPI_SUCCESS);

    snprintf(path, sizeof(path), "%s/img.png", g_dir);
    write_bytes(path, png_head, sizeof(png_head), 0x41, 512);

    fill_ctx(&ctx, "img.png", "image/png");
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_l0_run(&ctx, &result), DPI_SUCCESS);
    assert_int_equal(result.verdict, SCAN_VERDICT_MALICIOUS);
    assert_string_equal(result.ti_label, "known.trojan");
}

static void test_whitelist_suppresses_suspicion(void **state)
{
    char white[512];
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[512];

    (void)state;

    snprintf(white, sizeof(white), "%s/white.txt", g_dir);
    {
        FILE *fp = fopen(white, "w");
        assert_non_null(fp);
        fprintf(fp, "11111111111111111111111111111111 vendor-signed\n");
        fclose(fp);
    }
    assert_int_equal(scan_repute_init(NULL, white, 1000), DPI_SUCCESS);

    /* Whitelisted digest but content mismatches the declared type:
     * reasons are kept for audit, verdict stays clean */
    snprintf(path, sizeof(path), "%s/doc.zip", g_dir);
    write_bytes(path, png_head, sizeof(png_head), 0x41, 512);

    fill_ctx(&ctx, "doc.zip", "application/zip");
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_l0_run(&ctx, &result), DPI_SUCCESS);
    assert_int_equal(result.verdict, SCAN_VERDICT_CLEAN);
    assert_true(has_reason(&result, "type_mismatch"));
}

static void test_missing_file_error(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;

    (void)state;

    fill_ctx(&ctx, "does_not_exist.bin", "");
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_l0_run(&ctx, &result), -DPI_ENOENT);
}

static void test_empty_file_low_entropy(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[512];

    (void)state;

    /* Empty file: entropy 0, unidentified -> low_entropy */
    snprintf(path, sizeof(path), "%s/empty.bin", g_dir);
    write_bytes(path, NULL, 0, 0x00, 0);

    fill_ctx(&ctx, "empty.bin", "application/octet-stream");
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_l0_run(&ctx, &result), DPI_SUCCESS);
    assert_true(has_reason(&result, "low_entropy"));
}

/* ============================================================================
 * Test Group
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_magic_match_clean, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_type_mismatch_suspicious, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_generic_declared_skips_mime_check, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_high_entropy_suspicious, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_high_entropy_archive_exempt, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_low_entropy_binary, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_blacklist_malicious, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_whitelist_suppresses_suspicion, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_missing_file_error, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_empty_file_low_entropy, dir_setup, dir_teardown),
    };

    return cmocka_run_group_tests(tests, group_setup, group_teardown);
}
