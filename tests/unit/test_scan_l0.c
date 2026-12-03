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

static void restore_default_config(void);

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
    restore_default_config();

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

/* 3 MB PNG-headed filler, written in large blocks (budget tests need a
 * file big enough that scanning it takes real wall time) */
static void write_budget_file(const char *path)
{
    uint8_t buf[64 * 1024];
    FILE *fp;
    int i;

    memset(buf, 0xAB, sizeof(buf));
    memcpy(buf, png_head, sizeof(png_head));

    fp = fopen(path, "wb");
    assert_non_null(fp);
    for (i = 0; i < 48; i++) {
        assert_int_equal(fwrite(buf, 1, sizeof(buf), fp), sizeof(buf));
    }
    fclose(fp);
}

/* Restore the pristine defaults so config-poking tests do not leak
 * into later cases (g_cfg is global state inside scan_l0.c) */
static void restore_default_config(void)
{
    struct scan_l0_config def;

    memset(&def, 0, sizeof(def));
    def.entropy_high = 7.5;
    def.magic_sample_kb = 64;
    def.entropy_sample_mb = 1;
    def.scan_timeout_ms = 0;
    scan_l0_set_config(&def);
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

/* Write a 4 MB file of alternating 1 MB constant blocks:
 * [0x00 x 1MB][0xFF x 2MB][0x00 x 1MB]. With the default 1 MB segment
 * cap the file takes the head/mid/tail sampling path, and the sampled
 * ranges are exactly 1 MB of 0x00, 1 MB of 0xFF (mid) and 1 MB of
 * 0x00: merged Shannon entropy is exactly 1.0 bit. A wrong segment
 * offset would sample 0x00 in the mid slot and yield ~0. */
static void write_segmented_file(const char *path)
{
    uint8_t zeros[64 * 1024];
    uint8_t ones[64 * 1024];
    FILE *fp;
    int i;

    memset(zeros, 0x00, sizeof(zeros));
    memset(ones, 0xFF, sizeof(ones));

    fp = fopen(path, "wb");
    assert_non_null(fp);
    for (i = 0; i < 16; i++) {          /* head: 1 MB of 0x00 */
        assert_int_equal(fwrite(zeros, 1, sizeof(zeros), fp), sizeof(zeros));
    }
    for (i = 0; i < 32; i++) {          /* middle: 2 MB of 0xFF */
        assert_int_equal(fwrite(ones, 1, sizeof(ones), fp), sizeof(ones));
    }
    for (i = 0; i < 16; i++) {          /* tail: 1 MB of 0x00 */
        assert_int_equal(fwrite(zeros, 1, sizeof(zeros), fp), sizeof(zeros));
    }
    fclose(fp);
}

/* Write a one-entry TI list file with the given digest and label */
static void write_ti_file(const char *path, const char *digest,
                          const char *label)
{
    FILE *fp = fopen(path, "w");

    assert_non_null(fp);
    fprintf(fp, "%s %s\n", digest, label);
    fclose(fp);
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

static void test_budget_unlimited_completes(void **state)
{
    struct scan_l0_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[512];

    (void)state;

    /* scan_timeout_ms = 0: unlimited budget, a 3 MB file scans fully */
    memset(&cfg, 0, sizeof(cfg));
    cfg.entropy_high = 7.5;
    cfg.magic_sample_kb = 64;
    cfg.entropy_sample_mb = 1;
    cfg.scan_timeout_ms = 0;
    scan_l0_set_config(&cfg);

    snprintf(path, sizeof(path), "%s/big.png", g_dir);
    write_budget_file(path);

    fill_ctx(&ctx, "big.png", "image/png");
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_l0_run(&ctx, &result), DPI_SUCCESS);
    assert_string_equal(result.magic_name, "PNG");
    /* Single repeated byte body: near-zero entropy (the 8 PNG header
     * bytes add ~0.002); PNG (IMAGE) is not in the low-entropy set */
    assert_double_equal(result.entropy, 0.0, 0.01);
    assert_int_equal(result.verdict, SCAN_VERDICT_CLEAN);
}

static void test_budget_exceeded_aborts(void **state)
{
    struct scan_l0_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[512];

    (void)state;

    /* 1 ms budget against a 3 MB file: the entropy read loop (48 x
     * 64 KB chunks with a per-chunk budget check) must abort */
    memset(&cfg, 0, sizeof(cfg));
    cfg.entropy_high = 7.5;
    cfg.magic_sample_kb = 64;
    cfg.entropy_sample_mb = 1;
    cfg.scan_timeout_ms = 1;
    scan_l0_set_config(&cfg);

    snprintf(path, sizeof(path), "%s/big.png", g_dir);
    write_budget_file(path);

    fill_ctx(&ctx, "big.png", "image/png");
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_l0_run(&ctx, &result), -DPI_ETIMEOUT);
    /* Magic was identified before the budget ran out: kept (§8) */
    assert_string_equal(result.magic_name, "PNG");
    /* Entropy never completed, verdict never aggregated */
    assert_double_equal(result.entropy, 0.0, 0.000001);
    assert_int_equal(result.reason_count, 0);
    assert_int_equal(result.verdict, SCAN_VERDICT_CLEAN);
}

static void test_invalid_args_rejected(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;

    (void)state;

    /* NULL arguments and an empty path are rejected up front */
    assert_int_equal(scan_l0_run(NULL, &result), -DPI_EINVAL);
    assert_int_equal(scan_l0_run(&ctx, NULL), -DPI_EINVAL);

    memset(&ctx, 0, sizeof(ctx));
    memset(&result, 0, sizeof(result));
    assert_int_equal(scan_l0_run(&ctx, &result), -DPI_EINVAL);
}

static void test_symlink_rejected_nofollow(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char target[512];
    char link[512];

    (void)state;

    /* Defense in depth: even a symlink pointing at a real file inside
     * the restore tree is refused (O_NOFOLLOW -> ELOOP) */
    snprintf(target, sizeof(target), "%s/real.png", g_dir);
    write_bytes(target, png_head, sizeof(png_head), 0x41, 512);
    snprintf(link, sizeof(link), "%s/link.png", g_dir);
    assert_int_equal(symlink(target, link), 0);

    memset(&ctx, 0, sizeof(ctx));
    snprintf(ctx.path, sizeof(ctx.path), "%s", link);
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_l0_run(&ctx, &result), -DPI_EIO);
}

static void test_unreadable_file_eacces(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[512];

    (void)state;

    snprintf(path, sizeof(path), "%s/secret.bin", g_dir);
    write_bytes(path, NULL, 0, 0x41, 512);
    assert_int_equal(chmod(path, 0000), 0);

    fill_ctx(&ctx, "secret.bin", "");
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_l0_run(&ctx, &result), -DPI_EACCES);
}

static void test_directory_path_eio(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[512];

    (void)state;

    /* Opening a directory succeeds, but reading it fails (EISDIR):
     * the scan must report an I/O error, not a bogus result */
    snprintf(path, sizeof(path), "%s/adir", g_dir);
    assert_return_code(mkdir(path, 0755), 0);

    memset(&ctx, 0, sizeof(ctx));
    snprintf(ctx.path, sizeof(ctx.path), "%s", path);
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_l0_run(&ctx, &result), -DPI_EIO);
}

static void test_blacklist_sha256_hit(void **state)
{
    char black[512];
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[512];

    (void)state;

    /* A 64-hex line routes to the SHA256 table; the file's md5 is
     * unknown but its sha256 is blacklisted */
    snprintf(black, sizeof(black), "%s/black256.txt", g_dir);
    write_ti_file(black,
                  "22222222222222222222222222222222"
                  "22222222222222222222222222222222",
                  "known.ransomware");

    assert_int_equal(scan_repute_init(black, NULL, 1000), DPI_SUCCESS);

    snprintf(path, sizeof(path), "%s/clean.png", g_dir);
    write_bytes(path, png_head, sizeof(png_head), 0x41, 512);

    fill_ctx(&ctx, "clean.png", "image/png");
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_l0_run(&ctx, &result), DPI_SUCCESS);
    assert_int_equal(result.verdict, SCAN_VERDICT_MALICIOUS);
    assert_string_equal(result.ti_label, "known.ransomware");
}

static void test_blacklist_wins_over_whitelist(void **state)
{
    char black[512];
    char white[512];
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[512];

    (void)state;

    /* Both digests listed on opposite sides: black wins (design §4.3) */
    snprintf(black, sizeof(black), "%s/black.txt", g_dir);
    write_ti_file(black, "11111111111111111111111111111111", "bad");
    snprintf(white, sizeof(white), "%s/white.txt", g_dir);
    write_ti_file(white,
                  "22222222222222222222222222222222"
                  "22222222222222222222222222222222",
                  "good");

    assert_int_equal(scan_repute_init(black, white, 1000), DPI_SUCCESS);

    snprintf(path, sizeof(path), "%s/img.png", g_dir);
    write_bytes(path, png_head, sizeof(png_head), 0x41, 512);

    fill_ctx(&ctx, "img.png", "image/png");
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_l0_run(&ctx, &result), DPI_SUCCESS);
    assert_int_equal(result.verdict, SCAN_VERDICT_MALICIOUS);
    assert_string_equal(result.ti_label, "bad");
}

static void test_whitelist_clean_file_no_reasons(void **state)
{
    char white[512];
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[512];

    (void)state;

    snprintf(white, sizeof(white), "%s/white.txt", g_dir);
    write_ti_file(white, "11111111111111111111111111111111", "signed");

    assert_int_equal(scan_repute_init(NULL, white, 1000), DPI_SUCCESS);

    /* Whitelisted and genuinely benign: clean, nothing recorded */
    snprintf(path, sizeof(path), "%s/img.png", g_dir);
    write_bytes(path, png_head, sizeof(png_head), 0x41, 512);

    fill_ctx(&ctx, "img.png", "image/png");
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_l0_run(&ctx, &result), DPI_SUCCESS);
    assert_int_equal(result.verdict, SCAN_VERDICT_CLEAN);
    assert_int_equal(result.reason_count, 0);
}

static void test_segmented_entropy_exact(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[512];

    (void)state;

    /* 4 MB alternating 1 MB blocks: takes the head/mid/tail sampling
     * path (3 x 1 MB sampled). The sampled ranges are exactly 1 MB of
     * 0x00 (head), 1 MB of 0xFF (mid) and 1 MB of 0x00 (tail), so the
     * merged entropy is H({2/3, 1/3}) = 0.918296 bits exactly. A wrong
     * segment offset (e.g. sampling 0x00 in the mid slot) yields ~0. */
    snprintf(path, sizeof(path), "%s/seg.bin", g_dir);
    write_segmented_file(path);

    fill_ctx(&ctx, "seg.bin", "");
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_l0_run(&ctx, &result), DPI_SUCCESS);
    assert_double_equal(result.entropy, 0.918296, 0.0001);
    assert_int_equal(result.verdict, SCAN_VERDICT_CLEAN);
}

static void test_no_extension_skips_ext_check(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[512];

    (void)state;

    /* A filename without any extension cannot be cross-checked */
    snprintf(path, sizeof(path), "%s/noext", g_dir);
    write_bytes(path, png_head, sizeof(png_head), 0x41, 512);

    fill_ctx(&ctx, "noext", "image/png");
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_l0_run(&ctx, &result), DPI_SUCCESS);
    assert_false(has_reason(&result, "ext_mismatch"));
    assert_int_equal(result.verdict, SCAN_VERDICT_CLEAN);
}

static void test_empty_digests_normal_aggregation(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[512];

    (void)state;

    /* Restore events may lack digests: empty hex strings skip the
     * reputation lookup and the other checks still aggregate */
    snprintf(path, sizeof(path), "%s/doc.zip", g_dir);
    write_bytes(path, png_head, sizeof(png_head), 0x41, 512);

    memset(&ctx, 0, sizeof(ctx));
    ctx.file_id = 1;
    snprintf(ctx.path, sizeof(ctx.path), "%s", path);
    snprintf(ctx.declared_type, sizeof(ctx.declared_type),
             "application/zip");
    /* md5_hex/sha256_hex stay empty */
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_l0_run(&ctx, &result), DPI_SUCCESS);
    assert_true(has_reason(&result, "type_mismatch"));
    assert_int_equal(result.verdict, SCAN_VERDICT_SUSPICIOUS);
}

static void test_zero_sample_config_fallbacks(void **state)
{
    struct scan_l0_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[512];

    (void)state;

    /* magic_sample_kb = 0 and entropy_sample_mb = 0 fall back to the
     * built-in 64 KB / 1 MB defaults instead of reading nothing */
    memset(&cfg, 0, sizeof(cfg));
    cfg.entropy_high = 7.5;
    cfg.magic_sample_kb = 0;
    cfg.entropy_sample_mb = 0;
    cfg.scan_timeout_ms = 0;
    scan_l0_set_config(&cfg);

    snprintf(path, sizeof(path), "%s/img.png", g_dir);
    write_bytes(path, png_head, sizeof(png_head), 0x41, 4096);

    fill_ctx(&ctx, "img.png", "image/png");
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_l0_run(&ctx, &result), DPI_SUCCESS);
    assert_string_equal(result.magic_name, "PNG");
    assert_int_equal(result.verdict, SCAN_VERDICT_CLEAN);
}

static void test_tiny_magic_sample_still_identifies(void **state)
{
    struct scan_l0_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[512];

    (void)state;

    /* 1 KB head sample is enough: signatures live in the first bytes */
    memset(&cfg, 0, sizeof(cfg));
    cfg.entropy_high = 7.5;
    cfg.magic_sample_kb = 1;
    cfg.entropy_sample_mb = 1;
    cfg.scan_timeout_ms = 0;
    scan_l0_set_config(&cfg);

    snprintf(path, sizeof(path), "%s/img.png", g_dir);
    write_bytes(path, png_head, sizeof(png_head), 0x41, 4096);

    fill_ctx(&ctx, "img.png", "image/png");
    memset(&result, 0, sizeof(result));

    assert_int_equal(scan_l0_run(&ctx, &result), DPI_SUCCESS);
    assert_string_equal(result.magic_name, "PNG");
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
        cmocka_unit_test_setup_teardown(test_budget_unlimited_completes, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_budget_exceeded_aborts, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_invalid_args_rejected, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_symlink_rejected_nofollow, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_unreadable_file_eacces, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_directory_path_eio, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_blacklist_sha256_hit, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_blacklist_wins_over_whitelist, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_whitelist_clean_file_no_reasons, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_segmented_entropy_exact, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_no_extension_skips_ext_check, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_empty_digests_normal_aggregation, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_zero_sample_config_fallbacks, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_tiny_magic_sample_still_identifies, dir_setup, dir_teardown),
    };

    return cmocka_run_group_tests(tests, group_setup, group_teardown);
}
