/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_scan_unpack.c - Unit tests for the L2 archive unpacking stage
 *
 * Archives are generated at run time with libarchive's write API, so no
 * binary fixtures live in the repository. Covers (design §11 step 2):
 * multi-entry extraction with hashes, traversal flattening, non-regular
 * entry filtering, empty entries, gz single-stream, silence for
 * non-archives, corrupt archives (raw fallback must not self-copy),
 * per-entry byte cap, expansion-ratio bomb, entry quota, sink
 * backpressure and the budget refcount lifecycle.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <archive.h>
#include <archive_entry.h>
#include <cmocka.h>

#include "scan/scan_unpack.h"
#include "filexfer/file_magic.h"
#include "dpi_errno.h"

/* ============================================================================
 * Helpers
 * ============================================================================ */

#define MAX_CAPTURED 32

static char s_temp_dir[256];
static char s_work_dir[256];
static struct scan_file_ctx s_children[MAX_CAPTURED];
static struct scan_file_ctx s_children2[MAX_CAPTURED];
static int s_child_count;
static int s_child2_count;
static int s_capture_slot;   /* 0 = level 1 buffer, 1 = level 2 buffer */
static int s_sink_result;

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

static bool file_exists(const char *path)
{
    struct stat st;

    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static bool dir_exists(const char *path)
{
    struct stat st;

    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static size_t read_file(const char *path, char *buf, size_t size)
{
    FILE *fp = fopen(path, "rb");
    size_t n;

    if (fp == NULL) {
        return 0;
    }
    n = fread(buf, 1, size - 1, fp);
    fclose(fp);
    buf[n] = '\0';
    return n;
}

static void remove_tree(void)
{
    char cmd[600];

    snprintf(cmd, sizeof(cmd), "rm -rf '%s' '%s'", s_temp_dir, s_work_dir);
    if (system(cmd) != 0) {
        /* best effort */
    }
}

static int capture_submit(const struct scan_file_ctx *child, void *user)
{
    (void)user;

    if (s_sink_result != DPI_SUCCESS) {
        return s_sink_result; /* backpressure */
    }
    if (s_capture_slot == 0) {
        if (s_child_count < MAX_CAPTURED) {
            s_children[s_child_count] = *child;
        }
        s_child_count++;
    } else {
        if (s_child2_count < MAX_CAPTURED) {
            s_children2[s_child2_count] = *child;
        }
        s_child2_count++;
    }
    return DPI_SUCCESS;
}

static void reset_capture(void)
{
    memset(s_children, 0, sizeof(s_children));
    memset(s_children2, 0, sizeof(s_children2));
    s_child_count = 0;
    s_child2_count = 0;
    s_capture_slot = 0;
    s_sink_result = DPI_SUCCESS;
}

/* ============================================================================
 * Archive Writers
 * ============================================================================ */

static struct archive *writer_new(const char *path, bool use_zip,
                                  bool use_gzip)
{
    struct archive *a = archive_write_new();
    int ret;

    if (a == NULL) {
        return NULL;
    }

    if (use_gzip) {
        archive_write_add_filter_gzip(a);
        archive_write_set_format_raw(a);
    } else if (use_zip) {
        archive_write_set_format_zip(a);
    } else {
        archive_write_set_format_pax_restricted(a);
    }

    ret = archive_write_open_filename(a, path);
    if (ret != ARCHIVE_OK) {
        archive_write_free(a);
        return NULL;
    }
    return a;
}

static void write_entry(struct archive *a, const char *name, mode_t type,
                        const void *data, size_t len, const char *link)
{
    struct archive_entry *e = archive_entry_new();
    int ret;

    assert_non_null(e);
    archive_entry_set_pathname(e, name);
    archive_entry_set_filetype(e, type);
    archive_entry_set_perm(e, 0644);
    archive_entry_set_size(e, (la_int64_t)len);
    if (link != NULL) {
        archive_entry_set_symlink(e, link);
    }

    ret = archive_write_header(a, e);
    assert_int_equal(ret, ARCHIVE_OK);
    if (type == AE_IFREG && len > 0) {
        assert_int_equal(archive_write_data(a, data, len), (la_ssize_t)len);
    }
    archive_entry_free(e);
}

static void writer_close(struct archive *a)
{
    assert_int_equal(archive_write_close(a), ARCHIVE_OK);
    archive_write_free(a);
}

/* Build "<work>/sample.zip" with the given entries */
static void make_zip(const char *path, bool with_traversal)
{
    static const char hello[] = "hello";
    static const char mz[] = "MZfake payload";
    struct archive *a = writer_new(path, true, false);

    assert_non_null(a);
    write_entry(a, "a.txt", AE_IFREG, hello, sizeof(hello) - 1, NULL);
    write_entry(a, "dir/b.exe", AE_IFREG, mz, sizeof(mz) - 1, NULL);
    if (with_traversal) {
        write_entry(a, "../../etc/passwd", AE_IFREG, "x", 1, NULL);
    }
    writer_close(a);
}

static void make_tar(const char *path)
{
    static const char body[] = "tar payload";
    struct archive *a = writer_new(path, false, false);

    assert_non_null(a);
    write_entry(a, "top.txt", AE_IFREG, body, sizeof(body) - 1, NULL);
    write_entry(a, "link.txt", AE_IFLNK, NULL, 0, "/etc/passwd");
    write_entry(a, "emptydir/", AE_IFDIR, NULL, 0, NULL);
    write_entry(a, "empty.txt", AE_IFREG, "", 0, NULL);
    writer_close(a);
}

static void make_gz(const char *path)
{
    static const char hello[] = "hello";
    struct archive *a = writer_new(path, false, true);

    assert_non_null(a);
    write_entry(a, "data", AE_IFREG, hello, sizeof(hello) - 1, NULL);
    writer_close(a);
}

static void make_zero_bomb(const char *path)
{
    static uint8_t zeros[1024 * 1024];
    struct archive *a = writer_new(path, true, false);

    assert_non_null(a);
    memset(zeros, 0, sizeof(zeros));
    write_entry(a, "zzz.bin", AE_IFREG, zeros, sizeof(zeros), NULL);
    writer_close(a);
}

static void make_many(const char *path, int count)
{
    struct archive *a = writer_new(path, true, false);
    int i;

    assert_non_null(a);
    for (i = 0; i < count; i++) {
        char name[32];
        char data[8];

        snprintf(name, sizeof(name), "f%d.txt", i);
        snprintf(data, sizeof(data), "d%d", i);
        write_entry(a, name, AE_IFREG, data, strlen(data), NULL);
    }
    writer_close(a);
}

/* Outer zip containing a real inner zip plus a plain file */
static void make_nested_zip(const char *path)
{
    char inner[512];
    uint8_t buf[8192];
    size_t n;
    FILE *fp;
    struct archive *a;

    snprintf(inner, sizeof(inner), "%s/inner.zip", s_work_dir);
    make_zip(inner, false);

    fp = fopen(inner, "rb");
    assert_non_null(fp);
    n = fread(buf, 1, sizeof(buf), fp);
    fclose(fp);
    assert_true(n > 0);

    a = writer_new(path, true, false);
    assert_non_null(a);
    write_entry(a, "inner.zip", AE_IFREG, buf, n, NULL);
    write_entry(a, "top.txt", AE_IFREG, "top", 3, NULL);
    writer_close(a);
}

/* Corrupt archive: ZIP local header followed by garbage */
static void make_corrupt_zip(const char *path)
{
    FILE *fp = fopen(path, "wb");
    static const uint8_t hdr[] = { 'P', 'K', 0x03, 0x04 };

    assert_non_null(fp);
    fwrite(hdr, 1, sizeof(hdr), fp);
    for (int i = 0; i < 32; i++) {
        fputc(0x5a, fp);
    }
    fclose(fp);
}

static void write_plain(const char *path, const char *text)
{
    FILE *fp = fopen(path, "wb");

    assert_non_null(fp);
    fwrite(text, 1, strlen(text), fp);
    fclose(fp);
}

static void run_stage(struct scan_file_ctx *ctx, struct scan_file_result *result,
                      file_type_id_t type, const char *path)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->file_id = 42;
    ctx->flow_id = 7;
    snprintf(ctx->path, sizeof(ctx->path), "%s", path);
    memset(result, 0, sizeof(*result));
    result->magic_type_id = (int)type;

    assert_int_equal(scan_unpack_run(ctx, result), DPI_SUCCESS);
}

/* ============================================================================
 * Fixtures
 * ============================================================================ */

static int setup(void **state)
{
    (void)state;

    snprintf(s_temp_dir, sizeof(s_temp_dir), "/tmp/test_scan_unpack_%ld",
             (long)getpid());
    snprintf(s_work_dir, sizeof(s_work_dir), "/tmp/test_scan_unpack_samples_%ld",
             (long)getpid());
    remove_tree();
    assert_int_equal(mkdir(s_work_dir, 0700), 0);

    reset_capture();
    scan_unpack_set_submit(capture_submit, NULL);
    return 0;
}

static int teardown(void **state)
{
    (void)state;

    scan_unpack_set_submit(NULL, NULL);
    scan_unpack_cleanup();
    remove_tree();

    return 0;
}

/* ============================================================================
 * Skeleton Tests (step 1 behaviour kept intact)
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

    scan_unpack_cleanup();
    assert_true(dir_exists(s_temp_dir));
}

static void test_run_is_silent_without_sink(void **state)
{
    struct scan_unpack_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char archive[512];

    (void)state;

    make_config(&cfg);
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);

    snprintf(archive, sizeof(archive), "%s/sample.zip", s_work_dir);
    make_zip(archive, false);

    /* No sink injected: the stage must stay inert */
    scan_unpack_set_submit(NULL, NULL);
    run_stage(&ctx, &result, FILE_TYPE_ZIP, archive);
    assert_int_equal(result.reason_count, 0);
    assert_int_equal(s_child_count, 0);
}

static void test_run_rejects_null(void **state)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;

    (void)state;

    assert_int_equal(scan_unpack_run(NULL, &result), -DPI_EINVAL);

    memset(&ctx, 0, sizeof(ctx));
    assert_int_equal(scan_unpack_run(&ctx, NULL), -DPI_EINVAL);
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
}

/* ============================================================================
 * Extraction Tests (step 2)
 * ============================================================================ */

static void test_zip_extracts_children(void **state)
{
    struct scan_unpack_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    struct scan_unpack_stats stats;
    char archive[512];
    char body[64];

    (void)state;

    make_config(&cfg);
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);

    snprintf(archive, sizeof(archive), "%s/sample.zip", s_work_dir);
    make_zip(archive, false);

    run_stage(&ctx, &result, FILE_TYPE_ZIP, archive);

    assert_int_equal(s_child_count, 2);
    assert_int_equal(result.reason_count, 0);
    assert_int_equal(result.verdict, SCAN_VERDICT_CLEAN);

    /* First child: flat name, top-level identifiers inherited */
    assert_int_equal(s_children[0].file_id, 42);
    assert_int_equal(s_children[0].flow_id, 7);
    assert_int_equal(s_children[0].depth, 1);
    assert_int_equal(s_children[0].sub_id, 0);
    assert_int_equal(s_children[0].parent_file_id, 42);
    assert_string_equal(s_children[0].parent_entry, "e00000_a.txt");
    assert_non_null(s_children[0].budget);

    /* Second child keeps the extension but drops the directory */
    assert_int_equal(s_children[1].sub_id, 1);
    assert_string_equal(s_children[1].parent_entry, "e00001_b.exe");

    /* Digests of "hello" computed while streaming */
    assert_string_equal(s_children[0].md5_hex,
                        "5d41402abc4b2a76b9719d911017c592");
    assert_string_equal(s_children[0].sha256_hex,
                        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e7304"
                        "3362938b9824");

    /* Files really exist with the right content */
    assert_true(file_exists(s_children[0].path));
    assert_int_equal(read_file(s_children[0].path, body, sizeof(body)), 5);
    assert_string_equal(body, "hello");
    assert_int_equal(s_children[0].size, 5);

    scan_unpack_get_stats(&stats);
    assert_int_equal(stats.archives_identified, 1);
    assert_int_equal(stats.archives_unpacked, 1);
    assert_int_equal(stats.children_queued, 2);
    assert_int_equal(stats.bytes_extracted, 5 + strlen("MZfake payload"));
}

static void test_zip_traversal_is_flattened(void **state)
{
    struct scan_unpack_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char archive[512];
    size_t i;

    (void)state;

    make_config(&cfg);
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);

    snprintf(archive, sizeof(archive), "%s/traversal.zip", s_work_dir);
    make_zip(archive, true);

    run_stage(&ctx, &result, FILE_TYPE_ZIP, archive);

    assert_int_equal(s_child_count, 3);
    for (i = 0; i < (size_t)s_child_count; i++) {
        /* Every artifact stays inside the private temp tree and the
         * archive's own path text never reaches the filesystem */
        assert_true(strncmp(s_children[i].path, s_temp_dir,
                            strlen(s_temp_dir)) == 0);
        assert_null(strstr(s_children[i].path, ".."));
        assert_null(strstr(s_children[i].parent_entry, "/"));
        assert_true(file_exists(s_children[i].path));
    }
    /* "../../etc/passwd" becomes a flat basename */
    assert_string_equal(s_children[2].parent_entry, "e00002_passwd");
}

static void test_tar_skips_non_regular_entries(void **state)
{
    struct scan_unpack_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    struct scan_unpack_stats stats;
    char archive[512];

    (void)state;

    make_config(&cfg);
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);

    snprintf(archive, sizeof(archive), "%s/sample.tar", s_work_dir);
    make_tar(archive);

    run_stage(&ctx, &result, FILE_TYPE_TAR, archive);

    /* symlink, directory and the zero-byte file produce no child */
    assert_int_equal(s_child_count, 1);
    assert_string_equal(s_children[0].parent_entry, "e00000_top.txt");

    scan_unpack_get_stats(&stats);
    /* symlink + directory + the zero-byte regular file */
    assert_int_equal(stats.entries_skipped, 3);
    assert_int_equal(result.reason_count, 0);
}

static void test_gz_single_stream(void **state)
{
    struct scan_unpack_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char archive[512];
    char body[64];

    (void)state;

    make_config(&cfg);
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);

    snprintf(archive, sizeof(archive), "%s/sample.gz", s_work_dir);
    make_gz(archive);

    run_stage(&ctx, &result, FILE_TYPE_GZ, archive);

    assert_int_equal(s_child_count, 1);
    assert_int_equal(s_children[0].depth, 1);
    assert_int_equal(read_file(s_children[0].path, body, sizeof(body)), 5);
    assert_string_equal(body, "hello");
    assert_string_equal(s_children[0].md5_hex,
                        "5d41402abc4b2a76b9719d911017c592");
}

static void test_plain_file_renamed_gz_is_unsupported(void **state)
{
    struct scan_unpack_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char fake[512];

    (void)state;

    make_config(&cfg);
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);

    snprintf(fake, sizeof(fake), "%s/fake.gz", s_work_dir);
    write_plain(fake, "not compressed at all");

    run_stage(&ctx, &result, FILE_TYPE_GZ, fake);

    /* No filter engaged: must not "extract" the file as its own payload */
    assert_int_equal(s_child_count, 0);
    assert_int_equal(result.reason_count, 1);
    assert_string_equal(result.reasons[0], "archive_unsupported");
}

static void test_corrupt_zip_does_not_self_copy(void **state)
{
    struct scan_unpack_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char archive[512];

    (void)state;

    make_config(&cfg);
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);

    snprintf(archive, sizeof(archive), "%s/broken.zip", s_work_dir);
    make_corrupt_zip(archive);

    run_stage(&ctx, &result, FILE_TYPE_ZIP, archive);

    assert_int_equal(s_child_count, 0);
    assert_int_equal(result.reason_count, 1);
    assert_string_equal(result.reasons[0], "archive_unsupported");
    assert_int_equal(result.verdict, SCAN_VERDICT_CLEAN);
}

static void test_non_archive_is_silent(void **state)
{
    struct scan_unpack_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char plain[512];

    (void)state;

    make_config(&cfg);
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);

    snprintf(plain, sizeof(plain), "%s/notes.txt", s_work_dir);
    write_plain(plain, "just a text file");

    run_stage(&ctx, &result, FILE_TYPE_TXT, plain);

    assert_int_equal(s_child_count, 0);
    assert_int_equal(result.reason_count, 0);
}

static void test_entry_byte_cap_truncates(void **state)
{
    struct scan_unpack_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char archive[512];

    (void)state;

    make_config(&cfg);
    cfg.max_entry_bytes = 4;
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);

    snprintf(archive, sizeof(archive), "%s/sample.zip", s_work_dir);
    make_zip(archive, false);

    run_stage(&ctx, &result, FILE_TYPE_ZIP, archive);

    /* Truncated entries are dropped: their digests would be misleading */
    assert_int_equal(s_child_count, 0);
    assert_true(result.reason_count >= 1);
    assert_string_equal(result.reasons[0], "archive_entry_truncated");
}

static void test_expansion_bomb_is_flagged(void **state)
{
    struct scan_unpack_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    struct scan_unpack_stats stats;
    char archive[512];

    (void)state;

    make_config(&cfg);
    cfg.max_ratio = 2;
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);

    snprintf(archive, sizeof(archive), "%s/bomb.zip", s_work_dir);
    make_zero_bomb(archive);

    run_stage(&ctx, &result, FILE_TYPE_ZIP, archive);

    assert_int_equal(s_child_count, 0);
    assert_int_equal(result.verdict, SCAN_VERDICT_SUSPICIOUS);
    assert_int_equal(result.reason_count, 1);
    assert_string_equal(result.reasons[0], "archive_bomb_suspected");

    scan_unpack_get_stats(&stats);
    assert_int_equal(stats.bombs, 1);
}

static void test_entry_quota_limits_children(void **state)
{
    struct scan_unpack_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char archive[512];

    (void)state;

    make_config(&cfg);
    cfg.max_entries = 2;
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);

    snprintf(archive, sizeof(archive), "%s/many.zip", s_work_dir);
    make_many(archive, 5);

    run_stage(&ctx, &result, FILE_TYPE_ZIP, archive);

    assert_int_equal(s_child_count, 2);
    assert_int_equal(result.reason_count, 1);
    assert_string_equal(result.reasons[0], "archive_entries_limit");
}

static void test_sink_backpressure_stops_unpacking(void **state)
{
    struct scan_unpack_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    struct scan_unpack_stats stats;
    char archive[512];

    (void)state;

    make_config(&cfg);
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);

    snprintf(archive, sizeof(archive), "%s/sample.zip", s_work_dir);
    make_zip(archive, false);

    s_sink_result = -DPI_EAGAIN;
    scan_unpack_set_submit(capture_submit, NULL);

    memset(&ctx, 0, sizeof(ctx));
    ctx.file_id = 42;
    snprintf(ctx.path, sizeof(ctx.path), "%s", archive);
    memset(&result, 0, sizeof(result));
    result.magic_type_id = FILE_TYPE_ZIP;

    assert_int_equal(scan_unpack_run(&ctx, &result), DPI_SUCCESS);

    assert_int_equal(s_child_count, 0);
    assert_int_equal(result.reason_count, 1);
    assert_string_equal(result.reasons[0], "archive_partial");

    scan_unpack_get_stats(&stats);
    assert_int_equal(stats.children_dropped, 1);
}

static void test_release_lifecycle_removes_tree(void **state)
{
    struct scan_unpack_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char archive[512];
    char root_dir[512];

    (void)state;

    make_config(&cfg);
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);

    snprintf(archive, sizeof(archive), "%s/sample.zip", s_work_dir);
    make_zip(archive, false);

    run_stage(&ctx, &result, FILE_TYPE_ZIP, archive);
    assert_int_equal(s_child_count, 2);

    snprintf(root_dir, sizeof(root_dir), "%s/%llu", s_temp_dir,
             (unsigned long long)ctx.file_id);
    assert_true(dir_exists(root_dir));

    /* Root finishes but children are still queued: tree must survive */
    scan_unpack_release(&ctx);
    assert_true(dir_exists(root_dir));

    /* First child done: one still queued */
    scan_unpack_release(&s_children[0]);
    assert_true(dir_exists(root_dir));

    /* Last child: tree goes away */
    scan_unpack_release(&s_children[1]);
    assert_false(dir_exists(root_dir));

    /* Extra releases are no-ops, never a double free */
    scan_unpack_release(&s_children[1]);
    scan_unpack_release(&ctx);
}

static void test_cleanup_force_releases_queued_children(void **state)
{
    struct scan_unpack_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char archive[512];
    char root_dir[512];

    (void)state;

    make_config(&cfg);
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);

    snprintf(archive, sizeof(archive), "%s/sample.zip", s_work_dir);
    make_zip(archive, false);

    run_stage(&ctx, &result, FILE_TYPE_ZIP, archive);
    assert_int_equal(s_child_count, 2);

    snprintf(root_dir, sizeof(root_dir), "%s/%llu", s_temp_dir,
             (unsigned long long)ctx.file_id);
    assert_true(dir_exists(root_dir));

    /* SIGQUIT path: children never reach release() */
    scan_unpack_cleanup();
    assert_false(dir_exists(s_temp_dir));
}


/* ============================================================================
 * Recursion Tests (step 3)
 * ============================================================================ */

static void test_nested_zip_recurses_with_shared_budget(void **state)
{
    struct scan_unpack_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char archive[512];
    char root_dir[512];

    (void)state;

    make_config(&cfg);
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);

    snprintf(archive, sizeof(archive), "%s/outer.zip", s_work_dir);
    make_nested_zip(archive);

    run_stage(&ctx, &result, FILE_TYPE_ZIP, archive);
    assert_int_equal(s_child_count, 2);
    assert_string_equal(s_children[0].parent_entry, "e00000_inner.zip");

    /* Second level: the extracted inner zip goes through the same stage */
    s_capture_slot = 1;
    {
        struct scan_file_result inner_result;

        memset(&inner_result, 0, sizeof(inner_result));
        inner_result.magic_type_id = FILE_TYPE_ZIP;
        assert_int_equal(scan_unpack_run(&s_children[0], &inner_result),
                         DPI_SUCCESS);
    }

    assert_int_equal(s_child2_count, 2);
    /* Sequence numbers are per tree, not per level */
    assert_int_equal(s_children2[0].sub_id, 2);
    assert_int_equal(s_children2[1].sub_id, 3);
    assert_int_equal(s_children2[0].depth, 2);
    assert_int_equal(s_children2[0].parent_file_id, 42);
    /* Every level carries the same budget object and extraction root */
    assert_non_null(s_children2[0].budget);
    assert_true(s_children2[0].budget == s_children[0].budget);
    snprintf(root_dir, sizeof(root_dir), "%s/42", s_temp_dir);
    assert_true(strncmp(s_children2[0].path, root_dir, strlen(root_dir)) == 0);

    /* Release the whole tree level by level: the dir dies with the last ref */
    scan_unpack_release(&ctx);
    scan_unpack_release(&s_children[0]);
    scan_unpack_release(&s_children[1]);
    assert_true(dir_exists(root_dir));
    scan_unpack_release(&s_children2[0]);
    assert_true(dir_exists(root_dir));
    scan_unpack_release(&s_children2[1]);
    assert_false(dir_exists(root_dir));
}

static void test_depth_limit_stops_recursion(void **state)
{
    struct scan_unpack_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char archive[512];

    (void)state;

    make_config(&cfg);
    cfg.max_depth = 1;
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);

    snprintf(archive, sizeof(archive), "%s/outer.zip", s_work_dir);
    make_nested_zip(archive);

    run_stage(&ctx, &result, FILE_TYPE_ZIP, archive);
    assert_int_equal(s_child_count, 2);

    s_capture_slot = 1;
    {
        struct scan_file_result inner_result;

        memset(&inner_result, 0, sizeof(inner_result));
        inner_result.magic_type_id = FILE_TYPE_ZIP;
        assert_int_equal(scan_unpack_run(&s_children[0], &inner_result),
                         DPI_SUCCESS);
        assert_int_equal(s_child2_count, 0);
        assert_int_equal(inner_result.reason_count, 1);
        assert_string_equal(inner_result.reasons[0], "archive_depth_limit");
    }
}

static void test_cross_depth_entry_quota(void **state)
{
    struct scan_unpack_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char archive[512];

    (void)state;

    make_config(&cfg);
    cfg.max_entries = 2;
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);

    snprintf(archive, sizeof(archive), "%s/outer.zip", s_work_dir);
    make_nested_zip(archive);

    /* Level 1 consumes the whole quota: two children, no reason */
    run_stage(&ctx, &result, FILE_TYPE_ZIP, archive);
    assert_int_equal(s_child_count, 2);
    assert_int_equal(result.reason_count, 0);

    /* Level 2 inherits the exhausted budget instead of a fresh one */
    s_capture_slot = 1;
    {
        struct scan_file_result inner_result;

        memset(&inner_result, 0, sizeof(inner_result));
        inner_result.magic_type_id = FILE_TYPE_ZIP;
        assert_int_equal(scan_unpack_run(&s_children[0], &inner_result),
                         DPI_SUCCESS);
        assert_int_equal(s_child2_count, 0);
        assert_int_equal(inner_result.reason_count, 1);
        assert_string_equal(inner_result.reasons[0], "archive_entries_limit");
    }
}

static void test_startup_sweep_removes_stale_trees(void **state)
{
    struct scan_unpack_config cfg;
    char stale_dir[512];
    char stale_file[600];
    FILE *fp;

    (void)state;

    /* A previous run crashed: an extraction tree is still on disk */
    assert_int_equal(mkdir(s_temp_dir, 0700), 0);
    snprintf(stale_dir, sizeof(stale_dir), "%s/999", s_temp_dir);
    assert_int_equal(mkdir(stale_dir, 0700), 0);
    snprintf(stale_file, sizeof(stale_file), "%s/e00000_leftover.bin",
             stale_dir);
    fp = fopen(stale_file, "wb");
    assert_non_null(fp);
    fclose(fp);

    make_config(&cfg);
    assert_int_equal(scan_unpack_init(&cfg), DPI_SUCCESS);

    assert_false(dir_exists(stale_dir));
    assert_true(dir_exists(s_temp_dir));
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
        cmocka_unit_test_setup_teardown(test_cleanup_keeps_non_empty_root,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_run_is_silent_without_sink,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_run_rejects_null,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_stats_snapshot,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_zip_extracts_children,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_zip_traversal_is_flattened,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_tar_skips_non_regular_entries,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_gz_single_stream,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_plain_file_renamed_gz_is_unsupported,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_corrupt_zip_does_not_self_copy,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_non_archive_is_silent,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_entry_byte_cap_truncates,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_expansion_bomb_is_flagged,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_entry_quota_limits_children,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_sink_backpressure_stops_unpacking,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_release_lifecycle_removes_tree,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_cleanup_force_releases_queued_children,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_nested_zip_recurses_with_shared_budget,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_depth_limit_stops_recursion,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_cross_depth_entry_quota,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_startup_sweep_removes_stale_trees,
                                        setup, teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
