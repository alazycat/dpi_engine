/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * fuzz_scan_unpack.c - Fuzz target for the L2 archive unpacking stage
 *
 * Input: raw bytes treated as an archive candidate (zip/tar/gz/bz2/xz/7z/
 * rar, or garbage). The stage identifies the format itself, so the target
 * leaves result.magic_type_id at 0 to exercise the header-probe path too.
 * Extracted children are scanned recursively through the same stage (the
 * sink does it) so nested-archive handling is covered as well.
 *
 * Guards are configured far tighter than production defaults: the point
 * is to find parser/crash bugs, not to expend fuzzing time on 64 MB
 * extractions.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <archive.h>
#include <archive_entry.h>

#include "fuzz_driver.h"
#include "scan/scan_unpack.h"
#include "common/utils.h"
#include "dpi_errno.h"

/* ============================================================================
 * Harness Configuration
 * ============================================================================ */

#define FUZZ_MAX_INPUT       (1024 * 1024)
#define FUZZ_MAX_DEPTH       2
#define FUZZ_MAX_ENTRIES     8
#define FUZZ_MAX_BYTES       (1024 * 1024)
#define FUZZ_MAX_ENTRY_BYTES (128 * 1024)
#define FUZZ_MAX_RATIO       32
#define FUZZ_TIMEOUT_MS      200

/* ============================================================================
 * Sink: scan the child through the same stage, then release it
 * ============================================================================ */

static int fuzz_sink(const struct scan_file_ctx *child, void *user)
{
    struct scan_file_result nested;

    (void)user;

    if (child->depth < FUZZ_MAX_DEPTH) {
        memset(&nested, 0, sizeof(nested));
        (void)scan_unpack_run(child, &nested);
    }

    /* Balance the reference the stage took before submitting */
    scan_unpack_release(child);

    return DPI_SUCCESS;
}

/* ============================================================================
 * Target
 * ============================================================================ */

int fuzz_one(const uint8_t *data, size_t size)
{
    char base[128];
    char temp[192];
    char path[512];
    struct scan_unpack_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    FILE *fp;

    if (size == 0 || size > FUZZ_MAX_INPUT) {
        return 0;
    }

    /* A per-child base dir keeps forked runs from sharing state */
    if (snprintf(base, sizeof(base), "/tmp/dpi_fuzz_unpack_%ld",
                 (long)getpid()) >= (int)sizeof(base)) {
        return 0;
    }
    snprintf(temp, sizeof(temp), "%s/l2", base);
    snprintf(path, sizeof(path), "%s/input.bin", base);

    if (mkdir(base, 0700) != 0 && errno != EEXIST) {
        return 0;
    }

    fp = fopen(path, "wb");
    if (fp == NULL) {
        return 0;
    }
    if (fwrite(data, 1, size, fp) != size) {
        fclose(fp);
        return 0;
    }
    fclose(fp);

    memset(&cfg, 0, sizeof(cfg));
    cfg.temp_dir = temp;
    cfg.max_depth = FUZZ_MAX_DEPTH;
    cfg.max_entries = FUZZ_MAX_ENTRIES;
    cfg.max_bytes = FUZZ_MAX_BYTES;
    cfg.max_entry_bytes = FUZZ_MAX_ENTRY_BYTES;
    cfg.max_ratio = FUZZ_MAX_RATIO;
    cfg.flag_encrypted = true;
    cfg.scan_timeout_ms = FUZZ_TIMEOUT_MS;

    if (scan_unpack_init(&cfg) == DPI_SUCCESS) {
        scan_unpack_set_submit(fuzz_sink, NULL);

        memset(&ctx, 0, sizeof(ctx));
        ctx.file_id = 1;
        ctx.flow_id = 1;
        dpi_strlcpy(ctx.path, path, sizeof(ctx.path));

        memset(&result, 0, sizeof(result));
        (void)scan_unpack_run(&ctx, &result);
        scan_unpack_release(&ctx);

        /* Harness self-check (docs/FUZZING.md): proves the input really
         * reached the extraction paths instead of being rejected early */
        if (getenv("FUZZ_REPORT_STATS") != NULL) {
            struct scan_unpack_stats st;

            scan_unpack_get_stats(&st);
            fprintf(stderr,
                    "[fuzz] stats: identified=%llu unpacked=%llu "
                    "children=%llu dropped=%llu skipped=%llu bytes=%llu "
                    "bombs=%llu encrypted=%llu truncated=%llu errors=%llu\n",
                    (unsigned long long)st.archives_identified,
                    (unsigned long long)st.archives_unpacked,
                    (unsigned long long)st.children_queued,
                    (unsigned long long)st.children_dropped,
                    (unsigned long long)st.entries_skipped,
                    (unsigned long long)st.bytes_extracted,
                    (unsigned long long)st.bombs,
                    (unsigned long long)st.encrypted,
                    (unsigned long long)st.truncated,
                    (unsigned long long)st.errors);
        }

        scan_unpack_cleanup();
    }

    unlink(path);
    rmdir(base);

    return 0;
}

/* ============================================================================
 * Built-in Seeds
 * ============================================================================ */

#define SEED_BUF 16384

static uint8_t s_zip[SEED_BUF];
static uint8_t s_zip_nested[SEED_BUF];
static uint8_t s_zip_trunc[SEED_BUF];
static uint8_t s_tar[SEED_BUF];
static uint8_t s_gz[SEED_BUF];
static uint8_t s_bad_hdr[8] = { 'P', 'K', 0x03, 0x04, 0x5a, 0x5a, 0x5a, 0x5a };

static struct fuzz_seed s_seeds[6];
static size_t s_seed_count;
static bool s_seeds_ready;

static struct archive *writer_to_memory(uint8_t *buf, size_t cap, size_t *used,
                                        bool use_zip, bool use_gzip)
{
    struct archive *a = archive_write_new();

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
    if (archive_write_open_memory(a, buf, cap, used) != ARCHIVE_OK) {
        archive_write_free(a);
        return NULL;
    }
    return a;
}

static void add_entry(struct archive *a, const char *name, mode_t type,
                      const void *data, size_t len, const char *link)
{
    struct archive_entry *e = archive_entry_new();

    if (e == NULL) {
        return;
    }
    archive_entry_set_pathname(e, name);
    archive_entry_set_filetype(e, type);
    archive_entry_set_perm(e, 0644);
    archive_entry_set_size(e, (la_int64_t)len);
    if (link != NULL) {
        archive_entry_set_symlink(e, link);
    }
    if (archive_write_header(a, e) == ARCHIVE_OK && type == AE_IFREG && len > 0) {
        (void)archive_write_data(a, data, len);
    }
    archive_entry_free(e);
}

static size_t build_zip(uint8_t *buf, size_t cap)
{
    size_t used = 0;
    struct archive *a = writer_to_memory(buf, cap, &used, true, false);

    if (a == NULL) {
        return 0;
    }
    add_entry(a, "a.txt", AE_IFREG, "hello", 5, NULL);
    add_entry(a, "../../etc/passwd", AE_IFREG, "root:x:0:0", 9, NULL);
    add_entry(a, "empty", AE_IFREG, "", 0, NULL);
    archive_write_close(a);
    archive_write_free(a);
    return used;
}

static size_t build_tar(uint8_t *buf, size_t cap)
{
    size_t used = 0;
    struct archive *a = writer_to_memory(buf, cap, &used, false, false);

    if (a == NULL) {
        return 0;
    }
    add_entry(a, "top.txt", AE_IFREG, "tar payload", 11, NULL);
    add_entry(a, "link", AE_IFLNK, NULL, 0, "/etc/passwd");
    add_entry(a, "dir/", AE_IFDIR, NULL, 0, NULL);
    archive_write_close(a);
    archive_write_free(a);
    return used;
}

static size_t build_gz(uint8_t *buf, size_t cap)
{
    size_t used = 0;
    struct archive *a = writer_to_memory(buf, cap, &used, false, true);

    if (a == NULL) {
        return 0;
    }
    add_entry(a, "data", AE_IFREG, "hello", 5, NULL);
    archive_write_close(a);
    archive_write_free(a);
    return used;
}

static size_t build_nested_zip(uint8_t *buf, size_t cap)
{
    uint8_t inner[SEED_BUF];
    size_t inner_len = build_zip(inner, sizeof(inner));
    size_t used = 0;
    struct archive *a;

    if (inner_len == 0) {
        return 0;
    }

    a = writer_to_memory(buf, cap, &used, true, false);
    if (a == NULL) {
        return 0;
    }
    add_entry(a, "inner.zip", AE_IFREG, inner, inner_len, NULL);
    add_entry(a, "top.txt", AE_IFREG, "top", 3, NULL);
    archive_write_close(a);
    archive_write_free(a);
    return used;
}

void fuzz_get_builtin_seeds(const struct fuzz_seed **seeds, size_t *count)
{
    if (!s_seeds_ready) {
        size_t zip_len = build_zip(s_zip, sizeof(s_zip));
        size_t nested_len = build_nested_zip(s_zip_nested,
                                             sizeof(s_zip_nested));
        size_t tar_len = build_tar(s_tar, sizeof(s_tar));
        size_t gz_len = build_gz(s_gz, sizeof(s_gz));
        size_t trunc_len = (zip_len > 48) ? zip_len - 32 : zip_len;

        if (zip_len > 0) {
            memcpy(s_zip_trunc, s_zip, trunc_len);
        }

        s_seed_count = 0;
        if (zip_len > 0) {
            s_seeds[s_seed_count].data = s_zip;
            s_seeds[s_seed_count].size = zip_len;
            s_seed_count++;
        }
        if (nested_len > 0) {
            s_seeds[s_seed_count].data = s_zip_nested;
            s_seeds[s_seed_count].size = nested_len;
            s_seed_count++;
        }
        if (tar_len > 0) {
            s_seeds[s_seed_count].data = s_tar;
            s_seeds[s_seed_count].size = tar_len;
            s_seed_count++;
        }
        if (gz_len > 0) {
            s_seeds[s_seed_count].data = s_gz;
            s_seeds[s_seed_count].size = gz_len;
            s_seed_count++;
        }
        if (trunc_len > 0) {
            s_seeds[s_seed_count].data = s_zip_trunc;
            s_seeds[s_seed_count].size = trunc_len;
            s_seed_count++;
        }
        /* Header-only fragment: the "corrupt archive" shape */
        s_seeds[s_seed_count].data = s_bad_hdr;
        s_seeds[s_seed_count].size = sizeof(s_bad_hdr);
        s_seed_count++;

        s_seeds_ready = true;
    }

    *seeds = s_seeds;
    *count = s_seed_count;
}

/* ============================================================================
 * libFuzzer entry point (clang builds, see docs/FUZZING.md)
 * ============================================================================ */

#ifdef FUZZ_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    (void)fuzz_one(data, size);
    return 0;
}
#endif
