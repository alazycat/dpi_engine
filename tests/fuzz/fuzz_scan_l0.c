/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * fuzz_scan_l0.c - Fuzz target for the L0 detection stage
 *
 * Arbitrary bytes are written to a file and pushed through
 * scan_l0_run(): magic identification + the declared-type/extension
 * cross-check, sampled Shannon entropy (head/mid/tail for files above
 * the whole-read limit) and the digest reputation lookup.
 *
 * The filename extension comes from the input too, so the extension
 * comparison path is reachable; a tiny blacklist/whitelist pair is
 * loaded once so both lookup outcomes are exercised.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "fuzz_driver.h"
#include "scan/scan_l0.h"
#include "scan/scan_repute.h"
#include "common/utils.h"
#include "dpi_errno.h"

#define MAX_INPUT   (1024 * 1024)
#define WORK_BYTES  4096

/* Extensions picked by the input's first byte: covers known-magic names
 * (zip/png/exe), a magic-less name and a name without an extension */
static const char *const s_extensions[] = {
    "zip", "png", "exe", "pdf", "txt", "bin", "", "tar",
};

/* Declared MIME types pushed into the context: one matching, one
 * mismatching, one generic and one empty, chosen by the input. */
static const char *const s_declared[] = {
    "application/zip", "image/png", "text/plain", "",
    "application/octet-stream", "multipart/form-data; boundary=x",
};

static char s_work_dir[256];
static bool s_initialized;
static uint8_t s_md5[DPI_MD5_DIGEST_SIZE];
static char s_md5_hex[33];

static int init_once(void)
{
    char black[320];
    char white[320];
    FILE *fp;

    if (s_work_dir[0] == '\0') {
        if (snprintf(s_work_dir, sizeof(s_work_dir), "/tmp/dpi_fuzz_l0_%ld",
                     (long)getpid()) >= (int)sizeof(s_work_dir)) {
            return -1;
        }
    }
    if (mkdir(s_work_dir, 0700) != 0 && errno != EEXIST) {
        return -1;
    }

    snprintf(black, sizeof(black), "%s/black.txt", s_work_dir);
    snprintf(white, sizeof(white), "%s/white.txt", s_work_dir);

    fp = fopen(black, "w");
    if (fp == NULL) {
        return -1;
    }
    /* Digests of a couple of fixed payloads: blacklisted and whitelisted */
    fprintf(fp, "%s fuzz.trojan\n", "11111111111111111111111111111111");
    fclose(fp);

    fp = fopen(white, "w");
    if (fp == NULL) {
        return -1;
    }
    fprintf(fp, "%s fuzz.signed\n", "22222222222222222222222222222222");
    fclose(fp);

    if (scan_repute_init(black, white, 64) != DPI_SUCCESS) {
        return -1;
    }

    s_initialized = true;
    return 0;
}

int fuzz_one(const uint8_t *data, size_t size)
{
    struct scan_l0_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char path[512];
    const char *ext;
    const char *declared;
    FILE *fp;

    if (size == 0 || size > MAX_INPUT) {
        return 0;
    }
    if (!s_initialized && init_once() != 0) {
        return 0;
    }

    ext = s_extensions[data[0] % (sizeof(s_extensions) / sizeof(s_extensions[0]))];
    declared = s_declared[(size > 1 ? data[1] : 0) %
                          (sizeof(s_declared) / sizeof(s_declared[0]))];

    if (ext[0] != '\0') {
        snprintf(path, sizeof(path), "%s/blob.%s", s_work_dir, ext);
    } else {
        snprintf(path, sizeof(path), "%s/blob", s_work_dir);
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

    /* Half the inputs carry digests (reputation path), half do not */
    memset(&ctx, 0, sizeof(ctx));
    ctx.file_id = 1;
    ctx.size = (uint32_t)size;
    dpi_strlcpy(ctx.path, path, sizeof(ctx.path));
    dpi_strlcpy(ctx.declared_type, declared, sizeof(ctx.declared_type));
    if ((data[0] & 0x80) != 0) {
        dpi_md5(data, size, s_md5);
        dpi_digest_to_hex(s_md5, sizeof(s_md5), s_md5_hex);
        dpi_strlcpy(ctx.md5_hex, s_md5_hex, sizeof(ctx.md5_hex));
    }

    memset(&cfg, 0, sizeof(cfg));
    cfg.entropy_high = 7.5;
    cfg.magic_sample_kb = (size > 4096) ? 4 : 1;
    cfg.entropy_sample_mb = 1;
    cfg.scan_timeout_ms = 200;
    scan_l0_set_config(&cfg);

    memset(&result, 0, sizeof(result));
    (void)scan_l0_run(&ctx, &result);

    if (getenv("FUZZ_REPORT_STATS") != NULL) {
        fprintf(stderr,
                "[fuzz] l0: verdict=%d reasons=%d magic=%d entropy=%.2f\n",
                (int)result.verdict, result.reason_count,
                result.magic_type_id, result.entropy);
    }

    unlink(path);
    return 0;
}

/* ============================================================================
 * Built-in Seeds
 * ============================================================================ */

static uint8_t s_png[WORK_BYTES];
static uint8_t s_zip[WORK_BYTES];
static uint8_t s_high_entropy[WORK_BYTES];
static uint8_t s_text[WORK_BYTES];
static struct fuzz_seed s_seeds[4];
static bool s_seeds_ready;

void fuzz_get_builtin_seeds(const struct fuzz_seed **seeds, size_t *count)
{
    size_t i;

    if (!s_seeds_ready) {
        static const uint8_t png_hdr[] = { 0x89, 'P', 'N', 'G', '\r', '\n',
                                           0x1a, '\n' };
        static const uint8_t zip_hdr[] = { 'P', 'K', 0x03, 0x04 };

        memset(s_png, 0x41, sizeof(s_png));
        memcpy(s_png, png_hdr, sizeof(png_hdr));

        memset(s_zip, 0x00, sizeof(s_zip));
        memcpy(s_zip, zip_hdr, sizeof(zip_hdr));
        for (i = sizeof(zip_hdr); i < sizeof(s_zip); i += 2) {
            s_zip[i] = 'A';
            s_zip[i + 1] = 'B';
        }

        for (i = 0; i < sizeof(s_high_entropy); i++) {
            s_high_entropy[i] = (uint8_t)((i * 1103515245u + 12345u) >> 16);
        }

        memcpy(s_text, "GET / HTTP/1.1\r\nHost: fuzz\r\n\r\n", 30);

        s_seeds[0].data = s_png;
        s_seeds[0].size = sizeof(s_png);
        s_seeds[1].data = s_zip;
        s_seeds[1].size = sizeof(s_zip);
        s_seeds[2].data = s_high_entropy;
        s_seeds[2].size = sizeof(s_high_entropy);
        s_seeds[3].data = s_text;
        s_seeds[3].size = 30;

        s_seeds_ready = true;
    }

    *seeds = s_seeds;
    *count = sizeof(s_seeds) / sizeof(s_seeds[0]);
}

#ifdef FUZZ_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    (void)fuzz_one(data, size);
    return 0;
}
#endif
