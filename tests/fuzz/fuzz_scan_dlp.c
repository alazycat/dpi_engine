/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * fuzz_scan_dlp.c - Fuzz target for the L3 sensitive data scanners
 *
 * The L3 matchers are hand-written byte scanners (design §2 D1), so the
 * two things worth fuzzing are bounds handling around a match and the
 * validators (ID checksum, Luhn, date) rejecting near-misses without
 * reading past the buffer.
 *
 * The input's last byte picks the magic type reported by L0, which
 * exercises both the "binary category short-circuit" and the text gate.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "fuzz_driver.h"
#include "scan/scan_dlp.h"
#include "common/utils.h"
#include "dpi_errno.h"
#include "filexfer/file_magic.h"

#define MAX_INPUT (256 * 1024)

static char s_dir[192];
static char s_path[256];
static bool s_ready;

static bool init_once(void)
{
    struct scan_dlp_config cfg;
    char keywords[256];
    FILE *fp;

    if (s_dir[0] == '\0') {
        if (snprintf(s_dir, sizeof(s_dir), "/tmp/dpi_fuzz_dlp_%ld",
                     (long)getpid()) >= (int)sizeof(s_dir)) {
            return false;
        }
        if (snprintf(s_path, sizeof(s_path), "%s/blob", s_dir) >=
            (int)sizeof(s_path)) {
            return false;
        }
        if (snprintf(keywords, sizeof(keywords), "%s/keywords", s_dir) >=
            (int)sizeof(keywords)) {
            return false;
        }
    } else if (snprintf(keywords, sizeof(keywords), "%s/keywords", s_dir) >=
               (int)sizeof(keywords)) {
        return false;
    }

    if (mkdir(s_dir, 0700) != 0 && errno != EEXIST) {
        return false;
    }

    fp = fopen(keywords, "w");
    if (fp == NULL) {
        return false;
    }
    fprintf(fp, "FuzzSecretKeyword\nACME-CONFIDENTIAL\n");
    fclose(fp);

    memset(&cfg, 0, sizeof(cfg));
    cfg.rules = NULL; /* all built-in rules */
    cfg.keywords_path = keywords;
    cfg.max_bytes = 64 * 1024;
    cfg.max_hits = 32;
    cfg.flag_suspicious = true;
    cfg.scan_timeout_ms = 100;

    s_ready = (scan_dlp_init(&cfg) == DPI_SUCCESS);
    return s_ready;
}

int fuzz_one(const uint8_t *data, size_t size)
{
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    FILE *fp;
    size_t content_len;
    int magic;

    if (size < 2 || size > MAX_INPUT) {
        return 0;
    }
    if (!s_ready && !init_once()) {
        return 0;
    }

    /* Last byte is the knob (magic type), the rest is the payload */
    content_len = size - 1;

    fp = fopen(s_path, "wb");
    if (fp == NULL) {
        return 0;
    }
    if (fwrite(data, 1, content_len, fp) != content_len) {
        fclose(fp);
        return 0;
    }
    fclose(fp);

    /* Magic type from the input: exercises the binary short-circuit, the
     * text gate and the "unknown" path */
    switch (data[size - 1] % 4) {
    case 0:
        magic = 0;                        /* unknown: text gate decides */
        break;
    case 1:
        magic = FILE_TYPE_TXT;            /* text */
        break;
    case 2:
        magic = FILE_TYPE_ZIP;            /* binary: stage must skip */
        break;
    default:
        magic = FILE_TYPE_EXE;            /* binary */
        break;
    }

    memset(&ctx, 0, sizeof(ctx));
    ctx.file_id = 1;
    ctx.size = (uint32_t)content_len;
    dpi_strlcpy(ctx.path, s_path, sizeof(ctx.path));

    memset(&result, 0, sizeof(result));
    result.magic_type_id = magic;

    (void)scan_dlp_run(&ctx, &result);

    if (getenv("FUZZ_REPORT_STATS") != NULL) {
        struct scan_dlp_stats st;

        scan_dlp_get_stats(&st);
        fprintf(stderr,
                "[fuzz] dlp: magic=%d hits=%u reasons=%d scanned=%llu"
                " binary_skipped=%llu\n",
                magic, result.dlp_hits, result.reason_count,
                (unsigned long long)st.files_scanned,
                (unsigned long long)st.binary_skipped);
    }

    return 0;
}

/* ============================================================================
 * Built-in Seeds
 * ============================================================================ */

static const uint8_t s_seed_text[] =
    "name,email,id,card\n"
    "alice,alice@example.com,11010519491231002X,4111111111111111\n"
    "bob,bob@example.org,110105194912310026,4111111111111112\n"
    "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
    "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n"
    "password: hunter2hunter2\n"
    "mentions fuzzsecretkeyword here\n";

static const uint8_t s_seed_binary[] = {
    0x7f, 'E', 'L', 'F', 0x00, 0x41, 'K', 'I', 'A', 'A', 'B', 'C', 'D',
    'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 0x00,
    'a', '@', 'b', '.', 'c', 'o', 0x00,
    0x02, /* knob: L0 says ZIP -> stage must skip without reading */
};

static const uint8_t s_seed_edge[] =
    "a@b.c@d.ee ff@gg.hh 4111111111111111 4111111111111112 "
    "11010519491231002X110105194912310026 AKIA1234567890123456 "
    "x.x@y.z";

static struct fuzz_seed s_seeds[3];
static uint8_t s_copy_text[sizeof(s_seed_text) + 1];
static uint8_t s_copy_edge[sizeof(s_seed_edge) + 1];

void fuzz_get_builtin_seeds(const struct fuzz_seed **seeds, size_t *count)
{
    /* Append the knob byte: 1 = L0 says text, 0 = unknown (gate decides) */
    memcpy(s_copy_text, s_seed_text, sizeof(s_seed_text) - 1);
    s_copy_text[sizeof(s_seed_text) - 1] = 0x01;

    memcpy(s_copy_edge, s_seed_edge, sizeof(s_seed_edge) - 1);
    s_copy_edge[sizeof(s_seed_edge) - 1] = 0x00;

    s_seeds[0].data = s_copy_text;
    s_seeds[0].size = sizeof(s_seed_text);
    s_seeds[1].data = s_seed_binary;
    s_seeds[1].size = sizeof(s_seed_binary);
    s_seeds[2].data = s_copy_edge;
    s_seeds[2].size = sizeof(s_seed_edge);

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
