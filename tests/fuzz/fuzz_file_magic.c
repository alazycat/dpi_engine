/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * fuzz_file_magic.c - Fuzz target for the magic-number table
 *
 * The table has signatures at non-zero offsets (TAR at 257, some Mach-O
 * variants), masked comparisons and a text/JSON heuristic behind them, so
 * the interesting failure mode is a read past a short buffer. The target
 * also drives the two string lookups (extension, MIME) with a bounded,
 * NUL-terminated copy of the input.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fuzz_driver.h"
#include "filexfer/file_magic.h"

#define MAX_LOOKUP_LEN 63

int fuzz_one(const uint8_t *data, size_t size)
{
    const file_type_info_t *info;
    uint32_t len;
    uint32_t offset = 0;
    uint32_t i;

    if (size == 0) {
        return 0;
    }
    len = (uint32_t)size;

    info = file_magic_identify(data, len);
    (void)file_magic_identify_ex(data, len, &offset);

    /* Rotate through the type table from the input, so every id gets
     * exercised across a run rather than only the ones that match */
    for (i = 0; i < 4; i++) {
        file_type_id_t id =
            (file_type_id_t)(((uint32_t)data[0] * 31u + i * 17u) %
                             (uint32_t)FILE_TYPE_MAX);

        (void)file_magic_check_type(data, len, id);
        (void)file_magic_get_info(id);
    }
    (void)file_magic_get_info(FILE_TYPE_UNKNOWN);
    (void)file_magic_get_info(FILE_TYPE_MAX);

    /* String lookups: bound the copy and terminate it, exactly like the
     * real callers do with a filename suffix / MIME header */
    {
        char text[MAX_LOOKUP_LEN + 1];
        size_t copy = (size < MAX_LOOKUP_LEN) ? size : MAX_LOOKUP_LEN;

        memcpy(text, data, copy);
        text[copy] = '\0';
        (void)file_magic_by_extension(text);
        (void)file_magic_by_mime_type(text);
        (void)file_magic_by_extension(text + 1);   /* leading-dot path */
    }

    if (getenv("FUZZ_REPORT_STATS") != NULL) {
        fprintf(stderr, "[fuzz] magic: len=%u id=%d name=%s offset=%u\n", len,
                info != NULL ? (int)info->type_id : -1,
                info != NULL ? info->name : "(none)", offset);
    }

    return 0;
}

/* ============================================================================
 * Built-in Seeds
 * ============================================================================ */

static uint8_t s_tar[512];
static uint8_t s_mz[128];
static uint8_t s_json[64];

static const uint8_t s_png[] = { 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a };
static const uint8_t s_pdf[] = { '%', 'P', 'D', 'F', '-', '1', '.', '7' };
static const uint8_t s_text[] = "plain text, no magic at all\n";
static const uint8_t s_xml[] = "<?xml version=\"1.0\"?><a/>";
static const uint8_t s_short[] = { 0xff };

static struct fuzz_seed s_seeds[8];
static bool s_seeds_ready;

void fuzz_get_builtin_seeds(const struct fuzz_seed **seeds, size_t *count)
{
    if (!s_seeds_ready) {
        /* TAR: the "ustar" marker sits at offset 257 */
        memset(s_tar, 0, sizeof(s_tar));
        memcpy(s_tar + 257, "ustar", 5);

        /* PE: "MZ" at 0 and the PE header pointer at 0x3c */
        memset(s_mz, 0, sizeof(s_mz));
        s_mz[0] = 'M';
        s_mz[1] = 'Z';
        s_mz[0x3c] = 0x40;

        memset(s_json, ' ', sizeof(s_json));
        memcpy(s_json, "{\"key\": \"value\"}", 17);

        s_seeds[0].data = s_png;
        s_seeds[0].size = sizeof(s_png);
        s_seeds[1].data = s_pdf;
        s_seeds[1].size = sizeof(s_pdf);
        s_seeds[2].data = s_tar;
        s_seeds[2].size = sizeof(s_tar);
        s_seeds[3].data = s_mz;
        s_seeds[3].size = sizeof(s_mz);
        s_seeds[4].data = s_json;
        s_seeds[4].size = sizeof(s_json);
        s_seeds[5].data = s_xml;
        s_seeds[5].size = sizeof(s_xml) - 1;
        s_seeds[6].data = s_text;
        s_seeds[6].size = sizeof(s_text) - 1;
        s_seeds[7].data = s_short;
        s_seeds[7].size = sizeof(s_short);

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
