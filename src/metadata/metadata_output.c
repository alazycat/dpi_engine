/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * metadata_output.c - Structured Metadata JSONL Output
 */

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "metadata_output.h"
#include "common/file_compress.h"
#include "common/log.h"
#include "common/utils.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define META_OUT_PATH_LEN   512
/* base is META_OUT_PATH_LEN, and the rotation suffix ("<base>.r<seq>.jsonl")
 * is appended on top of it, so the full path buffer needs extra room. */
#define META_OUT_FULL_LEN   (META_OUT_PATH_LEN + 32)
#define META_OUT_BUF_SIZE   (64 * 1024)

/* ============================================================================
 * Internal State
 * ============================================================================ */

struct metadata_out_channel {
    FILE *fp;
    char path[META_OUT_FULL_LEN];
    char base[META_OUT_PATH_LEN];   /**< path without .jsonl/.r<seq>.jsonl suffix */
    uint64_t bytes_written;
    uint32_t rotate_seq;
    bool warned;
};

/* One channel per worker: only the owning worker lcore touches its FILE*,
 * init/cleanup run before workers start / after they stop, so no locking
 * is needed on the data plane. */
static struct metadata_out_channel g_out_channels[METADATA_OUTPUT_MAX_WORKERS];
static uint32_t g_out_workers;
static uint64_t g_out_rotate_bytes;
static bool g_out_compress;
static bool g_out_enabled;

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

void metadata_output_set_compress(bool enabled)
{
    g_out_compress = enabled;
    if (enabled) {
        (void)file_compress_async_init(64, 0);
    }
}

/* Build the channel path for the current rotate sequence */
static void channel_build_path(struct metadata_out_channel *ch)
{
    char base[META_OUT_PATH_LEN];

    /* Stack copy avoids -Wrestrict false positives on snprintf with
     * destination and source inside the same aggregate object */
    dpi_strlcpy(base, ch->base, sizeof(base));

    if (ch->rotate_seq == 0) {
        snprintf(ch->path, sizeof(ch->path), "%s.jsonl", base);
    } else {
        snprintf(ch->path, sizeof(ch->path), "%s.r%u.jsonl",
                 base, ch->rotate_seq);
    }
}

/* Flush and close the current file, then open the next sequence number.
 * On failure the channel disables itself (same as write failures). */
static void channel_rotate(struct metadata_out_channel *ch, uint32_t worker_id)
{
    fflush(ch->fp);
    fclose(ch->fp);
    ch->fp = NULL;
    ch->bytes_written = 0;
    ch->rotate_seq++;

    channel_build_path(ch);

    ch->fp = fopen(ch->path, "w");
    if (ch->fp == NULL) {
        if (!ch->warned) {
            LOG_WARN("Metadata output worker %u: cannot open %s for rotation, "
                     "channel disabled", worker_id, ch->path);
            ch->warned = true;
        }
    }
}

/* ============================================================================
 * Interface Implementation
 * ============================================================================ */

int metadata_output_init(const char *dir, uint32_t num_workers,
                         uint64_t rotate_bytes)
{
    char ts[16];
    time_t now;
    struct tm tmval;
    uint32_t i;

    /* Not configured: stay disabled, not an error */
    if (dir == NULL || dir[0] == '\0') {
        g_out_enabled = false;
        return DPI_SUCCESS;
    }

    if (num_workers == 0) {
        return -DPI_EINVAL;
    }
    if (num_workers > METADATA_OUTPUT_MAX_WORKERS) {
        num_workers = METADATA_OUTPUT_MAX_WORKERS;
    }

    now = time(NULL);
    localtime_r(&now, &tmval);
    strftime(ts, sizeof(ts), "%Y%m%d_%H%M%S", &tmval);

    for (i = 0; i < num_workers; i++) {
        FILE *fp;
        struct metadata_out_channel *ch = &g_out_channels[i];

        snprintf(ch->base, sizeof(ch->base),
                 "%s/metadata_w%u_%s", dir, i, ts);
        ch->rotate_seq = 0;
        ch->bytes_written = 0;
        channel_build_path(ch);

        fp = fopen(ch->path, "w");
        if (fp == NULL) {
            LOG_ERROR("Metadata output: cannot open %s", ch->path);
            metadata_output_cleanup();
            return -DPI_EINVAL;
        }

        /* Full buffering: channels are flushed periodically by workers */
        setvbuf(fp, NULL, _IOFBF, META_OUT_BUF_SIZE);
        ch->fp = fp;
    }

    g_out_workers = num_workers;
    g_out_rotate_bytes = rotate_bytes;
    g_out_enabled = true;

    LOG_INFO("Metadata output: %u file(s) in %s (rotate=%llu bytes)",
             num_workers, dir, (unsigned long long)rotate_bytes);

    return DPI_SUCCESS;
}

void metadata_output_write(uint32_t worker_id, const char *json)
{
    struct metadata_out_channel *ch;
    size_t len;

    if (!g_out_enabled || worker_id >= g_out_workers || json == NULL) {
        return;
    }

    ch = &g_out_channels[worker_id];
    if (ch->fp == NULL) {
        return;
    }

    len = strlen(json) + 1; /* record + newline */

    /* Size rotation: check before the write so files stay under the
     * threshold (a single oversized record still lands whole in a
     * fresh file). Rotation happens on the owning worker thread. */
    if (g_out_rotate_bytes > 0 &&
        ch->bytes_written + len > g_out_rotate_bytes) {
        channel_rotate(ch, worker_id);
        if (ch->fp == NULL) {
            return;
        }
    }

    if (fwrite(json, 1, len - 1, ch->fp) != len - 1 ||
        fputc('\n', ch->fp) == EOF) {
        if (!ch->warned) {
            LOG_WARN("Metadata output worker %u: write failed, channel disabled",
                     worker_id);
            ch->warned = true;
        }
        fclose(ch->fp);
        ch->fp = NULL;
        return;
    }

    ch->bytes_written += len;
}

void metadata_output_flush(uint32_t worker_id)
{
    if (!g_out_enabled || worker_id >= g_out_workers) {
        return;
    }

    if (g_out_channels[worker_id].fp != NULL) {
        fflush(g_out_channels[worker_id].fp);
    }
}

void metadata_output_flush_all(void)
{
    uint32_t i;

    for (i = 0; i < g_out_workers; i++) {
        metadata_output_flush(i);
    }
}

void metadata_output_cleanup(void)
{
    uint32_t i;

    for (i = 0; i < METADATA_OUTPUT_MAX_WORKERS; i++) {
        if (g_out_channels[i].fp != NULL) {
            fclose(g_out_channels[i].fp);
            g_out_channels[i].fp = NULL;
        }
        g_out_channels[i].path[0] = '\0';
        g_out_channels[i].base[0] = '\0';
        g_out_channels[i].bytes_written = 0;
        g_out_channels[i].rotate_seq = 0;
        g_out_channels[i].warned = false;
    }

    g_out_workers = 0;
    g_out_rotate_bytes = 0;
    g_out_enabled = false;
}

bool metadata_output_enabled(void)
{
    return g_out_enabled;
}

bool metadata_output_get_path(uint32_t worker_id, char *buf, size_t size)
{
    if (!g_out_enabled || worker_id >= g_out_workers ||
        buf == NULL || size == 0) {
        return false;
    }

    dpi_strlcpy(buf, g_out_channels[worker_id].path, size);

    return true;
}
