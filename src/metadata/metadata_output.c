/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * metadata_output.c - Structured Metadata JSONL Output
 */

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "metadata_output.h"
#include "common/log.h"
#include "common/utils.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define META_OUT_PATH_LEN   512
#define META_OUT_BUF_SIZE   (64 * 1024)

/* ============================================================================
 * Internal State
 * ============================================================================ */

struct metadata_out_channel {
    FILE *fp;
    char path[META_OUT_PATH_LEN];
    bool warned;
};

/* One channel per worker: only the owning worker lcore touches its FILE*,
 * init/cleanup run before workers start / after they stop, so no locking
 * is needed on the data plane. */
static struct metadata_out_channel g_out_channels[METADATA_OUTPUT_MAX_WORKERS];
static uint32_t g_out_workers;
static bool g_out_enabled;

/* ============================================================================
 * Interface Implementation
 * ============================================================================ */

int metadata_output_init(const char *dir, uint32_t num_workers)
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

        snprintf(g_out_channels[i].path, sizeof(g_out_channels[i].path),
                 "%s/metadata_w%u_%s.jsonl", dir, i, ts);

        fp = fopen(g_out_channels[i].path, "w");
        if (fp == NULL) {
            LOG_ERROR("Metadata output: cannot open %s", g_out_channels[i].path);
            metadata_output_cleanup();
            return -DPI_EINVAL;
        }

        /* Full buffering: channels are flushed periodically by workers */
        setvbuf(fp, NULL, _IOFBF, META_OUT_BUF_SIZE);
        g_out_channels[i].fp = fp;
    }

    g_out_workers = num_workers;
    g_out_enabled = true;

    LOG_INFO("Metadata output: %u file(s) in %s", num_workers, dir);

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

    len = strlen(json);
    if (fwrite(json, 1, len, ch->fp) != len || fputc('\n', ch->fp) == EOF) {
        if (!ch->warned) {
            LOG_WARN("Metadata output worker %u: write failed, channel disabled",
                     worker_id);
            ch->warned = true;
        }
        fclose(ch->fp);
        ch->fp = NULL;
    }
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
        g_out_channels[i].warned = false;
    }

    g_out_workers = 0;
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
