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
#include "common/output_sink.h"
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

static struct output_sink *g_sink;
static uint32_t g_out_workers;
static bool g_out_enabled;

/* Backend selection (set before init; defaults to files) */
static enum output_backend g_out_backend = OUTPUT_BACKEND_NONE;
static bool g_out_compress;
static char g_out_syslog_target[256];
static char g_out_syslog_tag[64];
static int g_out_syslog_facility;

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

void metadata_output_set_backend(enum output_backend backend,
                                 const char *syslog_target,
                                 const char *syslog_tag, int facility)
{
    g_out_backend = backend;
    g_out_syslog_facility = facility;
    dpi_strlcpy(g_out_syslog_target,
                syslog_target != NULL ? syslog_target : "",
                sizeof(g_out_syslog_target));
    dpi_strlcpy(g_out_syslog_tag, syslog_tag != NULL ? syslog_tag : "",
                sizeof(g_out_syslog_tag));
}

/* ============================================================================
 * Interface Implementation
 * ============================================================================ */

int metadata_output_init(const char *dir, uint32_t num_workers,
                         uint64_t rotate_bytes)
{
    struct output_sink_config cfg;
    enum output_backend backend;

    if (g_sink != NULL) {
        output_sink_destroy(g_sink);
        g_sink = NULL;
    }
    g_out_enabled = false;
    g_out_workers = 0;

    /* Not configured: stay disabled, not an error. The syslog backend is
     * the exception - it needs no directory. */
    if ((dir == NULL || dir[0] == '\0') &&
        g_out_backend != OUTPUT_BACKEND_SYSLOG) {
        return DPI_SUCCESS;
    }
    if (num_workers == 0) {
        return -DPI_EINVAL;
    }
    if (num_workers > METADATA_OUTPUT_MAX_WORKERS) {
        num_workers = METADATA_OUTPUT_MAX_WORKERS;
    }

    /* An explicit backend wins; otherwise a directory means files. */
    backend = (g_out_backend == OUTPUT_BACKEND_NONE) ? OUTPUT_BACKEND_FILE
                                                     : g_out_backend;

    memset(&cfg, 0, sizeof(cfg));
    cfg.backend = backend;
    cfg.channel = "metadata";
    cfg.file_prefix = "metadata";
    cfg.dir = dir;
    cfg.rotate_bytes = rotate_bytes;
    cfg.compress = g_out_compress;
    cfg.compress_min_age_s = 300;
    cfg.syslog.target = g_out_syslog_target;
    cfg.syslog.tag = g_out_syslog_tag;
    cfg.syslog.facility = g_out_syslog_facility;
    cfg.num_workers = num_workers;

    g_sink = output_sink_create(&cfg);
    if (g_sink == NULL) {
        LOG_ERROR("Metadata output: cannot open %u channel(s) in %s",
                  num_workers, dir != NULL ? dir : "(syslog)");
        return -DPI_EINVAL;
    }

    g_out_workers = num_workers;
    g_out_enabled = true;
    return DPI_SUCCESS;
}

void metadata_output_write(uint32_t worker_id, const char *json)
{
    if (!g_out_enabled || worker_id >= g_out_workers || json == NULL) {
        return;
    }
    (void)output_sink_write(g_sink, worker_id, json, strlen(json));
}

void metadata_output_flush(uint32_t worker_id)
{
    if (!g_out_enabled || worker_id >= g_out_workers) {
        return;
    }
    /* Only this worker touches its own stdio buffer */
    output_sink_flush_worker(g_sink, worker_id);
}

void metadata_output_flush_all(void)
{
    output_sink_flush(g_sink);
}

void metadata_output_cleanup(void)
{
    output_sink_destroy(g_sink);
    g_sink = NULL;
    g_out_workers = 0;
    g_out_enabled = false;
}

bool metadata_output_enabled(void)
{
    return g_out_enabled;
}

bool metadata_output_get_path(uint32_t worker_id, char *buf, size_t size)
{
    if (!g_out_enabled || worker_id >= g_out_workers) {
        return false;
    }
    return output_sink_worker_path(g_sink, worker_id, buf, size);
}
