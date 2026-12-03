/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * fr_output.c - File Restore Structured JSONL Output
 */

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "fr_output.h"
#include "common/log.h"
#include "common/utils.h"
#include "dpi_const.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define FR_OUT_PATH_LEN     512
#define FR_OUT_BUF_SIZE     (64 * 1024)

/* ============================================================================
 * Internal State
 * ============================================================================ */

/* Single consumer thread (file restore process main loop): no locking. */
static FILE *g_fr_out_fp;
static char g_fr_out_path[FR_OUT_PATH_LEN];
static bool g_fr_out_warned;
static bool g_fr_out_enabled;

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

static const char *reason_name(fr_output_reason_t reason)
{
    switch (reason) {
    case FR_OUTPUT_REASON_END:
        return "end";
    case FR_OUTPUT_REASON_TIMEOUT:
        return "timeout";
    case FR_OUTPUT_REASON_FLOW_EXPIRE:
        return "flow_expire";
    default:
        return "unknown";
    }
}

static void append_timestamp(char *buf, size_t size)
{
    time_t now;
    struct tm tmval;

    now = time(NULL);
    localtime_r(&now, &tmval);
    strftime(buf, size, "%Y-%m-%dT%H:%M:%S", &tmval);
}

/* ============================================================================
 * Interface Implementation
 * ============================================================================ */

int fr_output_init(const char *dir)
{
    char ts[16];
    time_t now;
    struct tm tmval;
    FILE *fp;

    /* Not configured: stay disabled, not an error */
    if (dir == NULL || dir[0] == '\0') {
        g_fr_out_enabled = false;
        return DPI_SUCCESS;
    }

    now = time(NULL);
    localtime_r(&now, &tmval);
    strftime(ts, sizeof(ts), "%Y%m%d_%H%M%S", &tmval);

    snprintf(g_fr_out_path, sizeof(g_fr_out_path),
             "%s/file_restore_%s.jsonl", dir, ts);

    fp = fopen(g_fr_out_path, "w");
    if (fp == NULL) {
        LOG_ERROR("File restore output: cannot open %s", g_fr_out_path);
        g_fr_out_path[0] = '\0';
        g_fr_out_enabled = false;
        return -DPI_EINVAL;
    }

    /* Full buffering: flushed periodically by the main loop */
    setvbuf(fp, NULL, _IOFBF, FR_OUT_BUF_SIZE);
    g_fr_out_fp = fp;
    g_fr_out_warned = false;
    g_fr_out_enabled = true;

    LOG_INFO("File restore output: %s", g_fr_out_path);

    return DPI_SUCCESS;
}

void fr_output_file_event(uint64_t file_id, uint64_t flow_id,
                          const char *filepath, const char *content_type,
                          uint32_t size,
                          bool success, bool integrity_ok,
                          fr_output_reason_t reason,
                          const uint8_t md5[DPI_MD5_DIGEST_SIZE],
                          const uint8_t sha256[DPI_SHA256_DIGEST_SIZE])
{
    char ts[32];
    char path_esc[FR_OUT_PATH_LEN];
    char ct_esc[DPI_MAX_CONTENT_TYPE_LEN * 2 + 1];
    char md5_hex[DPI_MD5_DIGEST_SIZE * 2 + 1];
    char sha256_hex[DPI_SHA256_DIGEST_SIZE * 2 + 1];
    char line[FR_OUT_PATH_LEN + DPI_MAX_CONTENT_TYPE_LEN * 2 + 256];
    int n;
    size_t len;

    if (!g_fr_out_enabled || g_fr_out_fp == NULL) {
        return;
    }

    append_timestamp(ts, sizeof(ts));

    if (filepath != NULL) {
        dpi_json_escape(filepath, path_esc, sizeof(path_esc));
    } else {
        path_esc[0] = '\0';
    }

    /* Content type originates from the transport layer: escape like path */
    if (content_type != NULL) {
        dpi_json_escape(content_type, ct_esc, sizeof(ct_esc));
    } else {
        ct_esc[0] = '\0';
    }

    if (success && md5 != NULL) {
        dpi_digest_to_hex(md5, DPI_MD5_DIGEST_SIZE, md5_hex);
    } else {
        md5_hex[0] = '\0';
    }
    if (success && sha256 != NULL) {
        dpi_digest_to_hex(sha256, DPI_SHA256_DIGEST_SIZE, sha256_hex);
    } else {
        sha256_hex[0] = '\0';
    }

    n = snprintf(line, sizeof(line),
                 "{\"ts\":\"%s\",\"event\":\"%s\",\"reason\":\"%s\","
                 "\"file_id\":%lu,\"flow_id\":%lu,\"path\":\"%s\","
                 "\"content_type\":\"%s\","
                 "\"size\":%u,\"integrity_ok\":%s",
                 ts, success ? "complete" : "failed", reason_name(reason),
                 (unsigned long)file_id, (unsigned long)flow_id,
                 path_esc, ct_esc, size, integrity_ok ? "true" : "false");
    if (n < 0 || (size_t)n >= sizeof(line)) {
        return;
    }

    if (md5_hex[0] != '\0') {
        n += snprintf(line + n, sizeof(line) - (size_t)n,
                      ",\"md5\":\"%s\"", md5_hex);
        if (n < 0 || (size_t)n >= sizeof(line)) {
            return;
        }
    }
    if (sha256_hex[0] != '\0') {
        n += snprintf(line + n, sizeof(line) - (size_t)n,
                      ",\"sha256\":\"%s\"", sha256_hex);
        if (n < 0 || (size_t)n >= sizeof(line)) {
            return;
        }
    }
    n += snprintf(line + n, sizeof(line) - (size_t)n, "}\n");
    if (n < 0 || (size_t)n >= sizeof(line)) {
        return;
    }

    len = strlen(line);
    if (fwrite(line, 1, len, g_fr_out_fp) != len) {
        if (!g_fr_out_warned) {
            LOG_WARN("File restore output: write failed, channel disabled");
            g_fr_out_warned = true;
        }
        fclose(g_fr_out_fp);
        g_fr_out_fp = NULL;
    }
}

void fr_output_flush(void)
{
    if (g_fr_out_enabled && g_fr_out_fp != NULL) {
        fflush(g_fr_out_fp);
    }
}

void fr_output_cleanup(void)
{
    if (g_fr_out_fp != NULL) {
        fclose(g_fr_out_fp);
        g_fr_out_fp = NULL;
    }
    g_fr_out_path[0] = '\0';
    g_fr_out_warned = false;
    g_fr_out_enabled = false;
}

bool fr_output_enabled(void)
{
    return g_fr_out_enabled;
}

bool fr_output_get_path(char *buf, size_t size)
{
    if (!g_fr_out_enabled || buf == NULL || size == 0) {
        return false;
    }

    dpi_strlcpy(buf, g_fr_out_path, size);

    return true;
}
