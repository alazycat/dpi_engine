/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_output.c - Scan Result JSONL Output
 */

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "scan_output.h"
#include "common/file_compress.h"
#include "common/log.h"
#include "common/utils.h"
#include "dpi_const.h"
#include "dpi_errno.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define SCAN_OUT_PATH_LEN   512
#define SCAN_OUT_BUF_SIZE   (64 * 1024)
/* Longest line: escaped path + content type + digests + reasons array */
#define SCAN_OUT_LINE_MAX   4096

/* ============================================================================
 * Internal State
 * ============================================================================ */

/* Single consumer thread (file scan process main loop): no locking. */
static FILE *g_fp;
static char g_base[SCAN_OUT_PATH_LEN];    /* path without extension suffix */
static char g_path[SCAN_OUT_PATH_LEN + 32]; /* + rotate suffix headroom */
static uint64_t g_bytes_written;
static uint32_t g_rotate_seq;
static uint64_t g_rotate_bytes;           /* 0 = no rotation */
static bool g_compress;                   /* gzip rotated files */
static bool g_warned;
static bool g_enabled;

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

static void append_timestamp(char *buf, size_t size)
{
    time_t now;
    struct tm tmval;

    now = time(NULL);
    localtime_r(&now, &tmval);
    strftime(buf, size, "%Y-%m-%dT%H:%M:%S", &tmval);
}

static void build_path(char *buf, size_t size)
{
    if (g_rotate_seq == 0) {
        snprintf(buf, size, "%s.jsonl", g_base);
    } else {
        snprintf(buf, size, "%s.r%u.jsonl", g_base, g_rotate_seq);
    }
}

/** Close the current file and open the next rotate sequence */
static void rotate_file(void)
{
    char prev[SCAN_OUT_PATH_LEN + 32];

    dpi_strlcpy(prev, g_path, sizeof(prev));

    if (g_fp != NULL) {
        fclose(g_fp);
        g_fp = NULL;
    }

    g_rotate_seq++;
    build_path(g_path, sizeof(g_path));

    g_fp = fopen(g_path, "w");
    g_bytes_written = 0;
    if (g_fp == NULL) {
        if (!g_warned) {
            LOG_WARN("Scan output: cannot open %s, channel disabled",
                     g_path);
            g_warned = true;
        }
        g_enabled = false;
        return;
    }
    setvbuf(g_fp, NULL, _IOFBF, SCAN_OUT_BUF_SIZE);
    LOG_INFO("Scan output rotated: %s", g_path);

    /* The scanner is the tail consumer itself, so nothing else reads the
     * sealed file: no minimum age needed */
    if (g_compress) {
        (void)file_compress_async(prev);
    }
}

void scan_output_set_compress(bool enabled)
{
    g_compress = enabled;
    if (enabled) {
        (void)file_compress_async_init(64, 0);
    }
}

static const char *verdict_name(scan_verdict_t verdict)
{
    switch (verdict) {
    case SCAN_VERDICT_CLEAN:
        return "clean";
    case SCAN_VERDICT_SUSPICIOUS:
        return "suspicious";
    case SCAN_VERDICT_MALICIOUS:
        return "malicious";
    default:
        return "unknown";
    }
}

/* Write one complete line; degrade to disabled on write failure (same
 * warn-once mode as fr_output: the tail keeps consuming, detection does
 * not stall on output channel faults) */
static void write_line(const char *line)
{
    size_t len;

    if (!g_enabled || g_fp == NULL) {
        return;
    }

    /* Size rotation (metadata output_rotate_mb semantics) */
    len = strlen(line);
    if (g_rotate_bytes > 0 && g_bytes_written + len > g_rotate_bytes) {
        rotate_file();
        if (!g_enabled) {
            return;
        }
    }

    len = strlen(line);
    if (fwrite(line, 1, len, g_fp) == len) {
        g_bytes_written += len;
        return;
    }

    if (!g_warned) {
        LOG_WARN("Scan output: write failed, channel disabled");
        g_warned = true;
    }
    fclose(g_fp);
    g_fp = NULL;
    g_enabled = false;
}

/* ============================================================================
 * Interface Implementation
 * ============================================================================ */

int scan_output_init(const char *dir, uint32_t rotate_mb)
{
    char ts[16];
    time_t now;
    struct tm tmval;
    FILE *fp;

    /* Not configured: stay disabled, not an error */
    if (dir == NULL || dir[0] == '\0') {
        g_enabled = false;
        return DPI_SUCCESS;
    }

    /* Fresh state on every init (re-init after cleanup starts a new
     * rotate sequence) */
    g_rotate_seq = 0;
    g_bytes_written = 0;
    g_rotate_bytes = (uint64_t)rotate_mb * 1024 * 1024;
    g_warned = false;

    now = time(NULL);
    localtime_r(&now, &tmval);
    strftime(ts, sizeof(ts), "%Y%m%d_%H%M%S", &tmval);

    snprintf(g_base, sizeof(g_base), "%s/scan_result_%s", dir, ts);
    build_path(g_path, sizeof(g_path));

    fp = fopen(g_path, "w");
    if (fp == NULL) {
        LOG_ERROR("Scan output: cannot open %s", g_path);
        g_path[0] = '\0';
        g_base[0] = '\0';
        g_enabled = false;
        return -DPI_EINVAL;
    }

    /* Full buffering: flushed by the main loop (and on idle rounds) */
    setvbuf(fp, NULL, _IOFBF, SCAN_OUT_BUF_SIZE);
    g_fp = fp;
    g_enabled = true;

    LOG_INFO("Scan output: %s", g_path);

    return DPI_SUCCESS;
}

void scan_output_cleanup(void)
{
    if (g_fp != NULL) {
        fflush(g_fp);
        fclose(g_fp);
        g_fp = NULL;
    }
    g_enabled = false;
    g_base[0] = '\0';
    g_path[0] = '\0';
    g_bytes_written = 0;
    g_rotate_seq = 0;
    g_rotate_bytes = 0;
}

void scan_output_flush(void)
{
    if (g_enabled && g_fp != NULL) {
        fflush(g_fp);
    }
}

bool scan_output_enabled(void)
{
    return g_enabled;
}

bool scan_output_get_path(char *buf, size_t size)
{
    if (!g_enabled || g_path[0] == '\0' || buf == NULL || size == 0) {
        return false;
    }
    snprintf(buf, size, "%s", g_path);
    return true;
}

void scan_output_scan_event(const struct scan_file_ctx *ctx,
                            const struct scan_file_result *result)
{
    char ts[32];
    char path_esc[SCAN_PATH_LEN * 2];
    char ct_esc[SCAN_CONTENT_TYPE_LEN * 2];
    char label_esc[SCAN_REASON_LEN * 2];
    char line[SCAN_OUT_LINE_MAX];
    int n;
    int i;

    if (!g_enabled || g_fp == NULL || ctx == NULL || result == NULL) {
        return;
    }

    append_timestamp(ts, sizeof(ts));

    /* Network-originated strings: escape like the restore side does */
    dpi_json_escape(ctx->path, path_esc, sizeof(path_esc));
    if (ctx->declared_type[0] != '\0') {
        dpi_json_escape(ctx->declared_type, ct_esc, sizeof(ct_esc));
    } else {
        ct_esc[0] = '\0';
    }
    if (result->verdict == SCAN_VERDICT_MALICIOUS &&
        result->ti_label[0] != '\0') {
        dpi_json_escape(result->ti_label, label_esc, sizeof(label_esc));
    } else {
        label_esc[0] = '\0';
    }

    n = snprintf(line, sizeof(line),
                 "{\"ts\":\"%s\",\"event\":\"scan\",\"file_id\":%lu,"
                 "\"flow_id\":%lu,\"path\":\"%s\",\"size\":%u",
                 ts, (unsigned long)ctx->file_id,
                 (unsigned long)ctx->flow_id, path_esc, ctx->size);
    if (n < 0 || (size_t)n >= sizeof(line)) {
        return;
    }

    /* Archive child (L2, design §4.5): top-level events stay byte-for-byte
     * unchanged, children carry their tree coordinates for rollup */
    if (ctx->sub_id != SCAN_SUB_ID_ROOT) {
        char entry_esc[SCAN_ENTRY_NAME_LEN * 2];

        dpi_json_escape(ctx->parent_entry, entry_esc, sizeof(entry_esc));
        n += snprintf(line + n, sizeof(line) - (size_t)n,
                      ",\"sub_id\":%u,\"depth\":%u,\"parent_file_id\":%lu,"
                      "\"parent_entry\":\"%s\"",
                      ctx->sub_id, ctx->depth,
                      (unsigned long)ctx->parent_file_id, entry_esc);
        if (n < 0 || (size_t)n >= sizeof(line)) {
            return;
        }
    }

    if (ctx->md5_hex[0] != '\0') {
        n += snprintf(line + n, sizeof(line) - (size_t)n,
                      ",\"md5\":\"%s\"", ctx->md5_hex);
        if (n < 0 || (size_t)n >= sizeof(line)) {
            return;
        }
    }
    if (ctx->sha256_hex[0] != '\0') {
        n += snprintf(line + n, sizeof(line) - (size_t)n,
                      ",\"sha256\":\"%s\"", ctx->sha256_hex);
        if (n < 0 || (size_t)n >= sizeof(line)) {
            return;
        }
    }
    if (ct_esc[0] != '\0') {
        n += snprintf(line + n, sizeof(line) - (size_t)n,
                      ",\"declared_type\":\"%s\"", ct_esc);
        if (n < 0 || (size_t)n >= sizeof(line)) {
            return;
        }
    }
    if (result->magic_name[0] != '\0') {
        n += snprintf(line + n, sizeof(line) - (size_t)n,
                      ",\"magic_type\":\"%s\"", result->magic_name);
        if (n < 0 || (size_t)n >= sizeof(line)) {
            return;
        }
    }

    if (result->dlp_hits > 0) {
        n += snprintf(line + n, sizeof(line) - (size_t)n,
                      ",\"dlp_hits\":%u", result->dlp_hits);
        if (n < 0 || (size_t)n >= sizeof(line)) {
            return;
        }
    }
    if (result->ids_hits > 0) {
        n += snprintf(line + n, sizeof(line) - (size_t)n,
                      ",\"ids_hits\":%u", result->ids_hits);
        if (n < 0 || (size_t)n >= sizeof(line)) {
            return;
        }
    }

    n += snprintf(line + n, sizeof(line) - (size_t)n,
                  ",\"entropy\":%.2f,\"verdict\":\"%s\"",
                  result->entropy, verdict_name(result->verdict));
    if (n < 0 || (size_t)n >= sizeof(line)) {
        return;
    }

    if (label_esc[0] != '\0') {
        n += snprintf(line + n, sizeof(line) - (size_t)n,
                      ",\"ti_label\":\"%s\"", label_esc);
        if (n < 0 || (size_t)n >= sizeof(line)) {
            return;
        }
    }

    /* Reasons: internally generated constants, no escaping needed */
    n += snprintf(line + n, sizeof(line) - (size_t)n, ",\"reasons\":[");
    if (n < 0 || (size_t)n >= sizeof(line)) {
        return;
    }
    for (i = 0; i < result->reason_count; i++) {
        n += snprintf(line + n, sizeof(line) - (size_t)n, "%s\"%s\"",
                      i > 0 ? "," : "", result->reasons[i]);
        if (n < 0 || (size_t)n >= sizeof(line)) {
            return;
        }
    }

    n += snprintf(line + n, sizeof(line) - (size_t)n,
                  "],\"scanner\":\"l0\",\"scan_us\":%lu}\n",
                  (unsigned long)result->scan_us);
    if (n < 0 || (size_t)n >= sizeof(line)) {
        return;
    }

    write_line(line);
}

void scan_output_error_event(uint64_t file_id, const char *reason,
                             uint64_t scan_us)
{
    char ts[32];
    char line[256];
    int n;

    if (!g_enabled || g_fp == NULL) {
        return;
    }

    append_timestamp(ts, sizeof(ts));

    n = snprintf(line, sizeof(line),
                 "{\"ts\":\"%s\",\"event\":\"scan_error\","
                 "\"file_id\":%lu,\"reason\":\"%s\",\"scan_us\":%lu}\n",
                 ts, (unsigned long)file_id,
                 reason != NULL ? reason : "unknown",
                 (unsigned long)scan_us);
    if (n < 0 || (size_t)n >= sizeof(line)) {
        return;
    }

    write_line(line);
}

void scan_output_timeout_event(uint64_t file_id, const char *reason,
                               const struct scan_file_result *result)
{
    char ts[32];
    char line[512];
    int n;

    if (!g_enabled || g_fp == NULL) {
        return;
    }

    append_timestamp(ts, sizeof(ts));

    n = snprintf(line, sizeof(line),
                 "{\"ts\":\"%s\",\"event\":\"scan_timeout\","
                 "\"file_id\":%lu,\"reason\":\"%s\"",
                 ts, (unsigned long)file_id,
                 reason != NULL ? reason : "budget_exceeded");
    if (n < 0 || (size_t)n >= sizeof(line)) {
        return;
    }

    /* Magic identified before the budget ran out: keep it in the event */
    if (result != NULL && result->magic_name[0] != '\0') {
        n += snprintf(line + n, sizeof(line) - (size_t)n,
                      ",\"magic_type\":\"%s\"", result->magic_name);
        if (n < 0 || (size_t)n >= sizeof(line)) {
            return;
        }
    }

    n += snprintf(line + n, sizeof(line) - (size_t)n, "}\n");
    if (n < 0 || (size_t)n >= sizeof(line)) {
        return;
    }

    write_line(line);
}

/* ============================================================================
 * Sandbox (L4) Events
 * ============================================================================ */

void scan_output_verdict_event(const struct scan_sandbox_result *result)
{
    char ts[32];
    char corr[SCAN_SANDBOX_CORR_LEN * 2];
    char label[SCAN_REASON_LEN * 2];
    char line[1024];
    int n;

    if (result == NULL || !g_enabled) {
        return;
    }

    append_timestamp(ts, sizeof(ts));
    dpi_json_escape(result->correlation_id, corr, sizeof(corr));
    dpi_json_escape(result->label, label, sizeof(label));

    n = snprintf(line, sizeof(line),
                 "{\"ts\":\"%s\",\"event\":\"verdict\",\"file_id\":%lu,"
                 "\"sha256\":\"%s\",\"sandbox\":\"%s\",\"verdict\":\"%s\"",
                 ts, (unsigned long)result->file_id, result->sha256, corr,
                 verdict_name(result->verdict));
    if (n < 0 || (size_t)n >= sizeof(line)) {
        return;
    }

    if (result->sub_id != SCAN_SUB_ID_ROOT) {
        n += snprintf(line + n, sizeof(line) - (size_t)n,
                      ",\"sub_id\":%u", result->sub_id);
        if (n < 0 || (size_t)n >= sizeof(line)) {
            return;
        }
    }
    if (label[0] != '\0') {
        n += snprintf(line + n, sizeof(line) - (size_t)n,
                      ",\"label\":\"%s\"", label);
        if (n < 0 || (size_t)n >= sizeof(line)) {
            return;
        }
    }

    n += snprintf(line + n, sizeof(line) - (size_t)n,
                  ",\"reason\":\"sandbox\"}\n");
    if (n < 0 || (size_t)n >= sizeof(line)) {
        return;
    }

    write_line(line);
}

void scan_output_sandbox_error_event(const struct scan_sandbox_result *result)
{
    char ts[32];
    char line[512];
    const char *event;
    int n;

    if (result == NULL || !g_enabled) {
        return;
    }

    event = (result->kind == SANDBOX_RESULT_TIMEOUT) ? "sandbox_timeout"
                                                     : "sandbox_unreachable";

    append_timestamp(ts, sizeof(ts));
    n = snprintf(line, sizeof(line),
                 "{\"ts\":\"%s\",\"event\":\"%s\",\"file_id\":%lu,"
                 "\"sha256\":\"%s\"}\n",
                 ts, event, (unsigned long)result->file_id, result->sha256);
    if (n < 0 || (size_t)n >= sizeof(line)) {
        return;
    }

    write_line(line);
}
