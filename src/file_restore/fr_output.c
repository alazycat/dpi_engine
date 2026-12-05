/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * fr_output.c - File Restore Structured JSONL Output
 */

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "fr_output.h"
#include "common/file_compress.h"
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

/* Rotation (opt-in; see fr_output_set_rotation) */
static char g_fr_out_dir[FR_OUT_PATH_LEN];
static char g_fr_out_ts[16];
static uint64_t g_fr_out_rotate_bytes;
static uint64_t g_fr_out_bytes;
static uint32_t g_fr_out_seq;
static bool g_fr_out_compress;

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

    dpi_strlcpy(g_fr_out_dir, dir, sizeof(g_fr_out_dir));
    dpi_strlcpy(g_fr_out_ts, ts, sizeof(g_fr_out_ts));
    g_fr_out_seq = 0;
    g_fr_out_bytes = 0;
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

/**
 * @brief Enable size-based rotation (and optional compression of rotated files)
 *
 * Rotated files are named file_restore_<ts>.rNNNN.jsonl so the lexical order
 * the file_scan tail relies on stays correct past r9. Compression is handed
 * to the async compressor with a minimum age: the tail may still be reading
 * a file that was just sealed, and replacing it under the reader is worse
 * than leaving it uncompressed.
 */
void fr_output_set_rotation(uint64_t rotate_bytes, bool compress,
                            uint32_t compress_min_age_s)
{
    g_fr_out_rotate_bytes = rotate_bytes;
    g_fr_out_compress = compress;

    if (compress) {
        (void)file_compress_async_init(32, compress_min_age_s);
    }
}

/* Caller holds no lock; the channel is single-threaded by design */
static void fr_output_rotate(void)
{
    char prev[FR_OUT_PATH_LEN];

    if (g_fr_out_fp != NULL) {
        fflush(g_fr_out_fp);
        fclose(g_fr_out_fp);
        g_fr_out_fp = NULL;
    }

    dpi_strlcpy(prev, g_fr_out_path, sizeof(prev));

    g_fr_out_seq++;
    /* Checked on purpose: a truncated name would break the tail's ordering */
    if (snprintf(g_fr_out_path, sizeof(g_fr_out_path),
                 "%s/file_restore_%s.r%04u.jsonl", g_fr_out_dir, g_fr_out_ts,
                 g_fr_out_seq) >= (int)sizeof(g_fr_out_path)) {
        LOG_WARN("File restore output: rotated path too long, channel disabled");
        g_fr_out_enabled = false;
        g_fr_out_path[0] = '\0';
        if (g_fr_out_compress) {
            (void)file_compress_async(prev);
        }
        return;
    }

    g_fr_out_fp = fopen(g_fr_out_path, "w");
    if (g_fr_out_fp == NULL) {
        if (!g_fr_out_warned) {
            LOG_WARN("File restore output: cannot open %s, channel disabled",
                     g_fr_out_path);
            g_fr_out_warned = true;
        }
        g_fr_out_enabled = false;
        return;
    }
    setvbuf(g_fr_out_fp, NULL, _IOFBF, FR_OUT_BUF_SIZE);
    g_fr_out_bytes = 0;
    LOG_INFO("File restore output rotated: %s", g_fr_out_path);

    if (g_fr_out_compress) {
        (void)file_compress_async(prev);
    }
}

void fr_output_file_event(uint64_t file_id, uint64_t flow_id,
                          const struct flow_key *key, uint8_t direction,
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
    /* Flow identity: the scan side evaluates IDS rule headers against it */
    if (key != NULL) {
        char src[64];
        char dst[64];

        dpi_ip_addr_str(&key->src_ip, src, sizeof(src));
        dpi_ip_addr_str(&key->dst_ip, dst, sizeof(dst));
        n += snprintf(line + n, sizeof(line) - (size_t)n,
                      ",\"src\":\"%s\",\"src_port\":%u,"
                      "\"dst\":\"%s\",\"dst_port\":%u,"
                      "\"proto\":%u,\"vlan\":%u,\"dir\":\"%s\"",
                      src, (unsigned)ntohs(key->src_port), dst,
                      (unsigned)ntohs(key->dst_port),
                      (unsigned)key->protocol, (unsigned)key->vlan_id,
                      direction == 0 ? "download" : "upload");
        if (n < 0 || (size_t)n >= sizeof(line)) {
            return;
        }
    }
    n += snprintf(line + n, sizeof(line) - (size_t)n, "}\n");
    if (n < 0 || (size_t)n >= sizeof(line)) {
        return;
    }

    len = strlen(line);
    if (g_fr_out_rotate_bytes > 0 && g_fr_out_bytes > 0 &&
        g_fr_out_bytes + len > g_fr_out_rotate_bytes) {
        fr_output_rotate();
        if (!g_fr_out_enabled || g_fr_out_fp == NULL) {
            return;
        }
    }

    if (fwrite(line, 1, len, g_fr_out_fp) != len) {
        if (!g_fr_out_warned) {
            LOG_WARN("File restore output: write failed, channel disabled");
            g_fr_out_warned = true;
        }
        fclose(g_fr_out_fp);
        g_fr_out_fp = NULL;
    } else {
        g_fr_out_bytes += len;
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

    /* Rotation is per-run configuration: a re-init after cleanup must not
     * inherit the previous run's settings */
    g_fr_out_dir[0] = '\0';
    g_fr_out_ts[0] = '\0';
    g_fr_out_rotate_bytes = 0;
    g_fr_out_bytes = 0;
    g_fr_out_seq = 0;
    g_fr_out_compress = false;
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
