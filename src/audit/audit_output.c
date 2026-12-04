/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * audit_output.c - Flow Audit Trail (JSONL, per worker)
 */

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include "audit_output.h"
#include "common/file_compress.h"
#include "common/log.h"
#include "common/utils.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

/* base path is AUDIT_PATH_LEN; the rotation/extension suffix is added on top */
#define AUDIT_BASE_LEN    512
#define AUDIT_PATH_LEN    (AUDIT_BASE_LEN + 32)
#define AUDIT_BUF_SIZE    (64 * 1024)
#define AUDIT_LINE_LEN    1024
#define AUDIT_IP_LEN      64

/* ============================================================================
 * State
 * ============================================================================ */

struct audit_channel {
    FILE *fp;
    char path[AUDIT_PATH_LEN];
    char base[AUDIT_BASE_LEN];   /**< path without ".r<seq>.jsonl" */
    uint64_t bytes_written;
    uint64_t rotate_bytes;
    uint32_t rotate_seq;
    bool warned;
};

static struct audit_channel *g_channels;
static uint32_t g_channel_count;
static bool g_enabled;
static bool g_compress;
static struct audit_stats g_stats;

/* ============================================================================
 * Internal Helpers
 * ============================================================================ */

static void build_path(struct audit_channel *ch)
{
    int n;

    if (ch->rotate_seq == 0) {
        n = snprintf(ch->path, sizeof(ch->path), "%s.jsonl", ch->base);
    } else {
        n = snprintf(ch->path, sizeof(ch->path), "%s.r%04u.jsonl", ch->base,
                     ch->rotate_seq);
    }
    if (n < 0 || (size_t)n >= sizeof(ch->path)) {
        /* A truncated name would collide with another worker's channel */
        LOG_ERROR("Audit output: path too long, channel disabled");
        ch->path[0] = '\0';
    }
}

static void audit_rotate(struct audit_channel *ch)
{
    char prev[AUDIT_PATH_LEN];

    dpi_strlcpy(prev, ch->path, sizeof(prev));

    if (ch->fp != NULL) {
        fflush(ch->fp);
        fclose(ch->fp);
        ch->fp = NULL;
    }

    ch->rotate_seq++;
    build_path(ch);

    ch->fp = fopen(ch->path, "w");
    if (ch->fp == NULL) {
        if (!ch->warned) {
            LOG_WARN("Audit output: cannot open %s, channel disabled",
                     ch->path);
            ch->warned = true;
        }
        return;
    }
    setvbuf(ch->fp, NULL, _IOFBF, AUDIT_BUF_SIZE);
    ch->bytes_written = 0;
    LOG_INFO("Audit output rotated: %s", ch->path);

    if (g_compress) {
        (void)file_compress_async(prev);
    }
}

/** Format one IP address (v4 or v6) without touching the packed source */
static void format_ip(const struct dpi_ip_addr *addr, char *buf, size_t size)
{
    if (addr->family == DPI_IP_FAMILY_IPV4) {
        uint32_t v4;

        memcpy(&v4, &addr->v4, sizeof(v4));
        dpi_ip_to_str(v4, buf, size);
        return;
    }
    if (addr->family == DPI_IP_FAMILY_IPV6) {
        uint8_t v6[16];

        memcpy(v6, addr->v6, sizeof(v6));
        if (inet_ntop(AF_INET6, v6, buf, (socklen_t)size) == NULL) {
            snprintf(buf, size, "::");
        }
        return;
    }

    snprintf(buf, size, "0.0.0.0");
}

static void append_timestamp(time_t when, char *buf, size_t size)
{
    struct tm tmval;

    if (localtime_r(&when, &tmval) == NULL) {
        snprintf(buf, size, "-");
        return;
    }
    strftime(buf, size, "%Y-%m-%dT%H:%M:%S", &tmval);
}

/* ============================================================================
 * Interface
 * ============================================================================ */

int audit_output_init(const struct audit_config *cfg)
{
    uint32_t i;
    char now_str[32];
    time_t now;
    struct tm tmval;

    memset(&g_stats, 0, sizeof(g_stats));
    g_enabled = false;
    g_compress = false;

    if (cfg == NULL || cfg->dir == NULL || cfg->dir[0] == '\0') {
        return DPI_SUCCESS; /* disabled by configuration */
    }
    if (cfg->num_workers == 0) {
        return -DPI_EINVAL;
    }

    g_channels = calloc(cfg->num_workers, sizeof(*g_channels));
    if (g_channels == NULL) {
        return -DPI_ENOMEM;
    }
    g_channel_count = cfg->num_workers;
    g_compress = cfg->compress;

    if (g_compress) {
        (void)file_compress_async_init(64, cfg->compress_min_age_s);
    }

    now = time(NULL);
    localtime_r(&now, &tmval);
    strftime(now_str, sizeof(now_str), "%Y%m%d_%H%M%S", &tmval);

    for (i = 0; i < g_channel_count; i++) {
        struct audit_channel *ch = &g_channels[i];

        ch->rotate_bytes = (uint64_t)cfg->rotate_mb * 1024ULL * 1024ULL;
        if (snprintf(ch->base, sizeof(ch->base), "%s/flow_audit_w%u_%s",
                     cfg->dir, i, now_str) >= (int)sizeof(ch->base)) {
            LOG_ERROR("Audit output: path too long for worker %u", i);
            audit_output_cleanup();
            return -DPI_EINVAL;
        }
        build_path(ch);

        ch->fp = fopen(ch->path, "w");
        if (ch->fp == NULL) {
            LOG_ERROR("Audit output: cannot open %s", ch->path);
            audit_output_cleanup();
            return -DPI_EIO;
        }
        setvbuf(ch->fp, NULL, _IOFBF, AUDIT_BUF_SIZE);
    }

    g_enabled = true;
    g_stats.channels = g_channel_count;

    LOG_INFO("Audit output: %u channel(s) in %s (rotate=%u MB, compress=%s)",
             g_channel_count, cfg->dir, cfg->rotate_mb,
             cfg->compress ? "yes" : "no");

    return DPI_SUCCESS;
}

void audit_output_cleanup(void)
{
    uint32_t i;

    for (i = 0; i < g_channel_count; i++) {
        if (g_channels[i].fp != NULL) {
            fflush(g_channels[i].fp);
            fclose(g_channels[i].fp);
            g_channels[i].fp = NULL;
        }
    }
    free(g_channels);
    g_channels = NULL;
    g_channel_count = 0;
    g_enabled = false;
}

bool audit_output_enabled(void)
{
    return g_enabled;
}

int audit_output_flow(uint32_t worker_id, const struct audit_flow_record *rec)
{
    struct audit_channel *ch;
    char src[AUDIT_IP_LEN];
    char dst[AUDIT_IP_LEN];
    char name[64];
    char first[32];
    char last[32];
    char line[AUDIT_LINE_LEN];
    long duration;
    size_t len;
    int n;

    if (rec == NULL) {
        return -DPI_EINVAL;
    }
    if (!g_enabled || worker_id >= g_channel_count) {
        return -DPI_ENOTSUP;
    }

    ch = &g_channels[worker_id];
    if (ch->fp == NULL) {
        return -DPI_EIO;
    }

    format_ip(&rec->key.src_ip, src, sizeof(src));
    format_ip(&rec->key.dst_ip, dst, sizeof(dst));
    dpi_json_escape(rec->protocol_name != NULL ? rec->protocol_name : "",
                    name, sizeof(name));
    append_timestamp(rec->first_seen, first, sizeof(first));
    append_timestamp(rec->last_seen, last, sizeof(last));
    duration = (long)(rec->last_seen - rec->first_seen);
    if (duration < 0) {
        duration = 0;
    }

    n = snprintf(line, sizeof(line),
                 "{\"ts\":\"%s\",\"event\":\"flow\",\"flow_id\":%lu,"
                 "\"src\":\"%s\",\"src_port\":%u,\"dst\":\"%s\","
                 "\"dst_port\":%u,\"proto\":%u,\"vlan\":%u,"
                 "\"app\":\"%s\",\"app_id\":%u,\"tcp_state\":%u,"
                 "\"first_seen\":\"%s\",\"last_seen\":\"%s\","
                 "\"duration_s\":%ld,\"bytes_c2s\":%llu,\"bytes_s2c\":%llu,"
                 "\"pkts_c2s\":%u,\"pkts_s2c\":%u,\"file\":%s}\n",
                 last, (unsigned long)rec->flow_id, src,
                 (unsigned)ntohs(rec->key.src_port), dst,
                 (unsigned)ntohs(rec->key.dst_port),
                 (unsigned)rec->key.protocol, (unsigned)rec->key.vlan_id,
                 name, (unsigned)rec->protocol_id, (unsigned)rec->tcp_state,
                 first, last, duration,
                 (unsigned long long)rec->bytes_client,
                 (unsigned long long)rec->bytes_server,
                 (unsigned)rec->packets_client, (unsigned)rec->packets_server,
                 rec->file_detected ? "true" : "false");
    if (n < 0 || (size_t)n >= sizeof(line)) {
        g_stats.write_errors++;
        return -DPI_EOVERFLOW;
    }
    len = (size_t)n;

    if (ch->rotate_bytes > 0 && ch->bytes_written > 0 &&
        ch->bytes_written + len > ch->rotate_bytes) {
        audit_rotate(ch);
        if (ch->fp == NULL) {
            g_stats.write_errors++;
            return -DPI_EIO;
        }
    }

    if (fwrite(line, 1, len, ch->fp) != len) {
        if (!ch->warned) {
            LOG_WARN("Audit output: write failed on %s, channel disabled",
                     ch->path);
            ch->warned = true;
        }
        fclose(ch->fp);
        ch->fp = NULL;
        g_stats.write_errors++;
        return -DPI_EIO;
    }

    ch->bytes_written += len;
    g_stats.flows_written++;
    return DPI_SUCCESS;
}

void audit_output_flush(void)
{
    uint32_t i;

    for (i = 0; i < g_channel_count; i++) {
        if (g_channels[i].fp != NULL) {
            fflush(g_channels[i].fp);
        }
    }
}

void audit_output_get_stats(struct audit_stats *out)
{
    if (out == NULL) {
        return;
    }
    *out = g_stats;
}
