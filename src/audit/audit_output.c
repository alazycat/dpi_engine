/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * audit_output.c - Flow Audit Trail (JSONL, per worker)
 */

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "audit_output.h"
#include "common/log.h"
#include "common/output_sink.h"
#include "common/utils.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define AUDIT_LINE_LEN    1024
#define AUDIT_IP_LEN      64

/* ============================================================================
 * State
 * ============================================================================ */

static struct output_sink *g_sink;
static struct audit_stats g_stats;

/* ============================================================================
 * Internal Helpers
 * ============================================================================ */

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
    struct output_sink_config sink_cfg;
    enum output_backend backend;

    memset(&g_stats, 0, sizeof(g_stats));
    if (g_sink != NULL) {
        output_sink_destroy(g_sink);
        g_sink = NULL;
    }

    if (cfg == NULL || cfg->num_workers == 0) {
        return -DPI_EINVAL;
    }

    backend = output_sink_backend_parse(cfg->backend);
    if (backend == OUTPUT_BACKEND_NONE) {
        /* Auto: a directory means files (the historical behaviour), an
         * explicit syslog target means syslog, neither means disabled. */
        if (cfg->syslog_target != NULL && cfg->syslog_target[0] != '\0') {
            backend = OUTPUT_BACKEND_SYSLOG;
        } else if (cfg->dir != NULL && cfg->dir[0] != '\0') {
            backend = OUTPUT_BACKEND_FILE;
        } else {
            return DPI_SUCCESS;         /* disabled by configuration */
        }
    }
    if (backend == OUTPUT_BACKEND_FILE &&
        (cfg->dir == NULL || cfg->dir[0] == '\0')) {
        LOG_WARN("Audit output: file backend needs output_dir");
        return -DPI_EINVAL;
    }

    memset(&sink_cfg, 0, sizeof(sink_cfg));
    sink_cfg.backend = backend;
    sink_cfg.channel = "audit";
    sink_cfg.file_prefix = "flow_audit";
    sink_cfg.dir = cfg->dir;
    sink_cfg.rotate_bytes = (uint64_t)cfg->rotate_mb * 1024ULL * 1024ULL;
    sink_cfg.compress = cfg->compress;
    sink_cfg.compress_min_age_s = cfg->compress_min_age_s;
    sink_cfg.syslog.target = cfg->syslog_target;
    sink_cfg.syslog.tag = cfg->syslog_tag;
    sink_cfg.syslog.facility = cfg->syslog_facility;
    sink_cfg.num_workers = cfg->num_workers;

    g_sink = output_sink_create(&sink_cfg);
    if (g_sink == NULL) {
        return -DPI_EIO;
    }

    g_stats.channels = cfg->num_workers;
    return DPI_SUCCESS;
}

void audit_output_cleanup(void)
{
    output_sink_destroy(g_sink);
    g_sink = NULL;
}

bool audit_output_enabled(void)
{
    return output_sink_enabled(g_sink);
}

int audit_output_flow(uint32_t worker_id, const struct audit_flow_record *rec)
{
    char src[AUDIT_IP_LEN];
    char dst[AUDIT_IP_LEN];
    char name[64];
    char first[32];
    char last[32];
    char line[AUDIT_LINE_LEN];
    long duration;
    size_t len;
    int n;
    int ret;

    if (rec == NULL) {
        return -DPI_EINVAL;
    }
    /* Same contract as before the sink refactor: no such channel is
     * "not supported here", not an invalid argument. */
    if (!audit_output_enabled() || worker_id >= g_stats.channels) {
        return -DPI_ENOTSUP;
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

    ret = output_sink_write(g_sink, worker_id, line, len);
    if (ret != DPI_SUCCESS) {
        g_stats.write_errors++;
        return ret;
    }
    g_stats.flows_written++;
    return DPI_SUCCESS;
}

void audit_output_flush(void)
{
    output_sink_flush(g_sink);
}

void audit_output_get_stats(struct audit_stats *out)
{
    struct output_sink_stats sink_stats;

    if (out == NULL) {
        return;
    }
    *out = g_stats;
    output_sink_get_stats(g_sink, &sink_stats);
    out->write_errors += sink_stats.errors;
}
