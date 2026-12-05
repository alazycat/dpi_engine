/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * audit_output.h - Flow Audit Trail (JSONL, per worker)
 *
 * One line per terminated flow: who talked to whom, when, how much, what
 * protocol was detected and whether a file transfer was seen. This is the
 * compliance-facing record; it is deliberately independent of the detection
 * verdicts (those live in the metadata/scan channels).
 *
 * Writes happen from the worker that owns the flow (at timeout or at
 * shutdown flush), so no locking is needed. The transport is pluggable
 * (common/output_sink.h): per-worker JSONL files with rotation and
 * optional gzip, or RFC 5424 syslog to a local or remote collector.
 */

#ifndef AUDIT_OUTPUT_H
#define AUDIT_OUTPUT_H

#include <stdbool.h>
#include <stdint.h>
#include <time.h>

#include "dpi_errno.h"
#include "dpi_flow_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Configuration
 * ============================================================================ */

struct audit_config {
    const char *backend;         /**< "file" | "syslog" | NULL (auto) */
    const char *dir;             /**< File backend: output directory */
    uint32_t rotate_mb;          /**< Rotate at this size (0 = never) */
    bool compress;               /**< gzip rotated files */
    uint32_t compress_min_age_s; /**< Minimum age before compressing */
    const char *syslog_target;   /**< "" = /dev/log, "udp:host:port", ... */
    const char *syslog_tag;      /**< APP-NAME prefix (default dpi_engine) */
    int syslog_facility;         /**< LOG_LOCAL0..7 (default LOG_LOCAL0) */
    uint32_t num_workers;        /**< One channel per worker */
};

/* ============================================================================
 * Record
 * ============================================================================ */

/**
 * @brief One audit record, filled from the flow entry by the caller
 *
 * IP addresses are copied into a local key so the writer never dereferences
 * the packed flow key it was handed.
 */
struct audit_flow_record {
    uint64_t flow_id;
    struct flow_key key;
    uint16_t protocol_id;      /**< nDPI app protocol id */
    const char *protocol_name; /**< Resolved name, may be NULL */
    uint8_t tcp_state;
    uint8_t file_detected;
    time_t first_seen;
    time_t last_seen;
    uint64_t bytes_client;
    uint64_t bytes_server;
    uint32_t packets_client;
    uint32_t packets_server;
};

/* ============================================================================
 * Interface
 * ============================================================================ */

/**
 * @brief Open one audit channel per worker
 *
 * @return DPI_SUCCESS (including the disabled case), negative dpi_errno
 */
int audit_output_init(const struct audit_config *cfg);

/** @brief Flush and close every channel (idempotent) */
void audit_output_cleanup(void);

/** @brief Whether the audit trail is active */
bool audit_output_enabled(void);

/**
 * @brief Append one flow record
 *
 * Write failures disable that worker's channel (warn once), matching the
 * other output modules: auditing must never take the data plane down.
 *
 * @return DPI_SUCCESS, -DPI_EINVAL for bad arguments, -DPI_ENOTSUP when
 *         disabled, or a negative dpi_errno on write failure
 */
int audit_output_flow(uint32_t worker_id, const struct audit_flow_record *rec);

/** @brief Flush every channel (called from the periodic stats path) */
void audit_output_flush(void);

struct audit_stats {
    uint64_t flows_written;
    uint64_t write_errors;
    uint32_t channels;
};

/** @brief Snapshot the counters */
void audit_output_get_stats(struct audit_stats *out);

#ifdef __cplusplus
}
#endif

#endif /* AUDIT_OUTPUT_H */
