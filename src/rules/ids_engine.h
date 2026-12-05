/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ids_engine.h - IDS Rule Runtime (rules + alert channel)
 *
 * Design: docs/IDS_RULES.md
 *
 * ids_rule.c is the format/matcher; this is the runtime around it: load
 * the rule file once, match each inspected payload, and emit one JSON
 * alert per (flow, rule) to a pluggable channel (common/output_sink, so
 * alerts can go to JSONL files or syslog like the other channels).
 *
 * Inspect is called from the worker that owns the flow, on the same
 * payload the metadata stage sees. It must be cheap when no rule matches
 * (two automaton passes) and must never block; see docs/IDS_RULES.md for
 * the semantic limits (no TCP reassembly: content split across segments
 * is not found, which is why the file-based scan stage is the more exact
 * consumer of these rules).
 */

#ifndef IDS_ENGINE_H
#define IDS_ENGINE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dpi_errno.h"
#include "common/output_sink.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Maximum distinct (flow, rule) alerts remembered for dedup */
#define IDS_ENGINE_DEDUP_SLOTS   64
/** Payload bytes inspected per packet (defensive cap) */
#define IDS_ENGINE_MAX_PAYLOAD   65535

struct ids_engine_config {
    const char *rules_file;      /**< Snort/Suricata rule file */
    const char *vars_file;       /**< var/ipvar/portvar definitions (optional) */
    /* Alert channel (common/output_sink) */
    enum output_backend backend;
    const char *file_prefix;     /**< Default "ids_alerts" */
    const char *dir;
    uint64_t rotate_bytes;
    bool compress;
    uint32_t compress_min_age_s;
    const char *syslog_target;
    const char *syslog_tag;
    int syslog_facility;
    uint32_t num_workers;
};

struct ids_engine_stats {
    uint64_t payloads_inspected;
    uint64_t alerts;
    uint64_t alerts_suppressed;     /**< Same rule already alerted this flow */
    uint32_t rules_loaded;
    uint32_t rules_skipped;
    uint32_t options_ignored;
};

/**
 * @brief Load the rules and open the alert channel
 *
 * @return DPI_SUCCESS (also when disabled: rules_file empty), negative
 *         dpi_errno when the rule file cannot be read or nothing usable
 *         was loaded
 */
int ids_engine_init(const struct ids_engine_config *cfg);

/** @brief Flush and release (idempotent) */
void ids_engine_cleanup(void);

/** @brief Whether a rule set is loaded and matching is active */
bool ids_engine_enabled(void);

/**
 * @brief Evaluate the loaded rules against one payload
 *
 * @param worker Worker slot (alert channel and dedup state)
 * @param flow_id Flow the payload belongs to (dedup key)
 * @param src_ip/dst_ip Host byte order (0 = unknown)
 * @param ip_proto 6/17/0
 * @param to_server true when the payload goes client -> server
 * @param app_name Detected application name (for the alert), may be NULL
 * @param payload L4 payload
 * @param len Payload length
 * @return Number of alerts emitted
 */
int ids_engine_inspect(uint32_t worker, uint64_t flow_id, uint32_t src_ip,
                       uint32_t dst_ip, uint16_t src_port, uint16_t dst_port,
                       uint8_t ip_proto, bool to_server, const char *app_name,
                       const uint8_t *payload, size_t len);

/** @brief Snapshot the counters */
void ids_engine_get_stats(struct ids_engine_stats *out);

#ifdef __cplusplus
}
#endif

#endif /* IDS_ENGINE_H */
