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
#include "dpi_flow_types.h"
#include "common/output_sink.h"
#include "ids_rule.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * App-layer protocol hint: which buffers the engine can build and which
 * rules are allowed to run. Values match IDS_RULE_APP_* so dpi_flow can map
 * an nDPI protocol id straight onto it.
 */
enum ids_app_proto {
    IDS_APP_UNKNOWN = IDS_RULE_APP_ANY,
    IDS_APP_HTTP = IDS_RULE_APP_HTTP,   /**< http_* buffers */
    IDS_APP_TLS = IDS_RULE_APP_TLS,
    IDS_APP_DNS = IDS_RULE_APP_DNS,     /**< dns.query buffer (UDP) */
    IDS_APP_SMTP = IDS_RULE_APP_SMTP,
    IDS_APP_FTP = IDS_RULE_APP_FTP,
    IDS_APP_SMB = IDS_RULE_APP_SMB,
    IDS_APP_SSH = IDS_RULE_APP_SSH,
    IDS_APP_DCERPC = IDS_RULE_APP_DCERPC,
};

/** Maximum distinct (flow, rule) alerts remembered for dedup */
#define IDS_ENGINE_DEDUP_SLOTS   64
/** Payload bytes inspected per packet (defensive cap) */
#define IDS_ENGINE_MAX_PAYLOAD   65535

struct ids_engine_config {
    const char *rules_file;      /**< Snort/Suricata rule file */
    const char *vars_file;       /**< var/ipvar/portvar definitions (optional) */
    /* TCP reassembly for the matcher (docs/IDS_RULES.md §10) */
    bool stream_enabled;         /**< Match across segments (default on) */
    uint32_t stream_slots;       /**< Bounded flow pool (0 = default 4096) */
    uint32_t stream_window_kb;   /**< Window per direction (0 = default 4) */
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
    uint64_t stream_emits;          /**< Runs handed to the matcher */
    uint64_t stream_gaps;           /**< Sequence gaps (abandoned) */
    uint64_t stream_retransmits;    /**< Duplicate bytes skipped */
    uint64_t stream_evictions;      /**< Stream slots recycled */
    uint64_t stream_no_slot;        /**< Packet matched without a stream slot */
    uint64_t app_truncated;         /**< messages dropped (did not fit) */
    uint64_t app_sets;              /**< buffer sets emitted by providers */
    uint64_t app_pool_bytes;        /**< provider slot state actually allocated */
    uint64_t alerts;
    uint64_t alerts_suppressed;     /**< Same rule already alerted this flow */
    uint64_t alerts_thresholded;    /**< Held back by threshold/detection_filter */
    uint32_t rules_loaded;
    /** The loader hit its rule ceiling: the set is incomplete (never silent) */
    bool rules_capped;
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
 * For TCP with reassembly enabled the payload is first appended to the
 * flow's stream slot and the matcher runs on the contiguous runs (plus
 * overlap), so a content pattern split across segments is found. When the
 * sequence number is unknown (IP-reassembled datagram) or the payload is
 * not TCP, the buffer is matched as a single payload.
 *
 * @param worker Worker slot (alert channel and dedup state)
 * @param flow_id Flow the payload belongs to (dedup key)
 * @param key Canonical flow key (same for both directions) for the stream slot
 * @param tcp_seq TCP sequence of payload[0]; ignored when has_seq is false
 * @param has_seq Whether tcp_seq is meaningful
 * @param src_ip/dst_ip Host byte order (0 = unknown)
 * @param ip_proto 6/17/0
 * @param to_server true when the payload goes client -> server
 * @param app_name Detected application name (for the alert), may be NULL
 * @param app_proto App-layer hint (adds the HTTP sticky buffers)
 * @param payload L4 payload
 * @param len Payload length
 * @return Number of alerts emitted
 */
int ids_engine_inspect(uint32_t worker, uint64_t flow_id,
                       const struct flow_key *key, uint32_t tcp_seq,
                       bool has_seq, uint32_t src_ip, uint32_t dst_ip,
                       uint16_t src_port, uint16_t dst_port, uint8_t ip_proto,
                       bool to_server, const char *app_name,
                       enum ids_app_proto app_proto, const uint8_t *payload,
                       size_t len);

/**
 * @brief Reload the rule file (SIGHUP)
 *
 * Builds a complete new generation (rules, provider pools, stream table) and
 * swaps it in; a failure keeps the current one. Safe to call while workers are
 * matching: the old generation is freed once every worker has acknowledged the
 * new epoch, which happens at the top of its next ids_engine_inspect().
 *
 * Not safe to call concurrently with itself.
 *
 * @return DPI_SUCCESS, or a negative error code when the new file is unusable
 */
int ids_engine_reload(void);

/**
 * @brief Inspect one payload and report the decision
 *
 * Same work as ids_engine_inspect(), plus the strongest action any matching
 * rule asked for. IDS_VERDICT_NONE means "nothing matched, forward it" - the
 * default when the engine is disabled, so a caller that ignores the verdict
 * keeps pure sensor behaviour.
 *
 * @param verdict Out-parameter, may be NULL
 * @return number of alerts emitted
 */
int ids_engine_inspect_v(uint32_t worker, uint64_t flow_id,
                         const struct flow_key *key, uint32_t tcp_seq,
                         bool has_seq, uint32_t src_ip, uint32_t dst_ip,
                         uint16_t src_port, uint16_t dst_port,
                         uint8_t ip_proto, bool to_server,
                         const char *app_name, enum ids_app_proto app_proto,
                         const uint8_t *payload, size_t len,
                         enum ids_verdict *verdict);

/**
 * @brief Verdict of the last payload @p worker inspected
 *
 * IDS_VERDICT_NONE when nothing matched, when the engine is disabled, or when
 * the last packet carried no payload - the forwarding path treats all three
 * the same way (forward).
 */
enum ids_verdict ids_engine_last_verdict(uint32_t worker);

/** @brief Snapshot the counters */
void ids_engine_get_stats(struct ids_engine_stats *out);

#ifdef __cplusplus
}
#endif

#endif /* IDS_ENGINE_H */
