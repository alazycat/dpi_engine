/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpdk_reasm.h - IP Fragment Reassembly (per-worker, independent of flow table)
 *
 * Design: docs/FRAGMENT_REASSEMBLY_DESIGN.md
 * - Only first fragments may create a reassembly task (first-fragment flood
 *   defense); orphan non-first fragments are dropped and counted.
 * - IPv4 overlap policy: keep first-arrival data, trim the newcomer
 *   (trimmed bytes are counted).
 * - IPv6 overlap policy: RFC 5722, discard the whole reassembly task.
 * - Budgets are enforced on received (untrimmed) bytes; the claimed IP
 *   total length is only used for completion detection.
 */

#ifndef DPDK_REASM_H
#define DPDK_REASM_H

#include <stdint.h>
#include <stdbool.h>
#include <time.h>

#include <rte_mbuf.h>

#include "dpi_ip_types.h"
#include "dpi_errno.h"
#include "dpdk/dpdk_mbuf.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Submit result codes
 * ============================================================================ */

/** Fragment stored; datagram not complete yet */
#define DPDK_REASM_PENDING     1
/** Datagram fully reassembled; out_buf holds the whole IP datagram */
#define DPDK_REASM_COMPLETED   2
/** Fragment dropped (orphan / overflow / malformed); never re-submitted */
#define DPDK_REASM_REJECTED    3

/* ============================================================================
 * Configuration and Statistics
 * ============================================================================ */

/** Hard upper bound for per-datagram fragment count (config validation) */
#define DPDK_REASM_MAX_FRAGMENTS_CAP 256

/** Output buffer size for one reassembled datagram (submit out_buf) */
#define DPDK_REASM_OUT_BUF_SIZE  65536

/**
 * @brief Reassembly table configuration (per worker/shard)
 */
struct dpdk_reasm_config {
    uint32_t max_pending;       /**< Max concurrent reassembly tasks */
    uint32_t byte_budget;       /**< Max received (untrimmed) bytes stored */
    uint32_t max_fragments;     /**< Max fragments per datagram */
    uint32_t timeout_seconds;   /**< Idle timeout for incomplete tasks */
};

/**
 * @brief Reassembly statistics (monotonic counters + current gauges)
 */
struct dpdk_reasm_stats {
    uint64_t fragments_recv;    /**< Fragment packets submitted */
    uint64_t pending_created;   /**< Reassembly tasks created (first frags) */
    uint64_t completed;         /**< Datagrams reassembled */
    uint64_t timed_out;         /**< Tasks dropped by idle timeout */
    uint64_t dropped_orphan;    /**< Non-first fragments without a task */
    uint64_t dropped_overflow;  /**< First frags over max_pending/budget */
    uint64_t dropped_overlap;   /**< IPv4 trim events / IPv6 task aborts */
    uint64_t dropped_malformed; /**< Wrap, over-size, bad headers */
    uint32_t pending_count;     /**< Currently pending tasks */
    uint32_t used_bytes;        /**< Currently stored received bytes */
};

/**
 * @brief Description of a completed datagram (filled by dpdk_reasm_submit)
 */
struct dpdk_reasm_result {
    struct dpi_ip_addr src_ip;  /**< Source address (from first fragment) */
    struct dpi_ip_addr dst_ip;  /**< Destination address */
    uint8_t  ip_proto;          /**< L4 protocol (IPv4 proto / IPv6 frag next-header) */
    uint16_t src_port;          /**< L4 source port from first fragment (network order) */
    uint16_t dst_port;          /**< L4 destination port (network order) */
    uint16_t vlan_id;           /**< VLAN ID of the first fragment (0 if none) */
    uint16_t l3_len;            /**< IP header length incl. extensions */
    uint32_t total_len;         /**< Whole-datagram length written to out_buf */
};

/* ============================================================================
 * Table Lifecycle
 * ============================================================================ */

/**
 * @brief Create a reassembly table (owner-worker exclusive, lock-free)
 * @param config Configuration (all fields must be non-zero)
 * @param socket_id NUMA socket ID
 * @return Table handle or NULL on failure
 */
struct dpdk_reasm_table *dpdk_reasm_create(const struct dpdk_reasm_config *config,
                                            int socket_id);

/**
 * @brief Destroy a reassembly table, freeing all pending fragments
 * @param table Table handle
 */
void dpdk_reasm_destroy(struct dpdk_reasm_table *table);

/* ============================================================================
 * Fragment Submission
 * ============================================================================ */

/**
 * @brief Submit a parsed fragment to the reassembly table
 *
 * The table must only be accessed by its owning worker. On
 * DPDK_REASM_COMPLETED the whole IP datagram (header plus reassembled
 * payload) is written to out_buf, which the caller typically keeps as a
 * per-worker reusable buffer (>= 65535 + header bytes recommended).
 *
 * @param table Table handle
 * @param info Parsed packet info (dpi_mbuf_parse output)
 * @param mbuf The fragment packet
 * @param out_buf Caller-provided assembly buffer
 * @param out_cap Capacity of out_buf
 * @param out Filled on DPDK_REASM_COMPLETED
 * @return DPDK_REASM_PENDING, DPDK_REASM_COMPLETED, DPDK_REASM_REJECTED,
 *         or a negative dpi_errno on caller misuse
 */
int dpdk_reasm_submit(struct dpdk_reasm_table *table,
                      const struct dpi_pkt_info *info,
                      const struct rte_mbuf *mbuf,
                      uint8_t *out_buf, uint32_t out_cap,
                      struct dpdk_reasm_result *out);

/**
 * @brief Drop tasks idle longer than the configured timeout
 * @param table Table handle
 * @param now Current time
 * @return Number of tasks dropped
 */
uint32_t dpdk_reasm_check_timeouts(struct dpdk_reasm_table *table, time_t now);

/* ============================================================================
 * Statistics
 * ============================================================================ */

/**
 * @brief Get reassembly statistics
 * @param table Table handle
 * @param stats Output statistics
 */
void dpdk_reasm_get_stats(const struct dpdk_reasm_table *table,
                          struct dpdk_reasm_stats *stats);

#ifdef __cplusplus
}
#endif

#endif /* DPDK_REASM_H */
