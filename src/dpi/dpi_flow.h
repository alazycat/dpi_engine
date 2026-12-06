/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpi_flow.h - Sharded Flow Table Interface
 */

#ifndef DPI_FLOW_H
#define DPI_FLOW_H

#include <stdint.h>
#include <stdbool.h>
#include <time.h>

#include <rte_mbuf.h>

#include "dpi_flow_types.h"
#include "dpi_errno.h"
#include "dpi_engine.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Defined in dpdk/dpdk_reasm.h; passed by pointer to flow_table_process_packet_ex */
struct dpdk_reasm_table;

struct dpi_flow_entry;

/* ============================================================================
 * Flow Table Configuration
 * ============================================================================ */

/**
 * @brief Sharded flow table configuration
 */
typedef struct flow_table_config {
    uint32_t max_flows_per_shard;   /**< Maximum concurrent flows per shard */
    uint32_t hash_size_per_shard;   /**< Hash table size per shard */
    uint32_t num_shards;            /**< Number of shards (worker cores) */
    uint32_t timeout_tcp;           /**< TCP flow timeout (seconds) */
    uint32_t timeout_udp;           /**< UDP flow timeout (seconds) */
    uint32_t timeout_icmp;          /**< ICMP flow timeout (seconds) */
    int socket_id;                  /**< NUMA socket ID */
} flow_table_config_t;

/* ============================================================================
 * Flow Table Handle
 * ============================================================================ */

/**
 * @brief Flow table handle (opaque, sharded)
 */
typedef struct sharded_flow_table flow_table_t;

/* ============================================================================
 * Initialization and Cleanup
 * ============================================================================ */

/**
 * @brief Create sharded flow table
 * @param config Configuration
 * @param dpi_ctx DPI engine context
 * @return Flow table handle or NULL on failure
 */
flow_table_t *flow_table_create(const flow_table_config_t *config,
                                 dpi_engine_ctx_t *dpi_ctx);

/**
 * @brief Destroy flow table
 * @param table Flow table handle
 */
void flow_table_destroy(flow_table_t *table);

/**
 * @brief Clear all flows
 * @param table Flow table handle
 */
void flow_table_clear(flow_table_t *table);

/* ============================================================================
 * Flow Operations (Lock-Free, Local Shard Only)
 * ============================================================================ */

/**
 * @brief Find or create flow in local shard
 *
 * This function operates on the current core's shard only.
 * Uses RSS hash from mbuf for optimal performance.
 *
 * @param table Flow table handle
 * @param key Flow key
 * @param rss_hash RSS hash value from packet (0 to compute internally)
 * @param create Create if not found
 * @param is_new Output flag indicating new flow
 * @return Flow entry or NULL
 */
struct dpi_flow_entry *flow_table_find_or_create(flow_table_t *table,
                                                   const struct flow_key *key,
                                                   uint32_t rss_hash,
                                                   bool create,
                                                   bool *is_new);

/**
 * @brief Find flow by key in local shard
 * @param table Flow table handle
 * @param key Flow key
 * @param rss_hash RSS hash value from packet
 * @return Flow entry or NULL if not found
 */
struct dpi_flow_entry *flow_table_find(flow_table_t *table,
                                        const struct flow_key *key,
                                        uint32_t rss_hash);

/**
 * @brief Delete flow from local shard
 * @param table Flow table handle
 * @param key Flow key
 * @param rss_hash RSS hash value from packet
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int flow_table_delete(flow_table_t *table,
                      const struct flow_key *key,
                      uint32_t rss_hash);

/**
 * @brief Process packet and update flow
 *
 * Extracts flow key, RSS hash, and performs DPI processing.
 * Operates on the shard owned by the calling worker: one RX queue is
 * always drained by one worker, so shard selection must use the
 * worker ID, not the raw lcore ID (lcores may be numbered >= num_shards).
 *
 * @param table Flow table handle
 * @param shard_id Shard index (worker ID == RX queue ID)
 * @param mbuf Packet mbuf (contains RSS hash)
 * @param flow Output flow entry
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int flow_table_process_packet(flow_table_t *table,
                               uint32_t shard_id,
                               struct rte_mbuf *mbuf,
                               struct dpi_flow_entry **flow);

/**
 * @brief Process packet and update flow, with fragment reassembly
 *
 * Same contract as flow_table_process_packet, plus:
 * - Fragment packets are handed to the caller-owned (per-worker)
 *   reassembly table and never open flows; PENDING/REJECTED returns
 *   -DPI_E_DPI_FRAGMENT with *flow untouched.
 * - On datagram completion the flow is created from the first
 *   fragment's cached headers (real ports), nDPI runs on the whole
 *   assembled datagram, and the assembled_payload/assembled_len out
 *   params point to the L4 payload inside scratch_buf (valid until the
 *   next submit).
 *
 * @param table Flow table handle
 * @param shard_id Shard index (worker ID == RX queue ID)
 * @param mbuf Packet mbuf (contains RSS hash)
 * @param reasm Per-worker reassembly table (NULL = disabled, legacy path)
 * @param scratch_buf Output buffer for the assembled datagram, at least
 *                    DPDK_REASM_OUT_BUF_SIZE bytes (required reasm != NULL)
 * @param scratch_cap scratch_buf capacity
 * @param flow Output flow entry
 * @param assembled_payload Optional output: L4 payload pointer
 * @param assembled_len Optional output: L4 payload length
 * @return DPI_SUCCESS, -DPI_E_DPI_FRAGMENT (fragment absorbed), or a
 *         negative error code
 */
int flow_table_process_packet_ex(flow_table_t *table,
                                 uint32_t shard_id,
                                 struct rte_mbuf *mbuf,
                                 struct dpdk_reasm_table *reasm,
                                 uint8_t *scratch_buf, uint32_t scratch_cap,
                                 struct dpi_flow_entry **flow,
                                 const uint8_t **assembled_payload,
                                 uint32_t *assembled_len);

/* ============================================================================
 * Flow Timeout Management (Per-Shard)
 * ============================================================================ */

/**
 * @brief Callback invoked for each flow about to be destroyed by timeout
 * @param flow Flow entry being destroyed (still valid during the callback)
 * @param user_data Caller-provided context
 */
typedef void (*flow_shard_timeout_cb_t)(struct dpi_flow_entry *flow,
                                         void *user_data);

/**
 * @brief Check flow timeouts in the given shard
 * @param table Flow table handle
 * @param shard_id Shard index (worker ID == RX queue ID)
 * @param now Current time
 * @param cb Optional per-flow notification callback (called before destroy)
 * @param user_data Passed to cb
 * @return Number of timed out flows
 */
uint32_t flow_table_check_timeouts(flow_table_t *table,
                                    uint32_t shard_id, time_t now,
                                    flow_shard_timeout_cb_t cb,
                                    void *user_data);

/**
 * @brief Set flow timeout
 * @param flow Flow entry
 * @param timeout_seconds Timeout in seconds
 */
void flow_set_timeout(struct dpi_flow_entry *flow, uint32_t timeout_seconds);

/**
 * @brief Check if flow is expired
 * @param flow Flow entry
 * @param now Current time
 * @return true if expired
 */
bool flow_is_expired(const struct dpi_flow_entry *flow, time_t now);

/* ============================================================================
 * Flow Statistics (Global Aggregate)
 * ============================================================================ */

/**
 * @brief Flow table statistics (aggregated across all shards)
 */
typedef struct flow_table_stats {
    uint32_t active_flows;          /**< Current active flows (all shards) */
    uint32_t max_flows;             /**< Maximum flows (all shards) */
    uint64_t flows_created;         /**< Total flows created */
    uint64_t flows_destroyed;       /**< Total flows destroyed */
    uint64_t flows_timed_out;       /**< Flows timed out */
    uint64_t hash_collisions;       /**< Hash collisions */
    uint64_t lookup_hits;           /**< Lookup hits */
    uint64_t lookup_misses;         /**< Lookup misses */
} flow_table_stats_t;

/**
 * @brief Get flow table statistics (aggregated)
 *
 * Note: Statistics are aggregated from all shards.
 * Values may not be atomically consistent across shards.
 *
 * @param table Flow table handle
 * @param stats Output statistics
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int flow_table_get_stats(flow_table_t *table, flow_table_stats_t *stats);

/**
 * @brief Get active flow count (aggregated)
 * @param table Flow table handle
 * @return Total active flows across all shards
 */
uint32_t flow_table_count(flow_table_t *table);

/**
 * @brief Check if flow table is empty
 * @param table Flow table handle
 * @return true if all shards are empty
 */
bool flow_table_is_empty(flow_table_t *table);

/**
 * @brief Check if flow table is full
 * @param table Flow table handle
 * @return true if any shard is full
 */
bool flow_table_is_full(flow_table_t *table);

/* ============================================================================
 * Flow Iteration (Cross-Core, Requires Coordination)
 * ============================================================================ */

/**
 * @brief Flow iterator callback
 */
typedef void (*flow_iterator_cb)(struct dpi_flow_entry *flow, void *arg);

/**
 * @brief Iterate over all flows (across all shards)
 *
 * WARNING: This operation iterates across all shards.
 * Should only be called when workers are paused or during shutdown.
 *
 * @param table Flow table handle
 * @param callback Callback function
 * @param arg User argument
 * @return Number of flows iterated
 */
uint32_t flow_table_foreach(flow_table_t *table,
                             flow_iterator_cb callback, void *arg);

/* ============================================================================
 * Flow Key Utilities
 * ============================================================================ */

/**
 * @brief Extract flow key from packet
 * @param mbuf Packet mbuf
 * @param key Output flow key
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int flow_key_from_packet(struct rte_mbuf *mbuf, struct flow_key *key);

/**
 * @brief Get RSS hash from packet
 *
 * Returns the hardware-computed RSS hash from mbuf.
 * This is used for O(1) hash table lookup.
 *
 * @param mbuf Packet mbuf
 * @return RSS hash value (0 if not available)
 */
uint32_t flow_key_get_rss_hash(struct rte_mbuf *mbuf);

/**
 * @brief Print flow key
 * @param key Flow key
 * @param buf Output buffer
 * @param size Buffer size
 * @return Pointer to buffer
 */
char *flow_key_to_string(const struct flow_key *key, char *buf, size_t size);

/**
 * @brief Calculate flow key hash (fallback if RSS not available)
 * @param key Flow key
 * @return Hash value
 */
uint32_t flow_key_hash(const struct flow_key *key);

/* ============================================================================
 * Shard Management (Internal)
 * ============================================================================ */

/**
 * @brief Get local shard for current core
 *
 * This function returns the shard assigned to the current lcore.
 * Used for lock-free operations.
 *
 * @param table Flow table handle
 * @return Local shard pointer
 */
struct flow_table_shard *flow_table_get_local_shard(flow_table_t *table);

/**
 * @brief Get shard by ID
 * @param table Flow table handle
 * @param shard_id Shard ID (0 to num_shards-1)
 * @return Shard pointer or NULL
 */
struct flow_table_shard *flow_table_get_shard(flow_table_t *table, uint32_t shard_id);

/**
 * @brief Enable IPS enforcement (flow blocking)
 *
 * Off by default: while false the engine's verdicts are informational and a
 * flow is never remembered as blocked, which keeps the process a sensor.
 */
void dpi_flow_set_enforcement(bool enabled);

/** @brief Whether enforcement is on */
bool dpi_flow_enforcement_enabled(void);

/** @brief Number of flows blocked since start (0 when not enforcing) */
uint64_t dpi_flow_blocked_count(void);

#ifdef __cplusplus
}
#endif

#endif /* DPI_FLOW_H */