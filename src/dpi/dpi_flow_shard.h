/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpi_flow_shard.h - Sharded Flow Table Internal Structures
 */

#ifndef DPI_FLOW_SHARD_H
#define DPI_FLOW_SHARD_H

#include <stdint.h>
#include <stdbool.h>
#include <time.h>

#include <rte_hash.h>
#include <rte_mbuf.h>

#include "dpi_flow_types.h"
#include "dpi_errno.h"
#include "metadata/metadata_handler.h"
#include "dpi_flow.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Flow ID Bit Layout
 * ============================================================================ */

/**
 * Flow ID structure (64 bits):
 *
 * ┌──────────────┬────────────────────────────────────────┐
 * │  Shard ID    │        Local Counter                   │
 * │  (8 bits)    │        (56 bits)                       │
 * └──────────────┴────────────────────────────────────────┘
 *
 * - Shard ID: identifies which shard (core) owns the flow
 * - Local Counter: per-shard unique counter
 */

#define FLOW_ID_SHARD_BITS    8
#define FLOW_ID_LOCAL_BITS    56

#define FLOW_ID_SHARD_MASK    0xFF00000000000000ULL
#define FLOW_ID_LOCAL_MASK    0x00FFFFFFFFFFFFFFULL
#define FLOW_ID_LOCAL_MAX     FLOW_ID_LOCAL_MASK

/**
 * @brief Construct flow ID from shard ID and local counter
 */
static inline uint64_t flow_id_make(uint8_t shard_id, uint64_t local_id)
{
    return ((uint64_t)shard_id << FLOW_ID_LOCAL_BITS) |
           (local_id & FLOW_ID_LOCAL_MASK);
}

/**
 * @brief Get shard ID from flow ID
 */
static inline uint8_t flow_id_get_shard(uint64_t flow_id)
{
    return (uint8_t)(flow_id >> FLOW_ID_LOCAL_BITS);
}

/**
 * @brief Get local counter from flow ID
 */
static inline uint64_t flow_id_get_local(uint64_t flow_id)
{
    return flow_id & FLOW_ID_LOCAL_MASK;
}

/* ============================================================================
 * Flow Entry Structure
 * ============================================================================ */

/**
 * @brief Flow state enumeration
 */
typedef enum flow_state {
    FLOW_STATE_NEW = 0,
    FLOW_STATE_ESTABLISHED,
    FLOW_STATE_CLOSING,
    FLOW_STATE_CLOSED,
    FLOW_STATE_TIMEOUT,
} flow_state_t;

/**
 * @brief Flow direction
 */
typedef enum flow_dir {
    FLOW_DIR_UNKNOWN = 0,
    FLOW_DIR_CLIENT_TO_SERVER,
    FLOW_DIR_SERVER_TO_CLIENT,
} flow_dir_t;

/**
 * @brief Flow entry structure (per-flow state)
 */
struct dpi_flow_entry {
    struct flow_key key;            /**< Flow identifier (5-tuple + VLAN) */
    struct ndpi_flow_struct *ndpi_flow; /**< nDPI flow state */

    /* Protocol detection */
    uint16_t protocol_id;           /**< Detected protocol ID */
    uint8_t protocol_detected;       /**< Protocol detection flag */
    uint8_t detection_confidence;   /**< Detection confidence */

    /* Flow state */
    flow_state_t state;              /**< Flow state */
    flow_dir_t direction;           /**< Flow direction */

    /* Initial packet info for direction detection */
    struct dpi_ip_addr init_src_ip;  /**< Initial packet source IP */
    uint16_t init_src_port;          /**< Initial packet source port */

    /**
     * IPS block state (0 = not blocked). Once a rule blocks this flow, the
     * verdict sticks: later packets are dropped without being inspected
     * again - a blocked flow must not come back to life because the next
     * packet does not happen to match.
     */
    uint8_t ips_blocked;             /**< enum ids_verdict, 0 = none */

    /* Statistics */
    uint64_t bytes_in;               /**< Bytes from client */
    uint64_t bytes_out;              /**< Bytes from server */
    uint32_t packets_in;             /**< Packets from client */
    uint32_t packets_out;            /**< Packets from server */

    /* Timing */
    time_t create_time;              /**< Flow creation time */
    time_t last_seen;                /**< Last packet time */
    time_t timeout_at;               /**< Timeout timestamp */

    /* Metadata */
    uint64_t flow_id;                /**< Unique flow ID (shard_id + local_counter) */
    uint8_t tcp_state;               /**< TCP state machine */

    /* File transfer tracking */
    uint64_t file_id;                /**< Current file ID */
    uint8_t file_direction;          /**< File transfer direction */
    uint8_t file_detected;           /**< File transfer detected flag */

    /* Protocol-specific metadata state */
    void *meta_state;                /**< Protocol-specific state */
    const metadata_handler_t *meta_handler; /**< Current metadata handler */
    uint8_t meta_complete;           /**< Metadata extraction complete flag */

    /* Hash table position (for O(1) deletion) */
    int32_t hash_position;           /**< Position in rte_hash */
};

/* ============================================================================
 * Per-Shard Statistics
 * ============================================================================ */

/**
 * @brief Per-shard statistics (lock-free update)
 */
struct shard_stats {
    uint64_t flows_created;
    uint64_t flows_destroyed;
    uint64_t flows_timed_out;
    uint64_t lookup_hits;
    uint64_t lookup_misses;
} __rte_cache_aligned;

/* ============================================================================
 * Flow Table Shard Structure
 * ============================================================================ */

/**
 * @brief Per-core flow table shard
 *
 * Each shard is accessed only by its owner core, enabling lock-free operations.
 */
struct flow_table_shard {
    /* Hash table for O(1) lookup */
    struct rte_hash *hash;           /**< rte_hash handle */

    /* Flow entry storage (indexed by hash position) */
    struct dpi_flow_entry *entries;  /**< Flow entry array */
    uint32_t entry_count;            /**< Current entry count */
    uint32_t max_entries;            /**< Maximum entries */

    /* nDPI flow pool */
    struct ndpi_flow_struct **ndpi_pool;
    uint32_t ndpi_pool_used;

    /* Free list for entry reuse */
    int32_t *free_list;              /**< Stack of free positions */
    uint32_t free_count;

    /* Per-shard statistics */
    struct shard_stats stats;

    /* Timeout configuration */
    uint32_t timeout_tcp;
    uint32_t timeout_udp;
    uint32_t timeout_icmp;

    /* DPI context */
    void *dpi_ctx;

    /* Flow ID allocation */
    uint64_t next_flow_id;           /**< Next local counter */
    uint8_t shard_id;                 /**< Shard ID (core ID) */

    /* Padding to cache line size */
} __rte_cache_aligned;

/* ============================================================================
 * Sharded Flow Table Structure
 * ============================================================================ */

/**
 * @brief Global sharded flow table
 */
struct sharded_flow_table {
    struct flow_table_shard *shards; /**< Array of shards */
    uint32_t num_shards;              /**< Number of shards */
    uint32_t max_flows_per_shard;     /**< Max flows per shard */

    /* Global configuration */
    void *dpi_ctx;

    /* Timeout defaults */
    uint32_t timeout_tcp;
    uint32_t timeout_udp;
    uint32_t timeout_icmp;
};

/* ============================================================================
 * Shard Operations (Internal)
 * ============================================================================ */

/**
 * @brief Create a single shard
 * @param max_entries Maximum entries for this shard
 * @param hash_size Hash table size
 * @param shard_id Shard ID
 * @param socket_id NUMA socket ID
 * @param dpi_ctx DPI engine context
 * @return Shard pointer or NULL on failure
 */
struct flow_table_shard *flow_shard_create(
    uint32_t max_entries,
    uint32_t hash_size,
    uint8_t shard_id,
    int socket_id,
    void *dpi_ctx);

/**
 * @brief Destroy a shard
 * @param shard Shard to destroy
 */
void flow_shard_destroy(struct flow_table_shard *shard);

/**
 * @brief Clear all entries in a shard
 * @param shard Shard to clear
 */
void flow_shard_clear(struct flow_table_shard *shard);

/**
 * @brief Find or create flow entry in shard
 * @param shard Shard pointer
 * @param key Flow key
 * @param rss_hash RSS hash value from packet
 * @param create Create if not found
 * @param is_new Output: true if newly created
 * @return Flow entry or NULL
 */
struct dpi_flow_entry *flow_shard_find_or_create(
    struct flow_table_shard *shard,
    const struct flow_key *key,
    uint32_t rss_hash,
    bool create,
    bool *is_new);

/**
 * @brief Find flow entry in shard
 * @param shard Shard pointer
 * @param key Flow key
 * @param rss_hash RSS hash value from packet
 * @return Flow entry or NULL if not found
 */
struct dpi_flow_entry *flow_shard_find(
    struct flow_table_shard *shard,
    const struct flow_key *key,
    uint32_t rss_hash);

/**
 * @brief Delete flow entry from shard
 * @param shard Shard pointer
 * @param key Flow key
 * @param rss_hash RSS hash value from packet
 * @return DPI_SUCCESS on success, -DPI_ENOENT if not found
 */
int flow_shard_delete(
    struct flow_table_shard *shard,
    const struct flow_key *key,
    uint32_t rss_hash);

/**
 * @brief Check timeouts in shard
 * @param shard Shard pointer
 * @param now Current time
 * @param cb Optional per-flow notification callback (called before destroy);
 *        type flow_shard_timeout_cb_t is declared in dpi_flow.h
 * @param user_data Passed to cb
 * @return Number of timed out flows
 */
uint32_t flow_shard_check_timeouts(
    struct flow_table_shard *shard,
    time_t now,
    flow_shard_timeout_cb_t cb,
    void *user_data);

/**
 * @brief Get shard statistics
 * @param shard Shard pointer
 * @param stats Output statistics
 */
void flow_shard_get_stats(
    const struct flow_table_shard *shard,
    struct shard_stats *stats);

#ifdef __cplusplus
}
#endif

#endif /* DPI_FLOW_SHARD_H */
