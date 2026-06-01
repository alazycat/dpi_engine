/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpi_flow.h - Flow Management Interface
 */

#ifndef DPI_FLOW_H
#define DPI_FLOW_H

#include <stdint.h>
#include <stdbool.h>
#include <time.h>

#include <rte_mbuf.h>

#include "dpi_types.h"
#include "dpi_errno.h"
#include "../common/hash.h"
#include "dpi_engine.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Flow State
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

/* ============================================================================
 * Flow Structure
 * ============================================================================ */

/**
 * @brief Flow entry structure
 */
struct dpi_flow_entry {
    struct flow_key key;            /**< Flow identifier */
    struct ndpi_flow_struct *ndpi_flow; /**< nDPI flow state */

    /* Protocol detection */
    uint16_t protocol_id;           /**< Detected protocol ID */
    uint8_t protocol_detected;      /**< Protocol detection flag */
    uint8_t detection_confidence;   /**< Detection confidence */

    /* Flow state */
    flow_state_t state;             /**< Flow state */
    flow_dir_t direction;           /**< Flow direction */

    /* Initial packet info for direction detection */
    struct dpi_ip_addr init_src_ip; /**< Initial packet source IP */
    uint16_t init_src_port;         /**< Initial packet source port */

    /* Statistics */
    uint64_t bytes_in;              /**< Bytes from client */
    uint64_t bytes_out;             /**< Bytes from server */
    uint32_t packets_in;            /**< Packets from client */
    uint32_t packets_out;           /**< Packets from server */

    /* Timing */
    time_t create_time;             /**< Flow creation time */
    time_t last_seen;               /**< Last packet time */
    time_t timeout_at;              /**< Timeout timestamp */

    /* Metadata */
    uint64_t flow_id;               /**< Unique flow ID */
    uint8_t tcp_state;              /**< TCP state machine */

    /* File transfer tracking */
    uint64_t file_id;               /**< Current file ID */
    uint8_t file_direction;         /**< File transfer direction */
    uint8_t file_detected;          /**< File transfer detected flag */

    /* Protocol-specific metadata state */
    union {
        struct dpi_meta_smtp smtp;   /**< SMTP metadata state */
        struct dpi_meta_ftp ftp;    /**< FTP metadata state */
        struct dpi_meta_ssh ssh;    /**< SSH metadata state */
    } meta;

    uint8_t meta_type;              /**< Active metadata type (0=none, SMTP=1, FTP=2, SSH=3) */
    uint8_t meta_complete;          /**< Metadata extraction complete flag */

    /* Hash entry */
    struct dpi_flow_entry *next;    /**< Collision chain */
};

/* ============================================================================
 * Flow Table Configuration
 * ============================================================================ */

/**
 * @brief Flow table configuration
 */
typedef struct flow_table_config {
    uint32_t max_flows;             /**< Maximum concurrent flows */
    uint32_t hash_size;             /**< Hash table size */
    uint32_t timeout_tcp;           /**< TCP flow timeout (seconds) */
    uint32_t timeout_udp;           /**< UDP flow timeout (seconds) */
    uint32_t timeout_icmp;          /**< ICMP flow timeout (seconds) */
    uint32_t cleanup_interval;      /**< Cleanup interval (seconds) */
    int socket_id;                  /**< NUMA socket ID */
} flow_table_config_t;

/* ============================================================================
 * Flow Table Handle
 * ============================================================================ */

/**
 * @brief Flow table handle (opaque)
 */
typedef struct flow_table flow_table_t;

/* ============================================================================
 * Initialization and Cleanup
 * ============================================================================ */

/**
 * @brief Create flow table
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
 * Flow Operations
 * ============================================================================ */

/**
 * @brief Find or create flow
 * @param table Flow table handle
 * @param key Flow key
 * @param create Create if not found
 * @param is_new Output flag indicating new flow
 * @return Flow entry or NULL
 */
struct dpi_flow_entry *flow_table_find_or_create(flow_table_t *table,
                                                   const struct flow_key *key,
                                                   bool create, bool *is_new);

/**
 * @brief Find flow by key
 * @param table Flow table handle
 * @param key Flow key
 * @return Flow entry or NULL if not found
 */
struct dpi_flow_entry *flow_table_find(flow_table_t *table,
                                        const struct flow_key *key);

/**
 * @brief Delete flow
 * @param table Flow table handle
 * @param key Flow key
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int flow_table_delete(flow_table_t *table, const struct flow_key *key);

/**
 * @brief Process packet and update flow
 * @param table Flow table handle
 * @param mbuf Packet mbuf
 * @param flow Output flow entry
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int flow_table_process_packet(flow_table_t *table, struct rte_mbuf *mbuf,
                               struct dpi_flow_entry **flow);

/* ============================================================================
 * Flow Timeout Management
 * ============================================================================ */

/**
 * @brief Check flow timeout
 * @param table Flow table handle
 * @param now Current time
 * @return Number of timed out flows
 */
uint32_t flow_table_check_timeouts(flow_table_t *table, time_t now);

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
 * Flow Statistics
 * ============================================================================ */

/**
 * @brief Flow table statistics
 */
typedef struct flow_table_stats {
    uint32_t active_flows;          /**< Current active flows */
    uint32_t max_flows;             /**< Maximum flows */
    uint32_t flows_created;         /**< Total flows created */
    uint32_t flows_destroyed;       /**< Total flows destroyed */
    uint32_t flows_timed_out;       /**< Flows timed out */
    uint32_t hash_collisions;       /**< Hash collisions */
    uint32_t lookup_hits;           /**< Lookup hits */
    uint32_t lookup_misses;         /**< Lookup misses */
} flow_table_stats_t;

/**
 * @brief Get flow table statistics
 * @param table Flow table handle
 * @param stats Output statistics
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int flow_table_get_stats(flow_table_t *table, flow_table_stats_t *stats);

/**
 * @brief Get active flow count
 * @param table Flow table handle
 * @return Active flow count
 */
uint32_t flow_table_count(flow_table_t *table);

/* ============================================================================
 * Flow Iteration
 * ============================================================================ */

/**
 * @brief Flow iterator callback
 */
typedef void (*flow_iterator_cb)(struct dpi_flow_entry *flow, void *arg);

/**
 * @brief Iterate over all flows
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
 * @brief Print flow key
 * @param key Flow key
 * @param buf Output buffer
 * @param size Buffer size
 * @return Pointer to buffer
 */
char *flow_key_to_string(const struct flow_key *key, char *buf, size_t size);

/**
 * @brief Calculate flow key hash
 * @param key Flow key
 * @return Hash value
 */
uint32_t flow_key_hash(const struct flow_key *key);

#ifdef __cplusplus
}
#endif

#endif /* DPI_FLOW_H */