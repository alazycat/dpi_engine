/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpdk_port.h - DPDK Port Management Interface
 */

#ifndef DPDK_PORT_H
#define DPDK_PORT_H

#include <stdint.h>
#include <stdbool.h>

#include <rte_mbuf.h>
#include <rte_mempool.h>
#include <rte_ethdev.h>

#include "dpi_types.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Port Configuration
 * ============================================================================ */

/**
 * @brief Port configuration structure
 */
struct dpdk_port_config {
    uint16_t port_id;           /**< Port ID */
    uint16_t nb_rx_queues;      /**< Number of RX queues */
    uint16_t nb_tx_queues;      /**< Number of TX queues */
    uint16_t rx_desc;           /**< RX descriptor count */
    uint16_t tx_desc;           /**< TX descriptor count */
    uint32_t mbuf_pool_size;    /**< mbuf pool size */
    uint16_t mbuf_cache_size;   /**< Per-core mbuf cache size */
    uint16_t mbuf_data_size;    /**< mbuf data size */
    int socket_id;              /**< NUMA socket ID */
    bool promiscuous;           /**< Enable promiscuous mode */
    bool rss_enable;            /**< Enable RSS */
};

typedef struct dpdk_port_config dpdk_port_config_t;

/**
 * @brief Port statistics
 */
struct dpdk_port_stats {
    uint64_t rx_packets;        /**< Received packets */
    uint64_t tx_packets;        /**< Transmitted packets */
    uint64_t rx_bytes;          /**< Received bytes */
    uint64_t tx_bytes;          /**< Transmitted bytes */
    uint64_t rx_missed;         /**< Missed packets */
    uint64_t rx_errors;         /**< RX errors */
    uint64_t tx_errors;         /**< TX errors */
    uint64_t rx_nombuf;         /**< RX mbuf allocation failures */
};

typedef struct dpdk_port_stats dpdk_port_stats_t;

/* ============================================================================
 * Port Context
 * ============================================================================ */

/**
 * @brief Port context structure
 */
struct dpdk_port_ctx {
    uint16_t port_id;           /**< Port ID */
    struct rte_mempool *mbuf_pool; /**< mbuf memory pool */
    char pool_name[64];         /**< Memory pool name */
    uint16_t nb_rx_queues;      /**< Number of RX queues */
    uint16_t nb_tx_queues;      /**< Number of TX queues */
    struct rte_ether_addr mac_addr; /**< MAC address */
    uint16_t mtu;               /**< Maximum transmission unit */
    bool started;               /**< Port started flag */
};

typedef struct dpdk_port_ctx dpdk_port_ctx_t;

/* ============================================================================
 * Initialization and Cleanup
 * ============================================================================ */

/**
 * @brief Initialize DPDK EAL
 * @param argc Pointer to argument count
 * @param argv Argument vector
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int dpdk_eal_init(int *argc, char ***argv);

/**
 * @brief Cleanup DPDK EAL
 */
void dpdk_eal_cleanup(void);

/**
 * @brief Check if process is primary
 * @return true if primary process
 */
bool dpdk_is_primary(void);

/**
 * @brief Initialize port
 * @param config Port configuration
 * @param ctx Output port context
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int dpdk_port_init(struct dpdk_port_config *config, struct dpdk_port_ctx **ctx);

/**
 * @brief Start port
 * @param ctx Port context
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int dpdk_port_start(struct dpdk_port_ctx *ctx);

/**
 * @brief Stop port
 * @param ctx Port context
 */
void dpdk_port_stop(struct dpdk_port_ctx *ctx);

/**
 * @brief Close port
 * @param ctx Port context
 */
void dpdk_port_close(struct dpdk_port_ctx *ctx);

/* ============================================================================
 * Packet Operations
 * ============================================================================ */

/**
 * @brief Receive burst of packets
 * @param ctx Port context
 * @param queue_id Queue ID
 * @param mbufs Array of mbuf pointers
 * @param nb_mbufs Maximum number of mbufs to receive
 * @return Number of packets received
 */
uint16_t dpdk_rx_burst(struct dpdk_port_ctx *ctx, uint16_t queue_id,
                       struct rte_mbuf **mbufs, uint16_t nb_mbufs);

/**
 * @brief Transmit burst of packets
 * @param ctx Port context
 * @param queue_id Queue ID
 * @param mbufs Array of mbuf pointers
 * @param nb_mbufs Number of mbufs to transmit
 * @return Number of packets transmitted
 */
uint16_t dpdk_tx_burst(struct dpdk_port_ctx *ctx, uint16_t queue_id,
                       struct rte_mbuf **mbufs, uint16_t nb_mbufs);

/**
 * @brief Free mbuf
 * @param mbuf mbuf pointer
 */
void dpdk_mbuf_free(struct rte_mbuf *mbuf);

/**
 * @brief Free burst of mbufs
 * @param mbufs Array of mbuf pointers
 * @param nb_mbufs Number of mbufs
 */
void dpdk_mbuf_free_bulk(struct rte_mbuf **mbufs, uint16_t nb_mbufs);

/* ============================================================================
 * Port Information
 * ============================================================================ */

/**
 * @brief Get port statistics
 * @param ctx Port context
 * @param stats Output statistics
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int dpdk_port_get_stats(struct dpdk_port_ctx *ctx, struct dpdk_port_stats *stats);

/**
 * @brief Reset port statistics
 * @param ctx Port context
 */
void dpdk_port_reset_stats(struct dpdk_port_ctx *ctx);

/**
 * @brief Get number of available ports
 * @return Number of ports
 */
uint16_t dpdk_port_count(void);

/**
 * @brief Check if port is valid
 * @param port_id Port ID
 * @return true if valid
 */
bool dpdk_port_is_valid(uint16_t port_id);

/**
 * @brief Get port MAC address string
 * @param ctx Port context
 * @param buf Output buffer
 * @param size Buffer size
 * @return Pointer to buffer
 */
char *dpdk_port_mac_str(struct dpdk_port_ctx *ctx, char *buf, size_t size);

/**
 * @brief Print port information
 * @param ctx Port context
 */
void dpdk_port_print_info(struct dpdk_port_ctx *ctx);

#ifdef __cplusplus
}
#endif

#endif /* DPDK_PORT_H */