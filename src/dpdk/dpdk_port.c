/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpdk_port.c - DPDK Port Management Implementation
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>
#include <rte_ring.h>
#include <rte_bus.h>
#include <rte_malloc.h>
#include <rte_dev.h>

#include "dpdk_port.h"
#include "common/log.h"
#include "common/utils.h"

/* ============================================================================
 * EAL Initialization
 * ============================================================================ */

static int eal_initialized = 0;

int dpdk_eal_init(int *argc, char ***argv)
{
    int ret;

    if (eal_initialized) {
        LOG_DEBUG("DPDK EAL already initialized");
        return DPI_SUCCESS;
    }

    ret = rte_eal_init(*argc, *argv);
    if (ret < 0) {
        LOG_ERROR("Failed to initialize DPDK EAL: %s", rte_strerror(rte_errno));
        return -DPI_E_DPDK_INIT;
    }

    *argc -= ret;
    *argv += ret;

    eal_initialized = 1;

    LOG_INFO("DPDK EAL initialized successfully");
    LOG_INFO("Process type: %s", dpdk_is_primary() ? "PRIMARY" : "SECONDARY");
    LOG_INFO("Available ports: %u", dpdk_port_count());

    return DPI_SUCCESS;
}

void dpdk_eal_cleanup(void)
{
    if (eal_initialized) {
        rte_eal_cleanup();
        eal_initialized = 0;
    }
}

bool dpdk_is_primary(void)
{
    return rte_eal_process_type() == RTE_PROC_PRIMARY;
}

/* ============================================================================
 * Port Initialization
 * ============================================================================ */

int dpdk_port_init(struct dpdk_port_config *config, struct dpdk_port_ctx **ctx)
{
    struct dpdk_port_ctx *port_ctx;
    struct rte_eth_dev_info dev_info;
    struct rte_eth_conf port_conf;
    struct rte_eth_rxconf rx_conf;
    struct rte_eth_txconf tx_conf;
    uint16_t i;
    int ret;

    if (config == NULL || ctx == NULL) {
        return -DPI_EINVAL;
    }

    /* Validate port */
    if (!dpdk_port_is_valid(config->port_id)) {
        LOG_ERROR("Invalid port ID: %u", config->port_id);
        return -DPI_E_DPDK_PORT;
    }

    /* Allocate context */
    port_ctx = rte_zmalloc("dpdk_port_ctx", sizeof(struct dpdk_port_ctx),
                           RTE_CACHE_LINE_SIZE);
    if (port_ctx == NULL) {
        LOG_ERROR("Failed to allocate port context");
        return -DPI_ENOMEM;
    }

    port_ctx->port_id = config->port_id;
    port_ctx->nb_rx_queues = config->nb_rx_queues;
    port_ctx->nb_tx_queues = config->nb_tx_queues;

    /* Get device info */
    ret = rte_eth_dev_info_get(config->port_id, &dev_info);
    if (ret != 0) {
        LOG_ERROR("Failed to get device info for port %u", config->port_id);
        rte_free(port_ctx);
        return -DPI_E_DPDK_PORT;
    }

    /* Create memory pool name */
    snprintf(port_ctx->pool_name, sizeof(port_ctx->pool_name),
             "mbuf_pool_%u", config->port_id);

    /* Create mbuf pool (only in primary process) */
    if (dpdk_is_primary()) {
        port_ctx->mbuf_pool = rte_pktmbuf_pool_create(
            port_ctx->pool_name,
            config->mbuf_pool_size,
            config->mbuf_cache_size,
            0,
            config->mbuf_data_size,
            config->socket_id);

        if (port_ctx->mbuf_pool == NULL) {
            LOG_ERROR("Failed to create mbuf pool for port %u: %s",
                      config->port_id, rte_strerror(rte_errno));
            rte_free(port_ctx);
            return -DPI_E_DPDK_MEMPOOL;
        }

        LOG_DEBUG("Created mbuf pool '%s' with %u entries",
                  port_ctx->pool_name, config->mbuf_pool_size);
    } else {
        /* Secondary process: lookup existing pool */
        port_ctx->mbuf_pool = rte_mempool_lookup(port_ctx->pool_name);
        if (port_ctx->mbuf_pool == NULL) {
            LOG_ERROR("Failed to lookup mbuf pool '%s'", port_ctx->pool_name);
            rte_free(port_ctx);
            return -DPI_E_DPDK_MEMPOOL;
        }
    }

    /* Configure port */
    memset(&port_conf, 0, sizeof(port_conf));

    /* RSS configuration */
    if (config->rss_enable && (dev_info.flow_type_rss_offloads != 0)) {
        port_conf.rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
        port_conf.rx_adv_conf.rss_conf.rss_key = NULL;
        port_conf.rx_adv_conf.rss_conf.rss_hf = dev_info.flow_type_rss_offloads;
    }

    /* RX offloads - CRC stripping is default in newer DPDK versions */

    ret = rte_eth_dev_configure(config->port_id,
                                 config->nb_rx_queues,
                                 config->nb_tx_queues,
                                 &port_conf);
    if (ret != 0) {
        LOG_ERROR("Failed to configure port %u: %s",
                  config->port_id, rte_strerror(rte_errno));
        rte_free(port_ctx);
        return -DPI_E_DPDK_CONFIG;
    }

    /* Setup RX queues */
    memset(&rx_conf, 0, sizeof(rx_conf));
    rx_conf.rx_free_thresh = 32;

    for (i = 0; i < config->nb_rx_queues; i++) {
        ret = rte_eth_rx_queue_setup(config->port_id, i,
                                      config->rx_desc,
                                      config->socket_id,
                                      &rx_conf,
                                      port_ctx->mbuf_pool);
        if (ret != 0) {
            LOG_ERROR("Failed to setup RX queue %u for port %u: %s",
                      i, config->port_id, rte_strerror(rte_errno));
            rte_free(port_ctx);
            return -DPI_E_DPDK_QUEUE;
        }
    }

    /* Setup TX queues */
    memset(&tx_conf, 0, sizeof(tx_conf));
    tx_conf.tx_free_thresh = 32;
    tx_conf.tx_rs_thresh = 32;

    for (i = 0; i < config->nb_tx_queues; i++) {
        ret = rte_eth_tx_queue_setup(config->port_id, i,
                                      config->tx_desc,
                                      config->socket_id,
                                      &tx_conf);
        if (ret != 0) {
            LOG_ERROR("Failed to setup TX queue %u for port %u: %s",
                      i, config->port_id, rte_strerror(rte_errno));
            rte_free(port_ctx);
            return -DPI_E_DPDK_QUEUE;
        }
    }

    /* Get MAC address */
    ret = rte_eth_macaddr_get(config->port_id, &port_ctx->mac_addr);
    if (ret != 0) {
        LOG_WARN("Failed to get MAC address for port %u", config->port_id);
    }

    /* Get MTU */
    ret = rte_eth_dev_get_mtu(config->port_id, &port_ctx->mtu);
    if (ret != 0) {
        port_ctx->mtu = 1500; /* Default */
    }

    port_ctx->started = false;

    *ctx = port_ctx;

    LOG_INFO("Port %u initialized: MAC=%s, MTU=%u",
             config->port_id,
             dpdk_port_mac_str(port_ctx, (char[64]){0}, 64),
             port_ctx->mtu);

    return DPI_SUCCESS;
}

int dpdk_port_start(struct dpdk_port_ctx *ctx)
{
    int ret;

    if (ctx == NULL) {
        return -DPI_EINVAL;
    }

    if (ctx->started) {
        LOG_DEBUG("Port %u already started", ctx->port_id);
        return DPI_SUCCESS;
    }

    /* Start port */
    ret = rte_eth_dev_start(ctx->port_id);
    if (ret != 0) {
        LOG_ERROR("Failed to start port %u: %s",
                  ctx->port_id, rte_strerror(rte_errno));
        return -DPI_E_DPDK_START;
    }

    /* Enable promiscuous mode if configured */
    rte_eth_promiscuous_enable(ctx->port_id);

    ctx->started = true;

    LOG_INFO("Port %u started", ctx->port_id);

    return DPI_SUCCESS;
}

void dpdk_port_stop(struct dpdk_port_ctx *ctx)
{
    if (ctx == NULL || !ctx->started) {
        return;
    }

    rte_eth_dev_stop(ctx->port_id);
    ctx->started = false;

    LOG_INFO("Port %u stopped", ctx->port_id);
}

void dpdk_port_close(struct dpdk_port_ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }

    if (ctx->started) {
        dpdk_port_stop(ctx);
    }

    rte_eth_dev_close(ctx->port_id);
    rte_free(ctx);
}

/* ============================================================================
 * Packet Operations
 * ============================================================================ */

uint16_t dpdk_rx_burst(struct dpdk_port_ctx *ctx, uint16_t queue_id,
                       struct rte_mbuf **mbufs, uint16_t nb_mbufs)
{
    if (ctx == NULL || mbufs == NULL || nb_mbufs == 0) {
        return 0;
    }

    return rte_eth_rx_burst(ctx->port_id, queue_id, mbufs, nb_mbufs);
}

struct rte_mempool *dpdk_port_mbuf_pool(struct dpdk_port_ctx *ctx)
{
    return (ctx != NULL) ? ctx->mbuf_pool : NULL;
}

uint16_t dpdk_tx_burst(struct dpdk_port_ctx *ctx, uint16_t queue_id,
                       struct rte_mbuf **mbufs, uint16_t nb_mbufs)
{
    if (ctx == NULL || mbufs == NULL || nb_mbufs == 0) {
        return 0;
    }

    return rte_eth_tx_burst(ctx->port_id, queue_id, mbufs, nb_mbufs);
}

void dpdk_mbuf_free(struct rte_mbuf *mbuf)
{
    if (mbuf != NULL) {
        rte_pktmbuf_free(mbuf);
    }
}

void dpdk_mbuf_free_bulk(struct rte_mbuf **mbufs, uint16_t nb_mbufs)
{
    uint16_t i;

    if (mbufs == NULL) {
        return;
    }

    for (i = 0; i < nb_mbufs; i++) {
        if (mbufs[i] != NULL) {
            rte_pktmbuf_free(mbufs[i]);
            mbufs[i] = NULL;
        }
    }
}

/* ============================================================================
 * Port Information
 * ============================================================================ */

int dpdk_port_get_stats(struct dpdk_port_ctx *ctx, struct dpdk_port_stats *stats)
{
    struct rte_eth_stats rte_stats;
    int ret;

    if (ctx == NULL || stats == NULL) {
        return -DPI_EINVAL;
    }

    ret = rte_eth_stats_get(ctx->port_id, &rte_stats);
    if (ret != 0) {
        return -DPI_E_DPDK_PORT;
    }

    stats->rx_packets = rte_stats.ipackets;
    stats->tx_packets = rte_stats.opackets;
    stats->rx_bytes = rte_stats.ibytes;
    stats->tx_bytes = rte_stats.obytes;
    stats->rx_missed = rte_stats.imissed;
    stats->rx_errors = rte_stats.ierrors;
    stats->tx_errors = rte_stats.oerrors;
    stats->rx_nombuf = rte_stats.rx_nombuf;

    return DPI_SUCCESS;
}

void dpdk_port_reset_stats(struct dpdk_port_ctx *ctx)
{
    if (ctx != NULL) {
        rte_eth_stats_reset(ctx->port_id);
    }
}

uint16_t dpdk_port_count(void)
{
    return rte_eth_dev_count_avail();
}

bool dpdk_port_is_valid(uint16_t port_id)
{
    return rte_eth_dev_is_valid_port(port_id);
}

char *dpdk_port_mac_str(struct dpdk_port_ctx *ctx, char *buf, size_t size)
{
    if (ctx == NULL || buf == NULL || size < 18) {
        return NULL;
    }

    snprintf(buf, size, "%02X:%02X:%02X:%02X:%02X:%02X",
             ctx->mac_addr.addr_bytes[0],
             ctx->mac_addr.addr_bytes[1],
             ctx->mac_addr.addr_bytes[2],
             ctx->mac_addr.addr_bytes[3],
             ctx->mac_addr.addr_bytes[4],
             ctx->mac_addr.addr_bytes[5]);

    return buf;
}

void dpdk_port_print_info(struct dpdk_port_ctx *ctx)
{
    struct rte_eth_dev_info dev_info;
    char mac_str[32];
    int ret;

    if (ctx == NULL) {
        return;
    }

    ret = rte_eth_dev_info_get(ctx->port_id, &dev_info);
    if (ret != 0) {
        LOG_WARN("Failed to get device info for port %u", ctx->port_id);
        return;
    }

    LOG_INFO("=== Port %u Information ===", ctx->port_id);
    LOG_INFO("  Driver: %s", dev_info.driver_name);
    LOG_INFO("  MAC: %s", dpdk_port_mac_str(ctx, mac_str, sizeof(mac_str)));
    LOG_INFO("  MTU: %u", ctx->mtu);
    LOG_INFO("  RX queues: %u", ctx->nb_rx_queues);
    LOG_INFO("  TX queues: %u", ctx->nb_tx_queues);
    LOG_INFO("  Socket: %d", (int)rte_eth_dev_socket_id(ctx->port_id));
}

/* ============================================================================
 * RSS Configuration
 * ============================================================================ */

int dpdk_port_setup_rss_reta(struct dpdk_port_ctx *ctx, uint32_t num_queues)
{
    struct rte_eth_rss_reta_entry64 reta_conf[RTE_ETH_RETA_GROUP_SIZE] = {0};
    uint32_t i;
    uint32_t reta_size;
    int ret;

    if (ctx == NULL) {
        return -DPI_EINVAL;
    }

    if (num_queues == 0 || num_queues > ctx->nb_rx_queues) {
        LOG_ERROR("Invalid num_queues: %u (nb_rx_queues: %u)",
                  num_queues, ctx->nb_rx_queues);
        return -DPI_EINVAL;
    }

    /* Get RETA size from device */
    struct rte_eth_dev_info dev_info;
    ret = rte_eth_dev_info_get(ctx->port_id, &dev_info);
    if (ret != 0) {
        LOG_ERROR("Failed to get device info for port %u", ctx->port_id);
        return -DPI_E_DPDK_PORT;
    }

    reta_size = RTE_MIN(dev_info.reta_size, RTE_ETH_RSS_RETA_SIZE_512);
    if (reta_size == 0) {
        LOG_WARN("RSS RETA not supported on port %u", ctx->port_id);
        return DPI_SUCCESS;  /* Not an error, just not supported */
    }

    /* Initialize RETA configuration */
    for (i = 0; i < RTE_ETH_RETA_GROUP_SIZE; i++) {
        reta_conf[i].mask = ~0ULL;  /* All entries in this group */
    }

    /* Fill RETA with round-robin queue assignment */
    for (i = 0; i < reta_size; i++) {
        uint32_t group = i / RTE_ETH_RETA_GROUP_SIZE;
        uint32_t entry = i % RTE_ETH_RETA_GROUP_SIZE;
        reta_conf[group].reta[entry] = i % num_queues;
    }

    /* Update RETA */
    ret = rte_eth_dev_rss_reta_update(ctx->port_id, reta_conf, reta_size);
    if (ret != 0) {
        LOG_ERROR("Failed to update RSS RETA: %s", rte_strerror(rte_errno));
        return -DPI_E_DPDK_CONFIG;
    }

    LOG_INFO("Configured RSS RETA: %u entries distributed across %u queues",
             reta_size, num_queues);

    return DPI_SUCCESS;
}

int dpdk_port_get_rss_config(struct dpdk_port_ctx *ctx, uint64_t *rss_hf)
{
    struct rte_eth_rss_conf rss_conf;
    int ret;

    if (ctx == NULL || rss_hf == NULL) {
        return -DPI_EINVAL;
    }

    memset(&rss_conf, 0, sizeof(rss_conf));

    ret = rte_eth_dev_rss_hash_conf_get(ctx->port_id, &rss_conf);
    if (ret != 0) {
        LOG_WARN("Failed to get RSS config: %s", rte_strerror(rte_errno));
        *rss_hf = 0;
        return -DPI_E_DPDK_PORT;
    }

    *rss_hf = rss_conf.rss_hf;

    return DPI_SUCCESS;
}