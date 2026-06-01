/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpi_engine.c - DPI Engine Implementation (nDPI 5.0 Wrapper)
 *
 * NOTE: Memory Allocation Strategy
 * ================================
 * This module uses standard C memory allocators (calloc/free) instead of
 * DPDK allocators (rte_zmalloc/rte_free) for the following reasons:
 *
 * 1. nDPI library compatibility: nDPI expects standard C memory management
 *    for its internal structures. Using DPDK allocators could cause issues
 *    if nDPI internally uses realloc or other standard C functions.
 *
 * 2. Control plane vs data plane: DPI engine initialization and flow
 *    allocation occur in the control plane (startup, flow creation), not
 *    in the packet processing fast path. The performance difference is
 *    negligible for these one-time allocations.
 *
 * 3. Portability: Using standard allocators allows this module to be used
 *    in non-DPDK environments if needed.
 *
 * For packet processing in the fast path, DPDK allocators should still be
 * used. See dpi_flow.c for flow table implementation using rte_zmalloc.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_tcp.h>
#include <rte_udp.h>
#include <rte_byteorder.h>

#include <ndpi/ndpi_api.h>

#include "dpi_engine.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * DPI Engine Context
 * ============================================================================ */

struct dpi_engine_ctx {
    struct ndpi_global_context *ndpi_global; /**< nDPI global context */
    struct ndpi_detection_module_struct *ndpi; /**< nDPI detection module */
    dpi_stats_t stats;
};

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

/**
 * @brief Fill result from nDPI protocol structure
 */
static void fill_proto_result(dpi_engine_ctx_t *ctx,
                              ndpi_protocol proto,
                              dpi_proto_result_t *result)
{
    /* In nDPI 5.0, protocol IDs are in proto.proto */
    result->protocol_id = proto.proto.master_protocol ?
                          proto.proto.master_protocol : proto.proto.app_protocol;
    result->master_protocol = proto.proto.master_protocol;

    result->protocol_name = ndpi_get_proto_name(ctx->ndpi, result->protocol_id);
    result->master_name = result->master_protocol ?
                          ndpi_get_proto_name(ctx->ndpi, result->master_protocol) : NULL;

    /* Use ndpi_is_protocol_detected to check detection status */
    result->detected = ndpi_is_protocol_detected(proto);
    result->confidence = result->detected ? 5 : 2;
    result->category = ndpi_get_proto_category(ctx->ndpi, proto);

    ctx->stats.protocols_detected++;
}

/* ============================================================================
 * Public Functions
 * ============================================================================ */

int dpi_engine_init(const dpi_engine_config_t *config, dpi_engine_ctx_t **ctx)
{
    dpi_engine_ctx_t *engine;
    int ret;

    if (ctx == NULL) {
        return -DPI_EINVAL;
    }

    engine = calloc(1, sizeof(dpi_engine_ctx_t));
    if (engine == NULL) {
        LOG_ERROR("Failed to allocate DPI engine context");
        return -DPI_ENOMEM;
    }

    /* Initialize nDPI global context (required in 5.0) */
    engine->ndpi_global = ndpi_global_init();
    if (engine->ndpi_global == NULL) {
        LOG_ERROR("Failed to initialize nDPI global context");
        free(engine);
        return -DPI_E_DPI_INIT;
    }

    /* Initialize nDPI detection module */
    engine->ndpi = ndpi_init_detection_module(engine->ndpi_global);
    if (engine->ndpi == NULL) {
        LOG_ERROR("Failed to initialize nDPI detection module");
        free(engine);
        return -DPI_E_DPI_INIT;
    }

    /* Finalize nDPI initialization (required in 5.0) */
    ret = ndpi_finalize_initialization(engine->ndpi);
    if (ret != 0) {
        LOG_ERROR("Failed to finalize nDPI initialization: %d", ret);
        ndpi_exit_detection_module(engine->ndpi);
        free(engine);
        return -DPI_E_DPI_INIT;
    }

    *ctx = engine;

    LOG_INFO("DPI engine initialized (nDPI version: %s, protocols: %u)",
             ndpi_revision(), ndpi_get_num_protocols(engine->ndpi));

    return DPI_SUCCESS;
}

void dpi_engine_cleanup(dpi_engine_ctx_t *ctx)
{
    if (ctx == NULL) {
        return;
    }

    LOG_DEBUG("DPI engine stats: packets=%lu, detected=%lu, failures=%lu",
              ctx->stats.packets_processed,
              ctx->stats.protocols_detected,
              ctx->stats.detection_failures);

    if (ctx->ndpi != NULL) {
        ndpi_exit_detection_module(ctx->ndpi);
    }

    if (ctx->ndpi_global != NULL) {
        ndpi_global_deinit(ctx->ndpi_global);
    }

    free(ctx);
}

struct ndpi_detection_module_struct *dpi_engine_get_ndpi(dpi_engine_ctx_t *ctx)
{
    return ctx != NULL ? ctx->ndpi : NULL;
}

int dpi_process_packet(dpi_engine_ctx_t *ctx, struct ndpi_flow_struct *flow,
                       struct rte_mbuf *mbuf, dpi_proto_result_t *result)
{
    struct rte_ether_hdr *eth_hdr;
    struct rte_ipv4_hdr *ip_hdr;
    const uint8_t *l3_data;
    const uint8_t *l4_data;
    uint16_t l3_len;
    uint16_t l4_len;
    uint64_t timestamp_ms;
    ndpi_protocol proto;
    struct ndpi_flow_input_info input_info = {0};
    uint8_t protocol;
    uint8_t ip_version;
    uint32_t src_ip, dst_ip;
    uint16_t src_port, dst_port;

    if (ctx == NULL || flow == NULL || mbuf == NULL || result == NULL) {
        return -DPI_EINVAL;
    }

    ctx->stats.packets_processed++;

    /* Parse Ethernet header */
    eth_hdr = rte_pktmbuf_mtod(mbuf, struct rte_ether_hdr *);
    if (mbuf->data_len < sizeof(struct rte_ether_hdr)) {
        ctx->stats.detection_failures++;
        return -DPI_E_DPI_DETECT;
    }

    /* Get L3 data */
    l3_data = (const uint8_t *)(eth_hdr + 1);
    l3_len = mbuf->data_len - sizeof(struct rte_ether_hdr);

    /* Check IP version */
    ip_version = l3_data[0] >> 4;

    if (ip_version == 4) {
        /* IPv4 */
        ip_hdr = (struct rte_ipv4_hdr *)l3_data;
        if (l3_len < sizeof(struct rte_ipv4_hdr)) {
            ctx->stats.detection_failures++;
            return -DPI_E_DPI_DETECT;
        }

        src_ip = ip_hdr->src_addr;
        dst_ip = ip_hdr->dst_addr;
        protocol = ip_hdr->next_proto_id;

        /* Get L4 data */
        l4_data = l3_data + (ip_hdr->version_ihl & 0x0F) * 4;
        l4_len = rte_be_to_cpu_16(ip_hdr->total_length) -
                 ((ip_hdr->version_ihl & 0x0F) * 4);

        /* Set flow addresses (IPv4) */
        flow->c_address.v4 = src_ip;
        flow->s_address.v4 = dst_ip;
        flow->l4_proto = protocol;
    } else if (ip_version == 6) {
        /* IPv6 */
        const struct rte_ipv6_hdr *ip6_hdr;

        ip6_hdr = (const struct rte_ipv6_hdr *)l3_data;
        if (l3_len < sizeof(struct rte_ipv6_hdr)) {
            ctx->stats.detection_failures++;
            return -DPI_E_DPI_DETECT;
        }

        protocol = ip6_hdr->proto;

        /* Get L4 data (IPv6 header is fixed 40 bytes) */
        l4_data = l3_data + sizeof(struct rte_ipv6_hdr);
        l4_len = rte_be_to_cpu_16(ip6_hdr->payload_len);

        /* Set flow addresses (IPv6) - copy 16 bytes */
        memcpy(flow->c_address.v6, ip6_hdr->src_addr.a, 16);
        memcpy(flow->s_address.v6, ip6_hdr->dst_addr.a, 16);
        flow->l4_proto = protocol;
    } else {
        /* Unsupported IP version */
        ctx->stats.detection_failures++;
        return -DPI_E_DPI_DETECT;
    }

    /* Extract ports based on protocol */
    if (protocol == IPPROTO_TCP) {
        const struct rte_tcp_hdr *tcp = (const struct rte_tcp_hdr *)l4_data;
        if (l4_len < sizeof(struct rte_tcp_hdr)) {
            ctx->stats.detection_failures++;
            return -DPI_E_DPI_DETECT;
        }
        src_port = rte_be_to_cpu_16(tcp->src_port);
        dst_port = rte_be_to_cpu_16(tcp->dst_port);
        l4_data += (tcp->data_off >> 4) * 4;
        l4_len -= (tcp->data_off >> 4) * 4;
    } else if (protocol == IPPROTO_UDP) {
        const struct rte_udp_hdr *udp = (const struct rte_udp_hdr *)l4_data;
        if (l4_len < sizeof(struct rte_udp_hdr)) {
            ctx->stats.detection_failures++;
            return -DPI_E_DPI_DETECT;
        }
        src_port = rte_be_to_cpu_16(udp->src_port);
        dst_port = rte_be_to_cpu_16(udp->dst_port);
        l4_data += sizeof(struct rte_udp_hdr);
        l4_len -= sizeof(struct rte_udp_hdr);
    } else {
        src_port = 0;
        dst_port = 0;
    }

    /* Get timestamp in milliseconds */
    timestamp_ms = dpi_mono_ms();

    /* Set flow input info */
    input_info.in_pkt_dir = 0; /* unknown direction */
    input_info.seen_flow_beginning = 0;

    /* Set flow ports in nDPI 5.0 format (client/server model) */
    /* Note: flow addresses already set in IPv4/IPv6 specific block above */
    flow->c_port = src_port;
    flow->s_port = dst_port;

    /* Process with nDPI - new API in 5.0 */
    proto = ndpi_detection_process_packet(ctx->ndpi, flow,
                                          l4_data, l4_len,
                                          timestamp_ms,
                                          &input_info);

    /* Fill result */
    if (proto.proto.master_protocol || proto.proto.app_protocol) {
        fill_proto_result(ctx, proto, result);
    } else {
        memset(result, 0, sizeof(dpi_proto_result_t));
        ctx->stats.detection_failures++;
    }

    return DPI_SUCCESS;
}

int dpi_process_raw_packet(dpi_engine_ctx_t *ctx, struct ndpi_flow_struct *flow,
                           const uint8_t *data, uint16_t data_len,
                           uint64_t timestamp,
                           uint32_t src_ip, uint32_t dst_ip,
                           uint16_t src_port, uint16_t dst_port,
                           uint8_t protocol, dpi_proto_result_t *result)
{
    ndpi_protocol proto;
    struct ndpi_flow_input_info input_info = {0};

    if (ctx == NULL || flow == NULL || data == NULL || result == NULL) {
        return -DPI_EINVAL;
    }

    ctx->stats.packets_processed++;

    /* Set flow input info */
    input_info.in_pkt_dir = 0;
    input_info.seen_flow_beginning = 0;

    /* Set flow addresses in nDPI 5.0 format */
    flow->c_address.v4 = src_ip;
    flow->s_address.v4 = dst_ip;
    flow->c_port = src_port;
    flow->s_port = dst_port;
    flow->l4_proto = protocol;

    /* Process with nDPI */
    proto = ndpi_detection_process_packet(ctx->ndpi, flow,
                                          data, data_len,
                                          timestamp,
                                          &input_info);

    /* Fill result */
    if (proto.proto.master_protocol || proto.proto.app_protocol) {
        fill_proto_result(ctx, proto, result);
    } else {
        memset(result, 0, sizeof(dpi_proto_result_t));
        ctx->stats.detection_failures++;
    }

    return DPI_SUCCESS;
}

struct ndpi_flow_struct *dpi_flow_alloc(dpi_engine_ctx_t *ctx)
{
    struct ndpi_flow_struct *flow;

    if (ctx == NULL) {
        return NULL;
    }

    flow = calloc(1, sizeof(struct ndpi_flow_struct));
    if (flow != NULL) {
        ctx->stats.flows_created++;
    }

    return flow;
}

void dpi_flow_free(dpi_engine_ctx_t *ctx, struct ndpi_flow_struct *flow)
{
    if (ctx == NULL || flow == NULL) {
        return;
    }

    /* Free any dynamically allocated data in the flow */
    ndpi_free_flow_data(flow);

    ctx->stats.flows_destroyed++;
    free(flow);
}

void dpi_flow_reset(struct ndpi_flow_struct *flow)
{
    if (flow != NULL) {
        ndpi_free_flow_data(flow);
        memset(flow, 0, sizeof(struct ndpi_flow_struct));
    }
}

const char *dpi_get_protocol_name(dpi_engine_ctx_t *ctx, uint16_t protocol_id)
{
    if (ctx == NULL || ctx->ndpi == NULL) {
        return NULL;
    }

    return ndpi_get_proto_name(ctx->ndpi, protocol_id);
}

uint16_t dpi_get_protocol_id(dpi_engine_ctx_t *ctx, const char *name)
{
    if (ctx == NULL || ctx->ndpi == NULL || name == NULL) {
        return NDPI_PROTOCOL_UNKNOWN;
    }

    /* nDPI 5.0 doesn't have ndpi_get_protocol_id, return UNKNOWN */
    return NDPI_PROTOCOL_UNKNOWN;
}

uint8_t dpi_get_protocol_category(dpi_engine_ctx_t *ctx, uint16_t protocol_id)
{
    ndpi_protocol proto = {0};

    if (ctx == NULL || ctx->ndpi == NULL) {
        return NDPI_PROTOCOL_CATEGORY_UNSPECIFIED;
    }

    proto.proto.master_protocol = protocol_id;
    proto.proto.app_protocol = protocol_id;

    return ndpi_get_proto_category(ctx->ndpi, proto);
}

uint32_t dpi_get_protocol_count(dpi_engine_ctx_t *ctx)
{
    if (ctx == NULL || ctx->ndpi == NULL) {
        return 0;
    }

    return ndpi_get_num_protocols(ctx->ndpi);
}

bool dpi_is_encrypted_protocol(dpi_engine_ctx_t *ctx, uint16_t protocol_id)
{
    /* Common encrypted protocols */
    switch (protocol_id) {
    case NDPI_PROTOCOL_TLS:
    case NDPI_PROTOCOL_DTLS:
    case NDPI_PROTOCOL_QUIC:
    case NDPI_PROTOCOL_SSH:
    case NDPI_PROTOCOL_IPSEC:
    case NDPI_PROTOCOL_WIREGUARD:
        return true;
    default:
        return false;
    }
}

bool dpi_is_file_protocol(dpi_engine_ctx_t *ctx, uint16_t protocol_id)
{
    /* File transfer protocols - updated for nDPI 5.0 */
    switch (protocol_id) {
    case NDPI_PROTOCOL_FTP_CONTROL:
    case NDPI_PROTOCOL_FTP_DATA:
    case NDPI_PROTOCOL_HTTP:
    case NDPI_PROTOCOL_HTTP_CONNECT:
    case NDPI_PROTOCOL_SMBV1:
    case NDPI_PROTOCOL_SMBV23:
    case NDPI_PROTOCOL_TFTP:
        return true;
    default:
        return false;
    }
}

int dpi_get_flow_metadata(dpi_engine_ctx_t *ctx, struct ndpi_flow_struct *flow,
                          const char *field, char *buf, size_t size)
{
    if (ctx == NULL || flow == NULL || field == NULL || buf == NULL || size == 0) {
        return -DPI_EINVAL;
    }

    /* Get specific field based on name */
    if (strcasecmp(field, "host") == 0 || strcasecmp(field, "sni") == 0) {
        if (flow->host_server_name[0] != '\0') {
            dpi_strlcpy(buf, flow->host_server_name, size);
            return DPI_SUCCESS;
        }
    }

    return -DPI_ENOENT;
}

int dpi_get_stats(dpi_engine_ctx_t *ctx, dpi_stats_t *stats)
{
    if (ctx == NULL || stats == NULL) {
        return -DPI_EINVAL;
    }

    memcpy(stats, &ctx->stats, sizeof(dpi_stats_t));
    return DPI_SUCCESS;
}

void dpi_reset_stats(dpi_engine_ctx_t *ctx)
{
    if (ctx != NULL) {
        memset(&ctx->stats, 0, sizeof(dpi_stats_t));
    }
}
