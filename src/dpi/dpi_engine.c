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
#include "dpdk/dpdk_mbuf.h"
#include "dpdk/dpdk_reasm.h"
#include "common/log.h"
#include "common/utils.h"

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
    struct dpi_pkt_info info;
    struct ndpi_flow_input_info input_info = {0};
    ndpi_protocol proto;
    uint64_t timestamp_ms;
    int ret;

    if (ctx == NULL || flow == NULL || mbuf == NULL || result == NULL) {
        return -DPI_EINVAL;
    }

    ctx->stats.packets_processed++;

    /* Shared parser: bounded header access, VLAN and IPv4/IPv6 support.
     * Header-declared lengths are clamped to captured data inside the
     * parser, so nDPI never receives out-of-bounds pointers/lengths. */
    ret = dpi_mbuf_parse(mbuf, &info);
    if (ret != DPI_SUCCESS) {
        ctx->stats.detection_failures++;
        return -DPI_E_DPI_DETECT;
    }

    /* Non-initial fragments carry no L4 header to inspect */
    if (info.is_fragment && !info.is_first_fragment) {
        memset(result, 0, sizeof(dpi_proto_result_t));
        return DPI_SUCCESS;
    }

    /* Fill nDPI flow input (addresses in network byte order) */
    if (info.l3_proto == 4) {
        flow->c_address.v4 = info.src_ip.v4;
        flow->s_address.v4 = info.dst_ip.v4;
    } else if (info.l3_proto == 6) {
        memcpy(flow->c_address.v6, info.src_ip.v6, 16);
        memcpy(flow->s_address.v6, info.dst_ip.v6, 16);
    } else {
        ctx->stats.detection_failures++;
        return -DPI_E_DPI_DETECT;
    }
    flow->l4_proto = info.ip_proto;

    /* nDPI expects host-order ports */
    flow->c_port = rte_be_to_cpu_16(info.src_port);
    flow->s_port = rte_be_to_cpu_16(info.dst_port);

    timestamp_ms = dpi_mono_ms();

    input_info.in_pkt_dir = 0; /* unknown direction */
    input_info.seen_flow_beginning = 0;

    /* nDPI parses the L3 packet itself: it expects the pointer to the
     * IP header and the captured length from there on (headers plus
     * payload). */
    {
        uint16_t l2_offset = (const uint8_t *)info.l3_hdr -
                             (const uint8_t *)info.eth_hdr;
        uint16_t l3_captured = rte_pktmbuf_data_len(mbuf) - l2_offset;

        proto = ndpi_detection_process_packet(ctx->ndpi, flow,
                                              (const unsigned char *)info.l3_hdr,
                                              l3_captured,
                                              timestamp_ms,
                                              &input_info);
    }

    /* Fill result */
    if (proto.proto.master_protocol || proto.proto.app_protocol) {
        fill_proto_result(ctx, proto, result);
    } else {
        memset(result, 0, sizeof(dpi_proto_result_t));
        ctx->stats.detection_failures++;
    }

    return DPI_SUCCESS;
}

int dpi_process_assembled(dpi_engine_ctx_t *ctx, struct ndpi_flow_struct *flow,
                          const struct dpdk_reasm_result *info,
                          const uint8_t *datagram, uint32_t datagram_len,
                          dpi_proto_result_t *result)
{
    struct ndpi_flow_input_info input_info = {0};
    ndpi_protocol proto;
    uint64_t timestamp_ms;

    if (ctx == NULL || flow == NULL || info == NULL ||
        datagram == NULL || result == NULL || datagram_len == 0) {
        return -DPI_EINVAL;
    }

    ctx->stats.packets_processed++;

    /* Flow input comes from the cached first-fragment headers */
    if (info->src_ip.family == DPI_IP_FAMILY_IPV4) {
        flow->c_address.v4 = info->src_ip.v4;
        flow->s_address.v4 = info->dst_ip.v4;
    } else {
        memcpy(flow->c_address.v6, info->src_ip.v6, 16);
        memcpy(flow->s_address.v6, info->dst_ip.v6, 16);
    }
    flow->l4_proto = info->ip_proto;

    /* nDPI expects host-order ports */
    flow->c_port = rte_be_to_cpu_16(info->src_port);
    flow->s_port = rte_be_to_cpu_16(info->dst_port);

    timestamp_ms = dpi_mono_ms();

    input_info.in_pkt_dir = 0; /* unknown direction */
    input_info.seen_flow_beginning = 0;

    /* nDPI takes a 16-bit packet length; clamping the tail of a jumbo
     * datagram never affects protocol detection */
    if (datagram_len > 65535) {
        datagram_len = 65535;
    }

    /* nDPI parses the datagram itself: pointer to the IP header and the
     * captured length from there on (headers plus payload), same feed as
     * dpi_process_packet for atomic packets. */
    proto = ndpi_detection_process_packet(ctx->ndpi, flow, datagram,
                                          (uint16_t)datagram_len,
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

    /* nDPI 5.0 indexes its proto_defaults[] table with the id passed in
     * ndpi_get_proto_category() without a bounds check, so an id beyond
     * the compiled protocol table reads out of bounds (reproducible as a
     * segfault under ASan with id 9999). This wrapper takes an arbitrary
     * uint16_t from callers, so guard it here. */
    if (protocol_id >= (uint16_t)ndpi_get_num_protocols(ctx->ndpi)) {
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
