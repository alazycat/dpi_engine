/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpi_packet.h - Per-Packet Pipeline (shared by RX workers and replay)
 *
 * The RX worker loop and the offline pcap replay must run exactly the same
 * sequence: sharded flow tracking (including fragment reassembly), protocol
 * detection, metadata extraction and file-transfer detection. That body
 * lives here so the two callers cannot drift apart.
 */

#ifndef DPI_PACKET_H
#define DPI_PACKET_H

#include <stdbool.h>
#include <stdint.h>

#include <rte_mbuf.h>

#include "dpi/dpi_flow.h"
#include "dpi/dpi_flow_shard.h"
#include "dpdk/dpdk_reasm.h"
#include "filexfer/file_detector.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Everything one worker needs to process a single packet
 *
 * The optional members mirror the RX worker: reassembly is off when
 * @c reasm is NULL, file detection is off when @c file_detector is NULL.
 */
struct dpi_packet_ctx {
    flow_table_t *flow_table;
    struct file_detector_ctx *file_detector; /**< Optional */
    struct dpdk_reasm_table *reasm;          /**< Optional */
    uint8_t *assemble_buf;                   /**< Required when reasm != NULL */
    uint32_t assemble_buf_size;
    uint32_t worker_id;
};

/** What happened to one packet (all fields optional to the caller) */
struct dpi_packet_result {
    bool processed;          /**< The flow table accepted the packet */
    bool fragment_absorbed;  /**< IP fragment stored, nothing else ran */
    bool protocol_detected;
    uint16_t protocol_id;    /**< nDPI app protocol when detected */
    bool file_checked;       /**< File detector saw a non-empty payload */
    /**
     * Verdict for this packet (enum ids_verdict). Carries the flow's block
     * state when the flow is already blocked, so a forwarding layer keeps
     * dropping without the engine having to re-match.
     */
    uint8_t ips_verdict;
};

/**
 * @brief Run one received packet through the whole pipeline
 *
 * The mbuf is not consumed: the caller keeps ownership and frees it, which
 * matches both the RX loop and the replay loop.
 *
 * @param ctx Pipeline context
 * @param mbuf Received packet
 * @param out Optional result details (may be NULL)
 * @return DPI_SUCCESS when the packet was accounted for,
 *         -DPI_E_DPI_FRAGMENT when it was absorbed by reassembly,
 *         or another negative dpi_errno
 */
int dpi_packet_process(struct dpi_packet_ctx *ctx, struct rte_mbuf *mbuf,
                       struct dpi_packet_result *out);

#ifdef __cplusplus
}
#endif

#endif /* DPI_PACKET_H */
