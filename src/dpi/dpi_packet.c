/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpi_packet.c - Per-Packet Pipeline (shared by RX workers and replay)
 *
 * Extracted verbatim from the RX worker loop so the offline pcap replay
 * exercises production code instead of a lookalike.
 */

#include <string.h>

#include "dpi_packet.h"
#include "common/log.h"
#include "dpi_errno.h"
#include "dpdk/dpdk_mbuf.h"
#include "rules/ids_engine.h"

int dpi_packet_process(struct dpi_packet_ctx *ctx, struct rte_mbuf *mbuf,
                       struct dpi_packet_result *out)
{
    const uint8_t *assembled_payload = NULL;
    uint32_t assembled_len = 0;
    struct dpi_flow_entry *flow = NULL;
    int ret;

    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (ctx == NULL || ctx->flow_table == NULL || mbuf == NULL) {
        return -DPI_EINVAL;
    }

    ret = flow_table_process_packet_ex(ctx->flow_table, ctx->worker_id, mbuf,
                                       ctx->reasm, ctx->assemble_buf,
                                       ctx->assemble_buf_size, &flow,
                                       &assembled_payload, &assembled_len);
    if (ret == -DPI_E_DPI_FRAGMENT) {
        if (out != NULL) {
            out->fragment_absorbed = true;
        }
        return ret;
    }
    if (ret != DPI_SUCCESS) {
        return ret;
    }

    if (out != NULL) {
        out->processed = true;
    }

    if (out != NULL) {
        /* A blocked flow keeps its verdict even though later packets are not
         * inspected any more; otherwise the engine's last verdict is what a
         * forwarding layer acts on. */
        out->ips_verdict = (flow->ips_blocked != 0)
                               ? flow->ips_blocked
                               : (uint8_t)ids_engine_last_verdict(
                                     ctx->worker_id);
    }

    if (!flow->protocol_detected) {
        return DPI_SUCCESS;
    }

    if (out != NULL) {
        out->protocol_detected = true;
        out->protocol_id = flow->protocol_id;
    }

    /* File transfer detection: assembled datagrams provide the L4 payload
     * directly (no re-parse of the first-fragment mbuf); atomic packets
     * parse the mbuf as before. */
    if (ctx->file_detector == NULL) {
        return DPI_SUCCESS;
    }

    {
        const uint8_t *payload = NULL;
        uint32_t payload_len = 0;

        if (assembled_payload != NULL) {
            payload = assembled_payload;
            payload_len = assembled_len;
        } else {
            struct dpi_pkt_info pkt_info;

            if (dpi_mbuf_parse(mbuf, &pkt_info) == DPI_SUCCESS) {
                payload = pkt_info.payload;
                payload_len = pkt_info.payload_len;
            }
        }

        if (payload != NULL && payload_len > 0) {
            file_detector_check(ctx->file_detector, ctx->worker_id, flow,
                                payload, payload_len);
            if (out != NULL) {
                out->file_checked = true;
            }
        }
    }

    return DPI_SUCCESS;
}
