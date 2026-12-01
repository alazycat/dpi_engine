/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpi_engine.h - DPI Engine Interface (nDPI Wrapper)
 */

#ifndef DPI_ENGINE_H
#define DPI_ENGINE_H

#include <stdint.h>
#include <stdbool.h>
#include <time.h>

#include <rte_mbuf.h>
#include <ndpi/ndpi_typedefs.h>

#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Defined in dpdk/dpdk_reasm.h; passed by pointer to dpi_process_assembled */
struct dpdk_reasm_result;

/* ============================================================================
 * DPI Configuration
 * ============================================================================ */

/**
 * @brief DPI engine configuration
 */
typedef struct dpi_engine_config {
    uint32_t detection_tick_resolution; /**< Tick resolution in ms */
    bool enable_protocol_guess;    /**< Enable protocol guessing */
    bool enable_ja3_plus;          /**< Enable JA3+ fingerprinting */
    const char **enabled_protocols; /**< NULL-terminated list of protocols to enable */
} dpi_engine_config_t;

/* ============================================================================
 * DPI Context
 * ============================================================================ */

/**
 * @brief DPI engine context (opaque)
 */
typedef struct dpi_engine_ctx dpi_engine_ctx_t;

/* ============================================================================
 * Protocol Information
 * ============================================================================ */

/**
 * @brief Extended protocol information
 */
typedef struct dpi_proto_result {
    uint16_t protocol_id;        /**< nDPI protocol ID */
    uint16_t master_protocol;    /**< Master protocol ID */
    const char *protocol_name;   /**< Protocol name string */
    const char *master_name;     /**< Master protocol name */
    uint8_t confidence;          /**< Detection confidence (0-5) */
    bool detected;               /**< Detection complete flag */
    uint8_t category;            /**< Protocol category */
} dpi_proto_result_t;

/* ============================================================================
 * Initialization and Cleanup
 * ============================================================================ */

/**
 * @brief Initialize DPI engine
 * @param config Configuration (NULL for defaults)
 * @param ctx Output context
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int dpi_engine_init(const dpi_engine_config_t *config, dpi_engine_ctx_t **ctx);

/**
 * @brief Cleanup DPI engine
 * @param ctx Engine context
 */
void dpi_engine_cleanup(dpi_engine_ctx_t *ctx);

/**
 * @brief Get nDPI detection module (for advanced usage)
 * @param ctx Engine context
 * @return nDPI detection module or NULL
 */
struct ndpi_detection_module_struct *dpi_engine_get_ndpi(dpi_engine_ctx_t *ctx);

/* ============================================================================
 * Protocol Detection
 * ============================================================================ */

/**
 * @brief Process packet for protocol detection
 * @param ctx Engine context
 * @param flow Flow state (must be allocated by caller)
 * @param mbuf DPDK mbuf containing packet
 * @param result Output detection result
 * @return DPI_SUCCESS on success, negative error code on failure
 *
 * This function should be called for each packet in a flow until
 * result->detected becomes true.
 */
int dpi_process_packet(dpi_engine_ctx_t *ctx, struct ndpi_flow_struct *flow,
                       struct rte_mbuf *mbuf, dpi_proto_result_t *result);

/**
 * @brief Process an assembled IP datagram for protocol detection
 * @param ctx Engine context
 * @param flow Flow state (must be allocated by caller)
 * @param info Reassembly result (first-fragment addresses/ports/proto)
 * @param datagram Whole IP datagram (starts at the IP header)
 * @param datagram_len Datagram length in bytes
 * @param result Output detection result
 * @return DPI_SUCCESS on success, negative error code on failure
 *
 * Unified IPv4/IPv6 entry for reassembled fragments: nDPI is fed the
 * whole datagram starting at the IP header, same as dpi_process_packet.
 */
int dpi_process_assembled(dpi_engine_ctx_t *ctx, struct ndpi_flow_struct *flow,
                          const struct dpdk_reasm_result *info,
                          const uint8_t *datagram, uint32_t datagram_len,
                          dpi_proto_result_t *result);

/* ============================================================================
 * Flow State Management
 * ============================================================================ */

/**
 * @brief Allocate flow state
 * @param ctx Engine context
 * @return Flow state or NULL on failure
 */
struct ndpi_flow_struct *dpi_flow_alloc(dpi_engine_ctx_t *ctx);

/**
 * @brief Free flow state
 * @param ctx Engine context
 * @param flow Flow state
 */
void dpi_flow_free(dpi_engine_ctx_t *ctx, struct ndpi_flow_struct *flow);

/**
 * @brief Reset flow state for reuse
 * @param flow Flow state
 */
void dpi_flow_reset(struct ndpi_flow_struct *flow);

/* ============================================================================
 * Protocol Information
 * ============================================================================ */

/**
 * @brief Get protocol name by ID
 * @param ctx Engine context
 * @param protocol_id Protocol ID
 * @return Protocol name or NULL
 */
const char *dpi_get_protocol_name(dpi_engine_ctx_t *ctx, uint16_t protocol_id);

/**
 * @brief Get protocol ID by name
 * @param ctx Engine context
 * @param name Protocol name
 * @return Protocol ID or 0 if not found
 */
uint16_t dpi_get_protocol_id(dpi_engine_ctx_t *ctx, const char *name);

/**
 * @brief Get protocol category
 * @param ctx Engine context
 * @param protocol_id Protocol ID
 * @return Protocol category
 */
uint8_t dpi_get_protocol_category(dpi_engine_ctx_t *ctx, uint16_t protocol_id);

/**
 * @brief Get number of supported protocols
 * @param ctx Engine context
 * @return Number of protocols
 */
uint32_t dpi_get_protocol_count(dpi_engine_ctx_t *ctx);

/* ============================================================================
 * Detection Helpers
 * ============================================================================ */

/**
 * @brief Check if protocol is encrypted
 * @param ctx Engine context
 * @param protocol_id Protocol ID
 * @return true if protocol uses encryption
 */
bool dpi_is_encrypted_protocol(dpi_engine_ctx_t *ctx, uint16_t protocol_id);

/**
 * @brief Check if protocol is file transfer
 * @param ctx Engine context
 * @param protocol_id Protocol ID
 * @return true if protocol transfers files
 */
bool dpi_is_file_protocol(dpi_engine_ctx_t *ctx, uint16_t protocol_id);

/**
 * @brief Get detected flow metadata
 * @param ctx Engine context
 * @param flow Flow state
 * @param field Field name (e.g., "host", "url", "sni")
 * @param buf Output buffer
 * @param size Buffer size
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int dpi_get_flow_metadata(dpi_engine_ctx_t *ctx, struct ndpi_flow_struct *flow,
                          const char *field, char *buf, size_t size);

/* ============================================================================
 * Statistics
 * ============================================================================ */

/**
 * @brief DPI engine statistics
 */
typedef struct dpi_stats {
    uint64_t packets_processed;  /**< Total packets processed */
    uint64_t protocols_detected; /**< Successful detections */
    uint64_t detection_failures; /**< Detection failures */
    uint64_t flows_created;      /**< Flows created */
    uint64_t flows_destroyed;    /**< Flows destroyed */
} dpi_stats_t;

/**
 * @brief Get engine statistics
 * @param ctx Engine context
 * @param stats Output statistics
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int dpi_get_stats(dpi_engine_ctx_t *ctx, dpi_stats_t *stats);

/**
 * @brief Reset engine statistics
 * @param ctx Engine context
 */
void dpi_reset_stats(dpi_engine_ctx_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* DPI_ENGINE_H */