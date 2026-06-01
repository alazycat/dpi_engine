/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ipc_ring.h - IPC Ring Interface for Process Communication
 */

#ifndef IPC_RING_H
#define IPC_RING_H

#include <stdint.h>
#include <stdbool.h>

#include "../dpdk/dpdk_ring.h"
#include "ipc_msg.h"
#include "dpi_types.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * IPC Ring Configuration
 * ============================================================================ */

/**
 * @brief IPC ring configuration
 */
typedef struct ipc_ring_config {
    const char *request_ring_name;  /**< Request ring name */
    const char *response_ring_name; /**< Response ring name */
    uint32_t request_ring_size;     /**< Request ring size */
    uint32_t response_ring_size;    /**< Response ring size */
    int socket_id;                  /**< NUMA socket ID */
} ipc_ring_config_t;

/* ============================================================================
 * IPC Context
 * ============================================================================ */

/**
 * @brief IPC context (opaque)
 */
typedef struct ipc_ctx ipc_ctx_t;

/* ============================================================================
 * Initialization
 * ============================================================================ */

/**
 * @brief Initialize IPC as primary process
 * @param config Configuration
 * @param ctx Output context
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int ipc_ring_init_primary(const ipc_ring_config_t *config, ipc_ctx_t **ctx);

/**
 * @brief Initialize IPC as secondary process
 * @param config Configuration
 * @param ctx Output context
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int ipc_ring_init_secondary(const ipc_ring_config_t *config, ipc_ctx_t **ctx);

/**
 * @brief Cleanup IPC context
 * @param ctx IPC context
 */
void ipc_ring_cleanup(ipc_ctx_t *ctx);

/* ============================================================================
 * Message Send/Receive
 * ============================================================================ */

/**
 * @brief Send message (primary to secondary)
 * @param ctx IPC context
 * @param msg Message to send
 * @param timeout_ms Timeout in milliseconds (0 = no timeout)
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int ipc_ring_send(ipc_ctx_t *ctx, const struct ipc_msg_header *msg, uint32_t timeout_ms);

/**
 * @brief Receive message (secondary)
 * @param ctx IPC context
 * @param msg Output message buffer
 * @param timeout_ms Timeout in milliseconds (0 = no wait)
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int ipc_ring_recv(ipc_ctx_t *ctx, struct ipc_msg_header *msg, uint32_t timeout_ms);

/**
 * @brief Send response (secondary to primary)
 * @param ctx IPC context
 * @param msg Response message
 * @param timeout_ms Timeout in milliseconds
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int ipc_ring_send_response(ipc_ctx_t *ctx, const struct ipc_msg_header *msg, uint32_t timeout_ms);

/**
 * @brief Receive response (primary)
 * @param ctx IPC context
 * @param msg Output message buffer
 * @param timeout_ms Timeout in milliseconds
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int ipc_ring_recv_response(ipc_ctx_t *ctx, struct ipc_msg_header *msg, uint32_t timeout_ms);

/* ============================================================================
 * Batch Operations
 * ============================================================================ */

/**
 * @brief Send batch of messages
 * @param ctx IPC context
 * @param msgs Message array
 * @param count Number of messages
 * @return Number of messages sent
 */
uint32_t ipc_ring_send_bulk(ipc_ctx_t *ctx, struct ipc_msg_header **msgs, uint32_t count);

/**
 * @brief Receive batch of messages
 * @param ctx IPC context
 * @param msgs Output message array
 * @param max_count Maximum number of messages
 * @return Number of messages received
 */
uint32_t ipc_ring_recv_bulk(ipc_ctx_t *ctx, struct ipc_msg_header **msgs, uint32_t max_count);

/* ============================================================================
 * Status Functions
 * ============================================================================ */

/**
 * @brief Check if IPC is initialized
 * @param ctx IPC context
 * @return true if initialized
 */
bool ipc_ring_is_initialized(ipc_ctx_t *ctx);

/**
 * @brief Get pending message count
 * @param ctx IPC context
 * @return Number of pending messages
 */
uint32_t ipc_ring_pending_count(ipc_ctx_t *ctx);

/**
 * @brief Check if request ring is empty
 * @param ctx IPC context
 * @return true if empty
 */
bool ipc_ring_request_empty(ipc_ctx_t *ctx);

/**
 * @brief Check if response ring is empty
 * @param ctx IPC context
 * @return true if empty
 */
bool ipc_ring_response_empty(ipc_ctx_t *ctx);

/**
 * @brief Get message ID counter
 * @param ctx IPC context
 * @return Next message ID
 */
uint64_t ipc_ring_next_msg_id(ipc_ctx_t *ctx);

/* ============================================================================
 * Message Pool (Performance Optimization)
 * ============================================================================ */

/**
 * @brief Allocate message from IPC message pool
 * @param ctx IPC context
 * @param msg Output message pointer
 * @return DPI_SUCCESS on success, -DPI_ENOMEM on failure
 */
int ipc_ring_msg_alloc(ipc_ctx_t *ctx, struct ipc_msg_header **msg);

/**
 * @brief Free message back to IPC message pool
 * @param ctx IPC context
 * @param msg Message to free
 */
void ipc_ring_msg_free(ipc_ctx_t *ctx, struct ipc_msg_header *msg);

#ifdef __cplusplus
}
#endif

#endif /* IPC_RING_H */