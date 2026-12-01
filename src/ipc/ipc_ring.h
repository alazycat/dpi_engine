/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ipc_ring.h - Multi-Ring IPC Interface for Process Communication
 *
 * Supports per-core request rings for lock-free worker-to-file-restore
 * communication. Each worker core has its own SPSC ring, eliminating
 * cross-core contention.
 */

#ifndef IPC_RING_H
#define IPC_RING_H

#include <stdint.h>
#include <stdbool.h>

#include "ipc_msg.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Configuration
 * ============================================================================ */

#define IPC_MAX_WORKERS  16  /**< Maximum number of worker cores */

/**
 * @brief Multi-ring IPC configuration
 */
typedef struct ipc_ring_config {
    uint32_t num_workers;           /**< Number of worker cores */
    uint32_t ring_size;             /**< Ring size per worker */
    int socket_id;                  /**< NUMA socket ID */
} ipc_ring_config_t;

/* ============================================================================
 * IPC Context Types
 * ============================================================================ */

/**
 * @brief Multi-ring IPC context (primary process)
 */
typedef struct ipc_multi_ctx ipc_multi_ctx_t;

/**
 * @brief Single-ring IPC context (secondary process view)
 */
typedef struct ipc_ctx ipc_ctx_t;

/* ============================================================================
 * Primary Process Initialization (Multi-Ring)
 * ============================================================================ */

/**
 * @brief Initialize multi-ring IPC as primary process
 *
 * Creates one request ring per worker core for lock-free communication.
 *
 * @param config Configuration
 * @param ctx Output context
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int ipc_multi_ring_init_primary(const ipc_ring_config_t *config,
                                  ipc_multi_ctx_t **ctx);

/**
 * @brief Cleanup multi-ring IPC context
 * @param ctx IPC context
 */
void ipc_multi_ring_cleanup(ipc_multi_ctx_t *ctx);

/**
 * @brief Get local worker's request ring (for sending)
 *
 * Returns the request ring for the current core. Each worker sends
 * messages only to its own ring, avoiding cross-core contention.
 *
 * @param ctx Multi-ring context
 * @return Single-ring context for local worker
 */
ipc_ctx_t *ipc_multi_ring_get_local(ipc_multi_ctx_t *ctx);

/**
 * @brief Get request ring by worker ID
 * @param ctx Multi-ring context
 * @param worker_id Worker ID (0 to num_workers-1)
 * @return Single-ring context or NULL
 */
ipc_ctx_t *ipc_multi_ring_get(ipc_multi_ctx_t *ctx, uint32_t worker_id);

/**
 * @brief Get number of workers
 * @param ctx Multi-ring context
 * @return Number of workers
 */
uint32_t ipc_multi_ring_num_workers(ipc_multi_ctx_t *ctx);

/* ============================================================================
 * Secondary Process Initialization (Consumer View)
 * ============================================================================ */

/**
 * @brief Initialize IPC as secondary process (file restore)
 *
 * Looks up all request rings created by primary process.
 *
 * @param config Configuration
 * @param ctx Output context
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int ipc_multi_ring_init_secondary(const ipc_ring_config_t *config,
                                   ipc_multi_ctx_t **ctx);

/**
 * @brief Receive from any worker ring (secondary process)
 *
 * Polls all worker rings in round-robin fashion.
 *
 * @param ctx Multi-ring context
 * @param msg Output message buffer
 * @param timeout_ms Timeout in milliseconds (0 = no wait)
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int ipc_multi_ring_recv_any(ipc_multi_ctx_t *ctx,
                             struct ipc_msg_header *msg,
                             uint32_t timeout_ms);

/**
 * @brief Receive batch from all worker rings (secondary process)
 *
 * Collects messages from all rings up to max_count.
 *
 * @param ctx Multi-ring context
 * @param msgs Output message array
 * @param max_count Maximum messages to receive
 * @return Number of messages received
 */
uint32_t ipc_multi_ring_recv_bulk(ipc_multi_ctx_t *ctx,
                                   struct ipc_msg_header **msgs,
                                   uint32_t max_count);

/* ============================================================================
 * Single-Ring Operations (Used by Workers)
 * ============================================================================ */

/**
 * @brief Send message (worker to file restore)
 *
 * The message is copied into a pool object and the object pointer is
 * enqueued, so callers may pass stack-allocated messages. The receiver
 * frees the pool object after copying the message into its own buffer.
 *
 * @param ctx Single-ring context (from ipc_multi_ring_get)
 * @param msg Message to send
 * @param timeout_ms Timeout in milliseconds (0 = no timeout)
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int ipc_ring_send(ipc_ctx_t *ctx, const struct ipc_msg_header *msg,
                   uint32_t timeout_ms);

/**
 * @brief Receive message from ring
 *
 * Copies the message into the caller's buffer (which must be able to
 * hold up to DPI_IPC_MAX_MSG_SIZE bytes) and releases the pool object.
 *
 * @param ctx Single-ring context
 * @param msg Output message buffer
 * @param timeout_ms Timeout in milliseconds
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int ipc_ring_recv(ipc_ctx_t *ctx, struct ipc_msg_header *msg,
                   uint32_t timeout_ms);

/**
 * @brief Check if ring is empty
 * @param ctx Single-ring context
 * @return true if empty
 */
bool ipc_ring_empty(ipc_ctx_t *ctx);

/**
 * @brief Get pending message count
 * @param ctx Single-ring context
 * @return Number of pending messages
 */
uint32_t ipc_ring_count(ipc_ctx_t *ctx);

/* ============================================================================
 * Message Pool
 * ============================================================================ */

/**
 * @brief Allocate message from IPC message pool
 * @param ctx Context (single or multi)
 * @param msg Output message pointer
 * @return DPI_SUCCESS on success, -DPI_ENOMEM on failure
 */
int ipc_msg_alloc(ipc_multi_ctx_t *ctx, struct ipc_msg_header **msg);

/**
 * @brief Free message back to pool
 * @param ctx Context
 * @param msg Message to free
 */
void ipc_msg_free(ipc_multi_ctx_t *ctx, struct ipc_msg_header *msg);

/**
 * @brief Get next message ID
 * @param ctx Context
 * @return Unique message ID
 */
uint64_t ipc_next_msg_id(ipc_multi_ctx_t *ctx);

/* ============================================================================
 * Legacy Compatibility (Single Ring)
 * ============================================================================ */

/**
 * @brief Legacy configuration for single-ring mode
 * @deprecated Use ipc_ring_config_t with num_workers=1
 */
typedef struct {
    const char *request_ring_name;
    const char *response_ring_name;
    uint32_t request_ring_size;
    uint32_t response_ring_size;
    int socket_id;
} ipc_ring_config_legacy_t;

/**
 * @brief Initialize IPC as primary (legacy single-ring)
 * @deprecated Use ipc_multi_ring_init_primary
 */
int ipc_ring_init_primary(const ipc_ring_config_legacy_t *config, ipc_ctx_t **ctx);

/**
 * @brief Initialize IPC as secondary (legacy single-ring)
 * @deprecated Use ipc_multi_ring_init_secondary
 */
int ipc_ring_init_secondary(const ipc_ring_config_legacy_t *config, ipc_ctx_t **ctx);

/**
 * @brief Cleanup single-ring context
 * @deprecated Use ipc_multi_ring_cleanup
 */
void ipc_ring_cleanup(ipc_ctx_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* IPC_RING_H */