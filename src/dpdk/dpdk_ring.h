/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpdk_ring.h - DPDK Ring Queue Interface
 */

#ifndef DPDK_RING_H
#define DPDK_RING_H

#include <stdint.h>
#include <stdbool.h>

#include <rte_ring.h>

#include "dpi_types.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Ring Configuration
 * ============================================================================ */

/**
 * @brief Ring creation flags
 */
typedef enum ring_flags {
    RING_FLAG_SP_ENQ = RING_F_SP_ENQ,     /**< Single producer */
    RING_FLAG_SC_DEQ = RING_F_SC_DEQ,     /**< Single consumer */
    RING_FLAG_EXACT_SZ = RING_F_EXACT_SZ, /**< Exact size */
} ring_flags_t;

/**
 * @brief Ring configuration
 */
typedef struct dpdk_ring_config {
    const char *name;          /**< Ring name */
    uint32_t size;             /**< Ring size (must be power of 2) */
    int socket_id;             /**< NUMA socket ID */
    uint32_t flags;            /**< Creation flags */
} dpdk_ring_config_t;

/* ============================================================================
 * Ring Handle
 * ============================================================================ */

/**
 * @brief Ring handle (wraps rte_ring)
 */
typedef struct dpdk_ring {
    struct rte_ring *ring;     /**< DPDK ring */
    char name[64];             /**< Ring name */
    uint32_t size;             /**< Ring capacity */
} dpdk_ring_t;

/* ============================================================================
 * Creation and Destruction
 * ============================================================================ */

/**
 * @brief Create ring
 * @param config Ring configuration
 * @return Ring handle or NULL on failure
 */
dpdk_ring_t *dpdk_ring_create(const dpdk_ring_config_t *config);

/**
 * @brief Lookup existing ring by name
 * @param name Ring name
 * @return Ring handle or NULL if not found
 */
dpdk_ring_t *dpdk_ring_lookup(const char *name);

/**
 * @brief Destroy ring
 * @param ring Ring handle
 */
void dpdk_ring_destroy(dpdk_ring_t *ring);

/* ============================================================================
 * Enqueue Operations
 * ============================================================================ */

/**
 * @brief Enqueue single object
 * @param ring Ring handle
 * @param obj Object pointer
 * @return DPI_SUCCESS on success, -DPI_E_IPC_FULL if full
 */
int dpdk_ring_enqueue(dpdk_ring_t *ring, void *obj);

/**
 * @brief Enqueue single object (single producer mode)
 * @param ring Ring handle
 * @param obj Object pointer
 * @return DPI_SUCCESS on success, -DPI_E_IPC_FULL if full
 */
int dpdk_ring_sp_enqueue(dpdk_ring_t *ring, void *obj);

/**
 * @brief Enqueue burst of objects
 * @param ring Ring handle
 * @param objs Object pointer array
 * @param n Number of objects
 * @return Number of objects enqueued
 */
uint32_t dpdk_ring_enqueue_bulk(dpdk_ring_t *ring, void *const *objs, uint32_t n);

/**
 * @brief Enqueue burst (single producer mode)
 * @param ring Ring handle
 * @param objs Object pointer array
 * @param n Number of objects
 * @return Number of objects enqueued
 */
uint32_t dpdk_ring_sp_enqueue_bulk(dpdk_ring_t *ring, void *const *objs, uint32_t n);

/* ============================================================================
 * Dequeue Operations
 * ============================================================================ */

/**
 * @brief Dequeue single object
 * @param ring Ring handle
 * @param obj Output object pointer
 * @return DPI_SUCCESS on success, -DPI_E_IPC_EMPTY if empty
 */
int dpdk_ring_dequeue(dpdk_ring_t *ring, void **obj);

/**
 * @brief Dequeue single object (single consumer mode)
 * @param ring Ring handle
 * @param obj Output object pointer
 * @return DPI_SUCCESS on success, -DPI_E_IPC_EMPTY if empty
 */
int dpdk_ring_sc_dequeue(dpdk_ring_t *ring, void **obj);

/**
 * @brief Dequeue burst of objects
 * @param ring Ring handle
 * @param objs Output object pointer array
 * @param n Maximum number of objects to dequeue
 * @return Number of objects dequeued
 */
uint32_t dpdk_ring_dequeue_bulk(dpdk_ring_t *ring, void **objs, uint32_t n);

/**
 * @brief Dequeue burst (single consumer mode)
 * @param ring Ring handle
 * @param objs Output object pointer array
 * @param n Maximum number of objects to dequeue
 * @return Number of objects dequeued
 */
uint32_t dpdk_ring_sc_dequeue_bulk(dpdk_ring_t *ring, void **objs, uint32_t n);

/* ============================================================================
 * Ring Information
 * ============================================================================ */

/**
 * @brief Get ring count
 * @param ring Ring handle
 * @return Number of objects in ring
 */
uint32_t dpdk_ring_count(const dpdk_ring_t *ring);

/**
 * @brief Get free space
 * @param ring Ring handle
 * @return Free space count
 */
uint32_t dpdk_ring_free_count(const dpdk_ring_t *ring);

/**
 * @brief Check if ring is empty
 * @param ring Ring handle
 * @return true if empty
 */
bool dpdk_ring_is_empty(const dpdk_ring_t *ring);

/**
 * @brief Check if ring is full
 * @param ring Ring handle
 * @return true if full
 */
bool dpdk_ring_is_full(const dpdk_ring_t *ring);

/**
 * @brief Get ring name
 * @param ring Ring handle
 * @return Ring name
 */
const char *dpdk_ring_get_name(const dpdk_ring_t *ring);

/**
 * @brief Get ring size
 * @param ring Ring handle
 * @return Ring capacity
 */
uint32_t dpdk_ring_get_size(const dpdk_ring_t *ring);

#ifdef __cplusplus
}
#endif

#endif /* DPDK_RING_H */