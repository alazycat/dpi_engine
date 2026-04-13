/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpdk_ring.c - DPDK Ring Queue Implementation
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rte_ring.h>
#include <rte_errno.h>
#include <rte_malloc.h>

#include "dpdk_ring.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * Ring Creation and Destruction
 * ============================================================================ */

dpdk_ring_t *dpdk_ring_create(const dpdk_ring_config_t *config)
{
    dpdk_ring_t *ring;
    struct rte_ring *rte_ring;

    if (config == NULL || config->name == NULL || config->size == 0) {
        return NULL;
    }

    ring = rte_zmalloc("dpdk_ring", sizeof(dpdk_ring_t), RTE_CACHE_LINE_SIZE);
    if (ring == NULL) {
        LOG_ERROR("Failed to allocate ring structure");
        return NULL;
    }

    /* Create DPDK ring */
    rte_ring = rte_ring_create(config->name, config->size,
                                config->socket_id, config->flags);
    if (rte_ring == NULL) {
        LOG_ERROR("Failed to create ring '%s': %s",
                  config->name, rte_strerror(rte_errno));
        rte_free(ring);
        return NULL;
    }

    ring->ring = rte_ring;
    dpi_strlcpy(ring->name, config->name, sizeof(ring->name));
    ring->size = rte_ring_get_size(rte_ring);

    LOG_DEBUG("Created ring '%s' with size %u", config->name, ring->size);

    return ring;
}

dpdk_ring_t *dpdk_ring_lookup(const char *name)
{
    dpdk_ring_t *ring;
    struct rte_ring *rte_ring;

    if (name == NULL) {
        return NULL;
    }

    rte_ring = rte_ring_lookup(name);
    if (rte_ring == NULL) {
        LOG_DEBUG("Ring '%s' not found", name);
        return NULL;
    }

    ring = rte_zmalloc("dpdk_ring", sizeof(dpdk_ring_t), RTE_CACHE_LINE_SIZE);
    if (ring == NULL) {
        LOG_ERROR("Failed to allocate ring structure");
        return NULL;
    }

    ring->ring = rte_ring;
    dpi_strlcpy(ring->name, name, sizeof(ring->name));
    ring->size = rte_ring_get_size(rte_ring);

    LOG_DEBUG("Looked up ring '%s' with size %u", name, ring->size);

    return ring;
}

void dpdk_ring_destroy(dpdk_ring_t *ring)
{
    if (ring == NULL) {
        return;
    }

    LOG_DEBUG("Destroyed ring '%s'", ring->name);

    rte_free(ring);
}

/* ============================================================================
 * Enqueue Operations
 * ============================================================================ */

int dpdk_ring_enqueue(dpdk_ring_t *ring, void *obj)
{
    int ret;

    if (ring == NULL || obj == NULL) {
        return -DPI_EINVAL;
    }

    ret = rte_ring_enqueue(ring->ring, obj);
    if (ret != 0) {
        return -DPI_E_IPC_FULL;
    }

    return DPI_SUCCESS;
}

int dpdk_ring_sp_enqueue(dpdk_ring_t *ring, void *obj)
{
    int ret;

    if (ring == NULL || obj == NULL) {
        return -DPI_EINVAL;
    }

    ret = rte_ring_sp_enqueue(ring->ring, obj);
    if (ret != 0) {
        return -DPI_E_IPC_FULL;
    }

    return DPI_SUCCESS;
}

uint32_t dpdk_ring_enqueue_bulk(dpdk_ring_t *ring, void *const *objs, uint32_t n)
{
    if (ring == NULL || objs == NULL || n == 0) {
        return 0;
    }

    return rte_ring_enqueue_burst(ring->ring, objs, n, NULL);
}

uint32_t dpdk_ring_sp_enqueue_bulk(dpdk_ring_t *ring, void *const *objs, uint32_t n)
{
    if (ring == NULL || objs == NULL || n == 0) {
        return 0;
    }

    return rte_ring_sp_enqueue_burst(ring->ring, objs, n, NULL);
}

/* ============================================================================
 * Dequeue Operations
 * ============================================================================ */

int dpdk_ring_dequeue(dpdk_ring_t *ring, void **obj)
{
    int ret;

    if (ring == NULL || obj == NULL) {
        return -DPI_EINVAL;
    }

    ret = rte_ring_dequeue(ring->ring, obj);
    if (ret != 0) {
        return -DPI_E_IPC_EMPTY;
    }

    return DPI_SUCCESS;
}

int dpdk_ring_sc_dequeue(dpdk_ring_t *ring, void **obj)
{
    int ret;

    if (ring == NULL || obj == NULL) {
        return -DPI_EINVAL;
    }

    ret = rte_ring_sc_dequeue(ring->ring, obj);
    if (ret != 0) {
        return -DPI_E_IPC_EMPTY;
    }

    return DPI_SUCCESS;
}

uint32_t dpdk_ring_dequeue_bulk(dpdk_ring_t *ring, void **objs, uint32_t n)
{
    if (ring == NULL || objs == NULL || n == 0) {
        return 0;
    }

    return rte_ring_dequeue_burst(ring->ring, objs, n, NULL);
}

uint32_t dpdk_ring_sc_dequeue_bulk(dpdk_ring_t *ring, void **objs, uint32_t n)
{
    if (ring == NULL || objs == NULL || n == 0) {
        return 0;
    }

    return rte_ring_sc_dequeue_burst(ring->ring, objs, n, NULL);
}

/* ============================================================================
 * Ring Information
 * ============================================================================ */

uint32_t dpdk_ring_count(const dpdk_ring_t *ring)
{
    if (ring == NULL) {
        return 0;
    }

    return rte_ring_count(ring->ring);
}

uint32_t dpdk_ring_free_count(const dpdk_ring_t *ring)
{
    if (ring == NULL) {
        return 0;
    }

    return rte_ring_free_count(ring->ring);
}

bool dpdk_ring_is_empty(const dpdk_ring_t *ring)
{
    if (ring == NULL) {
        return true;
    }

    return rte_ring_empty(ring->ring);
}

bool dpdk_ring_is_full(const dpdk_ring_t *ring)
{
    if (ring == NULL) {
        return false;
    }

    return rte_ring_full(ring->ring);
}

const char *dpdk_ring_get_name(const dpdk_ring_t *ring)
{
    return ring != NULL ? ring->name : NULL;
}

uint32_t dpdk_ring_get_size(const dpdk_ring_t *ring)
{
    return ring != NULL ? ring->size : 0;
}