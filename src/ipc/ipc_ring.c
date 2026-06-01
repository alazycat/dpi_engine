/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ipc_ring.c - IPC Ring Implementation
 */

#include <string.h>
#include <time.h>
#include <unistd.h>

#include <rte_malloc.h>
#include <rte_pause.h>
#include <rte_cycles.h>
#include <rte_mempool.h>

#include "ipc_ring.h"
#include "../dpdk/dpdk_ring.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * IPC Context Structure
 * ============================================================================ */

struct ipc_ctx {
    dpdk_ring_t *request_ring;  /**< Request ring (primary->secondary) */
    dpdk_ring_t *response_ring; /**< Response ring (secondary->primary) */
    struct rte_mempool *msg_pool; /**< Message pool for zero-copy allocation */
    bool is_primary;            /**< Primary process flag */
    uint64_t msg_id_counter;    /**< Message ID counter */
};

/* ============================================================================
 * Default Configuration
 * ============================================================================ */

static const ipc_ring_config_t default_config = {
    .request_ring_name = "dpi_file_request",
    .response_ring_name = "dpi_file_response",
    .request_ring_size = DPI_IPC_RING_SIZE,
    .response_ring_size = DPI_IPC_RING_SIZE,
    .socket_id = -1,
};

/* Message pool configuration */
#define MSG_POOL_CACHE_SIZE     256
#define MSG_POOL_DEFAULT_SIZE   DPI_IPC_MEMPOOL_SIZE

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

/**
 * @brief Wait with timeout and adaptive backoff
 */
static bool wait_for_ring(dpdk_ring_t *ring, uint32_t timeout_ms, bool wait_for_data)
{
    uint64_t start, elapsed;
    uint32_t spin_count = 0;
    const uint32_t spin_limit = 1000;  /* Spin for ~1us before yielding */

    if (timeout_ms == 0) {
        return true; /* No wait, just try */
    }

    start = dpi_mono_ms();

    do {
        elapsed = dpi_mono_ms() - start;

        if (wait_for_data) {
            if (!dpdk_ring_is_empty(ring)) {
                return true;
            }
        } else {
            if (!dpdk_ring_is_full(ring)) {
                return true;
            }
        }

        if (elapsed >= timeout_ms) {
            return false;
        }

        /* Adaptive backoff: spin briefly, then yield */
        if (spin_count < spin_limit) {
            /* Busy spin for low latency */
            spin_count++;
            rte_pause();
        } else {
            /* Yield CPU after spin limit */
            rte_delay_us(1);
        }

    } while (true);
}

/* ============================================================================
 * Public Functions
 * ============================================================================ */

int ipc_ring_init_primary(const ipc_ring_config_t *config, ipc_ctx_t **ctx)
{
    ipc_ctx_t *ipc;
    dpdk_ring_config_t ring_config;
    int ret;
    int socket_id;

    if (ctx == NULL) {
        return -DPI_EINVAL;
    }

    if (config == NULL) {
        config = &default_config;
    }

    socket_id = (config->socket_id < 0) ? rte_socket_id() : config->socket_id;

    ipc = rte_zmalloc("ipc_ctx", sizeof(ipc_ctx_t), RTE_CACHE_LINE_SIZE);
    if (ipc == NULL) {
        LOG_ERROR("Failed to allocate IPC context");
        return -DPI_ENOMEM;
    }

    ipc->is_primary = true;
    ipc->msg_id_counter = 1;

    /* Create message pool for zero-copy allocation */
    ipc->msg_pool = rte_mempool_create("dpi_ipc_msg_pool",
                                        MSG_POOL_DEFAULT_SIZE,
                                        DPI_IPC_MAX_MSG_SIZE,
                                        MSG_POOL_CACHE_SIZE,
                                        0,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        socket_id,
                                        MEMPOOL_F_SP_PUT | MEMPOOL_F_SC_GET);
    if (ipc->msg_pool == NULL) {
        LOG_ERROR("Failed to create IPC message pool");
        rte_free(ipc);
        return -DPI_ENOMEM;
    }

    /* Create request ring */
    memset(&ring_config, 0, sizeof(ring_config));
    ring_config.name = config->request_ring_name;
    ring_config.size = config->request_ring_size;
    ring_config.socket_id = config->socket_id;
    ring_config.flags = RING_F_SP_ENQ | RING_F_SC_DEQ;

    ipc->request_ring = dpdk_ring_create(&ring_config);
    if (ipc->request_ring == NULL) {
        LOG_ERROR("Failed to create request ring '%s'", config->request_ring_name);
        rte_mempool_free(ipc->msg_pool);
        rte_free(ipc);
        return -DPI_E_IPC_RING;
    }

    /* Create response ring */
    ring_config.name = config->response_ring_name;
    ring_config.size = config->response_ring_size;

    ipc->response_ring = dpdk_ring_create(&ring_config);
    if (ipc->response_ring == NULL) {
        LOG_ERROR("Failed to create response ring '%s'", config->response_ring_name);
        dpdk_ring_destroy(ipc->request_ring);
        rte_mempool_free(ipc->msg_pool);
        rte_free(ipc);
        return -DPI_E_IPC_RING;
    }

    *ctx = ipc;

    LOG_INFO("IPC initialized as PRIMARY: request=%s, response=%s, pool_size=%u",
             config->request_ring_name, config->response_ring_name,
             MSG_POOL_DEFAULT_SIZE);

    return DPI_SUCCESS;
}

int ipc_ring_init_secondary(const ipc_ring_config_t *config, ipc_ctx_t **ctx)
{
    ipc_ctx_t *ipc;

    if (ctx == NULL) {
        return -DPI_EINVAL;
    }

    if (config == NULL) {
        config = &default_config;
    }

    ipc = rte_zmalloc("ipc_ctx", sizeof(ipc_ctx_t), RTE_CACHE_LINE_SIZE);
    if (ipc == NULL) {
        LOG_ERROR("Failed to allocate IPC context");
        return -DPI_ENOMEM;
    }

    ipc->is_primary = false;
    ipc->msg_id_counter = 1;

    /* Lookup message pool created by primary */
    ipc->msg_pool = rte_mempool_lookup("dpi_ipc_msg_pool");
    if (ipc->msg_pool == NULL) {
        LOG_ERROR("Failed to lookup IPC message pool");
        rte_free(ipc);
        return -DPI_E_IPC_RING;
    }

    /* Lookup request ring */
    ipc->request_ring = dpdk_ring_lookup(config->request_ring_name);
    if (ipc->request_ring == NULL) {
        LOG_ERROR("Failed to lookup request ring '%s'", config->request_ring_name);
        rte_free(ipc);
        return -DPI_E_IPC_RING;
    }

    /* Lookup response ring */
    ipc->response_ring = dpdk_ring_lookup(config->response_ring_name);
    if (ipc->response_ring == NULL) {
        LOG_ERROR("Failed to lookup response ring '%s'", config->response_ring_name);
        rte_free(ipc);
        return -DPI_E_IPC_RING;
    }

    *ctx = ipc;

    LOG_INFO("IPC initialized as SECONDARY: request=%s, response=%s",
             config->request_ring_name, config->response_ring_name);

    return DPI_SUCCESS;
}

void ipc_ring_cleanup(ipc_ctx_t *ctx)
{
    if (ctx == NULL) {
        return;
    }

    LOG_DEBUG("IPC cleanup");

    /* Primary process should free rings and pool */
    if (ctx->is_primary) {
        dpdk_ring_destroy(ctx->request_ring);
        dpdk_ring_destroy(ctx->response_ring);
        if (ctx->msg_pool != NULL) {
            rte_mempool_free(ctx->msg_pool);
        }
    }

    rte_free(ctx);
}

int ipc_ring_send(ipc_ctx_t *ctx, const struct ipc_msg_header *msg, uint32_t timeout_ms)
{
    int ret;

    if (ctx == NULL || msg == NULL) {
        return -DPI_EINVAL;
    }

    /* Primary sends to request ring */
    if (!wait_for_ring(ctx->request_ring, timeout_ms, false)) {
        return -DPI_E_IPC_TIMEOUT;
    }

    ret = dpdk_ring_sp_enqueue(ctx->request_ring, (void *)msg);
    if (ret != DPI_SUCCESS) {
        LOG_WARN("Failed to send message: %s", dpi_strerror(ret));
        return -DPI_E_IPC_SEND;
    }

    LOG_DEBUG("Sent message: type=%s, msg_id=%lu",
              ipc_msg_type_name(msg->type), msg->msg_id);

    return DPI_SUCCESS;
}

int ipc_ring_recv(ipc_ctx_t *ctx, struct ipc_msg_header *msg, uint32_t timeout_ms)
{
    int ret;
    void *obj;

    if (ctx == NULL || msg == NULL) {
        return -DPI_EINVAL;
    }

    /* Secondary receives from request ring */
    if (!wait_for_ring(ctx->request_ring, timeout_ms, true)) {
        return -DPI_E_IPC_TIMEOUT;
    }

    ret = dpdk_ring_sc_dequeue(ctx->request_ring, &obj);
    if (ret != DPI_SUCCESS) {
        return -DPI_E_IPC_RECV;
    }

    memcpy(msg, obj, msg->length);

    LOG_DEBUG("Received message: type=%s, msg_id=%lu",
              ipc_msg_type_name(msg->type), msg->msg_id);

    return DPI_SUCCESS;
}

int ipc_ring_send_response(ipc_ctx_t *ctx, const struct ipc_msg_header *msg, uint32_t timeout_ms)
{
    int ret;

    if (ctx == NULL || msg == NULL) {
        return -DPI_EINVAL;
    }

    /* Secondary sends response to response ring */
    if (!wait_for_ring(ctx->response_ring, timeout_ms, false)) {
        return -DPI_E_IPC_TIMEOUT;
    }

    ret = dpdk_ring_sp_enqueue(ctx->response_ring, (void *)msg);
    if (ret != DPI_SUCCESS) {
        LOG_WARN("Failed to send response: %s", dpi_strerror(ret));
        return -DPI_E_IPC_SEND;
    }

    LOG_DEBUG("Sent response: type=%s, msg_id=%lu",
              ipc_msg_type_name(msg->type), msg->msg_id);

    return DPI_SUCCESS;
}

int ipc_ring_recv_response(ipc_ctx_t *ctx, struct ipc_msg_header *msg, uint32_t timeout_ms)
{
    int ret;
    void *obj;

    if (ctx == NULL || msg == NULL) {
        return -DPI_EINVAL;
    }

    /* Primary receives response from response ring */
    if (!wait_for_ring(ctx->response_ring, timeout_ms, true)) {
        return -DPI_E_IPC_TIMEOUT;
    }

    ret = dpdk_ring_sc_dequeue(ctx->response_ring, &obj);
    if (ret != DPI_SUCCESS) {
        return -DPI_E_IPC_RECV;
    }

    memcpy(msg, obj, msg->length);

    LOG_DEBUG("Received response: type=%s, msg_id=%lu",
              ipc_msg_type_name(msg->type), msg->msg_id);

    return DPI_SUCCESS;
}

uint32_t ipc_ring_send_bulk(ipc_ctx_t *ctx, struct ipc_msg_header **msgs, uint32_t count)
{
    uint32_t sent;

    if (ctx == NULL || msgs == NULL || count == 0) {
        return 0;
    }

    sent = dpdk_ring_sp_enqueue_bulk(ctx->request_ring, (void **)msgs, count);

    LOG_DEBUG("Sent %u/%u messages", sent, count);

    return sent;
}

uint32_t ipc_ring_recv_bulk(ipc_ctx_t *ctx, struct ipc_msg_header **msgs, uint32_t max_count)
{
    uint32_t received;

    if (ctx == NULL || msgs == NULL || max_count == 0) {
        return 0;
    }

    received = dpdk_ring_sc_dequeue_bulk(ctx->request_ring, (void **)msgs, max_count);

    LOG_DEBUG("Received %u messages", received);

    return received;
}

bool ipc_ring_is_initialized(ipc_ctx_t *ctx)
{
    return ctx != NULL && ctx->request_ring != NULL && ctx->response_ring != NULL;
}

uint32_t ipc_ring_pending_count(ipc_ctx_t *ctx)
{
    if (ctx == NULL) {
        return 0;
    }

    return dpdk_ring_count(ctx->request_ring);
}

bool ipc_ring_request_empty(ipc_ctx_t *ctx)
{
    return ctx != NULL ? dpdk_ring_is_empty(ctx->request_ring) : true;
}

bool ipc_ring_response_empty(ipc_ctx_t *ctx)
{
    return ctx != NULL ? dpdk_ring_is_empty(ctx->response_ring) : true;
}

uint64_t ipc_ring_next_msg_id(ipc_ctx_t *ctx)
{
    if (ctx == NULL) {
        return 0;
    }

    return ctx->msg_id_counter++;
}

/* ============================================================================
 * Message Pool Functions
 * ============================================================================ */

int ipc_ring_msg_alloc(ipc_ctx_t *ctx, struct ipc_msg_header **msg)
{
    if (ctx == NULL || msg == NULL) {
        return -DPI_EINVAL;
    }

    if (ctx->msg_pool == NULL) {
        return -DPI_ENOMEM;
    }

    if (rte_mempool_get(ctx->msg_pool, (void **)msg) != 0) {
        LOG_WARN("IPC message pool exhausted");
        return -DPI_ENOMEM;
    }

    /* Zero the message */
    memset(*msg, 0, DPI_IPC_MAX_MSG_SIZE);

    return DPI_SUCCESS;
}

void ipc_ring_msg_free(ipc_ctx_t *ctx, struct ipc_msg_header *msg)
{
    if (ctx == NULL || msg == NULL) {
        return;
    }

    if (ctx->msg_pool != NULL) {
        rte_mempool_put(ctx->msg_pool, msg);
    }
}