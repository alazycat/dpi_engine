/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ipc_ring.c - Multi-Ring IPC Implementation
 *
 * Per-core SPSC rings for lock-free worker-to-file-restore communication.
 */

#include <string.h>
#include <time.h>
#include <unistd.h>

#include <rte_ring.h>
#include <rte_errno.h>
#include <rte_malloc.h>
#include <rte_pause.h>
#include <rte_cycles.h>
#include <rte_mempool.h>
#include <rte_lcore.h>

#include "ipc_ring.h"
#include "common/log.h"
#include "common/utils.h"

/* ============================================================================
 * Internal Structures
 * ============================================================================ */

/**
 * @brief Single-ring context (used by each worker)
 */
struct ipc_ctx {
    struct rte_ring *ring;          /**< Request ring (worker -> file restore) */
    struct rte_mempool *msg_pool;   /**< Shared message pool */
    uint32_t worker_id;             /**< Worker ID */
    bool is_primary;                /**< Primary process flag */
    struct ipc_multi_ctx *parent;   /**< Owning multi context (pool access) */
};

/**
 * @brief Multi-ring context (primary/secondary process view)
 */
struct ipc_multi_ctx {
    struct rte_ring *request_rings[IPC_MAX_WORKERS];  /**< Request rings per worker */
    struct rte_mempool *msg_pool;                       /**< Shared message pool */
    uint32_t num_workers;                               /**< Number of workers */
    bool is_primary;                                    /**< Primary process flag */
    uint64_t msg_id_counter;                            /**< Message ID counter */

    /* Per-worker contexts (for legacy API compatibility) */
    struct ipc_ctx worker_ctxs[IPC_MAX_WORKERS];
};

/* ============================================================================
 * Defaults
 * ============================================================================ */

#define DEFAULT_RING_SIZE       4096
/* Pool objects are DPI_IPC_MAX_MSG_SIZE (64KB) each. Keep the pool
 * bounded (16 * 256 * 64KB = 256MB worst case) and rely on send-side
 * timeouts for backpressure when the file restore process falls behind. */
#define MSG_POOL_CACHE_SIZE     0  /* No per-lcore caches: safe across processes */
#define MSG_POOL_SIZE           (IPC_MAX_WORKERS * 256)

/* ============================================================================
 * Internal Helpers
 * ============================================================================ */

static bool wait_for_ring_data(struct rte_ring *ring, uint32_t timeout_ms)
{
    uint64_t start, elapsed;
    uint32_t spin_count = 0;
    const uint32_t spin_limit = 1000;

    if (timeout_ms == 0) {
        return !rte_ring_empty(ring);
    }

    start = dpi_mono_ms();

    do {
        elapsed = dpi_mono_ms() - start;

        if (!rte_ring_empty(ring)) {
            return true;
        }

        if (elapsed >= timeout_ms) {
            return false;
        }

        if (spin_count < spin_limit) {
            spin_count++;
            rte_pause();
        } else {
            rte_delay_us(1);
        }
    } while (true);
}

static bool wait_for_ring_space(struct rte_ring *ring, uint32_t timeout_ms)
{
    uint64_t start, elapsed;
    uint32_t spin_count = 0;
    const uint32_t spin_limit = 1000;

    if (timeout_ms == 0) {
        return !rte_ring_full(ring);
    }

    start = dpi_mono_ms();

    do {
        elapsed = dpi_mono_ms() - start;

        if (!rte_ring_full(ring)) {
            return true;
        }

        if (elapsed >= timeout_ms) {
            return false;
        }

        if (spin_count < spin_limit) {
            spin_count++;
            rte_pause();
        } else {
            rte_delay_us(1);
        }
    } while (true);
}

/* ============================================================================
 * Primary Process Initialization
 * ============================================================================ */

/* Default configuration used when the caller passes NULL.
 *
 * Deliberately file scope: a block-scope compound literal would end its
 * lifetime at the closing brace of the `if`, leaving `config` dangling for
 * the rest of the function (-Wdangling-pointer, and real UB). */
static const ipc_ring_config_t k_default_ipc_config = {
    .num_workers = 1,
    .ring_size = DEFAULT_RING_SIZE,
    .socket_id = -1,
};

int ipc_multi_ring_init_primary(const ipc_ring_config_t *config,
                                  ipc_multi_ctx_t **ctx)
{
    ipc_multi_ctx_t *ipc;
    uint32_t i;
    int socket_id;
    char name[64];

    if (ctx == NULL) {
        return -DPI_EINVAL;
    }

    if (config == NULL) {
        config = &k_default_ipc_config;
    }

    if (config->num_workers == 0 || config->num_workers > IPC_MAX_WORKERS) {
        LOG_ERROR("Invalid num_workers: %u", config->num_workers);
        return -DPI_EINVAL;
    }

    socket_id = (config->socket_id < 0) ? (int)rte_socket_id()
                                             : config->socket_id;

    ipc = rte_zmalloc_socket("ipc_multi_ctx",
                              sizeof(ipc_multi_ctx_t),
                              RTE_CACHE_LINE_SIZE,
                              socket_id);
    if (ipc == NULL) {
        LOG_ERROR("Failed to allocate multi-ring context");
        return -DPI_ENOMEM;
    }

    ipc->is_primary = true;
    ipc->num_workers = config->num_workers;
    ipc->msg_id_counter = 1;

    /* Create shared message pool. No SP/SC flags: multiple worker lcores
     * allocate concurrently, and no caches: primary and secondary must
     * not share per-lcore cache state. */
    snprintf(name, sizeof(name), "dpi_ipc_msg_pool");
    ipc->msg_pool = rte_mempool_create(name,
                                        MSG_POOL_SIZE,
                                        DPI_IPC_MAX_MSG_SIZE,
                                        MSG_POOL_CACHE_SIZE,
                                        0,
                                        NULL,
                                        NULL,
                                        NULL,
                                        NULL,
                                        socket_id,
                                        0);
    if (ipc->msg_pool == NULL) {
        LOG_ERROR("Failed to create IPC message pool");
        rte_free(ipc);
        return -DPI_ENOMEM;
    }

    /* Create per-worker request rings */
    for (i = 0; i < config->num_workers; i++) {
        snprintf(name, sizeof(name), "dpi_req_ring_%u", i);
        ipc->request_rings[i] = rte_ring_create(name,
                                                 config->ring_size,
                                                 socket_id,
                                                 RING_F_SP_ENQ | RING_F_SC_DEQ);
        if (ipc->request_rings[i] == NULL) {
            LOG_ERROR("Failed to create request ring %u: %s",
                      i, rte_strerror(rte_errno));
            /* Cleanup created rings */
            while (i > 0) {
                rte_ring_free(ipc->request_rings[--i]);
            }
            rte_mempool_free(ipc->msg_pool);
            rte_free(ipc);
            return -DPI_E_IPC_RING;
        }

        /* Initialize worker context */
        ipc->worker_ctxs[i].ring = ipc->request_rings[i];
        ipc->worker_ctxs[i].msg_pool = ipc->msg_pool;
        ipc->worker_ctxs[i].worker_id = i;
        ipc->worker_ctxs[i].is_primary = true;
        ipc->worker_ctxs[i].parent = ipc;
    }

    *ctx = ipc;

    LOG_INFO("Multi-ring IPC initialized (PRIMARY): %u workers, ring_size=%u",
             config->num_workers, config->ring_size);

    return DPI_SUCCESS;
}

int ipc_multi_ring_init_secondary(const ipc_ring_config_t *config,
                                   ipc_multi_ctx_t **ctx)
{
    ipc_multi_ctx_t *ipc;
    uint32_t i;
    char name[64];

    if (ctx == NULL) {
        return -DPI_EINVAL;
    }

    if (config == NULL) {
        config = &k_default_ipc_config;
    }

    ipc = rte_zmalloc_socket("ipc_multi_ctx",
                              sizeof(ipc_multi_ctx_t),
                              RTE_CACHE_LINE_SIZE,
                              rte_socket_id());
    if (ipc == NULL) {
        LOG_ERROR("Failed to allocate multi-ring context");
        return -DPI_ENOMEM;
    }

    ipc->is_primary = false;
    ipc->num_workers = config->num_workers;
    ipc->msg_id_counter = 1;

    /* Lookup message pool */
    ipc->msg_pool = rte_mempool_lookup("dpi_ipc_msg_pool");
    if (ipc->msg_pool == NULL) {
        LOG_ERROR("Failed to lookup IPC message pool");
        rte_free(ipc);
        return -DPI_E_IPC_RING;
    }

    /* Lookup per-worker request rings */
    for (i = 0; i < config->num_workers; i++) {
        snprintf(name, sizeof(name), "dpi_req_ring_%u", i);
        ipc->request_rings[i] = rte_ring_lookup(name);
        if (ipc->request_rings[i] == NULL) {
            LOG_ERROR("Failed to lookup request ring %u", i);
            rte_free(ipc);
            return -DPI_E_IPC_RING;
        }

        /* Initialize worker context */
        ipc->worker_ctxs[i].ring = ipc->request_rings[i];
        ipc->worker_ctxs[i].msg_pool = ipc->msg_pool;
        ipc->worker_ctxs[i].worker_id = i;
        ipc->worker_ctxs[i].is_primary = false;
        ipc->worker_ctxs[i].parent = ipc;
    }

    *ctx = ipc;

    LOG_INFO("Multi-ring IPC initialized (SECONDARY): %u workers",
             config->num_workers);

    return DPI_SUCCESS;
}

void ipc_multi_ring_cleanup(ipc_multi_ctx_t *ctx)
{
    uint32_t i;

    if (ctx == NULL) {
        return;
    }

    if (ctx->is_primary) {
        /* Primary frees rings and pool */
        for (i = 0; i < ctx->num_workers; i++) {
            if (ctx->request_rings[i] != NULL) {
                rte_ring_free(ctx->request_rings[i]);
            }
        }
        if (ctx->msg_pool != NULL) {
            rte_mempool_free(ctx->msg_pool);
        }
    }

    rte_free(ctx);
}

/* ============================================================================
 * Ring Access
 * ============================================================================ */

ipc_ctx_t *ipc_multi_ring_get_local(ipc_multi_ctx_t *ctx)
{
    uint32_t lcore_id;

    if (ctx == NULL) {
        return NULL;
    }

    lcore_id = rte_lcore_id();
    if (lcore_id >= ctx->num_workers) {
        LOG_WARN("lcore_id %u >= num_workers %u", lcore_id, ctx->num_workers);
        return NULL;
    }

    return &ctx->worker_ctxs[lcore_id];
}

ipc_ctx_t *ipc_multi_ring_get(ipc_multi_ctx_t *ctx, uint32_t worker_id)
{
    if (ctx == NULL || worker_id >= ctx->num_workers) {
        return NULL;
    }

    return &ctx->worker_ctxs[worker_id];
}

uint32_t ipc_multi_ring_num_workers(ipc_multi_ctx_t *ctx)
{
    return ctx != NULL ? ctx->num_workers : 0;
}

/* ============================================================================
 * Multi-Ring Receive (Secondary Process)
 * ============================================================================ */

int ipc_multi_ring_recv_any(ipc_multi_ctx_t *ctx,
                             struct ipc_msg_header *msg,
                             uint32_t timeout_ms)
{
    uint32_t i;
    void *obj;
    int ret;

    if (ctx == NULL || msg == NULL) {
        return -DPI_EINVAL;
    }

    /* Round-robin poll all rings */
    for (i = 0; i < ctx->num_workers; i++) {
        ret = rte_ring_sc_dequeue(ctx->request_rings[i], &obj);
        if (ret == 0) {
            struct ipc_msg_header *src = (struct ipc_msg_header *)obj;
            memcpy(msg, src, src->length);
            ipc_msg_free(ctx, src);
            return DPI_SUCCESS;
        }
    }

    /* If timeout specified, wait and retry */
    if (timeout_ms > 0) {
        uint64_t start = dpi_mono_ms();
        do {
            for (i = 0; i < ctx->num_workers; i++) {
                ret = rte_ring_sc_dequeue(ctx->request_rings[i], &obj);
                if (ret == 0) {
                    struct ipc_msg_header *src = (struct ipc_msg_header *)obj;
                    memcpy(msg, src, src->length);
                    ipc_msg_free(ctx, src);
                    return DPI_SUCCESS;
                }
            }

            rte_pause();
        } while ((dpi_mono_ms() - start) < timeout_ms);
    }

    return -DPI_E_IPC_TIMEOUT;
}

uint32_t ipc_multi_ring_recv_bulk(ipc_multi_ctx_t *ctx,
                                   struct ipc_msg_header **msgs,
                                   uint32_t max_count)
{
    /* Ownership note: dequeued pool objects are NOT freed here; the
     * caller owns them and must release each one with ipc_msg_free(). */
    uint32_t i;
    uint32_t total = 0;
    uint32_t n;

    if (ctx == NULL || msgs == NULL || max_count == 0) {
        return 0;
    }

    for (i = 0; i < ctx->num_workers && total < max_count; i++) {
        n = rte_ring_sc_dequeue_burst(ctx->request_rings[i],
                                       (void **)&msgs[total],
                                       max_count - total,
                                       NULL);
        total += n;
    }

    return total;
}

/* ============================================================================
 * Single-Ring Operations
 * ============================================================================ */

int ipc_ring_send(ipc_ctx_t *ctx, const struct ipc_msg_header *msg,
                   uint32_t timeout_ms)
{
    struct ipc_msg_header *copy;
    int ret;

    if (ctx == NULL || msg == NULL) {
        return -DPI_EINVAL;
    }

    /* Sanity check before allocating a pool object for it */
    if (msg->length == 0 || msg->length > DPI_IPC_MAX_MSG_SIZE) {
        LOG_WARN("Invalid message length: %u", msg->length);
        return -DPI_EINVAL;
    }

    if (ctx->msg_pool == NULL || ctx->parent == NULL) {
        LOG_WARN("%s", "IPC context is not initialized for sending");
        return -DPI_E_IPC_SEND;
    }

    /* The ring stores pool-object pointers. Copy the message into a
     * pool object so callers may pass stack-allocated messages; the
     * receiver frees the object after copying it out. */
    if (!wait_for_ring_space(ctx->ring, timeout_ms)) {
        return -DPI_E_IPC_TIMEOUT;
    }

    if (rte_mempool_get(ctx->msg_pool, (void **)&copy) != 0) {
        LOG_WARN("IPC message pool exhausted");
        return -DPI_ENOMEM;
    }

    memcpy(copy, msg, msg->length);

    ret = rte_ring_sp_enqueue(ctx->ring, copy);
    if (ret != 0) {
        rte_mempool_put(ctx->msg_pool, copy);
        LOG_WARN("Failed to send message: ring full");
        return -DPI_E_IPC_SEND;
    }

    LOG_DEBUG("Sent message: type=%s, msg_id=%lu",
              ipc_msg_type_name(msg->type), msg->msg_id);

    return DPI_SUCCESS;
}

int ipc_ring_recv(ipc_ctx_t *ctx, struct ipc_msg_header *msg,
                   uint32_t timeout_ms)
{
    struct ipc_msg_header *src;
    void *obj;
    int ret;

    if (ctx == NULL || msg == NULL) {
        return -DPI_EINVAL;
    }

    if (!wait_for_ring_data(ctx->ring, timeout_ms)) {
        return -DPI_E_IPC_TIMEOUT;
    }

    ret = rte_ring_sc_dequeue(ctx->ring, &obj);
    if (ret != 0) {
        return -DPI_E_IPC_RECV;
    }

    src = (struct ipc_msg_header *)obj;

    if (src->length == 0 || src->length > DPI_IPC_MAX_MSG_SIZE) {
        LOG_WARN("Received message with invalid length: %u", src->length);
        ipc_msg_free(ctx->parent, src);
        return -DPI_E_IPC_RECV;
    }

    memcpy(msg, src, src->length);

    /* Release the pool object: ownership transfers to the caller's buffer */
    ipc_msg_free(ctx->parent, src);

    LOG_DEBUG("Received message: type=%s, msg_id=%lu",
              ipc_msg_type_name(msg->type), msg->msg_id);

    return DPI_SUCCESS;
}

bool ipc_ring_empty(ipc_ctx_t *ctx)
{
    return ctx != NULL ? rte_ring_empty(ctx->ring) : true;
}

uint32_t ipc_ring_count(ipc_ctx_t *ctx)
{
    return ctx != NULL ? rte_ring_count(ctx->ring) : 0;
}

/* ============================================================================
 * Message Pool
 * ============================================================================ */

int ipc_msg_alloc(ipc_multi_ctx_t *ctx, struct ipc_msg_header **msg)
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

    memset(*msg, 0, DPI_IPC_MAX_MSG_SIZE);

    return DPI_SUCCESS;
}

void ipc_msg_free(ipc_multi_ctx_t *ctx, struct ipc_msg_header *msg)
{
    if (ctx == NULL || msg == NULL) {
        return;
    }

    if (ctx->msg_pool != NULL) {
        rte_mempool_put(ctx->msg_pool, msg);
    }
}

uint64_t ipc_next_msg_id(ipc_multi_ctx_t *ctx)
{
    if (ctx == NULL) {
        return 0;
    }

    return ctx->msg_id_counter++;
}

/* ============================================================================
 * Legacy API Compatibility
 * ============================================================================ */

int ipc_ring_init_primary(const ipc_ring_config_legacy_t *config, ipc_ctx_t **ctx)
{
    ipc_ring_config_t multi_config = {
        .num_workers = 1,
        .ring_size = config ? config->request_ring_size : DEFAULT_RING_SIZE,
        .socket_id = config ? config->socket_id : -1,
    };

    ipc_multi_ctx_t *multi_ctx;
    int ret = ipc_multi_ring_init_primary(&multi_config, &multi_ctx);
    if (ret != DPI_SUCCESS) {
        return ret;
    }

    *ctx = &multi_ctx->worker_ctxs[0];
    return DPI_SUCCESS;
}

int ipc_ring_init_secondary(const ipc_ring_config_legacy_t *config, ipc_ctx_t **ctx)
{
    ipc_ring_config_t multi_config = {
        .num_workers = 1,
        .ring_size = config ? config->request_ring_size : DEFAULT_RING_SIZE,
        .socket_id = config ? config->socket_id : -1,
    };

    ipc_multi_ctx_t *multi_ctx;
    int ret = ipc_multi_ring_init_secondary(&multi_config, &multi_ctx);
    if (ret != DPI_SUCCESS) {
        return ret;
    }

    *ctx = &multi_ctx->worker_ctxs[0];
    return DPI_SUCCESS;
}

void ipc_ring_cleanup(ipc_ctx_t *ctx)
{
    if (ctx == NULL) {
        return;
    }

    /* For legacy API, we don't have the multi_ctx pointer.
     * This is a no-op in legacy mode - cleanup should be done
     * via multi-ring API when available. */
    LOG_DEBUG("Legacy ipc_ring_cleanup called - no-op");
}
