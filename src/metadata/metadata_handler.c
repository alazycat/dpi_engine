/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * metadata_handler.c - Metadata Handler Registry Implementation
 */

#include <string.h>
#include <rte_malloc.h>
#include <rte_mempool.h>
#include <rte_log.h>
#include <rte_errno.h>
#include <rte_string_fns.h>

#include "metadata_handler.h"
#include "metadata_state.h"
#include "common/log.h"
#include "dpi_errno.h"

/* Forward declarations for built-in handlers */
const metadata_handler_t *meta_smtp_get_handler(void);
const metadata_handler_t *meta_ftp_get_handler(void);
const metadata_handler_t *meta_ssh_get_handler(void);
const metadata_handler_t *meta_http_get_handler(void);
const metadata_handler_t *meta_tls_get_handler(void);
const metadata_handler_t *meta_dns_get_handler(void);
const metadata_handler_t *meta_mysql_get_handler(void);
const metadata_handler_t *meta_postgres_get_handler(void);
const metadata_handler_t *meta_redis_get_handler(void);
const metadata_handler_t *meta_modbus_get_handler(void);
const metadata_handler_t *meta_mqtt_get_handler(void);

/* ============================================================================
 * Constants
 * ============================================================================ */

#define MAX_HANDLERS 64
#define MEMPOOL_NAME "meta_state_pool"
#define MEMPOOL_CACHE_SIZE 256

/* ============================================================================
 * Registry Structure
 * ============================================================================ */

typedef struct handler_registry {
    const metadata_handler_t *handlers[MAX_HANDLERS];
    uint32_t count;
    int16_t protocol_to_index[65536];  /* Protocol ID -> handler index */
    size_t max_state_size;
    struct rte_mempool *state_pool;
    uint32_t pool_size;
    int socket_id;
    bool initialized;
    /* Injected allocator (tests / fuzz targets); NULL = DPDK mempool */
    metadata_state_alloc_fn alloc_fn;
    metadata_state_free_fn free_fn;
    void *alloc_user;
} handler_registry_t;

/* Global registry */
static handler_registry_t g_registry = {
    .initialized = false,
};

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

static void update_max_state_size(void)
{
    size_t max_size = 0;
    uint32_t i;

    for (i = 0; i < g_registry.count; i++) {
        if (g_registry.handlers[i]->state_size > max_size) {
            max_size = g_registry.handlers[i]->state_size;
        }
    }

    g_registry.max_state_size = max_size;
}

/* ============================================================================
 * Registration Functions
 * ============================================================================ */

int metadata_handler_register(const metadata_handler_t *handler)
{
    if (handler == NULL) {
        return -DPI_EINVAL;
    }

    if (g_registry.count >= MAX_HANDLERS) {
        LOG_ERROR("Metadata handler registry full (max %d)", MAX_HANDLERS);
        return -DPI_ENOSPC;
    }

    /* Check for duplicate */
    if (g_registry.protocol_to_index[handler->protocol_id] >= 0) {
        LOG_WARN("Handler for protocol %u already registered, replacing",
                 handler->protocol_id);
    }

    /* Add to registry */
    g_registry.handlers[g_registry.count] = handler;
    g_registry.protocol_to_index[handler->protocol_id] = (int16_t)g_registry.count;

    LOG_DEBUG("Registered metadata handler: %s (protocol=%u, state_size=%zu)",
              handler->name, handler->protocol_id, handler->state_size);

    g_registry.count++;
    update_max_state_size();

    return DPI_SUCCESS;
}

const metadata_handler_t *metadata_handler_find(uint16_t protocol_id)
{
    int16_t idx = g_registry.protocol_to_index[protocol_id];

    if (idx < 0 || idx >= (int16_t)g_registry.count) {
        return NULL;
    }

    return g_registry.handlers[idx];
}

bool metadata_handler_exists(uint16_t protocol_id)
{
    return g_registry.protocol_to_index[protocol_id] >= 0;
}

/* ============================================================================
 * Initialization and Cleanup
 * ============================================================================ */

int metadata_handlers_init(uint32_t state_pool_size, int socket_id)
{
    int ret;

    if (g_registry.initialized) {
        LOG_WARN("Metadata handlers already initialized");
        return DPI_SUCCESS;
    }

    /* Initialize protocol lookup table */
    memset(g_registry.protocol_to_index, -1, sizeof(g_registry.protocol_to_index));
    g_registry.count = 0;
    g_registry.max_state_size = 0;
    g_registry.pool_size = state_pool_size;
    g_registry.socket_id = socket_id;

    /* Create state memory pool */
    g_registry.state_pool = NULL;

    g_registry.initialized = true;
    LOG_INFO("Metadata handler registry initialized (pool_size=%u)", state_pool_size);

    /* Register built-in handlers */
    ret = metadata_handler_register(meta_smtp_get_handler());
    if (ret != DPI_SUCCESS) {
        LOG_WARN("Failed to register SMTP handler");
    }

    ret = metadata_handler_register(meta_ftp_get_handler());
    if (ret != DPI_SUCCESS) {
        LOG_WARN("Failed to register FTP handler");
    }

    ret = metadata_handler_register(meta_ssh_get_handler());
    if (ret != DPI_SUCCESS) {
        LOG_WARN("Failed to register SSH handler");
    }

    ret = metadata_handler_register(meta_http_get_handler());
    if (ret != DPI_SUCCESS) {
        LOG_WARN("Failed to register HTTP handler");
    }

    ret = metadata_handler_register(meta_tls_get_handler());
    if (ret != DPI_SUCCESS) {
        LOG_WARN("Failed to register TLS handler");
    }

    ret = metadata_handler_register(meta_dns_get_handler());
    if (ret != DPI_SUCCESS) {
        LOG_WARN("Failed to register DNS handler");
    }

    ret = metadata_handler_register(meta_mysql_get_handler());
    if (ret != DPI_SUCCESS) {
        LOG_WARN("Failed to register MySQL handler");
    }

    ret = metadata_handler_register(meta_postgres_get_handler());
    if (ret != DPI_SUCCESS) {
        LOG_WARN("Failed to register PostgreSQL handler");
    }

    ret = metadata_handler_register(meta_redis_get_handler());
    if (ret != DPI_SUCCESS) {
        LOG_WARN("Failed to register Redis handler");
    }

    ret = metadata_handler_register(meta_modbus_get_handler());
    if (ret != DPI_SUCCESS) {
        LOG_WARN("Failed to register Modbus handler");
    }

    ret = metadata_handler_register(meta_mqtt_get_handler());
    if (ret != DPI_SUCCESS) {
        LOG_WARN("Failed to register MQTT handler");
    }

    LOG_INFO("Registered %u metadata handlers", g_registry.count);

    return DPI_SUCCESS;
}

int metadata_state_pool_create(void)
{
    char pool_name[64];
    size_t max_size;
    int ret;

    if (!g_registry.initialized) {
        LOG_ERROR("Registry not initialized");
        return -DPI_EINVAL;
    }

    if (g_registry.state_pool != NULL) {
        return DPI_SUCCESS;  /* Already created */
    }

    /* Calculate max state size from registered handlers */
    update_max_state_size();
    max_size = g_registry.max_state_size;

    if (max_size == 0) {
        LOG_WARN("No handlers with state registered, creating minimal pool");
        max_size = 64;  /* Minimum allocation */
    }

    /* Create mempool */
    snprintf(pool_name, sizeof(pool_name), MEMPOOL_NAME);

    g_registry.state_pool = rte_mempool_create(
        pool_name,
        g_registry.pool_size,
        max_size,
        MEMPOOL_CACHE_SIZE,
        0,  /* private data size */
        NULL, NULL,  /* init callbacks */
        NULL, NULL,  /* obj init callbacks */
        g_registry.socket_id,
        0   /* flags */
    );

    if (g_registry.state_pool == NULL) {
        ret = -rte_errno;
        LOG_ERROR("Failed to create state mempool: %s", rte_strerror(rte_errno));
        return ret;
    }

    LOG_INFO("Created metadata state pool: size=%u, obj_size=%zu",
             g_registry.pool_size, max_size);

    return DPI_SUCCESS;
}

int metadata_handler_set_allocator(metadata_state_alloc_fn alloc,
                                   metadata_state_free_fn release,
                                   void *user)
{
    if (g_registry.state_pool != NULL) {
        /* Switching allocator while states are checked out from the pool
         * would let a state be freed to the wrong allocator */
        LOG_WARN("Metadata allocator already in use, refusing to switch");
        return -DPI_EBUSY;
    }

    g_registry.alloc_fn = alloc;
    g_registry.free_fn = release;
    g_registry.alloc_user = user;

    return DPI_SUCCESS;
}

uint32_t metadata_handler_count(void)
{
    return g_registry.count;
}

const metadata_handler_t *metadata_handler_at(uint32_t index)
{
    if (index >= g_registry.count) {
        return NULL;
    }
    return g_registry.handlers[index];
}

void metadata_handlers_cleanup(void)
{
    if (!g_registry.initialized) {
        return;
    }

    if (g_registry.state_pool != NULL) {
        rte_mempool_free(g_registry.state_pool);
        g_registry.state_pool = NULL;
    }

    g_registry.count = 0;
    g_registry.max_state_size = 0;
    memset(g_registry.protocol_to_index, -1, sizeof(g_registry.protocol_to_index));
    g_registry.initialized = false;

    LOG_INFO("Metadata handler registry cleaned up");
}

/* ============================================================================
 * State Management
 * ============================================================================ */

void *metadata_state_alloc(const metadata_handler_t *handler)
{
    void *state = NULL;
    int ret;

    if (handler == NULL || handler->state_size == 0) {
        return NULL;
    }

    /* Injected allocator (tests, fuzz targets): no EAL, no mempool */
    if (g_registry.alloc_fn != NULL) {
        state = g_registry.alloc_fn(handler->state_size, g_registry.alloc_user);
        if (state == NULL) {
            return NULL;
        }
        memset(state, 0, handler->state_size);
        return state;
    }

    /* Ensure pool exists */
    if (g_registry.state_pool == NULL) {
        ret = metadata_state_pool_create();
        if (ret != DPI_SUCCESS) {
            LOG_ERROR("Failed to create state pool");
            return NULL;
        }
    }

    /* Allocate from pool */
    ret = rte_mempool_get(g_registry.state_pool, &state);
    if (ret != 0) {
        LOG_WARN("Failed to allocate state from pool: %s", rte_strerror(-ret));
        return NULL;
    }

    /* Zero initialize */
    memset(state, 0, handler->state_size);

    return state;
}

void metadata_state_free(void *state)
{
    if (state == NULL) {
        return;
    }

    if (g_registry.free_fn != NULL) {
        g_registry.free_fn(state, g_registry.alloc_user);
        return;
    }

    if (g_registry.state_pool == NULL) {
        return;
    }

    rte_mempool_put(g_registry.state_pool, state);
}

size_t metadata_state_max_size(void)
{
    return g_registry.max_state_size;
}

/* ============================================================================
 * Type Names and Utility Functions
 * ============================================================================ */

static const char *meta_type_names[] = {
    [META_TYPE_NONE]     = "NONE",
    [META_TYPE_HTTP]     = "HTTP",
    [META_TYPE_TLS]      = "TLS",
    [META_TYPE_DNS]      = "DNS",
    [META_TYPE_SMTP]     = "SMTP",
    [META_TYPE_FTP]      = "FTP",
    [META_TYPE_SSH]      = "SSH",
    [META_TYPE_MYSQL]    = "MySQL",
    [META_TYPE_POSTGRES] = "PostgreSQL",
    [META_TYPE_REDIS]    = "Redis",
    [META_TYPE_MODBUS]   = "Modbus",
    [META_TYPE_MQTT]     = "MQTT",
};

const char *metadata_type_name(meta_type_t type)
{
    if (type > META_TYPE_NONE && type < META_TYPE_MAX) {
        return meta_type_names[type];
    }
    return "UNKNOWN";
}

bool metadata_has_extractable(uint16_t protocol_id)
{
    return metadata_handler_find(protocol_id) != NULL;
}

meta_type_t metadata_type_for_protocol(uint16_t protocol_id)
{
    const metadata_handler_t *handler = metadata_handler_find(protocol_id);
    if (handler != NULL) {
        return handler->metadata_type;
    }
    return META_TYPE_NONE;
}

/* ============================================================================
 * Statistics
 * ============================================================================ */

typedef struct metadata_pool_stats {
    uint32_t available_count;
    uint32_t in_use_count;
    uint32_t handler_count;
    size_t max_state_size;
} metadata_pool_stats_t;

int metadata_get_pool_stats(metadata_pool_stats_t *stats)
{
    if (stats == NULL) {
        return -DPI_EINVAL;
    }

    if (g_registry.state_pool == NULL) {
        stats->available_count = 0;
        stats->in_use_count = 0;
    } else {
        stats->available_count = rte_mempool_avail_count(g_registry.state_pool);
        stats->in_use_count = rte_mempool_in_use_count(g_registry.state_pool);
    }

    stats->handler_count = g_registry.count;
    stats->max_state_size = g_registry.max_state_size;

    return DPI_SUCCESS;
}
