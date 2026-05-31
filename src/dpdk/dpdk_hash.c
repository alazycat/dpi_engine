/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpdk_hash.c - DPDK Hash Wrapper Implementation
 */

#include <string.h>
#include <stdatomic.h>

#include <rte_hash.h>
#include <rte_hash_crc.h>
#include <rte_jhash.h>
#include <rte_malloc.h>

#include "dpdk_hash.h"
#include "../common/log.h"

/* ============================================================================
 * Internal Structure
 * ============================================================================ */

struct dpdk_hash {
    struct rte_hash *rte_hash;     /**< DPDK hash handle */
    char name[RTE_HASH_NAMESIZE];  /**< Hash name */
    uint32_t key_len;              /**< Key length */
    uint32_t max_entries;          /**< Maximum entries */
    _Atomic uint32_t entries;      /**< Current entry count */
    int socket_id;                 /**< NUMA socket */
    bool is_owner;                 /**< Owner flag (primary process) */

    /* Statistics */
    _Atomic uint64_t lookups;
    _Atomic uint64_t lookup_hits;
    _Atomic uint64_t lookup_misses;
    _Atomic uint64_t additions;
    _Atomic uint64_t deletions;
};

/* ============================================================================
 * Hash Functions
 * ============================================================================ */

static uint32_t
dpdk_hash_crc32(const void *key, uint32_t key_len, uint32_t init_val)
{
    return rte_hash_crc(key, key_len, init_val);
}

/* Note: jhash is available as alternative hash function if needed */

/* ============================================================================
 * Public Functions - Creation and Destruction
 * ============================================================================ */

dpdk_hash_t *
dpdk_hash_create(const dpdk_hash_config_t *config)
{
    struct dpdk_hash *hash;
    struct rte_hash_parameters hash_params;
    size_t name_len;

    if (config == NULL || config->name == NULL ||
        config->entries == 0 || config->key_len == 0) {
        LOG_ERROR("Invalid hash configuration");
        return NULL;
    }

    /* Allocate wrapper structure */
    hash = rte_zmalloc("dpdk_hash", sizeof(struct dpdk_hash),
                       RTE_CACHE_LINE_SIZE);
    if (hash == NULL) {
        LOG_ERROR("Failed to allocate hash wrapper");
        return NULL;
    }

    /* Store configuration */
    name_len = strlen(config->name);
    if (name_len >= RTE_HASH_NAMESIZE) {
        LOG_WARN("Hash name truncated: %s", config->name);
        name_len = RTE_HASH_NAMESIZE - 1;
    }
    memcpy(hash->name, config->name, name_len);
    hash->name[name_len] = '\0';

    hash->key_len = config->key_len;
    hash->max_entries = config->entries;
    hash->socket_id = config->socket_id >= 0 ? config->socket_id : rte_socket_id();
    hash->is_owner = true;

    /* Initialize statistics */
    atomic_store(&hash->entries, 0);
    atomic_store(&hash->lookups, 0);
    atomic_store(&hash->lookup_hits, 0);
    atomic_store(&hash->lookup_misses, 0);
    atomic_store(&hash->additions, 0);
    atomic_store(&hash->deletions, 0);

    /* Setup DPDK hash parameters */
    memset(&hash_params, 0, sizeof(hash_params));
    hash_params.name = hash->name;
    hash_params.entries = config->entries;
    hash_params.key_len = config->key_len;
    hash_params.hash_func = dpdk_hash_crc32;
    hash_params.hash_func_init_val = 0;
    hash_params.socket_id = hash->socket_id;
    hash_params.extra_flag = config->extra_flag;

    /* Enable concurrent access for multi-thread/multi-process */
    if (hash_params.extra_flag == 0) {
        /* Default: read-write concurrency for multi-thread */
        hash_params.extra_flag = RTE_HASH_EXTRA_FLAGS_RW_CONCURRENCY |
                                  RTE_HASH_EXTRA_FLAGS_MULTI_WRITER_ADD;
    }

    /* Create DPDK hash table */
    hash->rte_hash = rte_hash_create(&hash_params);
    if (hash->rte_hash == NULL) {
        LOG_ERROR("Failed to create DPDK hash '%s'", config->name);
        rte_free(hash);
        return NULL;
    }

    LOG_INFO("DPDK hash created: name=%s, entries=%u, key_len=%u",
             hash->name, hash->max_entries, hash->key_len);

    return hash;
}

dpdk_hash_t *
dpdk_hash_find(const char *name)
{
    struct dpdk_hash *hash;
    struct rte_hash *rte_hash;
    struct rte_hash_parameters hash_params;

    if (name == NULL) {
        return NULL;
    }

    /* Lookup existing DPDK hash */
    rte_hash = rte_hash_find_existing(name);
    if (rte_hash == NULL) {
        LOG_ERROR("DPDK hash '%s' not found", name);
        return NULL;
    }

    /* Allocate wrapper structure */
    hash = rte_zmalloc("dpdk_hash", sizeof(struct dpdk_hash),
                       RTE_CACHE_LINE_SIZE);
    if (hash == NULL) {
        LOG_ERROR("Failed to allocate hash wrapper");
        return NULL;
    }

    /* Copy parameters from existing hash */
    hash->rte_hash = rte_hash;
    strncpy(hash->name, name, RTE_HASH_NAMESIZE - 1);
    hash->name[RTE_HASH_NAMESIZE - 1] = '\0';

    /* Get hash parameters - we don't have direct access to internal params,
     * so we set defaults. This is a limitation of secondary process usage. */
    hash_params.entries = rte_hash_count(rte_hash);
    hash_params.key_len = 0; /* Unknown in secondary */
    hash_params.socket_id = rte_socket_id();
    hash->is_owner = false;

    /* Initialize statistics (local to this process) */
    atomic_store(&hash->entries, 0);
    atomic_store(&hash->lookups, 0);
    atomic_store(&hash->lookup_hits, 0);
    atomic_store(&hash->lookup_misses, 0);
    atomic_store(&hash->additions, 0);
    atomic_store(&hash->deletions, 0);

    LOG_INFO("DPDK hash lookup: name=%s", name);

    return hash;
}

void
dpdk_hash_destroy(dpdk_hash_t *hash)
{
    if (hash == NULL) {
        return;
    }

    LOG_DEBUG("DPDK hash destroy: name=%s, entries=%u",
              hash->name, atomic_load(&hash->entries));

    /* Only primary process (owner) should free the hash */
    if (hash->is_owner && hash->rte_hash != NULL) {
        rte_hash_free(hash->rte_hash);
    }

    rte_free(hash);
}

void
dpdk_hash_clear(dpdk_hash_t *hash)
{
    if (hash == NULL) {
        return;
    }

    rte_hash_reset(hash->rte_hash);
    atomic_store(&hash->entries, 0);

    LOG_DEBUG("DPDK hash cleared: name=%s", hash->name);
}

/* ============================================================================
 * Key Operations
 * ============================================================================ */

int
dpdk_hash_add(dpdk_hash_t *hash, const void *key, void *value)
{
    int ret;

    if (hash == NULL || key == NULL) {
        return -DPI_EINVAL;
    }

    ret = rte_hash_add_key_data(hash->rte_hash, key, value);

    if (ret >= 0) {
        atomic_fetch_add(&hash->additions, 1);
        atomic_fetch_add(&hash->entries, 1);
        return DPI_SUCCESS;
    } else if (ret == -EINVAL) {
        return -DPI_EINVAL;
    } else if (ret == -ENOSPC) {
        return -DPI_EOVERFLOW;
    } else if (ret == -EEXIST) {
        /* Update existing entry */
        return dpdk_hash_set(hash, key, value, NULL);
    }

    return -DPI_EINTERNAL;
}

int
dpdk_hash_del(dpdk_hash_t *hash, const void *key)
{
    int ret;

    if (hash == NULL || key == NULL) {
        return -DPI_EINVAL;
    }

    ret = rte_hash_del_key(hash->rte_hash, key);

    if (ret >= 0) {
        atomic_fetch_add(&hash->deletions, 1);
        atomic_fetch_sub(&hash->entries, 1);
        return DPI_SUCCESS;
    } else if (ret == -ENOENT) {
        return -DPI_ENOENT;
    }

    return -DPI_EINTERNAL;
}

int
dpdk_hash_lookup(dpdk_hash_t *hash, const void *key, void **value)
{
    int ret;

    if (hash == NULL || key == NULL) {
        return -DPI_EINVAL;
    }

    if (value) {
        *value = NULL;
    }

    atomic_fetch_add(&hash->lookups, 1);

    ret = rte_hash_lookup_data(hash->rte_hash, key, value);

    if (ret >= 0) {
        atomic_fetch_add(&hash->lookup_hits, 1);
        return DPI_SUCCESS;
    } else if (ret == -ENOENT) {
        atomic_fetch_add(&hash->lookup_misses, 1);
        return -DPI_ENOENT;
    }

    return -DPI_EINTERNAL;
}

bool
dpdk_hash_has_key(dpdk_hash_t *hash, const void *key)
{
    return dpdk_hash_lookup(hash, key, NULL) == DPI_SUCCESS;
}

int
dpdk_hash_set(dpdk_hash_t *hash, const void *key, void *value, void **old_value)
{
    void *existing = NULL;
    int ret;

    if (hash == NULL || key == NULL) {
        return -DPI_EINVAL;
    }

    /* Try to lookup existing value first */
    ret = rte_hash_lookup_data(hash->rte_hash, key, &existing);

    if (ret >= 0) {
        /* Key exists, update value */
        if (old_value != NULL) {
            *old_value = existing;
        }

        /* Add with same key will update */
        ret = rte_hash_add_key_data(hash->rte_hash, key, value);
        if (ret >= 0) {
            return DPI_SUCCESS;
        }
    } else {
        /* Key doesn't exist, add new */
        return dpdk_hash_add(hash, key, value);
    }

    return -DPI_EINTERNAL;
}

/* ============================================================================
 * Bulk Operations
 * ============================================================================ */

uint32_t
dpdk_hash_lookup_bulk(dpdk_hash_t *hash,
                       const void **keys,
                       void **values,
                       uint32_t count,
                       bool *hits)
{
    uint64_t hit_mask = 0;
    uint32_t hit_count = 0;
    uint32_t i;
    int ret;

    if (hash == NULL || keys == NULL || values == NULL || count == 0) {
        return 0;
    }

    atomic_fetch_add(&hash->lookups, count);

    /* Use DPDK bulk lookup with hit_mask */
    ret = rte_hash_lookup_bulk_data(hash->rte_hash, keys, count, &hit_mask, values);

    if (ret < 0) {
        /* Fallback to individual lookups */
        for (i = 0; i < count; i++) {
            if (dpdk_hash_lookup(hash, keys[i], &values[i]) == DPI_SUCCESS) {
                if (hits) hits[i] = true;
                hit_count++;
            } else {
                values[i] = NULL;
                if (hits) hits[i] = false;
            }
        }
    } else {
        /* Count hits from hit_mask */
        for (i = 0; i < count; i++) {
            if ((hit_mask & (1ULL << i)) != 0) {
                atomic_fetch_add(&hash->lookup_hits, 1);
                if (hits) hits[i] = true;
                hit_count++;
            } else {
                atomic_fetch_add(&hash->lookup_misses, 1);
                if (hits) hits[i] = false;
                values[i] = NULL;
            }
        }
    }

    return hit_count;
}

uint32_t
dpdk_hash_add_bulk(dpdk_hash_t *hash,
                    const void **keys,
                    void **values,
                    uint32_t count)
{
    uint32_t added = 0;
    uint32_t i;
    int ret;

    if (hash == NULL || keys == NULL || values == NULL || count == 0) {
        return 0;
    }

    for (i = 0; i < count; i++) {
        ret = dpdk_hash_add(hash, keys[i], values[i]);
        if (ret == DPI_SUCCESS) {
            added++;
        }
    }

    return added;
}

/* ============================================================================
 * Statistics and Info
 * ============================================================================ */

int
dpdk_hash_get_stats(dpdk_hash_t *hash, dpdk_hash_stats_t *stats)
{
    if (hash == NULL || stats == NULL) {
        return -DPI_EINVAL;
    }

    stats->entries = atomic_load(&hash->entries);
    stats->max_entries = hash->max_entries;
    stats->lookups = atomic_load(&hash->lookups);
    stats->lookup_hits = atomic_load(&hash->lookup_hits);
    stats->lookup_misses = atomic_load(&hash->lookup_misses);
    stats->additions = atomic_load(&hash->additions);
    stats->deletions = atomic_load(&hash->deletions);

    return DPI_SUCCESS;
}

uint32_t
dpdk_hash_count(dpdk_hash_t *hash)
{
    if (hash == NULL) {
        return 0;
    }

    return atomic_load(&hash->entries);
}

bool
dpdk_hash_is_empty(dpdk_hash_t *hash)
{
    return hash != NULL ? atomic_load(&hash->entries) == 0 : true;
}

bool
dpdk_hash_is_full(dpdk_hash_t *hash)
{
    return hash != NULL ? atomic_load(&hash->entries) >= hash->max_entries : false;
}

/* ============================================================================
 * Iterator
 * ============================================================================ */

uint32_t
dpdk_hash_foreach(dpdk_hash_t *hash,
                   dpdk_hash_callback_t callback,
                   void *arg)
{
    const void *key;
    void *data;
    uint32_t next = 0;
    uint32_t count = 0;
    int32_t pos;

    if (hash == NULL || callback == NULL) {
        return 0;
    }

    pos = rte_hash_iterate(hash->rte_hash, &key, &data, &next);
    while (pos >= 0) {
        callback(key, data, arg);
        count++;
        pos = rte_hash_iterate(hash->rte_hash, &key, &data, &next);
    }

    return count;
}
