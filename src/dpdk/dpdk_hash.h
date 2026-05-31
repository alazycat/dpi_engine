/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpdk_hash.h - DPDK Hash Wrapper Interface
 *
 * Provides high-performance hash table using DPDK rte_hash (cuckoo hash).
 * O(1) lookup/insert/delete compared to O(n) chain hash.
 */

#ifndef DPDK_HASH_H
#define DPDK_HASH_H

#include <stdint.h>
#include <stdbool.h>

#include <rte_hash.h>

#include "../include/dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Configuration
 * ============================================================================ */

/**
 * @brief DPDK hash configuration
 */
typedef struct dpdk_hash_config {
    const char *name;           /**< Hash table name (for lookup in secondary) */
    uint32_t entries;           /**< Maximum entries */
    uint32_t key_len;           /**< Key length in bytes */
    int socket_id;              /**< NUMA socket ID (-1 for any) */
    uint8_t extra_flag;         /**< Extra flags (e.g., RTE_HASH_EXTRA_FLAGS_RW_CONCURRENCY) */
} dpdk_hash_config_t;

/* ============================================================================
 * Hash Handle
 * ============================================================================ */

/**
 * @brief DPDK hash handle (opaque wrapper)
 */
typedef struct dpdk_hash dpdk_hash_t;

/* ============================================================================
 * Statistics
 * ============================================================================ */

/**
 * @brief Hash table statistics
 */
typedef struct dpdk_hash_stats {
    uint32_t entries;           /**< Current entry count */
    uint32_t max_entries;       /**< Maximum entries */
    uint64_t lookups;           /**< Total lookups */
    uint64_t lookup_hits;       /**< Lookup hits */
    uint64_t lookup_misses;     /**< Lookup misses */
    uint64_t additions;         /**< Total additions */
    uint64_t deletions;         /**< Total deletions */
} dpdk_hash_stats_t;

/* ============================================================================
 * Creation and Destruction
 * ============================================================================ */

/**
 * @brief Create DPDK hash table
 * @param config Configuration parameters
 * @return Hash handle or NULL on failure
 */
dpdk_hash_t *dpdk_hash_create(const dpdk_hash_config_t *config);

/**
 * @brief Lookup existing hash table (for secondary process)
 * @param name Hash table name
 * @return Hash handle or NULL on failure
 */
dpdk_hash_t *dpdk_hash_find(const char *name);

/**
 * @brief Destroy hash table
 * @param hash Hash handle
 */
void dpdk_hash_destroy(dpdk_hash_t *hash);

/**
 * @brief Clear all entries
 * @param hash Hash handle
 */
void dpdk_hash_clear(dpdk_hash_t *hash);

/* ============================================================================
 * Key Operations
 * ============================================================================ */

/**
 * @brief Add key-value pair
 * @param hash Hash handle
 * @param key Key pointer
 * @param value Value pointer (stored as hash data)
 * @return DPI_SUCCESS or negative error code
 */
int dpdk_hash_add(dpdk_hash_t *hash, const void *key, void *value);

/**
 * @brief Delete key
 * @param hash Hash handle
 * @param key Key pointer
 * @return DPI_SUCCESS or negative error code
 */
int dpdk_hash_del(dpdk_hash_t *hash, const void *key);

/**
 * @brief Lookup key
 * @param hash Hash handle
 * @param key Key pointer
 * @param value Output value pointer
 * @return DPI_SUCCESS or negative error code
 */
int dpdk_hash_lookup(dpdk_hash_t *hash, const void *key, void **value);

/**
 * @brief Check if key exists
 * @param hash Hash handle
 * @param key Key pointer
 * @return true if key exists
 */
bool dpdk_hash_has_key(dpdk_hash_t *hash, const void *key);

/**
 * @brief Add or update key-value pair
 * @param hash Hash handle
 * @param key Key pointer
 * @param value Value pointer
 * @param old_value Output old value (if exists)
 * @return DPI_SUCCESS or negative error code
 */
int dpdk_hash_set(dpdk_hash_t *hash, const void *key, void *value, void **old_value);

/* ============================================================================
 * Bulk Operations
 * ============================================================================ */

/**
 * @brief Bulk lookup - high performance for batch processing
 * @param hash Hash handle
 * @param keys Array of key pointers
 * @param values Array of output value pointers
 * @param count Number of keys
 * @param hits Output array of hit flags (optional)
 * @return Number of successful lookups
 */
uint32_t dpdk_hash_lookup_bulk(dpdk_hash_t *hash,
                                const void **keys,
                                void **values,
                                uint32_t count,
                                bool *hits);

/**
 * @brief Bulk add - high performance for batch insert
 * @param hash Hash handle
 * @param keys Array of key pointers
 * @param values Array of value pointers
 * @param count Number of entries
 * @return Number of successful additions
 */
uint32_t dpdk_hash_add_bulk(dpdk_hash_t *hash,
                              const void **keys,
                              void **values,
                              uint32_t count);

/* ============================================================================
 * Statistics and Info
 * ============================================================================ */

/**
 * @brief Get hash statistics
 * @param hash Hash handle
 * @param stats Output statistics
 * @return DPI_SUCCESS or negative error code
 */
int dpdk_hash_get_stats(dpdk_hash_t *hash, dpdk_hash_stats_t *stats);

/**
 * @brief Get entry count
 * @param hash Hash handle
 * @return Entry count
 */
uint32_t dpdk_hash_count(dpdk_hash_t *hash);

/**
 * @brief Check if hash is empty
 * @param hash Hash handle
 * @return true if empty
 */
bool dpdk_hash_is_empty(dpdk_hash_t *hash);

/**
 * @brief Check if hash is full
 * @param hash Hash handle
 * @return true if full
 */
bool dpdk_hash_is_full(dpdk_hash_t *hash);

/* ============================================================================
 * Iterator
 * ============================================================================ */

/**
 * @brief Hash iterator callback
 */
typedef void (*dpdk_hash_callback_t)(const void *key, void *value, void *arg);

/**
 * @brief Iterate over all entries
 * @param hash Hash handle
 * @param callback Callback function
 * @param arg User argument
 * @return Number of entries iterated
 */
uint32_t dpdk_hash_foreach(dpdk_hash_t *hash,
                            dpdk_hash_callback_t callback,
                            void *arg);

#ifdef __cplusplus
}
#endif

#endif /* DPDK_HASH_H */