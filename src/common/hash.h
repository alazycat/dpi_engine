/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * hash.h - Hash Table Interface
 */

#ifndef HASH_H
#define HASH_H

#include <stdint.h>
#include <stdbool.h>

#include "dpi_types.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Hash Table Configuration
 * ============================================================================ */

/**
 * @brief Hash table configuration
 */
typedef struct hash_config {
    uint32_t entries;        /**< Maximum number of entries */
    uint32_t key_len;        /**< Key length in bytes */
    uint32_t socket_id;      /**< NUMA socket ID (-1 for any) */
    bool ext_table;          /**< Use extendable bucket table */
    bool rw_concurrency;     /**< Enable read-write concurrency */
} hash_config_t;

/* ============================================================================
 * Hash Table Handle
 * ============================================================================ */

/**
 * @brief Hash table handle (opaque)
 */
typedef struct dpi_hash dpi_hash_t;

/* ============================================================================
 * Hash Iterator
 * ============================================================================ */

/**
 * @brief Hash table iterator
 */
typedef struct hash_iterator {
    uint32_t index;          /**< Current bucket index */
    const void *key;         /**< Current key */
    void *value;             /**< Current value */
} hash_iterator_t;

/* ============================================================================
 * Initialization and Cleanup
 * ============================================================================ */

/**
 * @brief Create hash table
 * @param config Configuration
 * @return Hash table handle or NULL on failure
 */
dpi_hash_t *dpi_hash_create(const hash_config_t *config);

/**
 * @brief Destroy hash table
 * @param hash Hash table handle
 */
void dpi_hash_destroy(dpi_hash_t *hash);

/**
 * @brief Clear all entries
 * @param hash Hash table handle
 */
void dpi_hash_clear(dpi_hash_t *hash);

/* ============================================================================
 * Entry Operations
 * ============================================================================ */

/**
 * @brief Add entry to hash table
 * @param hash Hash table handle
 * @param key Key pointer
 * @param value Value to store
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int dpi_hash_add(dpi_hash_t *hash, const void *key, void *value);

/**
 * @brief Delete entry from hash table
 * @param hash Hash table handle
 * @param key Key pointer
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int dpi_hash_del(dpi_hash_t *hash, const void *key);

/**
 * @brief Lookup entry in hash table
 * @param hash Hash table handle
 * @param key Key pointer
 * @param value Output value pointer (can be NULL)
 * @return DPI_SUCCESS if found, -DPI_ENOENT if not found
 */
int dpi_hash_lookup(dpi_hash_t *hash, const void *key, void **value);

/**
 * @brief Check if key exists
 * @param hash Hash table handle
 * @param key Key pointer
 * @return true if key exists
 */
bool dpi_hash_has_key(dpi_hash_t *hash, const void *key);

/**
 * @brief Add or update entry
 * @param hash Hash table handle
 * @param key Key pointer
 * @param value Value to store
 * @param old_value Output old value if updated (can be NULL)
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int dpi_hash_set(dpi_hash_t *hash, const void *key, void *value, void **old_value);

/* ============================================================================
 * Iterator Operations
 * ============================================================================ */

/**
 * @brief Initialize iterator
 * @param hash Hash table handle
 * @param iter Iterator structure to initialize
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int dpi_hash_iterator_init(dpi_hash_t *hash, hash_iterator_t *iter);

/**
 * @brief Get next entry
 * @param iter Iterator
 * @return DPI_SUCCESS if entry found, -DPI_ENOENT if no more entries
 */
int dpi_hash_iterator_next(hash_iterator_t *iter);

/**
 * @brief Iterate over all entries
 * @param hash Hash table handle
 * @param callback Callback function
 * @param arg User argument passed to callback
 * @return Number of entries iterated
 */
typedef void (*hash_callback_t)(const void *key, void *value, void *arg);
int dpi_hash_foreach(dpi_hash_t *hash, hash_callback_t callback, void *arg);

/* ============================================================================
 * Statistics
 * ============================================================================ */

/**
 * @brief Hash table statistics
 */
typedef struct hash_stats {
    uint32_t entries;        /**< Number of entries */
    uint32_t buckets;        /**< Number of buckets */
    uint32_t collisions;     /**< Collision count */
    uint32_t max_chain;      /**< Maximum chain length */
    uint32_t additions;      /**< Total additions */
    uint32_t deletions;      /**< Total deletions */
    uint32_t lookups;        /**< Total lookups */
} hash_stats_t;

/**
 * @brief Get hash table statistics
 * @param hash Hash table handle
 * @param stats Output statistics
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int dpi_hash_get_stats(dpi_hash_t *hash, hash_stats_t *stats);

/**
 * @brief Get entry count
 * @param hash Hash table handle
 * @return Number of entries
 */
uint32_t dpi_hash_count(dpi_hash_t *hash);

/**
 * @brief Check if hash table is empty
 * @param hash Hash table handle
 * @return true if empty
 */
bool dpi_hash_is_empty(dpi_hash_t *hash);

/**
 * @brief Check if hash table is full
 * @param hash Hash table handle
 * @return true if full
 */
bool dpi_hash_is_full(dpi_hash_t *hash);

/* ============================================================================
 * Utility Functions
 * ============================================================================ */

/**
 * @brief Calculate hash for data
 * @param data Data pointer
 * @param len Data length
 * @param init Initial hash value
 * @return Hash value
 */
uint32_t dpi_hash_data(const void *data, size_t len, uint32_t init);

#ifdef __cplusplus
}
#endif

#endif /* HASH_H */