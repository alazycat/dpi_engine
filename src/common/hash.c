/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * hash.c - Hash Table Implementation
 */

#include <stdlib.h>
#include <string.h>
#include <pthread.h>

#include "hash.h"
#include "log.h"

/* ============================================================================
 * Internal Definitions
 * ============================================================================ */

/**
 * @brief Hash bucket entry
 */
struct hash_bucket {
    uint8_t *key;            /**< Key pointer (aligned to key_len) */
    void *value;             /**< Value pointer */
    uint32_t hash;           /**< Cached hash value */
    struct hash_bucket *next; /**< Collision chain */
};

/**
 * @brief Hash table structure
 */
struct dpi_hash {
    struct hash_bucket **buckets; /**< Bucket array */
    uint32_t bucket_count;        /**< Number of buckets */
    uint32_t entry_count;          /**< Current entry count */
    uint32_t max_entries;         /**< Maximum entries */
    uint32_t key_len;             /**< Key length */
    uint8_t *key_pool;            /**< Key memory pool */
    uint32_t key_pool_used;       /**< Key pool usage */
    struct hash_bucket *bucket_pool; /**< Bucket pool */
    uint32_t bucket_pool_used;    /**< Bucket pool usage */
    pthread_mutex_t mutex;        /**< Lock for thread safety */
    hash_stats_t stats;           /**< Statistics */
};

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

/**
 * @brief Calculate MurmurHash3 for data
 */
static uint32_t murmur3_hash(const void *data, size_t len, uint32_t seed)
{
    const uint8_t *ptr = data;
    uint32_t h1 = seed;
    uint32_t c1 = 0xcc9e2d51;
    uint32_t c2 = 0x1b873593;
    const uint32_t *blocks;
    const uint8_t *tail;
    uint32_t k1;
    size_t nblocks;
    size_t i;

    /* Body */
    nblocks = len / 4;
    blocks = (const uint32_t *)ptr;

    for (i = 0; i < nblocks; i++) {
        k1 = blocks[i];

        k1 *= c1;
        k1 = (k1 << 15) | (k1 >> 17); /* ROTL32(k1, 15) */
        k1 *= c2;

        h1 ^= k1;
        h1 = (h1 << 13) | (h1 >> 19); /* ROTL32(h1, 13) */
        h1 = h1 * 5 + 0xe6546b64;
    }

    /* Tail */
    tail = ptr + nblocks * 4;
    k1 = 0;

    switch (len & 3) {
    case 3:
        k1 ^= tail[2] << 16;
        /* fall through */
    case 2:
        k1 ^= tail[1] << 8;
        /* fall through */
    case 1:
        k1 ^= tail[0];
        k1 *= c1;
        k1 = (k1 << 15) | (k1 >> 17);
        k1 *= c2;
        h1 ^= k1;
        break;
    }

    /* Finalization */
    h1 ^= len;
    h1 ^= h1 >> 16;
    h1 *= 0x85ebca6b;
    h1 ^= h1 >> 13;
    h1 *= 0xc2b2ae35;
    h1 ^= h1 >> 16;

    return h1;
}

/**
 * @brief Allocate bucket from pool
 */
static struct hash_bucket *alloc_bucket(struct dpi_hash *hash)
{
    if (hash->bucket_pool_used >= hash->max_entries) {
        return NULL;
    }

    return &hash->bucket_pool[hash->bucket_pool_used++];
}

/**
 * @brief Allocate key from pool
 */
static uint8_t *alloc_key(struct dpi_hash *hash)
{
    uint8_t *key;

    if (hash->key_pool_used >= hash->max_entries * hash->key_len) {
        return NULL;
    }

    key = hash->key_pool + hash->key_pool_used;
    hash->key_pool_used += hash->key_len;

    return key;
}

/**
 * @brief Get bucket index from hash
 */
static uint32_t get_bucket_index(struct dpi_hash *ctx, uint32_t hash)
{
    return hash & (ctx->bucket_count - 1);
}

/* ============================================================================
 * Public Functions
 * ============================================================================ */

dpi_hash_t *dpi_hash_create(const hash_config_t *config)
{
    struct dpi_hash *ctx;
    uint32_t bucket_count;
    size_t pool_size;

    if (config == NULL || config->entries == 0 || config->key_len == 0) {
        return NULL;
    }

    /* Bucket count must be power of 2 */
    bucket_count = 1;
    while (bucket_count < config->entries) {
        bucket_count <<= 1;
    }

    ctx = calloc(1, sizeof(struct dpi_hash));
    if (ctx == NULL) {
        return NULL;
    }

    /* Allocate buckets */
    ctx->buckets = calloc(bucket_count, sizeof(struct hash_bucket *));
    if (ctx->buckets == NULL) {
        free(ctx);
        return NULL;
    }

    /* Allocate key memory pool */
    pool_size = (size_t)config->entries * config->key_len;
    ctx->key_pool = malloc(pool_size);
    if (ctx->key_pool == NULL) {
        free(ctx->buckets);
        free(ctx);
        return NULL;
    }

    /* Allocate bucket pool */
    ctx->bucket_pool = calloc(config->entries, sizeof(struct hash_bucket));
    if (ctx->bucket_pool == NULL) {
        free(ctx->key_pool);
        free(ctx->buckets);
        free(ctx);
        return NULL;
    }

    ctx->bucket_count = bucket_count;
    ctx->max_entries = config->entries;
    ctx->key_len = config->key_len;
    ctx->entry_count = 0;
    ctx->key_pool_used = 0;
    ctx->bucket_pool_used = 0;

    pthread_mutex_init(&ctx->mutex, NULL);

    memset(&ctx->stats, 0, sizeof(hash_stats_t));
    ctx->stats.buckets = bucket_count;

    LOG_DEBUG("Created hash table: buckets=%u, max_entries=%u, key_len=%u",
              bucket_count, config->entries, config->key_len);

    return ctx;
}

void dpi_hash_destroy(dpi_hash_t *hash)
{
    if (hash == NULL) {
        return;
    }

    pthread_mutex_destroy(&hash->mutex);

    free(hash->bucket_pool);
    free(hash->key_pool);
    free(hash->buckets);
    free(hash);
}

void dpi_hash_clear(dpi_hash_t *hash)
{
    if (hash == NULL) {
        return;
    }

    pthread_mutex_lock(&hash->mutex);

    memset(hash->buckets, 0, hash->bucket_count * sizeof(struct hash_bucket *));
    hash->entry_count = 0;
    hash->key_pool_used = 0;
    hash->bucket_pool_used = 0;

    /* Reset statistics */
    hash->stats.entries = 0;
    hash->stats.collisions = 0;
    hash->stats.max_chain = 0;

    pthread_mutex_unlock(&hash->mutex);
}

int dpi_hash_add(dpi_hash_t *hash, const void *key, void *value)
{
    uint32_t hash_val;
    uint32_t bucket_idx;
    struct hash_bucket *bucket;
    struct hash_bucket *existing;
    uint8_t *new_key;
    uint32_t chain_len;

    if (hash == NULL || key == NULL) {
        return -DPI_EINVAL;
    }

    pthread_mutex_lock(&hash->mutex);

    hash->stats.additions++;

    /* Check if already exists */
    hash_val = murmur3_hash(key, hash->key_len, 0);
    bucket_idx = get_bucket_index(hash, hash_val);

    for (existing = hash->buckets[bucket_idx]; existing != NULL;
         existing = existing->next) {
        if (existing->hash == hash_val &&
            memcmp(existing->key, key, hash->key_len) == 0) {
            /* Key already exists, update value */
            existing->value = value;
            pthread_mutex_unlock(&hash->mutex);
            return DPI_SUCCESS;
        }
    }

    /* Create new bucket */
    bucket = alloc_bucket(hash);
    if (bucket == NULL) {
        pthread_mutex_unlock(&hash->mutex);
        return -DPI_EOVERFLOW;
    }

    new_key = alloc_key(hash);
    if (new_key == NULL) {
        pthread_mutex_unlock(&hash->mutex);
        return -DPI_ENOMEM;
    }

    /* Copy key */
    memcpy(new_key, key, hash->key_len);
    bucket->key = new_key;
    bucket->value = value;
    bucket->hash = hash_val;

    /* Add to bucket chain */
    bucket->next = hash->buckets[bucket_idx];
    hash->buckets[bucket_idx] = bucket;

    hash->entry_count++;
    hash->stats.entries++;

    /* Track chain length for statistics */
    chain_len = 0;
    for (existing = hash->buckets[bucket_idx]; existing != NULL;
         existing = existing->next) {
        chain_len++;
        if (chain_len > 1) {
            hash->stats.collisions++;
        }
    }

    if (chain_len > hash->stats.max_chain) {
        hash->stats.max_chain = chain_len;
    }

    pthread_mutex_unlock(&hash->mutex);

    return DPI_SUCCESS;
}

int dpi_hash_del(dpi_hash_t *hash, const void *key)
{
    uint32_t hash_val;
    uint32_t bucket_idx;
    struct hash_bucket *bucket;
    struct hash_bucket *prev;

    if (hash == NULL || key == NULL) {
        return -DPI_EINVAL;
    }

    pthread_mutex_lock(&hash->mutex);

    hash->stats.deletions++;

    hash_val = murmur3_hash(key, hash->key_len, 0);
    bucket_idx = get_bucket_index(hash, hash_val);

    prev = NULL;
    for (bucket = hash->buckets[bucket_idx]; bucket != NULL;
         bucket = bucket->next) {
        if (bucket->hash == hash_val &&
            memcmp(bucket->key, key, hash->key_len) == 0) {
            /* Found, remove from chain */
            if (prev == NULL) {
                hash->buckets[bucket_idx] = bucket->next;
            } else {
                prev->next = bucket->next;
            }

            hash->entry_count--;
            hash->stats.entries--;

            pthread_mutex_unlock(&hash->mutex);
            return DPI_SUCCESS;
        }
        prev = bucket;
    }

    pthread_mutex_unlock(&hash->mutex);

    return -DPI_ENOENT;
}

int dpi_hash_lookup(dpi_hash_t *hash, const void *key, void **value)
{
    uint32_t hash_val;
    uint32_t bucket_idx;
    struct hash_bucket *bucket;

    if (hash == NULL || key == NULL) {
        return -DPI_EINVAL;
    }

    pthread_mutex_lock(&hash->mutex);

    hash->stats.lookups++;

    hash_val = murmur3_hash(key, hash->key_len, 0);
    bucket_idx = get_bucket_index(hash, hash_val);

    for (bucket = hash->buckets[bucket_idx]; bucket != NULL;
         bucket = bucket->next) {
        if (bucket->hash == hash_val &&
            memcmp(bucket->key, key, hash->key_len) == 0) {
            if (value != NULL) {
                *value = bucket->value;
            }
            pthread_mutex_unlock(&hash->mutex);
            return DPI_SUCCESS;
        }
    }

    pthread_mutex_unlock(&hash->mutex);

    return -DPI_ENOENT;
}

bool dpi_hash_has_key(dpi_hash_t *hash, const void *key)
{
    return dpi_hash_lookup(hash, key, NULL) == DPI_SUCCESS;
}

int dpi_hash_set(dpi_hash_t *hash, const void *key, void *value, void **old_value)
{
    uint32_t hash_val;
    uint32_t bucket_idx;
    struct hash_bucket *bucket;

    if (hash == NULL || key == NULL) {
        return -DPI_EINVAL;
    }

    hash_val = murmur3_hash(key, hash->key_len, 0);
    bucket_idx = get_bucket_index(hash, hash_val);

    pthread_mutex_lock(&hash->mutex);

    /* Check if exists */
    for (bucket = hash->buckets[bucket_idx]; bucket != NULL;
         bucket = bucket->next) {
        if (bucket->hash == hash_val &&
            memcmp(bucket->key, key, hash->key_len) == 0) {
            if (old_value != NULL) {
                *old_value = bucket->value;
            }
            bucket->value = value;
            pthread_mutex_unlock(&hash->mutex);
            return DPI_SUCCESS;
        }
    }

    pthread_mutex_unlock(&hash->mutex);

    /* Not found, add new */
    return dpi_hash_add(hash, key, value);
}

int dpi_hash_iterator_init(dpi_hash_t *hash, hash_iterator_t *iter)
{
    if (hash == NULL || iter == NULL) {
        return -DPI_EINVAL;
    }

    iter->index = 0;
    iter->key = NULL;
    iter->value = NULL;

    return DPI_SUCCESS;
}

int dpi_hash_iterator_next(hash_iterator_t *iter)
{
    struct dpi_hash *hash;
    struct hash_bucket *bucket;
    uint32_t i;

    if (iter == NULL) {
        return -DPI_EINVAL;
    }

    /* We need access to the hash table, but our iterator doesn't have it.
     * This is a limitation - in practice we'd need to store hash reference.
     * For now, return an error indicating we need the hash reference. */
    return -DPI_ENOTSUP;
}

int dpi_hash_foreach(dpi_hash_t *hash, hash_callback_t callback, void *arg)
{
    uint32_t i;
    struct hash_bucket *bucket;
    int count = 0;

    if (hash == NULL || callback == NULL) {
        return -DPI_EINVAL;
    }

    pthread_mutex_lock(&hash->mutex);

    for (i = 0; i < hash->bucket_count; i++) {
        for (bucket = hash->buckets[i]; bucket != NULL; bucket = bucket->next) {
            callback(bucket->key, bucket->value, arg);
            count++;
        }
    }

    pthread_mutex_unlock(&hash->mutex);

    return count;
}

int dpi_hash_get_stats(dpi_hash_t *hash, hash_stats_t *stats)
{
    if (hash == NULL || stats == NULL) {
        return -DPI_EINVAL;
    }

    pthread_mutex_lock(&hash->mutex);
    memcpy(stats, &hash->stats, sizeof(hash_stats_t));
    pthread_mutex_unlock(&hash->mutex);

    return DPI_SUCCESS;
}

uint32_t dpi_hash_count(dpi_hash_t *hash)
{
    return hash != NULL ? hash->entry_count : 0;
}

bool dpi_hash_is_empty(dpi_hash_t *hash)
{
    return hash != NULL ? hash->entry_count == 0 : true;
}

bool dpi_hash_is_full(dpi_hash_t *hash)
{
    return hash != NULL ? hash->entry_count >= hash->max_entries : false;
}

uint32_t dpi_hash_data(const void *data, size_t len, uint32_t init)
{
    return murmur3_hash(data, len, init);
}