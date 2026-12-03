/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpi_flow_shard.c - Sharded Flow Table Implementation
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <rte_hash.h>
#include <rte_malloc.h>
#include <rte_memory.h>
#include <rte_log.h>

#include "dpi_flow_shard.h"
#include "dpi_engine.h"
#include "common/log.h"
#include "metadata/metadata_handler.h"

/* ============================================================================
 * Custom Hash Function for rte_hash
 * ============================================================================ */

/**
 * @brief Custom hash function wrapper for rte_hash
 *
 * Note: We use RSS hash from mbuf directly in lookup_with_hash,
 * so this function is mainly for initial creation when RSS is not available.
 */
static uint32_t flow_key_hash_func(const void *key, uint32_t key_len,
                                   uint32_t init_val)
{
    const struct flow_key *flow_key = (const struct flow_key *)key;

    /* Use existing optimized hash function */
    if (flow_key->src_ip.family == DPI_IP_FAMILY_IPV4) {
        uint32_t hash = flow_key->src_ip.v4;
        hash ^= flow_key->dst_ip.v4;
        hash ^= ((uint32_t)flow_key->src_port << 16) | flow_key->dst_port;
        hash ^= ((uint32_t)flow_key->protocol << 24) | flow_key->vlan_id;

        hash ^= hash >> 16;
        hash *= 0x85ebca6b;
        hash ^= hash >> 13;
        hash *= 0xc2b2ae35;
        hash ^= hash >> 16;

        return hash;
    } else {
        /* IPv6: simplified hash (full SipHash is expensive).
         *
         * struct dpi_ip_addr is packed, so v6[] is only byte-aligned and
         * casting it to uint32_t* would be an unaligned load
         * (-Waddress-of-packed-member, UB on strict-alignment targets).
         * memcpy into aligned words keeps the same value. */
        uint32_t hash = init_val;
        uint32_t src[4];
        uint32_t dst[4];

        memcpy(src, flow_key->src_ip.v6, sizeof(src));
        memcpy(dst, flow_key->dst_ip.v6, sizeof(dst));

        hash ^= src[0] ^ src[1] ^ src[2] ^ src[3];
        hash ^= dst[0] ^ dst[1] ^ dst[2] ^ dst[3];
        hash ^= ((uint32_t)flow_key->src_port << 16) | flow_key->dst_port;
        hash ^= ((uint32_t)flow_key->protocol << 8) | (flow_key->vlan_id & 0xFF);

        return hash;
    }
}

/* ============================================================================
 * Shard Creation and Destruction
 * ============================================================================ */

struct flow_table_shard *flow_shard_create(
    uint32_t max_entries,
    uint32_t hash_size,
    uint8_t shard_id,
    int socket_id,
    void *dpi_ctx)
{
    struct flow_table_shard *shard;
    struct rte_hash_parameters hash_params;
    char hash_name[64];
    uint32_t i;

    shard = rte_zmalloc_socket("flow_shard",
                               sizeof(struct flow_table_shard),
                               RTE_CACHE_LINE_SIZE,
                               socket_id);
    if (shard == NULL) {
        LOG_ERROR("Failed to allocate shard %u", shard_id);
        return NULL;
    }

    /* Initialize hash table parameters */
    memset(&hash_params, 0, sizeof(hash_params));
    snprintf(hash_name, sizeof(hash_name), "flow_hash_%u", shard_id);
    hash_params.name = hash_name;
    hash_params.entries = hash_size;
    hash_params.key_len = sizeof(struct flow_key);
    hash_params.hash_func = flow_key_hash_func;
    hash_params.hash_func_init_val = 0;
    hash_params.socket_id = socket_id;
    hash_params.extra_flag = RTE_HASH_EXTRA_FLAGS_EXT_TABLE;

    /* Create hash table */
    shard->hash = rte_hash_create(&hash_params);
    if (shard->hash == NULL) {
        LOG_ERROR("Failed to create hash table for shard %u", shard_id);
        rte_free(shard);
        return NULL;
    }

    /* Allocate flow entry array */
    shard->entries = rte_zmalloc_socket("flow_entries",
                                        max_entries * sizeof(struct dpi_flow_entry),
                                        RTE_CACHE_LINE_SIZE,
                                        socket_id);
    if (shard->entries == NULL) {
        LOG_ERROR("Failed to allocate entry array for shard %u", shard_id);
        rte_hash_free(shard->hash);
        rte_free(shard);
        return NULL;
    }

    /* Allocate nDPI flow pool */
    shard->ndpi_pool = rte_zmalloc_socket("ndpi_pool",
                                          max_entries * sizeof(struct ndpi_flow_struct *),
                                          RTE_CACHE_LINE_SIZE,
                                          socket_id);
    if (shard->ndpi_pool == NULL) {
        LOG_ERROR("Failed to allocate nDPI pool for shard %u", shard_id);
        rte_free(shard->entries);
        rte_hash_free(shard->hash);
        rte_free(shard);
        return NULL;
    }

    /* Pre-allocate nDPI flows */
    for (i = 0; i < max_entries; i++) {
        shard->ndpi_pool[i] = dpi_flow_alloc((dpi_engine_ctx_t *)dpi_ctx);
        if (shard->ndpi_pool[i] == NULL) {
            LOG_WARN("Failed to pre-allocate nDPI flow %u for shard %u", i, shard_id);
            break;
        }
    }

    /* Allocate free list (stack-based) */
    shard->free_list = rte_zmalloc_socket("free_list",
                                          max_entries * sizeof(int32_t),
                                          RTE_CACHE_LINE_SIZE,
                                          socket_id);
    if (shard->free_list == NULL) {
        LOG_ERROR("Failed to allocate free list for shard %u", shard_id);
        rte_free(shard->ndpi_pool);
        rte_free(shard->entries);
        rte_hash_free(shard->hash);
        rte_free(shard);
        return NULL;
    }

    /* Initialize free list - all positions are free initially */
    for (i = 0; i < max_entries; i++) {
        shard->free_list[i] = max_entries - 1 - i;  /* Top-down stack */
    }
    shard->free_count = max_entries;

    /* Initialize shard fields */
    shard->max_entries = max_entries;
    shard->entry_count = 0;
    shard->ndpi_pool_used = 0;
    shard->shard_id = shard_id;
    shard->dpi_ctx = dpi_ctx;
    shard->next_flow_id = 1;

    /* Default timeouts */
    shard->timeout_tcp = 3600;
    shard->timeout_udp = 120;
    shard->timeout_icmp = 60;

    /* Initialize statistics */
    memset(&shard->stats, 0, sizeof(shard->stats));

    LOG_DEBUG("Created shard %u: hash_size=%u, max_entries=%u",
              shard_id, hash_size, max_entries);

    return shard;
}

void flow_shard_destroy(struct flow_table_shard *shard)
{
    uint32_t i;

    if (shard == NULL) {
        return;
    }

    /* Free nDPI flows */
    for (i = 0; i < shard->max_entries; i++) {
        if (shard->ndpi_pool[i] != NULL) {
            dpi_flow_free((dpi_engine_ctx_t *)shard->dpi_ctx, shard->ndpi_pool[i]);
        }
    }

    /* Free metadata states for active entries */
    for (i = 0; i < shard->entry_count; i++) {
        struct dpi_flow_entry *entry = &shard->entries[i];
        if (entry->meta_state != NULL) {
            metadata_state_free(entry->meta_state);
        }
    }

    rte_free(shard->free_list);
    rte_free(shard->ndpi_pool);
    rte_free(shard->entries);
    rte_hash_free(shard->hash);
    rte_free(shard);
}

void flow_shard_clear(struct flow_table_shard *shard)
{
    uint32_t i;

    if (shard == NULL) {
        return;
    }

    /* Reset nDPI flows */
    for (i = 0; i < shard->ndpi_pool_used; i++) {
        if (shard->ndpi_pool[i] != NULL) {
            dpi_flow_reset(shard->ndpi_pool[i]);
        }
    }

    /* Free metadata states */
    for (i = 0; i < shard->entry_count; i++) {
        struct dpi_flow_entry *entry = &shard->entries[i];
        if (entry->meta_state != NULL) {
            metadata_state_free(entry->meta_state);
            entry->meta_state = NULL;
        }
        entry->meta_handler = NULL;
    }

    /* Clear hash table */
    rte_hash_reset(shard->hash);

    /* Reset free list */
    for (i = 0; i < shard->max_entries; i++) {
        shard->free_list[i] = shard->max_entries - 1 - i;
    }
    shard->free_count = shard->max_entries;

    shard->entry_count = 0;
    shard->ndpi_pool_used = 0;

    /* Reset statistics */
    memset(&shard->stats, 0, sizeof(shard->stats));
}

/* ============================================================================
 * Flow Entry Operations
 * ============================================================================ */

static struct dpi_flow_entry *alloc_flow_entry(struct flow_table_shard *shard,
                                                int32_t *position)
{
    if (shard->free_count == 0) {
        return NULL;
    }

    *position = shard->free_list[--shard->free_count];
    return &shard->entries[*position];
}

static void free_flow_entry(struct flow_table_shard *shard, int32_t position)
{
    struct dpi_flow_entry *entry = &shard->entries[position];

    /* Reset entry */
    memset(entry, 0, sizeof(*entry));
    entry->hash_position = -1;

    /* Add position back to free list */
    shard->free_list[shard->free_count++] = position;
}

static uint32_t get_flow_timeout(struct flow_table_shard *shard, uint8_t protocol)
{
    switch (protocol) {
    case IPPROTO_TCP:
        return shard->timeout_tcp;
    case IPPROTO_UDP:
        return shard->timeout_udp;
    case IPPROTO_ICMP:
        return shard->timeout_icmp;
    default:
        return shard->timeout_tcp;
    }
}

struct dpi_flow_entry *flow_shard_find_or_create(
    struct flow_table_shard *shard,
    const struct flow_key *key,
    uint32_t rss_hash,
    bool create,
    bool *is_new)
{
    int32_t position;
    struct dpi_flow_entry *entry;
    int ret;

    if (shard == NULL || key == NULL) {
        return NULL;
    }

    if (is_new != NULL) {
        *is_new = false;
    }

    /* Lookup with pre-computed RSS hash */
    position = rte_hash_lookup_with_hash(shard->hash, key, rss_hash);

    if (position >= 0) {
        /* Found - get data pointer */
        void *data = NULL;
        ret = rte_hash_lookup_with_hash_data(shard->hash, key, rss_hash, &data);
        if (ret >= 0 && data != NULL) {
            shard->stats.lookup_hits++;
            entry = (struct dpi_flow_entry *)data;
            entry->last_seen = time(NULL);
            return entry;
        }
    }

    shard->stats.lookup_misses++;

    if (!create) {
        return NULL;
    }

    /* Check capacity */
    if (shard->entry_count >= shard->max_entries) {
        LOG_WARN("Shard %u flow table full", shard->shard_id);
        return NULL;
    }

    /* Allocate entry */
    entry = alloc_flow_entry(shard, &position);
    if (entry == NULL) {
        return NULL;
    }

    /* Initialize entry */
    memcpy(&entry->key, key, sizeof(struct flow_key));
    entry->state = FLOW_STATE_NEW;
    entry->create_time = time(NULL);
    entry->last_seen = entry->create_time;
    entry->timeout_at = entry->create_time + get_flow_timeout(shard, key->protocol);
    entry->flow_id = flow_id_make(shard->shard_id, shard->next_flow_id++);
    entry->hash_position = position;
    entry->meta_state = NULL;
    entry->meta_handler = NULL;
    entry->meta_complete = 0;

    /* Assign nDPI flow (only when the shard has a DPI context; tables
     * created without one track flows and timeouts but cannot detect) */
    if (shard->dpi_ctx != NULL) {
        if (shard->ndpi_pool_used < shard->max_entries) {
            entry->ndpi_flow = shard->ndpi_pool[shard->ndpi_pool_used++];
        } else {
            entry->ndpi_flow = dpi_flow_alloc((dpi_engine_ctx_t *)shard->dpi_ctx);
        }

        if (entry->ndpi_flow == NULL) {
            free_flow_entry(shard, position);
            return NULL;
        }
    } else {
        entry->ndpi_flow = NULL;
    }

    /* Metadata state is allocated when a handler is attached after
     * detection (flow_entry_attach_metadata); the previous pre-allocation
     * passed NULL and never produced a state object. */

    /* Add to hash table with entry pointer as data */
    ret = rte_hash_add_key_with_hash_data(shard->hash, key, rss_hash, entry);
    if (ret < 0) {
        LOG_ERROR("Failed to add flow to hash table: %d", ret);
        if (entry->meta_state != NULL) {
            metadata_state_free(entry->meta_state);
        }
        free_flow_entry(shard, position);
        return NULL;
    }

    shard->entry_count++;
    shard->stats.flows_created++;

    if (is_new != NULL) {
        *is_new = true;
    }

    return entry;
}

struct dpi_flow_entry *flow_shard_find(
    struct flow_table_shard *shard,
    const struct flow_key *key,
    uint32_t rss_hash)
{
    return flow_shard_find_or_create(shard, key, rss_hash, false, NULL);
}

int flow_shard_delete(
    struct flow_table_shard *shard,
    const struct flow_key *key,
    uint32_t rss_hash)
{
    int32_t position;
    struct dpi_flow_entry *entry;
    void *data = NULL;
    int ret;

    if (shard == NULL || key == NULL) {
        return -DPI_EINVAL;
    }

    /* Lookup with data */
    ret = rte_hash_lookup_with_hash_data(shard->hash, key, rss_hash, &data);
    if (ret < 0 || data == NULL) {
        return -DPI_ENOENT;
    }

    entry = (struct dpi_flow_entry *)data;
    position = entry->hash_position;

    /* Free metadata state */
    if (entry->meta_state != NULL) {
        metadata_state_free(entry->meta_state);
        entry->meta_state = NULL;
    }
    entry->meta_handler = NULL;

    /* Reset nDPI flow for reuse */
    if (entry->ndpi_flow != NULL) {
        dpi_flow_reset(entry->ndpi_flow);
    }

    /* Delete from hash table */
    ret = rte_hash_del_key_with_hash(shard->hash, key, rss_hash);
    if (ret < 0) {
        LOG_WARN("Failed to delete from hash table: %d", ret);
    }

    /* Free entry slot */
    free_flow_entry(shard, position);

    shard->entry_count--;
    shard->stats.flows_destroyed++;

    return DPI_SUCCESS;
}

/* ============================================================================
 * Timeout Management
 * ============================================================================ */

uint32_t flow_shard_check_timeouts(struct flow_table_shard *shard, time_t now,
                                    flow_shard_timeout_cb_t cb, void *user_data)
{
    uint32_t i;
    struct dpi_flow_entry *entry;
    uint32_t count = 0;
    int ret;

    if (shard == NULL) {
        return 0;
    }

    /* Iterate through active entries */
    for (i = 0; i < shard->max_entries && count < shard->entry_count; i++) {
        entry = &shard->entries[i];

        if (entry->hash_position < 0) {
            continue;  /* Free slot */
        }

        if (entry->timeout_at <= now) {
            /* Notify the caller while the entry is still intact so it
             * can e.g. abort transfers and notify the restore process */
            if (cb != NULL) {
                cb(entry, user_data);
            }

            /* Free metadata state */
            if (entry->meta_state != NULL) {
                metadata_state_free(entry->meta_state);
                entry->meta_state = NULL;
            }

            /* Reset nDPI flow */
            if (entry->ndpi_flow != NULL) {
                dpi_flow_reset(entry->ndpi_flow);
            }

            /* Delete from hash table */
            ret = rte_hash_del_key_with_hash(shard->hash, &entry->key,
                                          flow_key_hash_func(&entry->key,
                                                             sizeof(struct flow_key), 0));
            if (ret >= 0) {
                /* Free entry slot */
                free_flow_entry(shard, entry->hash_position);
                shard->entry_count--;
                shard->stats.flows_destroyed++;
                shard->stats.flows_timed_out++;
                count++;
            }
        }
    }

    return count;
}

/* ============================================================================
 * Statistics
 * ============================================================================ */

void flow_shard_get_stats(const struct flow_table_shard *shard,
                          struct shard_stats *stats)
{
    if (shard == NULL || stats == NULL) {
        return;
    }

    memcpy(stats, &shard->stats, sizeof(*stats));
}