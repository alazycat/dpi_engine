/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpi_flow.c - Flow Management Implementation
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_tcp.h>
#include <rte_udp.h>
#include <rte_malloc.h>

#include "dpi_flow.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * Flow Table Structure
 * ============================================================================ */

struct flow_table {
    struct dpi_flow_entry **buckets; /**< Hash buckets */
    uint32_t bucket_count;            /**< Number of buckets */
    uint32_t entry_count;             /**< Current entry count */
    uint32_t max_entries;             /**< Maximum entries */

    /* Memory pools */
    struct dpi_flow_entry *entry_pool; /**< Pre-allocated entries */
    uint32_t entry_pool_used;          /**< Pool usage */
    struct ndpi_flow_struct **ndpi_pool; /**< nDPI flow pool */
    uint32_t ndpi_pool_used;           /**< nDPI pool usage */

    /* DPI context */
    dpi_engine_ctx_t *dpi_ctx;

    /* Timeout settings */
    uint32_t timeout_tcp;
    uint32_t timeout_udp;
    uint32_t timeout_icmp;

    /* Statistics */
    flow_table_stats_t stats;

    /* Flow ID counter */
    uint64_t next_flow_id;
};

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

/**
 * @brief Get bucket index from hash
 */
static uint32_t get_bucket_index(struct flow_table *table, uint32_t hash)
{
    return hash & (table->bucket_count - 1);
}

/**
 * @brief Allocate flow entry
 */
static struct dpi_flow_entry *alloc_flow_entry(struct flow_table *table)
{
    struct dpi_flow_entry *entry;

    if (table->entry_pool_used >= table->max_entries) {
        return NULL;
    }

    entry = &table->entry_pool[table->entry_pool_used++];

    /* Allocate nDPI flow */
    if (table->ndpi_pool_used < table->max_entries) {
        entry->ndpi_flow = table->ndpi_pool[table->ndpi_pool_used++];
    } else {
        entry->ndpi_flow = dpi_flow_alloc(table->dpi_ctx);
    }

    if (entry->ndpi_flow == NULL) {
        table->entry_pool_used--;
        return NULL;
    }

    return entry;
}

/**
 * @brief Get timeout for protocol
 */
static uint32_t get_flow_timeout(struct flow_table *table, uint8_t protocol)
{
    switch (protocol) {
    case IPPROTO_TCP:
        return table->timeout_tcp;
    case IPPROTO_UDP:
        return table->timeout_udp;
    case IPPROTO_ICMP:
        return table->timeout_icmp;
    default:
        return table->timeout_tcp;
    }
}

/* ============================================================================
 * Public Functions
 * ============================================================================ */

flow_table_t *flow_table_create(const flow_table_config_t *config,
                                 dpi_engine_ctx_t *dpi_ctx)
{
    struct flow_table *table;
    uint32_t i;
    uint32_t bucket_count;

    if (config == NULL || dpi_ctx == NULL) {
        return NULL;
    }

    table = rte_zmalloc("flow_table", sizeof(struct flow_table),
                        RTE_CACHE_LINE_SIZE);
    if (table == NULL) {
        LOG_ERROR("Failed to allocate flow table");
        return NULL;
    }

    /* Bucket count must be power of 2 */
    bucket_count = 1;
    while (bucket_count < config->hash_size) {
        bucket_count <<= 1;
    }

    /* Allocate buckets */
    table->buckets = rte_zmalloc("flow_buckets",
                                  bucket_count * sizeof(struct dpi_flow_entry *),
                                  RTE_CACHE_LINE_SIZE);
    if (table->buckets == NULL) {
        LOG_ERROR("Failed to allocate flow buckets");
        rte_free(table);
        return NULL;
    }

    /* Allocate entry pool */
    table->entry_pool = rte_zmalloc("flow_entries",
                                     config->max_flows * sizeof(struct dpi_flow_entry),
                                     RTE_CACHE_LINE_SIZE);
    if (table->entry_pool == NULL) {
        LOG_ERROR("Failed to allocate flow entry pool");
        rte_free(table->buckets);
        rte_free(table);
        return NULL;
    }

    /* Pre-allocate nDPI flows */
    table->ndpi_pool = rte_zmalloc("ndpi_flows",
                                    config->max_flows * sizeof(struct ndpi_flow_struct *),
                                    RTE_CACHE_LINE_SIZE);
    if (table->ndpi_pool == NULL) {
        LOG_ERROR("Failed to allocate nDPI flow pool");
        rte_free(table->entry_pool);
        rte_free(table->buckets);
        rte_free(table);
        return NULL;
    }

    for (i = 0; i < config->max_flows; i++) {
        table->ndpi_pool[i] = dpi_flow_alloc(dpi_ctx);
        if (table->ndpi_pool[i] == NULL) {
            LOG_WARN("Failed to pre-allocate nDPI flow %u", i);
            break;
        }
    }

    table->bucket_count = bucket_count;
    table->max_entries = config->max_flows;
    table->entry_count = 0;
    table->entry_pool_used = 0;
    table->ndpi_pool_used = 0;
    table->dpi_ctx = dpi_ctx;
    table->timeout_tcp = config->timeout_tcp ? config->timeout_tcp : 3600;
    table->timeout_udp = config->timeout_udp ? config->timeout_udp : 120;
    table->timeout_icmp = config->timeout_icmp ? config->timeout_icmp : 60;
    table->next_flow_id = 1;

    memset(&table->stats, 0, sizeof(flow_table_stats_t));
    table->stats.max_flows = config->max_flows;

    LOG_INFO("Flow table created: buckets=%u, max_flows=%u",
             bucket_count, config->max_flows);

    return table;
}

void flow_table_destroy(flow_table_t *table)
{
    uint32_t i;

    if (table == NULL) {
        return;
    }

    /* Free nDPI flows */
    for (i = 0; i < table->max_entries; i++) {
        if (table->ndpi_pool[i] != NULL) {
            dpi_flow_free(table->dpi_ctx, table->ndpi_pool[i]);
        }
    }

    rte_free(table->ndpi_pool);
    rte_free(table->entry_pool);
    rte_free(table->buckets);
    rte_free(table);
}

void flow_table_clear(flow_table_t *table)
{
    uint32_t i;

    if (table == NULL) {
        return;
    }

    /* Reset all buckets */
    memset(table->buckets, 0, table->bucket_count * sizeof(struct dpi_flow_entry *));

    /* Reset nDPI flows */
    for (i = 0; i < table->ndpi_pool_used; i++) {
        if (table->ndpi_pool[i] != NULL) {
            dpi_flow_reset(table->ndpi_pool[i]);
        }
    }

    table->entry_count = 0;
    table->entry_pool_used = 0;
    table->ndpi_pool_used = 0;

    table->stats.active_flows = 0;
}

struct dpi_flow_entry *flow_table_find_or_create(flow_table_t *table,
                                                   const struct flow_key *key,
                                                   bool create, bool *is_new)
{
    uint32_t hash;
    uint32_t bucket_idx;
    struct dpi_flow_entry *entry;

    if (table == NULL || key == NULL) {
        return NULL;
    }

    if (is_new != NULL) {
        *is_new = false;
    }

    hash = flow_key_hash(key);
    bucket_idx = get_bucket_index(table, hash);

    /* Search for existing entry */
    for (entry = table->buckets[bucket_idx]; entry != NULL;
         entry = entry->next) {
        if (memcmp(&entry->key, key, sizeof(struct flow_key)) == 0) {
            table->stats.lookup_hits++;
            entry->last_seen = time(NULL);
            return entry;
        }
    }

    table->stats.lookup_misses++;

    if (!create) {
        return NULL;
    }

    /* Check capacity */
    if (table->entry_count >= table->max_entries) {
        LOG_WARN("Flow table full");
        return NULL;
    }

    /* Create new entry */
    entry = alloc_flow_entry(table);
    if (entry == NULL) {
        return NULL;
    }

    /* Initialize entry */
    memcpy(&entry->key, key, sizeof(struct flow_key));
    entry->state = FLOW_STATE_NEW;
    entry->create_time = time(NULL);
    entry->last_seen = entry->create_time;
    entry->timeout_at = entry->create_time + get_flow_timeout(table, key->protocol);
    entry->flow_id = table->next_flow_id++;

    /* Add to hash chain */
    entry->next = table->buckets[bucket_idx];
    table->buckets[bucket_idx] = entry;

    table->entry_count++;
    table->stats.active_flows++;
    table->stats.flows_created++;

    if (is_new != NULL) {
        *is_new = true;
    }

    return entry;
}

struct dpi_flow_entry *flow_table_find(flow_table_t *table,
                                        const struct flow_key *key)
{
    return flow_table_find_or_create(table, key, false, NULL);
}

int flow_table_delete(flow_table_t *table, const struct flow_key *key)
{
    uint32_t hash;
    uint32_t bucket_idx;
    struct dpi_flow_entry *entry;
    struct dpi_flow_entry *prev;

    if (table == NULL || key == NULL) {
        return -DPI_EINVAL;
    }

    hash = flow_key_hash(key);
    bucket_idx = get_bucket_index(table, hash);

    prev = NULL;
    for (entry = table->buckets[bucket_idx]; entry != NULL;
         entry = entry->next) {
        if (memcmp(&entry->key, key, sizeof(struct flow_key)) == 0) {
            if (prev == NULL) {
                table->buckets[bucket_idx] = entry->next;
            } else {
                prev->next = entry->next;
            }

            /* Reset nDPI flow for reuse */
            if (entry->ndpi_flow != NULL) {
                dpi_flow_reset(entry->ndpi_flow);
            }

            table->entry_count--;
            table->stats.active_flows--;
            table->stats.flows_destroyed++;

            return DPI_SUCCESS;
        }
        prev = entry;
    }

    return -DPI_ENOENT;
}

int flow_table_process_packet(flow_table_t *table, struct rte_mbuf *mbuf,
                               struct dpi_flow_entry **flow)
{
    struct flow_key key;
    struct dpi_flow_entry *entry;
    dpi_proto_result_t result;
    bool is_new;
    int ret;

    if (table == NULL || mbuf == NULL || flow == NULL) {
        return -DPI_EINVAL;
    }

    /* Extract flow key */
    ret = flow_key_from_packet(mbuf, &key);
    if (ret != DPI_SUCCESS) {
        return ret;
    }

    /* Find or create flow */
    entry = flow_table_find_or_create(table, &key, true, &is_new);
    if (entry == NULL) {
        return -DPI_ENOMEM;
    }

    /* For new flows, save initial packet source for direction detection */
    if (is_new) {
        memcpy(&entry->init_src_ip, &key.src_ip, sizeof(struct dpi_ip_addr));
        entry->init_src_port = key.src_port;
    }

    /* Process with DPI engine */
    if (!entry->protocol_detected) {
        ret = dpi_process_packet(table->dpi_ctx, entry->ndpi_flow, mbuf, &result);
        if (ret == DPI_SUCCESS && result.detected) {
            entry->protocol_id = result.protocol_id;
            entry->protocol_detected = 1;
            entry->detection_confidence = result.confidence;
        }
    }

    /* Determine direction based on comparing with initial packet */
    bool is_from_initiator = (dpi_ip_addr_cmp(&key.src_ip, &entry->init_src_ip) == 0) &&
                              (key.src_port == entry->init_src_port);

    /* Update statistics - in = from client/initiator, out = from server/responder */
    if (is_from_initiator) {
        entry->packets_in++;
        entry->bytes_in += mbuf->pkt_len;
    } else {
        entry->packets_out++;
        entry->bytes_out += mbuf->pkt_len;
    }
    entry->last_seen = time(NULL);

    *flow = entry;

    return DPI_SUCCESS;
}

uint32_t flow_table_check_timeouts(flow_table_t *table, time_t now)
{
    uint32_t bucket_idx;
    struct dpi_flow_entry *entry;
    struct dpi_flow_entry *prev;
    struct dpi_flow_entry *next;
    uint32_t count = 0;

    if (table == NULL) {
        return 0;
    }

    for (bucket_idx = 0; bucket_idx < table->bucket_count; bucket_idx++) {
        prev = NULL;
        entry = table->buckets[bucket_idx];

        while (entry != NULL) {
            next = entry->next;

            if (entry->timeout_at <= now) {
                /* Remove timed out flow */
                if (prev == NULL) {
                    table->buckets[bucket_idx] = next;
                } else {
                    prev->next = next;
                }

                /* Reset nDPI flow for reuse */
                if (entry->ndpi_flow != NULL) {
                    dpi_flow_reset(entry->ndpi_flow);
                }

                table->entry_count--;
                table->stats.active_flows--;
                table->stats.flows_destroyed++;
                table->stats.flows_timed_out++;

                count++;
            } else {
                prev = entry;
            }

            entry = next;
        }
    }

    return count;
}

void flow_set_timeout(struct dpi_flow_entry *flow, uint32_t timeout_seconds)
{
    if (flow != NULL) {
        flow->timeout_at = time(NULL) + timeout_seconds;
    }
}

bool flow_is_expired(const struct dpi_flow_entry *flow, time_t now)
{
    if (flow == NULL) {
        return true;
    }

    return flow->timeout_at <= now;
}

int flow_table_get_stats(flow_table_t *table, flow_table_stats_t *stats)
{
    if (table == NULL || stats == NULL) {
        return -DPI_EINVAL;
    }

    memcpy(stats, &table->stats, sizeof(flow_table_stats_t));
    return DPI_SUCCESS;
}

uint32_t flow_table_count(flow_table_t *table)
{
    return table != NULL ? table->entry_count : 0;
}

uint32_t flow_table_foreach(flow_table_t *table,
                             flow_iterator_cb callback, void *arg)
{
    uint32_t bucket_idx;
    struct dpi_flow_entry *entry;
    uint32_t count = 0;

    if (table == NULL || callback == NULL) {
        return 0;
    }

    for (bucket_idx = 0; bucket_idx < table->bucket_count; bucket_idx++) {
        for (entry = table->buckets[bucket_idx]; entry != NULL;
             entry = entry->next) {
            callback(entry, arg);
            count++;
        }
    }

    return count;
}

/* ============================================================================
 * Flow Key Utilities
 * ============================================================================ */

int flow_key_from_packet(struct rte_mbuf *mbuf, struct flow_key *key)
{
    struct rte_ether_hdr *eth_hdr;
    struct rte_ipv4_hdr *ip_hdr;
    uint16_t ether_type;

    if (mbuf == NULL || key == NULL) {
        return -DPI_EINVAL;
    }

    memset(key, 0, sizeof(struct flow_key));

    /* Parse Ethernet header */
    eth_hdr = rte_pktmbuf_mtod(mbuf, struct rte_ether_hdr *);
    if (mbuf->data_len < sizeof(struct rte_ether_hdr)) {
        return -DPI_EINVAL;
    }

    ether_type = rte_be_to_cpu_16(eth_hdr->ether_type);

    /* Check for VLAN */
    if (ether_type == DPI_ETHERTYPE_VLAN) {
        const struct rte_vlan_hdr *vlan;
        vlan = (const struct rte_vlan_hdr *)(eth_hdr + 1);
        key->vlan_id = rte_be_to_cpu_16(vlan->vlan_tci) & 0xFFF;
        ether_type = rte_be_to_cpu_16(vlan->eth_proto);
        ip_hdr = (struct rte_ipv4_hdr *)((const uint8_t *)vlan + sizeof(struct rte_vlan_hdr));
    } else if (ether_type == DPI_ETHERTYPE_IPV4) {
        ip_hdr = (struct rte_ipv4_hdr *)(eth_hdr + 1);
    } else {
        /* Unsupported protocol */
        return -DPI_ENOTSUP;
    }

    /* Parse IP header */
    if (mbuf->data_len < ((uint8_t *)ip_hdr - (uint8_t *)eth_hdr) + sizeof(struct rte_ipv4_hdr)) {
        return -DPI_EINVAL;
    }

    dpi_ip_addr_set_v4(&key->src_ip, ip_hdr->src_addr);
    dpi_ip_addr_set_v4(&key->dst_ip, ip_hdr->dst_addr);
    key->protocol = ip_hdr->next_proto_id;

    /* Parse transport header */
    const uint8_t *l4_hdr = (const uint8_t *)ip_hdr + ((ip_hdr->version_ihl & 0x0F) * 4);

    switch (key->protocol) {
    case IPPROTO_TCP: {
        const struct rte_tcp_hdr *tcp = (const struct rte_tcp_hdr *)l4_hdr;
        key->src_port = tcp->src_port;
        key->dst_port = tcp->dst_port;
        break;
    }
    case IPPROTO_UDP: {
        const struct rte_udp_hdr *udp = (const struct rte_udp_hdr *)l4_hdr;
        key->src_port = udp->src_port;
        key->dst_port = udp->dst_port;
        break;
    }
    default:
        key->src_port = 0;
        key->dst_port = 0;
        break;
    }

    return DPI_SUCCESS;
}

char *flow_key_to_string(const struct flow_key *key, char *buf, size_t size)
{
    char src_ip[INET6_ADDRSTRLEN], dst_ip[INET6_ADDRSTRLEN];

    if (key == NULL || buf == NULL || size == 0) {
        return NULL;
    }

    dpi_ip_addr_str(&key->src_ip, src_ip, sizeof(src_ip));
    dpi_ip_addr_str(&key->dst_ip, dst_ip, sizeof(dst_ip));

    snprintf(buf, size, "%s:%u -> %s:%u (proto=%u, vlan=%u)",
             src_ip, rte_be_to_cpu_16(key->src_port),
             dst_ip, rte_be_to_cpu_16(key->dst_port),
             key->protocol, key->vlan_id);

    return buf;
}

uint32_t flow_key_hash(const struct flow_key *key)
{
    return dpi_flow_key_hash(key);
}