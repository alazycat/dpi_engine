/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpdk_reasm.c - IP Fragment Reassembly Implementation
 *
 * One table per worker/shard, owned exclusively by its worker core
 * (same pattern as the sharded flow table): no locks on the data path.
 * Tasks are keyed by (src, dst, IP id, protocol) - independent of the
 * 5-tuple flow table, since non-first fragments carry no ports.
 */

#include <stdio.h>
#include <string.h>
#include <time.h>

#include <rte_hash.h>
#include <rte_malloc.h>
#include <rte_common.h>

#include "dpdk_reasm.h"
#include "common/log.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

/* Cached L3 header copy per task (IPv4 max 60; IPv6 40 + extension chain;
 * oversized extension chains are rejected as malformed). */
#define DPDK_REASM_MAX_L3_HDR      128
/* Cuckoo-slack margin on top of max_pending for the hash table */
#define DPDK_REASM_HASH_MARGIN     32

/* ============================================================================
 * Internal Structures
 * ============================================================================ */

/* Normalized, memcmp-stable reassembly key: 40 bytes, zero-padded.
 * IPv4 addresses occupy the first 4 bytes of the 16-byte fields. */
struct dpdk_reasm_key {
    uint8_t  family;                /**< DPI_IP_FAMILY_IPV4 / IPV6 */
    uint8_t  protocol;              /**< L4 protocol (v6: fragment next-header) */
    uint16_t reserved;              /**< zero padding */
    uint32_t frag_id;               /**< IPv4 packet_id / IPv6 identification */
    uint8_t  src_ip[16];            /**< source address (network order) */
    uint8_t  dst_ip[16];            /**< destination address (network order) */
};

/* One stored fragment piece (offsets are relative to the IP payload) */
struct reasm_frag {
    uint16_t offset;
    uint16_t len;
    uint8_t *data;                  /**< rte_malloc'd copy of the bytes */
    struct reasm_frag *next;        /**< next fragment, ascending offset */
};

/* One in-progress datagram */
struct reasm_task {
    struct dpdk_reasm_key key;
    int32_t hash_pos;               /**< position in rte_hash for O(1) delete */
    int32_t slot;                   /**< index in the task array */
    bool in_use;

    /* Cached from the first fragment for final flow-key construction */
    uint16_t src_port;              /**< network order */
    uint16_t dst_port;              /**< network order */
    uint16_t vlan_id;
    uint16_t l3_len;                /**< IP header length incl. extensions */
    uint32_t total_len;             /**< claimed whole-datagram length */
    uint32_t total_payload;         /**< total_len - l3_len */

    /* Progress tracking */
    uint32_t received_bytes;        /**< untrimmed bytes (budget accounting) */
    uint32_t covered_bytes;         /**< contiguous coverage after trims */
    uint16_t frag_count;
    bool seen_last;                 /**< M=0 fragment observed */
    time_t last_update;

    uint8_t l3_hdr[DPDK_REASM_MAX_L3_HDR];
    struct reasm_frag *frags;       /**< ascending offset, first-arrival data */
};

struct dpdk_reasm_table {
    struct dpdk_reasm_config cfg;
    struct rte_hash *hash;
    struct reasm_task *tasks;       /**< array of max_pending tasks */
    int32_t *free_slots;            /**< stack of free task slots */
    uint32_t free_count;
    uint32_t task_count;
    uint32_t used_bytes;            /**< sum of task->received_bytes */
    int socket_id;
    struct dpdk_reasm_stats stats;
};

/* Scratch piece produced by overlap trimming */
struct frag_piece {
    uint16_t off;
    uint16_t len;
};

/* ============================================================================
 * Key Helpers
 * ============================================================================ */

static void reasm_key_fill(struct dpdk_reasm_key *key,
                           const struct dpi_pkt_info *info)
{
    memset(key, 0, sizeof(*key));
    key->family = info->l3_proto;
    key->protocol = info->ip_proto;
    key->frag_id = info->ip_id;
    if (info->l3_proto == 4) {
        memcpy(key->src_ip, &info->src_ip.v4, 4);
        memcpy(key->dst_ip, &info->dst_ip.v4, 4);
    } else {
        memcpy(key->src_ip, info->src_ip.v6, 16);
        memcpy(key->dst_ip, info->dst_ip.v6, 16);
    }
}

static void reasm_result_fill_addrs(const struct dpdk_reasm_key *key,
                                     struct dpi_ip_addr *src,
                                     struct dpi_ip_addr *dst)
{
    if (key->family == DPI_IP_FAMILY_IPV4) {
        uint32_t v4;

        memcpy(&v4, key->src_ip, 4);
        dpi_ip_addr_set_v4(src, v4);
        memcpy(&v4, key->dst_ip, 4);
        dpi_ip_addr_set_v4(dst, v4);
    } else {
        dpi_ip_addr_set_v6(src, key->src_ip);
        dpi_ip_addr_set_v6(dst, key->dst_ip);
    }
}

/* ============================================================================
 * Task Lifecycle
 * ============================================================================ */

static void task_free_frags(struct reasm_task *task)
{
    struct reasm_frag *f = task->frags;

    while (f != NULL) {
        struct reasm_frag *next = f->next;

        rte_free(f->data);
        rte_free(f);
        f = next;
    }
    task->frags = NULL;
}

/* Release a task: free fragments, remove the hash entry, return the slot.
 * Owner-core exclusive, no synchronization needed. */
static void task_destroy(struct dpdk_reasm_table *t, struct reasm_task *task,
                         bool count_timed_out)
{
    task_free_frags(task);

    rte_hash_del_key(t->hash, &task->key);

    t->used_bytes -= task->received_bytes;
    t->task_count--;
    task->in_use = false;
    t->free_slots[t->free_count++] = task->slot;

    if (count_timed_out) {
        t->stats.timed_out++;
    }
}

/* Recompute contiguous coverage from payload offset 0 */
static void task_recompute_covered(struct reasm_task *task)
{
    uint32_t cur = 0;
    const struct reasm_frag *f;

    for (f = task->frags; f != NULL; f = f->next) {
        if (f->offset > cur) {
            break;  /* gap */
        }
        if ((uint32_t)f->offset + f->len > cur) {
            cur = (uint32_t)f->offset + f->len;
        }
    }
    task->covered_bytes = cur;
}

/* Insert one empty piece into the offset-sorted list. The caller fills
 * node->data afterwards (data bytes are read from the mbuf directly).
 * Returns 0, or -1 when the allocation fails (the task keeps its previous
 * state; the caller aborts submitting the remaining pieces). */
static int task_insert_piece(struct dpdk_reasm_table *t,
                             struct reasm_task *task,
                             uint16_t off, uint16_t len)
{
    struct reasm_frag *node;
    struct reasm_frag **pp;

    node = rte_malloc_socket("reasm_frag", sizeof(*node), 0, t->socket_id);
    if (node == NULL) {
        return -1;
    }
    node->data = rte_malloc_socket("reasm_frag_data", len, 0, t->socket_id);
    if (node->data == NULL) {
        rte_free(node);
        return -1;
    }
    node->offset = off;
    node->len = len;

    pp = &task->frags;
    while (*pp != NULL && (*pp)->offset < off) {
        pp = &(*pp)->next;
    }
    node->next = *pp;
    *pp = node;
    task->frag_count++;

    return 0;
}

/* Trim [off, off+len) against already-stored fragments, keeping
 * first-arrival data (IPv4 policy). Outputs the surviving pieces (at most
 * frag_count + 1) and the number of overlap regions hit. */
static int task_trim_pieces(const struct reasm_task *task,
                            uint16_t off, uint16_t len,
                            struct frag_piece *pieces, int max_pieces,
                            uint32_t *overlap_hits)
{
    int n = 0;
    uint16_t start = off;
    uint16_t end = (uint16_t)(off + len);
    const struct reasm_frag *f;

    *overlap_hits = 0;

    for (f = task->frags; f != NULL && start < end; f = f->next) {
        uint16_t f_end = (uint16_t)(f->offset + f->len);

        if (f_end <= start) {
            continue;  /* existing fragment entirely before the newcomer */
        }
        if (f->offset >= end) {
            break;    /* existing fragment entirely after: sorted, done */
        }

        (*overlap_hits)++;

        if (f->offset > start && n < max_pieces) {
            pieces[n].off = start;
            pieces[n].len = (uint16_t)(f->offset - start);
            n++;
        }
        start = f_end;
    }

    if (start < end && n < max_pieces) {
        pieces[n].off = start;
        pieces[n].len = (uint16_t)(end - start);
        n++;
    }

    return n;
}

/* ============================================================================
 * Completion and Assembly
 * ============================================================================ */

static int task_assemble(const struct reasm_task *task, uint8_t *out_buf,
                         uint32_t out_cap, struct dpdk_reasm_result *out)
{
    uint32_t total = task->l3_len + task->total_payload;
    const struct reasm_frag *f;

    if (total > out_cap) {
        return -DPI_ENOMEM;
    }

    memcpy(out_buf, task->l3_hdr, task->l3_len);
    for (f = task->frags; f != NULL; f = f->next) {
        memcpy(out_buf + task->l3_len + f->offset, f->data, f->len);
    }

    reasm_result_fill_addrs(&task->key, &out->src_ip, &out->dst_ip);
    out->ip_proto = task->key.protocol;
    out->src_port = task->src_port;
    out->dst_port = task->dst_port;
    out->vlan_id = task->vlan_id;
    out->l3_len = task->l3_len;
    out->total_len = total;

    return DPDK_REASM_COMPLETED;
}

/* ============================================================================
 * Submission
 * ============================================================================ */

/* Common fragment submission for both families. IPv4 (discard_on_overlap
 * = false) trims the newcomer and keeps first-arrival data; IPv6 (true)
 * applies RFC 5722: any overlap discards the whole reassembly task. */
static int reasm_submit_common(struct dpdk_reasm_table *t,
                               const struct dpi_pkt_info *info,
                               const struct rte_mbuf *mbuf,
                               uint8_t *out_buf, uint32_t out_cap,
                               struct dpdk_reasm_result *out,
                               bool discard_on_overlap)
{
    struct dpdk_reasm_key key;
    struct reasm_task *task;
    uint32_t pkt_len, l3_pay_off, captured, claimed_payload, frag_len;
    uint16_t l2_off, off;
    time_t now = time(NULL);

    pkt_len = (uint32_t)rte_pktmbuf_pkt_len(mbuf);
    l2_off = (uint16_t)((const uint8_t *)info->l3_hdr -
                        (const uint8_t *)info->eth_hdr);
    l3_pay_off = (uint32_t)l2_off + info->l3_len;
    captured = (pkt_len > l3_pay_off) ? (pkt_len - l3_pay_off) : 0;
    claimed_payload = (info->l3_total_len > info->l3_len)
                          ? (uint32_t)(info->l3_total_len - info->l3_len) : 0;
    off = info->frag_offset;

    /* Clamp this fragment's payload to its claimed datagram span; offset
     * wrap (off + len > 65535) is structurally impossible after this. */
    frag_len = (off < claimed_payload)
                   ? RTE_MIN(captured, claimed_payload - off) : 0;

    reasm_key_fill(&key, info);
    task = NULL;

    {
        void *data = NULL;
        int32_t pos = rte_hash_lookup_data(t->hash, &key, &data);

        if (pos >= 0 && data != NULL) {
            task = (struct reasm_task *)data;
        }
    }

    if (task == NULL) {
        struct reasm_task *nt;
        int32_t pos;

        /* Only first fragments may open a reassembly task (flood defense) */
        if (!info->is_first_fragment) {
            t->stats.dropped_orphan++;
            return DPDK_REASM_REJECTED;
        }

        /* Malformed first fragment: nothing usable captured */
        if (captured == 0 || info->l3_len == 0 ||
            info->l3_len > DPDK_REASM_MAX_L3_HDR ||
            info->l3_len > info->l3_total_len) {
            t->stats.dropped_malformed++;
            return DPDK_REASM_REJECTED;
        }

        if (t->task_count >= t->cfg.max_pending) {
            t->stats.dropped_overflow++;
            return DPDK_REASM_REJECTED;
        }

        if (t->used_bytes + frag_len > t->cfg.byte_budget) {
            t->stats.dropped_overflow++;
            return DPDK_REASM_REJECTED;
        }

        pos = t->free_slots[--t->free_count];
        nt = &t->tasks[pos];
        memset(nt, 0, sizeof(*nt));
        nt->key = key;
        nt->slot = (int32_t)pos;
        nt->src_port = info->src_port;
        nt->dst_port = info->dst_port;
        nt->vlan_id = info->vlan_id;
        nt->l3_len = info->l3_len;
        nt->total_len = info->l3_total_len;
        nt->total_payload = claimed_payload;
        nt->last_update = now;
        nt->in_use = true;

        /* Cache the IP header for final datagram assembly */
        {
            const void *hdr = rte_pktmbuf_read(mbuf, l2_off, info->l3_len,
                                               nt->l3_hdr);
            if (hdr != nt->l3_hdr) {
                memcpy(nt->l3_hdr, hdr, info->l3_len);
            }
        }

        pos = rte_hash_add_key_data(t->hash, &nt->key, nt);
        if (pos < 0) {
            /* Hash full/collision slack exhausted: treat as overflow */
            t->free_slots[t->free_count++] = nt->slot;
            t->stats.dropped_overflow++;
            LOG_WARN("Reasm hash add failed (%d), task dropped", pos);
            return DPDK_REASM_REJECTED;
        }
        nt->hash_pos = pos;

        t->task_count++;
        t->stats.pending_created++;
        task = nt;
    } else {
        /* Budget check for fragments joining an existing task: the
         * fragment is dropped, the task keeps waiting (and eventually
         * times out if the attack persists). */
        if (t->used_bytes + frag_len > t->cfg.byte_budget) {
            t->stats.dropped_overflow++;
            return DPDK_REASM_REJECTED;
        }
    }

    /* From here the fragment commits against the budget (untrimmed bytes:
     * duplicates/overlaps burn budget honestly, capping reassembly abuse) */
    t->used_bytes += frag_len;
    task->received_bytes += frag_len;
    task->last_update = now;

    if (frag_len > 0) {
        struct frag_piece pieces[DPDK_REASM_MAX_FRAGMENTS_CAP + 1];
        uint32_t overlap_hits = 0;
        int npieces, i;

        npieces = task_trim_pieces(task, off, (uint16_t)frag_len, pieces,
                                   t->cfg.max_fragments + 1, &overlap_hits);

        if (discard_on_overlap && overlap_hits > 0) {
            /* RFC 5722: overlapping fragments poison the whole datagram;
             * task_destroy rolls back the bytes committed above. */
            t->stats.dropped_overlap++;
            task_destroy(t, task, false);
            return DPDK_REASM_REJECTED;
        }

        t->stats.dropped_overlap += overlap_hits;

        for (i = 0; i < npieces; i++) {
            uint32_t mbuf_off = l3_pay_off + (pieces[i].off - off);
            struct reasm_frag *f;
            const void *p;

            if (task_insert_piece(t, task, pieces[i].off, pieces[i].len) != 0) {
                /* Allocation failure: fragment dropped partially; the task
                 * keeps its prior state and will time out if the gap
                 * remains. */
                LOG_WARN("Reasm fragment alloc failed, piece dropped");
                break;
            }
            /* The new piece sits at pieces[i].off; fill its data copy */
            f = task->frags;
            while (f != NULL && f->offset != pieces[i].off) {
                f = f->next;
            }
            if (f == NULL) {
                break;
            }
            p = rte_pktmbuf_read(mbuf, mbuf_off, pieces[i].len, f->data);
            if (p != f->data) {
                memcpy(f->data, p, pieces[i].len);
            }
        }

        if (task->frag_count > t->cfg.max_fragments) {
            /* Fragment-count bomb: discard the whole task */
            t->stats.dropped_malformed++;
            task_destroy(t, task, false);
            return DPDK_REASM_REJECTED;
        }

        task_recompute_covered(task);
    }

    if (!info->frag_more) {
        task->seen_last = true;
    }

    if (task->seen_last &&
        task->covered_bytes >= task->total_payload) {
        int ret = task_assemble(task, out_buf, out_cap, out);

        t->stats.completed++;
        task_destroy(t, task, false);

        if (ret < 0) {
            /* Caller buffer too small: datagram already discarded */
            return ret;
        }
        return DPDK_REASM_COMPLETED;
    }

    return DPDK_REASM_PENDING;
}

int dpdk_reasm_submit(struct dpdk_reasm_table *table,
                      const struct dpi_pkt_info *info,
                      const struct rte_mbuf *mbuf,
                      uint8_t *out_buf, uint32_t out_cap,
                      struct dpdk_reasm_result *out)
{
    if (table == NULL || info == NULL || mbuf == NULL ||
        out_buf == NULL || out == NULL) {
        return -DPI_EINVAL;
    }

    if (!info->is_fragment) {
        return -DPI_EINVAL;  /* atomic packets go through the flow table */
    }

    table->stats.fragments_recv++;

    if (info->l3_proto == 4) {
        return reasm_submit_common(table, info, mbuf, out_buf, out_cap, out,
                                   false);
    }

    return reasm_submit_common(table, info, mbuf, out_buf, out_cap, out, true);
}

/* ============================================================================
 * Table Lifecycle
 * ============================================================================ */

struct dpdk_reasm_table *dpdk_reasm_create(const struct dpdk_reasm_config *config,
                                            int socket_id)
{
    struct dpdk_reasm_table *t;
    struct rte_hash_parameters hash_params;
    char hash_name[64];
    uint32_t i;

    if (config == NULL || config->max_pending == 0 ||
        config->byte_budget == 0 || config->max_fragments == 0 ||
        config->timeout_seconds == 0 ||
        config->max_fragments > DPDK_REASM_MAX_FRAGMENTS_CAP) {
        return NULL;
    }

    t = rte_zmalloc_socket("reasm_table", sizeof(*t), RTE_CACHE_LINE_SIZE,
                           socket_id);
    if (t == NULL) {
        LOG_ERROR("Failed to allocate reassembly table");
        return NULL;
    }

    t->cfg = *config;
    t->socket_id = socket_id;

    memset(&hash_params, 0, sizeof(hash_params));
    snprintf(hash_name, sizeof(hash_name), "reasm_hash_%p", (void *)t);
    hash_params.name = hash_name;
    hash_params.entries = config->max_pending + DPDK_REASM_HASH_MARGIN;
    hash_params.key_len = sizeof(struct dpdk_reasm_key);
    hash_params.socket_id = socket_id;

    t->hash = rte_hash_create(&hash_params);
    if (t->hash == NULL) {
        LOG_ERROR("Failed to create reassembly hash table");
        rte_free(t);
        return NULL;
    }

    t->tasks = rte_zmalloc_socket("reasm_tasks",
                                  config->max_pending * sizeof(struct reasm_task),
                                  RTE_CACHE_LINE_SIZE, socket_id);
    t->free_slots = rte_zmalloc_socket("reasm_free_slots",
                                       config->max_pending * sizeof(int32_t),
                                       RTE_CACHE_LINE_SIZE, socket_id);
    if (t->tasks == NULL || t->free_slots == NULL) {
        LOG_ERROR("Failed to allocate reassembly task storage");
        rte_free(t->tasks);
        rte_free(t->free_slots);
        rte_hash_free(t->hash);
        rte_free(t);
        return NULL;
    }

    for (i = 0; i < config->max_pending; i++) {
        t->tasks[i].slot = (int32_t)i;
        t->free_slots[i] = (int32_t)i;
    }
    t->free_count = config->max_pending;

    return t;
}

void dpdk_reasm_destroy(struct dpdk_reasm_table *table)
{
    uint32_t i;

    if (table == NULL) {
        return;
    }

    for (i = 0; i < table->cfg.max_pending; i++) {
        if (table->tasks[i].in_use) {
            task_free_frags(&table->tasks[i]);
        }
    }

    rte_hash_free(table->hash);
    rte_free(table->tasks);
    rte_free(table->free_slots);
    rte_free(table);
}

/* ============================================================================
 * Timeouts and Statistics
 * ============================================================================ */

uint32_t dpdk_reasm_check_timeouts(struct dpdk_reasm_table *table, time_t now)
{
    uint32_t dropped = 0;
    uint32_t i;

    if (table == NULL) {
        return 0;
    }

    for (i = 0; i < table->cfg.max_pending; i++) {
        struct reasm_task *task = &table->tasks[i];

        if (task->in_use &&
            now - task->last_update > (time_t)table->cfg.timeout_seconds) {
            task_destroy(table, task, true);
            dropped++;
        }
    }

    return dropped;
}

void dpdk_reasm_get_stats(const struct dpdk_reasm_table *table,
                          struct dpdk_reasm_stats *stats)
{
    if (table == NULL || stats == NULL) {
        return;
    }

    *stats = table->stats;
    stats->pending_count = table->task_count;
    stats->used_bytes = table->used_bytes;
}
