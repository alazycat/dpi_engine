/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ids_stream.c - Bounded TCP Stream Reassembly for IDS Matching
 *
 * Data model per direction: one rolling window of the most recent
 * contiguous stream bytes, plus the absolute offset of its end. A packet is
 * turned into a "contiguous run" by the sequence arithmetic below, and only
 * the new bytes plus a short overlap are offered to the matcher - scanning
 * the whole window on every packet would be far more expensive than the
 * rule engine itself.
 *
 * Slot lookup is a small direct-mapped table with linear probing and LRU
 * recycling: the point is a hard memory ceiling, not a general purpose
 * cache. A flow that finds no slot keeps working at packet level.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ids_stream.h"

#define IDS_STREAM_NO_SLOT  0xFFFFFFFFu

struct stream_dir {
    uint8_t *buf;           /**< Window bytes (owned by the table) */
    uint32_t len;           /**< Valid bytes in the window */
    uint64_t end_abs;       /**< Absolute offset of the next byte */
    uint32_t next_seq;      /**< Sequence number of that next byte */
    bool init;
    /* One held out-of-order segment (the common single-segment reorder) */
    uint8_t *ooo;
    uint32_t ooo_len;
    uint32_t ooo_seq;
    bool ooo_valid;
};

struct stream_slot {
    struct flow_key key;    /**< Zeroed = free */
    bool used;
    uint64_t last_used;     /**< Tick for LRU */
    struct stream_dir dir[2];
};

struct ids_stream_table {
    struct stream_slot *slots;
    uint32_t slot_count;
    uint32_t window;
    uint32_t overlap;
    uint32_t mask;          /**< slot_count - 1 (power of two) */
    uint64_t tick;
    struct ids_stream_stats stats;
    /* Slot reuse observer (app-layer state keyed by slot index) */
    void (*slot_listener)(void *user, uint32_t slot);
    void *slot_listener_user;
};

/* ============================================================================
 * Helpers
 * ============================================================================ */

static uint32_t round_pow2(uint32_t v)
{
    uint32_t p = 1;

    while (p < v && p < IDS_STREAM_SLOTS_DEFAULT * 64) {
        p <<= 1;
    }
    return p;
}

/** 32-bit flow-key hash (SipHash is elsewhere; this is only a bucket index) */
static uint32_t key_hash(const struct flow_key *key, bool from_client)
{
    uint32_t h = 2166136261u;
    const uint8_t *p = (const uint8_t *)key;
    size_t i;

    for (i = 0; i < sizeof(*key); i++) {
        h = (h ^ p[i]) * 16777619u;
    }
    return h ^ (from_client ? 0x9E3779B9u : 0u);
}

/** Reset a slot's protocol state; the window/ooo buffers stay allocated
 *  (they belong to the table, not to the flow) */
static void slot_reset(struct stream_slot *slot)
{
    unsigned d;

    memset(&slot->key, 0, sizeof(slot->key));
    slot->used = false;
    slot->last_used = 0;
    for (d = 0; d < 2; d++) {
        slot->dir[d].len = 0;
        slot->dir[d].end_abs = 0;
        slot->dir[d].next_seq = 0;
        slot->dir[d].init = false;
        slot->dir[d].ooo_len = 0;
        slot->dir[d].ooo_seq = 0;
        slot->dir[d].ooo_valid = false;
    }
}

/** Find the slot for this flow, allocating/recycling when needed */
static struct stream_slot *slot_get(struct ids_stream_table *table,
                                    const struct flow_key *key,
                                    bool from_client, bool *is_new)
{
    uint32_t start = key_hash(key, from_client) & table->mask;
    uint32_t i;
    uint64_t oldest = UINT64_MAX;
    uint32_t oldest_idx = IDS_STREAM_NO_SLOT;
    struct stream_slot *slot;

    *is_new = false;
    for (i = 0; i < table->slot_count; i++) {
        uint32_t idx = (start + i) & table->mask;

        slot = &table->slots[idx];
        if (slot->used && memcmp(&slot->key, key, sizeof(*key)) == 0) {
            slot->last_used = ++table->tick;
            return slot;
        }
        if (!slot->used) {
            slot_reset(slot);
            memcpy(&slot->key, key, sizeof(*key));
            slot->used = true;
            slot->last_used = ++table->tick;
            *is_new = true;
            if (table->slot_listener != NULL) {
                table->slot_listener(table->slot_listener_user, idx);
            }
            return slot;
        }
        if (slot->last_used < oldest) {
            oldest = slot->last_used;
            oldest_idx = idx;
        }
    }

    /* Pool full: recycle the least recently used slot */
    if (oldest_idx == IDS_STREAM_NO_SLOT) {
        return NULL;
    }
    slot = &table->slots[oldest_idx];
    slot_reset(slot);
    memcpy(&slot->key, key, sizeof(*key));
    slot->last_used = ++table->tick;
    table->stats.evictions++;
    *is_new = true;
    if (table->slot_listener != NULL) {
        table->slot_listener(table->slot_listener_user, oldest_idx);
    }
    return slot;
}

/** Append @p len bytes to the window, rolling the oldest bytes out */
static void window_append(struct ids_stream_table *table, struct stream_dir *d,
                          const uint8_t *data, size_t len)
{
    if (len >= table->window) {
        /* Only the tail would survive anyway */
        data += len - table->window;
        d->end_abs += (uint64_t)(len - table->window);
        len = table->window;
        d->len = 0;
        table->stats.rolls++;
    } else if (d->len + len > table->window) {
        uint32_t drop = (uint32_t)(d->len + len) - table->window;

        memmove(d->buf, d->buf + drop, d->len - drop);
        d->len -= drop;
        d->end_abs += drop;
        table->stats.rolls++;
    }
    memcpy(d->buf + d->len, data, len);
    d->len += (uint32_t)len;
    d->end_abs += (uint64_t)len;
}

/* ============================================================================
 * Lifecycle
 * ============================================================================ */

struct ids_stream_table *ids_stream_create(const struct ids_stream_config *cfg)
{
    struct ids_stream_table *table;
    uint32_t slots = (cfg != NULL && cfg->slots > 0) ? cfg->slots
                                                     : IDS_STREAM_SLOTS_DEFAULT;
    uint32_t window = (cfg != NULL && cfg->window > 0)
                          ? cfg->window
                          : IDS_STREAM_WINDOW_DEFAULT;
    uint32_t i;

    if (window < IDS_STREAM_WINDOW_MIN || window > IDS_STREAM_WINDOW_MAX) {
        return NULL;
    }
    slots = round_pow2(slots);
    if (slots == 0) {
        return NULL;
    }

    table = calloc(1, sizeof(*table));
    if (table == NULL) {
        return NULL;
    }
    table->slot_count = slots;
    table->mask = slots - 1;
    table->window = window;
    table->overlap = (cfg != NULL && cfg->overlap > 0) ? cfg->overlap
                                                      : IDS_STREAM_OOO_MAX;
    if (table->overlap > window) {
        table->overlap = window;
    }

    table->slots = calloc(slots, sizeof(*table->slots));
    if (table->slots == NULL) {
        free(table);
        return NULL;
    }
    for (i = 0; i < slots; i++) {
        table->slots[i].dir[0].buf = calloc(1, window);
        table->slots[i].dir[0].ooo = calloc(1, IDS_STREAM_OOO_MAX);
        table->slots[i].dir[1].buf = calloc(1, window);
        table->slots[i].dir[1].ooo = calloc(1, IDS_STREAM_OOO_MAX);
        if (table->slots[i].dir[0].buf == NULL ||
            table->slots[i].dir[0].ooo == NULL ||
            table->slots[i].dir[1].buf == NULL ||
            table->slots[i].dir[1].ooo == NULL) {
            ids_stream_destroy(table);
            return NULL;
        }
    }
    return table;
}

void ids_stream_destroy(struct ids_stream_table *table)
{
    uint32_t i;

    if (table == NULL) {
        return;
    }
    if (table->slots != NULL) {
        for (i = 0; i < table->slot_count; i++) {
            free(table->slots[i].dir[0].buf);
            free(table->slots[i].dir[0].ooo);
            free(table->slots[i].dir[1].buf);
            free(table->slots[i].dir[1].ooo);
        }
    }
    free(table->slots);
    free(table);
}

void ids_stream_set_slot_listener(struct ids_stream_table *table,
                                  void (*fn)(void *user, uint32_t slot),
                                  void *user)
{
    if (table == NULL) {
        return;
    }
    table->slot_listener = fn;
    table->slot_listener_user = user;
}

uint32_t ids_stream_slot_count(const struct ids_stream_table *table)
{
    return (table == NULL) ? 0 : table->slot_count;
}

/* ============================================================================
 * Feeding
 * ============================================================================ */

/** Offer @p len bytes at absolute stream offset @p abs_end - len */
static int emit_run(struct ids_stream_table *table, struct stream_dir *d,
                    bool from_client, size_t len, ids_stream_emit_fn emit,
                    void *user)
{
    size_t overlap = 0;

    if (d->len > len) {
        overlap = (d->len - len > table->overlap) ? table->overlap
                                                  : d->len - len;
    }
    {
        size_t start = d->len - len - overlap;

        table->stats.emitted++;
        table->stats.bytes_emitted += len;
        /* buf[0] sits at absolute offset end_abs - len - overlap. The
         * callback's return value is the caller's business (alerts); what
         * this function reports is the number of *new* stream bytes. */
        (void)emit(user, from_client, d->buf + start, len + overlap,
                   (size_t)(d->end_abs - len - overlap), len);
        return (int)len;
    }
}

/** Handle one contiguous payload; returns bytes emitted */
static void view_update(struct ids_stream_view *view,
                        const struct stream_slot *slot)
{
    if (view == NULL) {
        return;
    }
    view->client_bytes = slot->dir[0].end_abs;
    view->server_bytes = slot->dir[1].end_abs;
}

static int feed_contiguous(struct ids_stream_table *table,
                           struct stream_slot *slot, bool from_client,
                           const uint8_t *payload, size_t len,
                           ids_stream_emit_fn emit, void *user,
                           struct ids_stream_view *view)
{
    struct stream_dir *d = &slot->dir[from_client ? 0 : 1];

    window_append(table, d, payload, len);
    d->next_seq += (uint32_t)len;
    /* Totals include this run: a rule may ask stream_size about the very
     * bytes it is looking at */
    view_update(view, slot);
    return emit_run(table, d, from_client, len, emit, user);
}

int ids_stream_feed(struct ids_stream_table *table, const struct flow_key *key,
                    bool from_client, uint32_t seq, const uint8_t *payload,
                    size_t len, ids_stream_emit_fn emit, void *user,
                    uint32_t *out_slot, struct ids_stream_view *view)
{
    struct stream_slot *slot;
    struct stream_dir *d;
    bool is_new;
    int emitted = 0;

    if (table == NULL || key == NULL || payload == NULL || len == 0 ||
        emit == NULL) {
        return -DPI_EINVAL;
    }
    table->stats.packets++;

    slot = slot_get(table, key, from_client, &is_new);
    if (slot == NULL) {
        table->stats.no_slot++;
        if (out_slot != NULL) {
            *out_slot = UINT32_MAX;
        }
        return 0;
    }
    if (out_slot != NULL) {
        *out_slot = (uint32_t)(slot - table->slots);
    }
    d = &slot->dir[from_client ? 0 : 1];

    if (!d->init) {
        d->init = true;
        d->next_seq = seq;
    }

    if (seq == d->next_seq) {
        emitted += feed_contiguous(table, slot, from_client, payload, len,
                                   emit, user, view);
        /* A held out-of-order segment may now be contiguous */
        if (d->ooo_valid && d->ooo_seq == d->next_seq) {
            uint32_t ooo_len = d->ooo_len;

            d->ooo_valid = false;
            emitted += feed_contiguous(table, slot, from_client, d->ooo,
                                       ooo_len, emit, user, view);
        }
        return emitted;
    }

    {
        int32_t diff = (int32_t)(seq - d->next_seq);

        if (diff < 0) {
            /* Retransmission or overlap: skip the duplicate prefix */
            uint32_t skip = (uint32_t)(-diff);

            table->stats.retransmits++;
            if (skip >= len) {
                return 0;
            }
            emitted += feed_contiguous(table, slot, from_client, payload + skip,
                                       len - skip, emit, user, view);
            return emitted;
        }

        /* Gap: hold the first segment we see. If a second gap arrives the
         * missing bytes are treated as lost: resume at the held segment and
         * then apply this packet, rather than waiting forever (the skip is
         * counted - a pattern spanning the gap is missed by design). */
        table->stats.gaps++;
        if (!d->ooo_valid) {
            uint32_t take = (len > IDS_STREAM_OOO_MAX) ? IDS_STREAM_OOO_MAX
                                                       : (uint32_t)len;

            memcpy(d->ooo, payload, take);
            d->ooo_len = take;
            d->ooo_seq = seq;
            d->ooo_valid = true;
            table->stats.ooo_held++;
            return 0;
        }

        table->stats.gap_skips++;
        d->next_seq = d->ooo_seq;
        {
            uint32_t ooo_len = d->ooo_len;

            d->ooo_valid = false;
            emitted += feed_contiguous(table, slot, from_client, d->ooo,
                                       ooo_len, emit, user, view);
        }
        /* Now the current packet is either contiguous or a new gap */
        {
            int32_t again = (int32_t)(seq - d->next_seq);

            if (again == 0) {
                emitted += feed_contiguous(table, slot, from_client, payload,
                                           len, emit, user, view);
            } else if (again < 0) {
                uint32_t skip = (uint32_t)(-again);

                if (skip < len) {
                    emitted += feed_contiguous(table, slot, from_client,
                                               payload + skip, len - skip,
                                               emit, user, view);
                }
            } else {
                table->stats.ooo_dropped++;
            }
        }
        return emitted;
    }
}

void ids_stream_get_stats(const struct ids_stream_table *table,
                          struct ids_stream_stats *out)
{
    if (out == NULL) {
        return;
    }
    if (table == NULL) {
        memset(out, 0, sizeof(*out));
        return;
    }
    *out = table->stats;
}
