/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ids_stream.h - Bounded TCP Stream Reassembly for IDS Matching
 *
 * Design: docs/IDS_RULES.md §10
 *
 * The packet-level IDS stage sees one payload at a time, so a content
 * pattern split across TCP segments is never found. This keeps, per flow
 * and direction, the tail of the reassembled byte stream and hands the
 * newly contiguous bytes (plus a short overlap) to the caller.
 *
 * Memory is the whole design constraint: a per-flow window of 2 x 4 KB on
 * a million flows is gigabytes, so the state lives in a *bounded slot
 * pool* (default 4096 slots x 2 x 4 KB = 32 MB) and slots are recycled
 * least-recently-used. Flows that cannot get a slot fall back to
 * packet-level matching for that packet - never a memory failure.
 *
 * What is handled: in-order continuation, retransmissions and partial
 * overlaps (the duplicate prefix is skipped), and one out-of-order segment
 * held until the gap fills. What is not: full window-scale reassembly
 * (a gap is skipped after the hold, and a skipped gap is counted), and
 * matching inside a previously closed flow. Those limits are deliberate
 * first-version scope - the counters say how often they are hit.
 */

#ifndef IDS_STREAM_H
#define IDS_STREAM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dpi_errno.h"
#include "dpi_flow_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define IDS_STREAM_SLOTS_DEFAULT    4096
#define IDS_STREAM_WINDOW_DEFAULT   (4 * 1024)  /**< Per direction */
#define IDS_STREAM_WINDOW_MIN       512
#define IDS_STREAM_WINDOW_MAX       (64 * 1024)
#define IDS_STREAM_OOO_MAX          1536        /**< One held segment */

/**
 * Per-direction stream totals, kept up to date while a payload is fed.
 *
 * Filled before every emit callback, so a rule evaluated on the emitted
 * bytes sees the byte count *including* those bytes (stream_size).
 */
struct ids_stream_view {
    uint64_t client_bytes;      /**< Bytes seen client -> server so far */
    uint64_t server_bytes;      /**< Bytes seen server -> client so far */
};

struct ids_stream_config {
    uint32_t slots;             /**< 0 = default */
    uint32_t window;            /**< Bytes kept per direction (0 = default) */
    uint32_t overlap;           /**< Bytes re-offered before the new ones */
};

struct ids_stream_stats {
    uint64_t packets;           /**< Payloads fed */
    uint64_t emitted;           /**< Contiguous runs handed to the callback */
    uint64_t bytes_emitted;
    uint64_t retransmits;       /**< Fully or partially duplicate bytes */
    uint64_t gaps;              /**< Sequence gaps seen */
    uint64_t ooo_held;          /**< Out-of-order segments held */
    uint64_t ooo_dropped;       /**< Held segment replaced/never filled */
    uint64_t gap_skips;         /**< Gaps abandoned (matching resumes after) */
    uint64_t evictions;         /**< Slots recycled because the pool was full */
    uint64_t no_slot;           /**< A flow had no slot for this packet */
    uint64_t rolls;             /**< Window wrapped */
};

struct ids_stream_table;

/**
 * Bytes handed to the caller.
 *
 * @param from_client Direction the bytes travel in
 * @param buf Window bytes (valid only for the duration of the call)
 * @param len Bytes offered (new bytes + overlap)
 * @param stream_offset Absolute offset of buf[0] within this direction's
 *        stream: rule offsets/depth are evaluated against it
 * @param new_len How many of the *last* bytes are newly contiguous. A
 *        stream consumer (e.g. the HTTP parser) must use only that tail:
 *        feeding it the overlap too would duplicate bytes.
 */
typedef int (*ids_stream_emit_fn)(void *user, bool from_client,
                                  const uint8_t *buf, size_t len,
                                  size_t stream_offset, size_t new_len);

/** @brief Create the table (release with ids_stream_destroy) */
struct ids_stream_table *ids_stream_create(const struct ids_stream_config *cfg);

/** @brief Release the table (NULL is a no-op) */
void ids_stream_destroy(struct ids_stream_table *table);

/**
 * @brief Feed one TCP payload
 *
 * @param key Flow key (canonical: same for both directions)
 * @param from_client Direction
 * @param seq TCP sequence number of the first payload byte
 * @param payload Payload bytes
 * @param len Payload length
 * @param emit Callback for contiguous runs
 * @param user Callback context
 * @param view     Optional: per-direction totals, updated before each emit
 * @param out_slot Optional: index of the flow's slot in the table (lets a
 *        caller key its own per-slot state, e.g. HTTP parsers, to the same
 *        slot), or UINT32_MAX when the flow has no slot
 * @return Number of *new* contiguous stream bytes handed to the callback
 *         (0 when nothing was contiguous yet); the callback sees those
 *         bytes plus a short overlap of already-seen ones. Negative
 *         dpi_errno on bad arguments.
 */
int ids_stream_feed(struct ids_stream_table *table, const struct flow_key *key,
                    bool from_client, uint32_t seq, const uint8_t *payload,
                    size_t len, ids_stream_emit_fn emit, void *user,
                    uint32_t *out_slot, struct ids_stream_view *view);

/**
 * @brief Observe slot creation and recycling
 *
 * @param fn  Called with the slot index *before* any byte of a new flow is
 *            offered through it. Anything keyed to the slot index (app-layer
 *            parsers) must be dropped here, otherwise the next flow inherits
 *            the previous one's half-parsed state.
 * @param user Opaque context
 *
 * Optional: without a listener the table only resets its own state.
 */
void ids_stream_set_slot_listener(struct ids_stream_table *table,
                                  void (*fn)(void *user, uint32_t slot),
                                  void *user);

/** @brief Snapshot the counters */
void ids_stream_get_stats(const struct ids_stream_table *table,
                          struct ids_stream_stats *out);

/** @brief Number of slots actually usable (for logs) */
uint32_t ids_stream_slot_count(const struct ids_stream_table *table);

#ifdef __cplusplus
}
#endif

#endif /* IDS_STREAM_H */
