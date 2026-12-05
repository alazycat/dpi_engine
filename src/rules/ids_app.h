/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ids_app.h - App-Layer Buffer Providers
 *
 * The seam between stream/datagram bytes and the buffers a rule can match.
 * One adapter per app-layer protocol:
 *
 *     bytes ──▶ provider->feed() ──▶ ids_buffer_emit_fn(set) ──▶ matcher
 *
 * A provider owns everything protocol specific (framing, accumulation,
 * field extraction); the engine owns everything shared (slot lifetime,
 * allocation, raw matching, alerting). Consumers ask for a provider by
 * app protocol and never name a protocol themselves.
 *
 * Providers must not allocate: the engine hands them a slot of their own
 * declared `slot_size`, preallocated at init for as many slots as the
 * reassembly table has (see ids_app_need_mask()).
 */

#ifndef IDS_APP_H
#define IDS_APP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ids_rule.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Interface
 * ============================================================================ */

/** feed() reported that a message was dropped because it did not fit */
#define IDS_APP_TRUNCATED 1

/**
 * @brief Called once per message (HTTP request/response, TLS hello or
 *        certificate, DNS datagram) with the buffers it exposes
 *
 * The set is only valid for the duration of the call: providers may reuse
 * it. Returning a negative value aborts the current feed.
 */
typedef int (*ids_buffer_emit_fn)(void *user,
                                  const struct ids_buffer_set *set);

/**
 * @brief An app-layer buffer provider
 *
 * Invariants a provider must honour:
 *  - never dereference `slot` when `slot_size == 0` (stateless);
 *  - only set buffers whose id is in `owns_mask`;
 *  - never set IDS_BUF_RAW — the raw bytes come from the packet, and the
 *    engine always runs its own raw pass after a feed.
 */
struct ids_app_provider {
    const char *name;               /**< For logs ("http", "tls", ...) */
    uint8_t proto;                  /**< IDS_RULE_APP_* it serves */
    uint32_t owns_mask;             /**< IDS_BUF_* bits it can fill */
    /** Per stream slot state size; 0 = stateless (one message per datagram) */
    size_t slot_size;

    /**
     * @brief Bytes per slot for a ruleset that uses @p used_mask (optional)
     *
     * Providers with large optional parts (the HTTP body buffer) can shrink
     * their state when the ruleset never asks for those buffers. Returning 0
     * disables the provider, exactly like slot_size == 0.
     */
    size_t (*slot_size_for)(uint32_t used_mask);

    /**
     * @brief Called once per slot after allocation (optional)
     *
     * A provider that sizes its state per ruleset needs to point internal
     * buffers at the tail of @p slot; @p total_size is what was allocated.
     */
    void (*slot_init)(void *slot, size_t total_size);

    /**
     * @brief Feed reassembled (or datagram) bytes
     *
     * @param slot        Provider state, NULL when slot_size == 0
     * @param from_client Direction of the bytes, for protocol semantics
     *                    (request vs response, ClientHello vs Certificate)
     * @param buf         Contiguous bytes starting at the stream window
     * @param len         Length of @p buf
     * @param new_len     Trailing bytes of @p buf not seen before; bytes
     *                    before that were already offered (overlap)
     * @param emit        Called per message with the buffers to match
     * @param user        Opaque, passed through to @p emit
     * @return 0 on success (no message is not an error), IDS_APP_TRUNCATED
     *         when a message had to be dropped (the engine counts it),
     *         negative on failure
     */
    int (*feed)(void *slot, bool from_client, const uint8_t *buf, size_t len,
                size_t new_len, ids_buffer_emit_fn emit, void *user);

    /** @brief Drop all state for a stream slot (eviction / flow end) */
    void (*reset)(void *slot);
};

/* ============================================================================
 * Helpers for providers
 * ============================================================================ */

/**
 * @brief Offer one buffer to the matcher
 *
 * Ignores IDS_BUF_RAW (the engine owns raw) and out-of-range ids, so a
 * provider cannot widen the set or shadow the raw bytes.
 */
static inline void ids_buffer_put(struct ids_buffer_set *set, uint8_t which,
                                  const uint8_t *buf, size_t len)
{
    if (set == NULL || which == IDS_BUF_RAW || which >= IDS_BUF_COUNT ||
        buf == NULL || len == 0) {
        return;
    }
    set->buf[which] = buf;
    set->len[which] = len;
    set->mask |= 1u << which;
}

/* ============================================================================
 * Registry (internal: the table is closed and filled at init)
 * ============================================================================ */

/**
 * @brief Provider serving @p proto
 * @return NULL when the protocol has no provider (raw rules still apply)
 */
const struct ids_app_provider *ids_app_provider_for(uint8_t proto);

/** @brief Number of registered providers (for logs / tests) */
uint32_t ids_app_provider_count(void);

/**
 * @brief Provider at @p index (0..count-1), NULL past the end
 *
 * The engine walks the table to allocate slot state for the providers the
 * ruleset needs and to reset them when a stream slot is recycled.
 */
const struct ids_app_provider *ids_app_provider_at(uint32_t index);

#ifdef __cplusplus
}
#endif

#endif /* IDS_APP_H */
