/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ips_policy.h - Inline Verdict Policy
 *
 * What to do with a packet, given the engine's verdict and the health of the
 * egress path. Kept free of DPDK so the two rules that matter - "never drop
 * unless explicitly enabled" and "never become a black hole when the egress
 * path is broken" - can be tested without a NIC.
 */

#ifndef IPS_POLICY_H
#define IPS_POLICY_H

#include <stdbool.h>
#include <stdint.h>

#include "dpi_errno.h"
#include "dpi_flow_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/** What the worker does with one packet */
enum ips_action {
    IPS_ACTION_FORWARD = 0,
    IPS_ACTION_DROP,
};

/** Consecutive TX failures after which dropping is suspended */
#define IPS_TX_FAIL_LIMIT_DEFAULT   64

struct ips_policy {
    bool enabled;               /**< Dropping allowed (config said so) */
    bool degraded;              /**< Egress unhealthy: fail-open, never drop */
    uint32_t tx_fail_limit;
    uint32_t tx_fail_streak;    /**< Consecutive bursts that lost packets */
    uint64_t forwarded;
    uint64_t dropped;
    uint64_t tx_failures;       /**< Packets the egress path refused */
    uint64_t tx_unsent;         /**< Packets handed to TX but not sent */
};

/**
 * @brief Initialise the policy
 *
 * @param enabled false keeps the sensor a sensor: every packet is forwarded
 * @param tx_fail_limit 0 = default
 */
void ips_policy_init(struct ips_policy *p, bool enabled, uint32_t tx_fail_limit);

/**
 * @brief Decide what to do with one packet
 *
 * Drops only when the policy is enabled, the egress path is healthy, and the
 * engine asked for a drop. Everything else is forwarded: a broken egress path
 * must not turn the sensor into a black hole.
 *
 * @param verdict Engine verdict for this packet (may be NULL in the caller)
 */
enum ips_action ips_policy_decide(struct ips_policy *p, bool drop_verdict);

/**
 * @brief Account one TX burst
 *
 * @param attempted Packets given to the TX burst
 * @param sent Packets the driver accepted
 */
void ips_policy_tx_result(struct ips_policy *p, uint16_t attempted,
                          uint16_t sent);

/**
 * @brief Should a reset be sent for this verdict?
 *
 * Only when dropping is active (enabled, not fail-open) and the rule asked for
 * a reject. A reject that is not delivering its reset still blocks - the block
 * is the safety property, the reset is the courtesy.
 */
bool ips_policy_send_reset(const struct ips_policy *p, bool reject_verdict);

/** @brief Human-readable action, for logs */
const char *ips_action_name(enum ips_action action);

#ifdef __cplusplus
}
#endif

#endif /* IPS_POLICY_H */
