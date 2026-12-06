/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ips_policy.c - Inline Verdict Policy
 *
 * Two rules, in priority order:
 *
 *   1. Never drop unless the operator enabled it. `[ips] enabled = false` is
 *      the default, and then the engine's verdict is informational only.
 *   2. Never become a black hole. If the egress path keeps refusing packets,
 *      dropping is suspended (fail-open) until it recovers, so a broken
 *      forwarding path degrades detection instead of connectivity.
 */

#include <string.h>

#include "ips_policy.h"

void ips_policy_init(struct ips_policy *p, bool enabled, uint32_t tx_fail_limit)
{
    if (p == NULL) {
        return;
    }
    memset(p, 0, sizeof(*p));
    p->enabled = enabled;
    p->tx_fail_limit = (tx_fail_limit > 0) ? tx_fail_limit
                                           : IPS_TX_FAIL_LIMIT_DEFAULT;
}

enum ips_action ips_policy_decide(struct ips_policy *p, bool drop_verdict)
{
    if (p == NULL) {
        return IPS_ACTION_FORWARD;
    }
    if (!p->enabled || p->degraded) {
        /* Detection-only, or the egress path is broken: forward. */
        p->forwarded++;
        return IPS_ACTION_FORWARD;
    }
    if (drop_verdict) {
        p->dropped++;
        return IPS_ACTION_DROP;
    }
    p->forwarded++;
    return IPS_ACTION_FORWARD;
}

void ips_policy_tx_result(struct ips_policy *p, uint16_t attempted,
                          uint16_t sent)
{
    if (p == NULL) {
        return;
    }
    if (sent < attempted) {
        p->tx_failures++;
        p->tx_unsent += (uint64_t)(attempted - sent);
        if (p->tx_fail_streak < UINT32_MAX) {
            p->tx_fail_streak++;
        }
        if (p->tx_fail_streak >= p->tx_fail_limit && !p->degraded) {
            /* Fail-open: stop dropping rather than lose everything. */
            p->degraded = true;
        }
        return;
    }
    p->tx_fail_streak = 0;
    p->degraded = false;
}

bool ips_policy_send_reset(const struct ips_policy *p, bool reject_verdict)
{
    if (p == NULL || !p->enabled || p->degraded) {
        return false;
    }
    return reject_verdict;
}

const char *ips_action_name(enum ips_action action)
{
    return (action == IPS_ACTION_DROP) ? "drop" : "forward";
}
