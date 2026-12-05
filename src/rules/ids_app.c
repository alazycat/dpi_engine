/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ids_app.c - App-Layer Buffer Provider Registry
 *
 * A closed table: every provider ships with the engine, so registration is
 * internal. Protocols nDPI recognises but for which no provider exists
 * (SMTP, FTP, SMB, SSH, DCERPC today) simply have no entry - their rules
 * keep matching the raw bytes, and buffer-anchored rules are already
 * rejected by the loader.
 */

#include <string.h>

#include "ids_app.h"
#include "ids_dns.h"
#include "ids_http.h"
#include "ids_tls.h"

/* ============================================================================
 * Internal State
 * ============================================================================ */

static const struct ids_app_provider *const s_providers[] = {
    &ids_http_provider,
    &ids_tls_provider,
    &ids_dns_provider,
    NULL,
};

/** Dense lookup table, filled once from s_providers */
static const struct ids_app_provider *s_by_proto[IDS_RULE_APP_DCERPC + 1];
static bool s_initialised;

/* ============================================================================
 * Interface Implementation
 * ============================================================================ */

/** Fill the lookup table (idempotent) */
static void registry_init(void)
{
    size_t i;

    if (s_initialised) {
        return;
    }
    memset(s_by_proto, 0, sizeof(s_by_proto));
    for (i = 0; s_providers[i] != NULL; i++) {
        const struct ids_app_provider *p = s_providers[i];

        if (p->proto <= IDS_RULE_APP_DCERPC) {
            s_by_proto[p->proto] = p;
        }
    }
    s_initialised = true;
}

const struct ids_app_provider *ids_app_provider_for(uint8_t proto)
{
    registry_init();

    if (proto > IDS_RULE_APP_DCERPC) {
        return NULL;
    }
    return s_by_proto[proto];
}

const struct ids_app_provider *ids_app_provider_at(uint32_t index)
{
    uint32_t n = 0;

    while (s_providers[n] != NULL) {
        if (n == index) {
            return s_providers[n];
        }
        n++;
    }
    return NULL;
}

uint32_t ids_app_provider_count(void)
{
    uint32_t n = 0;

    while (s_providers[n] != NULL) {
        n++;
    }
    return n;
}
