/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_dns.h - DNS Metadata Extraction Interface
 */

#ifndef META_DNS_H
#define META_DNS_H

#include <stdint.h>
#include <stdbool.h>

#include <ndpi/ndpi_api.h>

#include "metadata_handler.h"
#include "metadata_state.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * DNS Metadata Handler
 * ============================================================================ */

const metadata_handler_t *meta_dns_get_handler(void);

/* ============================================================================
 * DNS-specific Functions
 * ============================================================================ */

int meta_dns_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state);

int meta_dns_to_json(const void *meta, char *buf, size_t size);

bool meta_dns_has_data(const struct ndpi_flow_struct *ndpi_flow);

const char *meta_dns_type_str(uint16_t query_type);

const char *meta_dns_rcode_str(uint8_t rcode);

#ifdef __cplusplus
}
#endif

#endif /* META_DNS_H */
