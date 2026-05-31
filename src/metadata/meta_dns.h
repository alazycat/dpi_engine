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

#include "dpi_types.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * DNS Query Type Constants
 * ============================================================================ */

#define DNS_TYPE_A      1
#define DNS_TYPE_NS     2
#define DNS_TYPE_CNAME  5
#define DNS_TYPE_SOA    6
#define DNS_TYPE_PTR    12
#define DNS_TYPE_MX     15
#define DNS_TYPE_TXT    16
#define DNS_TYPE_AAAA   28
#define DNS_TYPE_SRV    33
#define DNS_TYPE_ANY    255

/* ============================================================================
 * DNS Response Code Constants
 * ============================================================================ */

#define DNS_RCODE_NOERROR   0
#define DNS_RCODE_FORMERR   1
#define DNS_RCODE_SERVFAIL  2
#define DNS_RCODE_NXDOMAIN  3
#define DNS_RCODE_NOTIMP    4
#define DNS_RCODE_REFUSED   5

/* ============================================================================
 * DNS Metadata Extraction
 * ============================================================================ */

/**
 * @brief Extract DNS metadata from nDPI flow
 * @param ndpi_flow nDPI flow structure with detected DNS data
 * @param dns Output DNS metadata structure
 * @return DPI_SUCCESS on success, negative error code on failure
 *
 * Extracts the following DNS fields:
 * - Query domain name
 * - Query type (A, AAAA, MX, etc.)
 * - Query class (IN, etc.)
 * - Response code (NOERROR, NXDOMAIN, etc.)
 * - Response IP addresses (for A/AAAA queries)
 */
int meta_dns_extract(struct ndpi_flow_struct *ndpi_flow,
                      struct dpi_meta_dns *dns);

/**
 * @brief Check if flow has DNS metadata
 * @param ndpi_flow nDPI flow structure
 * @return true if DNS data is available
 */
bool meta_dns_has_data(const struct ndpi_flow_struct *ndpi_flow);

/**
 * @brief Get DNS query type string
 * @param query_type DNS query type
 * @return Query type string (A, AAAA, MX, etc.)
 */
const char *meta_dns_type_str(uint16_t query_type);

/**
 * @brief Get DNS response code string
 * @param rcode DNS response code
 * @return Response code string (NOERROR, NXDOMAIN, etc.)
 */
const char *meta_dns_rcode_str(uint8_t rcode);

/**
 * @brief Format DNS metadata as JSON
 * @param dns DNS metadata structure
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int meta_dns_to_json(const struct dpi_meta_dns *dns, char *buf, size_t size);

/**
 * @brief Format DNS metadata as log string
 * @param dns DNS metadata structure
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int meta_dns_to_log(const struct dpi_meta_dns *dns, char *buf, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* META_DNS_H */