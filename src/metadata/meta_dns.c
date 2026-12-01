/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_dns.c - DNS Metadata Extraction Implementation
 */

#include <stdio.h>
#include <string.h>

#include <ndpi/ndpi_api.h>
#include <ndpi/ndpi_protocol_ids.h>

#include "meta_dns.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * Handler Interface Implementation
 * ============================================================================ */

int meta_dns_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state)
{
    meta_dns_state_t *dns = (meta_dns_state_t *)output;
    (void)state;

    if (ndpi_flow == NULL || dns == NULL) return -DPI_EINVAL;
    memset(dns, 0, sizeof(meta_dns_state_t));

    if (ndpi_flow->host_server_name[0] != '\0') {
        dpi_strlcpy(dns->query_name, ndpi_flow->host_server_name, sizeof(dns->query_name));
    }

    dns->query_type = ndpi_flow->protos.dns.query_type;
    dns->query_class = ndpi_flow->protos.dns.query_class;
    dns->response_code = ndpi_flow->protos.dns.reply_code;

    return DPI_SUCCESS;
}

int meta_dns_to_json(const void *meta, char *buf, size_t size)
{
    const meta_dns_state_t *dns = (const meta_dns_state_t *)meta;
    char query_esc[512];
    int n;

    if (dns == NULL || buf == NULL || size == 0) return -DPI_EINVAL;

    dpi_json_escape(dns->query_name, query_esc, sizeof(query_esc));

    n = snprintf(buf, size,
                 "{\"type\":\"DNS\",\"query_name\":\"%s\","
                 "\"query_type\":%u,\"query_class\":%u,"
                 "\"response_code\":%u,\"response_ip_count\":%u}",
                 query_esc, dns->query_type, dns->query_class,
                 dns->response_code, dns->response_ip_count);

    return n;
}

bool meta_dns_has_data(const struct ndpi_flow_struct *ndpi_flow)
{
    if (ndpi_flow == NULL) return false;
    return (ndpi_flow->host_server_name[0] != '\0');
}

const char *meta_dns_type_str(uint16_t query_type)
{
    switch (query_type) {
        case 1:  return "A";
        case 2:  return "NS";
        case 5:  return "CNAME";
        case 6:  return "SOA";
        case 12: return "PTR";
        case 15: return "MX";
        case 16: return "TXT";
        case 28: return "AAAA";
        case 33: return "SRV";
        case 255: return "ANY";
        default: return "UNKNOWN";
    }
}

const char *meta_dns_rcode_str(uint8_t rcode)
{
    static const char *rcodes[] = {"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"};
    if (rcode < sizeof(rcodes) / sizeof(rcodes[0])) return rcodes[rcode];
    return "UNKNOWN";
}

/* ============================================================================
 * Handler Registration
 * ============================================================================ */

static const metadata_handler_t dns_handler = {
    .protocol_id = NDPI_PROTOCOL_DNS,
    .metadata_type = META_TYPE_DNS,
    .name = "DNS",
    .state_size = 0,
    .process_packet = NULL,
    .extract = meta_dns_extract,
    .to_json = meta_dns_to_json,
};

const metadata_handler_t *meta_dns_get_handler(void)
{
    return &dns_handler;
}
