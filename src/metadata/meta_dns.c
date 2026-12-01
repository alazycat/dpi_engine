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
#include "common/log.h"
#include "common/utils.h"

/* nDPI collects at most MAX_NUM_DNS_RSP_ADDRESSES (4) addresses per
 * response; our metadata buffer holds 16 slots. */
#define DNS_RSP_IPS_MAX  16

/* ============================================================================
 * Handler Interface Implementation
 * ============================================================================ */

int meta_dns_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state)
{
    meta_dns_state_t *dns = (meta_dns_state_t *)output;
    uint8_t n, i;
    (void)state;

    if (ndpi_flow == NULL || dns == NULL) return -DPI_EINVAL;
    memset(dns, 0, sizeof(meta_dns_state_t));

    if (ndpi_flow->host_server_name[0] != '\0') {
        dpi_strlcpy(dns->query_name, ndpi_flow->host_server_name, sizeof(dns->query_name));
    }

    dns->query_type = ndpi_flow->protos.dns.query_type;
    dns->query_class = ndpi_flow->protos.dns.query_class;
    dns->response_code = ndpi_flow->protos.dns.reply_code;

    /* Response addresses collected by nDPI (both A and AAAA records).
     * nDPI stores IPv4 in network byte order and IPv6 as raw bytes,
     * matching the unified dpi_ip_addr representation. */
    n = ndpi_flow->protos.dns.num_rsp_addr;
    if (n > DNS_RSP_IPS_MAX) {
        n = DNS_RSP_IPS_MAX;
    }
    for (i = 0; i < n; i++) {
        if (ndpi_flow->protos.dns.is_rsp_addr_ipv6[i]) {
            dpi_ip_addr_set_v6(&dns->response_ips[i],
                               ndpi_flow->protos.dns.rsp_addr[i].ipv6.u6_addr.u6_addr8);
        } else {
            dpi_ip_addr_set_v4(&dns->response_ips[i],
                               ndpi_flow->protos.dns.rsp_addr[i].ipv4);
        }
    }
    dns->response_ip_count = n;

    return DPI_SUCCESS;
}

int meta_dns_to_json(const void *meta, char *buf, size_t size)
{
    const meta_dns_state_t *dns = (const meta_dns_state_t *)meta;
    char query_esc[512];
    char ip_str[INET6_ADDRSTRLEN];
    int n;

    if (dns == NULL || buf == NULL || size == 0) return -DPI_EINVAL;

    dpi_json_escape(dns->query_name, query_esc, sizeof(query_esc));

    n = snprintf(buf, size,
                 "{\"type\":\"DNS\",\"query_name\":\"%s\","
                 "\"query_type\":%u,\"query_class\":%u,"
                 "\"response_code\":%u,\"response_ip_count\":%u",
                 query_esc, dns->query_type, dns->query_class,
                 dns->response_code, dns->response_ip_count);

    if (n < 0 || (size_t)n >= size) {
        return n;
    }

    if (dns->response_ip_count > 0) {
        uint16_t i;

        n += snprintf(buf + n, size - n, ",\"response_ips\":[");
        if (n < 0 || (size_t)n >= size) {
            return n;
        }

        for (i = 0; i < dns->response_ip_count; i++) {
            const char *s = dpi_ip_addr_str(&dns->response_ips[i],
                                              ip_str, sizeof(ip_str));

            if (s == NULL) {
                continue;
            }
            if (i > 0 && (size_t)n + 1 < size) {
                buf[n++] = ',';
                buf[n] = '\0';
            }
            n += snprintf(buf + n, size - n, "\"%s\"", s);
            if (n < 0 || (size_t)n >= size) {
                return n;
            }
        }

        if ((size_t)n + 1 < size) {
            buf[n++] = ']';
            buf[n] = '\0';
        }
    }

    if ((size_t)n + 1 < size) {
        buf[n++] = '}';
        buf[n] = '\0';
    }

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
