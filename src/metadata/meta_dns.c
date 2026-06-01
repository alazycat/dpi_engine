/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_dns.c - DNS Metadata Extraction Implementation
 */

#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include <ndpi/ndpi_api.h>

#include "meta_dns.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * DNS Query Type Strings
 * ============================================================================ */

static const struct dns_type_entry {
    uint16_t type;
    const char *name;
} dns_type_table[] = {
    {DNS_TYPE_A,     "A"},
    {DNS_TYPE_NS,    "NS"},
    {DNS_TYPE_CNAME, "CNAME"},
    {DNS_TYPE_SOA,   "SOA"},
    {DNS_TYPE_PTR,   "PTR"},
    {DNS_TYPE_MX,    "MX"},
    {DNS_TYPE_TXT,   "TXT"},
    {DNS_TYPE_AAAA,  "AAAA"},
    {DNS_TYPE_SRV,   "SRV"},
    {DNS_TYPE_ANY,   "ANY"},
};

/* ============================================================================
 * DNS Response Code Strings
 * ============================================================================ */

static const char *dns_rcode_strings[] = {
    [DNS_RCODE_NOERROR]  = "NOERROR",
    [DNS_RCODE_FORMERR]  = "FORMERR",
    [DNS_RCODE_SERVFAIL] = "SERVFAIL",
    [DNS_RCODE_NXDOMAIN] = "NXDOMAIN",
    [DNS_RCODE_NOTIMP]   = "NOTIMP",
    [DNS_RCODE_REFUSED]  = "REFUSED",
};

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

/**
 * @brief Safe string copy with length check
 */
static void safe_strcpy(char *dest, const char *src, size_t dest_size)
{
    if (src == NULL || dest == NULL || dest_size == 0) {
        return;
    }

    size_t src_len = strlen(src);
    if (src_len >= dest_size) {
        src_len = dest_size - 1;
    }

    memcpy(dest, src, src_len);
    dest[src_len] = '\0';
}

/**
 * @brief Escape JSON string (basic implementation)
 */
static int json_escape(const char *src, char *dest, size_t dest_size)
{
    size_t i, j;

    if (src == NULL || dest == NULL || dest_size == 0) {
        return 0;
    }

    for (i = 0, j = 0; src[i] != '\0' && j < dest_size - 1; i++) {
        char c = src[i];
        if (c == '"' || c == '\\') {
            if (j + 1 < dest_size - 1) {
                dest[j++] = '\\';
                dest[j++] = c;
            }
        } else if (c >= 32 && c < 127) {
            dest[j++] = c;
        }
    }
    dest[j] = '\0';

    return (int)j;
}

/**
 * @brief Format IP address as string (supports IPv4 and IPv6)
 */
static void format_ip_addr(const struct dpi_ip_addr *addr, char *buf, size_t size)
{
    dpi_ip_addr_str(addr, buf, size);
}

/* ============================================================================
 * Public Functions
 * ============================================================================ */

int meta_dns_extract(struct ndpi_flow_struct *ndpi_flow,
                      struct dpi_meta_dns *dns)
{
    uint32_t i;

    if (ndpi_flow == NULL || dns == NULL) {
        return -DPI_EINVAL;
    }

    memset(dns, 0, sizeof(struct dpi_meta_dns));

    /* Extract DNS query - nDPI 5.0 uses host_server_name for query name */
    if (ndpi_flow->host_server_name[0] != '\0') {
        safe_strcpy(dns->query_name, ndpi_flow->host_server_name,
                    sizeof(dns->query_name));
    }

    /* DNS fields from protos.dns union in nDPI 5.0 */
    dns->query_type = ndpi_flow->protos.dns.query_type;
    dns->query_class = ndpi_flow->protos.dns.query_class;
    dns->response_code = ndpi_flow->protos.dns.reply_code;

    /* Extract response IPs */
    if (ndpi_flow->protos.dns.num_rsp_addr > 0) {
        dns->response_ip_count = ndpi_flow->protos.dns.num_rsp_addr;

        if (dns->response_ip_count > ARRAY_SIZE(dns->response_ips)) {
            dns->response_ip_count = ARRAY_SIZE(dns->response_ips);
        }

        for (i = 0; i < dns->response_ip_count; i++) {
            /* rsp_addr is ndpi_ip_addr_t union */
            if (!ndpi_flow->protos.dns.is_rsp_addr_ipv6[i]) {
                /* IPv4 address */
                dpi_ip_addr_set_v4(&dns->response_ips[i],
                                    ndpi_flow->protos.dns.rsp_addr[i].ipv4);
            } else {
                /* IPv6 address */
                dpi_ip_addr_set_v6(&dns->response_ips[i],
                                    ndpi_flow->protos.dns.rsp_addr[i].ipv6.u6_addr.u6_addr8);
            }
        }
    }

    LOG_DEBUG("DNS extracted: query=%s type=%s rcode=%s answers=%u",
              dns->query_name,
              meta_dns_type_str(dns->query_type),
              meta_dns_rcode_str(dns->response_code),
              dns->response_ip_count);

    return DPI_SUCCESS;
}

bool meta_dns_has_data(const struct ndpi_flow_struct *ndpi_flow)
{
    if (ndpi_flow == NULL) {
        return false;
    }

    /* Check if any DNS field is populated */
    return (ndpi_flow->host_server_name[0] != '\0' ||
            ndpi_flow->protos.dns.query_type != 0);
}

const char *meta_dns_type_str(uint16_t query_type)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(dns_type_table); i++) {
        if (dns_type_table[i].type == query_type) {
            return dns_type_table[i].name;
        }
    }

    return "UNKNOWN";
}

const char *meta_dns_rcode_str(uint8_t rcode)
{
    if (rcode < ARRAY_SIZE(dns_rcode_strings)) {
        return dns_rcode_strings[rcode];
    }
    return "UNKNOWN";
}

int meta_dns_to_json(const struct dpi_meta_dns *dns, char *buf, size_t size)
{
    char query_esc[512];
    char ips_json[1024];
    int n, offset;
    uint16_t i;

    if (dns == NULL || buf == NULL || size == 0) {
        return -DPI_EINVAL;
    }

    json_escape(dns->query_name, query_esc, sizeof(query_esc));

    /* Build response IPs array */
    ips_json[0] = '\0';
    if (dns->response_ip_count > 0) {
        offset = 0;
        offset += snprintf(ips_json + offset, sizeof(ips_json) - offset, "[");

        for (i = 0; i < dns->response_ip_count && offset < (int)sizeof(ips_json) - 20; i++) {
            char ip_str[INET6_ADDRSTRLEN];
            format_ip_addr(&dns->response_ips[i], ip_str, sizeof(ip_str));

            if (i > 0) {
                offset += snprintf(ips_json + offset, sizeof(ips_json) - offset, ",");
            }
            offset += snprintf(ips_json + offset, sizeof(ips_json) - offset, "\"%s\"", ip_str);
        }
        offset += snprintf(ips_json + offset, sizeof(ips_json) - offset, "]");
    } else {
        strcpy(ips_json, "[]");
    }

    n = snprintf(buf, size,
                 "{\"type\":\"DNS\",\"timestamp\":%lu,"
                 "\"query_name\":\"%s\",\"query_type\":\"%s\","
                 "\"query_class\":%u,\"response_code\":\"%s\","
                 "\"response_ip_count\":%u,\"response_ips\":%s}",
                 dns->hdr.timestamp,
                 query_esc,
                 meta_dns_type_str(dns->query_type),
                 dns->query_class,
                 meta_dns_rcode_str(dns->response_code),
                 dns->response_ip_count,
                 ips_json);

    return n;
}

int meta_dns_to_log(const struct dpi_meta_dns *dns, char *buf, size_t size)
{
    char ts_buf[32];
    char ips_buf[256];
    int n, offset;
    uint16_t i;

    if (dns == NULL || buf == NULL || size == 0) {
        return -DPI_EINVAL;
    }

    dpi_time_format(dns->hdr.timestamp, ts_buf, sizeof(ts_buf));

    /* Build IP list */
    ips_buf[0] = '\0';
    if (dns->response_ip_count > 0) {
        offset = 0;
        for (i = 0; i < dns->response_ip_count && i < 4 && offset < (int)sizeof(ips_buf) - 50; i++) {
            char ip_str[INET6_ADDRSTRLEN];
            format_ip_addr(&dns->response_ips[i], ip_str, sizeof(ip_str));

            if (i > 0) {
                offset += snprintf(ips_buf + offset, sizeof(ips_buf) - offset, ",");
            }
            offset += snprintf(ips_buf + offset, sizeof(ips_buf) - offset, "%s", ip_str);
        }

        if (dns->response_ip_count > 4) {
            offset += snprintf(ips_buf + offset, sizeof(ips_buf) - offset, "...(+%u)",
                              dns->response_ip_count - 4);
        }
    }

    n = snprintf(buf, size,
                 "[%s] DNS query=%s type=%s rcode=%s answers=%u [%s]",
                 ts_buf,
                 dns->query_name,
                 meta_dns_type_str(dns->query_type),
                 meta_dns_rcode_str(dns->response_code),
                 dns->response_ip_count,
                 ips_buf[0] ? ips_buf : "none");

    return n;
}