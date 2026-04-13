/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * metadata_extract.c - Metadata Extraction Implementation
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <ndpi/ndpi_api.h>

#include "metadata_extract.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * Metadata Type Names
 * ============================================================================ */

static const char *meta_type_names[] = {
    [DPI_META_HTTP] = "HTTP",
    [DPI_META_TLS]  = "TLS",
    [DPI_META_DNS]  = "DNS",
    [DPI_META_SMTP] = "SMTP",
    [DPI_META_FTP]  = "FTP",
};

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

/**
 * @brief Safe string copy from nDPI data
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

/* ============================================================================
 * Public Functions
 * ============================================================================ */

int metadata_extract(dpi_engine_ctx_t *dpi_ctx,
                      struct ndpi_flow_struct *ndpi_flow,
                      uint16_t protocol_id,
                      metadata_result_t *result)
{
    int ret;

    if (dpi_ctx == NULL || ndpi_flow == NULL || result == NULL) {
        return -DPI_EINVAL;
    }

    memset(result, 0, sizeof(metadata_result_t));

    /* Determine metadata type based on protocol */
    result->type = metadata_type_for_protocol(protocol_id);

    if (result->type == 0) {
        return -DPI_E_META_TYPE;
    }

    /* Extract based on type */
    switch (result->type) {
    case DPI_META_HTTP:
        ret = metadata_extract_http(ndpi_flow, &result->data.http);
        break;
    case DPI_META_TLS:
        ret = metadata_extract_tls(ndpi_flow, &result->data.tls);
        break;
    case DPI_META_DNS:
        ret = metadata_extract_dns(ndpi_flow, &result->data.dns);
        break;
    default:
        return -DPI_E_META_TYPE;
    }

    if (ret == DPI_SUCCESS) {
        /* Fill common header */
        result->data.http.hdr.type = result->type;
        result->data.http.hdr.timestamp = time(NULL);
    }

    return ret;
}

int metadata_extract_http(struct ndpi_flow_struct *ndpi_flow,
                           struct dpi_meta_http *http)
{
    if (ndpi_flow == NULL || http == NULL) {
        return -DPI_EINVAL;
    }

    memset(http, 0, sizeof(struct dpi_meta_http));

    /* Extract HTTP fields from nDPI 5.0 API (directly in flow struct) */
    if (ndpi_flow->http.url != NULL) {
        safe_strcpy(http->url, ndpi_flow->http.url, sizeof(http->url));
    }

    if (ndpi_flow->http.host != NULL) {
        safe_strcpy(http->host, ndpi_flow->http.host, sizeof(http->host));
    }

    if (ndpi_flow->http.user_agent != NULL) {
        safe_strcpy(http->user_agent, ndpi_flow->http.user_agent,
                    sizeof(http->user_agent));
    }

    if (ndpi_flow->http.content_type != NULL) {
        safe_strcpy(http->content_type, ndpi_flow->http.content_type,
                    sizeof(http->content_type));
    }

    if (ndpi_flow->http.referer != NULL) {
        safe_strcpy(http->referer, ndpi_flow->http.referer,
                    sizeof(http->referer));
    }

    http->status_code = ndpi_flow->http.response_status_code;

    /* Convert method enum to string */
    switch (ndpi_flow->http.method) {
    case NDPI_HTTP_METHOD_GET:
        strcpy(http->method, "GET");
        break;
    case NDPI_HTTP_METHOD_POST:
        strcpy(http->method, "POST");
        break;
    case NDPI_HTTP_METHOD_PUT:
        strcpy(http->method, "PUT");
        break;
    case NDPI_HTTP_METHOD_DELETE:
        strcpy(http->method, "DELETE");
        break;
    case NDPI_HTTP_METHOD_HEAD:
        strcpy(http->method, "HEAD");
        break;
    case NDPI_HTTP_METHOD_OPTIONS:
        strcpy(http->method, "OPTIONS");
        break;
    case NDPI_HTTP_METHOD_PATCH:
        strcpy(http->method, "PATCH");
        break;
    case NDPI_HTTP_METHOD_CONNECT:
        strcpy(http->method, "CONNECT");
        break;
    case NDPI_HTTP_METHOD_TRACE:
        strcpy(http->method, "TRACE");
        break;
    default:
        strcpy(http->method, "UNKNOWN");
        break;
    }

    return DPI_SUCCESS;
}

int metadata_extract_tls(struct ndpi_flow_struct *ndpi_flow,
                          struct dpi_meta_tls *tls)
{
    if (ndpi_flow == NULL || tls == NULL) {
        return -DPI_EINVAL;
    }

    memset(tls, 0, sizeof(struct dpi_meta_tls));

    /* Extract TLS fields from nDPI 5.0 API */
    if (ndpi_flow->host_server_name[0] != '\0') {
        safe_strcpy(tls->sni, ndpi_flow->host_server_name, sizeof(tls->sni));
    }

    /* TLS version and cipher from protos.tls_quic union */
    if (ndpi_flow->protos.tls_quic.ssl_version != 0) {
        tls->tls_version = ndpi_flow->protos.tls_quic.ssl_version >> 8;
    }

    /* Cipher suite */
    tls->cipher_suite = ndpi_flow->protos.tls_quic.server_cipher;

    /* Certificate issuer/subject if available */
    if (ndpi_flow->protos.tls_quic.issuerDN != NULL) {
        safe_strcpy(tls->issuer, ndpi_flow->protos.tls_quic.issuerDN,
                    sizeof(tls->issuer));
    }

    if (ndpi_flow->protos.tls_quic.subjectDN != NULL) {
        safe_strcpy(tls->subject, ndpi_flow->protos.tls_quic.subjectDN,
                    sizeof(tls->subject));
    }

    return DPI_SUCCESS;
}

int metadata_extract_dns(struct ndpi_flow_struct *ndpi_flow,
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

        for (i = 0; i < ndpi_flow->protos.dns.num_rsp_addr &&
                    i < ARRAY_SIZE(dns->response_ips); i++) {
            /* rsp_addr is ndpi_ip_addr_t union, use ipv4 field for IPv4 */
            if (!ndpi_flow->protos.dns.is_rsp_addr_ipv6[i]) {
                dns->response_ips[i] = ndpi_flow->protos.dns.rsp_addr[i].ipv4;
            }
        }
    }

    return DPI_SUCCESS;
}

int metadata_to_json(const metadata_result_t *result, char *buf, size_t size)
{
    int n;

    if (result == NULL || buf == NULL || size == 0) {
        return -DPI_EINVAL;
    }

    switch (result->type) {
    case DPI_META_HTTP:
        n = snprintf(buf, size,
                     "{\"type\":\"HTTP\",\"timestamp\":%lu,"
                     "\"method\":\"%s\",\"url\":\"%s\",\"host\":\"%s\","
                     "\"user_agent\":\"%s\",\"content_type\":\"%s\","
                     "\"status_code\":%u}",
                     result->data.http.hdr.timestamp,
                     result->data.http.method,
                     result->data.http.url,
                     result->data.http.host,
                     result->data.http.user_agent,
                     result->data.http.content_type,
                     result->data.http.status_code);
        break;

    case DPI_META_TLS:
        n = snprintf(buf, size,
                     "{\"type\":\"TLS\",\"timestamp\":%lu,"
                     "\"sni\":\"%s\",\"tls_version\":\"%u\","
                     "\"cipher_suite\":%u}",
                     result->data.tls.hdr.timestamp,
                     result->data.tls.sni,
                     result->data.tls.tls_version,
                     result->data.tls.cipher_suite);
        break;

    case DPI_META_DNS:
        n = snprintf(buf, size,
                     "{\"type\":\"DNS\",\"timestamp\":%lu,"
                     "\"query_name\":\"%s\",\"query_type\":%u,"
                     "\"response_code\":%u,\"response_ip_count\":%u}",
                     result->data.dns.hdr.timestamp,
                     result->data.dns.query_name,
                     result->data.dns.query_type,
                     result->data.dns.response_code,
                     result->data.dns.response_ip_count);
        break;

    default:
        n = snprintf(buf, size, "{\"type\":\"UNKNOWN\"}");
        break;
    }

    return n;
}

int metadata_to_log(const metadata_result_t *result, char *buf, size_t size)
{
    int n;
    char ts_buf[32];

    if (result == NULL || buf == NULL || size == 0) {
        return -DPI_EINVAL;
    }

    dpi_time_format(result->data.http.hdr.timestamp, ts_buf, sizeof(ts_buf));

    switch (result->type) {
    case DPI_META_HTTP:
        n = snprintf(buf, size,
                     "[%s] HTTP %s %s host=%s ua=%s status=%u",
                     ts_buf,
                     result->data.http.method,
                     result->data.http.url,
                     result->data.http.host,
                     result->data.http.user_agent,
                     result->data.http.status_code);
        break;

    case DPI_META_TLS:
        n = snprintf(buf, size,
                     "[%s] TLS SNI=%s version=%u cipher=%u",
                     ts_buf,
                     result->data.tls.sni,
                     result->data.tls.tls_version,
                     result->data.tls.cipher_suite);
        break;

    case DPI_META_DNS:
        n = snprintf(buf, size,
                     "[%s] DNS query=%s type=%u rcode=%u answers=%u",
                     ts_buf,
                     result->data.dns.query_name,
                     result->data.dns.query_type,
                     result->data.dns.response_code,
                     result->data.dns.response_ip_count);
        break;

    default:
        n = snprintf(buf, size, "[%s] UNKNOWN", ts_buf);
        break;
    }

    return n;
}

bool metadata_has_extractable(uint16_t protocol_id)
{
    switch (protocol_id) {
    case NDPI_PROTOCOL_HTTP:
    case NDPI_PROTOCOL_TLS:          /* Includes HTTPS */
    case NDPI_PROTOCOL_DNS:
    case NDPI_PROTOCOL_MAIL_SMTP:    /* SMTP in nDPI 5.0 */
    case NDPI_PROTOCOL_FTP_CONTROL:  /* FTP control channel */
        return true;
    default:
        return false;
    }
}

enum dpi_meta_type metadata_type_for_protocol(uint16_t protocol_id)
{
    switch (protocol_id) {
    case NDPI_PROTOCOL_HTTP:
        return DPI_META_HTTP;
    case NDPI_PROTOCOL_TLS:          /* Includes HTTPS */
        return DPI_META_TLS;
    case NDPI_PROTOCOL_DNS:
        return DPI_META_DNS;
    case NDPI_PROTOCOL_MAIL_SMTP:    /* SMTP in nDPI 5.0 */
        return DPI_META_SMTP;
    case NDPI_PROTOCOL_FTP_CONTROL:  /* FTP control channel */
        return DPI_META_FTP;
    default:
        return 0;
    }
}

const char *metadata_type_name(enum dpi_meta_type type)
{
    if (type > 0 && type <= DPI_META_FTP) {
        return meta_type_names[type];
    }

    return "UNKNOWN";
}