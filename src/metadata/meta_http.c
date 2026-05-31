/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_http.c - HTTP Metadata Extraction Implementation
 */

#include <stdio.h>
#include <string.h>

#include <ndpi/ndpi_api.h>

#include "meta_http.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * HTTP Method Strings
 * ============================================================================ */

static const char *http_method_strings[] = {
    [NDPI_HTTP_METHOD_UNKNOWN]  = "UNKNOWN",
    [NDPI_HTTP_METHOD_GET]       = "GET",
    [NDPI_HTTP_METHOD_POST]      = "POST",
    [NDPI_HTTP_METHOD_PUT]       = "PUT",
    [NDPI_HTTP_METHOD_DELETE]    = "DELETE",
    [NDPI_HTTP_METHOD_HEAD]      = "HEAD",
    [NDPI_HTTP_METHOD_OPTIONS]   = "OPTIONS",
    [NDPI_HTTP_METHOD_PATCH]     = "PATCH",
    [NDPI_HTTP_METHOD_CONNECT]   = "CONNECT",
    [NDPI_HTTP_METHOD_TRACE]     = "TRACE",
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
        } else {
            /* Skip non-printable characters */
        }
    }
    dest[j] = '\0';

    return (int)j;
}

/* ============================================================================
 * Public Functions
 * ============================================================================ */

int meta_http_extract(struct ndpi_flow_struct *ndpi_flow,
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
    ndpi_http_method_enum method = ndpi_flow->http.method;
    if (method >= 0 && method < (ndpi_http_method_enum)ARRAY_SIZE(http_method_strings)) {
        strcpy(http->method, http_method_strings[method]);
    } else {
        strcpy(http->method, "UNKNOWN");
    }

    LOG_DEBUG("HTTP extracted: method=%s, host=%s, status=%u",
              http->method, http->host, http->status_code);

    return DPI_SUCCESS;
}

bool meta_http_has_data(const struct ndpi_flow_struct *ndpi_flow)
{
    if (ndpi_flow == NULL) {
        return false;
    }

    /* Check if any HTTP field is populated */
    return (ndpi_flow->http.url != NULL ||
            ndpi_flow->http.host != NULL ||
            ndpi_flow->http.user_agent != NULL ||
            ndpi_flow->http.content_type != NULL ||
            ndpi_flow->http.method != NDPI_HTTP_METHOD_UNKNOWN);
}

const char *meta_http_method_str(ndpi_http_method_enum method)
{
    if (method >= 0 && method < (ndpi_http_method_enum)ARRAY_SIZE(http_method_strings)) {
        return http_method_strings[method];
    }
    return "UNKNOWN";
}

int meta_http_to_json(const struct dpi_meta_http *http, char *buf, size_t size)
{
    char url_esc[2048], host_esc[512], ua_esc[1024], ct_esc[256];
    int n;

    if (http == NULL || buf == NULL || size == 0) {
        return -DPI_EINVAL;
    }

    json_escape(http->url, url_esc, sizeof(url_esc));
    json_escape(http->host, host_esc, sizeof(host_esc));
    json_escape(http->user_agent, ua_esc, sizeof(ua_esc));
    json_escape(http->content_type, ct_esc, sizeof(ct_esc));

    n = snprintf(buf, size,
                 "{\"type\":\"HTTP\",\"timestamp\":%lu,"
                 "\"method\":\"%s\",\"url\":\"%s\",\"host\":\"%s\","
                 "\"user_agent\":\"%s\",\"content_type\":\"%s\","
                 "\"referer\":\"%s\",\"status_code\":%u}",
                 http->hdr.timestamp,
                 http->method,
                 url_esc,
                 host_esc,
                 ua_esc,
                 ct_esc,
                 http->referer,
                 http->status_code);

    return n;
}

int meta_http_to_log(const struct dpi_meta_http *http, char *buf, size_t size)
{
    char ts_buf[32];
    int n;

    if (http == NULL || buf == NULL || size == 0) {
        return -DPI_EINVAL;
    }

    dpi_time_format(http->hdr.timestamp, ts_buf, sizeof(ts_buf));

    n = snprintf(buf, size,
                 "[%s] HTTP %s %s host=%s ua=\"%s\" status=%u",
                 ts_buf,
                 http->method,
                 http->url,
                 http->host,
                 http->user_agent,
                 http->status_code);

    return n;
}
