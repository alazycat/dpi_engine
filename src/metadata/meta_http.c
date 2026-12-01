/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_http.c - HTTP Metadata Extraction Implementation
 */

#include <stdio.h>
#include <string.h>

#include <ndpi/ndpi_api.h>
#include <ndpi/ndpi_protocol_ids.h>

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
 * Handler Interface Implementation
 * ============================================================================ */

int meta_http_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state)
{
    meta_http_state_t *http = (meta_http_state_t *)output;

    (void)state;  /* HTTP doesn't use incremental state */

    if (ndpi_flow == NULL || http == NULL) {
        return -DPI_EINVAL;
    }

    memset(http, 0, sizeof(meta_http_state_t));

    /* Extract HTTP fields from nDPI 5.0 API */
    if (ndpi_flow->http.url != NULL) {
        dpi_strlcpy(http->url, ndpi_flow->http.url, sizeof(http->url));
    }

    if (ndpi_flow->host_server_name[0] != '\0') {
        dpi_strlcpy(http->host, ndpi_flow->host_server_name, sizeof(http->host));
    }

    if (ndpi_flow->http.user_agent != NULL) {
        dpi_strlcpy(http->user_agent, ndpi_flow->http.user_agent, sizeof(http->user_agent));
    }

    if (ndpi_flow->http.content_type != NULL) {
        dpi_strlcpy(http->content_type, ndpi_flow->http.content_type, sizeof(http->content_type));
    }

    if (ndpi_flow->http.referer != NULL) {
        dpi_strlcpy(http->referer, ndpi_flow->http.referer, sizeof(http->referer));
    }

    http->status_code = ndpi_flow->http.response_status_code;

    /* Extract method */
    if (ndpi_flow->http.method != NDPI_HTTP_METHOD_UNKNOWN) {
        dpi_strlcpy(http->method, http_method_strings[ndpi_flow->http.method],
                    sizeof(http->method));
    }

    LOG_DEBUG("HTTP extracted: url=%s, host=%s, method=%s",
              http->url, http->host, http->method);

    return DPI_SUCCESS;
}

int meta_http_to_json(const void *meta, char *buf, size_t size)
{
    const meta_http_state_t *http = (const meta_http_state_t *)meta;
    char url_esc[2048], host_esc[512], ua_esc[1024];
    char ct_esc[256], ref_esc[1024];
    int n;

    if (http == NULL || buf == NULL || size == 0) {
        return -DPI_EINVAL;
    }

    dpi_json_escape(http->url, url_esc, sizeof(url_esc));
    dpi_json_escape(http->host, host_esc, sizeof(host_esc));
    dpi_json_escape(http->user_agent, ua_esc, sizeof(ua_esc));
    dpi_json_escape(http->content_type, ct_esc, sizeof(ct_esc));
    dpi_json_escape(http->referer, ref_esc, sizeof(ref_esc));

    n = snprintf(buf, size,
                 "{\"type\":\"HTTP\","
                 "\"method\":\"%s\",\"url\":\"%s\",\"host\":\"%s\","
                 "\"user_agent\":\"%s\",\"content_type\":\"%s\","
                 "\"referer\":\"%s\",\"status_code\":%u}",
                 http->method, url_esc, host_esc,
                 ua_esc, ct_esc, ref_esc, http->status_code);

    return n;
}

bool meta_http_has_data(const struct ndpi_flow_struct *ndpi_flow)
{
    if (ndpi_flow == NULL) {
        return false;
    }
    return (ndpi_flow->http.url != NULL ||
            ndpi_flow->host_server_name[0] != '\0');
}

const char *meta_http_method_str(ndpi_http_method method)
{
    if (method >= 0 && method < (int)(sizeof(http_method_strings) / sizeof(http_method_strings[0]))) {
        return http_method_strings[method];
    }
    return "UNKNOWN";
}

/* ============================================================================
 * Handler Registration
 * ============================================================================ */

static const metadata_handler_t http_handler = {
    .protocol_id = NDPI_PROTOCOL_HTTP,
    .metadata_type = META_TYPE_HTTP,
    .name = "HTTP",
    .state_size = 0,  /* No incremental state */
    .process_packet = NULL,
    .extract = meta_http_extract,
    .to_json = meta_http_to_json,
};

const metadata_handler_t *meta_http_get_handler(void)
{
    return &http_handler;
}
