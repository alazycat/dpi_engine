/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * metadata_extract.c - Metadata Extraction Dispatcher
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <ndpi/ndpi_api.h>

#include "metadata_extract.h"
#include "meta_http.h"
#include "meta_tls.h"
#include "meta_dns.h"
#include "meta_smtp.h"
#include "meta_ftp.h"
#include "meta_ssh.h"
#include "meta_mysql.h"
#include "meta_postgres.h"
#include "meta_redis.h"
#include "../dpi/protocols/proto_parser.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * Metadata Type Names
 * ============================================================================ */

static const char *meta_type_names[] = {
    [DPI_META_HTTP]     = "HTTP",
    [DPI_META_TLS]      = "TLS",
    [DPI_META_DNS]      = "DNS",
    [DPI_META_SMTP]     = "SMTP",
    [DPI_META_FTP]      = "FTP",
    [DPI_META_SSH]      = "SSH",
    [DPI_META_MYSQL]    = "MySQL",
    [DPI_META_POSTGRES] = "PostgreSQL",
    [DPI_META_REDIS]    = "Redis",
};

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

    /* Extract based on type - delegate to specialized modules */
    switch (result->type) {
    case DPI_META_HTTP:
        ret = meta_http_extract(ndpi_flow, &result->data.http);
        break;
    case DPI_META_TLS:
        ret = meta_tls_extract(ndpi_flow, &result->data.tls);
        break;
    case DPI_META_DNS:
        ret = meta_dns_extract(ndpi_flow, &result->data.dns);
        break;
    case DPI_META_SMTP:
        ret = meta_smtp_extract(ndpi_flow, &result->data.smtp);
        break;
    case DPI_META_FTP:
        ret = meta_ftp_extract(ndpi_flow, &result->data.ftp);
        break;
    case DPI_META_SSH:
        ret = meta_ssh_extract(ndpi_flow, &result->data.ssh);
        break;
    case DPI_META_MYSQL:
        ret = meta_mysql_extract(ndpi_flow, &result->data.mysql);
        break;
    case DPI_META_POSTGRES:
        ret = meta_postgres_extract(ndpi_flow, &result->data.postgres);
        break;
    case DPI_META_REDIS:
        ret = meta_redis_extract(ndpi_flow, &result->data.redis);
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

int metadata_to_json(const metadata_result_t *result, char *buf, size_t size)
{
    if (result == NULL || buf == NULL || size == 0) {
        return -DPI_EINVAL;
    }

    switch (result->type) {
    case DPI_META_HTTP:
        return meta_http_to_json(&result->data.http, buf, size);

    case DPI_META_TLS:
        return meta_tls_to_json(&result->data.tls, buf, size);

    case DPI_META_DNS:
        return meta_dns_to_json(&result->data.dns, buf, size);

    case DPI_META_SMTP:
        return meta_smtp_to_json(&result->data.smtp, buf, size);

    case DPI_META_FTP:
        return meta_ftp_to_json(&result->data.ftp, buf, size);

    case DPI_META_SSH:
        return meta_ssh_to_json(&result->data.ssh, buf, size);

    case DPI_META_MYSQL:
        return meta_mysql_to_json(&result->data.mysql, buf, size);

    case DPI_META_POSTGRES:
        return meta_postgres_to_json(&result->data.postgres, buf, size);

    case DPI_META_REDIS:
        return meta_redis_to_json(&result->data.redis, buf, size);

    default:
        return snprintf(buf, size, "{\"type\":\"UNKNOWN\"}");
    }
}

int metadata_to_log(const metadata_result_t *result, char *buf, size_t size)
{
    if (result == NULL || buf == NULL || size == 0) {
        return -DPI_EINVAL;
    }

    switch (result->type) {
    case DPI_META_HTTP:
        return meta_http_to_log(&result->data.http, buf, size);

    case DPI_META_TLS:
        return meta_tls_to_log(&result->data.tls, buf, size);

    case DPI_META_DNS:
        return meta_dns_to_log(&result->data.dns, buf, size);

    case DPI_META_SMTP:
        return meta_smtp_to_log(&result->data.smtp, buf, size);

    case DPI_META_FTP:
        return meta_ftp_to_log(&result->data.ftp, buf, size);

    case DPI_META_SSH:
        return meta_ssh_to_log(&result->data.ssh, buf, size);

    case DPI_META_MYSQL:
        return meta_mysql_to_log(&result->data.mysql, buf, size);

    case DPI_META_POSTGRES:
        return meta_postgres_to_log(&result->data.postgres, buf, size);

    case DPI_META_REDIS:
        return meta_redis_to_log(&result->data.redis, buf, size);

    default: {
        char ts_buf[32];
        dpi_time_format(result->data.http.hdr.timestamp, ts_buf, sizeof(ts_buf));
        return snprintf(buf, size, "[%s] UNKNOWN", ts_buf);
    }
    }
}

bool metadata_has_extractable(uint16_t protocol_id)
{
    switch (protocol_id) {
    case NDPI_PROTOCOL_HTTP:
    case NDPI_PROTOCOL_TLS:          /* Includes HTTPS */
    case NDPI_PROTOCOL_DNS:
    case NDPI_PROTOCOL_MAIL_SMTP:    /* SMTP in nDPI 5.0 */
    case NDPI_PROTOCOL_FTP_CONTROL:  /* FTP control channel */
    case NDPI_PROTOCOL_SSH:          /* SSH protocol */
    case NDPI_PROTOCOL_MYSQL:        /* MySQL database */
    case NDPI_PROTOCOL_POSTGRES:      /* PostgreSQL database */
        return true;
    case PROTO_CUSTOM_REDIS:          /* Redis (custom protocol) */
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
    case NDPI_PROTOCOL_SSH:          /* SSH protocol */
        return DPI_META_SSH;
    case NDPI_PROTOCOL_MYSQL:         /* MySQL database */
        return DPI_META_MYSQL;
    case NDPI_PROTOCOL_POSTGRES:      /* PostgreSQL database */
        return DPI_META_POSTGRES;
    case PROTO_CUSTOM_REDIS:          /* Redis (custom protocol) */
        return DPI_META_REDIS;
    default:
        return 0;
    }
}

const char *metadata_type_name(enum dpi_meta_type type)
{
    if (type > 0 && type <= DPI_META_REDIS) {
        return meta_type_names[type];
    }

    return "UNKNOWN";
}

/* ============================================================================
 * Protocol-Specific Wrapper Functions
 * ============================================================================ */

int metadata_extract_http(struct ndpi_flow_struct *ndpi_flow,
                           struct dpi_meta_http *http)
{
    if (ndpi_flow == NULL || http == NULL) {
        return -DPI_EINVAL;
    }

    return meta_http_extract(ndpi_flow, http);
}

int metadata_extract_tls(struct ndpi_flow_struct *ndpi_flow,
                          struct dpi_meta_tls *tls)
{
    if (ndpi_flow == NULL || tls == NULL) {
        return -DPI_EINVAL;
    }

    return meta_tls_extract(ndpi_flow, tls);
}

int metadata_extract_dns(struct ndpi_flow_struct *ndpi_flow,
                          struct dpi_meta_dns *dns)
{
    if (ndpi_flow == NULL || dns == NULL) {
        return -DPI_EINVAL;
    }

    return meta_dns_extract(ndpi_flow, dns);
}

int metadata_extract_smtp(struct ndpi_flow_struct *ndpi_flow,
                           struct dpi_meta_smtp *smtp)
{
    if (ndpi_flow == NULL || smtp == NULL) {
        return -DPI_EINVAL;
    }

    return meta_smtp_extract(ndpi_flow, smtp);
}

int metadata_extract_ftp(struct ndpi_flow_struct *ndpi_flow,
                          struct dpi_meta_ftp *ftp)
{
    if (ndpi_flow == NULL || ftp == NULL) {
        return -DPI_EINVAL;
    }

    return meta_ftp_extract(ndpi_flow, ftp);
}

int metadata_extract_ssh(struct ndpi_flow_struct *ndpi_flow,
                          struct dpi_meta_ssh *ssh)
{
    if (ndpi_flow == NULL || ssh == NULL) {
        return -DPI_EINVAL;
    }

    return meta_ssh_extract(ndpi_flow, ssh);
}

int metadata_extract_mysql(struct ndpi_flow_struct *ndpi_flow,
                            struct dpi_meta_mysql *mysql)
{
    if (ndpi_flow == NULL || mysql == NULL) {
        return -DPI_EINVAL;
    }

    return meta_mysql_extract(ndpi_flow, mysql);
}

int metadata_extract_postgres(struct ndpi_flow_struct *ndpi_flow,
                               struct dpi_meta_postgres *postgres)
{
    if (ndpi_flow == NULL || postgres == NULL) {
        return -DPI_EINVAL;
    }

    return meta_postgres_extract(ndpi_flow, postgres);
}

int metadata_extract_redis(struct ndpi_flow_struct *ndpi_flow,
                            struct dpi_meta_redis *redis)
{
    if (ndpi_flow == NULL || redis == NULL) {
        return -DPI_EINVAL;
    }

    return meta_redis_extract(ndpi_flow, redis);
}
