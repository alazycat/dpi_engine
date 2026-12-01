/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_postgres.c - PostgreSQL Metadata Extraction Implementation
 */

#include <stdio.h>
#include <string.h>

#include <ndpi/ndpi_api.h>
#include <ndpi/ndpi_protocol_ids.h>

#include "meta_postgres.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * Handler Interface Implementation
 * ============================================================================ */

int meta_postgres_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state)
{
    meta_postgres_state_t *postgres = (meta_postgres_state_t *)output;
    (void)state;

    if (ndpi_flow == NULL || postgres == NULL) return -DPI_EINVAL;
    memset(postgres, 0, sizeof(meta_postgres_state_t));

    if (ndpi_flow->host_server_name[0] != '\0') {
        dpi_strlcpy(postgres->server_version, ndpi_flow->host_server_name, sizeof(postgres->server_version));
    }

    return DPI_SUCCESS;
}

int meta_postgres_to_json(const void *meta, char *buf, size_t size)
{
    const meta_postgres_state_t *postgres = (const meta_postgres_state_t *)meta;
    char user_esc[128], db_esc[128], query_esc[2048];
    int n;

    if (postgres == NULL || buf == NULL || size == 0) return -DPI_EINVAL;

    dpi_json_escape(postgres->username, user_esc, sizeof(user_esc));
    dpi_json_escape(postgres->database, db_esc, sizeof(db_esc));
    dpi_json_escape(postgres->query, query_esc, sizeof(query_esc));

    n = snprintf(buf, size,
                 "{\"type\":\"PostgreSQL\",\"username\":\"%s\",\"database\":\"%s\","
                 "\"server_version\":\"%s\",\"query\":\"%s\",\"backend_pid\":%u,"
                 "\"auth_success\":%u}",
                 user_esc, db_esc, postgres->server_version, query_esc,
                 postgres->backend_pid, postgres->auth_success);

    return n;
}

bool meta_postgres_has_data(const struct ndpi_flow_struct *ndpi_flow)
{
    if (ndpi_flow == NULL) return false;
    return (ndpi_flow->host_server_name[0] != '\0');
}

const char *meta_postgres_auth_method_str(pgsql_auth_method_t method)
{
    switch (method) {
        case PGSQL_AUTH_UNKNOWN: return "UNKNOWN";
        case PGSQL_AUTH_OK: return "OK";
        case PGSQL_AUTH_KERBEROS: return "KERBEROS";
        case PGSQL_AUTH_KERBEROS5: return "KERBEROS5";
        case PGSQL_AUTH_CLEARTEXT: return "CLEARTEXT";
        case PGSQL_AUTH_MD5: return "MD5";
        case PGSQL_AUTH_GSS: return "GSS";
        case PGSQL_AUTH_GSS_CONTINUE: return "GSS_CONTINUE";
        case PGSQL_AUTH_SSPI: return "SSPI";
        case PGSQL_AUTH_SASL: return "SASL";
        case PGSQL_AUTH_SASL_CONTINUE: return "SASL_CONTINUE";
        case PGSQL_AUTH_SASL_FINAL: return "SASL_FINAL";
        default: return "UNKNOWN";
    }
}

/* ============================================================================
 * Handler Registration
 * ============================================================================ */

static const metadata_handler_t postgres_handler = {
    .protocol_id = NDPI_PROTOCOL_POSTGRES,
    .metadata_type = META_TYPE_POSTGRES,
    .name = "PostgreSQL",
    .state_size = 0,
    .process_packet = NULL,
    .extract = meta_postgres_extract,
    .to_json = meta_postgres_to_json,
};

const metadata_handler_t *meta_postgres_get_handler(void)
{
    return &postgres_handler;
}
