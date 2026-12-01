/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_mysql.c - MySQL Metadata Extraction Implementation
 */

#include <stdio.h>
#include <string.h>

#include <ndpi/ndpi_api.h>
#include <ndpi/ndpi_protocol_ids.h>

#include "meta_mysql.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * Handler Interface Implementation
 * ============================================================================ */

int meta_mysql_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state)
{
    meta_mysql_state_t *mysql = (meta_mysql_state_t *)output;
    (void)state;

    if (ndpi_flow == NULL || mysql == NULL) return -DPI_EINVAL;
    memset(mysql, 0, sizeof(meta_mysql_state_t));

    if (ndpi_flow->host_server_name[0] != '\0') {
        dpi_strlcpy(mysql->server_version, ndpi_flow->host_server_name, sizeof(mysql->server_version));
    }

    return DPI_SUCCESS;
}

int meta_mysql_to_json(const void *meta, char *buf, size_t size)
{
    const meta_mysql_state_t *mysql = (const meta_mysql_state_t *)meta;
    char user_esc[128], db_esc[128], query_esc[2048];
    int n;

    if (mysql == NULL || buf == NULL || size == 0) return -DPI_EINVAL;

    dpi_json_escape(mysql->username, user_esc, sizeof(user_esc));
    dpi_json_escape(mysql->database, db_esc, sizeof(db_esc));
    dpi_json_escape(mysql->query, query_esc, sizeof(query_esc));

    n = snprintf(buf, size,
                 "{\"type\":\"MySQL\",\"username\":\"%s\",\"database\":\"%s\","
                 "\"server_version\":\"%s\",\"query\":\"%s\",\"connection_id\":%u,"
                 "\"auth_success\":%u}",
                 user_esc, db_esc, mysql->server_version, query_esc,
                 mysql->connection_id, mysql->auth_success);

    return n;
}

bool meta_mysql_has_data(const struct ndpi_flow_struct *ndpi_flow)
{
    if (ndpi_flow == NULL) return false;
    return (ndpi_flow->host_server_name[0] != '\0');
}

const char *meta_mysql_auth_method_str(mysql_auth_method_t method)
{
    switch (method) {
        case MYSQL_AUTH_UNKNOWN: return "UNKNOWN";
        case MYSQL_AUTH_NATIVE: return "mysql_native_password";
        case MYSQL_AUTH_SHA256: return "sha256_password";
        case MYSQL_AUTH_CACHING_SHA2: return "caching_sha2_password";
        case MYSQL_AUTH_CLEAR: return "mysql_clear_password";
        case MYSQL_AUTH_LDAP: return "mysql_ldap_authentication";
        case MYSQL_AUTH_PLUGIN: return "mysql_plugin_authentication";
        default: return "UNKNOWN";
    }
}

const char *meta_mysql_cmd_name(uint8_t cmd)
{
    switch (cmd) {
        case MYSQL_CMD_SLEEP: return "SLEEP";
        case MYSQL_CMD_QUIT: return "QUIT";
        case MYSQL_CMD_INIT_DB: return "INIT_DB";
        case MYSQL_CMD_QUERY: return "QUERY";
        case MYSQL_CMD_FIELD_LIST: return "FIELD_LIST";
        case MYSQL_CMD_CREATE_DB: return "CREATE_DB";
        case MYSQL_CMD_DROP_DB: return "DROP_DB";
        case MYSQL_CMD_REFRESH: return "REFRESH";
        case MYSQL_CMD_SHUTDOWN: return "SHUTDOWN";
        case MYSQL_CMD_STATISTICS: return "STATISTICS";
        case MYSQL_CMD_PROCESS_INFO: return "PROCESS_INFO";
        case MYSQL_CMD_CONNECT: return "CONNECT";
        case MYSQL_CMD_PROCESS_KILL: return "PROCESS_KILL";
        case MYSQL_CMD_DEBUG: return "DEBUG";
        case MYSQL_CMD_PING: return "PING";
        case MYSQL_CMD_TIME: return "TIME";
        case MYSQL_CMD_DELAYED_INSERT: return "DELAYED_INSERT";
        case MYSQL_CMD_CHANGE_USER: return "CHANGE_USER";
        case MYSQL_CMD_STMT_PREPARE: return "STMT_PREPARE";
        case MYSQL_CMD_STMT_EXECUTE: return "STMT_EXECUTE";
        case MYSQL_CMD_STMT_CLOSE: return "STMT_CLOSE";
        case MYSQL_CMD_STMT_RESET: return "STMT_RESET";
        case MYSQL_CMD_SET_OPTION: return "SET_OPTION";
        case MYSQL_CMD_STMT_FETCH: return "STMT_FETCH";
        case MYSQL_CMD_RESET_CONNECTION: return "RESET_CONNECTION";
        default: return "UNKNOWN";
    }
}

/* ============================================================================
 * Handler Registration
 * ============================================================================ */

static const metadata_handler_t mysql_handler = {
    .protocol_id = NDPI_PROTOCOL_MYSQL,
    .metadata_type = META_TYPE_MYSQL,
    .name = "MySQL",
    .state_size = 0,
    .process_packet = NULL,
    .extract = meta_mysql_extract,
    .to_json = meta_mysql_to_json,
};

const metadata_handler_t *meta_mysql_get_handler(void)
{
    return &mysql_handler;
}
