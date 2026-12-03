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
#include "common/log.h"
#include "common/utils.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define MYSQL_HDR_LEN     4   /* payload_len(3, LE) + seq(1) */
#define PENDING_CAP       ((uint16_t)sizeof(((meta_mysql_state_t *)0)->pending))

/* ============================================================================
 * Frame Decoding
 * ============================================================================ */

static void mysql_parse_frame(meta_mysql_state_t *st, bool from_client)
{
    const uint8_t *p = st->pending + MYSQL_HDR_LEN;
    uint16_t plen = (uint16_t)(st->frame_need - MYSQL_HDR_LEN);

    if (plen < 1) {
        return;
    }

    if (!from_client) {
        /* Server greeting: protocol version byte, then the server
         * version string NUL-terminated, then the 4-byte thread id. */
        if (p[0] == 10 && plen > 2 && st->server_version[0] == '\0') {
            uint16_t vlen = 0;
            uint16_t copy_len;

            while (vlen < plen - 1 && p[1 + vlen] != '\0') {
                vlen++;
            }
            copy_len = vlen < (uint16_t)(sizeof(st->server_version) - 1)
                           ? vlen
                           : (uint16_t)(sizeof(st->server_version) - 1);
            memcpy(st->server_version, p + 1, copy_len);
            st->server_version[copy_len] = '\0';

            if (plen > (uint16_t)(2 + vlen + 4)) {
                const uint8_t *tid = p + 2 + vlen;

                st->connection_id = (uint32_t)tid[0] |
                                    ((uint32_t)tid[1] << 8) |
                                    ((uint32_t)tid[2] << 16) |
                                    ((uint32_t)tid[3] << 24);
            }
        }
        /* Other server payloads (OK/ERR/result sets) are not decoded in
         * the slim field set. */
        return;
    }

    /* Client command: first payload byte is the COM_ command. */
    st->command = p[0];
    if (p[0] == MYSQL_CMD_QUERY && plen > 1 && st->query[0] == '\0') {
        size_t avail = (size_t)(plen - 1);
        uint16_t copy_len = (uint16_t)((avail < sizeof(st->query) - 1)
                                           ? avail
                                           : sizeof(st->query) - 1);

        memcpy(st->query, p + 1, copy_len);
        st->query[copy_len] = '\0';
    }
}

/* Consume frame_need bytes, keeping trailing bytes of the next frame. */
static void mysql_consume_frame(meta_mysql_state_t *st)
{
    uint16_t remaining = (uint16_t)(st->pending_len - st->frame_need);

    if (remaining > 0) {
        memmove(st->pending, st->pending + st->frame_need, remaining);
    }
    st->pending_len = remaining;
    st->frame_need = 0;
}

int meta_mysql_process_packet(const uint8_t *payload, uint16_t payload_len,
                              bool is_from_client, void *state)
{
    meta_mysql_state_t *st = (meta_mysql_state_t *)state;
    uint16_t i;

    if (payload == NULL || st == NULL || payload_len == 0) {
        return -DPI_EINVAL;
    }

    for (i = 0; i < payload_len; i++) {
        if (st->pending_len >= PENDING_CAP) {
            st->pending_len = 0;
            st->frame_need = 0;
            continue;
        }

        st->pending[st->pending_len++] = payload[i];

        if (st->frame_need == 0 && st->pending_len >= MYSQL_HDR_LEN) {
            uint32_t len = (uint32_t)st->pending[0] |
                           ((uint32_t)st->pending[1] << 8) |
                           ((uint32_t)st->pending[2] << 16);

            st->frame_need = (uint16_t)(MYSQL_HDR_LEN + len);
            if (st->frame_need < MYSQL_HDR_LEN ||
                st->frame_need > PENDING_CAP) {
                /* Oversized or overflowing frame: drop and resync. */
                st->pending_len = 0;
                st->frame_need = 0;
                continue;
            }
        }

        if (st->frame_need > 0 && st->pending_len >= st->frame_need) {
            mysql_parse_frame(st, is_from_client);
            mysql_consume_frame(st);
        }
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Handler Interface Implementation
 * ============================================================================ */

int meta_mysql_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state)
{
    meta_mysql_state_t *out = (meta_mysql_state_t *)output;
    meta_mysql_state_t *st = (meta_mysql_state_t *)state;

    if (out == NULL) return -DPI_EINVAL;

    memset(out, 0, sizeof(meta_mysql_state_t));

    /* Prefer incrementally decoded state; keep the nDPI banner fallback
     * for flows detected before the parser was wired in. */
    if (st != NULL) {
        memcpy(out, st, sizeof(meta_mysql_state_t));
    } else if (ndpi_flow != NULL && ndpi_flow->host_server_name[0] != '\0') {
        dpi_strlcpy(out->server_version, ndpi_flow->host_server_name,
                    sizeof(out->server_version));
    }

    if (out->query[0] == '\0' && out->server_version[0] == '\0' &&
        out->command == 0) {
        /* Nothing useful yet; retry on later packets. */
        return -DPI_EINVAL;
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
    .state_size = sizeof(meta_mysql_state_t),
    .process_packet = meta_mysql_process_packet,
    .extract = meta_mysql_extract,
    .to_json = meta_mysql_to_json,
};

const metadata_handler_t *meta_mysql_get_handler(void)
{
    return &mysql_handler;
}
