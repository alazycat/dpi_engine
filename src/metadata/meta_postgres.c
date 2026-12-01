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
#include "common/log.h"
#include "common/utils.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define PG_HDR_LEN     4     /* len(4, BE) minimum prefix */
#define PG_PROTO_V3    196608u   /* startup protocol version 3.0 */
#define PG_SSL_REQUEST 80877103u
#define PG_AUTH_OK     0u
#define PENDING_CAP    ((uint16_t)sizeof(((meta_postgres_state_t *)0)->pending))

/* ============================================================================
 * Message Decoding Helpers
 * ============================================================================ */

static uint32_t rd_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* Copy a NUL-terminated string (truncating) into dst. */
static void copy_cstr(const uint8_t *src, uint16_t maxlen, char *dst,
                      size_t dst_size)
{
    uint16_t len = 0;
    uint16_t copy_len;

    while (len < maxlen && src[len] != '\0') {
        len++;
    }
    copy_len = (uint16_t)((size_t)len < dst_size - 1 ? len : dst_size - 1);
    memcpy(dst, src, copy_len);
    dst[copy_len] = '\0';
}

static void pg_decode_auth_code(meta_postgres_state_t *st, uint32_t code)
{
    switch (code) {
        case 0:  st->auth_method = PGSQL_AUTH_OK; break;
        case 2:  st->auth_method = PGSQL_AUTH_KERBEROS5; break;
        case 3:  st->auth_method = PGSQL_AUTH_CLEARTEXT; break;
        case 4:  st->auth_method = PGSQL_AUTH_KERBEROS; break;
        case 5:  st->auth_method = PGSQL_AUTH_MD5; break;
        case 6:  st->auth_method = PGSQL_AUTH_GSS; break;
        case 7:  st->auth_method = PGSQL_AUTH_GSS_CONTINUE; break;
        case 8:  st->auth_method = PGSQL_AUTH_SSPI; break;
        case 10: st->auth_method = PGSQL_AUTH_SASL; break;
        case 11: st->auth_method = PGSQL_AUTH_SASL_CONTINUE; break;
        case 12: st->auth_method = PGSQL_AUTH_SASL_FINAL; break;
        default: st->auth_method = PGSQL_AUTH_UNKNOWN; break;
    }

    if (code == PG_AUTH_OK) {
        st->auth_success = 1;
    }
}

/* Startup message: len(4, already consumed as frame size) +
 * protocol_version(4) + NUL-separated parameter pairs. */
static void pg_parse_startup(meta_postgres_state_t *st)
{
    const uint8_t *p = st->pending + 4;
    uint16_t left = (uint16_t)(st->frame_need - 4);
    const char *key, *value;

    if (left < 4 || rd_be32(p) != PG_PROTO_V3) {
        return; /* SSLRequest or unknown protocol */
    }

    p += 4;
    left -= 4;

    while (left > 2 && st->database[0] == '\0') {
        uint16_t consumed = 0;

        key = (const char *)p;
        while (consumed < left && p[consumed] != '\0') {
            consumed++;
        }
        if (consumed >= left) {
            break;
        }
        consumed++; /* NUL */

        value = (const char *)(p + consumed);
        while (consumed < left && p[consumed] != '\0') {
            consumed++;
        }
        if (consumed >= left) {
            break;
        }
        consumed++; /* NUL */

        if (st->username[0] == '\0' && strcmp(key, "user") == 0) {
            dpi_strlcpy(st->username, value, sizeof(st->username));
        } else if (st->database[0] == '\0' && strcmp(key, "database") == 0) {
            dpi_strlcpy(st->database, value, sizeof(st->database));
        } else if (st->application_name[0] == '\0' &&
                   strcmp(key, "application_name") == 0) {
            dpi_strlcpy(st->application_name, value,
                        sizeof(st->application_name));
        }

        p += consumed;
        left -= consumed;
    }
}

/* ParameterStatus ('S'): name\0value\0 pairs; keep server_version only. */
static void pg_parse_parameter_status(meta_postgres_state_t *st,
                                      const uint8_t *p, uint16_t plen)
{
    uint16_t name_len = 0;

    while (name_len < plen && p[name_len] != '\0') {
        name_len++;
    }
    if (name_len == 0 || name_len + 1 >= plen) {
        return;
    }

    if (name_len == strlen("server_version") &&
        memcmp(p, "server_version", name_len) == 0) {
        copy_cstr(p + name_len + 1, (uint16_t)(plen - name_len - 1),
                  st->server_version, sizeof(st->server_version));
    }
}

static void pg_parse_message(meta_postgres_state_t *st, bool from_client)
{
    bool startup = from_client && st->frame_need >= 8 &&
                   rd_be32(st->pending + 4) == PG_PROTO_V3;
    uint8_t type;
    const uint8_t *p;
    uint16_t plen;

    if (startup) {
        pg_parse_startup(st);
        return;
    }

    /* Typed frame: type(1) + len(4, self-inclusive) + payload(len-4) */
    type = st->pending[0];
    p = st->pending + 5;
    plen = (uint16_t)(st->frame_need - 5);

    if (!from_client) {
        switch (type) {
            case 'R': /* Authentication */
                if (plen >= 4) {
                    pg_decode_auth_code(st, rd_be32(p));
                }
                break;
            case 'K': /* BackendKeyData */
                if (plen >= 8) {
                    st->backend_pid = rd_be32(p);
                    st->backend_key = rd_be32(p + 4);
                }
                break;
            case 'S': /* ParameterStatus */
                pg_parse_parameter_status(st, p, plen);
                break;
            case 'E': /* ErrorResponse */
                if (st->error_message[0] == '\0') {
                    copy_cstr(p, plen, st->error_message,
                              sizeof(st->error_message));
                }
                break;
            default:
                break;
        }
        return;
    }

    switch (type) {
        case 'Q': /* Simple query */
            if (st->query[0] == '\0') {
                copy_cstr(p, plen, st->query, sizeof(st->query));
            }
            break;
        case 'P': /* Parse (prepared statement) */
            st->is_prepared = 1;
            break;
        default:
            break;
    }
}

/* Consume frame_need bytes, keeping trailing bytes of the next message. */
static void pg_consume_frame(meta_postgres_state_t *st)
{
    uint16_t remaining = (uint16_t)(st->pending_len - st->frame_need);

    if (remaining > 0) {
        memmove(st->pending, st->pending + st->frame_need, remaining);
    }
    st->pending_len = remaining;
    st->frame_need = 0;
}

int meta_postgres_process_packet(const uint8_t *payload, uint16_t payload_len,
                                 bool is_from_client, void *state)
{
    meta_postgres_state_t *st = (meta_postgres_state_t *)state;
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

        /* Frame header resolution. Typed frames start with a printable
         * ASCII message type followed by len(4, BE, self-inclusive);
         * client pre-type frames (startup/SSLRequest) start with
         * len(4, BE) whose high byte is zero, followed by code(4). */
        if (st->frame_need == 0 && st->pending_len >= 5) {
            uint32_t first4 = rd_be32(st->pending);
            uint8_t b0 = st->pending[0];

            if (b0 >= 0x20 && b0 <= 0x7E) {
                /* Typed frame */
                uint32_t len = rd_be32(st->pending + 1);

                if (len < 4 || len > PENDING_CAP - 1) {
                    st->pending_len = 0; /* malformed/oversized, resync */
                    continue;
                }
                st->frame_need = (uint16_t)(len + 1); /* + type byte */
            } else if (is_from_client && b0 == 0) {
                /* Startup / SSLRequest: total size = first4 */
                if (first4 >= 8 && first4 <= PENDING_CAP) {
                    st->frame_need = (uint16_t)first4;
                } else {
                    st->pending_len = 0;
                    continue;
                }
            } else {
                /* Non-ASCII byte outside client pre-type frames: garbage */
                st->pending_len = 0;
                continue;
            }
        }

        if (st->frame_need > 0 && st->pending_len >= st->frame_need) {
            pg_parse_message(st, is_from_client);
            pg_consume_frame(st);
        }
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Handler Interface Implementation
 * ============================================================================ */

int meta_postgres_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state)
{
    meta_postgres_state_t *out = (meta_postgres_state_t *)output;
    meta_postgres_state_t *st = (meta_postgres_state_t *)state;

    if (out == NULL) return -DPI_EINVAL;

    memset(out, 0, sizeof(meta_postgres_state_t));

    if (st != NULL) {
        memcpy(out, st, sizeof(meta_postgres_state_t));
    } else if (ndpi_flow != NULL && ndpi_flow->host_server_name[0] != '\0') {
        dpi_strlcpy(out->server_version, ndpi_flow->host_server_name,
                    sizeof(out->server_version));
    }

    if (out->query[0] == '\0' && out->username[0] == '\0' &&
        out->database[0] == '\0' && out->server_version[0] == '\0' &&
        out->backend_pid == 0 && out->auth_success == 0) {
        /* Nothing useful yet; retry on later packets. */
        return -DPI_EINVAL;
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
    .state_size = sizeof(meta_postgres_state_t),
    .process_packet = meta_postgres_process_packet,
    .extract = meta_postgres_extract,
    .to_json = meta_postgres_to_json,
};

const metadata_handler_t *meta_postgres_get_handler(void)
{
    return &postgres_handler;
}
