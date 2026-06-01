/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_postgres.c - PostgreSQL Metadata Extraction Implementation
 *
 * PostgreSQL Protocol Reference:
 * https://www.postgresql.org/docs/current/protocol.html
 */

#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <arpa/inet.h>

#include <ndpi/ndpi_api.h>

#include "meta_postgres.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define POSTGRES_PORT       5432
#define POSTGRES_MIN_PKT_LEN 5

/* Protocol versions */
#define PG_PROTOCOL_3_0     196608  /* 3.0 */
#define PG_PROTOCOL_2_0     131072  /* 2.0 */

/* Frontend message types */
#define PG_MSG_QUERY        'Q'
#define PG_MSG_PARSE        'P'
#define PG_MSG_BIND         'B'
#define PG_MSG_EXECUTE      'E'
#define PG_MSG_DESCRIBE     'D'
#define PG_MSG_SYNC         'S'
#define PG_MSG_CLOSE        'C'
#define PG_MSG_TERMINATE    'X'
#define PG_MSG_COPY_DATA    'd'
#define PG_MSG_COPY_DONE    'c'
#define PG_MSG_COPY_FAIL    'f'

/* Backend message types */
#define PG_MSG_AUTH         'R'
#define PG_MSG_ERROR        'E'
#define PG_MSG_NOTICE       'N'
#define PG_MSG_PARAMETER    'S'
#define PG_MSG_BACKEND_KEY  'K'
#define PG_MSG_READY        'Z'
#define PG_MSG_ROW_DESC     'T'
#define PG_MSG_DATA_ROW     'D'
#define PG_MSG_COMPLETE     'C'
#define PG_MSG_EMPTY        'I'

/* ============================================================================
 * Sensitive SQL Keywords
 * ============================================================================ */

static const char *sensitive_keywords[] = {
    "DROP", "DELETE", "TRUNCATE", "GRANT", "REVOKE",
    "ALTER USER", "CREATE USER", "DROP USER",
    "ALTER ROLE", "CREATE ROLE", "DROP ROLE",
    "ALTER DATABASE", "CREATE DATABASE", "DROP DATABASE",
    "ALTER TABLE", "DROP TABLE",
    "COPY", "\\copy",
    NULL
};

/* ============================================================================
 * Message Type Strings
 * ============================================================================ */

static const char *msg_type_names[] = {
    [PG_MSG_QUERY] = "QUERY",
    [PG_MSG_PARSE] = "PARSE",
    [PG_MSG_BIND] = "BIND",
    [PG_MSG_EXECUTE] = "EXECUTE",
    [PG_MSG_DESCRIBE] = "DESCRIBE",
    [PG_MSG_SYNC] = "SYNC",
    [PG_MSG_CLOSE] = "CLOSE",
    [PG_MSG_TERMINATE] = "TERMINATE",
    [PG_MSG_COPY_DATA] = "COPY_DATA",
    [PG_MSG_COPY_DONE] = "COPY_DONE",
    [PG_MSG_COPY_FAIL] = "COPY_FAIL",
    [PG_MSG_AUTH] = "AUTH",
    [PG_MSG_ERROR] = "ERROR",
    [PG_MSG_NOTICE] = "NOTICE",
    [PG_MSG_PARAMETER] = "PARAMETER",
    [PG_MSG_BACKEND_KEY] = "BACKEND_KEY",
    [PG_MSG_READY] = "READY",
    [PG_MSG_ROW_DESC] = "ROW_DESC",
    [PG_MSG_DATA_ROW] = "DATA_ROW",
    [PG_MSG_COMPLETE] = "COMPLETE",
    [PG_MSG_EMPTY] = "EMPTY",
};

static const char *auth_method_names[] = {
    [DPI_PGSQL_AUTH_UNKNOWN] = "UNKNOWN",
    [DPI_PGSQL_AUTH_OK] = "OK",
    [DPI_PGSQL_AUTH_KERBEROS] = "KERBEROS_V4",
    [DPI_PGSQL_AUTH_KERBEROS5] = "KERBEROS_V5",
    [DPI_PGSQL_AUTH_CLEARTEXT] = "CLEARTEXT",
    [DPI_PGSQL_AUTH_MD5] = "MD5",
    [DPI_PGSQL_AUTH_GSS] = "GSSAPI",
    [DPI_PGSQL_AUTH_GSS_CONTINUE] = "GSSAPI_CONTINUE",
    [DPI_PGSQL_AUTH_SSPI] = "SSPI",
    [DPI_PGSQL_AUTH_SASL] = "SASL",
    [DPI_PGSQL_AUTH_SASL_CONTINUE] = "SASL_CONTINUE",
    [DPI_PGSQL_AUTH_SASL_FINAL] = "SASL_FINAL",
};

/* ============================================================================
 * Internal Helper Functions
 * ============================================================================ */

/**
 * @brief Safe string copy with length validation
 */
static void safe_strcpy(char *dest, const char *src, size_t dest_size)
{
    if (dest == NULL || src == NULL || dest_size == 0) {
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
 * @brief Safe string copy with length from buffer
 */
static void safe_memcpy(char *dest, const uint8_t *src, size_t src_len, size_t dest_size)
{
    if (dest == NULL || src == NULL || dest_size == 0) {
        return;
    }

    if (src_len >= dest_size) {
        src_len = dest_size - 1;
    }

    memcpy(dest, src, src_len);
    dest[src_len] = '\0';
}

/**
 * @brief Read 32-bit integer (big endian, PostgreSQL uses network byte order)
 */
static uint32_t read_uint32_be(const uint8_t *data)
{
    return ((uint32_t)data[0] << 24) |
           ((uint32_t)data[1] << 16) |
           ((uint32_t)data[2] << 8) |
           ((uint32_t)data[3]);
}

/**
 * @brief Read 16-bit integer (big endian)
 */
static uint16_t read_uint16_be(const uint8_t *data)
{
    return ((uint16_t)data[0] << 8) | ((uint16_t)data[1]);
}

/**
 * @brief Check if packet is PostgreSQL startup message
 */
static bool is_postgres_startup(const uint8_t *data, uint32_t data_len)
{
    if (data_len < 8) {
        return false;
    }

    uint32_t length = read_uint32_be(data);
    if (length < 8 || length > 10000) {
        return false;
    }

    uint32_t protocol = read_uint32_be(data + 4);
    return (protocol == PG_PROTOCOL_3_0 || protocol == PG_PROTOCOL_2_0);
}

/**
 * @brief Check if SSL request message
 */
static bool is_ssl_request(const uint8_t *data, uint32_t data_len)
{
    if (data_len < 8) {
        return false;
    }

    /* SSL request: length=8, code=80877103 */
    uint32_t length = read_uint32_be(data);
    uint32_t code = read_uint32_be(data + 4);

    return (length == 8 && code == 80877103);
}

/* ============================================================================
 * Startup Message Parser
 * ============================================================================ */

int meta_postgres_parse_startup(const uint8_t *data, uint32_t data_len,
                                 struct dpi_meta_postgres *postgres)
{
    if (data == NULL || postgres == NULL || data_len < 8) {
        return -DPI_EINVAL;
    }

    uint32_t length = read_uint32_be(data);
    uint32_t protocol = read_uint32_be(data + 4);

    /* Check protocol version */
    if (protocol != PG_PROTOCOL_3_0 && protocol != PG_PROTOCOL_2_0) {
        return -DPI_EINVAL;
    }

    /* Parse parameters: "name\0value\0name\0value\0...\0" */
    uint32_t offset = 8;  /* After length and protocol version */

    while (offset < data_len - 1) {
        /* Parameter name (null-terminated) */
        const char *param_name = (const char *)(data + offset);
        size_t name_len = strlen(param_name);

        if (name_len == 0) {
            break;  /* End of parameters */
        }

        offset += name_len + 1;
        if (offset >= data_len) {
            break;
        }

        /* Parameter value (null-terminated) */
        const char *param_value = (const char *)(data + offset);
        size_t value_len = strlen(param_value);

        /* Store relevant parameters */
        if (strcmp(param_name, "user") == 0) {
            safe_strcpy(postgres->username, param_value, sizeof(postgres->username));
        } else if (strcmp(param_name, "database") == 0) {
            safe_strcpy(postgres->database, param_value, sizeof(postgres->database));
        } else if (strcmp(param_name, "application_name") == 0) {
            safe_strcpy(postgres->application_name, param_value, sizeof(postgres->application_name));
        } else if (strcmp(param_name, "client_encoding") == 0) {
            safe_strcpy(postgres->client_encoding, param_value, sizeof(postgres->client_encoding));
        }

        offset += value_len + 1;
    }

    LOG_DEBUG("PostgreSQL startup: user=%s, db=%s, app=%s",
              postgres->username, postgres->database, postgres->application_name);

    return DPI_SUCCESS;
}

/* ============================================================================
 * Authentication Message Parser
 * ============================================================================ */

int meta_postgres_parse_auth(const uint8_t *data, uint32_t data_len,
                              struct dpi_meta_postgres *postgres)
{
    if (data == NULL || postgres == NULL || data_len < 9) {
        return -DPI_EINVAL;
    }

    /* Auth message: 'R' + length (4) + auth type (4) + optional data */
    if (data[0] != PG_MSG_AUTH) {
        return -DPI_EINVAL;
    }

    uint32_t length = read_uint32_be(data + 1);
    uint32_t auth_type = read_uint32_be(data + 5);

    postgres->msg_type = PG_MSG_AUTH;

    switch (auth_type) {
    case 0:  /* AuthenticationOk */
        postgres->auth_method = DPI_PGSQL_AUTH_OK;
        postgres->auth_success = 1;
        LOG_DEBUG("PostgreSQL auth OK");
        break;

    case 3:  /* AuthenticationCleartextPassword */
        postgres->auth_method = DPI_PGSQL_AUTH_CLEARTEXT;
        break;

    case 5:  /* AuthenticationMD5Password */
        postgres->auth_method = DPI_PGSQL_AUTH_MD5;
        /* Salt follows (4 bytes) */
        break;

    case 7:  /* AuthenticationGSS */
        postgres->auth_method = DPI_PGSQL_AUTH_GSS;
        break;

    case 8:  /* AuthenticationGSSContinue */
        postgres->auth_method = DPI_PGSQL_AUTH_GSS_CONTINUE;
        break;

    case 9:  /* AuthenticationSSPI */
        postgres->auth_method = DPI_PGSQL_AUTH_SSPI;
        break;

    case 10: /* AuthenticationSASL */
        postgres->auth_method = DPI_PGSQL_AUTH_SASL;
        /* SASL mechanisms follow */
        break;

    case 11: /* AuthenticationSASLContinue */
        postgres->auth_method = DPI_PGSQL_AUTH_SASL_CONTINUE;
        break;

    case 12: /* AuthenticationSASLFinal */
        postgres->auth_method = DPI_PGSQL_AUTH_SASL_FINAL;
        break;

    default:
        postgres->auth_method = DPI_PGSQL_AUTH_UNKNOWN;
        break;
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Query Message Parser
 * ============================================================================ */

int meta_postgres_parse_query(const uint8_t *data, uint32_t data_len,
                               struct dpi_meta_postgres *postgres)
{
    if (data == NULL || postgres == NULL || data_len < 6) {
        return -DPI_EINVAL;
    }

    /* Query message: 'Q' + length (4) + query string + null */
    if (data[0] != PG_MSG_QUERY) {
        return -DPI_EINVAL;
    }

    uint32_t length = read_uint32_be(data + 1);
    postgres->msg_type = PG_MSG_QUERY;

    /* Query string starts at offset 5, ends with null byte */
    if (length > 5 && length <= data_len) {
        uint32_t query_len = length - 5;  /* Length field - 4 - null byte */
        if (query_len > 0 && data[5 + query_len - 1] == '\0') {
            query_len--;  /* Exclude null terminator */
        }

        safe_memcpy(postgres->query, data + 5, query_len, sizeof(postgres->query));

        /* Detect sensitive operations */
        postgres->sensitive_op = meta_postgres_is_sensitive_query(postgres->query) ? 1 : 0;

        /* Extract table name */
        meta_postgres_extract_table(postgres->query, postgres->table, sizeof(postgres->table));

        LOG_DEBUG("PostgreSQL query: %s (sensitive=%d)", postgres->query, postgres->sensitive_op);
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Parameter Status Parser
 * ============================================================================ */

int meta_postgres_parse_parameter(const uint8_t *data, uint32_t data_len,
                                  struct dpi_meta_postgres *postgres)
{
    if (data == NULL || postgres == NULL || data_len < 6) {
        return -DPI_EINVAL;
    }

    /* ParameterStatus: 'S' + length (4) + name + null + value + null */
    if (data[0] != PG_MSG_PARAMETER) {
        return -DPI_EINVAL;
    }

    uint32_t length = read_uint32_be(data + 1);
    uint32_t offset = 5;  /* After type and length */

    /* Parameter name */
    if (offset >= data_len) {
        return -DPI_EINVAL;
    }

    const char *name = (const char *)(data + offset);
    size_t name_len = strlen(name);
    offset += name_len + 1;

    if (offset >= data_len) {
        return -DPI_EINVAL;
    }

    /* Parameter value */
    const char *value = (const char *)(data + offset);

    /* Store relevant parameters */
    if (strcmp(name, "server_version") == 0) {
        safe_strcpy(postgres->server_version, value, sizeof(postgres->server_version));
    } else if (strcmp(name, "client_encoding") == 0) {
        safe_strcpy(postgres->client_encoding, value, sizeof(postgres->client_encoding));
    }

    LOG_DEBUG("PostgreSQL parameter: %s=%s", name, value);

    return DPI_SUCCESS;
}

/* ============================================================================
 * Error Response Parser
 * ============================================================================ */

int meta_postgres_parse_error(const uint8_t *data, uint32_t data_len,
                               struct dpi_meta_postgres *postgres)
{
    if (data == NULL || postgres == NULL || data_len < 6) {
        return -DPI_EINVAL;
    }

    /* ErrorResponse: 'E' + length (4) + fields (type + value + null) + null */
    if (data[0] != PG_MSG_ERROR) {
        return -DPI_EINVAL;
    }

    postgres->msg_type = PG_MSG_ERROR;
    postgres->auth_success = 0;

    uint32_t offset = 5;  /* After type and length */

    /* Parse error fields */
    while (offset < data_len && data[offset] != '\0') {
        uint8_t field_type = data[offset];
        offset++;

        if (offset >= data_len) {
            break;
        }

        const char *field_value = (const char *)(data + offset);
        size_t value_len = strlen(field_value);

        /* Field types:
         * S = Severity, V = Severity (local), C = Code, M = Message
         * D = Detail, H = Hint, P = Position, W = Where
         */
        if (field_type == 'M') {
            safe_strcpy(postgres->error_message, field_value, sizeof(postgres->error_message));
        }

        offset += value_len + 1;
    }

    LOG_DEBUG("PostgreSQL error: %s", postgres->error_message);

    return DPI_SUCCESS;
}

/* ============================================================================
 * Backend Key Data Parser
 * ============================================================================ */

int meta_postgres_parse_backend_key(const uint8_t *data, uint32_t data_len,
                                     struct dpi_meta_postgres *postgres)
{
    if (data == NULL || postgres == NULL || data_len < 13) {
        return -DPI_EINVAL;
    }

    /* BackendKeyData: 'K' + length (4) + PID (4) + key (4) */
    if (data[0] != PG_MSG_BACKEND_KEY) {
        return -DPI_EINVAL;
    }

    postgres->msg_type = PG_MSG_BACKEND_KEY;
    postgres->backend_pid = read_uint32_be(data + 5);
    postgres->backend_key = read_uint32_be(data + 9);

    LOG_DEBUG("PostgreSQL backend key: PID=%u, key=%u",
              postgres->backend_pid, postgres->backend_key);

    return DPI_SUCCESS;
}

/* ============================================================================
 * Sensitive Operation Detection
 * ============================================================================ */

bool meta_postgres_is_sensitive_query(const char *query)
{
    if (query == NULL || *query == '\0') {
        return false;
    }

    /* Skip leading whitespace */
    while (isspace((unsigned char)*query)) {
        query++;
    }

    /* Check for sensitive keywords */
    for (int i = 0; sensitive_keywords[i] != NULL; i++) {
        const char *keyword = sensitive_keywords[i];
        size_t kw_len = strlen(keyword);

        if (strncasecmp(query, keyword, kw_len) == 0) {
            return true;
        }
    }

    /* Check for COPY ... TO (file export) */
    const char *copy_pos = strcasestr(query, "COPY ");
    if (copy_pos) {
        if (strcasestr(copy_pos, " TO ")) {
            return true;
        }
    }

    return false;
}

int meta_postgres_extract_table(const char *query, char *table, size_t table_size)
{
    if (query == NULL || table == NULL || table_size == 0) {
        return -DPI_EINVAL;
    }

    table[0] = '\0';

    /* Skip leading whitespace */
    while (isspace((unsigned char)*query)) {
        query++;
    }

    const char *from_pos = strcasestr(query, " FROM ");
    const char *into_pos = strcasestr(query, " INTO ");
    const char *update_pos = strcasestr(query, "UPDATE ");
    const char *table_pos = strcasestr(query, "TABLE ");
    const char *alter_pos = strcasestr(query, "ALTER ");

    const char *table_start = NULL;

    if (from_pos) {
        table_start = from_pos + 6;  /* " FROM " */
    } else if (into_pos) {
        table_start = into_pos + 6;  /* " INTO " */
    } else if (update_pos) {
        table_start = update_pos + 7;  /* "UPDATE " */
    } else if (table_pos) {
        table_start = table_pos + 6;  /* "TABLE " */
    } else if (alter_pos) {
        table_start = alter_pos + 6;  /* "ALTER " */
    }

    if (table_start == NULL) {
        return -DPI_ENOENT;
    }

    /* Skip whitespace */
    while (isspace((unsigned char)*table_start)) {
        table_start++;
    }

    /* Skip "TABLE " if present after ALTER/DROP */
    if (strncasecmp(table_start, "TABLE ", 6) == 0) {
        table_start += 6;
        while (isspace((unsigned char)*table_start)) {
            table_start++;
        }
    }

    /* Skip schema prefix if present (schema.table) */
    const char *dot = strchr(table_start, '.');
    if (dot) {
        table_start = dot + 1;
    }

    /* Extract table name */
    size_t i;
    for (i = 0; i < table_size - 1; i++) {
        char c = table_start[i];
        if (c == '\0' || isspace((unsigned char)c) || c == ',' || c == ';' || c == '(') {
            break;
        }
        table[i] = c;
    }
    table[i] = '\0';

    return (i > 0) ? DPI_SUCCESS : -DPI_ENOENT;
}

/* ============================================================================
 * nDPI Integration
 * ============================================================================ */

int meta_postgres_extract(struct ndpi_flow_struct *ndpi_flow,
                           struct dpi_meta_postgres *postgres)
{
    if (ndpi_flow == NULL || postgres == NULL) {
        return -DPI_EINVAL;
    }

    /* nDPI 5.0 stores PostgreSQL data */
    if (ndpi_flow->host_server_name[0] != '\0') {
        safe_strcpy(postgres->server_version, ndpi_flow->host_server_name,
                     sizeof(postgres->server_version));
    }

    return DPI_SUCCESS;
}

bool meta_postgres_has_data(const struct ndpi_flow_struct *ndpi_flow)
{
    if (ndpi_flow == NULL) {
        return false;
    }

    return (ndpi_flow->detected_protocol_stack[0] == NDPI_PROTOCOL_POSTGRES);
}

/* ============================================================================
 * Packet Processing
 * ============================================================================ */

int meta_postgres_process_packet(const uint8_t *payload, uint32_t payload_len,
                                  bool is_from_client, struct dpi_meta_postgres *postgres)
{
    if (payload == NULL || postgres == NULL || payload_len < POSTGRES_MIN_PKT_LEN) {
        return -DPI_EINVAL;
    }

    if (is_from_client) {
        /* Check for startup message (no message type byte) */
        if (is_postgres_startup(payload, payload_len)) {
            return meta_postgres_parse_startup(payload, payload_len, postgres);
        }

        /* Check for SSL request */
        if (is_ssl_request(payload, payload_len)) {
            postgres->ssl_used = 1;
            LOG_DEBUG("PostgreSQL SSL request detected");
            return DPI_SUCCESS;
        }

        /* Regular frontend messages start with message type byte */
        uint8_t msg_type = payload[0];

        switch (msg_type) {
        case PG_MSG_QUERY:
            return meta_postgres_parse_query(payload, payload_len, postgres);

        case PG_MSG_PARSE:
            postgres->msg_type = PG_MSG_PARSE;
            postgres->is_prepared = 1;
            return DPI_SUCCESS;

        case PG_MSG_BIND:
        case PG_MSG_EXECUTE:
        case PG_MSG_DESCRIBE:
        case PG_MSG_SYNC:
        case PG_MSG_CLOSE:
            postgres->msg_type = msg_type;
            return DPI_SUCCESS;

        case PG_MSG_TERMINATE:
            postgres->msg_type = PG_MSG_TERMINATE;
            LOG_DEBUG("PostgreSQL connection terminated");
            return DPI_SUCCESS;

        case PG_MSG_COPY_DATA:
        case PG_MSG_COPY_DONE:
        case PG_MSG_COPY_FAIL:
            postgres->msg_type = msg_type;
            return DPI_SUCCESS;

        default:
            postgres->msg_type = msg_type;
            break;
        }
    } else {
        /* Backend messages */
        uint8_t msg_type = payload[0];

        switch (msg_type) {
        case PG_MSG_AUTH:
            return meta_postgres_parse_auth(payload, payload_len, postgres);

        case PG_MSG_PARAMETER:
            return meta_postgres_parse_parameter(payload, payload_len, postgres);

        case PG_MSG_BACKEND_KEY:
            return meta_postgres_parse_backend_key(payload, payload_len, postgres);

        case PG_MSG_ERROR:
            return meta_postgres_parse_error(payload, payload_len, postgres);

        case PG_MSG_READY:
            postgres->msg_type = PG_MSG_READY;
            /* Connection is ready for next query */
            return DPI_SUCCESS;

        case PG_MSG_COMPLETE:
            postgres->msg_type = PG_MSG_COMPLETE;
            return DPI_SUCCESS;

        case PG_MSG_NOTICE:
        case PG_MSG_ROW_DESC:
        case PG_MSG_DATA_ROW:
        case PG_MSG_EMPTY:
            postgres->msg_type = msg_type;
            return DPI_SUCCESS;

        default:
            postgres->msg_type = msg_type;
            break;
        }
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Output Functions
 * ============================================================================ */

const char *meta_postgres_msg_type_name(uint8_t msg_type)
{
    /* Use static array for printable characters */
    static char unknown[8];

    if (msg_type >= 0 && msg_type < 128) {
        const char *name = msg_type_names[msg_type];
        if (name) {
            return name;
        }
    }

    snprintf(unknown, sizeof(unknown), "0x%02X", msg_type);
    return unknown;
}

const char *meta_postgres_auth_method_str(enum dpi_pgsql_auth_method method)
{
    if (method < sizeof(auth_method_names) / sizeof(auth_method_names[0])) {
        return auth_method_names[method];
    }
    return "UNKNOWN";
}

int meta_postgres_to_json(const struct dpi_meta_postgres *postgres, char *buf, size_t size)
{
    if (postgres == NULL || buf == NULL || size == 0) {
        return 0;
    }

    int n = snprintf(buf, size,
        "{"
        "\"type\":\"postgresql\","
        "\"timestamp\":%llu,"
        "\"flow_id\":%llu,"
        "\"username\":\"%s\","
        "\"database\":\"%s\","
        "\"server_version\":\"%s\","
        "\"application_name\":\"%s\","
        "\"backend_pid\":%u,"
        "\"backend_key\":%u,"
        "\"msg_type\":\"%s\","
        "\"query\":\"%s\","
        "\"table\":\"%s\","
        "\"auth_method\":\"%s\","
        "\"auth_success\":%s,"
        "\"ssl_used\":%s,"
        "\"sensitive_op\":%s"
        "}",
        (unsigned long long)postgres->hdr.timestamp,
        (unsigned long long)postgres->hdr.flow_id,
        postgres->username,
        postgres->database,
        postgres->server_version,
        postgres->application_name,
        postgres->backend_pid,
        postgres->backend_key,
        meta_postgres_msg_type_name(postgres->msg_type),
        postgres->query,
        postgres->table,
        meta_postgres_auth_method_str(postgres->auth_method),
        postgres->auth_success ? "true" : "false",
        postgres->ssl_used ? "true" : "false",
        postgres->sensitive_op ? "true" : "false"
    );

    return (n > 0 && (size_t)n < size) ? n : 0;
}

int meta_postgres_to_log(const struct dpi_meta_postgres *postgres, char *buf, size_t size)
{
    if (postgres == NULL || buf == NULL || size == 0) {
        return 0;
    }

    char timestamp[32];
    dpi_time_format(postgres->hdr.timestamp, timestamp, sizeof(timestamp));

    int n = snprintf(buf, size,
        "[%s] PostgreSQL user=%s db=%s pid=%u msg=%s query=\"%s\" sensitive=%d",
        timestamp,
        postgres->username[0] ? postgres->username : "-",
        postgres->database[0] ? postgres->database : "-",
        postgres->backend_pid,
        meta_postgres_msg_type_name(postgres->msg_type),
        postgres->query,
        postgres->sensitive_op
    );

    return (n > 0 && (size_t)n < size) ? n : 0;
}
