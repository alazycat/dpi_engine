/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_mysql.c - MySQL Metadata Extraction Implementation
 *
 * MySQL Protocol Reference:
 * https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_basic_packets.html
 */

#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <arpa/inet.h>

#include <ndpi/ndpi_api.h>

#include "meta_mysql.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define MYSQL_PORT          3306
#define MYSQL_HEADER_LEN    4
#define MYSQL_MIN_PKT_LEN   5

/* MySQL command codes */
#define MYSQL_CMD_SLEEP     0x00
#define MYSQL_CMD_QUIT      0x01
#define MYSQL_CMD_INIT_DB   0x02
#define MYSQL_CMD_QUERY     0x03
#define MYSQL_CMD_FIELD_LIST 0x04
#define MYSQL_CMD_CREATE_DB 0x05
#define MYSQL_CMD_DROP_DB   0x06
#define MYSQL_CMD_REFRESH   0x07
#define MYSQL_CMD_SHUTDOWN  0x08
#define MYSQL_CMD_STATISTICS 0x09
#define MYSQL_CMD_PROCESS_INFO 0x0A
#define MYSQL_CMD_CONNECT   0x0B
#define MYSQL_CMD_PROCESS_KILL 0x0C
#define MYSQL_CMD_DEBUG     0x0D
#define MYSQL_CMD_PING      0x0E
#define MYSQL_CMD_CHANGE_USER 0x11
#define MYSQL_CMD_BINLOG_DUMP 0x12
#define MYSQL_CMD_STMT_PREPARE 0x16
#define MYSQL_CMD_STMT_EXECUTE 0x17
#define MYSQL_CMD_STMT_CLOSE 0x19
#define MYSQL_CMD_RESET_CONNECTION 0x1F

/* MySQL response codes */
#define MYSQL_RESP_OK       0x00
#define MYSQL_RESP_ERROR    0xFF
#define MYSQL_RESP_EOF      0xFE

/* Capabilities flags */
#define MYSQL_CAP_SSL       0x00002000
#define MYSQL_CAP_PLUGIN_AUTH 0x00080000

/* ============================================================================
 * Sensitive SQL Keywords
 * ============================================================================ */

static const char *sensitive_keywords[] = {
    "DROP", "DELETE", "TRUNCATE", "GRANT", "REVOKE",
    "ALTER USER", "CREATE USER", "DROP USER",
    "LOAD_FILE", "INTO OUTFILE", "INTO DUMPFILE",
    "SHUTDOWN", "PROCESSLIST", "KILL",
    NULL
};

static const char *sensitive_tables[] = {
    "user", "users", "account", "accounts",
    "password", "passwd", "credential", "credentials",
    "admin", "administrator", "administrators",
    "order", "orders", "payment", "payments", "transaction", "transactions",
    "customer", "customers", "member", "members",
    NULL
};

/* ============================================================================
 * Command/Method Strings
 * ============================================================================ */

static const char *mysql_command_names[] = {
    [DPI_MYSQL_CMD_SLEEP] = "SLEEP",
    [DPI_MYSQL_CMD_QUIT] = "QUIT",
    [DPI_MYSQL_CMD_INIT_DB] = "INIT_DB",
    [DPI_MYSQL_CMD_QUERY] = "QUERY",
    [DPI_MYSQL_CMD_FIELD_LIST] = "FIELD_LIST",
    [DPI_MYSQL_CMD_CREATE_DB] = "CREATE_DB",
    [DPI_MYSQL_CMD_DROP_DB] = "DROP_DB",
    [DPI_MYSQL_CMD_REFRESH] = "REFRESH",
    [DPI_MYSQL_CMD_SHUTDOWN] = "SHUTDOWN",
    [DPI_MYSQL_CMD_STATISTICS] = "STATISTICS",
    [DPI_MYSQL_CMD_PROCESS_INFO] = "PROCESS_INFO",
    [DPI_MYSQL_CMD_CONNECT] = "CONNECT",
    [DPI_MYSQL_CMD_PROCESS_KILL] = "PROCESS_KILL",
    [DPI_MYSQL_CMD_DEBUG] = "DEBUG",
    [DPI_MYSQL_CMD_PING] = "PING",
    [DPI_MYSQL_CMD_TIME] = "TIME",
    [DPI_MYSQL_CMD_DELAYED_INSERT] = "DELAYED_INSERT",
    [DPI_MYSQL_CMD_CHANGE_USER] = "CHANGE_USER",
    [DPI_MYSQL_CMD_BINLOG_DUMP] = "BINLOG_DUMP",
    [DPI_MYSQL_CMD_TABLE_DUMP] = "TABLE_DUMP",
    [DPI_MYSQL_CMD_CONNECT_OUT] = "CONNECT_OUT",
    [DPI_MYSQL_CMD_REGISTER_SLAVE] = "REGISTER_SLAVE",
    [DPI_MYSQL_CMD_STMT_PREPARE] = "STMT_PREPARE",
    [DPI_MYSQL_CMD_STMT_EXECUTE] = "STMT_EXECUTE",
    [DPI_MYSQL_CMD_STMT_SEND_LONG_DATA] = "STMT_SEND_LONG_DATA",
    [DPI_MYSQL_CMD_STMT_CLOSE] = "STMT_CLOSE",
    [DPI_MYSQL_CMD_STMT_RESET] = "STMT_RESET",
    [DPI_MYSQL_CMD_SET_OPTION] = "SET_OPTION",
    [DPI_MYSQL_CMD_STMT_FETCH] = "STMT_FETCH",
    [31] = NULL,
    [DPI_MYSQL_CMD_RESET_CONNECTION] = "RESET_CONNECTION",
};

static const char *auth_method_strings[] = {
    [DPI_MYSQL_AUTH_UNKNOWN] = "UNKNOWN",
    [DPI_MYSQL_AUTH_NATIVE] = "mysql_native_password",
    [DPI_MYSQL_AUTH_SHA256] = "sha256_password",
    [DPI_MYSQL_AUTH_CACHING_SHA2] = "caching_sha2_password",
    [DPI_MYSQL_AUTH_CLEAR] = "mysql_clear_password",
    [DPI_MYSQL_AUTH_LDAP] = "authentication_ldap",
    [DPI_MYSQL_AUTH_PLUGIN] = "plugin",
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
 * @brief Check if packet is MySQL greeting (server -> client)
 */
static bool is_mysql_greeting(const uint8_t *data, uint32_t data_len)
{
    if (data_len < MYSQL_MIN_PKT_LEN) {
        return false;
    }

    /* Sequence ID must be 0 */
    if (data[3] != 0x00) {
        return false;
    }

    /* Protocol version should be 10 */
    if (data[4] != 0x0A) {
        return false;
    }

    /* Check version string format: digit.digit */
    const char *ver = (const char *)(data + 5);
    if (ver[0] >= '3' && ver[0] <= '9' && ver[1] == '.') {
        return true;
    }

    return false;
}

/**
 * @brief Read length-encoded integer
 */
static uint32_t read_lenenc_int(const uint8_t *data, uint32_t *offset, uint32_t max_len)
{
    if (*offset >= max_len) {
        return 0;
    }

    uint8_t first = data[*offset];
    (*offset)++;

    if (first < 0xFB) {
        return first;
    } else if (first == 0xFC) {
        if (*offset + 1 >= max_len) return 0;
        uint32_t val = data[*offset] | (data[*offset + 1] << 8);
        *offset += 2;
        return val;
    } else if (first == 0xFD) {
        if (*offset + 2 >= max_len) return 0;
        uint32_t val = data[*offset] | (data[*offset + 1] << 8) | (data[*offset + 2] << 16);
        *offset += 3;
        return val;
    } else if (first == 0xFE) {
        if (*offset + 7 >= max_len) return 0;
        uint64_t val = 0;
        for (int i = 0; i < 8; i++) {
            val |= ((uint64_t)data[*offset + i]) << (i * 8);
        }
        *offset += 8;
        return (uint32_t)val;
    }

    return 0;
}

/**
 * @brief Read length-encoded string
 */
static const char *read_lenenc_string(const uint8_t *data, uint32_t *offset,
                                       uint32_t max_len, uint32_t *str_len)
{
    if (*offset >= max_len) {
        *str_len = 0;
        return NULL;
    }

    uint32_t len = read_lenenc_int(data, offset, max_len);
    if (len == 0 || *offset + len > max_len) {
        *str_len = 0;
        return NULL;
    }

    *str_len = len;
    const char *str = (const char *)(data + *offset);
    *offset += len;

    return str;
}

/**
 * @brief Skip length-encoded string
 */
static void skip_lenenc_string(const uint8_t *data, uint32_t *offset, uint32_t max_len)
{
    uint32_t len;
    read_lenenc_string(data, offset, max_len, &len);
}

/**
 * @brief Determine auth method from plugin name
 */
static enum dpi_mysql_auth_method get_auth_method(const char *plugin)
{
    if (plugin == NULL || *plugin == '\0') {
        return DPI_MYSQL_AUTH_UNKNOWN;
    }

    if (strcmp(plugin, "mysql_native_password") == 0) {
        return DPI_MYSQL_AUTH_NATIVE;
    }
    if (strcmp(plugin, "sha256_password") == 0) {
        return DPI_MYSQL_AUTH_SHA256;
    }
    if (strcmp(plugin, "caching_sha2_password") == 0) {
        return DPI_MYSQL_AUTH_CACHING_SHA2;
    }
    if (strcmp(plugin, "mysql_clear_password") == 0) {
        return DPI_MYSQL_AUTH_CLEAR;
    }
    if (strncmp(plugin, "authentication_ldap", 18) == 0) {
        return DPI_MYSQL_AUTH_LDAP;
    }

    return DPI_MYSQL_AUTH_PLUGIN;
}

/* ============================================================================
 * Greeting Packet Parser (Server -> Client)
 * ============================================================================ */

int meta_mysql_parse_greeting(const uint8_t *data, uint32_t data_len,
                               struct dpi_meta_mysql *mysql)
{
    if (data == NULL || mysql == NULL || data_len < MYSQL_MIN_PKT_LEN) {
        return -DPI_EINVAL;
    }

    /* Skip header (4 bytes) and protocol version (1 byte) */
    uint32_t offset = 5;

    /* Read server version (null-terminated) */
    const char *version = (const char *)(data + offset);
    size_t ver_len = strlen(version);
    if (ver_len > 0 && ver_len < sizeof(mysql->server_version)) {
        safe_strcpy(mysql->server_version, version, sizeof(mysql->server_version));
    }
    offset += ver_len + 1;  /* +1 for null terminator */

    /* Read connection ID (4 bytes, little endian) */
    if (offset + 4 <= data_len) {
        mysql->connection_id = data[offset] | (data[offset + 1] << 8) |
                                 (data[offset + 2] << 16) | (data[offset + 3] << 24);
        offset += 4;
    }

    /* Skip auth plugin data part 1 (8 bytes) */
    offset += 8;

    /* Skip filler (1 byte) */
    offset += 1;

    /* Read capability flags lower (2 bytes) */
    uint16_t cap_flags_lower = 0;
    if (offset + 2 <= data_len) {
        cap_flags_lower = data[offset] | (data[offset + 1] << 8);
        offset += 2;
    }

    /* Read character set (1 byte) */
    offset += 1;

    /* Read status flags (2 bytes) */
    offset += 2;

    /* Read capability flags upper (2 bytes) */
    uint16_t cap_flags_upper = 0;
    if (offset + 2 <= data_len) {
        cap_flags_upper = data[offset] | (data[offset + 1] << 8);
        offset += 2;
    }

    uint32_t capabilities = cap_flags_lower | (cap_flags_upper << 16);

    /* Check SSL capability */
    mysql->ssl_enabled = (capabilities & MYSQL_CAP_SSL) ? 1 : 0;

    /* Read auth plugin data length (1 byte) if PLUGIN_AUTH is set */
    uint8_t auth_plugin_len = 0;
    if (capabilities & MYSQL_CAP_PLUGIN_AUTH) {
        if (offset < data_len) {
            auth_plugin_len = data[offset];
        }
        offset += 1;
    }

    /* Skip reserved bytes (10 bytes) */
    offset += 10;

    /* Auth plugin data part 2: max(13, auth_plugin_len - 8) bytes */
    if (auth_plugin_len > 8) {
        uint8_t auth_data_part2_len = auth_plugin_len - 8;
        if (auth_data_part2_len < 13) {
            auth_data_part2_len = 13;
        }
        if (offset + auth_data_part2_len <= data_len) {
            offset += auth_data_part2_len;
        }
    }

    /* Read auth plugin name if PLUGIN_AUTH is set */
    if (capabilities & MYSQL_CAP_PLUGIN_AUTH) {
        if (offset < data_len) {
            const char *plugin = (const char *)(data + offset);
            size_t plugin_len = strlen(plugin);
            if (plugin_len > 0 && plugin_len < sizeof(mysql->auth_plugin)) {
                safe_strcpy(mysql->auth_plugin, plugin, sizeof(mysql->auth_plugin));
                mysql->auth_method = get_auth_method(plugin);
            }
        }
    }

    LOG_DEBUG("MySQL greeting parsed: version=%s, conn_id=%u, ssl=%d",
              mysql->server_version, mysql->connection_id, mysql->ssl_enabled);

    return DPI_SUCCESS;
}

/* ============================================================================
 * Handshake Response Parser (Client -> Server)
 * ============================================================================ */

int meta_mysql_parse_handshake_response(const uint8_t *data, uint32_t data_len,
                                         struct dpi_meta_mysql *mysql)
{
    if (data == NULL || mysql == NULL || data_len < MYSQL_MIN_PKT_LEN) {
        return -DPI_EINVAL;
    }

    /* Skip header (4 bytes) */
    uint32_t offset = 4;

    /* Read capability flags (4 bytes) */
    uint32_t capabilities = 0;
    if (offset + 4 <= data_len) {
        capabilities = data[offset] | (data[offset + 1] << 8) |
                        (data[offset + 2] << 16) | (data[offset + 3] << 24);
        offset += 4;
    }

    /* Max packet size (4 bytes) - skip */
    offset += 4;

    /* Character set (1 byte) - skip */
    offset += 1;

    /* Reserved (23 bytes) - skip */
    offset += 23;

    /* Read username (null-terminated) */
    if (offset < data_len) {
        const char *username = (const char *)(data + offset);
        size_t username_len = strlen(username);
        if (username_len > 0 && username_len < sizeof(mysql->username)) {
            safe_strcpy(mysql->username, username, sizeof(mysql->username));
        }
        offset += username_len + 1;
    }

    /* Read auth response */
    if (offset < data_len) {
        uint8_t auth_resp_len = data[offset];
        offset += 1;

        if (auth_resp_len > 0) {
            offset += auth_resp_len;
        }
    }

    /* Read database name if CONNECT_WITH_DB is set */
    if (capabilities & 0x00000008) {
        if (offset < data_len) {
            const char *database = (const char *)(data + offset);
            size_t db_len = strlen(database);
            if (db_len > 0 && db_len < sizeof(mysql->database)) {
                safe_strcpy(mysql->database, database, sizeof(mysql->database));
            }
            offset += db_len + 1;
        }
    }

    /* Read auth plugin name if PLUGIN_AUTH is set */
    if (capabilities & MYSQL_CAP_PLUGIN_AUTH) {
        if (offset < data_len) {
            const char *plugin = (const char *)(data + offset);
            size_t plugin_len = strlen(plugin);
            if (plugin_len > 0 && plugin_len < sizeof(mysql->auth_plugin)) {
                safe_strcpy(mysql->auth_plugin, plugin, sizeof(mysql->auth_plugin));
                mysql->auth_method = get_auth_method(plugin);
            }
        }
    }

    LOG_DEBUG("MySQL handshake response: user=%s, db=%s",
              mysql->username, mysql->database);

    return DPI_SUCCESS;
}

/* ============================================================================
 * Command Packet Parser (Client -> Server)
 * ============================================================================ */

int meta_mysql_parse_command(const uint8_t *data, uint32_t data_len,
                              struct dpi_meta_mysql *mysql)
{
    if (data == NULL || mysql == NULL || data_len < MYSQL_MIN_PKT_LEN) {
        return -DPI_EINVAL;
    }

    /* Get packet length (3 bytes, little endian) */
    uint32_t pkt_len = data[0] | (data[1] << 8) | (data[2] << 16);

    /* Get command type */
    uint8_t cmd = data[4];
    mysql->command = cmd;

    /* Check for admin commands */
    if (cmd == MYSQL_CMD_SHUTDOWN || cmd == MYSQL_CMD_PROCESS_KILL ||
        cmd == MYSQL_CMD_PROCESS_INFO || cmd == MYSQL_CMD_REFRESH) {
        mysql->is_admin = 1;
    }

    /* Extract query for COM_QUERY */
    if (cmd == MYSQL_CMD_QUERY && pkt_len > 1) {
        uint32_t query_len = pkt_len - 1;
        const char *query = (const char *)(data + 5);

        safe_memcpy(mysql->query, (const uint8_t *)query, query_len,
                     sizeof(mysql->query));

        /* Check for sensitive operations */
        mysql->sensitive_op = meta_mysql_is_sensitive_query(mysql->query) ? 1 : 0;

        /* Extract table name */
        meta_mysql_extract_table(mysql->query, mysql->table, sizeof(mysql->table));

        LOG_DEBUG("MySQL query: %s (sensitive=%d)", mysql->query, mysql->sensitive_op);
    }

    /* Extract database name for COM_INIT_DB */
    if (cmd == MYSQL_CMD_INIT_DB && pkt_len > 1) {
        uint32_t db_len = pkt_len - 1;
        safe_memcpy(mysql->database, data + 5, db_len, sizeof(mysql->database));
        LOG_DEBUG("MySQL database change: %s", mysql->database);
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Response Packet Parser (Server -> Client)
 * ============================================================================ */

int meta_mysql_parse_response(const uint8_t *data, uint32_t data_len,
                               struct dpi_meta_mysql *mysql)
{
    if (data == NULL || mysql == NULL || data_len < MYSQL_MIN_PKT_LEN) {
        return -DPI_EINVAL;
    }

    uint8_t resp_type = data[4];

    switch (resp_type) {
    case MYSQL_RESP_OK:
        mysql->auth_success = 1;
        LOG_DEBUG("MySQL OK response");
        break;

    case MYSQL_RESP_ERROR:
        mysql->auth_success = 0;
        if (data_len >= 7) {
            mysql->error_code = data[5] | (data[6] << 8);
            LOG_DEBUG("MySQL error response: code=%u", mysql->error_code);
        }
        break;

    case MYSQL_RESP_EOF:
        LOG_DEBUG("MySQL EOF response");
        break;

    default:
        /* Result set or column definition */
        break;
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Sensitive Operation Detection
 * ============================================================================ */

bool meta_mysql_is_sensitive_query(const char *query)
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

    return false;
}

int meta_mysql_extract_table(const char *query, char *table, size_t table_size)
{
    if (query == NULL || table == NULL || table_size == 0) {
        return -DPI_EINVAL;
    }

    table[0] = '\0';

    /* Skip leading whitespace */
    while (isspace((unsigned char)*query)) {
        query++;
    }

    /* Common patterns:
     * SELECT ... FROM table ...
     * INSERT INTO table ...
     * UPDATE table SET ...
     * DELETE FROM table ...
     * DROP TABLE table
     */

    const char *from_pos = strcasestr(query, " FROM ");
    const char *into_pos = strcasestr(query, " INTO ");
    const char *update_pos = strcasestr(query, "UPDATE ");
    const char *table_pos = strcasestr(query, "TABLE ");

    const char *table_start = NULL;

    if (from_pos) {
        table_start = from_pos + 6;  /* " FROM " */
    } else if (into_pos) {
        table_start = into_pos + 6;  /* " INTO " */
    } else if (update_pos) {
        table_start = update_pos + 7;  /* "UPDATE " */
    } else if (table_pos) {
        table_start = table_pos + 6;  /* "TABLE " */
    }

    if (table_start == NULL) {
        return -DPI_ENOENT;
    }

    /* Skip whitespace */
    while (isspace((unsigned char)*table_start)) {
        table_start++;
    }

    /* Extract table name */
    size_t i;
    for (i = 0; i < table_size - 1; i++) {
        char c = table_start[i];
        if (c == '\0' || isspace((unsigned char)c) || c == ',' || c == ';') {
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

int meta_mysql_extract(struct ndpi_flow_struct *ndpi_flow,
                        struct dpi_meta_mysql *mysql)
{
    if (ndpi_flow == NULL || mysql == NULL) {
        return -DPI_EINVAL;
    }

    /* nDPI 5.0 stores MySQL data in host_server_name for version string */
    if (ndpi_flow->host_server_name[0] != '\0') {
        safe_strcpy(mysql->server_version, ndpi_flow->host_server_name,
                     sizeof(mysql->server_version));
    }

    /* Additional data may be available in flow->protos.mysql */
    /* Note: nDPI 5.0 structure may vary - check specific version */

    return DPI_SUCCESS;
}

bool meta_mysql_has_data(const struct ndpi_flow_struct *ndpi_flow)
{
    if (ndpi_flow == NULL) {
        return false;
    }

    /* Check if nDPI detected MySQL protocol */
    return (ndpi_flow->detected_protocol_stack[0] == NDPI_PROTOCOL_MYSQL);
}

/* ============================================================================
 * Packet Processing
 * ============================================================================ */

int meta_mysql_process_packet(const uint8_t *payload, uint32_t payload_len,
                               bool is_from_client, struct dpi_meta_mysql *mysql)
{
    if (payload == NULL || mysql == NULL || payload_len < MYSQL_MIN_PKT_LEN) {
        return -DPI_EINVAL;
    }

    if (is_from_client) {
        /* Could be handshake response or command */
        uint8_t seq = payload[3];

        if (seq == 0x01) {
            /* Likely handshake response */
            return meta_mysql_parse_handshake_response(payload, payload_len, mysql);
        } else {
            /* Likely command packet */
            return meta_mysql_parse_command(payload, payload_len, mysql);
        }
    } else {
        /* Server response */
        if (is_mysql_greeting(payload, payload_len)) {
            return meta_mysql_parse_greeting(payload, payload_len, mysql);
        } else {
            return meta_mysql_parse_response(payload, payload_len, mysql);
        }
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Output Functions
 * ============================================================================ */

const char *meta_mysql_cmd_name(uint8_t cmd)
{
    if (cmd < sizeof(mysql_command_names) / sizeof(mysql_command_names[0])) {
        const char *name = mysql_command_names[cmd];
        return name ? name : "UNKNOWN";
    }
    return "UNKNOWN";
}

const char *meta_mysql_auth_method_str(enum dpi_mysql_auth_method method)
{
    if (method < sizeof(auth_method_strings) / sizeof(auth_method_strings[0])) {
        return auth_method_strings[method];
    }
    return "UNKNOWN";
}

int meta_mysql_to_json(const struct dpi_meta_mysql *mysql, char *buf, size_t size)
{
    if (mysql == NULL || buf == NULL || size == 0) {
        return 0;
    }

    int n = snprintf(buf, size,
        "{"
        "\"type\":\"mysql\","
        "\"timestamp\":%llu,"
        "\"flow_id\":%llu,"
        "\"username\":\"%s\","
        "\"database\":\"%s\","
        "\"server_version\":\"%s\","
        "\"connection_id\":%u,"
        "\"command\":\"%s\","
        "\"query\":\"%s\","
        "\"table\":\"%s\","
        "\"error_code\":%u,"
        "\"auth_success\":%s,"
        "\"ssl_enabled\":%s,"
        "\"sensitive_op\":%s"
        "}",
        (unsigned long long)mysql->hdr.timestamp,
        (unsigned long long)mysql->hdr.flow_id,
        mysql->username,
        mysql->database,
        mysql->server_version,
        mysql->connection_id,
        meta_mysql_cmd_name(mysql->command),
        mysql->query,
        mysql->table,
        mysql->error_code,
        mysql->auth_success ? "true" : "false",
        mysql->ssl_enabled ? "true" : "false",
        mysql->sensitive_op ? "true" : "false"
    );

    return (n > 0 && (size_t)n < size) ? n : 0;
}

int meta_mysql_to_log(const struct dpi_meta_mysql *mysql, char *buf, size_t size)
{
    if (mysql == NULL || buf == NULL || size == 0) {
        return 0;
    }

    char timestamp[32];
    dpi_time_format(mysql->hdr.timestamp, timestamp, sizeof(timestamp));

    int n = snprintf(buf, size,
        "[%s] MySQL user=%s db=%s conn=%u cmd=%s query=\"%s\" sensitive=%d",
        timestamp,
        mysql->username[0] ? mysql->username : "-",
        mysql->database[0] ? mysql->database : "-",
        mysql->connection_id,
        meta_mysql_cmd_name(mysql->command),
        mysql->query,
        mysql->sensitive_op
    );

    return (n > 0 && (size_t)n < size) ? n : 0;
}
