/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_redis.c - Redis Metadata Extraction Implementation
 *
 * Redis RESP Protocol Reference:
 * https://redis.io/docs/reference/protocol-spec/
 */

#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <arpa/inet.h>

#include <ndpi/ndpi_api.h>

#include "meta_redis.h"
#include "../dpi/protocols/proto_parser.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define REDIS_PORT          6379
#define REDIS_MIN_PKT_LEN   4

/* RESP protocol types */
#define REDIS_TYPE_SIMPLE_STRING  '+'
#define REDIS_TYPE_ERROR          '-'
#define REDIS_TYPE_INTEGER        ':'
#define REDIS_TYPE_BULK_STRING    '$'
#define REDIS_TYPE_ARRAY          '*'

/* ============================================================================
 * Dangerous Commands
 * ============================================================================ */

/* Critical danger - data loss risk */
static const char *dangerous_commands_critical[] = {
    "FLUSHALL",     /* Delete all databases */
    "FLUSHDB",      /* Delete current database */
    "SHUTDOWN",     /* Stop server */
    "DEBUG",        /* Debug commands */
    "BGREWRITEAOF", /* AOF rewrite */
    "BGSAVE",       /* Background save */
    "SAVE",         /* Foreground save */
    "LASTSAVE",
    NULL
};

/* High danger - blocking or sensitive operations */
static const char *dangerous_commands_high[] = {
    "KEYS",         /* Blocking key scan */
    "CONFIG",       /* Configuration changes */
    "CLUSTER",      /* Cluster operations */
    "SLAVEOF",      /* Master/slave config */
    "REPLICAOF",    /* Replica config */
    "SYNC",         /* Replication sync */
    "PSYNC",
    "MONITOR",      /* Debug monitoring */
    "SCRIPT",       /* Lua script execution */
    "EVAL",         /* Execute Lua */
    "EVALSHA",
    "EXEC",         /* Transaction execute */
    "MULTI",        /* Transaction start */
    "WATCH",
    "UNWATCH",
    "CLIENT",       /* Client management */
    "SLOWLOG",      /* Slowlog access */
    "INFO",         /* Server info */
    "MEMORY",       /* Memory analysis */
    NULL
};

/* ============================================================================
 * Operation Type Strings
 * ============================================================================ */

static const char *op_type_strings[] = {
    [DPI_REDIS_OP_READ]   = "READ",
    [DPI_REDIS_OP_WRITE]  = "WRITE",
    [DPI_REDIS_OP_DELETE] = "DELETE",
    [DPI_REDIS_OP_ADMIN]  = "ADMIN",
    [DPI_REDIS_OP_TRANS]  = "TRANS",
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
 * @brief Convert string to uppercase in place
 */
static void str_toupper(char *str)
{
    for (; *str; str++) {
        *str = toupper((unsigned char)*str);
    }
}

/**
 * @brief Read RESP line ending (\r\n)
 */
static bool read_resp_line(const uint8_t *data, uint32_t data_len,
                            uint32_t *offset, const char **line_start, uint32_t *line_len)
{
    if (offset == NULL || data_len == 0) {
        return false;
    }

    uint32_t pos = *offset;
    *line_start = (const char *)(data + pos);

    /* Find \r\n */
    while (pos + 1 < data_len) {
        if (data[pos] == '\r' && data[pos + 1] == '\n') {
            *line_len = pos - *offset;
            *offset = pos + 2;
            return true;
        }
        pos++;
    }

    return false;
}

/**
 * @brief Read RESP integer
 */
static bool read_resp_int(const uint8_t *data, uint32_t data_len,
                          uint32_t *offset, int64_t *value)
{
    if (offset == NULL || data_len == 0) {
        return false;
    }

    uint32_t pos = *offset;
    int64_t val = 0;
    int sign = 1;

    if (pos >= data_len) {
        return false;
    }

    if (data[pos] == '-') {
        sign = -1;
        pos++;
    }

    while (pos < data_len && data[pos] >= '0' && data[pos] <= '9') {
        val = val * 10 + (data[pos] - '0');
        pos++;
    }

    /* Skip \r\n */
    if (pos + 1 < data_len && data[pos] == '\r' && data[pos + 1] == '\n') {
        pos += 2;
        *offset = pos;
        *value = sign * val;
        return true;
    }

    return false;
}

/* ============================================================================
 * Dangerous Command Detection
 * ============================================================================ */

bool meta_redis_is_dangerous_command(const char *command)
{
    if (command == NULL || *command == '\0') {
        return false;
    }

    /* Check critical commands */
    for (int i = 0; dangerous_commands_critical[i] != NULL; i++) {
        if (strcmp(command, dangerous_commands_critical[i]) == 0) {
            return true;
        }
    }

    /* Check high danger commands */
    for (int i = 0; dangerous_commands_high[i] != NULL; i++) {
        if (strcmp(command, dangerous_commands_high[i]) == 0) {
            return true;
        }
    }

    return false;
}

enum dpi_redis_op_type meta_redis_get_op_type(const char *command)
{
    if (command == NULL || *command == '\0') {
        return DPI_REDIS_OP_READ;
    }

    /* Read operations */
    if (strcmp(command, "GET") == 0 ||
        strcmp(command, "MGET") == 0 ||
        strcmp(command, "HGET") == 0 ||
        strcmp(command, "HMGET") == 0 ||
        strcmp(command, "HGETALL") == 0 ||
        strcmp(command, "LINDEX") == 0 ||
        strcmp(command, "LLEN") == 0 ||
        strcmp(command, "LRANGE") == 0 ||
        strcmp(command, "LPOP") == 0 ||
        strcmp(command, "RPOP") == 0 ||
        strcmp(command, "SISMEMBER") == 0 ||
        strcmp(command, "SMEMBERS") == 0 ||
        strcmp(command, "SCARD") == 0 ||
        strcmp(command, "ZSCORE") == 0 ||
        strcmp(command, "ZRANGE") == 0 ||
        strcmp(command, "ZCARD") == 0 ||
        strcmp(command, "TYPE") == 0 ||
        strcmp(command, "TTL") == 0 ||
        strcmp(command, "PTTL") == 0 ||
        strcmp(command, "EXISTS") == 0 ||
        strcmp(command, "STRLEN") == 0 ||
        strcmp(command, "GETRANGE") == 0 ||
        strcmp(command, "PING") == 0 ||
        strcmp(command, "DUMP") == 0) {
        return DPI_REDIS_OP_READ;
    }

    /* Write operations */
    if (strcmp(command, "SET") == 0 ||
        strcmp(command, "MSET") == 0 ||
        strcmp(command, "SETEX") == 0 ||
        strcmp(command, "SETNX") == 0 ||
        strcmp(command, "HSET") == 0 ||
        strcmp(command, "HMSET") == 0 ||
        strcmp(command, "HSETNX") == 0 ||
        strcmp(command, "LPUSH") == 0 ||
        strcmp(command, "RPUSH") == 0 ||
        strcmp(command, "LPUSHX") == 0 ||
        strcmp(command, "RPUSHX") == 0 ||
        strcmp(command, "LSET") == 0 ||
        strcmp(command, "SADD") == 0 ||
        strcmp(command, "ZADD") == 0 ||
        strcmp(command, "INCR") == 0 ||
        strcmp(command, "INCRBY") == 0 ||
        strcmp(command, "INCRBYFLOAT") == 0 ||
        strcmp(command, "DECR") == 0 ||
        strcmp(command, "DECRBY") == 0 ||
        strcmp(command, "APPEND") == 0 ||
        strcmp(command, "EXPIRE") == 0 ||
        strcmp(command, "EXPIREAT") == 0 ||
        strcmp(command, "PERSIST") == 0 ||
        strcmp(command, "RESTORE") == 0) {
        return DPI_REDIS_OP_WRITE;
    }

    /* Delete operations */
    if (strcmp(command, "DEL") == 0 ||
        strcmp(command, "UNLINK") == 0 ||
        strcmp(command, "HDEL") == 0 ||
        strcmp(command, "LREM") == 0 ||
        strcmp(command, "LTRIM") == 0 ||
        strcmp(command, "RPOP") == 0 ||
        strcmp(command, "SREM") == 0 ||
        strcmp(command, "ZREM") == 0 ||
        strcmp(command, "ZREMRANGEBYSCORE") == 0 ||
        strcmp(command, "ZREMRANGEBYRANK") == 0) {
        return DPI_REDIS_OP_DELETE;
    }

    /* Transaction operations */
    if (strcmp(command, "MULTI") == 0 ||
        strcmp(command, "EXEC") == 0 ||
        strcmp(command, "DISCARD") == 0 ||
        strcmp(command, "WATCH") == 0 ||
        strcmp(command, "UNWATCH") == 0) {
        return DPI_REDIS_OP_TRANS;
    }

    /* Admin operations */
    if (strcmp(command, "FLUSHALL") == 0 ||
        strcmp(command, "FLUSHDB") == 0 ||
        strcmp(command, "SHUTDOWN") == 0 ||
        strcmp(command, "CONFIG") == 0 ||
        strcmp(command, "CLUSTER") == 0 ||
        strcmp(command, "SLAVEOF") == 0 ||
        strcmp(command, "REPLICAOF") == 0 ||
        strcmp(command, "SAVE") == 0 ||
        strcmp(command, "BGSAVE") == 0 ||
        strcmp(command, "BGREWRITEAOF") == 0 ||
        strcmp(command, "DEBUG") == 0 ||
        strcmp(command, "SCRIPT") == 0 ||
        strcmp(command, "EVAL") == 0 ||
        strcmp(command, "EVALSHA") == 0 ||
        strcmp(command, "INFO") == 0 ||
        strcmp(command, "CLIENT") == 0 ||
        strcmp(command, "MONITOR") == 0 ||
        strcmp(command, "SLOWLOG") == 0 ||
        strcmp(command, "MEMORY") == 0 ||
        strcmp(command, "KEYS") == 0 ||
        strcmp(command, "SCAN") == 0 ||
        strcmp(command, "SSCAN") == 0 ||
        strcmp(command, "HSCAN") == 0 ||
        strcmp(command, "ZSCAN") == 0 ||
        strcmp(command, "SELECT") == 0 ||
        strcmp(command, "SWAPDB") == 0 ||
        strcmp(command, "MOVE") == 0 ||
        strcmp(command, "MIGRATE") == 0 ||
        strcmp(command, "SYNC") == 0 ||
        strcmp(command, "PSYNC") == 0) {
        return DPI_REDIS_OP_ADMIN;
    }

    return DPI_REDIS_OP_READ;
}

/* ============================================================================
 * Command Parser (RESP Array)
 * ============================================================================ */

int meta_redis_parse_command(const uint8_t *data, uint32_t data_len,
                              struct dpi_meta_redis *redis)
{
    if (data == NULL || redis == NULL || data_len < REDIS_MIN_PKT_LEN) {
        return -DPI_EINVAL;
    }

    /* Must start with array marker */
    if (data[0] != REDIS_TYPE_ARRAY) {
        return -DPI_EINVAL;
    }

    uint32_t offset = 1;

    /* Parse array count */
    int64_t array_count = 0;
    if (!read_resp_int(data, data_len, &offset, &array_count)) {
        return -DPI_EINVAL;
    }

    if (array_count <= 0 || array_count > 1000) {
        return -DPI_EINVAL;
    }

    redis->key_count = (uint32_t)array_count;

    /* Parse first bulk string (command) */
    if (offset >= data_len || data[offset] != REDIS_TYPE_BULK_STRING) {
        return -DPI_EINVAL;
    }

    offset++;  /* Skip $ */

    int64_t cmd_len = 0;
    if (!read_resp_int(data, data_len, &offset, &cmd_len)) {
        return -DPI_EINVAL;
    }

    if (cmd_len <= 0 || cmd_len > 32) {
        return -DPI_EINVAL;
    }

    /* Extract command */
    safe_memcpy(redis->command, data + offset, (uint32_t)cmd_len, sizeof(redis->command));
    str_toupper(redis->command);

    /* Move past command and \r\n */
    offset += (uint32_t)cmd_len;
    if (offset + 1 < data_len && data[offset] == '\r' && data[offset + 1] == '\n') {
        offset += 2;
    }

    /* Determine operation type */
    redis->op_type = meta_redis_get_op_type(redis->command);

    /* Check if dangerous */
    redis->is_dangerous = meta_redis_is_dangerous_command(redis->command) ? 1 : 0;

    /* Check for cluster commands */
    if (strcmp(redis->command, "CLUSTER") == 0 ||
        strcmp(redis->command, "ASKING") == 0 ||
        strcmp(redis->command, "READONLY") == 0 ||
        strcmp(redis->command, "READWRITE") == 0) {
        redis->is_cluster = 1;
    }

    /* Handle SELECT command (database index) */
    if (strcmp(redis->command, "SELECT") == 0 && array_count >= 2) {
        if (offset < data_len && data[offset] == REDIS_TYPE_BULK_STRING) {
            offset++;
            int64_t db_len = 0;
            if (read_resp_int(data, data_len, &offset, &db_len)) {
                /* Parse database index */
                int64_t db_idx = 0;
                uint32_t start = offset;
                while (start < data_len && data[start] >= '0' && data[start] <= '9') {
                    db_idx = db_idx * 10 + (data[start] - '0');
                    start++;
                }
                redis->db_index = (uint32_t)db_idx;
            }
        }
    }

    /* Extract key (second argument) if applicable */
    if (array_count >= 2 && offset < data_len && data[offset] == REDIS_TYPE_BULK_STRING) {
        offset++;  /* Skip $ */

        int64_t key_len = 0;
        if (read_resp_int(data, data_len, &offset, &key_len)) {
            if (key_len > 0 && key_len <= 512) {
                safe_memcpy(redis->key, data + offset, (uint32_t)key_len, sizeof(redis->key));

                /* Handle KEYS/SCAN pattern */
                if (strcmp(redis->command, "KEYS") == 0 ||
                    strcmp(redis->command, "SCAN") == 0 ||
                    strcmp(redis->command, "SSCAN") == 0 ||
                    strcmp(redis->command, "HSCAN") == 0 ||
                    strcmp(redis->command, "ZSCAN") == 0) {
                    safe_strcpy(redis->pattern, redis->key, sizeof(redis->pattern));
                }
            }
        }
    }

    LOG_DEBUG("Redis command: %s, key=%s, op_type=%d, dangerous=%d",
              redis->command, redis->key, redis->op_type, redis->is_dangerous);

    return DPI_SUCCESS;
}

/* ============================================================================
 * Response Parser
 * ============================================================================ */

int meta_redis_parse_response(const uint8_t *data, uint32_t data_len,
                               struct dpi_meta_redis *redis)
{
    if (data == NULL || redis == NULL || data_len < 1) {
        return -DPI_EINVAL;
    }

    uint8_t resp_type = data[0];

    switch (resp_type) {
    case REDIS_TYPE_SIMPLE_STRING:  /* + */
        /* Simple string response like "+OK\r\n" */
        if (data_len >= 5 && memcmp(data + 1, "OK\r\n", 4) == 0) {
            redis->auth_success = 1;
        }
        break;

    case REDIS_TYPE_ERROR:  /* - */
        /* Error response like "-ERR message\r\n" */
        if (data_len > 1) {
            uint32_t msg_len = 0;
            uint32_t start = 1;

            /* Check for ERR prefix */
            if (data_len >= 5 && memcmp(data + 1, "ERR ", 4) == 0) {
                start = 5;  /* Skip "ERR " */
            }

            /* Find end of message */
            for (uint32_t i = start; i + 1 < data_len; i++) {
                if (data[i] == '\r' && data[i + 1] == '\n') {
                    msg_len = i - start;
                    break;
                }
            }

            if (msg_len == 0) {
                msg_len = data_len - start;
                if (msg_len > 0 && data[data_len - 1] == '\n') msg_len--;
                if (msg_len > 0 && data[data_len - 2] == '\r') msg_len--;
            }

            safe_memcpy(redis->error_message, data + start, msg_len, sizeof(redis->error_message));
            redis->auth_success = 0;
        }
        break;

    case REDIS_TYPE_INTEGER:  /* : */
        /* Integer response */
        break;

    case REDIS_TYPE_BULK_STRING:  /* $ */
        /* Bulk string response */
        break;

    case REDIS_TYPE_ARRAY:  /* * */
        /* Array response */
        break;

    default:
        break;
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * nDPI Integration
 * ============================================================================ */

int meta_redis_extract(struct ndpi_flow_struct *ndpi_flow,
                        struct dpi_meta_redis *redis)
{
    if (ndpi_flow == NULL || redis == NULL) {
        return -DPI_EINVAL;
    }

    /* nDPI may store Redis data in host_server_name for version */
    if (ndpi_flow->host_server_name[0] != '\0') {
        safe_strcpy(redis->server_version, ndpi_flow->host_server_name,
                     sizeof(redis->server_version));
    }

    return DPI_SUCCESS;
}

bool meta_redis_has_data(const struct ndpi_flow_struct *ndpi_flow)
{
    if (ndpi_flow == NULL) {
        return false;
    }

    /* Redis is detected via custom protocol parser */
    return (ndpi_flow->detected_protocol_stack[0] == PROTO_CUSTOM_REDIS);
}

/* ============================================================================
 * Packet Processing
 * ============================================================================ */

int meta_redis_process_packet(const uint8_t *payload, uint32_t payload_len,
                               bool is_from_client, struct dpi_meta_redis *redis)
{
    if (payload == NULL || redis == NULL || payload_len < REDIS_MIN_PKT_LEN) {
        return -DPI_EINVAL;
    }

    if (is_from_client) {
        /* Client sends commands as RESP arrays */
        if (payload[0] == REDIS_TYPE_ARRAY) {
            return meta_redis_parse_command(payload, payload_len, redis);
        }
        /* Inline commands (rare, but possible) */
        else if (isalpha(payload[0])) {
            /* Parse inline command */
            uint32_t cmd_len = 0;
            while (cmd_len < payload_len && !isspace(payload[cmd_len])) {
                cmd_len++;
            }
            safe_memcpy(redis->command, payload, cmd_len, sizeof(redis->command));
            str_toupper(redis->command);
            redis->op_type = meta_redis_get_op_type(redis->command);
            redis->is_dangerous = meta_redis_is_dangerous_command(redis->command) ? 1 : 0;
        }
    } else {
        /* Server sends responses */
        return meta_redis_parse_response(payload, payload_len, redis);
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Output Functions
 * ============================================================================ */

const char *meta_redis_op_type_str(enum dpi_redis_op_type op_type)
{
    if (op_type < sizeof(op_type_strings) / sizeof(op_type_strings[0])) {
        return op_type_strings[op_type];
    }
    return "UNKNOWN";
}

int meta_redis_to_json(const struct dpi_meta_redis *redis, char *buf, size_t size)
{
    if (redis == NULL || buf == NULL || size == 0) {
        return 0;
    }

    int n = snprintf(buf, size,
        "{"
        "\"type\":\"redis\","
        "\"timestamp\":%llu,"
        "\"flow_id\":%llu,"
        "\"command\":\"%s\","
        "\"key\":\"%s\","
        "\"pattern\":\"%s\","
        "\"db_index\":%u,"
        "\"key_count\":%u,"
        "\"op_type\":\"%s\","
        "\"is_dangerous\":%s,"
        "\"auth_success\":%s,"
        "\"error_message\":\"%s\""
        "}",
        (unsigned long long)redis->hdr.timestamp,
        (unsigned long long)redis->hdr.flow_id,
        redis->command,
        redis->key,
        redis->pattern,
        redis->db_index,
        redis->key_count,
        meta_redis_op_type_str(redis->op_type),
        redis->is_dangerous ? "true" : "false",
        redis->auth_success ? "true" : "false",
        redis->error_message
    );

    return (n > 0 && (size_t)n < size) ? n : 0;
}

int meta_redis_to_log(const struct dpi_meta_redis *redis, char *buf, size_t size)
{
    if (redis == NULL || buf == NULL || size == 0) {
        return 0;
    }

    char timestamp[32];
    dpi_time_format(redis->hdr.timestamp, timestamp, sizeof(timestamp));

    int n = snprintf(buf, size,
        "[%s] Redis cmd=%s key=\"%s\" db=%u op=%s dangerous=%d",
        timestamp,
        redis->command[0] ? redis->command : "-",
        redis->key[0] ? redis->key : "-",
        redis->db_index,
        meta_redis_op_type_str(redis->op_type),
        redis->is_dangerous
    );

    return (n > 0 && (size_t)n < size) ? n : 0;
}
