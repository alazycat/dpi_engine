/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_redis.c - Redis Metadata Extraction Implementation
 */

#include <stdio.h>
#include <string.h>

#include <ndpi/ndpi_api.h>
#include <ndpi/ndpi_protocol_ids.h>

#include "meta_redis.h"
#include "common/log.h"
#include "common/utils.h"

/* ============================================================================
 * Incremental RESP Parser
 * ============================================================================ */

/* Merge fields decoded from a client command into the accumulated state. */
static void redis_merge_command(meta_redis_state_t *st,
                                const meta_redis_state_t *cmd)
{
    dpi_strlcpy(st->command, cmd->command, sizeof(st->command));
    dpi_strlcpy(st->key, cmd->key, sizeof(st->key));
    if (cmd->pattern[0] != '\0') {
        dpi_strlcpy(st->pattern, cmd->pattern, sizeof(st->pattern));
    }
    if (cmd->db_index != 0) {
        st->db_index = cmd->db_index;
    }
    st->op_type = cmd->op_type;
    st->is_dangerous = cmd->is_dangerous;
    st->key_count = cmd->key_count;
}

/* Merge fields decoded from a server response into the accumulated state. */
static void redis_merge_response(meta_redis_state_t *st,
                                 const meta_redis_state_t *resp)
{
    if (resp->auth_success != 0) {
        st->auth_success = resp->auth_success;
    }
    if (resp->error_message[0] != '\0') {
        dpi_strlcpy(st->error_message, resp->error_message,
                    sizeof(st->error_message));
        st->auth_success = 0;
    }
    if (resp->server_version[0] != '\0') {
        dpi_strlcpy(st->server_version, resp->server_version,
                    sizeof(st->server_version));
    }
    if (resp->value_size != 0) {
        st->value_size = resp->value_size;
    }
}

int meta_redis_process_packet(const uint8_t *payload, uint16_t payload_len,
                              bool is_from_client, void *state)
{
    meta_redis_state_t *st = (meta_redis_state_t *)state;
    meta_redis_state_t tmp;
    int ret;

    if (payload == NULL || st == NULL || payload_len == 0) {
        return -DPI_EINVAL;
    }

    memset(&tmp, 0, sizeof(tmp));

    if (is_from_client) {
        ret = meta_redis_parse_command(payload, payload_len, &tmp);
        if (ret == DPI_SUCCESS) {
            redis_merge_command(st, &tmp);
        }
    } else {
        ret = meta_redis_parse_response(payload, payload_len, &tmp);
        if (ret == DPI_SUCCESS) {
            redis_merge_response(st, &tmp);
        }
    }

    /* Decoding failures leave the state untouched for later packets. */
    return DPI_SUCCESS;
}

/* ============================================================================
 * Handler Interface Implementation
 * ============================================================================ */

int meta_redis_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state)
{
    meta_redis_state_t *out = (meta_redis_state_t *)output;
    meta_redis_state_t *st = (meta_redis_state_t *)state;

    if (out == NULL) return -DPI_EINVAL;

    memset(out, 0, sizeof(meta_redis_state_t));

    /* Prefer incrementally decoded state; keep the nDPI banner fallback
     * for flows detected before the parser was wired in. */
    if (st != NULL) {
        memcpy(out, st, sizeof(meta_redis_state_t));
    } else if (ndpi_flow != NULL && ndpi_flow->host_server_name[0] != '\0') {
        dpi_strlcpy(out->server_version, ndpi_flow->host_server_name,
                    sizeof(out->server_version));
    }

    if (out->command[0] == '\0' && out->server_version[0] == '\0' &&
        out->error_message[0] == '\0' && out->auth_success == 0) {
        /* Nothing useful yet; retry on later packets. */
        return -DPI_EINVAL;
    }

    return DPI_SUCCESS;
}

int meta_redis_to_json(const void *meta, char *buf, size_t size)
{
    const meta_redis_state_t *redis = (const meta_redis_state_t *)meta;
    char cmd_esc[64], key_esc[1024];
    int n;

    if (redis == NULL || buf == NULL || size == 0) return -DPI_EINVAL;

    dpi_json_escape(redis->command, cmd_esc, sizeof(cmd_esc));
    dpi_json_escape(redis->key, key_esc, sizeof(key_esc));

    n = snprintf(buf, size,
                 "{\"type\":\"Redis\",\"command\":\"%s\",\"key\":\"%s\","
                 "\"db_index\":%u,\"op_type\":%u,\"is_dangerous\":%u}",
                 cmd_esc, key_esc, redis->db_index, redis->op_type, redis->is_dangerous);

    return n;
}

bool meta_redis_has_data(const struct ndpi_flow_struct *ndpi_flow)
{
    if (ndpi_flow == NULL) return false;
    return (ndpi_flow->host_server_name[0] != '\0');
}

const char *meta_redis_op_type_str(redis_op_type_t type)
{
    static const char *types[] = {"READ", "WRITE", "DELETE", "ADMIN", "TRANS"};
    if (type >= 0 && type < (int)(sizeof(types) / sizeof(types[0]))) return types[type];
    return "UNKNOWN";
}

/* ============================================================================
 * Dangerous Command Detection
 * ============================================================================ */

static const char *dangerous_commands[] = {
    "FLUSHALL", "FLUSHDB", "SHUTDOWN", "DEBUG", "CONFIG",
    "KEYS", "EVAL", "EVALSHA", "SCRIPT", "MULTI", "EXEC",
    "BGSAVE", "BGREWRITEAOF", "SAVE", "LASTSAVE",
    "CLUSTER", "INFO", "MONITOR", "DEBUGSEGFAULT",
    NULL
};

bool meta_redis_is_dangerous_command(const char *cmd)
{
    if (cmd == NULL) return false;

    for (int i = 0; dangerous_commands[i] != NULL; i++) {
        if (strcasecmp(cmd, dangerous_commands[i]) == 0) return true;
    }
    return false;
}

/* ============================================================================
 * Operation Type Classification
 * ============================================================================ */

/* Read commands for reference (not used in classification logic) */
/*
static const char *read_commands[] = {
    "GET", "MGET", "HGET", "HGETALL", "HMGET", "HKEYS", "HVALS", "HLEN",
    "LINDEX", "LLEN", "LRANGE", "LPOP", "RPOP", "RPOPLPUSH",
    "SCARD", "SISMEMBER", "SMEMBERS", "SRANDMEMBER", "SPOP",
    "ZCARD", "ZCOUNT", "ZRANGE", "ZRANK", "ZSCORE", "ZREVRANGE",
    "PEXPIRE", "PTTL", "TTL", "EXISTS", "TYPE", "OBJECT",
    "STRLEN", "GETRANGE", "SUBSTR",
    "PING", "ECHO", "AUTH", "QUIT", "SELECT",
    NULL
};
*/

static const char *write_commands[] = {
    "SET", "MSET", "SETNX", "SETEX", "PSETEX", "APPEND", "INCR", "INCRBY", "DECR", "DECRBY",
    "HSET", "HMSET", "HSETNX", "HINCRBY", "HINCRBYFLOAT", "HDEL",
    "LPUSH", "RPUSH", "LPUSHX", "RPUSHX", "LINSERT", "LSET", "LREM", "LTRIM",
    "SADD", "SREM", "SMOVE",
    "ZADD", "ZREM", "ZINCRBY", "ZREMRANGEBYRANK", "ZREMRANGEBYSCORE",
    "EXPIRE", "PEXPIRE", "EXPIREAT", "PEXPIREAT", "PERSIST", "RENAME", "RENAMENX",
    "MOVE", "SORT",
    NULL
};

static const char *delete_commands[] = {
    "DEL", "UNLINK", "HDEL", "LPOP", "RPOP", "SREM", "ZREM",
    "ZREMRANGEBYRANK", "ZREMRANGEBYSCORE", "ZREMRANGEBYLEX",
    NULL
};

static const char *admin_commands[] = {
    "FLUSHALL", "FLUSHDB", "SHUTDOWN", "CONFIG", "INFO", "KEYS", "SELECT",
    "BGSAVE", "BGREWRITEAOF", "SAVE", "LASTSAVE", "DEBUG",
    "CLUSTER", "MONITOR", "DBSIZE", "TIME", "CLIENT",
    "SLAVEOF", "REPLICAOF", "SYNC", "PSYNC",
    "ACL", "LATENCY", "MEMORY", "MODULE",
    NULL
};

static const char *trans_commands[] = {
    "MULTI", "EXEC", "DISCARD", "WATCH", "UNWATCH",
    NULL
};

redis_op_type_t meta_redis_get_op_type(const char *cmd)
{
    if (cmd == NULL) return REDIS_OP_READ;

    /* Check delete first (highest priority) */
    for (int i = 0; delete_commands[i] != NULL; i++) {
        if (strcasecmp(cmd, delete_commands[i]) == 0) return REDIS_OP_DELETE;
    }

    /* Check admin commands */
    for (int i = 0; admin_commands[i] != NULL; i++) {
        if (strcasecmp(cmd, admin_commands[i]) == 0) return REDIS_OP_ADMIN;
    }

    /* Check transaction commands */
    for (int i = 0; trans_commands[i] != NULL; i++) {
        if (strcasecmp(cmd, trans_commands[i]) == 0) return REDIS_OP_TRANS;
    }

    /* Check write commands */
    for (int i = 0; write_commands[i] != NULL; i++) {
        if (strcasecmp(cmd, write_commands[i]) == 0) return REDIS_OP_WRITE;
    }

    /* Default to read */
    return REDIS_OP_READ;
}

/* ============================================================================
 * RESP Protocol Parser Helpers
 * ============================================================================ */

static int parse_resp_bulk_string(const uint8_t *data, uint32_t len, uint32_t *pos,
                                   char *out, size_t out_size)
{
    if (*pos >= len || data[*pos] != '$') return -DPI_EINVAL;
    (*pos)++; /* skip '$' */

    /* Parse length */
    int bulk_len = 0;
    while (*pos < len && data[*pos] != '\r') {
        if (data[*pos] >= '0' && data[*pos] <= '9') {
            bulk_len = bulk_len * 10 + (data[*pos] - '0');
        }
        (*pos)++;
    }

    /* Skip \r\n */
    if (*pos + 1 >= len) return -DPI_EINVAL;
    *pos += 2;

    /* Extract string */
    if (bulk_len > 0 && *pos + bulk_len <= len) {
        size_t copy_len = (size_t)bulk_len < out_size - 1 ? (size_t)bulk_len : out_size - 1;
        memcpy(out, data + *pos, copy_len);
        out[copy_len] = '\0';
        *pos += bulk_len;
        /* Skip trailing \r\n */
        if (*pos + 1 < len) *pos += 2;
        return DPI_SUCCESS;
    }

    return -DPI_EINVAL;
}

/* ============================================================================
 * RESP Command Parser
 * ============================================================================ */

int meta_redis_parse_command(const uint8_t *data, uint32_t len, meta_redis_state_t *redis)
{
    if (data == NULL || redis == NULL || len == 0) return -DPI_EINVAL;

    memset(redis, 0, sizeof(meta_redis_state_t));
    uint32_t pos = 0;

    /* RESP array format: *<count>\r\n */
    if (data[pos] != '*') return -DPI_EINVAL;
    pos++;

    /* Parse array count */
    int count = 0;
    while (pos < len && data[pos] != '\r') {
        if (data[pos] >= '0' && data[pos] <= '9') {
            count = count * 10 + (data[pos] - '0');
        }
        pos++;
    }
    if (count <= 0) return -DPI_EINVAL;

    /* Skip \r\n */
    pos += 2;
    redis->key_count = count;

    /* Parse first bulk string (command) */
    int ret = parse_resp_bulk_string(data, len, &pos, redis->command, sizeof(redis->command));
    if (ret != DPI_SUCCESS) return ret;

    /* Classify command */
    redis->op_type = meta_redis_get_op_type(redis->command);
    redis->is_dangerous = meta_redis_is_dangerous_command(redis->command);

    /* Parse first argument as key (if applicable) */
    if (count > 1 && pos < len) {
        /* Handle special commands */
        if (strcasecmp(redis->command, "SELECT") == 0) {
            /* SELECT has numeric argument */
            if (data[pos] == '$') {
                ret = parse_resp_bulk_string(data, len, &pos, redis->key, sizeof(redis->key));
                if (ret == DPI_SUCCESS) {
                    redis->db_index = atoi(redis->key);
                }
            }
        } else if (strcasecmp(redis->command, "KEYS") == 0 ||
                   strcasecmp(redis->command, "SCAN") == 0) {
            /* Pattern argument */
            ret = parse_resp_bulk_string(data, len, &pos, redis->pattern, sizeof(redis->pattern));
            if (ret != DPI_SUCCESS) return DPI_SUCCESS; /* partial success */
        } else {
            /* Regular key argument */
            ret = parse_resp_bulk_string(data, len, &pos, redis->key, sizeof(redis->key));
            if (ret != DPI_SUCCESS) return DPI_SUCCESS; /* partial success */
        }
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * RESP Response Parser
 * ============================================================================ */

int meta_redis_parse_response(const uint8_t *data, uint32_t len, meta_redis_state_t *redis)
{
    if (data == NULL || redis == NULL || len == 0) return -DPI_EINVAL;

    if (len < 3) return -DPI_EINVAL; /* minimum: +X\r\n or -X\r\n */

    /* Simple string response: +OK\r\n */
    if (data[0] == '+') {
        redis->auth_success = 1;
        if (len >= 5 && memcmp(data, "+OK\r\n", 5) == 0) {
            return DPI_SUCCESS;
        }
        /* Extract response string */
        size_t resp_len = 0;
        while (resp_len < len - 1 && data[resp_len + 1] != '\r') resp_len++;
        if (resp_len < sizeof(redis->server_version)) {
            memcpy(redis->server_version, data + 1, resp_len);
            redis->server_version[resp_len] = '\0';
        }
        return DPI_SUCCESS;
    }

    /* Error response: -ERR message\r\n */
    if (data[0] == '-') {
        redis->auth_success = 0;
        size_t err_len = 0;
        uint32_t start = 1;
        while (start + err_len < len && data[start + err_len] != '\r') err_len++;
        if (err_len > 0 && err_len < sizeof(redis->error_message)) {
            memcpy(redis->error_message, data + start, err_len);
            redis->error_message[err_len] = '\0';
        }
        return DPI_SUCCESS;
    }

    /* Integer response: :<number>\r\n */
    if (data[0] == ':') {
        redis->value_size = 0;
        uint32_t pos = 1;
        while (pos < len && data[pos] != '\r') {
            if (data[pos] >= '0' && data[pos] <= '9') {
                redis->value_size = redis->value_size * 10 + (data[pos] - '0');
            }
            pos++;
        }
        return DPI_SUCCESS;
    }

    /* Bulk string response: $<len>\r\n<data>\r\n */
    if (data[0] == '$') {
        /* Could be authentication response or data */
        redis->auth_success = 1; /* bulk response usually means success */
        return DPI_SUCCESS;
    }

    /* Array response: *<count>\r\n */
    if (data[0] == '*') {
        redis->auth_success = 1;
        return DPI_SUCCESS;
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Handler Registration
 * ============================================================================ */

static const metadata_handler_t redis_handler = {
    .protocol_id = PROTO_CUSTOM_REDIS,
    .metadata_type = META_TYPE_REDIS,
    .name = "Redis",
    .state_size = sizeof(meta_redis_state_t),
    .process_packet = meta_redis_process_packet,
    .extract = meta_redis_extract,
    .to_json = meta_redis_to_json,
};

const metadata_handler_t *meta_redis_get_handler(void)
{
    return &redis_handler;
}
