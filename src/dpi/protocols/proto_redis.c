/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * proto_redis.c - Redis Protocol Parser
 *
 * Redis protocol reference: https://redis.io/docs/reference/protocol-spec/
 */

#include <stdio.h>
#include <string.h>

#include "proto_parser.h"
#include "../../common/log.h"

/* ============================================================================
 * Redis Protocol Constants
 * ============================================================================ */

#define REDIS_PORT          6379

/* Redis RESP protocol types */
#define REDIS_TYPE_SIMPLE_STRING  '+'  /* +OK\r\n */
#define REDIS_TYPE_ERROR          '-'  /* -ERR message\r\n */
#define REDIS_TYPE_INTEGER        ':'  /* :1000\r\n */
#define REDIS_TYPE_BULK_STRING    '$'  /* $6\r\nfoobar\r\n */
#define REDIS_TYPE_ARRAY          '*'  /* *2\r\n$3\r\nfoo\r\n$3\r\nbar\r\n */

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

/**
 * @brief Check if data starts with RESP type marker
 */
static bool is_resp_type(char c)
{
    return c == REDIS_TYPE_SIMPLE_STRING ||
           c == REDIS_TYPE_ERROR ||
           c == REDIS_TYPE_INTEGER ||
           c == REDIS_TYPE_BULK_STRING ||
           c == REDIS_TYPE_ARRAY;
}

/**
 * @brief Check for Redis command (RESP array format)
 */
static bool is_redis_command(const uint8_t *data, uint32_t data_len)
{
    if (data_len < 4) {
        return false;
    }

    /* Redis commands are sent as arrays: *N\r\n$M\r\ncommand\r\n... */
    if (data[0] != REDIS_TYPE_ARRAY) {
        return false;
    }

    /* Check for valid array count */
    if (data[1] < '1' || data[1] > '9') {
        /* Multi-digit array count */
        uint32_t i = 1;
        while (i < data_len && data[i] >= '0' && data[i] <= '9') {
            i++;
        }
        if (i == 1) {
            return false;
        }
    }

    /* Check for \r\n after count */
    uint32_t pos = 1;
    while (pos < data_len && data[pos] >= '0' && data[pos] <= '9') {
        pos++;
    }
    if (pos + 1 >= data_len || data[pos] != '\r' || data[pos + 1] != '\n') {
        return false;
    }

    return true;
}

/**
 * @brief Check for Redis response
 */
static bool is_redis_response(const uint8_t *data, uint32_t data_len)
{
    if (data_len < 3) {
        return false;
    }

    return is_resp_type((char)data[0]);
}

/**
 * @brief Extract Redis command from array
 */
static void extract_redis_command(const uint8_t *data, uint32_t data_len,
                                   char *cmd_buf, size_t cmd_size,
                                   char *key_buf, size_t key_size)
{
    uint32_t pos = 0;
    uint32_t count;
    uint32_t i;
    char *cmds[] = {"GET", "SET", "DEL", "KEYS", "HGET", "HSET", "LPUSH", "RPUSH",
                    "LPOP", "RPOP", "SADD", "SREM", "ZADD", "ZREM", "PING", "INFO"};
    int get_key_cmd = 0;  /* Commands that have a key as first argument */

    /* Skip array marker and count */
    if (data[pos] != REDIS_TYPE_ARRAY) {
        return;
    }
    pos++;

    /* Parse array count */
    count = 0;
    while (pos < data_len && data[pos] >= '0' && data[pos] <= '9') {
        count = count * 10 + (data[pos] - '0');
        pos++;
    }

    /* Skip \r\n */
    if (pos + 1 < data_len && data[pos] == '\r' && data[pos + 1] == '\n') {
        pos += 2;
    }

    /* Parse first bulk string (command) */
    if (pos >= data_len || data[pos] != REDIS_TYPE_BULK_STRING) {
        return;
    }
    pos++;

    /* Parse bulk string length */
    uint32_t len = 0;
    while (pos < data_len && data[pos] >= '0' && data[pos] <= '9') {
        len = len * 10 + (data[pos] - '0');
        pos++;
    }

    /* Skip \r\n */
    if (pos + 1 < data_len && data[pos] == '\r' && data[pos + 1] == '\n') {
        pos += 2;
    }

    /* Extract command */
    if (pos + len <= data_len && len < cmd_size) {
        memcpy(cmd_buf, data + pos, len);
        cmd_buf[len] = '\0';

        /* Check if command needs key extraction */
        for (i = 0; i < ARRAY_SIZE(cmds); i++) {
            if (strcmp(cmd_buf, cmds[i]) == 0) {
                get_key_cmd = 1;
                break;
            }
        }
    }

    /* Try to extract key (second bulk string) */
    if (get_key_cmd && count >= 2) {
        pos += len;
        /* Skip \r\n after command */
        if (pos + 1 < data_len && data[pos] == '\r' && data[pos + 1] == '\n') {
            pos += 2;
        }

        /* Parse second bulk string */
        if (pos < data_len && data[pos] == REDIS_TYPE_BULK_STRING) {
            pos++;

            len = 0;
            while (pos < data_len && data[pos] >= '0' && data[pos] <= '9') {
                len = len * 10 + (data[pos] - '0');
                pos++;
            }

            /* Skip \r\n */
            if (pos + 1 < data_len && data[pos] == '\r' && data[pos + 1] == '\n') {
                pos += 2;
            }

            /* Extract key */
            if (pos + len <= data_len && len < key_size) {
                memcpy(key_buf, data + pos, len);
                key_buf[len] = '\0';
            }
        }
    }
}

/* ============================================================================
 * Detection Function
 * ============================================================================ */

static int redis_detect(const uint8_t *data, uint32_t data_len,
                         uint8_t direction, proto_detect_result_t *result)
{
    if (data == NULL || result == NULL || data_len < 3) {
        return -1;
    }

    /* Check for Redis RESP protocol */
    if (direction == 0) {  /* Client -> Server */
        if (is_redis_command(data, data_len)) {
            result->detected = 1;
            result->confidence = 4;
            result->direction = direction;
            return 0;
        }
    } else {  /* Server -> Client */
        if (is_redis_response(data, data_len)) {
            result->detected = 1;
            result->confidence = 3;
            result->direction = direction;
            return 0;
        }
    }

    return 1;
}

/* ============================================================================
 * Metadata Extraction
 * ============================================================================ */

static int redis_extract(const uint8_t *data, uint32_t data_len,
                          uint8_t direction, proto_meta_t *meta)
{
    if (data == NULL || meta == NULL || data_len < 3) {
        return -DPI_EINVAL;
    }

    if (direction == 0) {  /* Client -> Server */
        /* Extract command and key */
        extract_redis_command(data, data_len,
                              meta->data.redis.command, sizeof(meta->data.redis.command),
                              meta->data.redis.key, sizeof(meta->data.redis.key));

        /* Determine operation type */
        if (strncmp(meta->data.redis.command, "GET", 3) == 0 ||
            strncmp(meta->data.redis.command, "HGET", 4) == 0 ||
            strncmp(meta->data.redis.command, "LPOP", 4) == 0 ||
            strncmp(meta->data.redis.command, "RPOP", 4) == 0) {
            meta->data.redis.op_type = 0;  /* Read */
        } else if (strncmp(meta->data.redis.command, "SET", 3) == 0 ||
                   strncmp(meta->data.redis.command, "HSET", 4) == 0 ||
                   strncmp(meta->data.redis.command, "LPUSH", 5) == 0 ||
                   strncmp(meta->data.redis.command, "RPUSH", 5) == 0 ||
                   strncmp(meta->data.redis.command, "SADD", 4) == 0 ||
                   strncmp(meta->data.redis.command, "ZADD", 4) == 0) {
            meta->data.redis.op_type = 1;  /* Write */
        } else if (strncmp(meta->data.redis.command, "DEL", 3) == 0 ||
                   strncmp(meta->data.redis.command, "HDEL", 4) == 0 ||
                   strncmp(meta->data.redis.command, "SREM", 4) == 0 ||
                   strncmp(meta->data.redis.command, "ZREM", 4) == 0) {
            meta->data.redis.op_type = 2;  /* Delete */
        } else {
            meta->data.redis.op_type = 3;  /* Other */
        }
    } else {  /* Server -> Client */
        /* Check response type */
        char type = (char)data[0];
        if (type == REDIS_TYPE_ERROR) {
            /* Error message after '-' */
            uint32_t msg_len = data_len - 1;
            if (msg_len < sizeof(meta->data.redis.key)) {
                memcpy(meta->data.redis.key, data + 1, msg_len);
                meta->data.redis.key[msg_len] = '\0';
            }
        }
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Parser Registration
 * ============================================================================ */

const proto_parser_t proto_parser_redis = {
    .protocol_id = PROTO_CUSTOM_REDIS,
    .name = "Redis",
    .description = "Redis in-memory data structure store",
    .default_port = REDIS_PORT,
    .layer = 7,
    .detect = redis_detect,
    .extract = redis_extract,
    .get_name = NULL,
    .enabled = true,
    .priority = 15,
};