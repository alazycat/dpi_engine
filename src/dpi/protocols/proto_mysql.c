/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * proto_mysql.c - MySQL Protocol Parser
 *
 * MySQL protocol reference: https://dev.mysql.com/doc/dev/mysql-server/latest/
 */

#include <stdio.h>
#include <string.h>

#include "proto_parser.h"
#include "../../common/log.h"
#include "../../common/utils.h"

/* ============================================================================
 * MySQL Protocol Constants
 * ============================================================================ */

#define MYSQL_PORT          3306

/* MySQL command types */
#define MYSQL_CMD_SLEEP     0x00
#define MYSQL_CMD_QUIT      0x01
#define MYSQL_CMD_INIT_DB   0x02
#define MYSQL_CMD_QUERY     0x03
#define MYSQL_CMD_FIELD_LIST 0x04
#define MYSQL_CMD_CREATE_DB 0x05
#define MYSQL_CMD_DROP_DB   0x06
#define MYSQL_CMD_PING      0x0E
#define MYSQL_CMD_STATISTICS 0x09
#define MYSQL_CMD_PROCESS_INFO 0x0A

/* MySQL packet header: 3 bytes length + 1 byte sequence */
#define MYSQL_HEADER_LEN    4
#define MYSQL_MIN_PKT_LEN   5

/* MySQL greeting packet signature */
#define MYSQL_GREETING_SIG  "\x00\x00\x00"  /* First 3 bytes are length */

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

/**
 * @brief Check for MySQL greeting packet (server -> client)
 */
static bool is_mysql_greeting(const uint8_t *data, uint32_t data_len)
{
    /* MySQL greeting packet structure:
     * - 3 bytes: packet length (little endian)
     * - 1 byte: sequence ID (always 0 for greeting)
     * - 1 byte: protocol version (usually 10)
     * - N bytes: server version string (null-terminated)
     * - 4 bytes: connection ID
     * - 8 bytes: auth challenge data
     * - 1 byte: filler
     * - 2 bytes: capability flags (lower)
     * - 2 bytes: charset
     * - 2 bytes: status flags
     * - 2 bytes: capability flags (upper)
     * - 1 byte: auth data length
     * - 10 bytes: reserved
     * - N bytes: auth data (remainder)
     */

    if (data_len < MYSQL_MIN_PKT_LEN) {
        return false;
    }

    /* Check sequence ID is 0 (first packet) */
    if (data[3] != 0x00) {
        return false;
    }

    /* Check protocol version (should be 10) */
    if (data[4] != 0x0A) {
        return false;
    }

    /* Look for MySQL version string after header */
    /* Version string like "5.7.31" or "8.0.26" */
    const char *ver = (const char *)(data + 5);
    if (ver[0] >= '3' && ver[0] <= '9' && ver[1] == '.') {
        return true;
    }

    return false;
}

/**
 * @brief Check for MySQL command packet (client -> server)
 */
static bool is_mysql_command(const uint8_t *data, uint32_t data_len)
{
    uint32_t pkt_len;

    if (data_len < MYSQL_MIN_PKT_LEN) {
        return false;
    }

    /* Extract packet length (3 bytes, little endian) */
    pkt_len = data[0] | (data[1] << 8) | (data[2] << 16);

    /* Valid packet length check */
    if (pkt_len > data_len - MYSQL_HEADER_LEN || pkt_len == 0) {
        return false;
    }

    /* Check command type */
    uint8_t cmd = data[4];
    if (cmd <= MYSQL_CMD_DROP_DB || cmd == MYSQL_CMD_PING ||
        cmd == MYSQL_CMD_STATISTICS || cmd == MYSQL_CMD_PROCESS_INFO) {
        return true;
    }

    return false;
}

/**
 * @brief Check for MySQL response packet
 */
static bool is_mysql_response(const uint8_t *data, uint32_t data_len)
{
    if (data_len < MYSQL_MIN_PKT_LEN) {
        return false;
    }

    /* Response packets:
     * - OK packet: starts with 0x00
     * - Error packet: starts with 0xFF
     * - EOF packet: starts with 0xFE (in older versions)
     */

    uint8_t first_byte = data[4];  /* After header */

    if (first_byte == 0x00 || first_byte == 0xFF || first_byte == 0xFE) {
        return true;
    }

    /* Column definition or row data */
    if (first_byte >= 0x01 && first_byte <= 0xFA) {
        return true;
    }

    return false;
}

/* ============================================================================
 * Detection Function
 * ============================================================================ */

static int mysql_detect(const uint8_t *data, uint32_t data_len,
                         uint8_t direction, proto_detect_result_t *result)
{
    if (data == NULL || result == NULL || data_len < MYSQL_MIN_PKT_LEN) {
        return -1;
    }

    /* Check based on direction */
    if (direction == 1) {  /* Server -> Client */
        if (is_mysql_greeting(data, data_len)) {
            result->detected = 1;
            result->confidence = 5;  /* High confidence */
            result->direction = direction;
            return 0;
        }
        if (is_mysql_response(data, data_len)) {
            result->detected = 1;
            result->confidence = 3;
            result->direction = direction;
            return 0;
        }
    } else {  /* Client -> Server */
        if (is_mysql_command(data, data_len)) {
            result->detected = 1;
            result->confidence = 4;
            result->direction = direction;
            return 0;
        }
    }

    return 1;  /* Continue trying */
}

/* ============================================================================
 * Metadata Extraction
 * ============================================================================ */

static int mysql_extract(const uint8_t *data, uint32_t data_len,
                          uint8_t direction, proto_meta_t *meta)
{
    uint32_t pkt_len;
    uint8_t cmd;

    if (data == NULL || meta == NULL || data_len < MYSQL_MIN_PKT_LEN) {
        return -DPI_EINVAL;
    }

    pkt_len = data[0] | (data[1] << 8) | (data[2] << 16);

    if (direction == 1) {  /* Server -> Client */
        /* Parse greeting packet for server version */
        if (is_mysql_greeting(data, data_len)) {
            /* Server version after protocol version byte */
            const char *ver = (const char *)(data + 5);
            size_t ver_len = strlen(ver);
            if (ver_len > 0 && ver_len < sizeof(meta->data.mysql.database)) {
                /* Store server version in database field temporarily */
                strncpy(meta->data.mysql.database, ver, sizeof(meta->data.mysql.database) - 1);
            }
        }
        /* Parse response packet for error */
        else if (data[4] == 0xFF) {
            /* Error packet: 0xFF + error code (2 bytes) + SQL state marker + SQL state + message */
            meta->data.mysql.error_code = data[5] | (data[6] << 8);
        }
    } else {  /* Client -> Server */
        /* Parse command packet */
        cmd = data[4];
        meta->data.mysql.command = cmd;

        /* Extract query string for QUERY command */
        if (cmd == MYSQL_CMD_QUERY && pkt_len > 1) {
            uint32_t query_len = pkt_len - 1;  /* Minus command byte */
            if (query_len < sizeof(meta->data.mysql.query)) {
                memcpy(meta->data.mysql.query, data + 5, query_len);
                meta->data.mysql.query[query_len] = '\0';
            } else {
                memcpy(meta->data.mysql.query, data + 5, sizeof(meta->data.mysql.query) - 1);
                meta->data.mysql.query[sizeof(meta->data.mysql.query) - 1] = '\0';
            }
        }

        /* Extract database name for INIT_DB command */
        if (cmd == MYSQL_CMD_INIT_DB && pkt_len > 1) {
            uint32_t db_len = pkt_len - 1;
            if (db_len < sizeof(meta->data.mysql.database)) {
                memcpy(meta->data.mysql.database, data + 5, db_len);
                meta->data.mysql.database[db_len] = '\0';
            }
        }
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Parser Registration
 * ============================================================================ */

const proto_parser_t proto_parser_mysql = {
    .protocol_id = PROTO_CUSTOM_MYSQL,
    .name = "MySQL",
    .description = "MySQL database protocol",
    .default_port = MYSQL_PORT,
    .layer = 7,
    .detect = mysql_detect,
    .extract = mysql_extract,
    .get_name = NULL,
    .enabled = true,
    .priority = 10,
};