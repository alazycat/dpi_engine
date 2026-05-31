/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * proto_postgres.c - PostgreSQL Protocol Parser
 *
 * PostgreSQL protocol reference: https://www.postgresql.org/docs/current/protocol.html
 */

#include <stdio.h>
#include <string.h>

#include "proto_parser.h"
#include "../../common/log.h"

/* ============================================================================
 * PostgreSQL Protocol Constants
 * ============================================================================ */

#define POSTGRES_PORT       5432

/* PostgreSQL message types (frontend -> backend) */
#define PG_MSG_QUERY        'Q'     /* Simple Query */
#define PG_MSG_PARSE        'P'     /* Parse */
#define PG_MSG_BIND         'B'     /* Bind */
#define PG_MSG_EXECUTE      'E'     /* Execute */
#define PG_MSG_DESCRIBE     'D'     /* Describe */
#define PG_MSG_SYNC         'S'     /* Sync */
#define PG_MSG_CLOSE        'C'     /* Close */
#define PG_MSG_TERMINATE    'X'     /* Terminate */
#define PG_MSG_COPY_DATA    'd'     /* Copy Data */
#define PG_MSG_COPY_DONE    'c'     /* Copy Done */

/* PostgreSQL message types (backend -> frontend) */
#define PG_MSG_AUTH         'R'     /* Authentication */
#define PG_MSG_ERROR        'E'     /* Error */
#define PG_MSG_PARAMETER_STATUS  'S'  /* Parameter Status */
#define PG_MSG_BACKEND_KEY_DATA  'K'  /* Backend Key Data */
#define PG_MSG_READY_FOR_QUERY   'Z'  /* Ready for Query */
#define PG_MSG_ROW_DESCRIPTION   'T'  /* Row Description */
#define PG_MSG_DATA_ROW      'D'     /* Data Row */
#define PG_MSG_COMMAND_COMPLETE 'C'   /* Command Complete */
#define PG_MSG_EMPTY_QUERY   'I'     /* Empty Query */

/* PostgreSQL startup message signature */
#define PG_PROTOCOL_3_0     196608  /* 3.0 */
#define PG_PROTOCOL_2_0     131072  /* 2.0 */

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

/**
 * @brief Check for PostgreSQL startup message
 */
static bool is_postgres_startup(const uint8_t *data, uint32_t data_len)
{
    if (data_len < 8) {
        return false;
    }

    /* Startup message structure:
     * - Length (4 bytes, includes self)
     * - Protocol version (4 bytes, 3.0 = 196608)
     * - User parameter: "user\0username\0"
     * - Optional parameters: database, options, etc.
     * - Terminating null byte
     */

    /* Parse length */
    uint32_t length = (data[0] << 24) | (data[1] << 16) | (data[2] << 8) | data[3];

    if (length < 8 || length > 10000 || length != data_len) {
        return false;
    }

    /* Parse protocol version */
    uint32_t protocol = (data[4] << 24) | (data[5] << 16) | (data[6] << 8) | data[7];

    if (protocol == PG_PROTOCOL_3_0 || protocol == PG_PROTOCOL_2_0) {
        return true;
    }

    return false;
}

/**
 * * @brief Check for PostgreSQL query message
 */
static bool is_postgres_query(const uint8_t *data, uint32_t data_len)
{
    if (data_len < 5) {
        return false;
    }

    /* Query message: 'Q' + length (4 bytes) + query string + null */
    if (data[0] != PG_MSG_QUERY) {
        return false;
    }

    uint32_t length = (data[1] << 24) | (data[2] << 16) | (data[3] << 8) | data[4];

    /* Length includes the 4-byte length field itself */
    if (length < 5 || length > data_len) {
        return false;
    }

    /* Query should end with null byte */
    if (data[length - 1] != '\0') {
        return false;
    }

    return true;
}

/**
 * @brief Check for PostgreSQL frontend message
 */
static bool is_postgres_frontend_msg(const uint8_t *data, uint32_t data_len)
{
    if (data_len < 5) {
        return false;
    }

    uint8_t msg_type = data[0];

    /* Check valid message types */
    if (msg_type == PG_MSG_QUERY ||
        msg_type == PG_MSG_PARSE ||
        msg_type == PG_MSG_BIND ||
        msg_type == PG_MSG_EXECUTE ||
        msg_type == PG_MSG_DESCRIBE ||
        msg_type == PG_MSG_SYNC ||
        msg_type == PG_MSG_CLOSE ||
        msg_type == PG_MSG_TERMINATE ||
        msg_type == PG_MSG_COPY_DATA ||
        msg_type == PG_MSG_COPY_DONE) {

        /* Validate length field */
        uint32_t length = (data[1] << 24) | (data[2] << 16) | (data[3] << 8) | data[4];

        if (length >= 4 && length <= data_len) {
            return true;
        }
    }

    return false;
}

/**
 * @brief Check for PostgreSQL backend message
 */
static bool is_postgres_backend_msg(const uint8_t *data, uint32_t data_len)
{
    if (data_len < 5) {
        return false;
    }

    uint8_t msg_type = data[0];

    /* Check valid message types */
    if (msg_type == PG_MSG_AUTH ||
        msg_type == PG_MSG_ERROR ||
        msg_type == PG_MSG_PARAMETER_STATUS ||
        msg_type == PG_MSG_BACKEND_KEY_DATA ||
        msg_type == PG_MSG_READY_FOR_QUERY ||
        msg_type == PG_MSG_ROW_DESCRIPTION ||
        msg_type == PG_MSG_DATA_ROW ||
        msg_type == PG_MSG_COMMAND_COMPLETE ||
        msg_type == PG_MSG_EMPTY_QUERY) {

        uint32_t length = (data[1] << 24) | (data[2] << 16) | (data[3] << 8) | data[4];

        if (length >= 4 && length <= data_len) {
            return true;
        }
    }

    return false;
}

/* ============================================================================
 * Detection Function
 * ============================================================================ */

static int postgres_detect(const uint8_t *data, uint32_t data_len,
                            uint8_t direction, proto_detect_result_t *result)
{
    if (data == NULL || result == NULL || data_len < 5) {
        return -1;
    }

    if (direction == 0) {  /* Client -> Server */
        /* Check startup message first (no message type byte) */
        if (is_postgres_startup(data, data_len)) {
            result->detected = 1;
            result->confidence = 5;
            result->direction = direction;
            return 0;
        }
        /* Check query and other frontend messages */
        if (is_postgres_frontend_msg(data, data_len)) {
            result->detected = 1;
            result->confidence = 4;
            result->direction = direction;
            return 0;
        }
    } else {  /* Server -> Client */
        if (is_postgres_backend_msg(data, data_len)) {
            result->detected = 1;
            result->confidence = 4;
            result->direction = direction;
            return 0;
        }
    }

    return 1;
}

/* ============================================================================
 * Metadata Extraction
 * ============================================================================ */

static int postgres_extract(const uint8_t *data, uint32_t data_len,
                             uint8_t direction, proto_meta_t *meta)
{
    if (data == NULL || meta == NULL || data_len < 5) {
        return -DPI_EINVAL;
    }

    if (direction == 0) {  /* Client -> Server */
        /* Startup message - extract user and database */
        if (is_postgres_startup(data, data_len)) {
            uint32_t offset = 8;  /* After length and protocol */

            /* Parse parameters: "user\0username\0database\0dbname\0..." */
            while (offset < data_len) {
                /* Parameter name */
                const char *param_name = (const char *)(data + offset);
                uint32_t name_len = strlen(param_name);

                if (name_len == 0) {
                    break;  /* End of parameters */
                }

                offset += name_len + 1;

                if (offset >= data_len) {
                    break;
                }

                /* Parameter value */
                const char *param_value = (const char *)(data + offset);
                uint32_t value_len = strlen(param_value);

                if (strcmp(param_name, "user") == 0) {
                    strncpy(meta->data.postgres.user, param_value,
                            sizeof(meta->data.postgres.user) - 1);
                } else if (strcmp(param_name, "database") == 0) {
                    strncpy(meta->data.postgres.database, param_value,
                            sizeof(meta->data.postgres.database) - 1);
                }

                offset += value_len + 1;
            }
        }
        /* Query message */
        else if (data[0] == PG_MSG_QUERY) {
            uint32_t length = (data[1] << 24) | (data[2] << 16) | (data[3] << 8) | data[4];

            meta->data.postgres.msg_type = PG_MSG_QUERY;

            if (length > 5 && length <= data_len) {
                uint32_t query_len = length - 5;  /* Minus type byte + length field + null */
                if (query_len < sizeof(meta->data.postgres.query)) {
                    memcpy(meta->data.postgres.query, data + 5, query_len);
                    meta->data.postgres.query[query_len] = '\0';
                }
            }
        }
        else {
            meta->data.postgres.msg_type = data[0];
        }
    } else {  /* Server -> Client */
        meta->data.postgres.msg_type = data[0];

        /* Error message */
        if (data[0] == PG_MSG_ERROR) {
            /* Error fields: field type + value + null, terminated by null byte */
            uint32_t offset = 5;  /* After type and length */

            while (offset < data_len && data[offset] != '\0') {
                uint8_t field_type = data[offset];
                offset++;

                const char *field_value = (const char *)(data + offset);
                uint32_t value_len = strlen(field_value);

                /* Field types: S=Severity, C=Code, M=Message, D=Detail, H=Hint */
                if (field_type == 'M' && value_len < sizeof(meta->data.postgres.query)) {
                    /* Store error message in query field temporarily */
                    strncpy(meta->data.postgres.query, field_value,
                            sizeof(meta->data.postgres.query) - 1);
                }

                offset += value_len + 1;
            }
        }
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Parser Registration
 * ============================================================================ */

const proto_parser_t proto_parser_postgres = {
    .protocol_id = PROTO_CUSTOM_POSTGRES,
    .name = "PostgreSQL",
    .description = "PostgreSQL database protocol",
    .default_port = POSTGRES_PORT,
    .layer = 7,
    .detect = postgres_detect,
    .extract = postgres_extract,
    .get_name = NULL,
    .enabled = true,
    .priority = 30,
};