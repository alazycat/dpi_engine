/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * proto_parser.h - Custom Protocol Parser Interface
 */

#ifndef PROTO_PARSER_H
#define PROTO_PARSER_H

#include <stdint.h>
#include <stdbool.h>

#include <rte_mbuf.h>

#include "dpi_types.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Protocol Parser IDs
 * ============================================================================ */

/* Custom protocol IDs (offset from NDPI_LAST_IMPLEMENTED_PROTOCOL) */
#define PROTO_CUSTOM_BASE       1000
#define PROTO_CUSTOM_MYSQL     (PROTO_CUSTOM_BASE + 1)
#define PROTO_CUSTOM_REDIS     (PROTO_CUSTOM_BASE + 2)
#define PROTO_CUSTOM_MODBUS    (PROTO_CUSTOM_BASE + 3)
#define PROTO_CUSTOM_MQTT      (PROTO_CUSTOM_BASE + 4)
#define PROTO_CUSTOM_POSTGRES  (PROTO_CUSTOM_BASE + 5)
#define PROTO_CUSTOM_MAX       (PROTO_CUSTOM_BASE + 100)

/* ============================================================================
 * Parser Detection Result
 * ============================================================================ */

/**
 * @brief Protocol detection result
 */
typedef struct proto_detect_result {
    uint16_t protocol_id;           /**< Detected protocol ID */
    uint16_t master_protocol;      /**< Master/encapsulating protocol */
    uint8_t confidence;             /**< Detection confidence (0-5) */
    uint8_t detected;               /**< Detection complete flag */
    uint8_t direction;               /**< Flow direction */
    const char *protocol_name;      /**< Protocol name */
} proto_detect_result_t;

/**
 * @brief Parser-specific metadata
 */
typedef struct proto_meta {
    uint16_t protocol_id;           /**< Protocol ID */
    union {
        /* MySQL */
        struct {
            char username[64];
            char database[64];
            char query[256];
            uint8_t command;
            uint16_t error_code;
        } mysql;

        /* Redis */
        struct {
            char command[32];
            char key[256];
            uint8_t op_type;        /**< GET/SET/DEL/etc. */
        } redis;

        /* Modbus */
        struct {
            uint8_t unit_id;
            uint8_t function_code;
            uint16_t start_addr;
            uint16_t reg_count;
            uint8_t exception;
        } modbus;

        /* MQTT */
        struct {
            char client_id[64];
            char topic[256];
            uint8_t qos;
            uint8_t msg_type;
        } mqtt;

        /* PostgreSQL */
        struct {
            char user[64];
            char database[64];
            char query[256];
            uint8_t msg_type;
        } postgres;
    } data;
} proto_meta_t;

/* ============================================================================
 * Parser Callbacks
 * ============================================================================ */

/**
 * @brief Protocol detection callback
 * @param data Payload data
 * @param data_len Data length
 * @param direction Flow direction (0=client->server, 1=server->client)
 * @param result Output detection result
 * @return 0 if detected, negative if not detected, positive for continue
 */
typedef int (*proto_detect_cb)(const uint8_t *data, uint32_t data_len,
                                uint8_t direction, proto_detect_result_t *result);

/**
 * @brief Protocol metadata extraction callback
 * @param data Payload data
 * @param data_len Data length
 * @param direction Flow direction
 * @param meta Output metadata
 * @return DPI_SUCCESS on success
 */
typedef int (*proto_extract_cb)(const uint8_t *data, uint32_t data_len,
                                  uint8_t direction, proto_meta_t *meta);

/**
 * @brief Protocol name lookup callback
 * @param protocol_id Protocol ID
 * @return Protocol name string
 */
typedef const char *(*proto_name_cb)(uint16_t protocol_id);

/* ============================================================================
 * Parser Registration
 * ============================================================================ */

/**
 * @brief Protocol parser registration
 */
typedef struct proto_parser {
    uint16_t protocol_id;           /**< Protocol ID */
    const char *name;               /**< Protocol name */
    const char *description;        /**< Protocol description */
    uint16_t default_port;          /**< Default port (0 if any) */
    uint8_t layer;                  /**< Protocol layer (4=TCP/UDP, 7=App) */

    /* Callbacks */
    proto_detect_cb detect;         /**< Detection function */
    proto_extract_cb extract;       /**< Metadata extraction */
    proto_name_cb get_name;         /**< Name lookup (optional) */

    /* Parser state */
    bool enabled;                   /**< Parser enabled flag */
    int priority;                   /**< Detection priority (lower = higher) */
} proto_parser_t;

/* ============================================================================
 * Parser Manager
 * ============================================================================ */

/**
 * @brief Parser manager context (opaque)
 */
typedef struct proto_parser_ctx proto_parser_ctx_t;

/**
 * @brief Initialize parser manager
 * @param ctx Output context
 * @return DPI_SUCCESS on success
 */
int proto_parser_init(proto_parser_ctx_t **ctx);

/**
 * @brief Cleanup parser manager
 * @param ctx Parser context
 */
void proto_parser_cleanup(proto_parser_ctx_t *ctx);

/**
 * @brief Register protocol parser
 * @param ctx Parser context
 * @param parser Parser to register
 * @return DPI_SUCCESS on success
 */
int proto_parser_register(proto_parser_ctx_t *ctx, const proto_parser_t *parser);

/**
 * @brief Unregister protocol parser
 * @param ctx Parser context
 * @param protocol_id Protocol ID to unregister
 * @return DPI_SUCCESS on success
 */
int proto_parser_unregister(proto_parser_ctx_t *ctx, uint16_t protocol_id);

/**
 * @brief Get parser by protocol ID
 * @param ctx Parser context
 * @param protocol_id Protocol ID
 * @return Parser or NULL
 */
const proto_parser_t *proto_parser_get(proto_parser_ctx_t *ctx, uint16_t protocol_id);

/**
 * @brief Enable/disable parser
 * @param ctx Parser context
 * @param protocol_id Protocol ID
 * @param enabled Enable flag
 * @return DPI_SUCCESS on success
 */
int proto_parser_set_enabled(proto_parser_ctx_t *ctx, uint16_t protocol_id, bool enabled);

/* ============================================================================
 * Detection API
 * ============================================================================ */

/**
 * @brief Detect protocol from payload
 * @param ctx Parser context
 * @param data Payload data
 * @param data_len Data length
 * @param src_port Source port
 * @param dst_port Destination port
 * @param direction Flow direction
 * @param result Output detection result
 * @return DPI_SUCCESS if detected, -DPI_E_DPI_PROTO if not
 */
int proto_detect(proto_parser_ctx_t *ctx,
                 const uint8_t *data, uint32_t data_len,
                 uint16_t src_port, uint16_t dst_port,
                 uint8_t direction, proto_detect_result_t *result);

/**
 * @brief Extract protocol metadata
 * @param ctx Parser context
 * @param protocol_id Protocol ID
 * @param data Payload data
 * @param data_len Data length
 * @param direction Flow direction
 * @param meta Output metadata
 * @return DPI_SUCCESS on success
 */
int proto_extract_meta(proto_parser_ctx_t *ctx, uint16_t protocol_id,
                        const uint8_t *data, uint32_t data_len,
                        uint8_t direction, proto_meta_t *meta);

/* ============================================================================
 * Built-in Parsers
 * ============================================================================ */

/* MySQL */
extern const proto_parser_t proto_parser_mysql;

/* Redis */
extern const proto_parser_t proto_parser_redis;

/* Modbus */
extern const proto_parser_t proto_parser_modbus;

/* MQTT */
extern const proto_parser_t proto_parser_mqtt;

/* PostgreSQL */
extern const proto_parser_t proto_parser_postgres;

/* ============================================================================
 * Utility Functions
 * ============================================================================ */

/**
 * @brief Get protocol name
 * @param ctx Parser context
 * @param protocol_id Protocol ID
 * @return Protocol name or "UNKNOWN"
 */
const char *proto_get_name(proto_parser_ctx_t *ctx, uint16_t protocol_id);

/**
 * @brief Check if protocol ID is custom
 * @param protocol_id Protocol ID
 * @return true if custom protocol
 */
static inline bool proto_is_custom(uint16_t protocol_id)
{
    return protocol_id >= PROTO_CUSTOM_BASE && protocol_id < PROTO_CUSTOM_MAX;
}

/**
 * @brief Format protocol metadata as JSON
 * @param meta Protocol metadata
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int proto_meta_to_json(const proto_meta_t *meta, char *buf, size_t size);

/**
 * @brief Format protocol metadata as log string
 * @param meta Protocol metadata
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int proto_meta_to_log(const proto_meta_t *meta, char *buf, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* PROTO_PARSER_H */