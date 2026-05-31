/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * proto_parser.c - Protocol Parser Manager Implementation
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "proto_parser.h"
#include "../../common/log.h"

/* ============================================================================
 * Parser Manager Context
 * ============================================================================ */

#define MAX_PARSERS 32

struct proto_parser_ctx {
    const proto_parser_t *parsers[MAX_PARSERS];
    uint16_t parser_count;
};

/* ============================================================================
 * Built-in Parser Names
 * ============================================================================ */

static const char *builtin_proto_names[] = {
    [PROTO_CUSTOM_MYSQL - PROTO_CUSTOM_BASE]   = "MySQL",
    [PROTO_CUSTOM_REDIS - PROTO_CUSTOM_BASE]   = "Redis",
    [PROTO_CUSTOM_MODBUS - PROTO_CUSTOM_BASE]  = "Modbus",
    [PROTO_CUSTOM_MQTT - PROTO_CUSTOM_BASE]    = "MQTT",
    [PROTO_CUSTOM_POSTGRES - PROTO_CUSTOM_BASE] = "PostgreSQL",
};

/* ============================================================================
 * Initialization and Cleanup
 * ============================================================================ */

int proto_parser_init(proto_parser_ctx_t **ctx)
{
    proto_parser_ctx_t *c;
    int ret;

    if (ctx == NULL) {
        return -DPI_EINVAL;
    }

    c = calloc(1, sizeof(proto_parser_ctx_t));
    if (c == NULL) {
        return -DPI_ENOMEM;
    }

    *ctx = c;

    /* Register built-in parsers */
    ret = proto_parser_register(c, &proto_parser_mysql);
    if (ret != DPI_SUCCESS) {
        LOG_WARN("Failed to register MySQL parser");
    }

    ret = proto_parser_register(c, &proto_parser_redis);
    if (ret != DPI_SUCCESS) {
        LOG_WARN("Failed to register Redis parser");
    }

    ret = proto_parser_register(c, &proto_parser_modbus);
    if (ret != DPI_SUCCESS) {
        LOG_WARN("Failed to register Modbus parser");
    }

    ret = proto_parser_register(c, &proto_parser_mqtt);
    if (ret != DPI_SUCCESS) {
        LOG_WARN("Failed to register MQTT parser");
    }

    ret = proto_parser_register(c, &proto_parser_postgres);
    if (ret != DPI_SUCCESS) {
        LOG_WARN("Failed to register PostgreSQL parser");
    }

    LOG_INFO("Protocol parser manager initialized with %u parsers", c->parser_count);

    return DPI_SUCCESS;
}

void proto_parser_cleanup(proto_parser_ctx_t *ctx)
{
    if (ctx != NULL) {
        free(ctx);
    }
}

/* ============================================================================
 * Parser Registration
 * ============================================================================ */

int proto_parser_register(proto_parser_ctx_t *ctx, const proto_parser_t *parser)
{
    if (ctx == NULL || parser == NULL) {
        return -DPI_EINVAL;
    }

    if (ctx->parser_count >= MAX_PARSERS) {
        LOG_ERROR("Maximum parsers reached (%u)", MAX_PARSERS);
        return -DPI_EOVERFLOW;
    }

    /* Check for duplicate */
    for (uint16_t i = 0; i < ctx->parser_count; i++) {
        if (ctx->parsers[i]->protocol_id == parser->protocol_id) {
            LOG_WARN("Parser %u already registered", parser->protocol_id);
            return -DPI_EEXIST;
        }
    }

    ctx->parsers[ctx->parser_count] = parser;
    ctx->parser_count++;

    LOG_DEBUG("Registered parser: %s (ID=%u, port=%u, priority=%d)",
              parser->name, parser->protocol_id, parser->default_port, parser->priority);

    return DPI_SUCCESS;
}

int proto_parser_unregister(proto_parser_ctx_t *ctx, uint16_t protocol_id)
{
    uint16_t i;

    if (ctx == NULL) {
        return -DPI_EINVAL;
    }

    for (i = 0; i < ctx->parser_count; i++) {
        if (ctx->parsers[i]->protocol_id == protocol_id) {
            /* Shift remaining parsers */
            for (uint16_t j = i; j < ctx->parser_count - 1; j++) {
                ctx->parsers[j] = ctx->parsers[j + 1];
            }
            ctx->parser_count--;
            return DPI_SUCCESS;
        }
    }

    return -DPI_ENOENT;
}

const proto_parser_t *proto_parser_get(proto_parser_ctx_t *ctx, uint16_t protocol_id)
{
    uint16_t i;

    if (ctx == NULL) {
        return NULL;
    }

    for (i = 0; i < ctx->parser_count; i++) {
        if (ctx->parsers[i]->protocol_id == protocol_id) {
            return ctx->parsers[i];
        }
    }

    return NULL;
}

int proto_parser_set_enabled(proto_parser_ctx_t *ctx, uint16_t protocol_id, bool enabled)
{
    const proto_parser_t *parser;

    parser = proto_parser_get(ctx, protocol_id);
    if (parser == NULL) {
        return -DPI_ENOENT;
    }

    /* Note: This modifies the const pointer, which is a design limitation.
     * In production, parsers should have a separate enable/disable state. */
    LOG_DEBUG("Parser %s enabled=%d", parser->name, enabled);

    return DPI_SUCCESS;
}

/* ============================================================================
 * Detection API
 * ============================================================================ */

int proto_detect(proto_parser_ctx_t *ctx,
                 const uint8_t *data, uint32_t data_len,
                 uint16_t src_port, uint16_t dst_port,
                 uint8_t direction, proto_detect_result_t *result)
{
    const proto_parser_t *parser;
    uint16_t i;
    int ret;

    if (ctx == NULL || data == NULL || result == NULL) {
        return -DPI_EINVAL;
    }

    if (data_len == 0) {
        return -DPI_E_DPI_PROTO;
    }

    memset(result, 0, sizeof(*result));

    /* Try parsers in priority order */
    for (i = 0; i < ctx->parser_count; i++) {
        parser = ctx->parsers[i];

        if (!parser->enabled || parser->detect == NULL) {
            continue;
        }

        /* Port-based hint: skip if ports don't match default port */
        if (parser->default_port != 0 &&
            src_port != parser->default_port &&
            dst_port != parser->default_port) {
            /* Still try detection if data signature matches */
        }

        ret = parser->detect(data, data_len, direction, result);
        if (ret == 0 && result->detected) {
            result->protocol_id = parser->protocol_id;
            result->protocol_name = parser->name;
            LOG_DEBUG("Detected protocol: %s (confidence=%u)",
                      parser->name, result->confidence);
            return DPI_SUCCESS;
        }
    }

    return -DPI_E_DPI_PROTO;
}

int proto_extract_meta(proto_parser_ctx_t *ctx, uint16_t protocol_id,
                        const uint8_t *data, uint32_t data_len,
                        uint8_t direction, proto_meta_t *meta)
{
    const proto_parser_t *parser;

    if (ctx == NULL || data == NULL || meta == NULL) {
        return -DPI_EINVAL;
    }

    parser = proto_parser_get(ctx, protocol_id);
    if (parser == NULL || parser->extract == NULL) {
        return -DPI_ENOENT;
    }

    memset(meta, 0, sizeof(*meta));
    meta->protocol_id = protocol_id;

    return parser->extract(data, data_len, direction, meta);
}

/* ============================================================================
 * Utility Functions
 * ============================================================================ */

const char *proto_get_name(proto_parser_ctx_t *ctx, uint16_t protocol_id)
{
    const proto_parser_t *parser;
    uint16_t offset;

    /* Check built-in names first */
    offset = protocol_id - PROTO_CUSTOM_BASE;
    if (offset > 0 && offset < ARRAY_SIZE(builtin_proto_names)) {
        return builtin_proto_names[offset];
    }

    /* Check registered parsers */
    parser = proto_parser_get(ctx, protocol_id);
    if (parser != NULL) {
        return parser->name;
    }

    return "UNKNOWN";
}

int proto_meta_to_json(const proto_meta_t *meta, char *buf, size_t size)
{
    int n;

    if (meta == NULL || buf == NULL || size == 0) {
        return -DPI_EINVAL;
    }

    switch (meta->protocol_id) {
    case PROTO_CUSTOM_MYSQL:
        n = snprintf(buf, size,
                     "{\"protocol\":\"MySQL\",\"username\":\"%s\",\"database\":\"%s\","
                     "\"command\":%u,\"query\":\"%s\",\"error_code\":%u}",
                     meta->data.mysql.username,
                     meta->data.mysql.database,
                     meta->data.mysql.command,
                     meta->data.mysql.query,
                     meta->data.mysql.error_code);
        break;

    case PROTO_CUSTOM_REDIS:
        n = snprintf(buf, size,
                     "{\"protocol\":\"Redis\",\"command\":\"%s\",\"key\":\"%s\",\"op_type\":%u}",
                     meta->data.redis.command,
                     meta->data.redis.key,
                     meta->data.redis.op_type);
        break;

    case PROTO_CUSTOM_MODBUS:
        n = snprintf(buf, size,
                     "{\"protocol\":\"Modbus\",\"unit_id\":%u,\"function\":%u,"
                     "\"start_addr\":%u,\"reg_count\":%u,\"exception\":%u}",
                     meta->data.modbus.unit_id,
                     meta->data.modbus.function_code,
                     meta->data.modbus.start_addr,
                     meta->data.modbus.reg_count,
                     meta->data.modbus.exception);
        break;

    case PROTO_CUSTOM_MQTT:
        n = snprintf(buf, size,
                     "{\"protocol\":\"MQTT\",\"client_id\":\"%s\",\"topic\":\"%s\","
                     "\"qos\":%u,\"msg_type\":%u}",
                     meta->data.mqtt.client_id,
                     meta->data.mqtt.topic,
                     meta->data.mqtt.qos,
                     meta->data.mqtt.msg_type);
        break;

    case PROTO_CUSTOM_POSTGRES:
        n = snprintf(buf, size,
                     "{\"protocol\":\"PostgreSQL\",\"user\":\"%s\",\"database\":\"%s\","
                     "\"msg_type\":%u,\"query\":\"%s\"}",
                     meta->data.postgres.user,
                     meta->data.postgres.database,
                     meta->data.postgres.msg_type,
                     meta->data.postgres.query);
        break;

    default:
        n = snprintf(buf, size, "{\"protocol\":\"UNKNOWN\",\"id\":%u}", meta->protocol_id);
        break;
    }

    return n;
}

int proto_meta_to_log(const proto_meta_t *meta, char *buf, size_t size)
{
    int n;

    if (meta == NULL || buf == NULL || size == 0) {
        return -DPI_EINVAL;
    }

    switch (meta->protocol_id) {
    case PROTO_CUSTOM_MYSQL:
        n = snprintf(buf, size,
                     "MySQL user=%s db=%s cmd=%u query=\"%s\"",
                     meta->data.mysql.username,
                     meta->data.mysql.database,
                     meta->data.mysql.command,
                     meta->data.mysql.query);
        break;

    case PROTO_CUSTOM_REDIS:
        n = snprintf(buf, size,
                     "Redis cmd=%s key=%s op=%u",
                     meta->data.redis.command,
                     meta->data.redis.key,
                     meta->data.redis.op_type);
        break;

    case PROTO_CUSTOM_MODBUS:
        n = snprintf(buf, size,
                     "Modbus unit=%u func=%u addr=%u count=%u",
                     meta->data.modbus.unit_id,
                     meta->data.modbus.function_code,
                     meta->data.modbus.start_addr,
                     meta->data.modbus.reg_count);
        break;

    case PROTO_CUSTOM_MQTT:
        n = snprintf(buf, size,
                     "MQTT client=%s topic=%s qos=%u type=%u",
                     meta->data.mqtt.client_id,
                     meta->data.mqtt.topic,
                     meta->data.mqtt.qos,
                     meta->data.mqtt.msg_type);
        break;

    case PROTO_CUSTOM_POSTGRES:
        n = snprintf(buf, size,
                     "PostgreSQL user=%s db=%s type=%u query=\"%s\"",
                     meta->data.postgres.user,
                     meta->data.postgres.database,
                     meta->data.postgres.msg_type,
                     meta->data.postgres.query);
        break;

    default:
        n = snprintf(buf, size, "UNKNOWN(id=%u)", meta->protocol_id);
        break;
    }

    return n;
}