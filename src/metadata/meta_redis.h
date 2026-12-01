/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_redis.h - Redis Metadata Extraction Interface
 */

#ifndef META_REDIS_H
#define META_REDIS_H

#include <stdint.h>
#include <stdbool.h>

#include <ndpi/ndpi_api.h>

#include "metadata_handler.h"
#include "metadata_state.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Redis Metadata Handler
 * ============================================================================ */

const metadata_handler_t *meta_redis_get_handler(void);

/* ============================================================================
 * Redis-specific Functions
 * ============================================================================ */

/**
 * @brief Incremental RESP parser (handler process_packet callback)
 * @param payload Packet payload data
 * @param payload_len Payload length
 * @param is_from_client True if from client (command direction)
 * @param state meta_redis_state_t accumulated by the framework
 * @return DPI_SUCCESS or negative error code
 *
 * Client payloads go through meta_redis_parse_command, server payloads
 * through meta_redis_parse_response. Parsed fields are merged into the
 * accumulated state (the underlying parsers memset their output, so a
 * stack-local object is decoded first and merged afterwards). Only
 * complete single-packet RESP messages are decoded; fragmented messages
 * are not reassembled here.
 */
int meta_redis_process_packet(const uint8_t *payload, uint16_t payload_len,
                              bool is_from_client, void *state);

/**
 * @brief Extract accumulated Redis metadata
 * @return DPI_SUCCESS once a command or response was decoded (or the
 *         nDPI banner fallback applies), negative error code while no
 *         useful data has been seen
 */
int meta_redis_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state);

int meta_redis_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state);

int meta_redis_to_json(const void *meta, char *buf, size_t size);

bool meta_redis_has_data(const struct ndpi_flow_struct *ndpi_flow);

const char *meta_redis_op_type_str(redis_op_type_t type);

/**
 * @brief Parse Redis RESP command
 * @param data Raw packet data
 * @param len Data length
 * @param redis Output metadata structure
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int meta_redis_parse_command(const uint8_t *data, uint32_t len, meta_redis_state_t *redis);

/**
 * @brief Parse Redis RESP response
 * @param data Raw packet data
 * @param len Data length
 * @param redis Output metadata structure
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int meta_redis_parse_response(const uint8_t *data, uint32_t len, meta_redis_state_t *redis);

/**
 * @brief Check if command is dangerous
 * @param cmd Command name (uppercase)
 * @return true if dangerous, false otherwise
 */
bool meta_redis_is_dangerous_command(const char *cmd);

/**
 * @brief Get operation type for command
 * @param cmd Command name (uppercase)
 * @return Operation type enumeration
 */
redis_op_type_t meta_redis_get_op_type(const char *cmd);

#ifdef __cplusplus
}
#endif

#endif /* META_REDIS_H */
