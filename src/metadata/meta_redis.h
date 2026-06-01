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

#include "dpi_types.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Redis Metadata Extraction
 * ============================================================================ */

/**
 * @brief Extract Redis metadata from nDPI flow
 * @param ndpi_flow nDPI flow structure with detected Redis data
 * @param redis Output Redis metadata structure
 * @return DPI_SUCCESS on success, negative error code on failure
 *
 * Extracts the following Redis fields:
 * - Command type (GET, SET, DEL, KEYS, etc.)
 * - Key name (first argument)
 * - Pattern (for KEYS/SCAN commands)
 * - Database index (from SELECT)
 * - Operation type (read/write/delete/admin)
 * - Dangerous command detection
 */
int meta_redis_extract(struct ndpi_flow_struct *ndpi_flow,
                        struct dpi_meta_redis *redis);

/**
 * @brief Process Redis packet and update metadata state
 * @param payload Packet payload data
 * @param payload_len Payload length
 * @param is_from_client true if packet is from client
 * @param redis Redis metadata state to update
 * @return DPI_SUCCESS on success, negative error code on failure
 *
 * This function processes Redis RESP protocol messages incrementally,
 * extracting commands, keys, and detecting dangerous operations.
 */
int meta_redis_process_packet(const uint8_t *payload, uint32_t payload_len,
                               bool is_from_client, struct dpi_meta_redis *redis);

/**
 * @brief Check if flow has Redis metadata
 * @param ndpi_flow nDPI flow structure
 * @return true if Redis data is available
 */
bool meta_redis_has_data(const struct ndpi_flow_struct *ndpi_flow);

/**
 * @brief Parse Redis command (RESP array format)
 * @param data Packet data starting with '*' (array marker)
 * @param data_len Data length
 * @param redis Output Redis metadata
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int meta_redis_parse_command(const uint8_t *data, uint32_t data_len,
                              struct dpi_meta_redis *redis);

/**
 * @brief Parse Redis response
 * @param data Packet data
 * @param data_len Data length
 * @param redis Output Redis metadata
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int meta_redis_parse_response(const uint8_t *data, uint32_t data_len,
                               struct dpi_meta_redis *redis);

/**
 * @brief Detect dangerous Redis commands
 * @param command Redis command string (uppercase)
 * @return true if command is dangerous
 */
bool meta_redis_is_dangerous_command(const char *command);

/**
 * @brief Get operation type from command
 * @param command Redis command string (uppercase)
 * @return Operation type enum
 */
enum dpi_redis_op_type meta_redis_get_op_type(const char *command);

/**
 * @brief Get Redis command name string
 * @param op_type Operation type enum
 * @return Operation type name string
 */
const char *meta_redis_op_type_str(enum dpi_redis_op_type op_type);

/**
 * @brief Format Redis metadata as JSON
 * @param redis Redis metadata structure
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int meta_redis_to_json(const struct dpi_meta_redis *redis, char *buf, size_t size);

/**
 * @brief Format Redis metadata as log string
 * @param redis Redis metadata structure
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int meta_redis_to_log(const struct dpi_meta_redis *redis, char *buf, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* META_REDIS_H */