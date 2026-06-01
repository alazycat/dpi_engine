/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_mysql.h - MySQL Metadata Extraction Interface
 */

#ifndef META_MYSQL_H
#define META_MYSQL_H

#include <stdint.h>
#include <stdbool.h>

#include <ndpi/ndpi_api.h>

#include "dpi_types.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * MySQL Metadata Extraction
 * ============================================================================ */

/**
 * @brief Extract MySQL metadata from nDPI flow
 * @param ndpi_flow nDPI flow structure with detected MySQL data
 * @param mysql Output MySQL metadata structure
 * @return DPI_SUCCESS on success, negative error code on failure
 *
 * Extracts the following MySQL fields:
 * - Server version from greeting packet
 * - Connection ID
 * - Username and database from handshake
 * - SQL queries from COM_QUERY packets
 * - Error codes from error responses
 * - Sensitive operation detection
 */
int meta_mysql_extract(struct ndpi_flow_struct *ndpi_flow,
                        struct dpi_meta_mysql *mysql);

/**
 * @brief Process MySQL packet and update metadata state
 * @param payload Packet payload data
 * @param payload_len Payload length
 * @param is_from_client true if packet is from client
 * @param mysql MySQL metadata state to update
 * @return DPI_SUCCESS on success, negative error code on failure
 *
 * This function processes MySQL protocol messages incrementally,
 * extracting version strings, queries, and detecting sensitive operations.
 */
int meta_mysql_process_packet(const uint8_t *payload, uint32_t payload_len,
                               bool is_from_client, struct dpi_meta_mysql *mysql);

/**
 * @brief Check if flow has MySQL metadata
 * @param ndpi_flow nDPI flow structure
 * @return true if MySQL data is available
 */
bool meta_mysql_has_data(const struct ndpi_flow_struct *ndpi_flow);

/**
 * @brief Parse MySQL greeting packet (server -> client)
 * @param data Packet data starting from greeting payload
 * @param data_len Data length
 * @param mysql Output MySQL metadata
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int meta_mysql_parse_greeting(const uint8_t *data, uint32_t data_len,
                               struct dpi_meta_mysql *mysql);

/**
 * @brief Parse MySQL handshake response (client -> server)
 * @param data Packet data
 * @param data_len Data length
 * @param mysql Output MySQL metadata
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int meta_mysql_parse_handshake_response(const uint8_t *data, uint32_t data_len,
                                         struct dpi_meta_mysql *mysql);

/**
 * @brief Parse MySQL command packet
 * @param data Packet data
 * @param data_len Data length
 * @param mysql Output MySQL metadata
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int meta_mysql_parse_command(const uint8_t *data, uint32_t data_len,
                              struct dpi_meta_mysql *mysql);

/**
 * @brief Parse MySQL response packet
 * @param data Packet data
 * @param data_len Data length
 * @param mysql Output MySQL metadata
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int meta_mysql_parse_response(const uint8_t *data, uint32_t data_len,
                               struct dpi_meta_mysql *mysql);

/**
 * @brief Detect sensitive SQL operations
 * @param query SQL query string
 * @return true if query contains sensitive operations
 */
bool meta_mysql_is_sensitive_query(const char *query);

/**
 * @brief Extract table name from SQL query
 * @param query SQL query string
 * @param table Output table name buffer
 * @param table_size Buffer size
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int meta_mysql_extract_table(const char *query, char *table, size_t table_size);

/**
 * @brief Get MySQL command name from enum
 * @param cmd MySQL command enum
 * @return Command name string
 */
const char *meta_mysql_cmd_name(uint8_t cmd);

/**
 * @brief Get MySQL auth method name from enum
 * @param method MySQL auth method enum
 * @return Method name string
 */
const char *meta_mysql_auth_method_str(enum dpi_mysql_auth_method method);

/**
 * @brief Format MySQL metadata as JSON
 * @param mysql MySQL metadata structure
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int meta_mysql_to_json(const struct dpi_meta_mysql *mysql, char *buf, size_t size);

/**
 * @brief Format MySQL metadata as log string
 * @param mysql MySQL metadata structure
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int meta_mysql_to_log(const struct dpi_meta_mysql *mysql, char *buf, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* META_MYSQL_H */
