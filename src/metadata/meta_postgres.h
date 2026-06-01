/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_postgres.h - PostgreSQL Metadata Extraction Interface
 */

#ifndef META_POSTGRES_H
#define META_POSTGRES_H

#include <stdint.h>
#include <stdbool.h>

#include <ndpi/ndpi_api.h>

#include "dpi_types.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * PostgreSQL Metadata Extraction
 * ============================================================================ */

/**
 * @brief Extract PostgreSQL metadata from nDPI flow
 * @param ndpi_flow nDPI flow structure with detected PostgreSQL data
 * @param postgres Output PostgreSQL metadata structure
 * @return DPI_SUCCESS on success, negative error code on failure
 *
 * Extracts the following PostgreSQL fields:
 * - Server version from ParameterStatus
 * - Backend PID and cancel key
 * - Username and database from startup message
 * - SQL queries from Query messages
 * - Error messages
 * - Authentication method and status
 */
int meta_postgres_extract(struct ndpi_flow_struct *ndpi_flow,
                           struct dpi_meta_postgres *postgres);

/**
 * @brief Process PostgreSQL packet and update metadata state
 * @param payload Packet payload data
 * @param payload_len Payload length
 * @param is_from_client true if packet is from client
 * @param postgres PostgreSQL metadata state to update
 * @return DPI_SUCCESS on success, negative error code on failure
 *
 * This function processes PostgreSQL protocol messages incrementally,
 * extracting version strings, queries, and detecting sensitive operations.
 */
int meta_postgres_process_packet(const uint8_t *payload, uint32_t payload_len,
                                  bool is_from_client, struct dpi_meta_postgres *postgres);

/**
 * @brief Check if flow has PostgreSQL metadata
 * @param ndpi_flow nDPI flow structure
 * @return true if PostgreSQL data is available
 */
bool meta_postgres_has_data(const struct ndpi_flow_struct *ndpi_flow);

/**
 * @brief Parse PostgreSQL startup message
 * @param data Packet data
 * @param data_len Data length
 * @param postgres Output PostgreSQL metadata
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int meta_postgres_parse_startup(const uint8_t *data, uint32_t data_len,
                                 struct dpi_meta_postgres *postgres);

/**
 * @brief Parse PostgreSQL authentication message (backend)
 * @param data Packet data
 * @param data_len Data length
 * @param postgres Output PostgreSQL metadata
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int meta_postgres_parse_auth(const uint8_t *data, uint32_t data_len,
                              struct dpi_meta_postgres *postgres);

/**
 * @brief Parse PostgreSQL query message (frontend)
 * @param data Packet data
 * @param data_len Data length
 * @param postgres Output PostgreSQL metadata
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int meta_postgres_parse_query(const uint8_t *data, uint32_t data_len,
                               struct dpi_meta_postgres *postgres);

/**
 * @brief Parse PostgreSQL parameter status message (backend)
 * @param data Packet data
 * @param data_len Data length
 * @param postgres Output PostgreSQL metadata
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int meta_postgres_parse_parameter(const uint8_t *data, uint32_t data_len,
                                  struct dpi_meta_postgres *postgres);

/**
 * @brief Parse PostgreSQL error response message (backend)
 * @param data Packet data
 * @param data_len Data length
 * @param postgres Output PostgreSQL metadata
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int meta_postgres_parse_error(const uint8_t *data, uint32_t data_len,
                               struct dpi_meta_postgres *postgres);

/**
 * @brief Parse PostgreSQL backend key data message
 * @param data Packet data
 * @param data_len Data length
 * @param postgres Output PostgreSQL metadata
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int meta_postgres_parse_backend_key(const uint8_t *data, uint32_t data_len,
                                     struct dpi_meta_postgres *postgres);

/**
 * @brief Detect sensitive SQL operations
 * @param query SQL query string
 * @return true if query contains sensitive operations
 */
bool meta_postgres_is_sensitive_query(const char *query);

/**
 * @brief Extract table name from SQL query
 * @param query SQL query string
 * @param table Output table name buffer
 * @param table_size Buffer size
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int meta_postgres_extract_table(const char *query, char *table, size_t table_size);

/**
 * @brief Get PostgreSQL message type name
 * @param msg_type Message type byte
 * @return Message type name string
 */
const char *meta_postgres_msg_type_name(uint8_t msg_type);

/**
 * @brief Get PostgreSQL auth method name from enum
 * @param method Auth method enum
 * @return Method name string
 */
const char *meta_postgres_auth_method_str(enum dpi_pgsql_auth_method method);

/**
 * @brief Format PostgreSQL metadata as JSON
 * @param postgres PostgreSQL metadata structure
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int meta_postgres_to_json(const struct dpi_meta_postgres *postgres, char *buf, size_t size);

/**
 * @brief Format PostgreSQL metadata as log string
 * @param postgres PostgreSQL metadata structure
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int meta_postgres_to_log(const struct dpi_meta_postgres *postgres, char *buf, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* META_POSTGRES_H */
