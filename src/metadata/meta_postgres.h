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

#include "metadata_handler.h"
#include "metadata_state.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * PostgreSQL Metadata Handler
 * ============================================================================ */

const metadata_handler_t *meta_postgres_get_handler(void);

/* ============================================================================
 * PostgreSQL-specific Functions
 * ============================================================================ */

/**
 * @brief Incremental PostgreSQL message parser (handler process_packet)
 * @param payload Packet payload data
 * @param payload_len Payload length
 * @param is_from_client True if from client (query direction)
 * @param state meta_postgres_state_t accumulated by the framework
 * @return DPI_SUCCESS or negative error code
 *
 * Decodes the client startup message (user/database/application_name),
 * simple queries ('Q'), authentication exchanges ('R'), backend key data
 * ('K'), error notices ('E'), parameter status server_version ('S') and
 * prepared statements ('P'). Messages larger than the state buffer are
 * dropped whole.
 */
int meta_postgres_process_packet(const uint8_t *payload, uint16_t payload_len,
                                 bool is_from_client, void *state);

/**
 * @brief Extract accumulated PostgreSQL metadata
 * @return DPI_SUCCESS once useful data was parsed, negative error code
 *         while no useful data has been seen
 */
int meta_postgres_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state);

int meta_postgres_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state);

int meta_postgres_to_json(const void *meta, char *buf, size_t size);

bool meta_postgres_has_data(const struct ndpi_flow_struct *ndpi_flow);

const char *meta_postgres_auth_method_str(pgsql_auth_method_t method);

#ifdef __cplusplus
}
#endif

#endif /* META_POSTGRES_H */
