/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_modbus.h - Modbus/TCP Metadata Extraction Interface
 */

#ifndef META_MODBUS_H
#define META_MODBUS_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include <ndpi/ndpi_api.h>

#include "metadata_handler.h"
#include "metadata_state.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Modbus Metadata Handler
 * ============================================================================ */

const metadata_handler_t *meta_modbus_get_handler(void);

/* ============================================================================
 * Modbus-specific Functions
 * ============================================================================ */

/**
 * @brief Incremental MBAP frame parser (handler process_packet callback)
 * @param payload Packet payload data
 * @param payload_len Payload length
 * @param is_from_client True if from client (request direction)
 * @param state meta_modbus_state_t accumulated by the framework
 * @return DPI_SUCCESS or negative error code
 */
int meta_modbus_process_packet(const uint8_t *payload, uint16_t payload_len,
                               bool is_from_client, void *state);

/**
 * @brief Extract accumulated Modbus metadata
 * @param ndpi_flow nDPI flow structure (unused, kept for interface parity)
 * @param output Output buffer (meta_modbus_state_t)
 * @param state Accumulated state
 * @return DPI_SUCCESS once at least one response frame was parsed
 *         (request-only flows keep retrying until the flow expires),
 *         negative error code otherwise
 */
int meta_modbus_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state);

/**
 * @brief Format metadata as JSON (numeric fields only, no escaping)
 */
int meta_modbus_to_json(const void *meta, char *buf, size_t size);

/**
 * @brief Human-readable function code name (0x01-0x10 common set)
 */
const char *meta_modbus_function_name(uint8_t fc);

/**
 * @brief Human-readable Modbus exception code name (0x01-0x0B)
 */
const char *meta_modbus_exception_name(uint8_t code);

#ifdef __cplusplus
}
#endif

#endif /* META_MODBUS_H */
