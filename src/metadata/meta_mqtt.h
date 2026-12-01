/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_mqtt.h - MQTT Metadata Extraction Interface
 */

#ifndef META_MQTT_H
#define META_MQTT_H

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
 * MQTT Metadata Handler
 * ============================================================================ */

const metadata_handler_t *meta_mqtt_get_handler(void);

/* ============================================================================
 * MQTT-specific Functions
 * ============================================================================ */

/**
 * @brief Incremental MQTT frame parser (handler process_packet callback)
 * @param payload Packet payload data
 * @param payload_len Payload length
 * @param is_from_client True if from client
 * @param state meta_mqtt_state_t accumulated by the framework
 * @return DPI_SUCCESS or negative error code
 *
 * Frames larger than the state buffer capacity are dropped whole (the
 * stream cannot be resynchronized inside a binary MQTT frame); typical
 * CONNECT/PUBLISH traffic is far below the limit.
 */
int meta_mqtt_process_packet(const uint8_t *payload, uint16_t payload_len,
                             bool is_from_client, void *state);

/**
 * @brief Extract accumulated MQTT metadata
 * @return DPI_SUCCESS once at least one frame was observed, negative
 *         error code otherwise
 */
int meta_mqtt_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state);

/**
 * @brief Format metadata as JSON
 */
int meta_mqtt_to_json(const void *meta, char *buf, size_t size);

/**
 * @brief Human-readable MQTT packet type name (1-15)
 */
const char *meta_mqtt_packet_type_name(uint8_t type);

#ifdef __cplusplus
}
#endif

#endif /* META_MQTT_H */
