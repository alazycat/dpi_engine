/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_smtp.h - SMTP Metadata Extraction Interface
 */

#ifndef META_SMTP_H
#define META_SMTP_H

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
 * SMTP Metadata Handler
 * ============================================================================ */

/**
 * @brief Get SMTP metadata handler
 * @return Pointer to SMTP handler definition
 */
const metadata_handler_t *meta_smtp_get_handler(void);

/* ============================================================================
 * SMTP-specific Functions (for backward compatibility)
 * ============================================================================ */

/**
 * @brief Process SMTP packet and update metadata state
 * @param payload Packet payload data
 * @param payload_len Payload length
 * @param is_from_client true if packet is from client
 * @param state SMTP metadata state (meta_smtp_state_t*)
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int meta_smtp_process_packet(const uint8_t *payload, uint16_t payload_len,
                              bool is_from_client, void *state);

/**
 * @brief Extract SMTP metadata from nDPI flow
 * @param ndpi_flow nDPI flow structure
 * @param output Output buffer (meta_smtp_state_t*)
 * @param state SMTP state (may be NULL)
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int meta_smtp_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state);

/**
 * @brief Format SMTP metadata as JSON
 * @param meta SMTP metadata structure
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int meta_smtp_to_json(const void *meta, char *buf, size_t size);

/**
 * @brief Get SMTP auth method name from enum
 * @param method SMTP auth method enum
 * @return Method name string (PLAIN, LOGIN, etc.)
 */
const char *meta_smtp_auth_method_str(smtp_auth_method_t method);

#ifdef __cplusplus
}
#endif

#endif /* META_SMTP_H */
