/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_smtp.h - SMTP Metadata Extraction Interface
 */

#ifndef META_SMTP_H
#define META_SMTP_H

#include <stdint.h>

#include <ndpi/ndpi_api.h>

#include "dpi_types.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * SMTP Metadata Extraction
 * ============================================================================ */

/**
 * @brief Extract SMTP metadata from nDPI flow
 * @param ndpi_flow nDPI flow structure with detected SMTP data
 * @param smtp Output SMTP metadata structure
 * @return DPI_SUCCESS on success, negative error code on failure
 *
 * Extracts the following SMTP fields:
 * - MAIL FROM address
 * - RCPT TO addresses
 * - Email subject (from DATA section)
 * - AUTH username
 * - EHLO client identifier
 * - Server 220 response identifier
 * - Authentication method
 * - STARTTLS flag
 * - Login success status
 */
int meta_smtp_extract(struct ndpi_flow_struct *ndpi_flow,
                       struct dpi_meta_smtp *smtp);

/**
 * @brief Process SMTP packet and update metadata state
 * @param payload Packet payload data
 * @param payload_len Payload length
 * @param is_from_client true if packet is from client
 * @param smtp SMTP metadata state to update
 * @return DPI_SUCCESS on success, negative error code on failure
 *
 * This function processes SMTP commands and responses incrementally,
 * building up the metadata state over the flow lifetime.
 */
int meta_smtp_process_packet(const uint8_t *payload, uint32_t payload_len,
                              bool is_from_client, struct dpi_meta_smtp *smtp);

/**
 * @brief Check if flow has SMTP metadata
 * @param ndpi_flow nDPI flow structure
 * @return true if SMTP data is available
 */
bool meta_smtp_has_data(const struct ndpi_flow_struct *ndpi_flow);

/**
 * @brief Get SMTP auth method name from enum
 * @param method SMTP auth method enum
 * @return Method name string (PLAIN, LOGIN, etc.)
 */
const char *meta_smtp_auth_method_str(enum dpi_smtp_auth_method method);

/**
 * @brief Format SMTP metadata as JSON
 * @param smtp SMTP metadata structure
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int meta_smtp_to_json(const struct dpi_meta_smtp *smtp, char *buf, size_t size);

/**
 * @brief Format SMTP metadata as log string
 * @param smtp SMTP metadata structure
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int meta_smtp_to_log(const struct dpi_meta_smtp *smtp, char *buf, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* META_SMTP_H */