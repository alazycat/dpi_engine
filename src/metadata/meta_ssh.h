/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_ssh.h - SSH Metadata Extraction Interface
 */

#ifndef META_SSH_H
#define META_SSH_H

#include <stdint.h>

#include <ndpi/ndpi_api.h>

#include "dpi_types.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * SSH Metadata Extraction
 * ============================================================================ */

/**
 * @brief Extract SSH metadata from nDPI flow
 * @param ndpi_flow nDPI flow structure with detected SSH data
 * @param ssh Output SSH metadata structure
 * @return DPI_SUCCESS on success, negative error code on failure
 *
 * Extracts the following SSH fields:
 * - Client/server version strings
 * - HASSH fingerprints (client/server)
 * - Key exchange algorithms
 * - Encryption algorithms
 * - MAC algorithms
 * - Host key type
 * - Authentication method
 */
int meta_ssh_extract(struct ndpi_flow_struct *ndpi_flow,
                      struct dpi_meta_ssh *ssh);

/**
 * @brief Process SSH packet and update metadata state
 * @param payload Packet payload data
 * @param payload_len Payload length
 * @param is_from_client true if packet is from client
 * @param ssh SSH metadata state to update
 * @return DPI_SUCCESS on success, negative error code on failure
 *
 * This function processes SSH protocol messages incrementally,
 * extracting version strings and algorithm negotiations.
 */
int meta_ssh_process_packet(const uint8_t *payload, uint32_t payload_len,
                             bool is_from_client, struct dpi_meta_ssh *ssh);

/**
 * @brief Check if flow has SSH metadata
 * @param ndpi_flow nDPI flow structure
 * @return true if SSH data is available
 */
bool meta_ssh_has_data(const struct ndpi_flow_struct *ndpi_flow);

/**
 * @brief Parse SSH version string
 * @param version_str Version string (SSH-2.0-OpenSSH_8.4)
 * @param proto_version Output protocol version (1 or 2)
 * @param software Output software name buffer
 * @param software_size Software buffer size
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int meta_ssh_parse_version(const char *version_str,
                            uint8_t *proto_version,
                            char *software, size_t software_size);

/**
 * @brief Get SSH auth method name from enum
 * @param method SSH auth method enum
 * @return Method name string
 */
const char *meta_ssh_auth_method_str(enum dpi_ssh_auth_method method);

/**
 * @brief Format SSH metadata as JSON
 * @param ssh SSH metadata structure
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int meta_ssh_to_json(const struct dpi_meta_ssh *ssh, char *buf, size_t size);

/**
 * @brief Format SSH metadata as log string
 * @param ssh SSH metadata structure
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int meta_ssh_to_log(const struct dpi_meta_ssh *ssh, char *buf, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* META_SSH_H */
