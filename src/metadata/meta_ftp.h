/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_ftp.h - FTP Metadata Extraction Interface
 */

#ifndef META_FTP_H
#define META_FTP_H

#include <stdint.h>

#include <ndpi/ndpi_api.h>

#include "dpi_types.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * FTP Metadata Extraction
 * ============================================================================ */

/**
 * @brief Extract FTP metadata from nDPI flow
 * @param ndpi_flow nDPI flow structure with detected FTP data
 * @param ftp Output FTP metadata structure
 * @return DPI_SUCCESS on success, negative error code on failure
 *
 * Extracts the following FTP fields:
 * - Username from USER command
 * - Server 220 response identifier
 * - Current transfer filename
 * - Data channel IP and port (from PASV/PORT)
 * - File size
 * - Transfer type (ASCII/BINARY)
 * - Transfer direction (upload/download)
 * - Passive mode flag
 * - Login success status
 */
int meta_ftp_extract(struct ndpi_flow_struct *ndpi_flow,
                      struct dpi_meta_ftp *ftp);

/**
 * @brief Process FTP packet and update metadata state
 * @param payload Packet payload data
 * @param payload_len Payload length
 * @param is_from_client true if packet is from client
 * @param ftp FTP metadata state to update
 * @return DPI_SUCCESS on success, negative error code on failure
 *
 * This function processes FTP commands and responses incrementally,
 * building up the metadata state over the flow lifetime.
 */
int meta_ftp_process_packet(const uint8_t *payload, uint32_t payload_len,
                              bool is_from_client, struct dpi_meta_ftp *ftp);

/**
 * @brief Check if flow has FTP metadata
 * @param ndpi_flow nDPI flow structure
 * @return true if FTP data is available
 */
bool meta_ftp_has_data(const struct ndpi_flow_struct *ndpi_flow);

/**
 * @brief Parse PASV response for data channel info
 * @param response PASV response string (227 Entering Passive Mode...)
 * @param ip Output IP address buffer
 * @param ip_size IP buffer size
 * @param port Output port number
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int meta_ftp_parse_pasv(const char *response, char *ip, size_t ip_size,
                         uint16_t *port);

/**
 * @brief Parse PORT command for data channel info
 * @param command PORT command string
 * @param ip Output IP address buffer
 * @param ip_size IP buffer size
 * @param port Output port number
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int meta_ftp_parse_port(const char *command, char *ip, size_t ip_size,
                         uint16_t *port);

/**
 * @brief Get FTP transfer type name from enum
 * @param type FTP transfer type enum
 * @return Type name string (ASCII, BINARY)
 */
const char *meta_ftp_transfer_type_str(enum dpi_ftp_transfer_type type);

/**
 * @brief Get FTP transfer direction name from enum
 * @param dir FTP transfer direction enum
 * @return Direction name string (DOWNLOAD, UPLOAD)
 */
const char *meta_ftp_transfer_dir_str(enum dpi_ftp_transfer_dir dir);

/**
 * @brief Format FTP metadata as JSON
 * @param ftp FTP metadata structure
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int meta_ftp_to_json(const struct dpi_meta_ftp *ftp, char *buf, size_t size);

/**
 * @brief Format FTP metadata as log string
 * @param ftp FTP metadata structure
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int meta_ftp_to_log(const struct dpi_meta_ftp *ftp, char *buf, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* META_FTP_H */