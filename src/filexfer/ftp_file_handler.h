/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ftp_file_handler.h - FTP File Transfer Handler Interface
 *
 * Two cooperating handlers registered with the file detector:
 *  - ftp_control_file_handler (NDPI_PROTOCOL_FTP): observes the
 *    control connection and publishes data-channel port correlations
 *  - ftp_data_file_handler (NDPI_PROTOCOL_FTP_DATA): recognises the
 *    data connection and starts the file transfer
 */

#ifndef FTP_FILE_HANDLER_H
#define FTP_FILE_HANDLER_H

#include "filexfer/file_protocol_handler.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Get the FTP control connection handler
 */
const file_protocol_handler_t *ftp_control_file_handler_get(void);

/**
 * @brief Get the FTP data connection handler
 */
const file_protocol_handler_t *ftp_data_file_handler_get(void);

#ifdef __cplusplus
}
#endif

#endif /* FTP_FILE_HANDLER_H */
