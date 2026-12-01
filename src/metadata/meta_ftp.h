/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_ftp.h - FTP Metadata Extraction Interface
 */

#ifndef META_FTP_H
#define META_FTP_H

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
 * FTP Metadata Handler
 * ============================================================================ */

/**
 * @brief Get FTP metadata handler
 * @return Pointer to FTP handler definition
 */
const metadata_handler_t *meta_ftp_get_handler(void);

/* ============================================================================
 * FTP-specific Functions
 * ============================================================================ */

int meta_ftp_process_packet(const uint8_t *payload, uint16_t payload_len,
                             bool is_from_client, void *state);

int meta_ftp_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state);

int meta_ftp_to_json(const void *meta, char *buf, size_t size);

const char *meta_ftp_transfer_type_str(ftp_transfer_type_t type);

const char *meta_ftp_transfer_dir_str(ftp_transfer_dir_t dir);

#ifdef __cplusplus
}
#endif

#endif /* META_FTP_H */
