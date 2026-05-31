/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_tls.h - TLS Metadata Extraction Interface
 */

#ifndef META_TLS_H
#define META_TLS_H

#include <stdint.h>
#include <stdbool.h>

#include <ndpi/ndpi_api.h>

#include "dpi_types.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * TLS Version Constants
 * ============================================================================ */

#define TLS_VERSION_SSL_30   0x0300
#define TLS_VERSION_TLS_10   0x0301
#define TLS_VERSION_TLS_11   0x0302
#define TLS_VERSION_TLS_12   0x0303
#define TLS_VERSION_TLS_13   0x0304

/* ============================================================================
 * TLS Metadata Extraction
 * ============================================================================ */

/**
 * @brief Extract TLS metadata from nDPI flow
 * @param ndpi_flow nDPI flow structure with detected TLS data
 * @param tls Output TLS metadata structure
 * @return DPI_SUCCESS on success, negative error code on failure
 *
 * Extracts the following TLS fields:
 * - Server Name Indication (SNI)
 * - TLS version
 * - Cipher suite
 * - Certificate issuer DN
 * - Certificate subject DN
 * - Certificate validation status
 */
int meta_tls_extract(struct ndpi_flow_struct *ndpi_flow,
                      struct dpi_meta_tls *tls);

/**
 * @brief Check if flow has TLS metadata
 * @param ndpi_flow nDPI flow structure
 * @return true if TLS data is available
 */
bool meta_tls_has_data(const struct ndpi_flow_struct *ndpi_flow);

/**
 * @brief Get TLS version string
 * @param version TLS version code
 * @return Version string (TLS 1.2, TLS 1.3, etc.)
 */
const char *meta_tls_version_str(uint8_t version);

/**
 * @brief Get cipher suite name
 * @param cipher_suite Cipher suite ID
 * @return Cipher suite name or "UNKNOWN"
 */
const char *meta_tls_cipher_name(uint16_t cipher_suite);

/**
 * @brief Format TLS metadata as JSON
 * @param tls TLS metadata structure
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int meta_tls_to_json(const struct dpi_meta_tls *tls, char *buf, size_t size);

/**
 * @brief Format TLS metadata as log string
 * @param tls TLS metadata structure
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int meta_tls_to_log(const struct dpi_meta_tls *tls, char *buf, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* META_TLS_H */