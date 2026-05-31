/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_http.h - HTTP Metadata Extraction Interface
 */

#ifndef META_HTTP_H
#define META_HTTP_H

#include <stdint.h>

#include <ndpi/ndpi_api.h>

#include "dpi_types.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * HTTP Metadata Extraction
 * ============================================================================ */

/**
 * @brief Extract HTTP metadata from nDPI flow
 * @param ndpi_flow nDPI flow structure with detected HTTP data
 * @param http Output HTTP metadata structure
 * @return DPI_SUCCESS on success, negative error code on failure
 *
 * Extracts the following HTTP fields:
 * - Request method (GET, POST, PUT, DELETE, etc.)
 * - Full URL
 * - Host header
 * - User-Agent
 * - Content-Type
 * - Referer
 * - Response status code
 */
int meta_http_extract(struct ndpi_flow_struct *ndpi_flow,
                       struct dpi_meta_http *http);

/**
 * @brief Check if flow has HTTP metadata
 * @param ndpi_flow nDPI flow structure
 * @return true if HTTP data is available
 */
bool meta_http_has_data(const struct ndpi_flow_struct *ndpi_flow);

/**
 * @brief Get HTTP method string from nDPI enum
 * @param method nDPI HTTP method enum
 * @return Method string (GET, POST, etc.)
 */
const char *meta_http_method_str(ndpi_http_method_enum method);

/**
 * @brief Format HTTP metadata as JSON
 * @param http HTTP metadata structure
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int meta_http_to_json(const struct dpi_meta_http *http, char *buf, size_t size);

/**
 * @brief Format HTTP metadata as log string
 * @param http HTTP metadata structure
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int meta_http_to_log(const struct dpi_meta_http *http, char *buf, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* META_HTTP_H */