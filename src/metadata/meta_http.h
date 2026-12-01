/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_http.h - HTTP Metadata Extraction Interface
 */

#ifndef META_HTTP_H
#define META_HTTP_H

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
 * HTTP Metadata Handler
 * ============================================================================ */

/**
 * @brief Get HTTP metadata handler
 * @return Pointer to HTTP handler definition
 */
const metadata_handler_t *meta_http_get_handler(void);

/* ============================================================================
 * HTTP-specific Functions
 * ============================================================================ */

int meta_http_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state);

int meta_http_to_json(const void *meta, char *buf, size_t size);

bool meta_http_has_data(const struct ndpi_flow_struct *ndpi_flow);

const char *meta_http_method_str(ndpi_http_method method);

#ifdef __cplusplus
}
#endif

#endif /* META_HTTP_H */
