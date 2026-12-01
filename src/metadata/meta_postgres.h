/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_postgres.h - PostgreSQL Metadata Extraction Interface
 */

#ifndef META_POSTGRES_H
#define META_POSTGRES_H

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
 * PostgreSQL Metadata Handler
 * ============================================================================ */

const metadata_handler_t *meta_postgres_get_handler(void);

/* ============================================================================
 * PostgreSQL-specific Functions
 * ============================================================================ */

int meta_postgres_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state);

int meta_postgres_to_json(const void *meta, char *buf, size_t size);

bool meta_postgres_has_data(const struct ndpi_flow_struct *ndpi_flow);

const char *meta_postgres_auth_method_str(pgsql_auth_method_t method);

#ifdef __cplusplus
}
#endif

#endif /* META_POSTGRES_H */
