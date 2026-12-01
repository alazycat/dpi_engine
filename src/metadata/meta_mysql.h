/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_mysql.h - MySQL Metadata Extraction Interface
 */

#ifndef META_MYSQL_H
#define META_MYSQL_H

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
 * MySQL Metadata Handler
 * ============================================================================ */

const metadata_handler_t *meta_mysql_get_handler(void);

/* ============================================================================
 * MySQL-specific Functions
 * ============================================================================ */

int meta_mysql_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state);

int meta_mysql_to_json(const void *meta, char *buf, size_t size);

bool meta_mysql_has_data(const struct ndpi_flow_struct *ndpi_flow);

const char *meta_mysql_auth_method_str(mysql_auth_method_t method);

const char *meta_mysql_cmd_name(uint8_t cmd);

#ifdef __cplusplus
}
#endif

#endif /* META_MYSQL_H */
