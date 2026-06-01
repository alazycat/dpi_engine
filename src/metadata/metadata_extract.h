/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * metadata_extract.h - Metadata Extraction Interface
 */

#ifndef METADATA_EXTRACT_H
#define METADATA_EXTRACT_H

#include <stdint.h>
#include <stdbool.h>

#include "dpi_types.h"
#include "../dpi/dpi_engine.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Metadata Types
 * ============================================================================ */

/**
 * @brief Metadata extraction result
 */
typedef struct metadata_result {
    enum dpi_meta_type type;
    union {
        struct dpi_meta_http http;
        struct dpi_meta_tls tls;
        struct dpi_meta_dns dns;
        struct dpi_meta_smtp smtp;
        struct dpi_meta_ftp ftp;
        struct dpi_meta_ssh ssh;
        struct dpi_meta_mysql mysql;
        struct dpi_meta_postgres postgres;
        struct dpi_meta_redis redis;
    } data;
} metadata_result_t;

/* ============================================================================
 * Metadata Extraction Functions
 * ============================================================================ */

/**
 * @brief Extract metadata from flow
 * @param dpi_ctx DPI engine context
 * @param ndpi_flow nDPI flow structure
 * @param protocol_id Detected protocol ID
 * @param result Output metadata result
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int metadata_extract(dpi_engine_ctx_t *dpi_ctx,
                      struct ndpi_flow_struct *ndpi_flow,
                      uint16_t protocol_id,
                      metadata_result_t *result);

/**
 * @brief Extract HTTP metadata
 */
int metadata_extract_http(struct ndpi_flow_struct *ndpi_flow,
                           struct dpi_meta_http *http);

/**
 * @brief Extract TLS metadata
 */
int metadata_extract_tls(struct ndpi_flow_struct *ndpi_flow,
                          struct dpi_meta_tls *tls);

/**
 * @brief Extract DNS metadata
 */
int metadata_extract_dns(struct ndpi_flow_struct *ndpi_flow,
                          struct dpi_meta_dns *dns);

/**
 * @brief Extract SMTP metadata
 */
int metadata_extract_smtp(struct ndpi_flow_struct *ndpi_flow,
                           struct dpi_meta_smtp *smtp);

/**
 * @brief Extract FTP metadata
 */
int metadata_extract_ftp(struct ndpi_flow_struct *ndpi_flow,
                          struct dpi_meta_ftp *ftp);

/**
 * @brief Extract SSH metadata
 */
int metadata_extract_ssh(struct ndpi_flow_struct *ndpi_flow,
                          struct dpi_meta_ssh *ssh);

/**
 * @brief Extract MySQL metadata
 */
int metadata_extract_mysql(struct ndpi_flow_struct *ndpi_flow,
                            struct dpi_meta_mysql *mysql);

/**
 * @brief Extract PostgreSQL metadata
 */
int metadata_extract_postgres(struct ndpi_flow_struct *ndpi_flow,
                               struct dpi_meta_postgres *postgres);

/**
 * @brief Extract Redis metadata
 */
int metadata_extract_redis(struct ndpi_flow_struct *ndpi_flow,
                            struct dpi_meta_redis *redis);

/* ============================================================================
 * Metadata Output
 * ============================================================================ */

/**
 * @brief Format metadata as JSON
 * @param result Metadata result
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int metadata_to_json(const metadata_result_t *result, char *buf, size_t size);

/**
 * @brief Format metadata as log string
 * @param result Metadata result
 * @param buf Output buffer
 * @param size Buffer size
 * @return Number of characters written
 */
int metadata_to_log(const metadata_result_t *result, char *buf, size_t size);

/* ============================================================================
 * Utility Functions
 * ============================================================================ */

/**
 * @brief Check if protocol has metadata
 * @param protocol_id Protocol ID
 * @return true if protocol has extractable metadata
 */
bool metadata_has_extractable(uint16_t protocol_id);

/**
 * @brief Get metadata type for protocol
 * @param protocol_id Protocol ID
 * @return Metadata type or 0 if none
 */
enum dpi_meta_type metadata_type_for_protocol(uint16_t protocol_id);

/**
 * @brief Get metadata type name
 * @param type Metadata type
 * @return Type name string
 */
const char *metadata_type_name(enum dpi_meta_type type);

#ifdef __cplusplus
}
#endif

#endif /* METADATA_EXTRACT_H */