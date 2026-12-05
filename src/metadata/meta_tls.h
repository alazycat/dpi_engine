/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_tls.h - TLS Metadata Extraction Interface
 */

#ifndef META_TLS_H
#define META_TLS_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include <ndpi/ndpi_api.h>

#include "metadata_handler.h"
#include "metadata_state.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * TLS Metadata Handler
 * ============================================================================ */

const metadata_handler_t *meta_tls_get_handler(void);

/* ============================================================================
 * TLS-specific Functions
 * ============================================================================ */

int meta_tls_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state);

/**
 * @brief Incremental handler: reassemble the ClientHello and count the
 *        server side (the certificate arrives there)
 */
int meta_tls_process_packet(const uint8_t *payload, uint16_t payload_len,
                            bool is_from_client, void *state);

/**
 * @brief Build the JA3 string for one ClientHello handshake message
 *
 * Exposed for unit tests and fuzz targets: takes the handshake message
 * (type byte 1 + 3-byte length + body), not the TLS record.
 *
 * @param msg Handshake message bytes
 * @param len Available bytes
 * @param out "version,ciphers,extensions,curves,point_formats"
 * @param out_size Capacity of @p out
 * @return DPI_SUCCESS, -DPI_EINVAL for malformed/truncated input,
 *         -DPI_ENOMEM when the string does not fit (never a partial hash)
 */
int meta_tls_ja3_string(const uint8_t *msg, size_t len, char *out,
                        size_t out_size);

int meta_tls_to_json(const void *meta, char *buf, size_t size);

bool meta_tls_has_data(const struct ndpi_flow_struct *ndpi_flow);

const char *meta_tls_version_str(uint8_t version);

const char *meta_tls_cipher_name(uint16_t cipher_suite);

#ifdef __cplusplus
}
#endif

#endif /* META_TLS_H */
