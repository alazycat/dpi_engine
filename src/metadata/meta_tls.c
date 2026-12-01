/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_tls.c - TLS Metadata Extraction Implementation
 */

#include <stdio.h>
#include <string.h>

#include <ndpi/ndpi_api.h>
#include <ndpi/ndpi_protocol_ids.h>

#include "meta_tls.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * Handler Interface Implementation
 * ============================================================================ */

int meta_tls_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state)
{
    meta_tls_state_t *tls = (meta_tls_state_t *)output;
    (void)state;

    if (ndpi_flow == NULL || tls == NULL) return -DPI_EINVAL;
    memset(tls, 0, sizeof(meta_tls_state_t));

    if (ndpi_flow->host_server_name[0] != '\0') {
        dpi_strlcpy(tls->sni, ndpi_flow->host_server_name, sizeof(tls->sni));
    }

    if (ndpi_flow->protos.tls_quic.ssl_version != 0) {
        tls->tls_version = ndpi_flow->protos.tls_quic.ssl_version & 0xFF;
    }

    tls->cipher_suite = ndpi_flow->protos.tls_quic.server_cipher;

    if (ndpi_flow->protos.tls_quic.issuerDN != NULL) {
        dpi_strlcpy(tls->issuer, ndpi_flow->protos.tls_quic.issuerDN, sizeof(tls->issuer));
    }

    if (ndpi_flow->protos.tls_quic.subjectDN != NULL) {
        dpi_strlcpy(tls->subject, ndpi_flow->protos.tls_quic.subjectDN, sizeof(tls->subject));
    }

    return DPI_SUCCESS;
}

int meta_tls_to_json(const void *meta, char *buf, size_t size)
{
    const meta_tls_state_t *tls = (const meta_tls_state_t *)meta;
    char sni_esc[512], issuer_esc[512], subject_esc[512];
    int n;

    if (tls == NULL || buf == NULL || size == 0) return -DPI_EINVAL;

    dpi_json_escape(tls->sni, sni_esc, sizeof(sni_esc));
    dpi_json_escape(tls->issuer, issuer_esc, sizeof(issuer_esc));
    dpi_json_escape(tls->subject, subject_esc, sizeof(subject_esc));

    n = snprintf(buf, size,
                 "{\"type\":\"TLS\",\"sni\":\"%s\",\"tls_version\":%u,"
                 "\"cipher_suite\":%u,\"issuer\":\"%s\",\"subject\":\"%s\"}",
                 sni_esc, tls->tls_version, tls->cipher_suite, issuer_esc, subject_esc);

    return n;
}

bool meta_tls_has_data(const struct ndpi_flow_struct *ndpi_flow)
{
    if (ndpi_flow == NULL) return false;
    return (ndpi_flow->host_server_name[0] != '\0');
}

const char *meta_tls_version_str(uint8_t version)
{
    static const char *versions[] = {"SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"};
    if (version < sizeof(versions) / sizeof(versions[0])) return versions[version];
    return "UNKNOWN";
}

const char *meta_tls_cipher_name(uint16_t cipher_suite)
{
    /* TLS 1.3 ciphers */
    if (cipher_suite == 0x1301) return "TLS_AES_128_GCM_SHA256";
    if (cipher_suite == 0x1302) return "TLS_AES_256_GCM_SHA384";
    if (cipher_suite == 0x1303) return "TLS_CHACHA20_POLY1305_SHA256";

    /* TLS 1.2 ciphers */
    if (cipher_suite == 0x002F) return "TLS_RSA_WITH_AES_128_CBC_SHA";
    if (cipher_suite == 0x0035) return "TLS_RSA_WITH_AES_256_CBC_SHA";
    if (cipher_suite == 0xC02F) return "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
    if (cipher_suite == 0xC030) return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384";
    if (cipher_suite == 0xC02B) return "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256";
    if (cipher_suite == 0xC02C) return "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384";

    return "UNKNOWN";
}

/* ============================================================================
 * Handler Registration
 * ============================================================================ */

static const metadata_handler_t tls_handler = {
    .protocol_id = NDPI_PROTOCOL_TLS,
    .metadata_type = META_TYPE_TLS,
    .name = "TLS",
    .state_size = 0,
    .process_packet = NULL,
    .extract = meta_tls_extract,
    .to_json = meta_tls_to_json,
};

const metadata_handler_t *meta_tls_get_handler(void)
{
    return &tls_handler;
}
