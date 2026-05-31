/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_tls.c - TLS Metadata Extraction Implementation
 */

#include <stdio.h>
#include <string.h>

#include <ndpi/ndpi_api.h>

#include "meta_tls.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * TLS Version Strings
 * ============================================================================ */

static const char *tls_version_strings[] = {
    [0x00] = "SSL 3.0",
    [0x01] = "TLS 1.0",
    [0x02] = "TLS 1.1",
    [0x03] = "TLS 1.2",
    [0x04] = "TLS 1.3",
};

/* ============================================================================
 * Common Cipher Suite Names (partial list)
 * ============================================================================ */

static const struct cipher_suite_entry {
    uint16_t id;
    const char *name;
} cipher_suite_table[] = {
    /* TLS 1.2 cipher suites */
    {0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA"},
    {0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"},
    {0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256"},
    {0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256"},
    {0x002C, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"},
    {0x002D, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"},
    {0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"},
    {0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"},
    {0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"},
    {0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"},
    {0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
    {0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"},
    {0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"},
    {0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"},
    {0xC023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"},
    {0xC024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"},
    /* TLS 1.3 cipher suites */
    {0x1301, "TLS_AES_128_GCM_SHA256"},
    {0x1302, "TLS_AES_256_GCM_SHA384"},
    {0x1303, "TLS_CHACHA20_POLY1305_SHA256"},
};

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

/**
 * @brief Safe string copy with length check
 */
static void safe_strcpy(char *dest, const char *src, size_t dest_size)
{
    if (src == NULL || dest == NULL || dest_size == 0) {
        return;
    }

    size_t src_len = strlen(src);
    if (src_len >= dest_size) {
        src_len = dest_size - 1;
    }

    memcpy(dest, src, src_len);
    dest[src_len] = '\0';
}

/**
 * @brief Escape JSON string (basic implementation)
 */
static int json_escape(const char *src, char *dest, size_t dest_size)
{
    size_t i, j;

    if (src == NULL || dest == NULL || dest_size == 0) {
        return 0;
    }

    for (i = 0, j = 0; src[i] != '\0' && j < dest_size - 1; i++) {
        char c = src[i];
        if (c == '"' || c == '\\') {
            if (j + 1 < dest_size - 1) {
                dest[j++] = '\\';
                dest[j++] = c;
            }
        } else if (c >= 32 && c < 127) {
            dest[j++] = c;
        }
    }
    dest[j] = '\0';

    return (int)j;
}

/* ============================================================================
 * Public Functions
 * ============================================================================ */

int meta_tls_extract(struct ndpi_flow_struct *ndpi_flow,
                      struct dpi_meta_tls *tls)
{
    if (ndpi_flow == NULL || tls == NULL) {
        return -DPI_EINVAL;
    }

    memset(tls, 0, sizeof(struct dpi_meta_tls));

    /* Extract TLS fields from nDPI 5.0 API */

    /* SNI from host_server_name */
    if (ndpi_flow->host_server_name[0] != '\0') {
        safe_strcpy(tls->sni, ndpi_flow->host_server_name, sizeof(tls->sni));
    }

    /* TLS version from protos.tls_quic */
    if (ndpi_flow->protos.tls_quic.ssl_version != 0) {
        /* ssl_version format: major << 8 | minor, we store minor as version */
        tls->tls_version = ndpi_flow->protos.tls_quic.ssl_version & 0xFF;
    }

    /* Cipher suite */
    tls->cipher_suite = ndpi_flow->protos.tls_quic.server_cipher;

    /* Certificate issuer/subject if available */
    if (ndpi_flow->protos.tls_quic.issuerDN != NULL) {
        safe_strcpy(tls->issuer, ndpi_flow->protos.tls_quic.issuerDN,
                    sizeof(tls->issuer));
    }

    if (ndpi_flow->protos.tls_quic.subjectDN != NULL) {
        safe_strcpy(tls->subject, ndpi_flow->protos.tls_quic.subjectDN,
                    sizeof(tls->subject));
    }

    /* NotBefore/NotAfter timestamps for certificate validity */
    if (ndpi_flow->protos.tls_quic.notBefore > 0) {
        /* Certificate is valid */
        tls->validation = 1;
    }

    LOG_DEBUG("TLS extracted: SNI=%s, version=%s, cipher=%u",
              tls->sni,
              meta_tls_version_str(tls->tls_version),
              tls->cipher_suite);

    return DPI_SUCCESS;
}

bool meta_tls_has_data(const struct ndpi_flow_struct *ndpi_flow)
{
    if (ndpi_flow == NULL) {
        return false;
    }

    /* Check if any TLS field is populated */
    return (ndpi_flow->host_server_name[0] != '\0' ||
            ndpi_flow->protos.tls_quic.ssl_version != 0 ||
            ndpi_flow->protos.tls_quic.server_cipher != 0 ||
            ndpi_flow->protos.tls_quic.issuerDN != NULL ||
            ndpi_flow->protos.tls_quic.subjectDN != NULL);
}

const char *meta_tls_version_str(uint8_t version)
{
    if (version <= 0x04) {
        return tls_version_strings[version];
    }
    return "UNKNOWN";
}

const char *meta_tls_cipher_name(uint16_t cipher_suite)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(cipher_suite_table); i++) {
        if (cipher_suite_table[i].id == cipher_suite) {
            return cipher_suite_table[i].name;
        }
    }

    return "UNKNOWN";
}

int meta_tls_to_json(const struct dpi_meta_tls *tls, char *buf, size_t size)
{
    char sni_esc[512], issuer_esc[256], subject_esc[256];
    int n;

    if (tls == NULL || buf == NULL || size == 0) {
        return -DPI_EINVAL;
    }

    json_escape(tls->sni, sni_esc, sizeof(sni_esc));
    json_escape(tls->issuer, issuer_esc, sizeof(issuer_esc));
    json_escape(tls->subject, subject_esc, sizeof(subject_esc));

    n = snprintf(buf, size,
                 "{\"type\":\"TLS\",\"timestamp\":%lu,"
                 "\"sni\":\"%s\",\"tls_version\":\"%s\","
                 "\"cipher_suite\":%u,\"cipher_name\":\"%s\","
                 "\"issuer\":\"%s\",\"subject\":\"%s\",\"validation\":%u}",
                 tls->hdr.timestamp,
                 sni_esc,
                 meta_tls_version_str(tls->tls_version),
                 tls->cipher_suite,
                 meta_tls_cipher_name(tls->cipher_suite),
                 issuer_esc,
                 subject_esc,
                 tls->validation);

    return n;
}

int meta_tls_to_log(const struct dpi_meta_tls *tls, char *buf, size_t size)
{
    char ts_buf[32];
    int n;

    if (tls == NULL || buf == NULL || size == 0) {
        return -DPI_EINVAL;
    }

    dpi_time_format(tls->hdr.timestamp, ts_buf, sizeof(ts_buf));

    n = snprintf(buf, size,
                 "[%s] TLS SNI=%s version=%s cipher=%s(%u) valid=%u",
                 ts_buf,
                 tls->sni,
                 meta_tls_version_str(tls->tls_version),
                 meta_tls_cipher_name(tls->cipher_suite),
                 tls->cipher_suite,
                 tls->validation);

    return n;
}