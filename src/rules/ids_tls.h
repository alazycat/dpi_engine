/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ids_tls.h - TLS Buffers for IDS Rules (tls_sni, tls_cert_subject, ...)
 *
 * Design: docs/IDS_RULES.md §14
 *
 * Rules written for TLS address the *decoded* fields of the handshake, not
 * the wire bytes:
 *
 *   tls.sni            the Server Name Indication from ClientHello
 *   tls.cert_subject   the leaf certificate's subject (DN string)
 *   tls.cert_issuer    the leaf certificate's issuer (DN string)
 *
 * The caller feeds the reassembled bytes of each direction: the client side
 * carries the ClientHello (one record, possibly split over runs), the server
 * side carries the Certificate message - which is already handled by the
 * incremental X.509 chain parser in parser/tls_cert.h, so this module only
 * adds the ClientHello walk and the buffer lifetimes.
 *
 * TLS 1.3 encrypts the certificate, so cert_subject/issuer simply never
 * become available there (the chain parser reports ABSENT at the
 * ChangeCipherSpec); SNI is still visible in the ClientHello.
 */

#ifndef IDS_TLS_H
#define IDS_TLS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dpi_errno.h"
#include "parser/tls_cert.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * App-layer buffer provider for TLS: ClientHello SNI and the leaf
 * certificate's subject/issuer, one slot per stream slot and direction.
 */
struct ids_app_provider;
extern const struct ids_app_provider ids_tls_provider;

#define IDS_TLS_RECORD_MAX   4096   /**< ClientHello record cap */
#define IDS_TLS_NAME_MAX     256    /**< DN / SNI buffer */

/** One set of TLS buffers, valid only during the callback */
struct ids_tls_msg {
    const uint8_t *sni;
    size_t sni_len;
    const uint8_t *cert_subject;
    size_t cert_subject_len;
    const uint8_t *cert_issuer;
    size_t cert_issuer_len;
    /** Head of the leaf certificate (tls.certs); bounded, may be truncated */
    const uint8_t *certs;
    size_t certs_len;
};

/** Per-direction parser state (zeroed before the first feed) */
struct ids_tls_stream {
    uint8_t rec[IDS_TLS_RECORD_MAX];    /**< ClientHello reassembly */
    uint32_t len;
    uint8_t state;                      /**< 0 collecting, 1 done, 2 gave up */
    struct tls_cert_stream certs;       /**< Server direction chain scanner */
    uint8_t subject[IDS_TLS_NAME_MAX];
    uint8_t issuer[IDS_TLS_NAME_MAX];
    uint64_t messages;
};

/**
 * @brief Callback for one completed buffer set
 *
 * @param from_client Direction the data came from
 * @return negative to stop parsing
 */
typedef int (*ids_tls_msg_fn)(void *user, bool from_client,
                              const struct ids_tls_msg *msg);

/**
 * @brief Feed reassembled bytes of one direction
 *
 * @return Number of callbacks invoked (0 or more), negative on bad args
 */
int ids_tls_feed(struct ids_tls_stream *st, bool from_client,
                 const uint8_t *buf, size_t len, ids_tls_msg_fn fn, void *user);

/** @brief Reset the state (new flow reusing the slot) */
void ids_tls_reset(struct ids_tls_stream *st);

#ifdef __cplusplus
}
#endif

#endif /* IDS_TLS_H */
