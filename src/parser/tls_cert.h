/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * tls_cert.h - TLS Certificate Message / X.509 Chain Parser
 *
 * Design: docs/DEVELOPMENT_PLAN.md 1.29
 *
 * nDPI exposes the *leaf* certificate's issuer/subject/validity; the rest
 * of the chain (intermediate, root) needs the Certificate handshake
 * message, which nDPI does not hand out. This parser reads that message
 * and pulls out, per certificate, the subject, issuer, validity and the
 * self-signed/expired verdict.
 *
 * Everything here is attacker-controlled input: no allocation, every read
 * bounds-checked against the enclosing TLV, and any inconsistency ends the
 * parse with an error instead of a best guess.
 *
 * The stream variant exists because TLS 1.2 servers commonly put the whole
 * handshake (ServerHello + Certificate + ...) in one record of several
 * kilobytes, split across segments. Buffering the whole message per flow
 * would cost more than the metadata state pool allows (50k states), so
 * the framing is consumed incrementally and only the DER *prefix* that
 * carries the TBS fields is kept (TLS_CERT_PREFIX_MAX bytes per
 * certificate). Certificates whose prefix is too short to reach the
 * subject are reported as unparsed rather than silently dropped.
 */

#ifndef TLS_CERT_H
#define TLS_CERT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Certificates kept per chain (leaf, intermediate, root) */
#define TLS_CERT_CHAIN_MAX      3

/** Display size of subject/issuer (longer names are truncated) */
#define TLS_CERT_NAME_LEN       96

/** DER prefix kept per certificate: enough for version/serial/alg/issuer/
 *  validity/subject of any normal certificate */
#define TLS_CERT_PREFIX_MAX     640

/* tls_cert_entry.flags */
#define TLS_CERT_F_SELF_SIGNED  0x01    /**< issuer and subject are identical */
#define TLS_CERT_F_EXPIRED      0x02    /**< now > notAfter */
#define TLS_CERT_F_NOT_YET      0x04    /**< now < notBefore */
#define TLS_CERT_F_UNPARSED     0x08    /**< DER could not be read (prefix) */

/** One certificate of the chain */
struct tls_cert_entry {
    char subject[TLS_CERT_NAME_LEN];    /**< "CN=example.test, O=Acme, C=US" */
    char issuer[TLS_CERT_NAME_LEN];
    uint32_t not_before;                /**< Unix time, 0 = unknown */
    uint32_t not_after;
    uint32_t der_len;                   /**< Certificate size on the wire */
    uint8_t flags;                      /**< TLS_CERT_F_* */
};

/** A parsed chain */
struct tls_cert_chain {
    struct tls_cert_entry cert[TLS_CERT_CHAIN_MAX];
    uint8_t count;      /**< Entries filled (may be < certificates sent) */
    uint8_t more;       /**< The message carried more certs than kept */
    uint8_t partial;    /**< At least one entry is unparsed */
};

/** Result of scanning/feeding (>= 0 is success) */
enum tls_cert_scan {
    TLS_CERT_SCAN_ABSENT = -1,      /**< No plaintext certificate here */
    TLS_CERT_SCAN_MORE = 0,         /**< Need more bytes */
    TLS_CERT_SCAN_FOUND = 1,        /**< Chain parsed */
};

/**
 * @brief Parse one DER X.509 certificate prefix
 *
 * @param der Certificate bytes (may be a prefix of the real certificate)
 * @param len Bytes available
 * @param now Unix time used for the expired/not-yet-valid flags
 * @param out Entry to fill
 * @return DPI_SUCCESS (check out->flags for TLS_CERT_F_UNPARSED),
 *         -DPI_EINVAL when the DER structure is invalid
 */
int tls_cert_parse(const uint8_t *der, size_t len, uint32_t now,
                   struct tls_cert_entry *out);

/**
 * @brief Parse a complete Certificate handshake message body
 *
 * @param body Message body: 3-byte list length, then per certificate a
 *             3-byte length and the DER (the 4-byte handshake header is
 *             not part of @p body)
 * @return DPI_SUCCESS, or -DPI_EINVAL when the framing is inconsistent
 */
int tls_cert_parse_message(const uint8_t *body, size_t len, uint32_t now,
                           struct tls_cert_chain *out);

/* ============================================================================
 * Incremental record stream
 * ============================================================================ */

/** Opaque-ish stream state (allocate one per flow, zeroed) */
/**
 * Head of the leaf certificate kept for rule matching (tls.certs).
 *
 * Suricata matches the certificate bytes; rules that look at the ASN.1
 * header, OIDs or the subject strings need only the beginning, so the
 * buffer is bounded instead of unbounded (there is no allocation on the
 * data path). Truncation is flagged, never silent.
 */
#define TLS_CERT_LEAF_MAX       2048

struct tls_cert_stream {
    struct tls_cert_chain chain;
    uint8_t leaf_der[TLS_CERT_LEAF_MAX]; /**< Head of the leaf certificate */
    uint16_t leaf_len;
    bool leaf_truncated;
    uint8_t prefix[TLS_CERT_PREFIX_MAX];
    uint16_t prefix_len;
    uint32_t cert_left;     /**< Bytes left in the current certificate */
    uint32_t cert_start;    /**< Bytes of the current certificate seen */
    uint32_t list_left;     /**< Bytes left in the certificate list */
    uint32_t msg_left;      /**< Bytes left in the handshake message */
    uint32_t rec_left;      /**< Bytes left in the current record */
    uint8_t hdr[5];
    uint8_t hdr_len;
    uint8_t rec_state;      /**< record-layer state */
    uint8_t msg_state;      /**< handshake-message state */
    int8_t result;          /**< enum tls_cert_scan */
};

/**
 * @brief Feed server->client bytes into the certificate scanner
 *
 * Walks TLS records, skips non-handshake messages, and parses the first
 * Certificate message. A ChangeCipherSpec or application-data record ends
 * the scan with TLS_CERT_SCAN_ABSENT (the certificate is encrypted, i.e.
 * TLS 1.3).
 *
 * @return TLS_CERT_SCAN_FOUND when chain is filled, TLS_CERT_SCAN_ABSENT
 *         when no plaintext certificate can follow, TLS_CERT_SCAN_MORE
 *         while more bytes are needed (feed again)
 */
int tls_cert_stream_feed(struct tls_cert_stream *st, const uint8_t *buf,
                         size_t len, uint32_t now);

/** @brief Stop the scan (record an error/end of data) */
void tls_cert_stream_stop(struct tls_cert_stream *st, int result);

#ifdef __cplusplus
}
#endif

#endif /* TLS_CERT_H */
