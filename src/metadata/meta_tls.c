/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_tls.c - TLS Metadata Extraction Implementation
 *
 * Three sources feed the TLS event:
 *
 * - nDPI, for everything it already parses: SNI, negotiated version and
 *   cipher, ALPN, the leaf certificate's issuer/subject/validity/SHA1,
 *   the server JA3S and the client JA4.
 * - Our own ClientHello parse, because nDPI 5.0 only computes the
 *   *server* JA3S and we want the client JA3 (fingerprints of the same
 *   client differ across libraries even when everything else matches).
 * - A derived pair of certificate facts (self-signed, expired) that save
 *   every consumer from re-deriving them from two timestamps.
 *
 * Timing: nDPI fills the certificate fields only when the server sends
 * its Certificate message, i.e. after the ClientHello. The event is
 * therefore held back (extract returns -DPI_EAGAIN) until either the
 * certificate is there or the server has had its chance, so one event
 * carries both the fingerprints and the certificate. The bound matters:
 * a flow that only ever sends a ClientHello emits no TLS event, which is
 * documented in docs/DEVELOPMENT_PLAN.md 1.28.
 */

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <ndpi/ndpi_api.h>
#include <ndpi/ndpi_protocol_ids.h>

#include "meta_tls.h"
#include "common/log.h"
#include "common/utils.h"

/* ============================================================================
 * Constants and State
 * ============================================================================ */

#define TLS_CONTENT_HANDSHAKE   22      /* TLS record content type */
#define TLS_HANDSHAKE_CLIENT_HELLO 1

/** ClientHello reassembly buffer: 2 KiB covers a modern browser CH
 * (Chrome with a post-quantum key share is ~1.7 KiB); larger ones simply
 * get no JA3. The metadata state pool is sized by the largest handler
 * state and multiplied by state_pool_size (50k by default), so this buffer
 * is deliberately not larger. */
#define TLS_CH_MAX              (2 * 1024)
/** JA3 string scratch: ~200 ciphers/extensions would exceed this; we stop */
#define TLS_JA3_STR_MAX         1200
/** Items per JA3 list (ciphers, extensions, curves, point formats) */
#define TLS_JA3_LIST_MAX        256
/** Stop waiting for the server certificate after this many payloads/bytes */
#define TLS_SERVER_WAIT_PAYLOADS 3
#define TLS_SERVER_WAIT_BYTES   (16 * 1024)

/** Per-flow parser state (framework-allocated, zeroed) */
struct meta_tls_flow_state {
    uint8_t ch[TLS_CH_MAX];     /**< ClientHello record being reassembled */
    uint32_t ch_len;
    uint8_t ch_state;           /**< 0 = collecting, 1 = parsed, 2 = gave up */
    char ja3[DPI_META_TLS_FINGERPRINT_LEN];
    uint8_t server_payloads;
    uint32_t server_bytes;
    struct tls_cert_stream cert;    /**< incremental Certificate scanner */
};

/* ============================================================================
 * Small Helpers
 * ============================================================================ */

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

/** Append a decimal value to the JA3 string, "-" separated within a list */
static bool ja3_add_item(char *buf, size_t size, size_t *used, unsigned value,
                         bool first_in_list)
{
    int n = snprintf(buf + *used, size - *used, first_in_list ? "%u" : "-%u",
                     value);

    if (n < 0 || (size_t)n >= size - *used) {
        return false;
    }
    *used += (size_t)n;
    return true;
}

/** Append the field separator between the five JA3 lists */
static bool ja3_field_sep(char *buf, size_t size, size_t *used)
{
    if (*used + 1 >= size) {
        return false;
    }
    buf[(*used)++] = ',';
    buf[*used] = '\0';
    return true;
}

/** Walk one JA3 list and append its items; returns false on overflow */
static bool ja3_add_list_u16(char *buf, size_t size, size_t *used,
                             const uint8_t *items, size_t count)
{
    size_t i;

    if (count == 0) {
        return true;
    }
    if (count > TLS_JA3_LIST_MAX) {
        return false;
    }
    for (i = 0; i < count; i++) {
        if (!ja3_add_item(buf, size, used, rd16(items + i * 2), i == 0)) {
            return false;
        }
    }
    return true;
}

static bool ja3_add_list_u8(char *buf, size_t size, size_t *used,
                            const uint8_t *items, size_t count)
{
    size_t i;

    if (count == 0) {
        return true;
    }
    if (count > TLS_JA3_LIST_MAX) {
        return false;
    }
    for (i = 0; i < count; i++) {
        if (!ja3_add_item(buf, size, used, items[i], i == 0)) {
            return false;
        }
    }
    return true;
}

/* ============================================================================
 * JA3 (client)
 * ============================================================================ */

/**
 * Build the JA3 string from one complete ClientHello handshake message.
 *
 * @param msg Handshake message: type byte (1) + 3-byte length + body
 * @param len Bytes available
 * @param out Output buffer for "version,ciphers,extensions,curves,formats"
 * @param out_size Output capacity
 * @return DPI_SUCCESS, -DPI_EINVAL for a malformed/truncated message,
 *         -DPI_ENOMEM when the string does not fit (never a partial hash)
 */
int meta_tls_ja3_string(const uint8_t *msg, size_t len, char *out,
                        size_t out_size)
{
    size_t hs_len;
    size_t end;
    size_t pos;
    size_t used = 0;
    uint16_t version;
    uint16_t list_len;
    const uint8_t *ciphers;
    size_t cipher_count;
    const uint8_t *curves = NULL;
    size_t curve_count = 0;
    const uint8_t *formats = NULL;
    size_t format_count = 0;
    const uint8_t *exts = NULL;
    size_t ext_count = 0;
    size_t ext_pos;

    if (msg == NULL || out == NULL || out_size == 0) {
        return -DPI_EINVAL;
    }
    if (len < 4 || msg[0] != TLS_HANDSHAKE_CLIENT_HELLO) {
        return -DPI_EINVAL;
    }

    hs_len = ((size_t)msg[1] << 16) | ((size_t)msg[2] << 8) | msg[3];
    if (hs_len + 4 > len) {
        return -DPI_EINVAL;         /* truncated: not a complete ClientHello */
    }
    end = hs_len + 4;
    pos = 4;

    /* client_version */
    if (pos + 2 > end) {
        return -DPI_EINVAL;
    }
    version = rd16(msg + pos);
    pos += 2;

    /* random (32) + session id (1 + n) */
    if (pos + 32 + 1 > end) {
        return -DPI_EINVAL;
    }
    pos += 32;
    pos += 1 + (size_t)msg[pos];
    if (pos > end) {
        return -DPI_EINVAL;
    }

    /* cipher suites (2-byte length prefix, 2 bytes per suite) */
    if (pos + 2 > end) {
        return -DPI_EINVAL;
    }
    list_len = rd16(msg + pos);
    pos += 2;
    if (pos + list_len > end) {
        return -DPI_EINVAL;
    }
    ciphers = msg + pos;
    cipher_count = list_len / 2;
    pos += list_len;

    /* compression methods (1-byte length prefix) */
    if (pos + 1 > end) {
        return -DPI_EINVAL;
    }
    pos += 1 + (size_t)msg[pos];
    if (pos > end) {
        return -DPI_EINVAL;
    }

    /* extensions (optional) */
    if (pos + 2 <= end) {
        uint16_t ext_total = rd16(msg + pos);

        pos += 2;
        if (pos + ext_total > end) {
            return -DPI_EINVAL;
        }
        exts = msg + pos;
        ext_count = 0;
        for (ext_pos = 0; ext_pos + 4 <= (size_t)ext_total;) {
            uint16_t type = rd16(exts + ext_pos);
            uint16_t elen = rd16(exts + ext_pos + 2);

            if (ext_pos + 4 + elen > (size_t)ext_total) {
                return -DPI_EINVAL;
            }
            ext_count++;
            if (type == 0x000a && elen >= 2) {          /* supported_groups */
                curves = exts + ext_pos + 6;
                curve_count = (size_t)rd16(exts + ext_pos + 4) / 2;
                if (curve_count * 2 > (size_t)elen - 2) {
                    return -DPI_EINVAL;
                }
            } else if (type == 0x000b && elen >= 1) {   /* ec_point_formats */
                formats = exts + ext_pos + 5;
                format_count = (size_t)exts[ext_pos + 4];
                if (format_count > (size_t)elen - 1) {
                    return -DPI_EINVAL;
                }
            }
            ext_pos += 4 + elen;
        }
        if (ext_pos != (size_t)ext_total) {
            return -DPI_EINVAL;
        }
    }

    /* Assemble "version,ciphers,extensions,curves,formats" */
    if (!ja3_add_item(out, out_size, &used, version, true)) {
        return -DPI_ENOMEM;
    }
    if (!ja3_field_sep(out, out_size, &used) ||
        !ja3_add_list_u16(out, out_size, &used, ciphers, cipher_count)) {
        return -DPI_ENOMEM;
    }
    if (!ja3_field_sep(out, out_size, &used)) {
        return -DPI_ENOMEM;
    }
    {
        /* Extension types in wire order: the list was only counted while
         * walking for curves/point formats, so read the types here. */
        size_t p = 0;
        size_t i = 0;

        if (ext_count > TLS_JA3_LIST_MAX) {
            return -DPI_ENOMEM;
        }
        while (i < ext_count) {
            uint16_t type = rd16(exts + p);
            uint16_t elen = rd16(exts + p + 2);

            if (!ja3_add_item(out, out_size, &used, type, i == 0)) {
                return -DPI_ENOMEM;
            }
            p += 4 + elen;
            i++;
        }
    }
    if (!ja3_field_sep(out, out_size, &used) ||
        !ja3_add_list_u16(out, out_size, &used, curves, curve_count)) {
        return -DPI_ENOMEM;
    }
    if (!ja3_field_sep(out, out_size, &used) ||
        !ja3_add_list_u8(out, out_size, &used, formats, format_count)) {
        return -DPI_ENOMEM;
    }

    return DPI_SUCCESS;
}

/** Compute the JA3 fingerprint (md5 hex) of a ClientHello */
static bool tls_ja3_fingerprint(const uint8_t *msg, size_t len, char out[33])
{
    char ja3_str[TLS_JA3_STR_MAX];
    uint8_t digest[DPI_MD5_DIGEST_SIZE];

    if (meta_tls_ja3_string(msg, len, ja3_str, sizeof(ja3_str)) != DPI_SUCCESS) {
        return false;
    }
    dpi_md5(ja3_str, strlen(ja3_str), digest);
    dpi_digest_to_hex(digest, sizeof(digest), out);
    return true;
}

/* ============================================================================
 * ClientHello record reassembly
 * ============================================================================ */

/**
 * Feed client bytes into the ClientHello buffer and try to parse one
 * complete TLS handshake record.
 *
 * A ClientHello normally fits in one record inside one segment, which is
 * all this handles: a record split across TCP segments is reassembled
 * here (that is the common retransmission/large-Chrome-CH case), but a
 * handshake message split across *records* is not, and neither is a
 * ClientHello larger than TLS_CH_MAX.
 */
static void tls_feed_client(struct meta_tls_flow_state *st,
                            const uint8_t *payload, size_t len)
{
    size_t rec_len;

    if (st->ch_state != 0 || len == 0) {
        return;
    }

    if (st->ch_len + len > TLS_CH_MAX) {
        st->ch_state = 2;               /* too big: give up */
        return;
    }
    memcpy(st->ch + st->ch_len, payload, len);
    st->ch_len += (uint32_t)len;

    if (st->ch_len < 5) {
        return;                         /* need the record header */
    }
    if (st->ch[0] != TLS_CONTENT_HANDSHAKE) {
        st->ch_state = 2;               /* not a handshake: give up */
        return;
    }
    rec_len = 5 + (size_t)rd16(st->ch + 3);
    if (rec_len > TLS_CH_MAX) {
        st->ch_state = 2;
        return;
    }
    if (st->ch_len < rec_len) {
        return;                         /* wait for the rest */
    }

    if (st->ch[5] != TLS_HANDSHAKE_CLIENT_HELLO ||
        !tls_ja3_fingerprint(st->ch + 5, rec_len - 5, st->ja3)) {
        st->ch_state = 2;
        return;
    }
    st->ch_state = 1;
}

/* ============================================================================
 * Handler Interface Implementation
 * ============================================================================ */

int meta_tls_process_packet(const uint8_t *payload, uint16_t payload_len,
                            bool is_from_client, void *state)
{
    struct meta_tls_flow_state *st = state;

    if (st == NULL || payload == NULL || payload_len == 0) {
        return -DPI_EINVAL;
    }

    if (is_from_client) {
        tls_feed_client(st, payload, payload_len);
    } else {
        st->server_payloads++;
        st->server_bytes += payload_len;
        /* Incremental: TLS 1.2 servers put the whole handshake in one
         * multi-kilobyte record, so the certificate is never contiguous
         * in a single packet. */
        if (st->cert.result == TLS_CERT_SCAN_MORE) {
            (void)tls_cert_stream_feed(&st->cert, payload, payload_len,
                                       (uint32_t)time(NULL));
        }
    }
    return DPI_SUCCESS;
}

/** True when the event should stop waiting for the server certificate */
static bool tls_handshake_settled(const struct ndpi_flow_struct *ndpi_flow,
                                  const struct meta_tls_flow_state *st)
{
    if (ndpi_flow->protos.tls_quic.issuerDN != NULL ||
        ndpi_flow->protos.tls_quic.subjectDN != NULL) {
        return true;
    }
    if (st == NULL) {
        return true;                    /* no state: batch mode, do not wait */
    }
    if (st->cert.result != TLS_CERT_SCAN_MORE) {
        /* Certificate scanned (or provably unavailable: TLS 1.3), so the
         * bounded wait below is not needed. */
        return true;
    }
    if (st->server_payloads >= TLS_SERVER_WAIT_PAYLOADS) {
        return true;
    }
    return st->server_bytes >= TLS_SERVER_WAIT_BYTES;
}

/** Derive self-signed / expired / SHA1-present from the parsed leaf */
static uint8_t tls_cert_flags(const struct ndpi_flow_struct *ndpi_flow)
{
    const char *issuer = ndpi_flow->protos.tls_quic.issuerDN;
    const char *subject = ndpi_flow->protos.tls_quic.subjectDN;
    uint8_t flags = 0;
    uint32_t not_after = ndpi_flow->protos.tls_quic.notAfter;

    if (not_after != 0 && (uint32_t)time(NULL) > not_after) {
        flags |= DPI_TLS_CERT_EXPIRED;
    }
    if (issuer != NULL && subject != NULL && *issuer != '\0' &&
        strcmp(issuer, subject) == 0) {
        flags |= DPI_TLS_CERT_SELF_SIGNED;
    }
    if (ndpi_flow->protos.tls_quic.sha1_certificate_fingerprint[0] != 0) {
        flags |= DPI_TLS_CERT_SHA1_KNOWN;
    }
    return flags;
}

int meta_tls_extract(struct ndpi_flow_struct *ndpi_flow, void *output,
                     void *state)
{
    const struct meta_tls_flow_state *st = state;
    meta_tls_state_t *tls = (meta_tls_state_t *)output;

    if (ndpi_flow == NULL || tls == NULL) return -DPI_EINVAL;
    memset(tls, 0, sizeof(meta_tls_state_t));

    if (!tls_handshake_settled(ndpi_flow, st)) {
        return -DPI_EAGAIN;             /* wait for the certificate */
    }

    if (ndpi_flow->host_server_name[0] != '\0') {
        dpi_strlcpy(tls->sni, ndpi_flow->host_server_name, sizeof(tls->sni));
    }

    if (ndpi_flow->protos.tls_quic.ssl_version != 0) {
        tls->tls_version = ndpi_flow->protos.tls_quic.ssl_version & 0xFF;
    }

    tls->cipher_suite = ndpi_flow->protos.tls_quic.server_cipher;

    if (ndpi_flow->protos.tls_quic.issuerDN != NULL) {
        dpi_strlcpy(tls->issuer, ndpi_flow->protos.tls_quic.issuerDN,
                    sizeof(tls->issuer));
    }
    if (ndpi_flow->protos.tls_quic.subjectDN != NULL) {
        dpi_strlcpy(tls->subject, ndpi_flow->protos.tls_quic.subjectDN,
                    sizeof(tls->subject));
    }

    tls->cert_not_before = ndpi_flow->protos.tls_quic.notBefore;
    tls->cert_not_after = ndpi_flow->protos.tls_quic.notAfter;
    tls->cert_flags = tls_cert_flags(ndpi_flow);

    /* Fingerprints: JA3 is ours, JA3S/JA4 come from nDPI */
    if (st != NULL && st->ja3[0] != '\0') {
        dpi_strlcpy(tls->ja3, st->ja3, sizeof(tls->ja3));
    }
    if (ndpi_flow->protos.tls_quic.ja3_server[0] != '\0') {
        dpi_strlcpy(tls->ja3s, ndpi_flow->protos.tls_quic.ja3_server,
                    sizeof(tls->ja3s));
    }
    if (ndpi_flow->protos.tls_quic.ja4_client[0] != '\0') {
        dpi_strlcpy(tls->ja4, ndpi_flow->protos.tls_quic.ja4_client,
                    sizeof(tls->ja4));
    }
    if (ndpi_flow->protos.tls_quic.negotiated_alpn != NULL) {
        dpi_strlcpy(tls->alpn, ndpi_flow->protos.tls_quic.negotiated_alpn,
                    sizeof(tls->alpn));
    }

    if (st != NULL && st->cert.result == TLS_CERT_SCAN_FOUND) {
        tls->chain = st->cert.chain;
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * JSON
 * ============================================================================ */

/** Append one "key":"value" member; refuses to emit a partial buffer */
static int json_add(char *buf, size_t size, int off, const char *fmt, ...)
{
    va_list ap;
    int n;

    if (off < 0) {
        return -1;
    }
    va_start(ap, fmt);
    n = vsnprintf(buf + off, size - (size_t)off, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= size - (size_t)off) {
        return -1;
    }
    return off + n;
}

int meta_tls_to_json(const void *meta, char *buf, size_t size)
{
    const meta_tls_state_t *tls = (const meta_tls_state_t *)meta;
    char sni_esc[512], issuer_esc[512], subject_esc[512];
    char alpn_esc[96];
    int off = 0;

    if (tls == NULL || buf == NULL || size == 0) return -DPI_EINVAL;

    dpi_json_escape(tls->sni, sni_esc, sizeof(sni_esc));
    dpi_json_escape(tls->issuer, issuer_esc, sizeof(issuer_esc));
    dpi_json_escape(tls->subject, subject_esc, sizeof(subject_esc));
    dpi_json_escape(tls->alpn, alpn_esc, sizeof(alpn_esc));

    off = json_add(buf, size, off,
                   "{\"type\":\"TLS\",\"sni\":\"%s\",\"tls_version\":%u,"
                   "\"cipher_suite\":%u",
                   sni_esc, tls->tls_version, tls->cipher_suite);
    if (tls->ja3[0] != '\0') {
        off = json_add(buf, size, off, ",\"ja3\":\"%s\"", tls->ja3);
    }
    if (tls->ja3s[0] != '\0') {
        off = json_add(buf, size, off, ",\"ja3s\":\"%s\"", tls->ja3s);
    }
    if (tls->ja4[0] != '\0') {
        off = json_add(buf, size, off, ",\"ja4\":\"%s\"", tls->ja4);
    }
    if (alpn_esc[0] != '\0') {
        off = json_add(buf, size, off, ",\"alpn\":\"%s\"", alpn_esc);
    }
    if (tls->issuer[0] != '\0') {
        off = json_add(buf, size, off, ",\"issuer\":\"%s\"", issuer_esc);
    }
    if (tls->subject[0] != '\0') {
        off = json_add(buf, size, off, ",\"subject\":\"%s\"", subject_esc);
    }
    if (tls->cert_not_before != 0 || tls->cert_not_after != 0) {
        off = json_add(buf, size, off,
                       ",\"cert_not_before\":%u,\"cert_not_after\":%u,"
                       "\"cert_flags\":%u",
                       tls->cert_not_before, tls->cert_not_after,
                       tls->cert_flags);
    }
    if (tls->chain.count > 0) {
        int i;

        off = json_add(buf, size, off, ",\"chain\":[");
        for (i = 0; i < (int)tls->chain.count && off >= 0; i++) {
            const struct tls_cert_entry *e = &tls->chain.cert[i];
            char subj[256];
            char iss[256];

            dpi_json_escape(e->subject, subj, sizeof(subj));
            dpi_json_escape(e->issuer, iss, sizeof(iss));
            off = json_add(buf, size, off,
                           "%s{\"subject\":\"%s\",\"issuer\":\"%s\","
                           "\"not_before\":%u,\"not_after\":%u,"
                           "\"flags\":%u}",
                           (i == 0) ? "" : ",", subj, iss, e->not_before,
                           e->not_after, e->flags);
        }
        off = json_add(buf, size, off, "]");
    }

    off = json_add(buf, size, off, "}");
    if (off < 0) {
        buf[0] = '\0';
        return -DPI_ENOMEM;
    }
    return off;
}

bool meta_tls_has_data(const struct ndpi_flow_struct *ndpi_flow)
{
    if (ndpi_flow == NULL) return false;
    return (ndpi_flow->host_server_name[0] != '\0');
}

const char *meta_tls_version_str(uint8_t version)
{
    static const char *versions[] = {"SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"};
    if (version < sizeof(versions) / sizeof(versions[0])) {
        return versions[version];
    }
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
    .state_size = sizeof(struct meta_tls_flow_state),
    .process_packet = meta_tls_process_packet,
    .extract = meta_tls_extract,
    .to_json = meta_tls_to_json,
};

const metadata_handler_t *meta_tls_get_handler(void)
{
    return &tls_handler;
}
