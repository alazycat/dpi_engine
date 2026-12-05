/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * tls_cert.c - TLS Certificate Message / X.509 Chain Parser
 *
 * Structure of what is parsed:
 *
 *   TLS record      type(1) version(2) length(2) payload[length]
 *   handshake       type(1) length(3) body[length]        (type 11 = Certificate)
 *   Certificate     3-byte list length, then per cert:
 *                   3-byte length + DER
 *   Certificate     SEQUENCE { tbsCertificate, signatureAlgorithm, signature }
 *   TBSCertificate  SEQUENCE { [0] version, serialNumber, signature,
 *                              issuer, validity, subject, spki, ... }
 *   Name            SEQUENCE OF SET OF SEQUENCE { OID, value }
 *
 * Only the fields up to `subject` are read, which is why the stream
 * variant can keep a bounded DER prefix per certificate instead of the
 * whole (kilobyte-scale) certificate.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tls_cert.h"
#include "dpi_errno.h"

/* DER tags used here */
#define DER_INTEGER     0x02
#define DER_BITSTRING   0x03
#define DER_OCTETSTR    0x04
#define DER_OID         0x06
#define DER_UTF8STR     0x0C
#define DER_PRINTSTR    0x13
#define DER_T61STR      0x14
#define DER_IA5STR      0x16
#define DER_UTCTIME     0x17
#define DER_GENTIME     0x18
#define DER_BMPSTR      0x1E
#define DER_SEQUENCE    0x30
#define DER_SET         0x31
#define DER_CTX0        0xA0

/* ============================================================================
 * TLV Reader
 * ============================================================================ */

/**
 * Read one TLV header.
 *
 * The value may extend past @p avail (the certificate prefix case): callers
 * that need the value to be present check that themselves. Indefinite
 * lengths and lengths above 3 bytes are rejected.
 */
static bool der_hdr(const uint8_t *buf, size_t avail, size_t pos, uint8_t *tag,
                    size_t *vlen, size_t *hlen)
{
    size_t len = 0;
    size_t h;
    unsigned n;
    unsigned i;

    if (pos + 2 > avail) {
        return false;
    }
    *tag = buf[pos];
    if (buf[pos + 1] < 0x80) {
        len = buf[pos + 1];
        h = 2;
    } else {
        n = buf[pos + 1] & 0x7Fu;
        if (n == 0 || n > 3 || pos + 2 + n > avail) {
            return false;               /* indefinite or oversized */
        }
        for (i = 0; i < n; i++) {
            len = (len << 8) | buf[pos + 2 + i];
        }
        h = 2 + n;
    }
    *vlen = len;
    *hlen = h;
    return true;
}

/** Read a TLV that must be fully contained in @p avail */
static bool der_next(const uint8_t *buf, size_t avail, size_t *pos,
                     uint8_t *tag, const uint8_t **val, size_t *vlen)
{
    size_t len;
    size_t h;

    if (!der_hdr(buf, avail, *pos, tag, &len, &h)) {
        return false;
    }
    if (len > avail - *pos - h) {
        return false;
    }
    *val = buf + *pos + h;
    *vlen = len;
    *pos += h + len;
    return true;
}

/* ============================================================================
 * Time
 * ============================================================================ */

/** Days since the Unix epoch for a civil date (no libc timezone games) */
static int64_t days_from_civil(int year, unsigned month, unsigned day)
{
    int y = year - (month <= 2);
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - (int)(era * 400));
    unsigned doy = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;

    return era * 146097 + (int64_t)doe - 719468;
}

static bool digits(const uint8_t *p, size_t n, unsigned *out)
{
    unsigned v = 0;
    size_t i;

    for (i = 0; i < n; i++) {
        if (p[i] < '0' || p[i] > '9') {
            return false;
        }
        v = v * 10 + (unsigned)(p[i] - '0');
    }
    *out = v;
    return true;
}

/**
 * Parse a UTCTime ("YYMMDDHHMMSSZ") or GeneralizedTime ("YYYYMMDDHHMMSSZ").
 * Out-of-range values are clamped to 0/INT32_MAX rather than rejected:
 * a weird clock in a certificate must not hide the rest of the entry.
 */
static bool parse_time(const uint8_t *val, size_t len, uint8_t tag,
                       uint32_t *out)
{
    unsigned year;
    unsigned month;
    unsigned day;
    unsigned hour;
    unsigned min;
    unsigned sec;
    int64_t days;
    int64_t secs;

    if (tag == DER_UTCTIME) {
        if (len < 12 || !digits(val, 2, &year)) {
            return false;
        }
        year += (year < 50) ? 2000 : 1900;
        val += 2;
    } else if (tag == DER_GENTIME) {
        if (len < 14 || !digits(val, 4, &year)) {
            return false;
        }
        val += 4;
    } else {
        return false;
    }

    if (!digits(val, 2, &month) || !digits(val + 2, 2, &day) ||
        !digits(val + 4, 2, &hour) || !digits(val + 6, 2, &min) ||
        !digits(val + 8, 2, &sec)) {
        return false;
    }
    if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 ||
        min > 59 || sec > 60) {
        *out = 0;
        return true;
    }

    days = days_from_civil((int)year, month, day);
    secs = days * 86400 + (int64_t)hour * 3600 + (int64_t)min * 60 + sec;
    if (secs < 0) {
        *out = 0;
    } else if (secs > (int64_t)UINT32_MAX) {
        *out = UINT32_MAX;
    } else {
        *out = (uint32_t)secs;
    }
    return true;
}

/* ============================================================================
 * Name (RDNSequence) Formatting
 * ============================================================================ */

/** OID -> "CN" / "O" / ... mapping for the attributes worth showing */
static const char *oid_label(const uint8_t *oid, size_t len)
{
    static const uint8_t k_cn[] = { 0x55, 0x04, 0x03 };
    static const uint8_t k_c[] = { 0x55, 0x04, 0x06 };
    static const uint8_t k_l[] = { 0x55, 0x04, 0x07 };
    static const uint8_t k_st[] = { 0x55, 0x04, 0x08 };
    static const uint8_t k_o[] = { 0x55, 0x04, 0x0A };
    static const uint8_t k_ou[] = { 0x55, 0x04, 0x0B };
    static const uint8_t k_mail[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7,
                                      0x0D, 0x01, 0x09, 0x01 };

    if (len == sizeof(k_cn) && memcmp(oid, k_cn, len) == 0) return "CN";
    if (len == sizeof(k_c) && memcmp(oid, k_c, len) == 0) return "C";
    if (len == sizeof(k_l) && memcmp(oid, k_l, len) == 0) return "L";
    if (len == sizeof(k_st) && memcmp(oid, k_st, len) == 0) return "ST";
    if (len == sizeof(k_o) && memcmp(oid, k_o, len) == 0) return "O";
    if (len == sizeof(k_ou) && memcmp(oid, k_ou, len) == 0) return "OU";
    if (len == sizeof(k_mail) && memcmp(oid, k_mail, len) == 0) return "emailAddress";
    return NULL;
}

/** Copy an ASN.1 string value as printable ASCII, bounded */
static void append_value(char *out, size_t size, size_t *used,
                         const uint8_t *val, size_t len, uint8_t tag)
{
    size_t i;

    for (i = 0; i < len && *used + 1 < size; i++) {
        uint8_t c = val[i];

        if (tag == DER_BMPSTR) {
            /* UTF-16BE: keep the low byte of printable characters */
            if ((i & 1) == 0) {
                continue;
            }
        }
        if (c >= 0x20 && c <= 0x7E) {
            out[(*used)++] = (char)c;
        } else if (c == '\n' || c == '\r' || c == '\t') {
            out[(*used)++] = ' ';
        }
    }
    out[*used] = '\0';
}

/**
 * Format an RDNSequence as "CN=..., O=..., C=..." (up to 6 attributes).
 * Unrecognised attribute types are skipped, unknown string types are
 * rendered byte-wise so the label still carries something.
 */
static void format_name(const uint8_t *seq, size_t len, char *out,
                        size_t out_size)
{
    size_t pos = 0;
    size_t used = 0;
    unsigned printed = 0;

    if (out_size == 0) {
        return;
    }
    out[0] = '\0';

    while (pos < len && printed < 6) {
        uint8_t tag;
        const uint8_t *set;
        size_t set_len;
        size_t spos = 0;

        if (!der_next(seq, len, &pos, &tag, &set, &set_len) || tag != DER_SET) {
            break;
        }
        while (spos < set_len && printed < 6) {
            uint8_t atag;
            const uint8_t *attr;
            size_t attr_len;
            size_t apos = 0;
            uint8_t vtag;
            const uint8_t *aval;
            size_t alen;
            const char *label;

            if (!der_next(set, set_len, &spos, &atag, &attr, &attr_len) ||
                atag != DER_SEQUENCE) {
                return;
            }
            if (!der_next(attr, attr_len, &apos, &vtag, &aval, &alen) ||
                vtag != DER_OID) {
                continue;
            }
            label = oid_label(aval, alen);
            if (label == NULL) {
                continue;
            }
            if (!der_next(attr, attr_len, &apos, &vtag, &aval, &alen)) {
                continue;
            }
            if (printed > 0 && used + 2 < out_size) {
                out[used++] = ',';
                out[used++] = ' ';
                out[used] = '\0';
            }
            /* Bound the label+value so one long attribute cannot eat the
             * remaining attributes */
            {
                size_t room = out_size - used;
                int n = snprintf(out + used, room, "%s=", label);

                if (n <= 0 || (size_t)n >= room) {
                    return;
                }
                used += (size_t)n;
            }
            append_value(out, out_size, &used, aval, alen, vtag);
            printed++;
        }
    }
}

/* ============================================================================
 * Certificate
 * ============================================================================ */

int tls_cert_parse(const uint8_t *der, size_t len, uint32_t now,
                   struct tls_cert_entry *out)
{
    uint8_t tag;
    size_t vlen;
    size_t hlen;
    size_t pos;
    const uint8_t *tbs;
    size_t tbs_len;
    const uint8_t *issuer = NULL;
    size_t issuer_len = 0;
    const uint8_t *subject = NULL;
    size_t subject_len = 0;
    const uint8_t *validity;
    size_t validity_len;
    const uint8_t *skip;
    size_t skip_len;

    if (der == NULL || out == NULL) {
        return -DPI_EINVAL;
    }
    memset(out, 0, sizeof(*out));

    /* Certificate SEQUENCE: its length may exceed the prefix we hold */
    if (!der_hdr(der, len, 0, &tag, &vlen, &hlen) || tag != DER_SEQUENCE) {
        out->flags = TLS_CERT_F_UNPARSED;
        out->der_len = (uint32_t)len;
        return DPI_SUCCESS;
    }
    out->der_len = (uint32_t)(vlen + hlen);
    pos = hlen;

    /* tbsCertificate SEQUENCE, also possibly truncated */
    if (!der_hdr(der, len, pos, &tag, &vlen, &hlen) || tag != DER_SEQUENCE) {
        out->flags = TLS_CERT_F_UNPARSED;
        return DPI_SUCCESS;
    }
    tbs = der + pos + hlen;
    tbs_len = (vlen > len - pos - hlen) ? len - pos - hlen : vlen;
    pos = 0;

    /* [0] version (optional), then serialNumber */
    {
        uint8_t t;
        const uint8_t *v;
        size_t l;

        if (!der_next(tbs, tbs_len, &pos, &t, &v, &l)) {
            out->flags = TLS_CERT_F_UNPARSED;
            return DPI_SUCCESS;
        }
        if (t == DER_CTX0) {
            if (!der_next(tbs, tbs_len, &pos, &t, &v, &l)) {
                out->flags = TLS_CERT_F_UNPARSED;
                return DPI_SUCCESS;
            }
        }
        if (t != DER_INTEGER) {
            out->flags = TLS_CERT_F_UNPARSED;
            return DPI_SUCCESS;
        }
    }

    /* signature AlgorithmIdentifier (skipped) */
    if (!der_next(tbs, tbs_len, &pos, &tag, &skip, &skip_len) ||
        tag != DER_SEQUENCE) {
        out->flags = TLS_CERT_F_UNPARSED;
        return DPI_SUCCESS;
    }

    /* issuer Name */
    if (!der_next(tbs, tbs_len, &pos, &tag, &issuer, &issuer_len) ||
        tag != DER_SEQUENCE) {
        out->flags = TLS_CERT_F_UNPARSED;
        return DPI_SUCCESS;
    }

    /* validity */
    if (!der_next(tbs, tbs_len, &pos, &tag, &validity, &validity_len) ||
        tag != DER_SEQUENCE) {
        out->flags = TLS_CERT_F_UNPARSED;
        return DPI_SUCCESS;
    }

    /* subject Name */
    if (!der_next(tbs, tbs_len, &pos, &tag, &subject, &subject_len) ||
        tag != DER_SEQUENCE) {
        out->flags = TLS_CERT_F_UNPARSED;
        return DPI_SUCCESS;
    }

    /* Two times inside validity */
    {
        size_t vpos = 0;
        const uint8_t *t1;
        size_t t1_len;
        const uint8_t *t2;
        size_t t2_len;
        uint8_t t1_tag;
        uint8_t t2_tag;

        if (der_next(validity, validity_len, &vpos, &t1_tag, &t1, &t1_len) &&
            der_next(validity, validity_len, &vpos, &t2_tag, &t2, &t2_len)) {
            (void)parse_time(t1, t1_len, t1_tag, &out->not_before);
            (void)parse_time(t2, t2_len, t2_tag, &out->not_after);
        }
    }

    format_name(issuer, issuer_len, out->issuer, sizeof(out->issuer));
    format_name(subject, subject_len, out->subject, sizeof(out->subject));

    out->flags = 0;
    if (issuer_len == subject_len && issuer_len > 0 &&
        memcmp(issuer, subject, issuer_len) == 0) {
        out->flags |= TLS_CERT_F_SELF_SIGNED;
    }
    if (out->not_after != 0 && now > out->not_after) {
        out->flags |= TLS_CERT_F_EXPIRED;
    }
    if (out->not_before != 0 && now != 0 && now < out->not_before) {
        out->flags |= TLS_CERT_F_NOT_YET;
    }
    return DPI_SUCCESS;
}

int tls_cert_parse_message(const uint8_t *body, size_t len, uint32_t now,
                           struct tls_cert_chain *out)
{
    uint32_t total;
    size_t pos = 3;
    size_t end;
    unsigned seen = 0;

    if (body == NULL || out == NULL || len < 3) {
        return -DPI_EINVAL;
    }
    memset(out, 0, sizeof(*out));

    total = ((uint32_t)body[0] << 16) | ((uint32_t)body[1] << 8) | body[2];
    if ((size_t)total > len - 3) {
        return -DPI_EINVAL;             /* list runs past the message */
    }
    end = 3 + (size_t)total;

    while (pos + 3 <= end) {
        uint32_t clen = ((uint32_t)body[pos] << 16) |
                        ((uint32_t)body[pos + 1] << 8) | body[pos + 2];

        pos += 3;
        if ((size_t)clen > end - pos) {
            return -DPI_EINVAL;
        }
        if (seen < TLS_CERT_CHAIN_MAX) {
            if (tls_cert_parse(body + pos, clen, now,
                               &out->cert[seen]) != DPI_SUCCESS ||
                (out->cert[seen].flags & TLS_CERT_F_UNPARSED) != 0) {
                out->partial = 1;
            }
        } else {
            out->more = 1;
        }
        seen++;
        pos += clen;
    }
    if (pos != end) {
        return -DPI_EINVAL;             /* trailing bytes inside the list */
    }
    out->count = (seen > TLS_CERT_CHAIN_MAX) ? TLS_CERT_CHAIN_MAX
                                            : (uint8_t)seen;
    return DPI_SUCCESS;
}

/* ============================================================================
 * Incremental Record Stream
 * ============================================================================
 *
 * Two layers, two state fields:
 *   record layer  - where we are inside the TLS record stream
 *   message layer - where we are inside the current handshake message
 * Handshake messages may straddle record boundaries, so the message state
 * must survive a record header, which is why they cannot share a field.
 */

enum rec_state {
    REC_HEADER = 0,     /**< collecting the 5-byte record header */
    REC_SKIP,           /**< skipping a record we do not care about */
    REC_HANDSHAKE,      /**< consuming a handshake record payload */
};

enum msg_state {
    MSG_HEADER = 0,     /**< collecting the 4-byte handshake header */
    MSG_LIST_LEN,       /**< collecting the 3-byte certificate-list length */
    MSG_CERT_LEN,       /**< collecting a 3-byte certificate length */
    MSG_CERT_BODY,      /**< consuming one certificate */
    MSG_SKIP,           /**< skipping a handshake message we do not want */
};

#define TLS_RECORD_CCS          20
#define TLS_RECORD_ALERT        21
#define TLS_RECORD_HANDSHAKE    22
#define TLS_RECORD_APPDATA      23
#define TLS_HS_CERTIFICATE      11

void tls_cert_stream_stop(struct tls_cert_stream *st, int result)
{
    if (st != NULL && st->result == TLS_CERT_SCAN_MORE) {
        st->result = (int8_t)result;
    }
}

/** Finish the current certificate: parse the DER prefix we kept */
static void cert_finish(struct tls_cert_stream *st, uint32_t now)
{
    unsigned idx = st->chain.count;

    if (idx < TLS_CERT_CHAIN_MAX) {
        if (tls_cert_parse(st->prefix, st->prefix_len, now,
                           &st->chain.cert[idx]) != DPI_SUCCESS ||
            (st->chain.cert[idx].flags & TLS_CERT_F_UNPARSED) != 0) {
            st->chain.partial = 1;
        }
        st->chain.cert[idx].der_len = st->cert_start;
        st->chain.count = (uint8_t)(idx + 1);
    } else {
        st->chain.more = 1;
    }
}

static uint32_t rd3(const uint8_t *p)
{
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
}

/**
 * Consume handshake-record payload bytes.
 *
 * @return Bytes consumed (all of @p len unless the scan finished)
 */
static size_t msg_feed(struct tls_cert_stream *st, const uint8_t *buf,
                       size_t len, uint32_t now)
{
    size_t off = 0;

    while (off < len && st->result == TLS_CERT_SCAN_MORE) {
        switch (st->msg_state) {
        case MSG_HEADER:
            while (st->hdr_len < 4 && off < len) {
                st->hdr[st->hdr_len++] = buf[off++];
            }
            if (st->hdr_len < 4) {
                return off;
            }
            st->hdr_len = 0;
            st->msg_left = rd3(st->hdr + 1);
            if (st->hdr[0] == TLS_HS_CERTIFICATE) {
                if (st->msg_left < 3) {
                    st->result = TLS_CERT_SCAN_ABSENT;
                    return off;
                }
                st->msg_state = MSG_LIST_LEN;
            } else {
                st->msg_state = MSG_SKIP;
            }
            break;

        case MSG_LIST_LEN:
            while (st->hdr_len < 3 && off < len) {
                st->hdr[st->hdr_len++] = buf[off++];
            }
            if (st->hdr_len < 3) {
                return off;
            }
            st->hdr_len = 0;
            st->list_left = rd3(st->hdr);
            if (st->list_left > st->msg_left - 3) {
                st->result = TLS_CERT_SCAN_ABSENT;
                return off;
            }
            st->msg_left = st->list_left;
            if (st->list_left == 0) {
                st->result = TLS_CERT_SCAN_FOUND;  /* empty chain */
                return off;
            }
            st->msg_state = MSG_CERT_LEN;
            break;

        case MSG_CERT_LEN:
            while (st->hdr_len < 3 && off < len) {
                st->hdr[st->hdr_len++] = buf[off++];
            }
            if (st->hdr_len < 3) {
                return off;
            }
            st->hdr_len = 0;
            st->cert_start = rd3(st->hdr);
            if (st->list_left < 3 + st->cert_start) {
                st->result = TLS_CERT_SCAN_ABSENT;
                return off;
            }
            st->list_left -= 3;
            st->cert_left = st->cert_start;
            st->prefix_len = 0;
            if (st->cert_left == 0) {
                st->result = TLS_CERT_SCAN_ABSENT;
                return off;
            }
            st->msg_state = MSG_CERT_BODY;
            break;

        case MSG_CERT_BODY: {
            size_t take = len - off;

            if (take > st->cert_left) {
                take = st->cert_left;
            }
            if (st->prefix_len < TLS_CERT_PREFIX_MAX) {
                size_t room = TLS_CERT_PREFIX_MAX - st->prefix_len;
                size_t copy = (take > room) ? room : take;

                memcpy(st->prefix + st->prefix_len, buf + off, copy);
                st->prefix_len = (uint16_t)(st->prefix_len + copy);
            }
            /* Rule buffer: only the leaf (the first certificate) is kept */
            if (st->chain.count == 0) {
                size_t room = TLS_CERT_LEAF_MAX - st->leaf_len;
                size_t copy = (take > room) ? room : take;

                if (copy > 0) {
                    memcpy(st->leaf_der + st->leaf_len, buf + off, copy);
                    st->leaf_len = (uint16_t)(st->leaf_len + copy);
                }
                if (take > copy) {
                    st->leaf_truncated = true;  /* reported, never silent */
                }
            }
            st->cert_left -= (uint32_t)take;
            st->list_left -= (uint32_t)take;
            off += take;

            if (st->cert_left == 0) {
                cert_finish(st, now);
                st->msg_state = MSG_CERT_LEN;
                if (st->list_left == 0) {
                    st->result = TLS_CERT_SCAN_FOUND;
                    return off;
                }
            }
            break;
        }

        case MSG_SKIP: {
            size_t take = len - off;

            if (take > st->msg_left) {
                take = st->msg_left;
            }
            st->msg_left -= (uint32_t)take;
            off += take;
            if (st->msg_left == 0) {
                st->msg_state = MSG_HEADER;
            }
            break;
        }

        default:
            st->result = TLS_CERT_SCAN_ABSENT;
            return off;
        }
    }
    return off;
}

int tls_cert_stream_feed(struct tls_cert_stream *st, const uint8_t *buf,
                         size_t len, uint32_t now)
{
    size_t off = 0;

    if (st == NULL) {
        return TLS_CERT_SCAN_ABSENT;
    }
    if (buf == NULL || len == 0 || st->result != TLS_CERT_SCAN_MORE) {
        return (int)st->result;
    }

    while (off < len && st->result == TLS_CERT_SCAN_MORE) {
        switch (st->rec_state) {
        case REC_HEADER:
            while (st->hdr_len < 5 && off < len) {
                st->hdr[st->hdr_len++] = buf[off++];
            }
            if (st->hdr_len < 5) {
                return TLS_CERT_SCAN_MORE;
            }
            st->hdr_len = 0;
            if (st->hdr[1] != 0x03 || st->hdr[2] > 0x04) {
                st->result = TLS_CERT_SCAN_ABSENT;   /* not TLS */
                return TLS_CERT_SCAN_ABSENT;
            }
            st->rec_left = ((uint32_t)st->hdr[3] << 8) | st->hdr[4];
            switch (st->hdr[0]) {
            case TLS_RECORD_HANDSHAKE:
                st->rec_state = REC_HANDSHAKE;
                break;
            case TLS_RECORD_CCS:
            case TLS_RECORD_APPDATA:
                /* Encryption starts here: TLS 1.3 hides the certificate */
                st->result = TLS_CERT_SCAN_ABSENT;
                return TLS_CERT_SCAN_ABSENT;
            default:                    /* alert, or something unknown */
                st->rec_state = REC_SKIP;
                break;
            }
            if (st->rec_left == 0 && st->rec_state == REC_HANDSHAKE) {
                /* Empty handshake record: needs no payload handling */
                st->rec_state = REC_HEADER;
            }
            break;

        case REC_SKIP: {
            size_t take = len - off;

            if (take > st->rec_left) {
                take = st->rec_left;
            }
            st->rec_left -= (uint32_t)take;
            off += take;
            if (st->rec_left == 0) {
                st->rec_state = REC_HEADER;
            }
            break;
        }

        case REC_HANDSHAKE: {
            size_t take = len - off;
            size_t used;

            if (take > st->rec_left) {
                take = st->rec_left;
            }
            used = msg_feed(st, buf + off, take, now);
            off += used;
            st->rec_left -= (uint32_t)used;
            if (st->result != TLS_CERT_SCAN_MORE) {
                return (int)st->result;
            }
            if (st->rec_left == 0) {
                st->rec_state = REC_HEADER;
            }
            if (used == 0) {
                return TLS_CERT_SCAN_MORE;      /* defensive: no progress */
            }
            break;
        }

        default:
            st->result = TLS_CERT_SCAN_ABSENT;
            return TLS_CERT_SCAN_ABSENT;
        }
    }
    return (int)st->result;
}
