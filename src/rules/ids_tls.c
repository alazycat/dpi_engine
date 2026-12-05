/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ids_tls.c - TLS Buffers for IDS Rules
 *
 * Client side: accumulate one TLS record (5-byte header, bounded payload),
 * and when it is a ClientHello, walk the extensions for the server_name
 * (extension 0) and copy the host name out. Everything is bounds-checked
 * against the record: the ClientHello is attacker-controlled input.
 *
 * Server side: parser/tls_cert.h already turns the Certificate message into
 * a chain incrementally (records, straddling handshake messages, DER
 * prefixes), so the only work here is copying the leaf's subject/issuer into
 * stable buffers the match pass can point at.
 */

#include <stdio.h>
#include <string.h>

#include "ids_app.h"
#include "ids_tls.h"
#include "parser/tls_cert.h"

#define TLS_CONTENT_HANDSHAKE   22
#define TLS_HS_CLIENT_HELLO     1
#define TLS_EXT_SERVER_NAME     0
#define TLS_SNI_HOST_NAME       0

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t rd24(const uint8_t *p)
{
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
}

/**
 * Copy the first host_name of the server_name extension into @p out.
 * @return the length, or 0 when absent/malformed
 */
static size_t parse_sni(const uint8_t *ext, size_t ext_len, uint8_t *out,
                        size_t out_size)
{
    size_t pos = 0;

    if (ext_len < 2) {
        return 0;
    }
    /* ServerNameList length, then entries of <type(1)><len(2)><data> */
    {
        uint16_t list_len = rd16(ext);

        if ((size_t)list_len + 2 > ext_len) {
            return 0;
        }
        pos = 2;
        while (pos + 3 <= (size_t)list_len + 2) {
            uint8_t type = ext[pos];
            uint16_t name_len = rd16(ext + pos + 1);

            pos += 3;
            if (pos + name_len > (size_t)list_len + 2) {
                return 0;
            }
            if (type == TLS_SNI_HOST_NAME) {
                size_t copy = (name_len < out_size - 1) ? name_len
                                                        : out_size - 1;

                memcpy(out, ext + pos, copy);
                out[copy] = '\0';
                return copy;
            }
            pos += name_len;
        }
    }
    return 0;
}

/** Walk a ClientHello handshake message (type byte included) for the SNI */
static size_t client_hello_sni(const uint8_t *msg, size_t len, uint8_t *out,
                               size_t out_size)
{
    size_t hs_len;
    size_t end;
    size_t pos;
    size_t sess_len;
    uint16_t list_len;

    if (len < 4 || msg[0] != TLS_HS_CLIENT_HELLO) {
        return 0;
    }
    hs_len = rd24(msg + 1);
    if (hs_len + 4 > len) {
        return 0;
    }
    end = hs_len + 4;
    pos = 4;

    if (pos + 2 + 32 + 1 > end) {           /* version + random + sid len */
        return 0;
    }
    pos += 2 + 32;
    sess_len = msg[pos];
    pos += 1 + sess_len;
    if (pos + 2 > end) {
        return 0;
    }
    list_len = rd16(msg + pos);             /* cipher suites */
    pos += 2 + list_len;
    if (pos + 1 > end) {
        return 0;
    }
    pos += 1 + msg[pos];                    /* compression methods */
    if (pos + 2 > end) {
        return 0;                           /* no extensions */
    }
    {
        uint16_t ext_total = rd16(msg + pos);

        pos += 2;
        if (pos + ext_total > end) {
            return 0;
        }
        end = pos + ext_total;              /* walk only the extensions */
        while (pos + 4 <= end) {
            uint16_t type = rd16(msg + pos);
            uint16_t elen = rd16(msg + pos + 2);

            pos += 4;
            if (pos + elen > end) {
                return 0;
            }
            if (type == TLS_EXT_SERVER_NAME) {
                return parse_sni(msg + pos, elen, out, out_size);
            }
            pos += elen;
        }
    }
    return 0;
}

void ids_tls_reset(struct ids_tls_stream *st)
{
    if (st == NULL) {
        return;
    }
    st->len = 0;
    st->state = 0;
    memset(&st->certs, 0, sizeof(st->certs));
    st->messages = 0;
    st->subject[0] = '\0';
    st->issuer[0] = '\0';
}

int ids_tls_feed(struct ids_tls_stream *st, bool from_client,
                 const uint8_t *buf, size_t len, ids_tls_msg_fn fn, void *user)
{
    struct ids_tls_msg msg;
    int emitted = 0;

    if (st == NULL || buf == NULL || len == 0 || fn == NULL) {
        return -DPI_EINVAL;
    }
    if (st->state != 0) {
        return 0;                           /* nothing more to extract */
    }

    memset(&msg, 0, sizeof(msg));
    if (from_client) {
        uint8_t sni[IDS_TLS_NAME_MAX];
        size_t sni_len;

        if (st->len + len > IDS_TLS_RECORD_MAX) {
            st->state = 2;
            return 0;
        }
        memcpy(st->rec + st->len, buf, len);
        st->len += (uint32_t)len;
        if (st->len < 5) {
            return 0;
        }
        if (st->rec[0] != TLS_CONTENT_HANDSHAKE) {
            st->state = 2;
            return 0;
        }
        {
            size_t rec_len = 5 + (size_t)rd16(st->rec + 3);

            if (rec_len > IDS_TLS_RECORD_MAX) {
                st->state = 2;
                return 0;
            }
            if (st->len < rec_len) {
                return 0;                   /* wait for the rest */
            }
            st->state = 1;                  /* one ClientHello is enough */
            sni_len = client_hello_sni(st->rec + 5, rec_len - 5, sni,
                                       sizeof(sni));
            if (sni_len > 0) {
                msg.sni = sni;
                msg.sni_len = sni_len;
                st->messages++;
                emitted++;
                if (fn(user, from_client, &msg) < 0) {
                    return emitted;
                }
            }
        }
        return emitted;
    }

    /* Server direction: reuse the incremental X.509 chain scanner */
    {
        int r = tls_cert_stream_feed(&st->certs, buf, len, 0);

        if (r == TLS_CERT_SCAN_FOUND) {
            const struct tls_cert_chain *chain = &st->certs.chain;

            st->state = 1;
            if (chain->count > 0) {
                snprintf((char *)st->subject, sizeof(st->subject), "%s",
                         chain->cert[0].subject);
                snprintf((char *)st->issuer, sizeof(st->issuer), "%s",
                         chain->cert[0].issuer);
                if (st->subject[0] != '\0') {
                    msg.cert_subject = st->subject;
                    msg.cert_subject_len = strlen((const char *)st->subject);
                }
                if (st->issuer[0] != '\0') {
                    msg.cert_issuer = st->issuer;
                    msg.cert_issuer_len = strlen((const char *)st->issuer);
                }
                if (st->certs.leaf_len > 0) {
                    msg.certs = st->certs.leaf_der;
                    msg.certs_len = st->certs.leaf_len;
                }
                st->messages++;
                emitted++;
                if (fn(user, from_client, &msg) < 0) {
                    return emitted;
                }
            }
        } else if (r == TLS_CERT_SCAN_ABSENT) {
            st->state = 1;                  /* TLS 1.3 or no certificate */
        }
    }
    return emitted;
}

/* ============================================================================
 * App-Layer Buffer Provider
 * ============================================================================ */

struct tls_emit_ctx {
    ids_buffer_emit_fn emit;
    void *user;
};

/** Translate one TLS message into the buffer set the matcher understands */
static int tls_buffer_cb(void *user, bool from_client,
                         const struct ids_tls_msg *msg)
{
    struct tls_emit_ctx *ctx = user;
    struct ids_buffer_set set;

    (void)from_client;          /* orientation belongs to the engine */

    memset(&set, 0, sizeof(set));
    ids_buffer_put(&set, IDS_BUF_TLS_SNI, msg->sni, msg->sni_len);
    ids_buffer_put(&set, IDS_BUF_TLS_CERT_SUBJECT, msg->cert_subject,
                   msg->cert_subject_len);
    ids_buffer_put(&set, IDS_BUF_TLS_CERT_ISSUER, msg->cert_issuer,
                   msg->cert_issuer_len);
    ids_buffer_put(&set, IDS_BUF_TLS_CERTS, msg->certs, msg->certs_len);
    return ctx->emit(ctx->user, &set);
}

/**
 * Feed stream bytes.
 *
 * The parser accumulates the ClientHello itself, so it is offered only the
 * bytes not seen before (`new_len`) even though the seam hands it the whole
 * contiguous slice - re-feeding the overlap would duplicate record bytes.
 */
static int tls_provider_feed(void *slot, bool from_client, const uint8_t *buf,
                            size_t len, size_t new_len,
                            ids_buffer_emit_fn emit, void *user)
{
    struct ids_tls_stream *st = slot;
    struct tls_emit_ctx ctx;

    if (st == NULL) {
        return -DPI_EINVAL;     /* declared slot_size > 0 */
    }
    if (new_len > len) {
        new_len = len;
    }
    if (new_len == 0 || emit == NULL) {
        return 0;
    }
    ctx.emit = emit;
    ctx.user = user;
    (void)ids_tls_feed(st, from_client, buf + (len - new_len), new_len,
                       tls_buffer_cb, &ctx);
    return 0;
}

static void tls_provider_reset(void *slot)
{
    if (slot != NULL) {
        ids_tls_reset((struct ids_tls_stream *)slot);
    }
}

const struct ids_app_provider ids_tls_provider = {
    .name = "tls",
    .proto = IDS_RULE_APP_TLS,
    .owns_mask = (1u << IDS_BUF_TLS_SNI) | (1u << IDS_BUF_TLS_CERT_SUBJECT) |
                 (1u << IDS_BUF_TLS_CERT_ISSUER) | (1u << IDS_BUF_TLS_CERTS),
    .slot_size = sizeof(struct ids_tls_stream),
    .feed = tls_provider_feed,
    .reset = tls_provider_reset,
};
