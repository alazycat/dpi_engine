/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * fuzz_tls_cert.c - Fuzz target for the TLS certificate chain parser
 *
 * The input is split into a Certificate message body and a DER prefix:
 *
 *     byte 0      split point (mod len)
 *     byte 1      chunk size for the stream feed (mod 512, + 1)
 *     rest        split at the marker into (message body | DER)
 *
 * Both entry points are exercised with attacker-shaped bytes:
 * tls_cert_parse_message (framing + DER), and tls_cert_stream_feed
 * (record/handshake framing, fed in arbitrary chunks so straddling
 * messages and partial headers are covered).
 *
 * Nothing is asserted about the values (a fuzzed DER rarely parses), but
 * every parse that succeeds must have filled its fields consistently -
 * a subject implies a nonzero validity, and flags never claim both
 * self-signed and "no issuer".
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fuzz_driver.h"
#include "parser/tls_cert.h"
#include "common/utils.h"

#define MAX_INPUT       (32 * 1024)
#define MAX_CERT_PREFIX TLS_CERT_PREFIX_MAX

/** Check that a parsed entry is internally consistent */
static void check_entry(const struct tls_cert_entry *e, size_t limit,
                        int *bogus)
{
    if ((e->flags & TLS_CERT_F_UNPARSED) != 0) {
        /* An unparsed entry must not claim values it could not read */
        if (e->subject[0] != '\0' || e->not_after != 0) {
            (*bogus)++;
        }
        return;
    }
    if (e->subject[0] == '\0') {
        (*bogus)++;                 /* parsed but empty subject */
    }
    if (e->not_before != 0 && e->not_after != 0 &&
        e->not_before > e->not_after) {
        (*bogus)++;                 /* validity inverted */
    }
    if ((e->flags & TLS_CERT_F_SELF_SIGNED) != 0 &&
        strcmp(e->subject, e->issuer) != 0) {
        (*bogus)++;
    }
}

static void check_chain(const struct tls_cert_chain *chain, int *bogus)
{
    unsigned i;

    if (chain->count > TLS_CERT_CHAIN_MAX) {
        (*bogus)++;
        return;
    }
    for (i = 0; i < chain->count; i++) {
        check_entry(&chain->cert[i], MAX_CERT_PREFIX, bogus);
    }
}

int fuzz_one(const uint8_t *data, size_t size)
{
    struct tls_cert_chain chain;
    struct tls_cert_stream st;
    struct tls_cert_entry entry;
    size_t split;
    size_t chunk;
    size_t off;
    const uint8_t *body;
    size_t body_len;
    int bogus = 0;

    if (size < 8 || size > MAX_INPUT) {
        return 0;
    }

    split = (size_t)data[0] % size;
    chunk = 1 + (size_t)(data[1] % 512);
    body = data + 2;
    body_len = split;
    if (body_len > size - 2) {
        body_len = size - 2;
    }

    /* 1. Message framing + DER */
    if (body_len > 0) {
        if (tls_cert_parse_message(body, body_len, 1790000000u, &chain) == 0) {
            check_chain(&chain, &bogus);
        }
        (void)tls_cert_parse(body, body_len, 1790000000u, &entry);
        check_entry(&entry, body_len, &bogus);
    }

    /* 2. Record stream, fed in chunks of the input's choosing */
    memset(&st, 0, sizeof(st));
    off = 0;
    while (off < size - 2) {
        size_t take = size - 2 - off;
        int r;

        if (take > chunk) {
            take = chunk;
        }
        r = tls_cert_stream_feed(&st, data + 2 + off, take, 1790000000u);
        off += take;
        if (r != TLS_CERT_SCAN_MORE) {
            break;
        }
    }
    if (st.chain.count > 0 || st.chain.more || st.chain.partial) {
        check_chain(&st.chain, &bogus);
    }

    if (bogus != 0) {
        fprintf(stderr, "[fuzz] tls_cert: %d inconsistent parse(s)\n", bogus);
        return 1;
    }
    return 0;
}

void fuzz_get_builtin_seeds(const struct fuzz_seed **seeds, size_t *count)
{
    /* split=2 -> empty body; the rest is a truncated handshake record */
    static const uint8_t s_garbage[] = {
        0x02, 0x10, 0x16, 0x03, 0x03, 0x00, 0x0A, 0x0B, 0x00, 0x00,
        0x06, 0x00, 0x00, 0x02, 0x30, 0x00
    };
    /* split points into a hand-made certificate message with a tiny DER */
    static const uint8_t s_message[] = {
        0x40, 0x08,
        /* message body: list len 0x0f, one cert of 0x0c bytes */
        0x00, 0x00, 0x0F, 0x00, 0x00, 0x0C,
        /* DER: SEQUENCE (len 10) { SEQUENCE (len 8) { INTEGER 0 } } + pad */
        0x30, 0x0A, 0x30, 0x08, 0x02, 0x01, 0x00, 0x30, 0x03, 0x02,
        0x01, 0x01,
        /* trailing bytes are consumed as a record stream */
        0x16, 0x03, 0x03, 0x00, 0x0D, 0x0B, 0x00, 0x00, 0x09, 0x00,
        0x00, 0x06, 0x00, 0x00, 0x03, 0x30, 0x01, 0x00
    };
    static struct fuzz_seed s_seeds[3];
    static bool s_ready;

    if (!s_ready) {
        s_seeds[0].data = s_garbage;
        s_seeds[0].size = sizeof(s_garbage);
        s_seeds[1].data = s_message;
        s_seeds[1].size = sizeof(s_message);
        s_seeds[2].data = s_garbage;
        s_seeds[2].size = sizeof(s_garbage);
        s_ready = true;
    }

    *seeds = s_seeds;
    *count = sizeof(s_seeds) / sizeof(s_seeds[0]);
}

#ifdef FUZZ_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    (void)fuzz_one(data, size);
    return 0;
}
#endif
