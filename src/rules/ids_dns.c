/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ids_dns.c - DNS Question Parser for the dns.query Buffer
 *
 * Wire format (RFC 1035 §4.1): 12-byte header, then QDCOUNT questions of
 * <label-length><label>...<0><QTYPE><QCLASS>. Compression pointers are only
 * legal in later sections, so a pointer in the question is treated as
 * malformed instead of being followed (following them is the classic
 * amplification/loop bug).
 */

#include <string.h>

#include "ids_app.h"
#include "ids_dns.h"

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

int ids_dns_parse(const uint8_t *buf, size_t len, struct ids_dns_msg *out,
                  uint8_t *name, size_t name_size)
{
    uint16_t qdcount;
    size_t pos = IDS_DNS_HDR_LEN;
    size_t used = 0;
    uint16_t flags;

    if (buf == NULL || out == NULL || name == NULL || name_size == 0 ||
        len < IDS_DNS_HDR_LEN) {
        return -DPI_EINVAL;
    }
    memset(out, 0, sizeof(*out));

    flags = rd16(buf + 2);
    qdcount = rd16(buf + 4);
    out->is_response = (flags & 0x8000u) != 0;
    out->rcode = (uint8_t)(flags & 0x000Fu);

    if (qdcount == 0) {
        return -DPI_EINVAL;
    }

    /* Decode the first question name */
    while (pos < len) {
        uint8_t label_len = buf[pos++];

        if ((label_len & 0xC0u) != 0) {
            return -DPI_EINVAL;         /* compression pointer: not in QNAME */
        }
        if (label_len == 0) {
            break;                      /* end of name */
        }
        if (pos + label_len > len) {
            return -DPI_EINVAL;
        }
        if (used + label_len + 1 >= name_size) {
            return -DPI_EINVAL;         /* name longer than the buffer */
        }
        if (used > 0) {
            name[used++] = '.';
        }
        memcpy(name + used, buf + pos, label_len);
        used += label_len;
        pos += label_len;
    }
    if (used == 0) {
        return -DPI_EINVAL;             /* root label only: no name */
    }
    name[used] = '\0';

    if (pos + 4 > len) {
        return -DPI_EINVAL;             /* QTYPE + QCLASS truncated */
    }
    out->qtype = rd16(buf + pos);
    out->qclass = rd16(buf + pos + 2);
    out->query = name;
    out->query_len = used;
    return DPI_SUCCESS;
}

/* ============================================================================
 * App-Layer Buffer Provider
 * ============================================================================ */

/**
 * Feed one datagram.
 *
 * DNS has no stream state: the whole message is here, so `slot` is unused
 * (the provider declares slot_size == 0) and nothing is carried between
 * calls. A malformed or non-DNS payload emits nothing - that is not an
 * error, because not every UDP/53 packet is a question.
 */
static int dns_provider_feed(void *slot, bool from_client, const uint8_t *buf,
                             size_t len, size_t new_len,
                             ids_buffer_emit_fn emit, void *user)
{
    struct ids_buffer_set set;
    struct ids_dns_msg msg;
    uint8_t name[IDS_DNS_NAME_MAX];

    (void)slot;
    (void)from_client;
    (void)new_len;

    if (buf == NULL || len == 0 || emit == NULL) {
        return 0;
    }
    if (ids_dns_parse(buf, len, &msg, name, sizeof(name)) != DPI_SUCCESS) {
        return 0;
    }
    memset(&set, 0, sizeof(set));
    ids_buffer_put(&set, IDS_BUF_DNS_QUERY, msg.query, msg.query_len);
    return (emit(user, &set) < 0) ? -DPI_EIO : 0;
}

const struct ids_app_provider ids_dns_provider = {
    .name = "dns",
    .proto = IDS_RULE_APP_DNS,
    .owns_mask = 1u << IDS_BUF_DNS_QUERY,
    .slot_size = 0,
    .feed = dns_provider_feed,
    .reset = NULL,
};
