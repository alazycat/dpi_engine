/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ids_dns.h - DNS Question Parser for the dns.query Buffer
 *
 * Design: docs/IDS_RULES.md §13
 *
 * Rules written as `alert dns ... (dns.query; content:"evil.com"; ...)`
 * match the *decoded* question name, not the wire format (labels with
 * length prefixes). This decodes one DNS message header plus its first
 * question into a dot-separated name.
 *
 * Deliberately question-only: answer/authority/additional sections are not
 * needed by the sticky buffers this engine implements, and the file/scan
 * side already has DNS metadata from nDPI.
 */

#ifndef IDS_DNS_H
#define IDS_DNS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * App-layer buffer provider for DNS (stateless: one message per datagram).
 * The engine looks it up by IDS_RULE_APP_DNS; ids_app.c references it.
 */
struct ids_app_provider;
extern const struct ids_app_provider ids_dns_provider;

#define IDS_DNS_NAME_MAX    256
#define IDS_DNS_HDR_LEN     12

/** One parsed DNS question */
struct ids_dns_msg {
    const uint8_t *query;       /**< Decoded name, dots as separators */
    size_t query_len;
    uint16_t qtype;
    uint16_t qclass;
    bool is_response;
    uint8_t rcode;
};

/**
 * @brief Parse one DNS message (UDP payload, or one TCP-framed message)
 *
 * @param buf Message bytes
 * @param len Byte count
 * @param out Parsed question (query points into @p name)
 * @param name Caller buffer for the decoded name
 * @param name_size Capacity of @p name
 * @return DPI_SUCCESS, -DPI_EINVAL when the message is malformed or has no
 *         question (the buffer is then simply unavailable to rules)
 */
int ids_dns_parse(const uint8_t *buf, size_t len, struct ids_dns_msg *out,
                  uint8_t *name, size_t name_size);

#ifdef __cplusplus
}
#endif

#endif /* IDS_DNS_H */
