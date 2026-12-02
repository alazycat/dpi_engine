/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpi_ip_types.h - IP Address Type Definitions
 */

#ifndef DPI_IP_TYPES_H
#define DPI_IP_TYPES_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <arpa/inet.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * IP Address Family Constants
 * ============================================================================ */

/**
 * @brief IP address family
 */
#define DPI_IP_FAMILY_IPV4  4
#define DPI_IP_FAMILY_IPV6  6

/* ============================================================================
 * IP Address Structure
 * ============================================================================ */

/**
 * @brief Unified IP address structure supporting IPv4 and IPv6
 */
struct dpi_ip_addr {
    uint8_t family;                 /**< Address family: DPI_IP_FAMILY_IPV4 or DPI_IP_FAMILY_IPV6 */
    union {
        uint32_t v4;                /**< IPv4 address (network byte order) */
        uint8_t v6[16];             /**< IPv6 address (network byte order); fixed by RFC 8200, not a tunable capacity */
    };
} __attribute__((packed));

/* ============================================================================
 * IP Address Helper Functions
 * ============================================================================ */

/**
 * @brief Initialize IPv4 address
 */
static inline void dpi_ip_addr_set_v4(struct dpi_ip_addr *addr, uint32_t ip)
{
    addr->family = DPI_IP_FAMILY_IPV4;
    addr->v4 = ip;
    memset(addr->v6 + 4, 0, 12);  /* Clear unused bytes */
}

/**
 * @brief Initialize IPv6 address
 */
static inline void dpi_ip_addr_set_v6(struct dpi_ip_addr *addr, const uint8_t *ip6)
{
    addr->family = DPI_IP_FAMILY_IPV6;
    memcpy(addr->v6, ip6, 16);
}

/**
 * @brief Check if address is IPv4
 */
static inline bool dpi_ip_addr_is_v4(const struct dpi_ip_addr *addr)
{
    return addr->family == DPI_IP_FAMILY_IPV4;
}

/**
 * @brief Check if address is IPv6
 */
static inline bool dpi_ip_addr_is_v6(const struct dpi_ip_addr *addr)
{
    return addr->family == DPI_IP_FAMILY_IPV6;
}

/**
 * @brief Compare two IP addresses
 * @return 0 if equal, -1 if a < b, 1 if a > b
 */
static inline int dpi_ip_addr_cmp(const struct dpi_ip_addr *a, const struct dpi_ip_addr *b)
{
    if (a->family != b->family) {
        return (int)a->family - (int)b->family;
    }

    if (a->family == DPI_IP_FAMILY_IPV4) {
        if (a->v4 < b->v4) return -1;
        if (a->v4 > b->v4) return 1;
        return 0;
    }

    /* IPv6 comparison */
    return memcmp(a->v6, b->v6, 16);
}

/**
 * @brief Format IP address to string
 * @param addr IP address
 * @param buf Output buffer (should be at least INET6_ADDRSTRLEN bytes)
 * @param size Buffer size
 * @return Pointer to buf on success, NULL on failure
 */
static inline const char *dpi_ip_addr_str(const struct dpi_ip_addr *addr,
                                           char *buf, size_t size)
{
    if (addr->family == DPI_IP_FAMILY_IPV4) {
        struct in_addr v4_addr = { .s_addr = addr->v4 };
        return inet_ntop(AF_INET, &v4_addr, buf, size);
    } else if (addr->family == DPI_IP_FAMILY_IPV6) {
        return inet_ntop(AF_INET6, addr->v6, buf, size);
    }
    return NULL;
}

#ifdef __cplusplus
}
#endif

#endif /* DPI_IP_TYPES_H */