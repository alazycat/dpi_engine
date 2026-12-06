/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ips_reset.h - Build a reset packet for a rejected flow
 *
 * A `reject` rule blocks the packet (like `drop`) and additionally tells the
 * endpoints the connection is gone. This module builds that packet from the
 * offending packet's headers and nothing else - no state, no allocation - so
 * it can be tested without a NIC.
 *
 * TCP only: an ICMP port-unreachable for UDP is not implemented yet, and a
 * UDP reject therefore behaves exactly like drop.
 */

#ifndef IPS_RESET_H
#define IPS_RESET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Ethernet + IPv4 + TCP header sizes (no payload) */
#define IPS_RESET_L2_LEN        14
#define IPS_RESET_VLAN_LEN      4
#define IPS_RESET_L3_LEN        20
#define IPS_RESET_L4_LEN        20

/**
 * @brief What the reset is built from
 *
 * Addresses and ports are given in the direction the reset travels: the
 * builder does not swap anything, the caller decides which side to answer.
 * IPv4 addresses are in network byte order.
 */
struct ips_reset_params {
    const uint8_t *eth_src;     /**< 6 bytes: source MAC of the reset */
    const uint8_t *eth_dst;     /**< 6 bytes: destination MAC */
    uint32_t src_ip;            /**< Network byte order */
    uint32_t dst_ip;
    uint16_t src_port;          /**< Host byte order */
    uint16_t dst_port;
    uint32_t seq;               /**< Host byte order */
    uint32_t ack;               /**< Host byte order, when ack_valid */
    bool ack_valid;             /**< Set the ACK flag and the ack field */
    uint16_t vlan_tci;          /**< Host byte order */
    bool vlan;
    uint8_t ttl;                /**< 0 = default (64) */
};

/**
 * @brief Build one Ethernet/IPv4/TCP RST frame
 *
 * The RST carries RST|ACK when @p p->ack_valid, else RST only - which is what
 * a listener answers a stray segment with.
 *
 * @param out Destination buffer
 * @param cap Capacity of @p out
 * @return frame length, or 0 when it does not fit / arguments are invalid
 */
size_t ips_reset_build_tcp(const struct ips_reset_params *p, uint8_t *out,
                           size_t cap);

/** @brief Internet checksum (RFC 1071), also used by the tests */
uint16_t ips_reset_checksum(const void *data, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* IPS_RESET_H */
