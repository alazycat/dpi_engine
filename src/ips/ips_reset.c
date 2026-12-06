/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ips_reset.c - Build a reset packet for a rejected flow
 *
 * Plain byte assembly: 14 bytes Ethernet (+4 VLAN), 20 IPv4, 20 TCP. The only
 * subtle parts are the two checksums, which is why they are shared with the
 * tests instead of being inlined.
 */

#include <string.h>

#include "ips_reset.h"

#define ETH_P_IP                0x0800
#define TCP_FLAG_RST            0x04
#define TCP_FLAG_ACK            0x10
#define IPV4_DEFAULT_TTL        64

uint16_t ips_reset_checksum(const void *data, size_t len)
{
    const uint8_t *p = data;
    uint32_t sum = 0;

    while (len > 1) {
        sum += ((uint32_t)p[0] << 8) | p[1];
        p += 2;
        len -= 2;
    }
    if (len == 1) {
        sum += (uint32_t)p[0] << 8;
    }
    while ((sum >> 16) != 0) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return (uint16_t)~sum;
}

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

size_t ips_reset_build_tcp(const struct ips_reset_params *p, uint8_t *out,
                           size_t cap)
{
    size_t l2 = IPS_RESET_L2_LEN + (p != NULL && p->vlan ? IPS_RESET_VLAN_LEN
                                                        : 0);
    size_t total = l2 + IPS_RESET_L3_LEN + IPS_RESET_L4_LEN;
    uint8_t *ip;
    uint8_t *tcp;
    uint8_t *tcp_len_field;
    uint8_t flags;
    uint16_t csum;
    uint8_t pseudo[12];

    if (p == NULL || out == NULL || p->eth_src == NULL || p->eth_dst == NULL) {
        return 0;
    }
    if (cap < total) {
        return 0;
    }

    /* --- Ethernet (+ optional 802.1Q) --- */
    memcpy(out, p->eth_dst, 6);
    memcpy(out + 6, p->eth_src, 6);
    if (p->vlan) {
        put16(out + 12, 0x8100);
        put16(out + 14, p->vlan_tci);
        put16(out + 16, ETH_P_IP);
    } else {
        put16(out + 12, ETH_P_IP);
    }

    /* --- IPv4 --- */
    ip = out + l2;
    memset(ip, 0, IPS_RESET_L3_LEN);
    ip[0] = 0x45;                       /* version 4, IHL 5 */
    ip[1] = 0x00;                       /* DSCP/ECN */
    put16(ip + 2, (uint16_t)(IPS_RESET_L3_LEN + IPS_RESET_L4_LEN));
    put16(ip + 4, 0);                   /* id: no fragments */
    put16(ip + 6, 0x4000);              /* DF */
    ip[8] = (p->ttl != 0) ? p->ttl : IPV4_DEFAULT_TTL;
    ip[9] = 6;                          /* TCP */
    put16(ip + 10, 0);                  /* checksum for now */
    put32(ip + 12, p->src_ip);
    put32(ip + 16, p->dst_ip);
    put16(ip + 10, ips_reset_checksum(ip, IPS_RESET_L3_LEN));

    /* --- TCP --- */
    tcp = ip + IPS_RESET_L3_LEN;
    memset(tcp, 0, IPS_RESET_L4_LEN);
    put16(tcp + 0, p->src_port);
    put16(tcp + 2, p->dst_port);
    put32(tcp + 4, p->seq);
    put32(tcp + 8, p->ack_valid ? p->ack : 0);
    tcp[12] = 0x50;                     /* data offset 5, reserved 0 */
    flags = TCP_FLAG_RST | (p->ack_valid ? TCP_FLAG_ACK : 0);
    tcp[13] = flags;
    put16(tcp + 14, 0);                 /* window */
    put16(tcp + 16, 0);                 /* checksum for now */
    put16(tcp + 18, 0);                 /* urgent pointer */
    tcp_len_field = tcp + 16;

    /* --- TCP checksum over the pseudo header --- */
    memcpy(pseudo + 0, ip + 12, 4);     /* source */
    memcpy(pseudo + 4, ip + 16, 4);     /* destination */
    pseudo[8] = 0;
    pseudo[9] = 6;
    put16(pseudo + 10, IPS_RESET_L4_LEN);

    {
        uint32_t sum = 0;
        size_t i;

        for (i = 0; i < sizeof(pseudo); i += 2) {
            sum += ((uint32_t)pseudo[i] << 8) | pseudo[i + 1];
        }
        for (i = 0; i < IPS_RESET_L4_LEN; i += 2) {
            sum += ((uint32_t)tcp[i] << 8) | tcp[i + 1];
        }
        while ((sum >> 16) != 0) {
            sum = (sum & 0xFFFFu) + (sum >> 16);
        }
        csum = (uint16_t)~sum;
        if (csum == 0) {
            csum = 0xFFFF;              /* 0 means "no checksum" for TCP */
        }
    }
    put16(tcp_len_field, csum);

    return total;
}
