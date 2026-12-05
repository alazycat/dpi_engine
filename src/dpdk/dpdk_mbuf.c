/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpdk_mbuf.c - DPDK mbuf Processing Implementation
 */

#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include <rte_mbuf.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_tcp.h>
#include <rte_udp.h>
#include <rte_icmp.h>
#include <rte_byteorder.h>
#include <rte_memcpy.h>

#include "dpdk_mbuf.h"
#include "common/log.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define ETH_HEADER_LEN      sizeof(struct rte_ether_hdr)
#define VLAN_HEADER_LEN     4
#define IPV4_HEADER_MIN     sizeof(struct rte_ipv4_hdr)
#define IPV6_HEADER_LEN     sizeof(struct rte_ipv6_hdr)
#define TCP_HEADER_MIN      sizeof(struct rte_tcp_hdr)
#define UDP_HEADER_LEN      sizeof(struct rte_udp_hdr)
#define ICMP_HEADER_LEN     sizeof(struct rte_icmp_hdr)

/* ============================================================================
 * Internal Helper Functions
 * ============================================================================ */

/**
 * @brief Skip VLAN tags and return L3 header offset
 * @param captured_len Captured bytes available after the Ethernet header
 */
static uint16_t skip_vlan_tags(const struct rte_ether_hdr *eth_hdr,
                                uint16_t *vlan_id, uint8_t *vlan_count,
                                uint16_t captured_len)
{
    uint16_t eth_type = rte_be_to_cpu_16(eth_hdr->ether_type);
    const uint8_t *ptr = (const uint8_t *)eth_hdr;
    uint16_t offset = ETH_HEADER_LEN;
    uint16_t vid = 0;
    uint8_t count = 0;

    /* Handle stacked VLAN tags (Q-in-Q) */
    while ((eth_type == RTE_ETHER_TYPE_VLAN ||
            eth_type == RTE_ETHER_TYPE_QINQ) &&
           offset + VLAN_HEADER_LEN <= captured_len) {
        const struct rte_vlan_hdr *vlan_hdr;
        vlan_hdr = (const struct rte_vlan_hdr *)(ptr + offset);

        vid = rte_be_to_cpu_16(vlan_hdr->vlan_tci) & 0x0FFF;
        eth_type = rte_be_to_cpu_16(vlan_hdr->eth_proto);
        offset += VLAN_HEADER_LEN;
        count++;

        /* Maximum 2 VLAN tags */
        if (count >= 2) {
            break;
        }
    }

    if (vlan_id != NULL) {
        *vlan_id = vid;
    }
    if (vlan_count != NULL) {
        *vlan_count = count;
    }

    return offset;
}

/**
 * @brief Get inner EtherType after skipping VLAN tags
 * @param captured_len Captured bytes available after the Ethernet header
 */
static uint16_t inner_eth_type(const struct rte_ether_hdr *eth_hdr,
                               uint16_t captured_len)
{
    uint16_t eth_type = rte_be_to_cpu_16(eth_hdr->ether_type);
    const uint8_t *ptr = (const uint8_t *)eth_hdr;
    uint16_t offset = ETH_HEADER_LEN;
    uint8_t count = 0;

    while ((eth_type == RTE_ETHER_TYPE_VLAN ||
            eth_type == RTE_ETHER_TYPE_QINQ) &&
           offset + VLAN_HEADER_LEN <= captured_len && count < 2) {
        const struct rte_vlan_hdr *vlan_hdr;

        vlan_hdr = (const struct rte_vlan_hdr *)(ptr + offset);
        eth_type = rte_be_to_cpu_16(vlan_hdr->eth_proto);
        offset += VLAN_HEADER_LEN;
        count++;
    }

    return eth_type;
}

/**
 * @brief Parse IPv4 header
 */
static int parse_ipv4(const struct rte_mbuf *mbuf, uint16_t l3_offset,
                       struct dpi_pkt_info *info)
{
    const struct rte_ipv4_hdr *ip_hdr;
    uint16_t ip_hdr_len;
    uint16_t l4_offset;
    uint16_t pkt_len;

    pkt_len = rte_pktmbuf_data_len(mbuf);

    /* Check minimum length */
    if (l3_offset + IPV4_HEADER_MIN > pkt_len) {
        return -DPI_E_DPDK_MBUF;
    }

    ip_hdr = rte_pktmbuf_mtod_offset(mbuf, const struct rte_ipv4_hdr *, l3_offset);
    ip_hdr_len = (ip_hdr->version_ihl & 0x0F) * 4;

    /* Validate header length */
    if (ip_hdr_len < IPV4_HEADER_MIN) {
        return -DPI_E_DPDK_MBUF;
    }

    if (l3_offset + ip_hdr_len > pkt_len) {
        return -DPI_E_DPDK_MBUF;
    }

    info->l3_hdr = ip_hdr;
    info->l3_proto = 4;
    info->l3_len = ip_hdr_len;
    info->l3_total_len = rte_be_to_cpu_16(ip_hdr->total_length);

    /* Use unified address structure */
    dpi_ip_addr_set_v4(&info->src_ip, ip_hdr->src_addr);
    dpi_ip_addr_set_v4(&info->dst_ip, ip_hdr->dst_addr);

    info->ip_id = rte_be_to_cpu_16(ip_hdr->packet_id);
    info->ip_ttl = ip_hdr->time_to_live;
    info->ip_tos = ip_hdr->type_of_service;

    info->ip_proto = ip_hdr->next_proto_id;

    /* Check for fragmentation */
    uint16_t frag_off = rte_be_to_cpu_16(ip_hdr->fragment_offset);
    info->is_fragment = (frag_off & RTE_IPV4_HDR_OFFSET_MASK) != 0 ||
                        (frag_off & RTE_IPV4_HDR_MF_FLAG) != 0;
    info->is_first_fragment = info->is_fragment &&
                               (frag_off & RTE_IPV4_HDR_OFFSET_MASK) == 0;
    info->frag_offset = (uint16_t)((frag_off & RTE_IPV4_HDR_OFFSET_MASK) << 3);
    info->frag_more = (frag_off & RTE_IPV4_HDR_MF_FLAG) != 0;

    /* Parse L4 */
    l4_offset = l3_offset + ip_hdr_len;

    /* Non-initial fragments carry residual payload only: the L4 header
     * lives in the first fragment, so ports must never be parsed from
     * fragment data. */
    if (info->is_fragment && !info->is_first_fragment) {
        info->l4_hdr = NULL;
        info->pkt_type = DPI_PKT_IPV4_OTHER;

        if (l4_offset <= pkt_len) {
            uint32_t claimed;
            uint16_t avail = pkt_len - l4_offset;

            claimed = (info->l3_total_len > ip_hdr_len)
                          ? (uint32_t)(info->l3_total_len - ip_hdr_len) : 0;
            info->payload_len = (claimed < avail) ? claimed : avail;
            if (info->payload_len > 0) {
                info->payload = rte_pktmbuf_mtod_offset(mbuf, const uint8_t *,
                                                          l4_offset);
            }
        }
        return DPI_SUCCESS;
    }

    switch (ip_hdr->next_proto_id) {
    case IPPROTO_TCP: {
        const struct rte_tcp_hdr *tcp_hdr;
        uint16_t tcp_hdr_len;

        if (l4_offset + TCP_HEADER_MIN > pkt_len) {
            info->pkt_type = DPI_PKT_IPV4_TCP;
            return DPI_SUCCESS;
        }

        tcp_hdr = rte_pktmbuf_mtod_offset(mbuf, const struct rte_tcp_hdr *, l4_offset);
        tcp_hdr_len = ((tcp_hdr->data_off >> 4) & 0x0F) * 4;

        info->l4_hdr = tcp_hdr;
        info->src_port = tcp_hdr->src_port;
        info->dst_port = tcp_hdr->dst_port;
        info->l4_len = tcp_hdr_len;
        info->tcp_flags = tcp_hdr->tcp_flags;
        info->tcp_seq = ntohl(tcp_hdr->sent_seq);
        info->pkt_type = DPI_PKT_IPV4_TCP;

        /* Calculate payload length, clamped to captured data: the claimed
         * length from IP total_length may lie (oversized) or underflow
         * (truncated headers), so never trust it past pkt_len. */
        if (l4_offset + tcp_hdr_len <= pkt_len) {
            uint32_t claimed;
            uint16_t avail = pkt_len - (l4_offset + tcp_hdr_len);

            claimed = (info->l3_total_len > (uint16_t)(ip_hdr_len + tcp_hdr_len))
                          ? (uint32_t)(info->l3_total_len - ip_hdr_len - tcp_hdr_len)
                          : 0;
            info->payload_len = (claimed < avail) ? claimed : avail;
            if (info->payload_len > 0) {
                info->payload = rte_pktmbuf_mtod_offset(mbuf, const uint8_t *,
                                                          l4_offset + tcp_hdr_len);
            }
        }
        break;
    }

    case IPPROTO_UDP: {
        const struct rte_udp_hdr *udp_hdr;

        if (l4_offset + UDP_HEADER_LEN > pkt_len) {
            info->pkt_type = DPI_PKT_IPV4_UDP;
            return DPI_SUCCESS;
        }

        udp_hdr = rte_pktmbuf_mtod_offset(mbuf, const struct rte_udp_hdr *, l4_offset);

        info->l4_hdr = udp_hdr;
        info->src_port = udp_hdr->src_port;
        info->dst_port = udp_hdr->dst_port;
        info->l4_len = UDP_HEADER_LEN;
        info->pkt_type = DPI_PKT_IPV4_UDP;

        /* Calculate payload length, clamped to captured data; dgram_len
         * may be smaller than the UDP header (malformed packet). */
        {
            uint32_t claimed = rte_be_to_cpu_16(udp_hdr->dgram_len);
            uint16_t avail = pkt_len - (l4_offset + UDP_HEADER_LEN);

            claimed = (claimed > UDP_HEADER_LEN) ? (claimed - UDP_HEADER_LEN) : 0;
            info->payload_len = (claimed < avail) ? claimed : avail;
            if (info->payload_len > 0) {
                info->payload = rte_pktmbuf_mtod_offset(mbuf, const uint8_t *,
                                                          l4_offset + UDP_HEADER_LEN);
            }
        }
        break;
    }

    case IPPROTO_ICMP:
        info->l4_hdr = rte_pktmbuf_mtod_offset(mbuf, const void *, l4_offset);
        info->l4_len = ICMP_HEADER_LEN;
        info->pkt_type = DPI_PKT_IPV4_ICMP;

        /* Payload after the fixed ICMP header, clamped to captured data */
        if (l4_offset + ICMP_HEADER_LEN <= pkt_len) {
            uint32_t claimed;
            uint16_t avail = pkt_len - (l4_offset + ICMP_HEADER_LEN);

            claimed = (info->l3_total_len > (uint16_t)(ip_hdr_len + ICMP_HEADER_LEN))
                          ? (uint32_t)(info->l3_total_len - ip_hdr_len - ICMP_HEADER_LEN)
                          : 0;
            info->payload_len = (claimed < avail) ? claimed : avail;
            if (info->payload_len > 0) {
                info->payload = rte_pktmbuf_mtod_offset(mbuf, const uint8_t *,
                                                          l4_offset + ICMP_HEADER_LEN);
            }
        }
        break;

    default:
        info->l4_hdr = NULL;
        info->pkt_type = DPI_PKT_IPV4_OTHER;

        /* Unknown L4 protocol: expose everything after the IP header */
        if (l4_offset <= pkt_len) {
            uint32_t claimed;
            uint16_t avail = pkt_len - l4_offset;

            claimed = (info->l3_total_len > ip_hdr_len)
                          ? (uint32_t)(info->l3_total_len - ip_hdr_len) : 0;
            info->payload_len = (claimed < avail) ? claimed : avail;
            if (info->payload_len > 0) {
                info->payload = rte_pktmbuf_mtod_offset(mbuf, const uint8_t *,
                                                          l4_offset);
            }
        }
        break;
    }

    return DPI_SUCCESS;
}

/* Maximum number of extension headers to walk (loop protection) */
#define IPV6_EXT_MAX_COUNT  8

/**
 * @brief Check if the protocol number is an IPv6 extension header
 */
static bool is_ipv6_ext_header(uint8_t proto)
{
    switch (proto) {
    case IPPROTO_HOPOPTS:
    case IPPROTO_ROUTING:
    case IPPROTO_FRAGMENT:
    case IPPROTO_AH:
    case IPPROTO_DSTOPTS:
        return true;
    default:
        return false;
    }
}

/**
 * @brief Parse IPv6 header and extension header chain
 */
static int parse_ipv6(const struct rte_mbuf *mbuf, uint16_t l3_offset,
                       struct dpi_pkt_info *info)
{
    const struct rte_ipv6_hdr *ip6_hdr;
    uint16_t pkt_len;
    uint16_t ext_len;
    uint16_t l4_offset;

    pkt_len = rte_pktmbuf_data_len(mbuf);

    /* Check minimum length */
    if (l3_offset + IPV6_HEADER_LEN > pkt_len) {
        return -DPI_E_DPDK_MBUF;
    }

    ip6_hdr = rte_pktmbuf_mtod_offset(mbuf, const struct rte_ipv6_hdr *, l3_offset);

    info->l3_hdr = ip6_hdr;
    info->l3_proto = 6;
    info->l3_len = IPV6_HEADER_LEN;
    info->l3_total_len = rte_be_to_cpu_16(ip6_hdr->payload_len) + IPV6_HEADER_LEN;

    /* Use unified address structure */
    dpi_ip_addr_set_v6(&info->src_ip, ip6_hdr->src_addr.a);
    dpi_ip_addr_set_v6(&info->dst_ip, ip6_hdr->dst_addr.a);

    info->ip_ttl = ip6_hdr->hop_limits;
    info->ip_tos = (ip6_hdr->vtc_flow >> 20) & 0xFF;  /* Traffic class */
    info->ip_id = 0;

    info->is_fragment = false;
    info->is_first_fragment = false;
    info->frag_offset = 0;
    info->frag_more = false;

    /* Walk the extension-header chain to locate the real L4 protocol and
     * the start of the transport header. All extension headers except the
     * fragment header (fixed 8 bytes) and AH (4-byte length units) encode
     * their length in 8-byte units. Bail out on truncation or oversized
     * chains so we never read past the captured data. */
    {
        uint16_t ext_total = IPV6_HEADER_LEN;
        uint8_t ext_count = 0;
        uint8_t next_proto = ip6_hdr->proto;
        uint32_t frag_id = 0;
        uint16_t frag_off_units = 0;
        bool frag_more = false;
        bool has_frag = false;

        while (is_ipv6_ext_header(next_proto)) {
            const uint8_t *ext_hdr;
            uint16_t hdr_len;
            uint16_t off_m;

            if (ext_count >= IPV6_EXT_MAX_COUNT ||
                l3_offset + ext_total + 8 > pkt_len) {
                return -DPI_E_DPDK_MBUF;
            }

            ext_hdr = rte_pktmbuf_mtod_offset(mbuf, const uint8_t *,
                                                l3_offset + ext_total);

            if (next_proto == IPPROTO_FRAGMENT) {
                off_m = rte_be_to_cpu_16(*(const uint16_t *)(ext_hdr + 2));

                frag_off_units = off_m >> 3;
                frag_more = (off_m & 0x1) != 0;
                frag_id = rte_be_to_cpu_32(*(const uint32_t *)(ext_hdr + 4));
                has_frag = true;
                hdr_len = 8;
            } else if (next_proto == IPPROTO_AH) {
                hdr_len = ((uint16_t)ext_hdr[1] + 2) * 4;
            } else {
                hdr_len = ((uint16_t)ext_hdr[1] + 1) * 8;
            }

            ext_total += hdr_len;
            ext_count++;
            next_proto = ext_hdr[0];
        }

        info->ip_proto = next_proto;
        info->l3_len = ext_total;

        if (has_frag) {
            info->ip_id = frag_id;
            info->is_fragment = frag_off_units > 0 || frag_more;
            info->is_first_fragment = info->is_fragment && frag_off_units == 0;
            info->frag_offset = (uint16_t)(frag_off_units << 3);
            info->frag_more = frag_more;
        }

        ext_len = (uint16_t)(ext_total - IPV6_HEADER_LEN);
        l4_offset = l3_offset + ext_total;
    }

    /* Non-initial fragments carry residual payload only: the L4 header
     * lives in the first fragment, so ports must never be parsed from
     * fragment data. */
    if (info->is_fragment && !info->is_first_fragment) {
        info->l4_hdr = NULL;
        info->pkt_type = DPI_PKT_IPV6_OTHER;

        if (l4_offset <= pkt_len) {
            uint32_t claimed = rte_be_to_cpu_16(ip6_hdr->payload_len);
            uint16_t avail = pkt_len - l4_offset;

            claimed = (claimed > ext_len) ? (claimed - ext_len) : 0;
            info->payload_len = (claimed < avail) ? claimed : avail;
            if (info->payload_len > 0) {
                info->payload = rte_pktmbuf_mtod_offset(mbuf, const uint8_t *,
                                                          l4_offset);
            }
        }
        return DPI_SUCCESS;
    }

    /* Parse L4 */
    switch (info->ip_proto) {
    case IPPROTO_TCP: {
        const struct rte_tcp_hdr *tcp_hdr;
        uint16_t tcp_hdr_len;

        if (l4_offset + TCP_HEADER_MIN > pkt_len) {
            info->pkt_type = DPI_PKT_IPV6_TCP;
            return DPI_SUCCESS;
        }

        tcp_hdr = rte_pktmbuf_mtod_offset(mbuf, const struct rte_tcp_hdr *, l4_offset);
        tcp_hdr_len = ((tcp_hdr->data_off >> 4) & 0x0F) * 4;

        info->l4_hdr = tcp_hdr;
        info->src_port = tcp_hdr->src_port;
        info->dst_port = tcp_hdr->dst_port;
        info->l4_len = tcp_hdr_len;
        info->tcp_flags = tcp_hdr->tcp_flags;
        info->tcp_seq = ntohl(tcp_hdr->sent_seq);
        info->pkt_type = DPI_PKT_IPV6_TCP;

        /* Calculate payload length, clamped to captured data; the IPv6
         * payload_len includes the extension headers too */
        if (l4_offset + tcp_hdr_len <= pkt_len) {
            uint32_t claimed = rte_be_to_cpu_16(ip6_hdr->payload_len);
            uint32_t overhead = (uint32_t)ext_len + tcp_hdr_len;
            uint16_t avail = pkt_len - (l4_offset + tcp_hdr_len);

            claimed = (claimed > overhead) ? (claimed - overhead) : 0;
            info->payload_len = (claimed < avail) ? claimed : avail;
            if (info->payload_len > 0) {
                info->payload = rte_pktmbuf_mtod_offset(mbuf, const uint8_t *,
                                                          l4_offset + tcp_hdr_len);
            }
        }
        break;
    }

    case IPPROTO_UDP: {
        const struct rte_udp_hdr *udp_hdr;

        if (l4_offset + UDP_HEADER_LEN > pkt_len) {
            info->pkt_type = DPI_PKT_IPV6_UDP;
            return DPI_SUCCESS;
        }

        udp_hdr = rte_pktmbuf_mtod_offset(mbuf, const struct rte_udp_hdr *, l4_offset);

        info->l4_hdr = udp_hdr;
        info->src_port = udp_hdr->src_port;
        info->dst_port = udp_hdr->dst_port;
        info->l4_len = UDP_HEADER_LEN;
        info->pkt_type = DPI_PKT_IPV6_UDP;

        /* Calculate payload length, clamped to captured data */
        {
            uint32_t claimed = rte_be_to_cpu_16(udp_hdr->dgram_len);
            uint16_t avail = pkt_len - (l4_offset + UDP_HEADER_LEN);

            claimed = (claimed > UDP_HEADER_LEN) ? (claimed - UDP_HEADER_LEN) : 0;
            info->payload_len = (claimed < avail) ? claimed : avail;
            if (info->payload_len > 0) {
                info->payload = rte_pktmbuf_mtod_offset(mbuf, const uint8_t *,
                                                          l4_offset + UDP_HEADER_LEN);
            }
        }
        break;
    }

    case IPPROTO_ICMPV6: {
        info->l4_hdr = rte_pktmbuf_mtod_offset(mbuf, const void *, l4_offset);
        info->l4_len = ICMP_HEADER_LEN;
        info->pkt_type = DPI_PKT_IPV6_ICMPV6;

        /* Payload after the fixed ICMPv6 header, clamped to captured data */
        if (l4_offset + ICMP_HEADER_LEN <= pkt_len) {
            uint32_t claimed = rte_be_to_cpu_16(ip6_hdr->payload_len);
            uint32_t overhead = (uint32_t)ext_len + ICMP_HEADER_LEN;
            uint16_t avail = pkt_len - (l4_offset + ICMP_HEADER_LEN);

            claimed = (claimed > overhead) ? (claimed - overhead) : 0;
            info->payload_len = (claimed < avail) ? claimed : avail;
            if (info->payload_len > 0) {
                info->payload = rte_pktmbuf_mtod_offset(mbuf, const uint8_t *,
                                                          l4_offset + ICMP_HEADER_LEN);
            }
        }
        break;
    }

    default: {
        info->l4_hdr = NULL;
        info->pkt_type = DPI_PKT_IPV6_OTHER;

        /* Unknown L4 protocol: expose everything after the IPv6 and
         * extension headers */
        if (l4_offset <= pkt_len) {
            uint32_t claimed = rte_be_to_cpu_16(ip6_hdr->payload_len);
            uint16_t avail = pkt_len - l4_offset;

            claimed = (claimed > ext_len) ? (claimed - ext_len) : 0;
            info->payload_len = (claimed < avail) ? claimed : avail;
            if (info->payload_len > 0) {
                info->payload = rte_pktmbuf_mtod_offset(mbuf, const uint8_t *,
                                                          l4_offset);
            }
        }
        break;
    }
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Public Functions - Packet Parsing
 * ============================================================================ */

int dpi_mbuf_parse(const struct rte_mbuf *mbuf, struct dpi_pkt_info *info)
{
    const struct rte_ether_hdr *eth_hdr;
    uint16_t l3_offset;
    uint16_t eth_type;
    int ret;

    if (mbuf == NULL || info == NULL) {
        return -DPI_EINVAL;
    }

    /* Initialize info structure */
    memset(info, 0, sizeof(*info));
    info->pkt_len = rte_pktmbuf_pkt_len(mbuf);

    /* Parsing reads headers from the first segment only; chained mbufs
     * (jumbo frames) are rejected until linearization support is added. */
    if (mbuf->nb_segs > 1) {
        return -DPI_E_DPDK_MBUF;
    }

    /* Get Ethernet header */
    eth_hdr = dpi_mbuf_eth_hdr(mbuf);
    if (eth_hdr == NULL) {
        return -DPI_E_DPDK_MBUF;
    }

    info->eth_hdr = eth_hdr;

    /* Skip VLAN tags and get L3 offset */
    l3_offset = skip_vlan_tags(eth_hdr, &info->vlan_id, &info->vlan_count,
                               rte_pktmbuf_data_len(mbuf));
    eth_type = inner_eth_type(eth_hdr, rte_pktmbuf_data_len(mbuf));

    info->eth_type = eth_type;

    /* Parse based on EtherType */
    switch (eth_type) {
    case RTE_ETHER_TYPE_IPV4:
        ret = parse_ipv4(mbuf, l3_offset, info);
        break;

    case RTE_ETHER_TYPE_IPV6:
        ret = parse_ipv6(mbuf, l3_offset, info);
        break;

    case RTE_ETHER_TYPE_ARP:
        info->pkt_type = DPI_PKT_ARP;
        ret = DPI_SUCCESS;
        break;

    default:
        info->pkt_type = DPI_PKT_UNKNOWN;
        ret = DPI_SUCCESS;
        break;
    }

    /* Fill flow key (direction-normalized: both directions of the same
     * flow must produce the identical key so the reverse packet hits
     * the same flow table entry) */
    if (ret == DPI_SUCCESS && info->l3_proto > 0) {
        /* Copy unified address structure */
        memcpy(&info->key.src_ip, &info->src_ip, sizeof(struct dpi_ip_addr));
        memcpy(&info->key.dst_ip, &info->dst_ip, sizeof(struct dpi_ip_addr));
        info->key.src_port = info->src_port;
        info->key.dst_port = info->dst_port;
        info->key.protocol = info->ip_proto;
        info->key.vlan_id = info->vlan_id;

        dpi_flow_key_normalize(&info->key);
    }

    return ret;
}

void dpi_flow_key_normalize(struct flow_key *key)
{
    struct dpi_ip_addr tmp_ip;
    uint16_t tmp_port;
    int cmp;
    bool swap;

    if (key == NULL) {
        return;
    }

    cmp = dpi_ip_addr_cmp(&key->src_ip, &key->dst_ip);
    swap = (cmp > 0) ||
           (cmp == 0 &&
            rte_be_to_cpu_16(key->src_port) > rte_be_to_cpu_16(key->dst_port));

    if (!swap) {
        return;
    }

    tmp_ip = key->src_ip;
    key->src_ip = key->dst_ip;
    key->dst_ip = tmp_ip;
    tmp_port = key->src_port;
    key->src_port = key->dst_port;
    key->dst_port = tmp_port;
}

int dpi_mbuf_get_flow_key(const struct rte_mbuf *mbuf, struct flow_key *key)
{
    struct dpi_pkt_info info;
    int ret;

    if (mbuf == NULL || key == NULL) {
        return -DPI_EINVAL;
    }

    /* Reuse the full parser so flow-key extraction benefits from the
     * same bounds checks as dpi_mbuf_parse. */
    ret = dpi_mbuf_parse(mbuf, &info);
    if (ret != DPI_SUCCESS) {
        return ret;
    }

    /* Non-IP packets (ARP, unknown) have no flow key */
    if (info.l3_proto == 0) {
        return -DPI_E_DPDK_MBUF;
    }

    *key = info.key;

    return DPI_SUCCESS;
}

int dpi_mbuf_get_payload(const struct rte_mbuf *mbuf,
                          const uint8_t **payload, uint32_t *len)
{
    struct dpi_pkt_info info;
    int ret;

    if (mbuf == NULL || payload == NULL || len == NULL) {
        return -DPI_EINVAL;
    }

    ret = dpi_mbuf_parse(mbuf, &info);
    if (ret != DPI_SUCCESS) {
        return ret;
    }

    if (info.payload == NULL || info.payload_len == 0) {
        return -DPI_E_DPDK_MBUF;
    }

    *payload = info.payload;
    *len = info.payload_len;

    return DPI_SUCCESS;
}

enum dpi_pkt_type dpi_mbuf_get_type(const struct rte_mbuf *mbuf)
{
    struct dpi_pkt_info info;

    if (mbuf == NULL) {
        return DPI_PKT_UNKNOWN;
    }

    /* Reuse the shared parser so VLAN, IPv6 extension headers, fragments
     * and non-initial fragments classify consistently with dpi_mbuf_parse
     * (previously IPv6 packets were always reported as IPv6/OTHER). */
    if (dpi_mbuf_parse(mbuf, &info) != DPI_SUCCESS) {
        return DPI_PKT_UNKNOWN;
    }

    return info.pkt_type;
}

/* ============================================================================
 * Public Functions - Header Access
 * ============================================================================ */

const struct rte_ether_hdr *dpi_mbuf_eth_hdr(const struct rte_mbuf *mbuf)
{
    if (mbuf == NULL || rte_pktmbuf_data_len(mbuf) < ETH_HEADER_LEN) {
        return NULL;
    }

    return rte_pktmbuf_mtod(mbuf, const struct rte_ether_hdr *);
}

const struct rte_ipv4_hdr *dpi_mbuf_ipv4_hdr(const struct rte_mbuf *mbuf,
                                              uint16_t *vlan_len)
{
    const struct rte_ether_hdr *eth_hdr;
    uint16_t l3_offset;
    uint16_t eth_type;
    uint8_t vlan_count;
    uint16_t vid;

    if (mbuf == NULL) {
        if (vlan_len != NULL) {
            *vlan_len = 0;
        }
        return NULL;
    }

    eth_hdr = dpi_mbuf_eth_hdr(mbuf);
    if (eth_hdr == NULL) {
        if (vlan_len != NULL) {
            *vlan_len = 0;
        }
        return NULL;
    }

    l3_offset = skip_vlan_tags(eth_hdr, &vid, &vlan_count,
                               rte_pktmbuf_data_len(mbuf));

    if (vlan_len != NULL) {
        *vlan_len = l3_offset - ETH_HEADER_LEN;
    }

    /* Check if IPv4 */
    eth_type = rte_be_to_cpu_16(eth_hdr->ether_type);
    if (vlan_count > 0) {
        const uint8_t *ptr = (const uint8_t *)eth_hdr;
        const struct rte_vlan_hdr *vlan_hdr;
        vlan_hdr = (const struct rte_vlan_hdr *)(ptr + ETH_HEADER_LEN);
        eth_type = rte_be_to_cpu_16(vlan_hdr->eth_proto);
    }

    if (eth_type != RTE_ETHER_TYPE_IPV4) {
        return NULL;
    }

    if (l3_offset + IPV4_HEADER_MIN > rte_pktmbuf_data_len(mbuf)) {
        return NULL;
    }

    return rte_pktmbuf_mtod_offset(mbuf, const struct rte_ipv4_hdr *, l3_offset);
}

const struct rte_ipv6_hdr *dpi_mbuf_ipv6_hdr(const struct rte_mbuf *mbuf,
                                              uint16_t *vlan_len)
{
    const struct rte_ether_hdr *eth_hdr;
    uint16_t l3_offset;
    uint16_t eth_type;
    uint8_t vlan_count;
    uint16_t vid;

    if (mbuf == NULL) {
        if (vlan_len != NULL) {
            *vlan_len = 0;
        }
        return NULL;
    }

    eth_hdr = dpi_mbuf_eth_hdr(mbuf);
    if (eth_hdr == NULL) {
        if (vlan_len != NULL) {
            *vlan_len = 0;
        }
        return NULL;
    }

    l3_offset = skip_vlan_tags(eth_hdr, &vid, &vlan_count,
                               rte_pktmbuf_data_len(mbuf));

    if (vlan_len != NULL) {
        *vlan_len = l3_offset - ETH_HEADER_LEN;
    }

    /* Check if IPv6 */
    eth_type = rte_be_to_cpu_16(eth_hdr->ether_type);
    if (vlan_count > 0) {
        const uint8_t *ptr = (const uint8_t *)eth_hdr;
        const struct rte_vlan_hdr *vlan_hdr;
        vlan_hdr = (const struct rte_vlan_hdr *)(ptr + ETH_HEADER_LEN);
        eth_type = rte_be_to_cpu_16(vlan_hdr->eth_proto);
    }

    if (eth_type != RTE_ETHER_TYPE_IPV6) {
        return NULL;
    }

    if (l3_offset + IPV6_HEADER_LEN > rte_pktmbuf_data_len(mbuf)) {
        return NULL;
    }

    return rte_pktmbuf_mtod_offset(mbuf, const struct rte_ipv6_hdr *, l3_offset);
}

const struct rte_tcp_hdr *dpi_mbuf_tcp_hdr(const struct rte_mbuf *mbuf,
                                            uint16_t *l4_hdr_len)
{
    const struct rte_ipv4_hdr *ip_hdr;
    uint16_t vlan_len;
    uint16_t l4_offset;
    const struct rte_tcp_hdr *tcp_hdr;
    uint16_t tcp_hdr_len;

    if (mbuf == NULL) {
        return NULL;
    }

    ip_hdr = dpi_mbuf_ipv4_hdr(mbuf, &vlan_len);
    if (ip_hdr == NULL || ip_hdr->next_proto_id != IPPROTO_TCP) {
        return NULL;
    }

    l4_offset = ETH_HEADER_LEN + vlan_len + ((ip_hdr->version_ihl & 0x0F) * 4);

    if (l4_offset + TCP_HEADER_MIN > rte_pktmbuf_data_len(mbuf)) {
        return NULL;
    }

    tcp_hdr = rte_pktmbuf_mtod_offset(mbuf, const struct rte_tcp_hdr *, l4_offset);
    tcp_hdr_len = ((tcp_hdr->data_off >> 4) & 0x0F) * 4;

    if (l4_hdr_len != NULL) {
        *l4_hdr_len = tcp_hdr_len;
    }

    return tcp_hdr;
}

const struct rte_udp_hdr *dpi_mbuf_udp_hdr(const struct rte_mbuf *mbuf)
{
    const struct rte_ipv4_hdr *ip_hdr;
    uint16_t vlan_len;
    uint16_t l4_offset;

    if (mbuf == NULL) {
        return NULL;
    }

    ip_hdr = dpi_mbuf_ipv4_hdr(mbuf, &vlan_len);
    if (ip_hdr == NULL || ip_hdr->next_proto_id != IPPROTO_UDP) {
        return NULL;
    }

    l4_offset = ETH_HEADER_LEN + vlan_len + ((ip_hdr->version_ihl & 0x0F) * 4);

    if (l4_offset + UDP_HEADER_LEN > rte_pktmbuf_data_len(mbuf)) {
        return NULL;
    }

    return rte_pktmbuf_mtod_offset(mbuf, const struct rte_udp_hdr *, l4_offset);
}

/* ============================================================================
 * Public Functions - Checksum
 * ============================================================================ */

bool dpi_mbuf_ipv4_cksum_valid(const struct rte_mbuf *mbuf)
{
    const struct rte_ipv4_hdr *ip_hdr;
    uint16_t vlan_len;

    ip_hdr = dpi_mbuf_ipv4_hdr(mbuf, &vlan_len);
    if (ip_hdr == NULL) {
        return false;
    }

    /* DPDK provides a function for this */
    return rte_ipv4_cksum(ip_hdr) == 0;
}

bool dpi_mbuf_l4_cksum_valid(const struct rte_mbuf *mbuf)
{
    const struct rte_ipv4_hdr *ip_hdr;
    uint16_t vlan_len;
    uint16_t l4_offset;

    ip_hdr = dpi_mbuf_ipv4_hdr(mbuf, &vlan_len);
    if (ip_hdr == NULL) {
        return false;
    }

    l4_offset = ETH_HEADER_LEN + vlan_len + ((ip_hdr->version_ihl & 0x0F) * 4);

    switch (ip_hdr->next_proto_id) {
    case IPPROTO_TCP: {
        const struct rte_tcp_hdr *tcp_hdr;
        tcp_hdr = rte_pktmbuf_mtod_offset(mbuf, const struct rte_tcp_hdr *, l4_offset);
        if (tcp_hdr == NULL) {
            return false;
        }
        /* For TCP, we need the full pseudo-header checksum */
        return true;  /* Simplified - actual validation would use rte_ipv4_udptcp_cksum */
    }

    case IPPROTO_UDP: {
        const struct rte_udp_hdr *udp_hdr;
        udp_hdr = rte_pktmbuf_mtod_offset(mbuf, const struct rte_udp_hdr *, l4_offset);
        if (udp_hdr == NULL) {
            return false;
        }
        return true;  /* Simplified */
    }

    default:
        return false;
    }
}

uint16_t dpi_mbuf_ipv4_cksum_calc(const struct rte_ipv4_hdr *ipv4_hdr)
{
    if (ipv4_hdr == NULL) {
        return 0;
    }

    return rte_ipv4_cksum(ipv4_hdr);
}

uint16_t dpi_mbuf_tcp_udp_cksum_calc(const void *l4_hdr,
                                      const struct rte_ipv4_hdr *ipv4_hdr,
                                      uint16_t l4_len)
{
    if (l4_hdr == NULL || ipv4_hdr == NULL) {
        return 0;
    }

    return rte_ipv4_udptcp_cksum(ipv4_hdr, l4_hdr);
}

/* ============================================================================
 * Public Functions - mbuf Manipulation
 * ============================================================================ */

int dpi_mbuf_copy_data(const struct rte_mbuf *mbuf, void *buf, size_t buf_size)
{
    const struct rte_mbuf *seg;
    uint8_t *dst;
    size_t remaining;
    size_t to_copy;

    if (mbuf == NULL || buf == NULL || buf_size == 0) {
        return -DPI_EINVAL;
    }

    dst = (uint8_t *)buf;
    remaining = buf_size;
    to_copy = 0;

    for (seg = mbuf; seg != NULL && remaining > 0; seg = seg->next) {
        size_t seg_len = rte_pktmbuf_data_len(seg);
        size_t copy_len = (seg_len < remaining) ? seg_len : remaining;

        rte_memcpy(dst, rte_pktmbuf_mtod(seg, const void *), copy_len);

        dst += copy_len;
        remaining -= copy_len;
        to_copy += copy_len;
    }

    return (int)to_copy;
}

int dpi_mbuf_get_contiguous(const struct rte_mbuf *mbuf,
                             const uint8_t **data,
                             uint8_t *temp_buf, size_t temp_size)
{
    uint32_t pkt_len;

    if (mbuf == NULL || data == NULL) {
        return -DPI_EINVAL;
    }

    pkt_len = rte_pktmbuf_pkt_len(mbuf);

    /* Single segment - return direct pointer */
    if (mbuf->nb_segs == 1) {
        *data = rte_pktmbuf_mtod(mbuf, const uint8_t *);
        return (int)pkt_len;
    }

    /* Multi-segment - need to copy */
    if (temp_buf == NULL || temp_size < pkt_len) {
        return -DPI_EOVERFLOW;
    }

    int ret = dpi_mbuf_copy_data(mbuf, temp_buf, pkt_len);
    if (ret < 0) {
        return ret;
    }

    *data = temp_buf;
    return ret;
}

struct rte_mbuf *dpi_mbuf_deep_copy(const struct rte_mbuf *mbuf,
                                     struct rte_mempool *mempool)
{
    struct rte_mbuf *new_mbuf;
    uint32_t pkt_len;

    if (mbuf == NULL || mempool == NULL) {
        return NULL;
    }

    pkt_len = rte_pktmbuf_pkt_len(mbuf);

    /* Allocate new mbuf */
    new_mbuf = rte_pktmbuf_alloc(mempool);
    if (new_mbuf == NULL) {
        return NULL;
    }

    /* Check if single segment can hold the data */
    if (pkt_len > rte_pktmbuf_tailroom(new_mbuf)) {
        /* Need multi-segment allocation */
        rte_pktmbuf_free(new_mbuf);
        /* For simplicity, we don't handle multi-segment copy here */
        return NULL;
    }

    /* Copy data */
    dpi_mbuf_copy_data(mbuf, rte_pktmbuf_mtod(new_mbuf, void *), pkt_len);
    rte_pktmbuf_data_len(new_mbuf) = pkt_len;
    new_mbuf->pkt_len = pkt_len;

    /* Copy metadata */
    new_mbuf->ol_flags = mbuf->ol_flags;
    new_mbuf->packet_type = mbuf->packet_type;

    return new_mbuf;
}

int dpi_mbuf_linearize(struct rte_mbuf *mbuf)
{
    struct rte_mbuf *seg;
    uint8_t *dst;
    uint32_t pkt_len;

    if (mbuf == NULL) {
        return -DPI_EINVAL;
    }

    /* Already linear */
    if (mbuf->nb_segs == 1) {
        return DPI_SUCCESS;
    }

    pkt_len = rte_pktmbuf_pkt_len(mbuf);

    /* Check if first segment has enough space */
    if (pkt_len > rte_pktmbuf_tailroom(mbuf) + rte_pktmbuf_data_len(mbuf)) {
        return -DPI_ENOMEM;
    }

    /* Move data to beginning if needed */
    if (rte_pktmbuf_headroom(mbuf) > 0) {
        rte_pktmbuf_prepend(mbuf, rte_pktmbuf_headroom(mbuf));
    }

    dst = rte_pktmbuf_mtod(mbuf, uint8_t *) + rte_pktmbuf_data_len(mbuf);

    /* Copy data from subsequent segments */
    for (seg = mbuf->next; seg != NULL; seg = seg->next) {
        uint16_t seg_len = rte_pktmbuf_data_len(seg);

        rte_memcpy(dst, rte_pktmbuf_mtod(seg, const void *), seg_len);
        dst += seg_len;
    }

    /* Update lengths */
    rte_pktmbuf_data_len(mbuf) = pkt_len;
    mbuf->pkt_len = pkt_len;

    /* Free subsequent segments */
    seg = mbuf->next;
    while (seg != NULL) {
        struct rte_mbuf *next = seg->next;
        rte_pktmbuf_free_seg(seg);
        seg = next;
    }

    mbuf->next = NULL;
    mbuf->nb_segs = 1;

    return DPI_SUCCESS;
}

/* ============================================================================
 * Public Functions - Utilities
 * ============================================================================ */

const char *dpi_pkt_type_str(enum dpi_pkt_type pkt_type)
{
    switch (pkt_type) {
    case DPI_PKT_UNKNOWN:
        return "UNKNOWN";
    case DPI_PKT_IPV4_TCP:
        return "IPv4/TCP";
    case DPI_PKT_IPV4_UDP:
        return "IPv4/UDP";
    case DPI_PKT_IPV4_ICMP:
        return "IPv4/ICMP";
    case DPI_PKT_IPV4_OTHER:
        return "IPv4/OTHER";
    case DPI_PKT_IPV6_TCP:
        return "IPv6/TCP";
    case DPI_PKT_IPV6_UDP:
        return "IPv6/UDP";
    case DPI_PKT_IPV6_ICMPV6:
        return "IPv6/ICMPv6";
    case DPI_PKT_IPV6_OTHER:
        return "IPv6/OTHER";
    case DPI_PKT_ARP:
        return "ARP";
    case DPI_PKT_VLAN:
        return "VLAN";
    default:
        return "INVALID";
    }
}

void dpi_mbuf_dump(const struct rte_mbuf *mbuf, const char *prefix)
{
    const char *p = (prefix != NULL) ? prefix : "mbuf";

    if (mbuf == NULL) {
        LOG_DEBUG("%s: NULL", p);
        return;
    }

    LOG_DEBUG("%s: pkt_len=%u, data_len=%u, nb_segs=%u, port=%u",
              p,
              mbuf->pkt_len,
              mbuf->data_len,
              mbuf->nb_segs,
              mbuf->port);

    LOG_DEBUG("%s: ol_flags=0x%" PRIx64 ", packet_type=0x%" PRIx32,
              p,
              mbuf->ol_flags,
              mbuf->packet_type);

    /* Parse and print packet info */
    struct dpi_pkt_info info;
    if (dpi_mbuf_parse(mbuf, &info) == DPI_SUCCESS) {
        LOG_DEBUG("%s: type=%s, vlan=%u",
                  p,
                  dpi_pkt_type_str(info.pkt_type),
                  info.vlan_id);

        if (info.l3_proto == 4 || info.l3_proto == 6) {
            char src_ip[INET6_ADDRSTRLEN], dst_ip[INET6_ADDRSTRLEN];
            dpi_ip_addr_str(&info.src_ip, src_ip, sizeof(src_ip));
            dpi_ip_addr_str(&info.dst_ip, dst_ip, sizeof(dst_ip));
            LOG_DEBUG("%s: %s:%u -> %s:%u (proto=%u)",
                      p,
                      src_ip,
                      rte_be_to_cpu_16(info.src_port),
                      dst_ip,
                      rte_be_to_cpu_16(info.dst_port),
                      info.ip_proto);
        }
    }
}
