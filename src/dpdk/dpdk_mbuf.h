/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpdk_mbuf.h - DPDK mbuf Processing Interface
 */

#ifndef DPDK_MBUF_H
#define DPDK_MBUF_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include <rte_mbuf.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_tcp.h>
#include <rte_udp.h>

#include "dpi_ip_types.h"
#include "dpi_flow_types.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Packet Parsing Result
 * ============================================================================ */

/**
 * @brief L2/L3/L4 protocol type enumeration
 */
enum dpi_pkt_type {
    DPI_PKT_UNKNOWN = 0,
    DPI_PKT_IPV4_TCP,
    DPI_PKT_IPV4_UDP,
    DPI_PKT_IPV4_ICMP,
    DPI_PKT_IPV4_OTHER,
    DPI_PKT_IPV6_TCP,
    DPI_PKT_IPV6_UDP,
    DPI_PKT_IPV6_ICMPV6,
    DPI_PKT_IPV6_OTHER,
    DPI_PKT_ARP,
    DPI_PKT_VLAN,
    DPI_PKT_MAX,
};

/**
 * @brief Parsed packet information
 */
struct dpi_pkt_info {
    /* L2 info */
    const struct rte_ether_hdr *eth_hdr;   /**< Ethernet header */
    uint16_t eth_type;                      /**< Ethernet type (host order) */
    uint16_t vlan_id;                       /**< VLAN ID (0 if none) */
    uint8_t  vlan_count;                    /**< Number of VLAN tags */

    /* L3 info */
    const void *l3_hdr;                     /**< L3 header pointer */
    uint8_t  l3_proto;                      /**< L3 protocol (IPv4=4, IPv6=6) */
    uint8_t  ip_proto;                      /**< IP protocol (TCP=6, UDP=17) */
    uint16_t l3_len;                        /**< L3 header length */
    uint16_t l3_total_len;                  /**< L3 total length */

    /* Unified IP addresses (supports IPv4 and IPv6) */
    struct dpi_ip_addr src_ip;              /**< Source IP address */
    struct dpi_ip_addr dst_ip;              /**< Destination IP address */

    /* IP specific fields */
    uint32_t ip_id;                         /**< IP identification (IPv4 packet_id / IPv6 fragment ID) */
    uint8_t  ip_ttl;                        /**< TTL/HopLimit */
    uint8_t  ip_tos;                        /**< TOS/DSCP (IPv4) / Traffic class (IPv6) */

    /* L4 info */
    const void *l4_hdr;                     /**< L4 header pointer */
    uint16_t src_port;                      /**< Source port (network order) */
    uint16_t dst_port;                      /**< Destination port (network order) */
    uint16_t l4_len;                        /**< L4 header length */
    uint8_t  tcp_flags;                     /**< TCP flags (if TCP) */
    uint32_t tcp_seq;                       /**< TCP sequence (host order, 0 if not TCP) */

    /* Payload info */
    const uint8_t *payload;                 /**< Application layer payload */
    uint32_t payload_len;                   /**< Payload length */

    /* Flow key */
    struct flow_key key;                    /**< 5-tuple flow key */

    /* Packet metadata */
    enum dpi_pkt_type pkt_type;             /**< Packet type classification */
    uint32_t pkt_len;                       /**< Total packet length */
    bool is_fragment;                       /**< IP fragment flag */
    bool is_first_fragment;                 /**< First fragment flag */
    uint16_t frag_offset;                   /**< Fragment payload offset in bytes (0 if not fragment) */
    bool frag_more;                         /**< More-fragments flag (M) */
};

typedef struct dpi_pkt_info dpi_pkt_info_t;

/* ============================================================================
 * Packet Parsing Functions
 * ============================================================================ */

/**
 * @brief Parse mbuf and extract packet information
 * @param mbuf Input mbuf
 * @param info Output packet info structure
 * @return DPI_SUCCESS on success, negative error code on failure
 *
 * This function parses the mbuf and extracts all relevant L2/L3/L4
 * information. It handles VLAN tags, IPv4/IPv6, TCP/UDP/ICMP.
 */
int dpi_mbuf_parse(const struct rte_mbuf *mbuf, struct dpi_pkt_info *info);

/**
 * @brief Extract flow key from mbuf
 * @param mbuf Input mbuf
 * @param key Output flow key
 * @return DPI_SUCCESS on success, negative error code on failure
 *
 * Fast path function optimized for flow table lookup.
 */
int dpi_mbuf_get_flow_key(const struct rte_mbuf *mbuf, struct flow_key *key);

/**
 * @brief Normalize a flow key to a canonical direction
 *
 * The same bidirectional flow must always produce the identical key
 * regardless of which side sent the packet. src/dst (addresses and
 * ports) are swapped so that key.src < key.dst in canonical order
 * (address compare first, ports as tie-break on equal addresses).
 * protocol/vlan are direction-neutral and left untouched.
 *
 * @param key Flow key to normalize in place
 */
void dpi_flow_key_normalize(struct flow_key *key);

/**
 * @brief Get L4 payload from mbuf
 * @param mbuf Input mbuf
 * @param payload Output payload pointer
 * @param len Output payload length
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int dpi_mbuf_get_payload(const struct rte_mbuf *mbuf,
                         const uint8_t **payload, uint32_t *len);

/**
 * @brief Get packet type from mbuf (fast path)
 * @param mbuf Input mbuf
 * @return Packet type enumeration
 */
enum dpi_pkt_type dpi_mbuf_get_type(const struct rte_mbuf *mbuf);

/* ============================================================================
 * Header Access Functions
 * ============================================================================ */

/**
 * @brief Get Ethernet header from mbuf
 * @param mbuf Input mbuf
 * @return Ethernet header pointer or NULL if mbuf is too short
 */
const struct rte_ether_hdr *dpi_mbuf_eth_hdr(const struct rte_mbuf *mbuf);

/**
 * @brief Get IPv4 header from mbuf
 * @param mbuf Input mbuf
 * @param vlan_len Output: VLAN tag length (0 if no VLAN)
 * @return IPv4 header pointer or NULL if not IPv4
 */
const struct rte_ipv4_hdr *dpi_mbuf_ipv4_hdr(const struct rte_mbuf *mbuf,
                                              uint16_t *vlan_len);

/**
 * @brief Get IPv6 header from mbuf
 * @param mbuf Input mbuf
 * @param vlan_len Output: VLAN tag length (0 if no VLAN)
 * @return IPv6 header pointer or NULL if not IPv6
 */
const struct rte_ipv6_hdr *dpi_mbuf_ipv6_hdr(const struct rte_mbuf *mbuf,
                                              uint16_t *vlan_len);

/**
 * @brief Get TCP header from mbuf
 * @param mbuf Input mbuf
 * @param l4_hdr_len Output: L4 header length
 * @return TCP header pointer or NULL if not TCP
 */
const struct rte_tcp_hdr *dpi_mbuf_tcp_hdr(const struct rte_mbuf *mbuf,
                                            uint16_t *l4_hdr_len);

/**
 * @brief Get UDP header from mbuf
 * @param mbuf Input mbuf
 * @return UDP header pointer or NULL if not UDP
 */
const struct rte_udp_hdr *dpi_mbuf_udp_hdr(const struct rte_mbuf *mbuf);

/* ============================================================================
 * Checksum Functions
 * ============================================================================ */

/**
 * @brief Verify IPv4 header checksum
 * @param mbuf Input mbuf
 * @return true if checksum is valid
 */
bool dpi_mbuf_ipv4_cksum_valid(const struct rte_mbuf *mbuf);

/**
 * @brief Verify L4 checksum (TCP/UDP)
 * @param mbuf Input mbuf
 * @return true if checksum is valid
 */
bool dpi_mbuf_l4_cksum_valid(const struct rte_mbuf *mbuf);

/**
 * @brief Calculate IPv4 header checksum
 * @param ipv4_hdr IPv4 header pointer
 * @return Checksum value (already complemented)
 */
uint16_t dpi_mbuf_ipv4_cksum_calc(const struct rte_ipv4_hdr *ipv4_hdr);

/**
 * @brief Calculate TCP/UDP checksum
 * @param l4_hdr L4 header pointer
 * @param ipv4_hdr IPv4 header (for pseudo-header)
 * @param l4_len L4 segment length
 * @return Checksum value
 */
uint16_t dpi_mbuf_tcp_udp_cksum_calc(const void *l4_hdr,
                                      const struct rte_ipv4_hdr *ipv4_hdr,
                                      uint16_t l4_len);

/* ============================================================================
 * mbuf Manipulation Functions
 * ============================================================================ */

/**
 * @brief Copy packet data to contiguous buffer
 * @param mbuf Input mbuf (may be chained)
 * @param buf Output buffer
 * @param buf_size Buffer size
 * @return Number of bytes copied, or negative error code
 *
 * Handles chained mbufs by copying all segments into a contiguous buffer.
 */
int dpi_mbuf_copy_data(const struct rte_mbuf *mbuf, void *buf, size_t buf_size);

/**
 * @brief Get contiguous data pointer from mbuf
 * @param mbuf Input mbuf
 * @param data Output data pointer (points to mbuf data or temp buffer)
 * @param temp_buf Temporary buffer for multi-segment mbufs
 * @param temp_size Temporary buffer size
 * @return Data length, or negative error code
 *
 * For single-segment mbufs, returns pointer to mbuf data directly.
 * For multi-segment mbufs, copies data to temp_buf.
 */
int dpi_mbuf_get_contiguous(const struct rte_mbuf *mbuf,
                             const uint8_t **data,
                             uint8_t *temp_buf, size_t temp_size);

/**
 * @brief Deep copy mbuf
 * @param mbuf Source mbuf
 * @param mempool Destination mempool
 * @return New mbuf or NULL on failure
 */
struct rte_mbuf *dpi_mbuf_deep_copy(const struct rte_mbuf *mbuf,
                                     struct rte_mempool *mempool);

/**
 * @brief Linearize multi-segment mbuf
 * @param mbuf Input mbuf (modified in place)
 * @return DPI_SUCCESS on success, negative error code on failure
 *
 * Converts multi-segment mbuf to single-segment by reallocating
 * and copying data. The original segments are freed.
 */
int dpi_mbuf_linearize(struct rte_mbuf *mbuf);

/* ============================================================================
 * mbuf Information Functions
 * ============================================================================ */

/**
 * @brief Check if mbuf is multi-segment
 * @param mbuf Input mbuf
 * @return true if mbuf has multiple segments
 */
static inline bool dpi_mbuf_is_multi_seg(const struct rte_mbuf *mbuf)
{
    return mbuf != NULL && mbuf->nb_segs > 1;
}

/**
 * @brief Get total data length in mbuf chain
 * @param mbuf Input mbuf
 * @return Total data length
 */
static inline uint32_t dpi_mbuf_total_len(const struct rte_mbuf *mbuf)
{
    return mbuf != NULL ? rte_pktmbuf_pkt_len(mbuf) : 0;
}

/**
 * @brief Get first segment data length
 * @param mbuf Input mbuf
 * @return First segment data length
 */
static inline uint16_t dpi_mbuf_seg_len(const struct rte_mbuf *mbuf)
{
    return mbuf != NULL ? rte_pktmbuf_data_len(mbuf) : 0;
}

/**
 * @brief Get mbuf data pointer
 * @param mbuf Input mbuf
 * @return Pointer to packet data
 */
static inline const uint8_t *dpi_mbuf_data(const struct rte_mbuf *mbuf)
{
    return mbuf != NULL ? rte_pktmbuf_mtod(mbuf, const uint8_t *) : NULL;
}

/**
 * @brief Get mbuf headroom size
 * @param mbuf Input mbuf
 * @return Headroom size in bytes
 */
static inline uint16_t dpi_mbuf_headroom(const struct rte_mbuf *mbuf)
{
    return mbuf != NULL ? rte_pktmbuf_headroom(mbuf) : 0;
}

/**
 * @brief Get mbuf tailroom size
 * @param mbuf Input mbuf
 * @return Tailroom size in bytes
 */
static inline uint16_t dpi_mbuf_tailroom(const struct rte_mbuf *mbuf)
{
    return mbuf != NULL ? rte_pktmbuf_tailroom(mbuf) : 0;
}

/**
 * @brief Get packet type string
 * @param pkt_type Packet type enumeration
 * @return Human-readable string
 */
const char *dpi_pkt_type_str(enum dpi_pkt_type pkt_type);

/**
 * @brief Print mbuf information (for debugging)
 * @param mbuf Input mbuf
 * @param prefix Prefix string for log output
 */
void dpi_mbuf_dump(const struct rte_mbuf *mbuf, const char *prefix);

#ifdef __cplusplus
}
#endif

#endif /* DPDK_MBUF_H */
