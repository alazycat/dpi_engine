/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_dpdk_mbuf.c - Unit tests for DPDK mbuf processing
 *
 * Note: These tests focus on utility functions and edge cases.
 * Full packet parsing tests require DPDK environment and are
 * better suited for integration tests.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <netinet/in.h>

#include <cmocka.h>
#include <rte_byteorder.h>

#include "dpdk/dpdk_mbuf.h"
#include "dpi_errno.h"

/* ============================================================================
 * Test Setup/Teardown
 * ============================================================================ */

static int test_setup(void **state)
{
    return 0;
}

static int test_teardown(void **state)
{
    return 0;
}

/* ============================================================================
 * Null Parameter Tests
 * ============================================================================ */

static void test_parse_null_mbuf(void **state)
{
    struct dpi_pkt_info info;
    int ret;

    ret = dpi_mbuf_parse(NULL, &info);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_parse_null_info(void **state)
{
    struct rte_mbuf mbuf = {0};
    int ret;

    ret = dpi_mbuf_parse(&mbuf, NULL);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_get_flow_key_null_mbuf(void **state)
{
    struct flow_key key;
    int ret;

    ret = dpi_mbuf_get_flow_key(NULL, &key);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_get_flow_key_null_key(void **state)
{
    struct rte_mbuf mbuf = {0};
    int ret;

    ret = dpi_mbuf_get_flow_key(&mbuf, NULL);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_get_payload_null_mbuf(void **state)
{
    const uint8_t *payload;
    uint32_t len;
    int ret;

    ret = dpi_mbuf_get_payload(NULL, &payload, &len);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_get_payload_null_output(void **state)
{
    struct rte_mbuf mbuf = {0};
    int ret;

    ret = dpi_mbuf_get_payload(&mbuf, NULL, NULL);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_eth_hdr_null(void **state)
{
    const struct rte_ether_hdr *hdr;

    hdr = dpi_mbuf_eth_hdr(NULL);

    assert_null(hdr);
}

static void test_ipv4_hdr_null(void **state)
{
    const struct rte_ipv4_hdr *hdr;
    uint16_t vlan_len;

    hdr = dpi_mbuf_ipv4_hdr(NULL, &vlan_len);

    assert_null(hdr);
}

static void test_ipv6_hdr_null(void **state)
{
    const struct rte_ipv6_hdr *hdr;
    uint16_t vlan_len;

    hdr = dpi_mbuf_ipv6_hdr(NULL, &vlan_len);

    assert_null(hdr);
}

static void test_tcp_hdr_null(void **state)
{
    const struct rte_tcp_hdr *hdr;
    uint16_t l4_len;

    hdr = dpi_mbuf_tcp_hdr(NULL, &l4_len);

    assert_null(hdr);
}

static void test_udp_hdr_null(void **state)
{
    const struct rte_udp_hdr *hdr;

    hdr = dpi_mbuf_udp_hdr(NULL);

    assert_null(hdr);
}

static void test_copy_data_null_mbuf(void **state)
{
    char buf[64];
    int ret;

    ret = dpi_mbuf_copy_data(NULL, buf, sizeof(buf));

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_copy_data_null_buf(void **state)
{
    struct rte_mbuf mbuf = {0};
    int ret;

    ret = dpi_mbuf_copy_data(&mbuf, NULL, 64);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_get_contiguous_null_mbuf(void **state)
{
    const uint8_t *data;
    uint8_t temp[64];
    int ret;

    ret = dpi_mbuf_get_contiguous(NULL, &data, temp, sizeof(temp));

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_get_contiguous_null_data(void **state)
{
    struct rte_mbuf mbuf = {0};
    uint8_t temp[64];
    int ret;

    ret = dpi_mbuf_get_contiguous(&mbuf, NULL, temp, sizeof(temp));

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_linearize_null(void **state)
{
    int ret;

    ret = dpi_mbuf_linearize(NULL);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_deep_copy_null_mbuf(void **state)
{
    struct rte_mempool pool = {0};
    struct rte_mbuf *ret;

    ret = dpi_mbuf_deep_copy(NULL, &pool);

    assert_null(ret);
}

static void test_deep_copy_null_pool(void **state)
{
    struct rte_mbuf mbuf = {0};
    struct rte_mbuf *ret;

    ret = dpi_mbuf_deep_copy(&mbuf, NULL);

    assert_null(ret);
}

static void test_get_type_null(void **state)
{
    enum dpi_pkt_type type;

    type = dpi_mbuf_get_type(NULL);

    assert_int_equal(type, DPI_PKT_UNKNOWN);
}

/* ============================================================================
 * Inline Function Tests
 * ============================================================================ */

static void test_is_multi_seg_null(void **state)
{
    bool ret;

    ret = dpi_mbuf_is_multi_seg(NULL);

    assert_false(ret);
}

static void test_total_len_null(void **state)
{
    uint32_t len;

    len = dpi_mbuf_total_len(NULL);

    assert_int_equal(len, 0);
}

static void test_seg_len_null(void **state)
{
    uint16_t len;

    len = dpi_mbuf_seg_len(NULL);

    assert_int_equal(len, 0);
}

static void test_data_null(void **state)
{
    const uint8_t *data;

    data = dpi_mbuf_data(NULL);

    assert_null(data);
}

static void test_headroom_null(void **state)
{
    uint16_t len;

    len = dpi_mbuf_headroom(NULL);

    assert_int_equal(len, 0);
}

static void test_tailroom_null(void **state)
{
    uint16_t len;

    len = dpi_mbuf_tailroom(NULL);

    assert_int_equal(len, 0);
}

/* ============================================================================
 * Checksum Function Tests
 * ============================================================================ */

static void test_ipv4_cksum_valid_null(void **state)
{
    bool ret;

    ret = dpi_mbuf_ipv4_cksum_valid(NULL);

    assert_false(ret);
}

static void test_l4_cksum_valid_null(void **state)
{
    bool ret;

    ret = dpi_mbuf_l4_cksum_valid(NULL);

    assert_false(ret);
}

static void test_ipv4_cksum_calc_null(void **state)
{
    uint16_t cksum;

    cksum = dpi_mbuf_ipv4_cksum_calc(NULL);

    assert_int_equal(cksum, 0);
}

static void test_tcp_udp_cksum_calc_null(void **state)
{
    struct rte_ipv4_hdr ip_hdr = {0};
    uint16_t cksum;

    cksum = dpi_mbuf_tcp_udp_cksum_calc(NULL, &ip_hdr, 20);

    assert_int_equal(cksum, 0);
}

/* ============================================================================
 * Packet Type String Tests
 * ============================================================================ */

static void test_pkt_type_str_valid(void **state)
{
    assert_string_equal(dpi_pkt_type_str(DPI_PKT_UNKNOWN), "UNKNOWN");
    assert_string_equal(dpi_pkt_type_str(DPI_PKT_IPV4_TCP), "IPv4/TCP");
    assert_string_equal(dpi_pkt_type_str(DPI_PKT_IPV4_UDP), "IPv4/UDP");
    assert_string_equal(dpi_pkt_type_str(DPI_PKT_IPV4_ICMP), "IPv4/ICMP");
    assert_string_equal(dpi_pkt_type_str(DPI_PKT_IPV4_OTHER), "IPv4/OTHER");
    assert_string_equal(dpi_pkt_type_str(DPI_PKT_IPV6_TCP), "IPv6/TCP");
    assert_string_equal(dpi_pkt_type_str(DPI_PKT_IPV6_UDP), "IPv6/UDP");
    assert_string_equal(dpi_pkt_type_str(DPI_PKT_IPV6_ICMPV6), "IPv6/ICMPv6");
    assert_string_equal(dpi_pkt_type_str(DPI_PKT_IPV6_OTHER), "IPv6/OTHER");
    assert_string_equal(dpi_pkt_type_str(DPI_PKT_ARP), "ARP");
    assert_string_equal(dpi_pkt_type_str(DPI_PKT_VLAN), "VLAN");
}

static void test_pkt_type_str_invalid(void **state)
{
    const char *str;

    str = dpi_pkt_type_str(100);

    assert_string_equal(str, "INVALID");
}

static void test_pkt_type_str_boundary(void **state)
{
    const char *str;

    str = dpi_pkt_type_str(DPI_PKT_MAX);

    assert_string_equal(str, "INVALID");
}

/* ============================================================================
 * Dump Function Tests (should not crash)
 * ============================================================================ */

static void test_dump_null(void **state)
{
    /* Should not crash */
    dpi_mbuf_dump(NULL, "test");
    dpi_mbuf_dump(NULL, NULL);
}

static void test_dump_null_prefix(void **state)
{
    struct rte_mbuf mbuf = {0};

    /* Should not crash */
    dpi_mbuf_dump(&mbuf, NULL);
}

/* ============================================================================
 * Packet Parsing Tests (synthetic mbufs, no EAL required)
 * ============================================================================ */

struct test_pkt {
    struct rte_mbuf mbuf;
    uint8_t data[512];
};

static struct rte_mbuf *make_mbuf(struct test_pkt *pkt, uint16_t captured_len)
{
    memset(pkt, 0, sizeof(*pkt));
    pkt->mbuf.buf_addr = (char *)pkt->data;
    pkt->mbuf.data_off = 0;
    pkt->mbuf.data_len = captured_len;
    pkt->mbuf.pkt_len = captured_len;
    pkt->mbuf.nb_segs = 1;
    return &pkt->mbuf;
}

static uint16_t build_eth(uint8_t *p, uint16_t ethertype)
{
    struct rte_ether_hdr *eth = (struct rte_ether_hdr *)p;

    memset(p, 0, sizeof(struct rte_ether_hdr));
    memset(eth->dst_addr.addr_bytes, 0x11, 6);
    memset(eth->src_addr.addr_bytes, 0x22, 6);
    eth->ether_type = rte_cpu_to_be_16(ethertype);

    return (uint16_t)sizeof(struct rte_ether_hdr);
}

static uint16_t build_vlan(uint8_t *p, uint16_t vid, uint16_t inner_type)
{
    struct rte_vlan_hdr *vlan = (struct rte_vlan_hdr *)p;

    vlan->vlan_tci = rte_cpu_to_be_16(vid);
    vlan->eth_proto = rte_cpu_to_be_16(inner_type);

    return (uint16_t)sizeof(struct rte_vlan_hdr);
}

static uint16_t build_ipv4(uint8_t *p, uint8_t proto, uint16_t total_len)
{
    struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)p;

    memset(p, 0, 20);
    ip->version_ihl = 0x45;
    ip->total_length = rte_cpu_to_be_16(total_len);
    ip->packet_id = rte_cpu_to_be_16(1);
    ip->time_to_live = 64;
    ip->next_proto_id = proto;
    ip->src_addr = rte_cpu_to_be_32(0xC0A80001); /* 192.168.0.1 */
    ip->dst_addr = rte_cpu_to_be_32(0xC0A80002); /* 192.168.0.2 */

    return 20;
}

static uint16_t build_ipv6(uint8_t *p, uint8_t proto, uint16_t payload_len)
{
    struct rte_ipv6_hdr *ip6 = (struct rte_ipv6_hdr *)p;

    memset(p, 0, sizeof(struct rte_ipv6_hdr));
    ip6->vtc_flow = rte_cpu_to_be_32(0x60000000);
    ip6->payload_len = rte_cpu_to_be_16(payload_len);
    ip6->proto = proto;
    ip6->hop_limits = 64;
    ip6->src_addr.a[15] = 1;
    ip6->dst_addr.a[15] = 2;

    return (uint16_t)sizeof(struct rte_ipv6_hdr);
}

static uint16_t build_tcp(uint8_t *p, uint16_t sport, uint16_t dport)
{
    struct rte_tcp_hdr *tcp = (struct rte_tcp_hdr *)p;

    memset(p, 0, 20);
    tcp->src_port = rte_cpu_to_be_16(sport);
    tcp->dst_port = rte_cpu_to_be_16(dport);
    tcp->data_off = (5 << 4);
    tcp->tcp_flags = 0x18; /* PSH|ACK */

    return 20;
}

static uint16_t build_udp(uint8_t *p, uint16_t sport, uint16_t dport,
                          uint16_t dgram_len)
{
    struct rte_udp_hdr *udp = (struct rte_udp_hdr *)p;

    memset(p, 0, sizeof(struct rte_udp_hdr));
    udp->src_port = rte_cpu_to_be_16(sport);
    udp->dst_port = rte_cpu_to_be_16(dport);
    udp->dgram_len = rte_cpu_to_be_16(dgram_len);

    return (uint16_t)sizeof(struct rte_udp_hdr);
}

/* Generic IPv6 extension header spanning exactly one 8-byte unit */
static uint16_t build_ipv6_ext(uint8_t *p, uint8_t next_proto)
{
    memset(p, 0, 8);
    p[0] = next_proto;
    p[1] = 0; /* Hdr Ext Len: total = (0 + 1) * 8 = 8 */

    return 8;
}

/* AH extension header spanning one minimal 12-byte unit */
static uint16_t build_ipv6_ah(uint8_t *p, uint8_t next_proto)
{
    memset(p, 0, 12);
    p[0] = next_proto;
    p[1] = 1; /* length in 4-byte units: total = (1 + 2) * 4 = 12 */

    return 12;
}

/* Fragment extension header (fixed 8 bytes) */
static uint16_t build_ipv6_frag(uint8_t *p, uint8_t next_proto,
                                uint16_t offset_units, bool more,
                                uint32_t ident)
{
    uint16_t off_m;

    memset(p, 0, 8);
    p[0] = next_proto;
    /* 13-bit offset (8-byte units) | 2 reserved bits | M flag */
    off_m = (uint16_t)((offset_units << 3) | (more ? 1 : 0));
    *(uint16_t *)(p + 2) = rte_cpu_to_be_16(off_m);
    *(uint32_t *)(p + 4) = rte_cpu_to_be_32(ident);

    return 8;
}

static void test_parse_ipv4_tcp_ok(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    static const uint8_t payload[] = "GET /index.html HTTP/1.1";
    int ret;

    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV4);
    off += build_ipv4(pkt.data + off, IPPROTO_TCP,
                      20 + 20 + sizeof(payload));
    off += build_tcp(pkt.data + off, 12345, 80);
    memcpy(pkt.data + off, payload, sizeof(payload));
    off += sizeof(payload);

    /* Rebuild mbuf with the exact packet length */
    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(info.pkt_type, DPI_PKT_IPV4_TCP);
    assert_int_equal(info.l3_proto, 4);
    assert_int_equal(info.ip_proto, IPPROTO_TCP);
    assert_int_equal(info.src_port, rte_cpu_to_be_16(12345));
    assert_int_equal(info.dst_port, rte_cpu_to_be_16(80));
    assert_int_equal(info.l3_len, 20);
    assert_int_equal(info.l4_len, 20);
    assert_int_equal(info.payload_len, sizeof(payload));
    assert_non_null(info.payload);
    assert_memory_equal(info.payload, payload, sizeof(payload));
    assert_int_equal(info.is_fragment, false);
    /* Flow key mirrors parsed fields */
    assert_int_equal(info.key.src_port, rte_cpu_to_be_16(12345));
    assert_int_equal(info.key.dst_port, rte_cpu_to_be_16(80));
    assert_int_equal(info.key.protocol, IPPROTO_TCP);
}

static void test_parse_ipv4_tcp_oversized_total_len(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    int ret;

    /* IP total_length claims 60000 bytes but only 20 are captured */
    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV4);
    off += build_ipv4(pkt.data + off, IPPROTO_TCP, 60000);
    off += build_tcp(pkt.data + off, 1000, 8080);
    memcpy(pkt.data + off, "0123456789ABCDE", 15);
    off += 15;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(info.pkt_type, DPI_PKT_IPV4_TCP);
    /* Payload clamped to actually captured bytes */
    assert_int_equal(info.payload_len, 15);
    assert_non_null(info.payload);
}

static void test_parse_ipv4_tcp_underflow_total_len(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    int ret;

    /* IP total_length smaller than headers alone (malformed) */
    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV4);
    off += build_ipv4(pkt.data + off, IPPROTO_TCP, 10);
    off += build_tcp(pkt.data + off, 1000, 8080);
    memcpy(pkt.data + off, "0123456789ABCDE", 15);
    off += 15;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(info.pkt_type, DPI_PKT_IPV4_TCP);
    assert_int_equal(info.payload_len, 0);
    assert_null(info.payload);
}

static void test_parse_ipv4_tcp_truncated_l4(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    int ret;

    /* Only 4 bytes of TCP header captured */
    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV4);
    off += build_ipv4(pkt.data + off, IPPROTO_TCP, 24);
    off += build_tcp(pkt.data + off, 1000, 8080);

    mbuf->data_len = off - 16; /* keep only 4 bytes of TCP header */
    mbuf->pkt_len = mbuf->data_len;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(info.pkt_type, DPI_PKT_IPV4_TCP);
    assert_int_equal(info.payload_len, 0);
    assert_null(info.payload);
}

static void test_parse_ipv4_udp_ok(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    int ret;

    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV4);
    off += build_ipv4(pkt.data + off, IPPROTO_UDP, 8 + 6);
    off += build_udp(pkt.data + off, 5353, 53, 8 + 6);
    memcpy(pkt.data + off, "dnsqry", 6);
    off += 6;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(info.pkt_type, DPI_PKT_IPV4_UDP);
    assert_int_equal(info.payload_len, 6);
    assert_non_null(info.payload);
    assert_memory_equal(info.payload, "dnsqry", 6);
}

static void test_parse_ipv4_udp_bad_dgram_len(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    int ret;

    /* dgram_len smaller than the UDP header (malformed) */
    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV4);
    off += build_ipv4(pkt.data + off, IPPROTO_UDP, 8 + 6);
    off += build_udp(pkt.data + off, 5353, 53, 0);
    memcpy(pkt.data + off, "dnsqry", 6);
    off += 6;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(info.pkt_type, DPI_PKT_IPV4_UDP);
    assert_int_equal(info.payload_len, 0);
    assert_null(info.payload);
}

static void test_parse_ipv6_tcp_ok(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    int ret;

    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV6);
    off += build_ipv6(pkt.data + off, IPPROTO_TCP, 20 + 5);
    off += build_tcp(pkt.data + off, 443, 55555);
    memcpy(pkt.data + off, "hello", 5);
    off += 5;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(info.pkt_type, DPI_PKT_IPV6_TCP);
    assert_int_equal(info.l3_proto, 6);
    assert_int_equal(info.payload_len, 5);
    assert_non_null(info.payload);
    assert_memory_equal(info.payload, "hello", 5);
}

static void test_parse_ipv6_udp_bad_dgram_len(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    int ret;

    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV6);
    off += build_ipv6(pkt.data + off, IPPROTO_UDP, 8 + 4);
    off += build_udp(pkt.data + off, 53, 50000, 0);
    memcpy(pkt.data + off, "resp", 4);
    off += 4;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(info.pkt_type, DPI_PKT_IPV6_UDP);
    assert_int_equal(info.payload_len, 0);
    assert_null(info.payload);
}

static void test_parse_ipv6_hbh_tcp(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    int ret;

    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV6);
    off += build_ipv6(pkt.data + off, IPPROTO_HOPOPTS, 8 + 20 + 5);
    off += build_ipv6_ext(pkt.data + off, IPPROTO_TCP);
    off += build_tcp(pkt.data + off, 443, 55555);
    memcpy(pkt.data + off, "hello", 5);
    off += 5;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(info.pkt_type, DPI_PKT_IPV6_TCP);
    assert_int_equal(info.ip_proto, IPPROTO_TCP);
    assert_int_equal(info.l3_len, 40 + 8);
    assert_int_equal(info.src_port, rte_cpu_to_be_16(443));
    assert_int_equal(info.payload_len, 5);
    assert_memory_equal(info.payload, "hello", 5);
}

static void test_parse_ipv6_routing_udp(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    int ret;

    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV6);
    off += build_ipv6(pkt.data + off, IPPROTO_ROUTING, 8 + 8 + 4);
    off += build_ipv6_ext(pkt.data + off, IPPROTO_UDP);
    off += build_udp(pkt.data + off, 50000, 53, 8 + 4);
    memcpy(pkt.data + off, "resp", 4);
    off += 4;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(info.pkt_type, DPI_PKT_IPV6_UDP);
    assert_int_equal(info.ip_proto, IPPROTO_UDP);
    assert_int_equal(info.l3_len, 40 + 8);
    assert_int_equal(info.payload_len, 4);
}

static void test_parse_ipv6_multi_ext_tcp(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    int ret;

    /* hop-by-hop -> destination options -> routing -> TCP */
    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV6);
    off += build_ipv6(pkt.data + off, IPPROTO_HOPOPTS, 24 + 20 + 5);
    off += build_ipv6_ext(pkt.data + off, IPPROTO_DSTOPTS);
    off += build_ipv6_ext(pkt.data + off, IPPROTO_ROUTING);
    off += build_ipv6_ext(pkt.data + off, IPPROTO_TCP);
    off += build_tcp(pkt.data + off, 1234, 80);
    memcpy(pkt.data + off, "hello", 5);
    off += 5;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(info.pkt_type, DPI_PKT_IPV6_TCP);
    assert_int_equal(info.l3_len, 40 + 24);
    assert_int_equal(info.src_port, rte_cpu_to_be_16(1234));
    assert_int_equal(info.payload_len, 5);
    assert_false(info.is_fragment);
}

static void test_parse_ipv6_ah_tcp(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    int ret;

    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV6);
    off += build_ipv6(pkt.data + off, IPPROTO_AH, 12 + 20 + 5);
    off += build_ipv6_ah(pkt.data + off, IPPROTO_TCP);
    off += build_tcp(pkt.data + off, 1000, 2000);
    memcpy(pkt.data + off, "hello", 5);
    off += 5;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(info.pkt_type, DPI_PKT_IPV6_TCP);
    assert_int_equal(info.l3_len, 40 + 12);
    assert_int_equal(info.src_port, rte_cpu_to_be_16(1000));
    assert_int_equal(info.payload_len, 5);
}

static void test_parse_ipv6_frag_first_tcp(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    int ret;

    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV6);
    off += build_ipv6(pkt.data + off, IPPROTO_FRAGMENT, 8 + 20 + 5);
    off += build_ipv6_frag(pkt.data + off, IPPROTO_TCP, 0, true, 0xDEADBEEF);
    off += build_tcp(pkt.data + off, 443, 55555);
    memcpy(pkt.data + off, "hello", 5);
    off += 5;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(info.pkt_type, DPI_PKT_IPV6_TCP);
    assert_int_equal(info.ip_proto, IPPROTO_TCP);
    assert_true(info.is_fragment);
    assert_true(info.is_first_fragment);
    assert_int_equal(info.ip_id, 0xDEADBEEF);
    assert_int_equal(info.src_port, rte_cpu_to_be_16(443));
    assert_int_equal(info.payload_len, 5);
}

static void test_parse_ipv6_frag_nonfirst_udp(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    int ret;

    /* Offset > 0: no L4 header in this packet, ports must stay 0 */
    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV6);
    off += build_ipv6(pkt.data + off, IPPROTO_FRAGMENT, 8 + 8);
    off += build_ipv6_frag(pkt.data + off, IPPROTO_UDP, 2, true, 7);
    memcpy(pkt.data + off, "Residual", 8);
    off += 8;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(info.pkt_type, DPI_PKT_IPV6_OTHER);
    assert_int_equal(info.ip_proto, IPPROTO_UDP);
    assert_true(info.is_fragment);
    assert_false(info.is_first_fragment);
    assert_int_equal(info.ip_id, 7);
    assert_int_equal(info.src_port, 0);
    assert_int_equal(info.dst_port, 0);
    assert_null(info.l4_hdr);
    assert_int_equal(info.payload_len, 8);
    assert_memory_equal(info.payload, "Residual", 8);
}

static void test_parse_ipv6_frag_atomic(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    int ret;

    /* Offset == 0 and M == 0: atomic fragment, not a fragmented packet */
    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV6);
    off += build_ipv6(pkt.data + off, IPPROTO_FRAGMENT, 8 + 20 + 5);
    off += build_ipv6_frag(pkt.data + off, IPPROTO_TCP, 0, false, 42);
    off += build_tcp(pkt.data + off, 8080, 22);
    memcpy(pkt.data + off, "hello", 5);
    off += 5;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_false(info.is_fragment);
    assert_false(info.is_first_fragment);
    assert_int_equal(info.ip_id, 42);
    assert_int_equal(info.pkt_type, DPI_PKT_IPV6_TCP);
}

static void test_parse_ipv6_ext_truncated(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    int ret;

    /* Extension header chain announces 8-byte header, only 4 captured */
    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV6);
    off += build_ipv6(pkt.data + off, IPPROTO_HOPOPTS, 4);
    memcpy(pkt.data + off, "\x06\x00\x00\x00", 4);
    off += 4;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, -DPI_E_DPDK_MBUF);
}

static void test_parse_ipv6_ext_chain_too_long(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    int i;
    int ret;

    /* Nine chained extension headers exceed the walk limit */
    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV6);
    off += build_ipv6(pkt.data + off, IPPROTO_HOPOPTS, 9 * 8);
    for (i = 0; i < 9; i++) {
        off += build_ipv6_ext(pkt.data + off, IPPROTO_HOPOPTS);
    }

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, -DPI_E_DPDK_MBUF);
}

static void test_parse_ipv6_icmpv6(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    int ret;

    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV6);
    off += build_ipv6(pkt.data + off, IPPROTO_ICMPV6, 8 + 4);
    /* Echo request: type=128, code=0 */
    pkt.data[off] = 128;
    off += 8;
    memcpy(pkt.data + off, "ping", 4);
    off += 4;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(info.pkt_type, DPI_PKT_IPV6_ICMPV6);
    assert_int_equal(info.ip_proto, IPPROTO_ICMPV6);
    assert_int_equal(info.payload_len, 4);
    assert_memory_equal(info.payload, "ping", 4);
}

static void test_parse_ipv6_vlan_tcp(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    int ret;

    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_VLAN);
    off += build_vlan(pkt.data + off, 100, RTE_ETHER_TYPE_IPV6);
    off += build_ipv6(pkt.data + off, IPPROTO_TCP, 20 + 5);
    off += build_tcp(pkt.data + off, 12345, 443);
    memcpy(pkt.data + off, "hello", 5);
    off += 5;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(info.pkt_type, DPI_PKT_IPV6_TCP);
    assert_int_equal(info.vlan_id, 100);
    assert_int_equal(info.payload_len, 5);
}

static void test_parse_ipv4_frag_nonfirst_tcp(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    struct rte_ipv4_hdr *ip4;
    uint16_t off = 0;
    int ret;

    /* MF flag set with offset = 1 (units of 8 bytes): non-initial fragment */
    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV4);
    off += build_ipv4(pkt.data + off, IPPROTO_TCP, 20 + 8);
    ip4 = (struct rte_ipv4_hdr *)(pkt.data + 14);
    ip4->fragment_offset = rte_cpu_to_be_16(0x2001); /* MF | offset=1 */
    memcpy(pkt.data + off, "Residual", 8);
    off += 8;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(info.pkt_type, DPI_PKT_IPV4_OTHER);
    assert_true(info.is_fragment);
    assert_false(info.is_first_fragment);
    assert_int_equal(info.src_port, 0);
    assert_int_equal(info.dst_port, 0);
    assert_null(info.l4_hdr);
    assert_int_equal(info.payload_len, 8);
}

static void test_parse_multiseg_rejected(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    int ret;

    mbuf = make_mbuf(&pkt, 64);
    mbuf->nb_segs = 2;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, -DPI_E_DPDK_MBUF);
}

static void test_parse_arp(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    int ret;

    mbuf = make_mbuf(&pkt, 42);
    off += build_eth(pkt.data, RTE_ETHER_TYPE_ARP);
    memset(pkt.data + off, 0, 28); /* ARP body, not parsed */
    off += 28;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(info.pkt_type, DPI_PKT_ARP);
}

static void test_parse_eth_only(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    int ret;

    /* Ethernet header with IPv4 ethertype but no IP header captured */
    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV4);

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, -DPI_E_DPDK_MBUF);
}

static void test_parse_truncated_vlan(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    int ret;

    /* VLAN ethertype declared but VLAN header not fully captured:
     * must not read past the buffer. */
    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_VLAN);
    pkt.data[off] = 0x00; /* only 2 of the 4 VLAN bytes */
    off += 2;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    /* No inner ethertype available: classified as unknown, no crash */
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(info.pkt_type, DPI_PKT_UNKNOWN);
}

static void test_parse_vlan_ipv4_tcp(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    int ret;

    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_VLAN);
    off += build_vlan(pkt.data + off, 100, RTE_ETHER_TYPE_IPV4);
    off += build_ipv4(pkt.data + off, IPPROTO_TCP, 20 + 20 + 4);
    off += build_tcp(pkt.data + off, 2000, 22);
    memcpy(pkt.data + off, "abcd", 4);
    off += 4;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(info.pkt_type, DPI_PKT_IPV4_TCP);
    assert_int_equal(info.vlan_id, 100);
    assert_int_equal(info.vlan_count, 1);
    assert_int_equal(info.payload_len, 4);
    assert_int_equal(info.key.vlan_id, 100);
}

static void test_get_flow_key_ipv4_tcp(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct flow_key key;
    uint16_t off = 0;
    int ret;

    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV4);
    off += build_ipv4(pkt.data + off, IPPROTO_TCP, 20 + 20 + 3);
    off += build_tcp(pkt.data + off, 9999, 443);
    memcpy(pkt.data + off, "abc", 3);
    off += 3;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_get_flow_key(mbuf, &key);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(key.src_port, rte_cpu_to_be_16(9999));
    assert_int_equal(key.dst_port, rte_cpu_to_be_16(443));
    assert_int_equal(key.protocol, IPPROTO_TCP);
    assert_int_equal(key.vlan_id, 0);
    /* Family uses the project enum, not socket AF_* */
    assert_int_equal(key.src_ip.family, DPI_IP_FAMILY_IPV4);
    assert_int_equal(key.src_ip.v4, rte_cpu_to_be_32(0xC0A80001));
    assert_int_equal(key.dst_ip.v4, rte_cpu_to_be_32(0xC0A80002));
}

static void test_get_flow_key_arp_rejected(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct flow_key key;
    uint16_t off = 0;
    int ret;

    mbuf = make_mbuf(&pkt, 42);
    off += build_eth(pkt.data, RTE_ETHER_TYPE_ARP);
    memset(pkt.data + off, 0, 28);
    off += 28;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_get_flow_key(mbuf, &key);

    assert_int_equal(ret, -DPI_E_DPDK_MBUF);
}

static void test_get_payload_ok(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    const uint8_t *payload;
    uint32_t len;
    uint16_t off = 0;
    int ret;

    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV4);
    off += build_ipv4(pkt.data + off, IPPROTO_UDP, 8 + 5);
    off += build_udp(pkt.data + off, 68, 67, 8 + 5);
    memcpy(pkt.data + off, "dhcpt", 5);
    off += 5;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_get_payload(mbuf, &payload, &len);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(len, 5);
    assert_memory_equal(payload, "dhcpt", 5);
}

static void test_get_type_ipv4_tcp(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    uint16_t off = 0;
    enum dpi_pkt_type type;

    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV4);
    off += build_ipv4(pkt.data + off, IPPROTO_TCP, 40);
    off += build_tcp(pkt.data + off, 1, 2);

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    type = dpi_mbuf_get_type(mbuf);

    assert_int_equal(type, DPI_PKT_IPV4_TCP);
}

static void test_get_type_ipv6_tcp(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    uint16_t off = 0;
    enum dpi_pkt_type type;

    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV6);
    off += build_ipv6(pkt.data + off, IPPROTO_TCP, 20);
    off += build_tcp(pkt.data + off, 1, 2);

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    type = dpi_mbuf_get_type(mbuf);

    assert_int_equal(type, DPI_PKT_IPV6_TCP);
}

static void test_get_type_ipv6_ext_tcp(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    uint16_t off = 0;
    enum dpi_pkt_type type;

    /* IPv6 with a hop-by-hop header must still classify as TCP */
    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV6);
    off += build_ipv6(pkt.data + off, IPPROTO_HOPOPTS, 8 + 20);
    off += build_ipv6_ext(pkt.data + off, IPPROTO_TCP);
    off += build_tcp(pkt.data + off, 1, 2);

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    type = dpi_mbuf_get_type(mbuf);

    assert_int_equal(type, DPI_PKT_IPV6_TCP);
}

static void test_get_type_ipv6_icmpv6(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    uint16_t off = 0;
    enum dpi_pkt_type type;

    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV6);
    off += build_ipv6(pkt.data + off, IPPROTO_ICMPV6, 8);
    pkt.data[off] = 128; /* echo request */
    off += 8;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    type = dpi_mbuf_get_type(mbuf);

    assert_int_equal(type, DPI_PKT_IPV6_ICMPV6);
}

static void test_get_type_vlan_ipv4_udp(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    uint16_t off = 0;
    enum dpi_pkt_type type;

    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_VLAN);
    off += build_vlan(pkt.data + off, 42, RTE_ETHER_TYPE_IPV4);
    off += build_ipv4(pkt.data + off, IPPROTO_UDP, 8);
    off += build_udp(pkt.data + off, 1, 2, 8);

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    type = dpi_mbuf_get_type(mbuf);

    assert_int_equal(type, DPI_PKT_IPV4_UDP);
}

static void test_get_type_truncated_ipv4(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    uint16_t off = 0;
    enum dpi_pkt_type type;

    /* IPv4 ethertype but no room for the IP header */
    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV4);

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    type = dpi_mbuf_get_type(mbuf);

    assert_int_equal(type, DPI_PKT_UNKNOWN);
}

static void test_parse_ipv4_icmp_payload(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    uint16_t off = 0;
    int ret;

    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV4);
    off += build_ipv4(pkt.data + off, IPPROTO_ICMP, 20 + 8 + 4);
    /* echo header + 4 bytes body */
    memset(pkt.data + off, 0x08, 8);           /* echo request */
    off += 8;
    memcpy(pkt.data + off, "ping", 4);
    off += 4;

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    ret = dpi_mbuf_parse(mbuf, &info);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(info.pkt_type, DPI_PKT_IPV4_ICMP);
    assert_int_equal(info.l4_len, 8);
    assert_int_equal(info.payload_len, 4);
    assert_non_null(info.payload);
    assert_memory_equal(info.payload, "ping", 4);
    /* ICMP has no ports */
    assert_int_equal(info.key.src_port, 0);
    assert_int_equal(info.key.dst_port, 0);
}

/* ============================================================================
 * Test Group
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* Null parameter tests */
        cmocka_unit_test_setup_teardown(test_parse_null_mbuf, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_null_info, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_flow_key_null_mbuf, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_flow_key_null_key, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_payload_null_mbuf, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_payload_null_output, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_eth_hdr_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ipv4_hdr_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ipv6_hdr_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_tcp_hdr_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_udp_hdr_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_copy_data_null_mbuf, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_copy_data_null_buf, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_contiguous_null_mbuf, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_contiguous_null_data, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_linearize_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deep_copy_null_mbuf, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deep_copy_null_pool, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_type_null, test_setup, test_teardown),

        /* Inline function tests */
        cmocka_unit_test_setup_teardown(test_is_multi_seg_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_total_len_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_seg_len_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_data_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_headroom_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_tailroom_null, test_setup, test_teardown),

        /* Checksum tests */
        cmocka_unit_test_setup_teardown(test_ipv4_cksum_valid_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_l4_cksum_valid_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ipv4_cksum_calc_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_tcp_udp_cksum_calc_null, test_setup, test_teardown),

        /* Packet type string tests */
        cmocka_unit_test_setup_teardown(test_pkt_type_str_valid, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_pkt_type_str_invalid, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_pkt_type_str_boundary, test_setup, test_teardown),

        /* Packet parsing tests (synthetic mbufs) */
        cmocka_unit_test_setup_teardown(test_parse_ipv4_tcp_ok, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_ipv4_tcp_oversized_total_len, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_ipv4_tcp_underflow_total_len, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_ipv4_tcp_truncated_l4, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_ipv4_udp_ok, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_ipv4_udp_bad_dgram_len, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_ipv6_tcp_ok, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_ipv6_udp_bad_dgram_len, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_ipv6_hbh_tcp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_ipv6_routing_udp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_ipv6_multi_ext_tcp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_ipv6_ah_tcp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_ipv6_frag_first_tcp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_ipv6_frag_nonfirst_udp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_ipv6_frag_atomic, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_ipv6_ext_truncated, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_ipv6_ext_chain_too_long, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_ipv6_icmpv6, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_ipv4_icmp_payload, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_ipv6_vlan_tcp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_ipv4_frag_nonfirst_tcp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_multiseg_rejected, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_arp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_eth_only, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_truncated_vlan, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_vlan_ipv4_tcp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_flow_key_ipv4_tcp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_flow_key_arp_rejected, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_payload_ok, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_type_ipv4_tcp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_type_ipv6_tcp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_type_ipv6_ext_tcp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_type_ipv6_icmpv6, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_type_vlan_ipv4_udp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_type_truncated_ipv4, test_setup, test_teardown),

        /* Dump tests */
        cmocka_unit_test_setup_teardown(test_dump_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_dump_null_prefix, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
