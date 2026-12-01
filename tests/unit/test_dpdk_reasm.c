/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_dpdk_reasm.c - Unit tests for IP fragment reassembly (IPv4 / IPv6)
 *
 * Packet construction follows the test_dpdk_mbuf synthetic-mbuf pattern
 * (no EAL needed for parsing); the reassembly table itself uses DPDK
 * allocators, so a minimal EAL is initialized once per process.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <netinet/in.h>

#include <cmocka.h>
#include <rte_byteorder.h>
#include <rte_eal.h>

#include "dpdk/dpdk_reasm.h"
#include "dpdk/dpdk_mbuf.h"
#include "dpi_errno.h"

/* ============================================================================
 * EAL Setup
 * ============================================================================ */

static bool g_eal_ready = false;

static int test_ensure_eal(void)
{
    char *eal_argv[] = {
        (char *)"test_dpdk_reasm", (char *)"--no-huge", (char *)"-m",
        (char *)"64", (char *)"-l", (char *)"0",
        (char *)"--file-prefix", (char *)"test_dpdk_reasm",
    };

    if (g_eal_ready) {
        return 0;
    }

    if (rte_eal_init(8, eal_argv) < 0) {
        return -1;
    }

    g_eal_ready = true;
    return 0;
}

/* ============================================================================
 * Packet Builders (synthetic mbufs)
 * ============================================================================ */

struct test_pkt {
    struct rte_mbuf mbuf;
    uint8_t data[1024];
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
    eth->ether_type = rte_cpu_to_be_16(ethertype);

    return (uint16_t)sizeof(struct rte_ether_hdr);
}

static uint16_t build_ipv4(uint8_t *p, uint8_t proto, uint16_t total_len)
{
    struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)p;

    memset(p, 0, 20);
    ip->version_ihl = 0x45;
    ip->total_length = rte_cpu_to_be_16(total_len);
    ip->time_to_live = 64;
    ip->next_proto_id = proto;
    ip->src_addr = rte_cpu_to_be_32(0xC0A80001); /* 192.168.0.1 */
    ip->dst_addr = rte_cpu_to_be_32(0xC0A80002); /* 192.168.0.2 */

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

static uint16_t build_tcp(uint8_t *p, uint16_t sport, uint16_t dport)
{
    struct rte_tcp_hdr *tcp = (struct rte_tcp_hdr *)p;

    memset(p, 0, 20);
    tcp->src_port = rte_cpu_to_be_16(sport);
    tcp->dst_port = rte_cpu_to_be_16(dport);
    tcp->data_off = (5 << 4);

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

/* Fragment extension header (fixed 8 bytes) */
static uint16_t build_ipv6_frag_ext(uint8_t *p, uint8_t next_proto,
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

/* Build one IPv6 fragment packet. payload_len is the IPv6 payload-length
 * claim (frag ext + L4 header + data); only the first fragment (offset 0)
 * carries the L4 header, matching the IPv4 builder's convention. */
static struct rte_mbuf *build_ipv6_frag_pkt(struct test_pkt *pkt,
                                            uint8_t l4_proto, uint32_t ident,
                                            uint16_t off_units, bool more,
                                            uint16_t payload_len,
                                            const uint8_t *data,
                                            uint16_t data_len)
{
    struct rte_mbuf *mbuf = make_mbuf(pkt, sizeof(pkt->data));
    uint16_t off = 0;

    off += build_eth(pkt->data, RTE_ETHER_TYPE_IPV6);
    off += build_ipv6(pkt->data + off, IPPROTO_FRAGMENT, payload_len);
    off += build_ipv6_frag_ext(pkt->data + off, l4_proto, off_units, more,
                               ident);
    if (off_units == 0) {
        if (l4_proto == IPPROTO_UDP) {
            off += build_udp(pkt->data + off, 12345, 53,
                             (uint16_t)(8 + data_len));
        } else if (l4_proto == IPPROTO_TCP) {
            off += build_tcp(pkt->data + off, 12345, 80);
        }
    }
    if (data != NULL && data_len > 0) {
        memcpy(pkt->data + off, data, data_len);
        off += data_len;
    }

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    return mbuf;
}

/* Build one IPv4 fragment packet and return a ready pseudo mbuf.
 * Field layout (rte_ip4.h): MF = bit 13 (0x2000), low 13 bits hold the
 * offset in 8-byte units directly. Only the first fragment (offset 0)
 * carries the UDP header; other fragments are raw payload byte ranges. */
static struct rte_mbuf *build_frag_pkt(struct test_pkt *pkt, uint16_t id,
                                       uint16_t off_units, bool more,
                                       uint16_t ip_total_len,
                                       const uint8_t *data, uint16_t data_len)
{
    struct rte_mbuf *mbuf = make_mbuf(pkt, sizeof(pkt->data));
    struct rte_ipv4_hdr *ip4;
    uint16_t off = 0;

    off += build_eth(pkt->data, RTE_ETHER_TYPE_IPV4);
    off += build_ipv4(pkt->data + off, IPPROTO_UDP, ip_total_len);
    ip4 = (struct rte_ipv4_hdr *)(pkt->data + 14);
    ip4->packet_id = rte_cpu_to_be_16(id);
    ip4->fragment_offset =
        rte_cpu_to_be_16((uint16_t)((more ? 0x2000 : 0) |
                                    (off_units & 0x1FFF)));
    if (off_units == 0) {
        off += build_udp(pkt->data + off, 12345, 53,
                         (uint16_t)(8 + data_len));
    }
    if (data != NULL && data_len > 0) {
        memcpy(pkt->data + off, data, data_len);
        off += data_len;
    }

    mbuf->data_len = off;
    mbuf->pkt_len = off;

    return mbuf;
}

static struct dpdk_reasm_table *make_table(uint32_t max_pending,
                                            uint32_t byte_budget,
                                            uint32_t max_fragments,
                                            uint32_t timeout_s)
{
    struct dpdk_reasm_config cfg = {
        .max_pending = max_pending,
        .byte_budget = byte_budget,
        .max_fragments = max_fragments,
        .timeout_seconds = timeout_s,
    };

    return dpdk_reasm_create(&cfg, -1);
}

/* ============================================================================
 * Lifecycle Tests
 * ============================================================================ */

static void test_create_null_config(void **state)
{
    assert_null(dpdk_reasm_create(NULL, -1));
}

static void test_create_invalid_config(void **state)
{
    struct dpdk_reasm_config cfg = {
        .max_pending = 4, .byte_budget = 65536,
        .max_fragments = 4, .timeout_seconds = 30,
    };

    cfg.max_pending = 0;
    assert_null(dpdk_reasm_create(&cfg, -1));
    cfg.max_pending = 4;

    cfg.byte_budget = 0;
    assert_null(dpdk_reasm_create(&cfg, -1));
    cfg.byte_budget = 65536;

    cfg.max_fragments = 0;
    assert_null(dpdk_reasm_create(&cfg, -1));
    cfg.max_fragments = DPDK_REASM_MAX_FRAGMENTS_CAP + 1;
    assert_null(dpdk_reasm_create(&cfg, -1));
}

static void test_submit_null_args(void **state)
{
    struct dpdk_reasm_table *t;
    struct dpdk_reasm_result out;
    uint8_t buf[2048];

    test_ensure_eal();

    t = make_table(4, 65536, 16, 30);
    assert_non_null(t);

    assert_int_equal(dpdk_reasm_submit(NULL, NULL, NULL, buf, sizeof(buf),
                                       &out), -DPI_EINVAL);
    assert_int_equal(dpdk_reasm_submit(t, NULL, NULL, buf, sizeof(buf),
                                       &out), -DPI_EINVAL);
    assert_int_equal(dpdk_reasm_submit(t, NULL, NULL, NULL, sizeof(buf),
                                       &out), -DPI_EINVAL);

    dpdk_reasm_destroy(t);
}

static void test_submit_atomic_rejected(void **state)
{
    struct test_pkt pkt;
    struct rte_mbuf *mbuf;
    struct dpi_pkt_info info;
    struct dpdk_reasm_table *t;
    struct dpdk_reasm_result out;
    uint8_t buf[2048];
    uint16_t off = 0;

    test_ensure_eal();

    /* Plain (atomic) packet: parsing says is_fragment == false */
    mbuf = make_mbuf(&pkt, sizeof(pkt.data));
    off += build_eth(pkt.data, RTE_ETHER_TYPE_IPV4);
    off += build_ipv4(pkt.data + off, IPPROTO_UDP, 20 + 12);
    off += build_udp(pkt.data + off, 12345, 53, 12);
    memcpy(pkt.data + off, "atomic!", 8);
    off += 8;
    mbuf->data_len = off;
    mbuf->pkt_len = off;

    assert_int_equal(dpi_mbuf_parse(mbuf, &info), DPI_SUCCESS);
    assert_false(info.is_fragment);

    t = make_table(4, 65536, 16, 30);
    assert_non_null(t);

    assert_int_equal(dpdk_reasm_submit(t, &info, mbuf, buf, sizeof(buf),
                                       &out), -DPI_EINVAL);

    dpdk_reasm_destroy(t);
}

/* ============================================================================
 * Reassembly happy paths
 * ============================================================================ */

/* Two fragments in order: first [0,16) MF, last [16,24) */
static void test_two_fragments_in_order(void **state)
{
    struct test_pkt f1, f2;
    struct rte_mbuf *mbuf1, *mbuf2;
    struct dpi_pkt_info info;
    struct dpdk_reasm_table *t;
    struct dpdk_reasm_result out;
    struct dpdk_reasm_stats stats;
    uint8_t buf[2048];
    int ret;

    test_ensure_eal();
    t = make_table(8, 65536, 16, 30);
    assert_non_null(t);

    /* Payload = UDP hdr (8) + "AAAABBBB" + "CCCCDDDD" (24 total);
     * whole datagram = 20 + 24 = 44. Offsets: 2 units = 16 bytes. */
    mbuf1 = build_frag_pkt(&f1, 0x1234, 0, true, 44,
                           (const uint8_t *)"AAAABBBB", 8);
    mbuf2 = build_frag_pkt(&f2, 0x1234, 2, false, 44,
                           (const uint8_t *)"CCCCDDDD", 8);

    assert_int_equal(dpi_mbuf_parse(mbuf1, &info), DPI_SUCCESS);
    assert_true(info.is_fragment);
    assert_true(info.is_first_fragment);
    assert_int_equal(info.frag_offset, 0);
    assert_true(info.frag_more);
    ret = dpdk_reasm_submit(t, &info, mbuf1, buf, sizeof(buf), &out);
    assert_int_equal(ret, DPDK_REASM_PENDING);

    assert_int_equal(dpi_mbuf_parse(mbuf2, &info), DPI_SUCCESS);
    assert_int_equal(info.frag_offset, 16);
    assert_false(info.frag_more);
    ret = dpdk_reasm_submit(t, &info, mbuf2, buf, sizeof(buf), &out);
    assert_int_equal(ret, DPDK_REASM_COMPLETED);

    /* Assembled datagram: cached IP header + payload in offset order */
    assert_int_equal(out.total_len, 44);
    assert_int_equal(out.l3_len, 20);
    assert_int_equal(out.ip_proto, IPPROTO_UDP);
    assert_int_equal(out.src_port, rte_cpu_to_be_16(12345));
    assert_int_equal(out.dst_port, rte_cpu_to_be_16(53));
    assert_memory_equal(buf, f1.data + 14, 20);            /* IP header */
    assert_memory_equal(buf + 20, f1.data + 34, 8);        /* UDP hdr */
    assert_memory_equal(buf + 28, "AAAABBBB", 8);
    assert_memory_equal(buf + 36, "CCCCDDDD", 8);

    dpdk_reasm_get_stats(t, &stats);
    assert_int_equal(stats.fragments_recv, 2);
    assert_int_equal(stats.pending_created, 1);
    assert_int_equal(stats.completed, 1);
    assert_int_equal(stats.pending_count, 0);
    assert_int_equal(stats.used_bytes, 0);

    dpdk_reasm_destroy(t);
}

/* Three fragments submitted out of order: [0,16) MF, [32,40) last,
 * [16,32) middle completes the datagram */
static void test_three_fragments_out_of_order(void **state)
{
    struct test_pkt f1, f2, f3;
    struct rte_mbuf *m1, *m2, *m3;
    struct dpi_pkt_info info;
    struct dpdk_reasm_table *t;
    struct dpdk_reasm_result out;
    uint8_t buf[2048];
    int ret;

    test_ensure_eal();
    t = make_table(8, 65536, 16, 30);
    assert_non_null(t);

    /* Payload = UDP 8 + 8 + 16 + 8 = 40; datagram = 60.
     * f1 covers [0,16): UDP + "AAAABBBB" (offset 0)
     * f2 covers [16,32): "MMMMMMMMNNNNNNNN" (offset 2 units)
     * f3 covers [32,40): "ZZZZZZZZ" (offset 4 units, last) */
    m1 = build_frag_pkt(&f1, 0x77, 0, true, 60,
                        (const uint8_t *)"AAAABBBB", 8);
    m2 = build_frag_pkt(&f2, 0x77, 2, true, 60,
                        (const uint8_t *)"MMMMMMMMNNNNNNNN", 16);
    m3 = build_frag_pkt(&f3, 0x77, 4, false, 60,
                        (const uint8_t *)"ZZZZZZZZ", 8);

    assert_int_equal(dpi_mbuf_parse(m1, &info), DPI_SUCCESS);
    ret = dpdk_reasm_submit(t, &info, m1, buf, sizeof(buf), &out);
    assert_int_equal(ret, DPDK_REASM_PENDING);

    /* Last fragment arrives before the middle one: gap remains */
    assert_int_equal(dpi_mbuf_parse(m3, &info), DPI_SUCCESS);
    ret = dpdk_reasm_submit(t, &info, m3, buf, sizeof(buf), &out);
    assert_int_equal(ret, DPDK_REASM_PENDING);

    assert_int_equal(dpi_mbuf_parse(m2, &info), DPI_SUCCESS);
    ret = dpdk_reasm_submit(t, &info, m2, buf, sizeof(buf), &out);
    assert_int_equal(ret, DPDK_REASM_COMPLETED);

    assert_int_equal(out.total_len, 60);
    assert_memory_equal(buf + 28, "AAAABBBB", 8);
    assert_memory_equal(buf + 36, "MMMMMMMMNNNNNNNN", 16);
    assert_memory_equal(buf + 52, "ZZZZZZZZ", 8);

    dpdk_reasm_destroy(t);
}

/* IPv4 overlap: first-come data wins, newcomer trimmed to [16,24) */
static void test_overlap_trim_keeps_first(void **state)
{
    struct test_pkt f1, f2;
    struct rte_mbuf *m1, *m2;
    struct dpi_pkt_info info;
    struct dpdk_reasm_table *t;
    struct dpdk_reasm_result out;
    struct dpdk_reasm_stats stats;
    uint8_t buf[2048];
    int ret;

    test_ensure_eal();
    t = make_table(8, 65536, 16, 30);
    assert_non_null(t);

    /* Payload 24: f1 covers [0,16) (UDP + "AAAABBBB"); f2 claims [8,24)
     * with 16 bytes but only [16,24) ("YYYYYYYY") survives the trim. */
    m1 = build_frag_pkt(&f1, 0x55, 0, true, 44,
                        (const uint8_t *)"AAAABBBB", 8);
    m2 = build_frag_pkt(&f2, 0x55, 1, false, 44,
                        (const uint8_t *)"XXXXXXXXYYYYYYYY", 16);

    assert_int_equal(dpi_mbuf_parse(m1, &info), DPI_SUCCESS);
    assert_int_equal(dpdk_reasm_submit(t, &info, m1, buf, sizeof(buf), &out),
                     DPDK_REASM_PENDING);

    assert_int_equal(dpi_mbuf_parse(m2, &info), DPI_SUCCESS);
    ret = dpdk_reasm_submit(t, &info, m2, buf, sizeof(buf), &out);
    assert_int_equal(ret, DPDK_REASM_COMPLETED);

    assert_int_equal(out.total_len, 44);
    /* Overlapped [8,16) keeps the FIRST arrival's bytes */
    assert_memory_equal(buf + 28, "AAAABBBB", 8);
    assert_memory_equal(buf + 36, "YYYYYYYY", 8);

    dpdk_reasm_get_stats(t, &stats);
    assert_int_equal(stats.dropped_overlap, 1);
    assert_int_equal(stats.completed, 1);

    dpdk_reasm_destroy(t);
}

/* Fragment captured beyond the claimed datagram span: bytes are clamped */
static void test_capture_clamped_to_claimed(void **state)
{
    struct test_pkt f1, f2;
    struct rte_mbuf *m1, *m2;
    struct dpi_pkt_info info;
    struct dpdk_reasm_table *t;
    struct dpdk_reasm_result out;
    uint8_t tail[100];
    uint8_t buf[2048];
    int ret;

    test_ensure_eal();
    t = make_table(8, 65536, 16, 30);
    assert_non_null(t);

    /* Payload 32 (UDP 8 + 24): f1 covers [0,16); f2 claims [16,32) but
     * carries 100 captured bytes - only 16 must be stored, so offset wrap
     * (16 + 100 > 32) is structurally impossible. */
    memset(tail, 0xAB, sizeof(tail));
    m1 = build_frag_pkt(&f1, 0x66, 0, true, 52,
                        (const uint8_t *)"AAAABBBB", 8);
    m2 = build_frag_pkt(&f2, 0x66, 2, false, 52, tail, sizeof(tail));

    assert_int_equal(dpi_mbuf_parse(m1, &info), DPI_SUCCESS);
    assert_int_equal(dpdk_reasm_submit(t, &info, m1, buf, sizeof(buf), &out),
                     DPDK_REASM_PENDING);

    assert_int_equal(dpi_mbuf_parse(m2, &info), DPI_SUCCESS);
    ret = dpdk_reasm_submit(t, &info, m2, buf, sizeof(buf), &out);
    assert_int_equal(ret, DPDK_REASM_COMPLETED);
    assert_int_equal(out.total_len, 52);   /* claimed, not captured span */
    assert_memory_equal(buf + 36, tail, 8);   /* payload [16,24) = tail */

    dpdk_reasm_destroy(t);
}

/* ============================================================================
 * IPv6 reassembly (fragment extension header, RFC 5722 overlap policy)
 * ============================================================================ */

/* Two IPv6 fragments in order complete the datagram; the cached L3 header
 * includes the 40-byte IPv6 header plus the 8-byte fragment header. */
static void test_ipv6_two_fragments_in_order(void **state)
{
    struct test_pkt f1, f2;
    struct rte_mbuf *m1, *m2;
    struct dpi_pkt_info info;
    struct dpdk_reasm_table *t;
    struct dpdk_reasm_result out;
    struct dpdk_reasm_stats stats;
    uint8_t buf[2048];
    int ret;

    test_ensure_eal();
    t = make_table(8, 65536, 16, 30);
    assert_non_null(t);

    /* payload_len = frag-ext 8 + UDP 8 + data 16 = 32;
     * whole datagram = 40 + 32 = 72. Offsets: 2 units = 16 bytes. */
    m1 = build_ipv6_frag_pkt(&f1, IPPROTO_UDP, 0x21, 0, true, 32,
                             (const uint8_t *)"AAAABBBB", 8);
    m2 = build_ipv6_frag_pkt(&f2, IPPROTO_UDP, 0x21, 2, false, 32,
                             (const uint8_t *)"CCCCDDDD", 8);

    assert_int_equal(dpi_mbuf_parse(m1, &info), DPI_SUCCESS);
    assert_true(info.is_fragment);
    assert_true(info.is_first_fragment);
    assert_int_equal(info.frag_offset, 0);
    assert_true(info.frag_more);
    assert_int_equal(info.ip_proto, IPPROTO_UDP);
    ret = dpdk_reasm_submit(t, &info, m1, buf, sizeof(buf), &out);
    assert_int_equal(ret, DPDK_REASM_PENDING);

    assert_int_equal(dpi_mbuf_parse(m2, &info), DPI_SUCCESS);
    assert_int_equal(info.frag_offset, 16);
    assert_false(info.frag_more);
    ret = dpdk_reasm_submit(t, &info, m2, buf, sizeof(buf), &out);
    assert_int_equal(ret, DPDK_REASM_COMPLETED);

    assert_int_equal(out.total_len, 72);
    assert_int_equal(out.l3_len, 48);   /* IPv6 40 + frag ext 8 */
    assert_int_equal(out.ip_proto, IPPROTO_UDP);
    assert_int_equal(out.src_port, rte_cpu_to_be_16(12345));
    assert_int_equal(out.dst_port, rte_cpu_to_be_16(53));
    assert_memory_equal(buf, f1.data + 14, 48);       /* IP hdr + frag ext */
    assert_memory_equal(buf + 48, f1.data + 62, 8);   /* UDP hdr */
    assert_memory_equal(buf + 56, "AAAABBBB", 8);
    assert_memory_equal(buf + 64, "CCCCDDDD", 8);

    dpdk_reasm_get_stats(t, &stats);
    assert_int_equal(stats.fragments_recv, 2);
    assert_int_equal(stats.pending_created, 1);
    assert_int_equal(stats.completed, 1);
    assert_int_equal(stats.dropped_overlap, 0);
    assert_int_equal(stats.pending_count, 0);
    assert_int_equal(stats.used_bytes, 0);

    dpdk_reasm_destroy(t);
}

/* RFC 5722: an overlapping fragment discards the whole task; later
 * fragments of the same datagram become orphans until a new first
 * fragment re-opens the task. */
static void test_ipv6_overlap_discards_task(void **state)
{
    struct test_pkt f1, f2, f3, f4;
    struct rte_mbuf *m1, *m2, *m3, *m4;
    struct dpi_pkt_info info;
    struct dpdk_reasm_table *t;
    struct dpdk_reasm_result out;
    struct dpdk_reasm_stats stats;
    uint8_t buf[2048];

    test_ensure_eal();
    t = make_table(8, 65536, 16, 30);
    assert_non_null(t);

    /* payload_len 32: f1 covers [0,16); f2 claims [8,24) and overlaps */
    m1 = build_ipv6_frag_pkt(&f1, IPPROTO_UDP, 0x33, 0, true, 32,
                             (const uint8_t *)"AAAABBBB", 8);
    m2 = build_ipv6_frag_pkt(&f2, IPPROTO_UDP, 0x33, 1, false, 32,
                             (const uint8_t *)"XXXXXXXXYYYYYYYY", 16);

    assert_int_equal(dpi_mbuf_parse(m1, &info), DPI_SUCCESS);
    assert_int_equal(dpdk_reasm_submit(t, &info, m1, buf, sizeof(buf), &out),
                     DPDK_REASM_PENDING);

    assert_int_equal(dpi_mbuf_parse(m2, &info), DPI_SUCCESS);
    assert_int_equal(dpdk_reasm_submit(t, &info, m2, buf, sizeof(buf), &out),
                     DPDK_REASM_REJECTED);

    dpdk_reasm_get_stats(t, &stats);
    assert_int_equal(stats.dropped_overlap, 1);
    assert_int_equal(stats.pending_count, 0);
    assert_int_equal(stats.used_bytes, 0);

    /* Same-key fragment after the abort: orphan, no task exists */
    m3 = build_ipv6_frag_pkt(&f3, IPPROTO_UDP, 0x33, 2, false, 32,
                             (const uint8_t *)"CCCCDDDD", 8);
    assert_int_equal(dpi_mbuf_parse(m3, &info), DPI_SUCCESS);
    assert_int_equal(dpdk_reasm_submit(t, &info, m3, buf, sizeof(buf), &out),
                     DPDK_REASM_REJECTED);

    dpdk_reasm_get_stats(t, &stats);
    assert_int_equal(stats.dropped_orphan, 1);
    assert_int_equal(stats.dropped_overlap, 1);   /* not re-counted */

    /* A fresh first fragment re-opens the task under the same key */
    m4 = build_ipv6_frag_pkt(&f4, IPPROTO_UDP, 0x33, 0, true, 32,
                             (const uint8_t *)"AAAAEEEE", 8);
    assert_int_equal(dpi_mbuf_parse(m4, &info), DPI_SUCCESS);
    assert_int_equal(dpdk_reasm_submit(t, &info, m4, buf, sizeof(buf), &out),
                     DPDK_REASM_PENDING);

    dpdk_reasm_get_stats(t, &stats);
    assert_int_equal(stats.pending_created, 2);
    assert_int_equal(stats.pending_count, 1);

    dpdk_reasm_destroy(t);
}

/* Reassembly keys are isolated by frag id and by fragment next-header:
 * three concurrent first fragments stay independent. */
static void test_ipv6_key_isolation(void **state)
{
    struct test_pkt fa, fb, ft, fa_last, fb_last;
    struct rte_mbuf *ma, *mb, *mt, *mal, *mbl;
    struct dpi_pkt_info info;
    struct dpdk_reasm_table *t;
    struct dpdk_reasm_result out;
    struct dpdk_reasm_stats stats;
    uint8_t buf[2048];
    int ret;

    test_ensure_eal();
    t = make_table(8, 65536, 16, 30);
    assert_non_null(t);

    ma = build_ipv6_frag_pkt(&fa, IPPROTO_UDP, 0x41, 0, true, 32,
                             (const uint8_t *)"AAAABBBB", 8);
    mb = build_ipv6_frag_pkt(&fb, IPPROTO_UDP, 0x42, 0, true, 32,
                             (const uint8_t *)"MMMMNNNN", 8);
    /* Same id as fa but TCP next-header: different key, own task */
    mt = build_ipv6_frag_pkt(&ft, IPPROTO_TCP, 0x41, 0, true, 36,
                             (const uint8_t *)"TTTTTTTT", 8);

    assert_int_equal(dpi_mbuf_parse(ma, &info), DPI_SUCCESS);
    assert_int_equal(dpdk_reasm_submit(t, &info, ma, buf, sizeof(buf), &out),
                     DPDK_REASM_PENDING);
    assert_int_equal(dpi_mbuf_parse(mb, &info), DPI_SUCCESS);
    assert_int_equal(dpdk_reasm_submit(t, &info, mb, buf, sizeof(buf), &out),
                     DPDK_REASM_PENDING);
    assert_int_equal(dpi_mbuf_parse(mt, &info), DPI_SUCCESS);
    assert_int_equal(dpdk_reasm_submit(t, &info, mt, buf, sizeof(buf), &out),
                     DPDK_REASM_PENDING);

    mal = build_ipv6_frag_pkt(&fa_last, IPPROTO_UDP, 0x41, 2, false, 32,
                              (const uint8_t *)"CCCCDDDD", 8);
    assert_int_equal(dpi_mbuf_parse(mal, &info), DPI_SUCCESS);
    ret = dpdk_reasm_submit(t, &info, mal, buf, sizeof(buf), &out);
    assert_int_equal(ret, DPDK_REASM_COMPLETED);
    assert_int_equal(out.total_len, 72);
    assert_int_equal(out.ip_proto, IPPROTO_UDP);

    /* fa's last fragment must not have completed fb's datagram */
    mbl = build_ipv6_frag_pkt(&fb_last, IPPROTO_UDP, 0x42, 2, false, 32,
                              (const uint8_t *)"ZZZZWWWW", 8);
    assert_int_equal(dpi_mbuf_parse(mbl, &info), DPI_SUCCESS);
    ret = dpdk_reasm_submit(t, &info, mbl, buf, sizeof(buf), &out);
    assert_int_equal(ret, DPDK_REASM_COMPLETED);
    assert_memory_equal(buf + 56, "MMMMNNNN", 8);

    dpdk_reasm_get_stats(t, &stats);
    assert_int_equal(stats.pending_created, 3);
    assert_int_equal(stats.completed, 2);
    assert_int_equal(stats.pending_count, 1);   /* TCP task still waiting */

    dpdk_reasm_destroy(t);
}

/* ============================================================================
 * Defense tests (orphans, floods, budgets, timeouts)
 * ============================================================================ */

static void test_orphan_rejected(void **state)
{
    struct test_pkt f;
    struct rte_mbuf *m;
    struct dpi_pkt_info info;
    struct dpdk_reasm_table *t;
    struct dpdk_reasm_result out;
    struct dpdk_reasm_stats stats;
    uint8_t buf[2048];

    test_ensure_eal();
    t = make_table(8, 65536, 16, 30);
    assert_non_null(t);

    /* Non-first fragment without any task */
    m = build_frag_pkt(&f, 0x99, 1, false, 36,
                       (const uint8_t *)"orphan", 6);

    assert_int_equal(dpi_mbuf_parse(m, &info), DPI_SUCCESS);
    assert_false(info.is_first_fragment);
    assert_int_equal(dpdk_reasm_submit(t, &info, m, buf, sizeof(buf), &out),
                     DPDK_REASM_REJECTED);

    dpdk_reasm_get_stats(t, &stats);
    assert_int_equal(stats.dropped_orphan, 1);
    assert_int_equal(stats.pending_count, 0);

    dpdk_reasm_destroy(t);
}

static void test_first_flood_overflow(void **state)
{
    struct test_pkt f;
    struct rte_mbuf *m;
    struct dpi_pkt_info info;
    struct dpdk_reasm_table *t;
    struct dpdk_reasm_result out;
    struct dpdk_reasm_stats stats;
    uint8_t buf[2048];
    int i, ret;

    test_ensure_eal();
    t = make_table(2, 65536, 16, 30);
    assert_non_null(t);

    /* Two first fragments fill the table, the third is rejected */
    for (i = 0; i < 3; i++) {
        m = build_frag_pkt(&f, (uint16_t)(0x100 + i), 0, true, 28,
                           (const uint8_t *)"AAAA", 4);

        assert_int_equal(dpi_mbuf_parse(m, &info), DPI_SUCCESS);
        ret = dpdk_reasm_submit(t, &info, m, buf, sizeof(buf), &out);
        if (i < 2) {
            assert_int_equal(ret, DPDK_REASM_PENDING);
        } else {
            assert_int_equal(ret, DPDK_REASM_REJECTED);
        }
    }

    dpdk_reasm_get_stats(t, &stats);
    assert_int_equal(stats.pending_created, 2);
    assert_int_equal(stats.dropped_overflow, 1);
    assert_int_equal(stats.pending_count, 2);

    dpdk_reasm_destroy(t);
}

static void test_byte_budget_creation_rejected(void **state)
{
    struct test_pkt f;
    struct rte_mbuf *m;
    struct dpi_pkt_info info;
    struct dpdk_reasm_table *t;
    struct dpdk_reasm_result out;
    struct dpdk_reasm_stats stats;
    uint8_t payload[100];
    uint8_t buf[2048];

    test_ensure_eal();
    /* Budget too small for the first fragment */
    t = make_table(8, 64, 16, 30);
    assert_non_null(t);

    memset(payload, 0xC5, sizeof(payload));
    m = build_frag_pkt(&f, 0xAB, 0, true, (uint16_t)(20 + 8 + 100),
                       payload, sizeof(payload));

    assert_int_equal(dpi_mbuf_parse(m, &info), DPI_SUCCESS);
    assert_int_equal(dpdk_reasm_submit(t, &info, m, buf, sizeof(buf), &out),
                     DPDK_REASM_REJECTED);

    dpdk_reasm_get_stats(t, &stats);
    assert_int_equal(stats.dropped_overflow, 1);
    assert_int_equal(stats.pending_count, 0);
    assert_int_equal(stats.used_bytes, 0);

    dpdk_reasm_destroy(t);
}

static void test_timeout_recycles_slot(void **state)
{
    struct test_pkt f;
    struct rte_mbuf *m;
    struct dpi_pkt_info info;
    struct dpdk_reasm_table *t;
    struct dpdk_reasm_result out;
    struct dpdk_reasm_stats stats;
    uint8_t buf[2048];
    time_t now;

    test_ensure_eal();
    t = make_table(2, 65536, 16, 1);   /* 1s timeout for testability */
    assert_non_null(t);

    m = build_frag_pkt(&f, 0x31, 0, true, 28, (const uint8_t *)"AAAA", 4);

    assert_int_equal(dpi_mbuf_parse(m, &info), DPI_SUCCESS);
    assert_int_equal(dpdk_reasm_submit(t, &info, m, buf, sizeof(buf), &out),
                     DPDK_REASM_PENDING);

    now = time(NULL);
    assert_int_equal(dpdk_reasm_check_timeouts(t, now), 0);
    assert_int_equal(dpdk_reasm_check_timeouts(t, now + 2), 1);

    dpdk_reasm_get_stats(t, &stats);
    assert_int_equal(stats.timed_out, 1);
    assert_int_equal(stats.pending_count, 0);
    assert_int_equal(stats.used_bytes, 0);

    /* Slot is reusable: the same key may open a fresh task */
    m = build_frag_pkt(&f, 0x31, 0, true, 28, (const uint8_t *)"BBBB", 4);
    assert_int_equal(dpi_mbuf_parse(m, &info), DPI_SUCCESS);
    assert_int_equal(dpdk_reasm_submit(t, &info, m, buf, sizeof(buf), &out),
                     DPDK_REASM_PENDING);

    dpdk_reasm_destroy(t);
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_create_null_config),
        cmocka_unit_test(test_create_invalid_config),
        cmocka_unit_test(test_submit_null_args),
        cmocka_unit_test(test_submit_atomic_rejected),
        cmocka_unit_test(test_two_fragments_in_order),
        cmocka_unit_test(test_three_fragments_out_of_order),
        cmocka_unit_test(test_overlap_trim_keeps_first),
        cmocka_unit_test(test_capture_clamped_to_claimed),
        cmocka_unit_test(test_ipv6_two_fragments_in_order),
        cmocka_unit_test(test_ipv6_overlap_discards_task),
        cmocka_unit_test(test_ipv6_key_isolation),
        cmocka_unit_test(test_orphan_rejected),
        cmocka_unit_test(test_first_flood_overflow),
        cmocka_unit_test(test_byte_budget_creation_rejected),
        cmocka_unit_test(test_timeout_recycles_slot),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
