/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_pcap_reader.c - Unit tests for the pcap file reader
 *
 * No DPDK and no engine types involved: the reader is deliberately plain,
 * so it is tested with hand-built captures (both byte orders, both
 * timestamp resolutions, and the malformed shapes a broken capture can
 * produce).
 */

#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <cmocka.h>

#include "pcap/pcap_reader.h"
#include "dpi_errno.h"

/* ============================================================================
 * Capture Builder
 * ============================================================================ */

#define CAP_MAGIC_US  0xa1b2c3d4u
#define CAP_MAGIC_NS  0xa1b23c4du

struct cap_builder {
    uint8_t buf[4096];
    size_t len;
    bool big_endian;
};

static void put_u16(struct cap_builder *b, uint16_t v)
{
    if (b->big_endian) {
        b->buf[b->len++] = (uint8_t)(v >> 8);
        b->buf[b->len++] = (uint8_t)v;
    } else {
        b->buf[b->len++] = (uint8_t)v;
        b->buf[b->len++] = (uint8_t)(v >> 8);
    }
}

static void put_u32(struct cap_builder *b, uint32_t v)
{
    if (b->big_endian) {
        b->buf[b->len++] = (uint8_t)(v >> 24);
        b->buf[b->len++] = (uint8_t)(v >> 16);
        b->buf[b->len++] = (uint8_t)(v >> 8);
        b->buf[b->len++] = (uint8_t)v;
    } else {
        b->buf[b->len++] = (uint8_t)v;
        b->buf[b->len++] = (uint8_t)(v >> 8);
        b->buf[b->len++] = (uint8_t)(v >> 16);
        b->buf[b->len++] = (uint8_t)(v >> 24);
    }
}

/** Global header. The magic is written in the file's own byte order, which
 * is exactly how a big-endian ("swapped") capture ends up starting with the
 * byte-reversed constant. */
static void cap_global(struct cap_builder *b, uint32_t magic, uint32_t linktype,
                       bool big_endian)
{
    memset(b, 0, sizeof(*b));
    b->big_endian = big_endian;
    put_u32(b, magic);
    put_u16(b, 2);
    put_u16(b, 4);
    put_u32(b, 0);        /* thiszone */
    put_u32(b, 0);        /* sigfigs */
    put_u32(b, 65535);    /* snaplen */
    put_u32(b, linktype);
}

static void cap_packet(struct cap_builder *b, uint32_t ts_sec, uint32_t ts_frac,
                       const uint8_t *data, uint32_t caplen, uint32_t wirelen)
{
    put_u32(b, ts_sec);
    put_u32(b, ts_frac);
    put_u32(b, caplen);
    put_u32(b, wirelen);
    if (caplen > 0) {
        memcpy(b->buf + b->len, data, caplen);
        b->len += caplen;
    }
}

static char s_dir[256];
static char s_path[320];

static void write_capture(const struct cap_builder *b)
{
    FILE *fp = fopen(s_path, "wb");

    assert_non_null(fp);
    assert_int_equal(fwrite(b->buf, 1, b->len, fp), b->len);
    fclose(fp);
}

/** Write a capture, open it and hand back the reader */
static struct pcap_reader *open_capture(const struct cap_builder *b)
{
    struct pcap_reader *r = NULL;

    write_capture(b);
    assert_int_equal(pcap_reader_open(s_path, &r), DPI_SUCCESS);
    return r;
}

/* ============================================================================
 * Fixtures
 * ============================================================================ */

static int setup(void **state)
{
    (void)state;

    snprintf(s_dir, sizeof(s_dir), "/tmp/test_pcap_reader_%ld", (long)getpid());
    snprintf(s_path, sizeof(s_path), "%s/cap.pcap", s_dir);

    if (mkdir(s_dir, 0700) != 0 && errno != EEXIST) {
        fail_msg("cannot create %s", s_dir);
    }

    return 0;
}

static int teardown(void **state)
{
    char cmd[600];

    (void)state;

    snprintf(cmd, sizeof(cmd), "rm -rf %s", s_dir);
    if (system(cmd) != 0) {
        /* best effort */
    }

    return 0;
}

/* ============================================================================
 * Tests
 * ============================================================================ */

static void test_reads_two_packets(void **state)
{
    static const uint8_t p1[] = { 1, 2, 3, 4 };
    static const uint8_t p2[] = { 9, 8, 7, 6, 5 };
    struct cap_builder b;
    struct pcap_reader *r;
    struct pcap_packet pkt;

    (void)state;

    cap_global(&b, CAP_MAGIC_US, PCAP_LINKTYPE_ETHERNET, false);
    cap_packet(&b, 1000, 500000, p1, sizeof(p1), sizeof(p1));
    cap_packet(&b, 1001, 0, p2, sizeof(p2), sizeof(p2));

    r = open_capture(&b);
    assert_int_equal(pcap_reader_linktype(r), PCAP_LINKTYPE_ETHERNET);
    assert_false(pcap_reader_nanosecond(r));

    assert_int_equal(pcap_reader_next(r, &pkt), DPI_SUCCESS);
    assert_int_equal(pkt.caplen, sizeof(p1));
    assert_memory_equal(pkt.data, p1, sizeof(p1));
    assert_int_equal(pkt.ts_us, 1000ull * 1000000ull + 500000ull);

    assert_int_equal(pcap_reader_next(r, &pkt), DPI_SUCCESS);
    assert_int_equal(pkt.caplen, sizeof(p2));
    assert_memory_equal(pkt.data, p2, sizeof(p2));

    assert_int_equal(pcap_reader_next(r, &pkt), -DPI_ENOENT);
    assert_int_equal(pcap_reader_count(r), 2);
    pcap_reader_close(r);
}

static void test_big_endian_capture(void **state)
{
    static const uint8_t payload[] = { 0xde, 0xad, 0xbe, 0xef };
    struct cap_builder b;
    struct pcap_reader *r;
    struct pcap_packet pkt;

    (void)state;

    /* A big-endian capture writes every field, magic included, big-endian;
     * the reader spots it because the magic then looks byte-swapped */
    cap_global(&b, CAP_MAGIC_US, PCAP_LINKTYPE_RAW, true);
    cap_packet(&b, 7, 0, payload, sizeof(payload), sizeof(payload));

    r = open_capture(&b);
    assert_int_equal(pcap_reader_linktype(r), PCAP_LINKTYPE_RAW);

    assert_int_equal(pcap_reader_next(r, &pkt), DPI_SUCCESS);
    assert_int_equal(pkt.caplen, sizeof(payload));
    assert_memory_equal(pkt.data, payload, sizeof(payload));
    assert_int_equal(pkt.ts_us, 7ull * 1000000ull);

    pcap_reader_close(r);
}

static void test_nanosecond_timestamps(void **state)
{
    static const uint8_t payload[] = { 1 };
    struct cap_builder b;
    struct pcap_reader *r;
    struct pcap_packet pkt;

    (void)state;

    cap_global(&b, CAP_MAGIC_NS, PCAP_LINKTYPE_ETHERNET, false);
    cap_packet(&b, 2, 123456789, payload, sizeof(payload), sizeof(payload));

    r = open_capture(&b);
    assert_true(pcap_reader_nanosecond(r));
    assert_int_equal(pcap_reader_next(r, &pkt), DPI_SUCCESS);
    /* 123456789 ns -> 123456 us */
    assert_int_equal(pkt.ts_us, 2ull * 1000000ull + 123456ull);

    pcap_reader_close(r);
}

static void test_rejects_non_pcap(void **state)
{
    struct cap_builder b;
    struct pcap_reader *r = NULL;
    FILE *fp;

    (void)state;

    memset(&b, 0, sizeof(b));
    memset(b.buf, 'x', 32);
    b.len = 32;
    write_capture(&b);
    assert_int_equal(pcap_reader_open(s_path, &r), -DPI_EINVAL);
    assert_null(r);

    /* Truncated global header */
    b.len = 10;
    write_capture(&b);
    assert_int_equal(pcap_reader_open(s_path, &r), -DPI_EINVAL);

    /* Missing file */
    unlink(s_path);
    assert_int_equal(pcap_reader_open(s_path, &r), -DPI_ENOENT);

    /* Empty file */
    fp = fopen(s_path, "wb");
    assert_non_null(fp);
    fclose(fp);
    assert_int_equal(pcap_reader_open(s_path, &r), -DPI_EINVAL);
}

static void test_rejects_unsupported_linktype(void **state)
{
    struct cap_builder b;
    struct pcap_reader *r = NULL;

    (void)state;

    cap_global(&b, CAP_MAGIC_US, 147 /* DLT_USER0 */, false);
    write_capture(&b);
    assert_int_equal(pcap_reader_open(s_path, &r), -DPI_EINVAL);
    assert_null(r);
}

static void test_truncated_record_is_io_error(void **state)
{
    static const uint8_t payload[] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    struct cap_builder b;
    struct pcap_reader *r;
    struct pcap_packet pkt;

    (void)state;

    cap_global(&b, CAP_MAGIC_US, PCAP_LINKTYPE_ETHERNET, false);
    cap_packet(&b, 1, 0, payload, sizeof(payload), sizeof(payload));
    /* Chop the last byte of packet data */
    b.len -= 1;
    write_capture(&b);

    r = NULL;
    assert_int_equal(pcap_reader_open(s_path, &r), DPI_SUCCESS);
    assert_int_equal(pcap_reader_next(r, &pkt), -DPI_EIO);
    pcap_reader_close(r);

    /* Truncated record header (a handful of bytes at EOF) */
    cap_global(&b, CAP_MAGIC_US, PCAP_LINKTYPE_ETHERNET, false);
    b.len += 5;
    write_capture(&b);
    r = NULL;
    assert_int_equal(pcap_reader_open(s_path, &r), DPI_SUCCESS);
    assert_int_equal(pcap_reader_next(r, &pkt), -DPI_EIO);
    pcap_reader_close(r);

    /* A file that is only the global header reports EOF, not an error */
    cap_global(&b, CAP_MAGIC_US, PCAP_LINKTYPE_ETHERNET, false);
    write_capture(&b);
    r = NULL;
    assert_int_equal(pcap_reader_open(s_path, &r), DPI_SUCCESS);
    assert_int_equal(pcap_reader_next(r, &pkt), -DPI_ENOENT);
    pcap_reader_close(r);
}

static void test_rejects_inconsistent_lengths(void **state)
{
    struct cap_builder b;
    struct pcap_reader *r;
    struct pcap_packet pkt;

    (void)state;

    /* caplen > wirelen is impossible in a real capture */
    cap_global(&b, CAP_MAGIC_US, PCAP_LINKTYPE_ETHERNET, false);
    cap_packet(&b, 1, 0, (const uint8_t *)"abcd", 4, 2);
    r = open_capture(&b);
    assert_int_equal(pcap_reader_next(r, &pkt), -DPI_EINVAL);
    pcap_reader_close(r);

    /* Oversized caplen is rejected before allocating */
    cap_global(&b, CAP_MAGIC_US, PCAP_LINKTYPE_ETHERNET, false);
    cap_packet(&b, 1, 0, NULL, 0, 0);
    b.len -= 16; /* drop the empty record again */
    {
        uint32_t bogus = 1024u * 1024u;

        put_u32(&b, 1);
        put_u32(&b, 0);
        put_u32(&b, bogus);
        put_u32(&b, bogus);
    }
    r = open_capture(&b);
    assert_int_equal(pcap_reader_next(r, &pkt), -DPI_EINVAL);
    pcap_reader_close(r);
}

static void test_zero_length_packet(void **state)
{
    struct cap_builder b;
    struct pcap_reader *r;
    struct pcap_packet pkt;

    (void)state;

    cap_global(&b, CAP_MAGIC_US, PCAP_LINKTYPE_ETHERNET, false);
    cap_packet(&b, 5, 0, NULL, 0, 0);

    r = open_capture(&b);
    assert_int_equal(pcap_reader_next(r, &pkt), DPI_SUCCESS);
    assert_int_equal(pkt.caplen, 0);
    assert_int_equal(pkt.len, 0);
    assert_int_equal(pcap_reader_next(r, &pkt), -DPI_ENOENT);
    pcap_reader_close(r);
}

static void test_null_safety(void **state)
{
    struct pcap_packet pkt;

    (void)state;

    assert_int_equal(pcap_reader_open(NULL, NULL), -DPI_EINVAL);
    assert_int_equal(pcap_reader_open(s_path, NULL), -DPI_EINVAL);
    assert_int_equal(pcap_reader_next(NULL, &pkt), -DPI_EINVAL);
    assert_int_equal(pcap_reader_linktype(NULL), 0);
    assert_int_equal(pcap_reader_count(NULL), 0);
    assert_false(pcap_reader_nanosecond(NULL));
    pcap_reader_close(NULL);
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_reads_two_packets, setup, teardown),
        cmocka_unit_test_setup_teardown(test_big_endian_capture, setup, teardown),
        cmocka_unit_test_setup_teardown(test_nanosecond_timestamps, setup, teardown),
        cmocka_unit_test_setup_teardown(test_rejects_non_pcap, setup, teardown),
        cmocka_unit_test_setup_teardown(test_rejects_unsupported_linktype, setup, teardown),
        cmocka_unit_test_setup_teardown(test_truncated_record_is_io_error, setup, teardown),
        cmocka_unit_test_setup_teardown(test_rejects_inconsistent_lengths, setup, teardown),
        cmocka_unit_test_setup_teardown(test_zero_length_packet, setup, teardown),
        cmocka_unit_test_setup_teardown(test_null_safety, setup, teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
