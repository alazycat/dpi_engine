/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * pcap_reader.c - Classic pcap File Reader
 *
 * Streaming: 16-byte record headers are read straight off the file and the
 * captured bytes go into a growable buffer that the caller may read until
 * the next pcap_reader_next() call.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pcap_reader.h"
#include "dpi_errno.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define PCAP_MAGIC_US       0xa1b2c3d4u
#define PCAP_MAGIC_NS       0xa1b23c4du
#define PCAP_MAGIC_SWAPPED  0xd4c3b2a1u
#define PCAP_MAGIC_NS_SWAP  0x4d3cb2a1u
#define PCAP_GLOBAL_HDR_LEN 24
#define PCAP_RECORD_HDR_LEN 16
#define PCAP_MAX_PACKET     (256u * 1024u)  /* sanity cap on caplen */

/* ============================================================================
 * Types
 * ============================================================================ */

struct pcap_reader {
    FILE *fp;
    bool swapped;
    bool nanosecond;
    uint32_t linktype;
    uint64_t count;
    uint8_t *buf;
    size_t buf_cap;
};

/* ============================================================================
 * Helpers
 * ============================================================================ */

static uint32_t get_u32(const uint8_t *p, bool swapped)
{
    if (swapped) {
        return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8) | (uint32_t)p[3];
    }
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint16_t get_u16(const uint8_t *p, bool swapped)
{
    if (swapped) {
        return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
    }
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static bool linktype_supported(uint32_t linktype)
{
    return linktype == PCAP_LINKTYPE_ETHERNET ||
           linktype == PCAP_LINKTYPE_RAW ||
           linktype == PCAP_LINKTYPE_RAW_ALT;
}

/* ============================================================================
 * Interface
 * ============================================================================ */

int pcap_reader_open(const char *path, struct pcap_reader **out)
{
    uint8_t hdr[PCAP_GLOBAL_HDR_LEN];
    struct pcap_reader *r;
    uint32_t magic;

    if (path == NULL || out == NULL) {
        return -DPI_EINVAL;
    }
    *out = NULL;

    r = calloc(1, sizeof(*r));
    if (r == NULL) {
        return -DPI_ENOMEM;
    }

    r->fp = fopen(path, "rb");
    if (r->fp == NULL) {
        free(r);
        return (errno == ENOENT) ? -DPI_ENOENT : -DPI_EACCES;
    }

    if (fread(hdr, 1, sizeof(hdr), r->fp) != sizeof(hdr)) {
        fclose(r->fp);
        free(r);
        return -DPI_EINVAL; /* truncated global header */
    }

    /* The magic decides the byte order: read it both ways and pick the
     * known constant */
    magic = get_u32(hdr, false);
    switch (magic) {
    case PCAP_MAGIC_US:
        r->swapped = false;
        r->nanosecond = false;
        break;
    case PCAP_MAGIC_NS:
        r->swapped = false;
        r->nanosecond = true;
        break;
    case PCAP_MAGIC_SWAPPED:
        r->swapped = true;
        r->nanosecond = false;
        break;
    case PCAP_MAGIC_NS_SWAP:
        r->swapped = true;
        r->nanosecond = true;
        break;
    default:
        fclose(r->fp);
        free(r);
        return -DPI_EINVAL; /* not a classic pcap file */
    }

    r->linktype = get_u32(hdr + 20, r->swapped);
    if (!linktype_supported(r->linktype)) {
        fclose(r->fp);
        free(r);
        return -DPI_EINVAL;
    }

    (void)get_u16(hdr + 4, r->swapped); /* version_major, accepted as-is */
    (void)get_u16(hdr + 6, r->swapped); /* version_minor */

    *out = r;
    return DPI_SUCCESS;
}

int pcap_reader_next(struct pcap_reader *reader, struct pcap_packet *pkt)
{
    uint8_t rec[PCAP_RECORD_HDR_LEN];
    uint32_t ts_sec, ts_frac, caplen, wirelen;
    size_t n;

    if (reader == NULL || pkt == NULL) {
        return -DPI_EINVAL;
    }

    n = fread(rec, 1, sizeof(rec), reader->fp);
    if (n == 0) {
        return (feof(reader->fp) != 0) ? -DPI_ENOENT : -DPI_EIO;
    }
    if (n != sizeof(rec)) {
        return -DPI_EIO; /* truncated record header */
    }

    ts_sec = get_u32(rec, reader->swapped);
    ts_frac = get_u32(rec + 4, reader->swapped);
    caplen = get_u32(rec + 8, reader->swapped);
    wirelen = get_u32(rec + 12, reader->swapped);

    if (caplen > PCAP_MAX_PACKET || caplen > wirelen) {
        return -DPI_EINVAL;
    }

    if (caplen > reader->buf_cap) {
        uint8_t *grown = realloc(reader->buf, caplen);

        if (grown == NULL) {
            return -DPI_ENOMEM;
        }
        reader->buf = grown;
        reader->buf_cap = caplen;
    }

    if (caplen > 0 && fread(reader->buf, 1, caplen, reader->fp) != caplen) {
        return -DPI_EIO; /* truncated packet data */
    }

    pkt->data = reader->buf;
    pkt->caplen = caplen;
    pkt->len = wirelen;
    pkt->ts_us = reader->nanosecond
                     ? (uint64_t)ts_sec * 1000000ull + ts_frac / 1000ull
                     : (uint64_t)ts_sec * 1000000ull + ts_frac;

    reader->count++;
    return DPI_SUCCESS;
}

uint32_t pcap_reader_linktype(const struct pcap_reader *reader)
{
    return (reader != NULL) ? reader->linktype : 0;
}

uint64_t pcap_reader_count(const struct pcap_reader *reader)
{
    return (reader != NULL) ? reader->count : 0;
}

bool pcap_reader_nanosecond(const struct pcap_reader *reader)
{
    return (reader != NULL) ? reader->nanosecond : false;
}

void pcap_reader_close(struct pcap_reader *reader)
{
    if (reader == NULL) {
        return;
    }
    if (reader->fp != NULL) {
        fclose(reader->fp);
    }
    free(reader->buf);
    free(reader);
}
