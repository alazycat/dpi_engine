/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * pcap_reader.h - Classic pcap File Reader (no DPDK dependency)
 *
 * Deliberately EAL-free and free of engine types: the replay tool feeds the
 * packets into the real pipeline, while this parser stays testable with a
 * plain file and a plain struct.
 *
 * Supported: classic pcap (magic 0xa1b2c3d4 / 0xa1b23c4d, either byte
 * order) with Ethernet (DLT_EN10MB) or raw IP (DLT_RAW) link types.
 * pcapng is out of scope for v1.
 */

#ifndef PCAP_READER_H
#define PCAP_READER_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Link types we know how to feed into the pipeline */
#define PCAP_LINKTYPE_ETHERNET  1
#define PCAP_LINKTYPE_RAW       12
#define PCAP_LINKTYPE_RAW_ALT   101

struct pcap_reader;

/** One record handed to the caller */
struct pcap_packet {
    const uint8_t *data;   /**< Captured bytes (valid until the next call) */
    uint32_t caplen;       /**< Captured length */
    uint32_t len;          /**< Original wire length */
    uint64_t ts_us;        /**< Timestamp in microseconds */
};

/**
 * @brief Open a pcap file
 *
 * @param path File path
 * @param out Output reader handle
 * @return DPI_SUCCESS, -DPI_ENOENT (missing file), -DPI_EINVAL (bad header
 *         or unsupported link type), -DPI_EIO (read error)
 */
int pcap_reader_open(const char *path, struct pcap_reader **out);

/**
 * @brief Fetch the next packet
 *
 * @param reader Reader handle
 * @param pkt Output packet view
 * @return DPI_SUCCESS, -DPI_ENOENT at end of file, or a negative dpi_errno
 *         (-DPI_EIO on a truncated record, -DPI_EINVAL for a bad one)
 */
int pcap_reader_next(struct pcap_reader *reader, struct pcap_packet *pkt);

/** @brief Link type from the file header */
uint32_t pcap_reader_linktype(const struct pcap_reader *reader);

/** @brief Number of packets returned so far */
uint64_t pcap_reader_count(const struct pcap_reader *reader);

/** @brief True when the file used nanosecond timestamps */
bool pcap_reader_nanosecond(const struct pcap_reader *reader);

/** @brief Close and free the reader (NULL is a no-op) */
void pcap_reader_close(struct pcap_reader *reader);

#ifdef __cplusplus
}
#endif

#endif /* PCAP_READER_H */
