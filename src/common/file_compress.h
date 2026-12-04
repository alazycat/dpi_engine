/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * file_compress.h - JSONL Rotation Compression (gzip)
 *
 * The output channels rotate their JSONL by size; this module compresses a
 * rotated file to "<path>.gz" and removes the original. Two entry points:
 *
 *   - file_compress_gzip(): synchronous, atomic (tmp + rename). Suitable for
 *     control-plane callers (file_scan_main).
 *   - file_compress_async(): one worker thread plus a bounded queue, for
 *     channels written from the data plane. Enqueue never blocks: when the
 *     queue is full the job is dropped and counted, so a slow disk cannot
 *     stall packet processing.
 *
 * Both refuse to touch a file younger than the configured minimum age: a
 * consumer (e.g. the file_scan tail) may still be reading it, and replacing
 * a file it has not finished is worse than leaving it uncompressed.
 */

#ifndef FILE_COMPRESS_H
#define FILE_COMPRESS_H

#include <stdbool.h>
#include <stdint.h>

#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Compress @p src into "<src>.gz" and remove @p src
 *
 * The destination is written as "<src>.gz.tmp" and renamed on success, so a
 * crash mid-compression never leaves a truncated ".gz" behind.
 *
 * @return DPI_SUCCESS, -DPI_ENOENT (missing source), -DPI_EIO (zlib/IO)
 */
int file_compress_gzip(const char *src);

/* ============================================================================
 * Async Compressor (data-plane channels)
 * ============================================================================ */

/**
 * @brief Start the compressor thread
 *
 * Calling it twice returns DPI_SUCCESS (the first configuration wins).
 *
 * @param queue_depth Bounded queue (0 = default 64)
 * @param min_age_s Skip files younger than this (0 = no age check)
 * @return DPI_SUCCESS or negative dpi_errno
 */
int file_compress_async_init(uint32_t queue_depth, uint32_t min_age_s);

/**
 * @brief Queue "<path>.gz" for compression; never blocks
 *
 * Dropped (and counted) when the queue is full, and skipped (counted) while
 * the file is younger than min_age_s.
 *
 * @return DPI_SUCCESS when queued, -DPI_EAGAIN when dropped/skipped
 */
int file_compress_async(const char *path);

/**
 * @brief Drain the queue and join the worker (idempotent)
 */
void file_compress_async_shutdown(void);

/** @brief Whether the queue is empty (NOT whether compression finished) */
bool file_compress_async_idle(void);

struct file_compress_stats {
    uint64_t compressed;
    uint64_t failed;
    uint64_t dropped;      /**< Queue full */
    uint64_t skipped_young;/**< Younger than min_age_s */
    uint64_t bytes_in;
    uint64_t bytes_out;
    uint32_t queued;
};

/** @brief Snapshot the counters (all zeros when never initialised) */
void file_compress_get_stats(struct file_compress_stats *out);

#ifdef __cplusplus
}
#endif

#endif /* FILE_COMPRESS_H */
