/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * metadata_output.h - Structured Metadata JSONL Output
 */

#ifndef METADATA_OUTPUT_H
#define METADATA_OUTPUT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "common/output_sink.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Constants
 * ============================================================================ */

/** Maximum worker channels (must match primary worker count upper bound) */
#define METADATA_OUTPUT_MAX_WORKERS 64

/* ============================================================================
 * Metadata Output Interface
 * ============================================================================ */

/**
 * @brief Initialize per-worker JSONL output files
 *
 * Opens one file per worker: <dir>/metadata_w<id>_<timestamp>.jsonl.
 * Each worker writes only its own file, so no locking is required on
 * the data plane. Not configured (dir NULL or empty) is not an error:
 * output stays disabled.
 *
 * When rotate_bytes is non-zero, a channel whose written size would
 * exceed the threshold is rotated before the offending record: the
 * current file is flushed and closed, and writing continues in
 * <dir>/metadata_w<id>_<timestamp>.r<seq>.jsonl (seq starting at 1).
 * If opening the next file fails, the channel disables itself.
 *
 * @param dir Output directory (must exist)
 * @param num_workers Number of worker channels
 * @param rotate_bytes Size threshold per file in bytes (0 = no rotation)
 * @return DPI_SUCCESS on success (including disabled), negative on failure
 */
int metadata_output_init(const char *dir, uint32_t num_workers,
                         uint64_t rotate_bytes);

/**
 * @brief Select the transport before init (default: per-worker files)
 *
 * Without an explicit call the sink uses the file backend when @p dir is
 * set, which is the historical behaviour. Call this before
 * metadata_output_init() to send the same events to syslog instead.
 */
void metadata_output_set_backend(enum output_backend backend,
                                 const char *syslog_target,
                                 const char *syslog_tag, int facility);

/**
 * @brief gzip rotated JSONL files (must be called after init)
 *
 * Rotation happens in the data plane, so compression runs on the shared
 * background compressor and never blocks a worker.
 */
void metadata_output_set_compress(bool enabled);

/**
 * @brief Write one metadata record (already JSON-encoded) for a worker
 *
 * Appends the record as a single line. Channel write failures close the
 * channel and warn once; subsequent writes are no-ops.
 *
 * @param worker_id Worker channel (ignored if out of range/disabled)
 * @param json JSON record without trailing newline
 */
void metadata_output_write(uint32_t worker_id, const char *json);

/**
 * @brief Flush a worker's output channel
 * @param worker_id Worker channel
 */
void metadata_output_flush(uint32_t worker_id);

/**
 * @brief Flush all worker channels
 */
void metadata_output_flush_all(void);

/**
 * @brief Flush and close all channels
 */
void metadata_output_cleanup(void);

/**
 * @brief Check whether structured output is enabled
 */
bool metadata_output_enabled(void);

/**
 * @brief Query the output file path of a worker channel
 * @param worker_id Worker channel
 * @param buf Output buffer
 * @param size Buffer size
 * @return true if the path was written to buf
 */
bool metadata_output_get_path(uint32_t worker_id, char *buf, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* METADATA_OUTPUT_H */
