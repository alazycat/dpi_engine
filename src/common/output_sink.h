/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * output_sink.h - Pluggable Event Sink (JSONL file, syslog)
 *
 * Design: docs/OUTPUT_BACKENDS.md
 *
 * The engine produces JSONL events on three channels (metadata, audit,
 * scan). They all used to write their own per-worker files with their own
 * rotation/compression code; this module is the single place where an
 * event leaves the process, with the transport behind a small backend
 * interface:
 *
 *   file    one JSONL file per worker (<dir>/<prefix>_w<i>_<ts>.jsonl),
 *           size rotation, optional gzip of rotated files (background
 *           thread, never blocks the writer)
 *   syslog  RFC 5424 over a unix datagram (/dev/log by default), UDP or
 *           TCP (octet-counted). The JSON event is the MSG field.
 *
 * Rules that hold for every backend:
 *
 * - Never block the caller. Writes come from the worker that owns the
 *   flow, so a full socket queue or a broken connection is counted and
 *   dropped, never awaited.
 * - No allocation and no locking on the write path (one slot per worker).
 * - A backend that cannot be set up fails loudly at create time (file) or
 *   degrades to counted drops (syslog), and never invalidates detection.
 *
 * Kafka is intentionally not implemented here: it needs librdkafka, which
 * the reference build environment does not have, so it could not be
 * compiled or tested. docs/OUTPUT_BACKENDS.md records the contract a
 * kafka backend has to satisfy (and why it must be a queue + producer
 * thread rather than an inline write).
 */

#ifndef OUTPUT_SINK_H
#define OUTPUT_SINK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Longest single event we accept (longer lines are dropped and counted) */
#define OUTPUT_SINK_MAX_LINE    8000

/** Per-worker file path buffer size */
#define OUTPUT_SINK_PATH_LEN    512

/* ============================================================================
 * Configuration
 * ============================================================================ */

enum output_backend {
    OUTPUT_BACKEND_NONE = 0,    /**< Sink disabled: writes return -DPI_ENOTSUP */
    OUTPUT_BACKEND_FILE,        /**< Per-worker JSONL files */
    OUTPUT_BACKEND_SYSLOG,      /**< RFC 5424 to a local or remote collector */
};

struct output_sink_syslog {
    /**
     * collector target:
     *   ""              local /dev/log (unix datagram)
     *   "unix:<path>"   unix datagram at <path>
     *   "udp:<host>:<port>"  UDP (default port 514)
     *   "tcp:<host>:<port>"  TCP, octet-counted framing
     */
    const char *target;
    const char *tag;        /**< APP-NAME prefix (default "dpi_engine") */
    int facility;           /**< LOG_LOCAL0..LOG_LOCAL7 (default LOG_LOCAL0) */
};

struct output_sink_config {
    enum output_backend backend;
    /** Channel name: used as the syslog MSGID and in the file prefix */
    const char *channel;
    /** File backend: file name prefix (<dir>/<prefix>_w<i>_<ts>.jsonl) */
    const char *file_prefix;
    const char *dir;        /**< File backend: output directory */
    uint64_t rotate_bytes;  /**< File backend: rotate at this size (0 = never) */
    bool compress;          /**< File backend: gzip rotated files */
    uint32_t compress_min_age_s;
    struct output_sink_syslog syslog;
    uint32_t num_workers;   /**< One slot per worker */
};

struct output_sink;

struct output_sink_stats {
    uint64_t events;        /**< Successfully handed to the backend */
    uint64_t bytes;
    uint64_t errors;        /**< Write/format failures */
    uint64_t dropped;       /**< Not delivered (queue full, broken socket) */
    uint64_t reconnects;    /**< TCP: connection attempts after a failure */
    uint32_t workers;
};

/* ============================================================================
 * Interface
 * ============================================================================ */

/**
 * @brief Create a sink
 *
 * @param cfg Configuration (backend, channel and worker count are required)
 * @return Sink handle, or NULL on invalid arguments/allocation failure or
 *         when the file backend cannot open its channels
 */
struct output_sink *output_sink_create(const struct output_sink_config *cfg);

/** @brief Flush and release a sink (NULL is a no-op) */
void output_sink_destroy(struct output_sink *sink);

/** @brief True when the sink accepts writes */
bool output_sink_enabled(const struct output_sink *sink);

/**
 * @brief Hand one event to the sink
 *
 * A trailing '\n' is added when @p len does not end with one, so callers
 * can pass a formatted JSON string without caring about the terminator.
 *
 * @param worker Worker slot (0..num_workers-1)
 * @return DPI_SUCCESS, -DPI_ENOTSUP (disabled), -DPI_EINVAL (bad args or
 *         worker out of range), -DPI_EOVERFLOW (line too long),
 *         -DPI_EIO (backend write failure)
 */
int output_sink_write(struct output_sink *sink, uint32_t worker,
                      const char *line, size_t len);

/**
 * @brief Current file path of one worker slot (file backend)
 *
 * Useful for operators and tests ("where is this channel writing?").
 *
 * @return true when the slot has a path
 */
bool output_sink_worker_path(const struct output_sink *sink, uint32_t worker,
                             char *buf, size_t size);

/** @brief Flush every worker's buffer (use from the single-threaded paths) */
void output_sink_flush(struct output_sink *sink);

/**
 * @brief Flush one worker's buffer
 *
 * Only the owning worker may call this: the file backend keeps one stdio
 * FILE per worker, and flushing another thread's FILE is a data race.
 */
void output_sink_flush_worker(struct output_sink *sink, uint32_t worker);

/** @brief Snapshot the counters */
void output_sink_get_stats(const struct output_sink *sink,
                           struct output_sink_stats *out);

/** @brief Backend name for logs and events ("file", "syslog", "none") */
const char *output_sink_backend_name(enum output_backend backend);

/** @brief Parse "file" / "syslog" / "none" (case-insensitive) */
enum output_backend output_sink_backend_parse(const char *name);

#ifdef __cplusplus
}
#endif

#endif /* OUTPUT_SINK_H */
