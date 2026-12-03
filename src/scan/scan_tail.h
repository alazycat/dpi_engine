/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_tail.h - JSONL Tail State Machine for the File Scan Pipeline
 *
 * Follows <input_dir>/file_restore_<timestamp>.jsonl written by the file
 * restore process (fr_output). Consumes only complete '\n'-terminated
 * lines and persists a resumable offset (checkpoint) after each poll.
 * Rotation is detected purely by filename order (newer timestamped file
 * appears = the old file is closed by the writer).
 */

#ifndef SCAN_TAIL_H
#define SCAN_TAIL_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Line Callback Return Codes
 * ============================================================================ */

/** Line handed over for processing (offset advances past it) */
#define SCAN_TAIL_CB_CONSUME       0
/** Unparsable line: count it and continue with the next one */
#define SCAN_TAIL_CB_SKIP          1
/** Consumer backpressure (queue full): stop reading this round; the
 *  current line is NOT consumed and reappears on the next poll */
#define SCAN_TAIL_CB_BACKPRESSURE  (-2)

/* ============================================================================
 * Types
 * ============================================================================ */

/** Opaque tail handle */
typedef struct scan_tail scan_tail_t;

/** Per-poll counters */
struct scan_tail_stats {
    uint64_t lines_total;      /**< Consumed lines (all files) */
    uint64_t parse_errors;     /**< Lines rejected via CB_SKIP */
    uint64_t files_switched;   /**< Rotations to a newer JSONL */
    uint64_t lag_bytes;        /**< Bytes behind EOF of the current file */
};

/** Per-line callback: line is NUL-terminated, len excludes '\n' */
typedef int (*scan_tail_line_fn)(void *user, const char *line, size_t len);

/* ============================================================================
 * Interface
 * ============================================================================ */

/**
 * @brief Create a tail over input_dir with an optional checkpoint
 *
 * Resume semantics: state_path holding a valid checkpoint whose file still
 * exists continues at the recorded offset; otherwise the tail starts at the
 * newest JSONL from offset 0 (events between checkpoints may be re-scanned:
 * at-least-once). state_path may be NULL to disable checkpointing.
 *
 * @param input_dir Directory holding file_restore_*.jsonl
 * @param state_path Checkpoint file (may be NULL)
 * @param cb Per-line callback
 * @param user Callback context
 * @return Tail handle or NULL on invalid arguments/OOM
 */
scan_tail_t *scan_tail_create(const char *input_dir, const char *state_path,
                              scan_tail_line_fn cb, void *user);

/**
 * @brief Destroy the tail and release resources (does not save state)
 */
void scan_tail_destroy(scan_tail_t *tail);

/**
 * @brief Run one poll round: read to EOF, invoke the callback per complete
 *        line, then persist the checkpoint
 *
 * Only complete lines are consumed: a trailing partial line is left for a
 * later poll (tolerates a crashed writer mid-write). Backpressure from the
 * callback stops the round early with the offset parked before the
 * unconsumed line.
 *
 * @return Number of lines consumed this round (>=0) or a negative dpi_errno
 */
int scan_tail_poll(scan_tail_t *tail);

/**
 * @brief Persist the checkpoint immediately (tmp file + atomic rename)
 * @return DPI_SUCCESS or negative dpi_errno (no-op success when disabled)
 */
int scan_tail_save_state(scan_tail_t *tail);

/**
 * @brief Query per-poll counters
 */
void scan_tail_get_stats(const scan_tail_t *tail, struct scan_tail_stats *out);

#ifdef __cplusplus
}
#endif

#endif /* SCAN_TAIL_H */
