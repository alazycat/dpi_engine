/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_queue.h - Bounded FIFO for Pending File Scans
 *
 * Decouples the JSONL tail (producer callback) from the sequential
 * scan stage (consumer). A full queue signals backpressure: the tail
 * callback stops reading and events stay on disk in the restore JSONL
 * (nothing is lost, design §3).
 */

#ifndef SCAN_QUEUE_H
#define SCAN_QUEUE_H

#include <stdbool.h>
#include <stdint.h>

#include "scan.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Opaque bounded FIFO handle */
typedef struct scan_queue scan_queue_t;

/**
 * @brief Create a queue holding up to depth file contexts
 * @param depth Maximum entries (ring buffer, heap-allocated)
 * @return Queue handle or NULL on invalid depth/allocation failure
 */
scan_queue_t *scan_queue_create(uint32_t depth);

/**
 * @brief Free the queue storage
 */
void scan_queue_destroy(scan_queue_t *q);

/**
 * @brief Append one file context
 * @return true on success, false when the queue is full (backpressure)
 */
bool scan_queue_push(scan_queue_t *q, const struct scan_file_ctx *item);

/**
 * @brief Remove the oldest entry (FIFO order)
 * @return true when out was filled, false when the queue is empty
 */
bool scan_queue_pop(scan_queue_t *q, struct scan_file_ctx *out);

/**
 * @brief Current number of queued entries
 */
uint32_t scan_queue_count(const scan_queue_t *q);

/**
 * @brief Configured capacity
 */
uint32_t scan_queue_capacity(const scan_queue_t *q);

/**
 * @brief Whether the queue has reached its capacity
 */
bool scan_queue_full(const scan_queue_t *q);

#ifdef __cplusplus
}
#endif

#endif /* SCAN_QUEUE_H */
