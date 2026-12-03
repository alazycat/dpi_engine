/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_queue.c - Bounded FIFO for Pending File Scans
 */

#include <stdlib.h>
#include <string.h>

#include "scan_queue.h"
#include "dpi_errno.h"

/* ============================================================================
 * Internal State
 * ============================================================================ */

struct scan_queue {
    struct scan_file_ctx *slots;  /* ring buffer */
    uint32_t cap;
    uint32_t head;                /* oldest entry index */
    uint32_t count;
};

/* ============================================================================
 * Interface Implementation
 * ============================================================================ */

scan_queue_t *scan_queue_create(uint32_t depth)
{
    struct scan_queue *q;

    if (depth == 0) {
        return NULL;
    }

    q = calloc(1, sizeof(*q));
    if (q == NULL) {
        return NULL;
    }

    q->slots = calloc(depth, sizeof(struct scan_file_ctx));
    if (q->slots == NULL) {
        free(q);
        return NULL;
    }
    q->cap = depth;
    q->head = 0;
    q->count = 0;

    return q;
}

void scan_queue_destroy(scan_queue_t *q)
{
    if (q == NULL) {
        return;
    }
    free(q->slots);
    free(q);
}

bool scan_queue_push(scan_queue_t *q, const struct scan_file_ctx *item)
{
    if (q == NULL || item == NULL || q->count >= q->cap) {
        return false;
    }

    q->slots[(q->head + q->count) % q->cap] = *item;
    q->count++;

    return true;
}

bool scan_queue_pop(scan_queue_t *q, struct scan_file_ctx *out)
{
    if (q == NULL || out == NULL || q->count == 0) {
        return false;
    }

    *out = q->slots[q->head];
    q->head = (q->head + 1) % q->cap;
    q->count--;

    return true;
}

uint32_t scan_queue_count(const scan_queue_t *q)
{
    return (q != NULL) ? q->count : 0;
}

uint32_t scan_queue_capacity(const scan_queue_t *q)
{
    return (q != NULL) ? q->cap : 0;
}

bool scan_queue_full(const scan_queue_t *q)
{
    return (q != NULL) ? (q->count >= q->cap) : false;
}
