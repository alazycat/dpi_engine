/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * fr_stream.c - TCP Stream Reassembly Implementation
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rte_malloc.h>

#include "fr_stream.h"
#include "../common/log.h"
#include "../common/utils.h"
#include "../include/dpi_const.h"

/* ============================================================================
 * Internal Definitions
 * ============================================================================ */

/** Maximum number of out-of-order segments */
#define MAX_OOO_SEGMENTS    64

/** Maximum reassembly buffer size (1MB) */
#define MAX_REASM_BUFFER    (1024 * 1024)

/**
 * @brief Out-of-order segment
 */
struct ooo_segment {
    uint32_t seq;           /**< Sequence number */
    uint32_t len;           /**< Data length */
    uint8_t *data;          /**< Segment data */
    struct ooo_segment *next;
};

/**
 * @brief TCP stream structure
 */
struct tcp_stream {
    struct flow_key key;        /**< Flow identifier */

    /* Reassembly state */
    uint8_t *buffer;            /**< Reassembly buffer */
    uint32_t buffer_size;       /**< Buffer capacity */
    uint32_t data_len;          /**< Current data length */

    /* Sequence tracking */
    uint32_t next_seq_expected; /**< Next expected sequence number */
    uint32_t initial_seq;       /**< Initial sequence number */
    bool seq_initialized;       /**< Sequence initialized flag */

    /* Out-of-order segments */
    struct ooo_segment *ooo_list;   /**< Out-of-order segment list */
    uint32_t ooo_count;             /**< OOO segment count */

    /* Statistics */
    uint64_t total_bytes;       /**< Total bytes received */
    uint32_t segments_processed;/**< Segments processed */
    uint32_t ooo_segments;      /**< Out-of-order segments */

    /* State */
    bool fin_received;          /**< FIN flag received */
    bool closed;                /**< Stream closed */
};

/* Global stream table for lookup */
#define MAX_STREAMS     10000
static struct tcp_stream *g_streams[MAX_STREAMS];
static uint32_t g_stream_count = 0;

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

/**
 * @brief Find stream by flow key
 */
static struct tcp_stream *find_stream(const struct flow_key *key)
{
    uint32_t i;

    for (i = 0; i < g_stream_count; i++) {
        if (g_streams[i] != NULL &&
            memcmp(&g_streams[i]->key, key, sizeof(struct flow_key)) == 0) {
            return g_streams[i];
        }
    }

    return NULL;
}

/**
 * @brief Free out-of-order segment list
 */
static void free_ooo_list(struct ooo_segment *list)
{
    struct ooo_segment *seg, *next;

    for (seg = list; seg != NULL; seg = next) {
        next = seg->next;
        rte_free(seg->data);
        rte_free(seg);
    }
}

/**
 * @brief Insert segment into OOO list (sorted by sequence)
 */
static int insert_ooo_segment(struct tcp_stream *stream,
                               uint32_t seq, const uint8_t *data, uint32_t len)
{
    struct ooo_segment *seg, *prev, *curr;

    if (stream->ooo_count >= MAX_OOO_SEGMENTS) {
        LOG_WARN("Too many OOO segments for stream, dropping");
        return -DPI_EOVERFLOW;
    }

    /* Allocate segment */
    seg = rte_zmalloc("ooo_seg", sizeof(struct ooo_segment), 0);
    if (seg == NULL) {
        return -DPI_ENOMEM;
    }

    seg->data = rte_malloc("ooo_data", len, 0);
    if (seg->data == NULL) {
        rte_free(seg);
        return -DPI_ENOMEM;
    }

    memcpy(seg->data, data, len);
    seg->seq = seq;
    seg->len = len;

    /* Insert sorted by sequence number */
    prev = NULL;
    for (curr = stream->ooo_list; curr != NULL; prev = curr, curr = curr->next) {
        if (seq < curr->seq) {
            break;
        }
    }

    seg->next = curr;
    if (prev == NULL) {
        stream->ooo_list = seg;
    } else {
        prev->next = seg;
    }

    stream->ooo_count++;
    stream->ooo_segments++;

    LOG_DEBUG("Added OOO segment: seq=%u len=%u", seq, len);

    return DPI_SUCCESS;
}

/**
 * @brief Process out-of-order segments that can now be delivered
 */
static void process_ooo_segments(struct tcp_stream *stream)
{
    struct ooo_segment *seg;
    uint32_t copy_len;

    while ((seg = stream->ooo_list) != NULL) {
        /* Check if this segment is next in sequence */
        if (seg->seq == stream->next_seq_expected) {
            /* Remove from list */
            stream->ooo_list = seg->next;
            stream->ooo_count--;

            /* Copy to buffer */
            if (stream->data_len + seg->len <= stream->buffer_size) {
                memcpy(stream->buffer + stream->data_len, seg->data, seg->len);
                stream->data_len += seg->len;
                stream->next_seq_expected += seg->len;
            } else {
                LOG_WARN("Stream buffer overflow, truncating");
                copy_len = stream->buffer_size - stream->data_len;
                if (copy_len > 0) {
                    memcpy(stream->buffer + stream->data_len, seg->data, copy_len);
                    stream->data_len = stream->buffer_size;
                }
            }

            /* Free segment */
            rte_free(seg->data);
            rte_free(seg);
        } else if (seg->seq < stream->next_seq_expected) {
            /* Duplicate or overlapping segment, skip it */
            LOG_DEBUG("Skipping duplicate segment: seq=%u expected=%u",
                      seg->seq, stream->next_seq_expected);
            stream->ooo_list = seg->next;
            stream->ooo_count--;
            rte_free(seg->data);
            rte_free(seg);
        } else {
            /* Next segment not yet in sequence, stop */
            break;
        }
    }
}

/* ============================================================================
 * Public Functions
 * ============================================================================ */

int fr_stream_init(void)
{
    memset(g_streams, 0, sizeof(g_streams));
    g_stream_count = 0;

    LOG_DEBUG("Stream reassembly initialized");
    return DPI_SUCCESS;
}

tcp_stream_t *fr_stream_create(const struct flow_key *key)
{
    struct tcp_stream *stream;
    uint32_t i;

    if (key == NULL) {
        return NULL;
    }

    /* Check if stream already exists */
    stream = find_stream(key);
    if (stream != NULL) {
        return stream;
    }

    /* Find free slot */
    for (i = 0; i < MAX_STREAMS; i++) {
        if (g_streams[i] == NULL) {
            break;
        }
    }

    if (i >= MAX_STREAMS) {
        LOG_ERROR("Stream table full");
        return NULL;
    }

    /* Allocate stream */
    stream = rte_zmalloc("tcp_stream", sizeof(struct tcp_stream),
                          RTE_CACHE_LINE_SIZE);
    if (stream == NULL) {
        LOG_ERROR("Failed to allocate stream");
        return NULL;
    }

    /* Allocate reassembly buffer */
    stream->buffer = rte_zmalloc("stream_buffer", DPI_FILE_BUFFER_SIZE, 0);
    if (stream->buffer == NULL) {
        LOG_ERROR("Failed to allocate stream buffer");
        rte_free(stream);
        return NULL;
    }

    /* Initialize stream */
    memcpy(&stream->key, key, sizeof(struct flow_key));
    stream->buffer_size = DPI_FILE_BUFFER_SIZE;
    stream->data_len = 0;
    stream->next_seq_expected = 0;
    stream->seq_initialized = false;
    stream->ooo_list = NULL;
    stream->ooo_count = 0;
    stream->total_bytes = 0;
    stream->segments_processed = 0;
    stream->ooo_segments = 0;
    stream->fin_received = false;
    stream->closed = false;

    g_streams[i] = stream;
    g_stream_count++;

    LOG_DEBUG("Created stream: total=%u", g_stream_count);

    return stream;
}

void fr_stream_destroy(tcp_stream_t *stream)
{
    uint32_t i;

    if (stream == NULL) {
        return;
    }

    /* Find and remove from table */
    for (i = 0; i < MAX_STREAMS; i++) {
        if (g_streams[i] == stream) {
            g_streams[i] = NULL;
            g_stream_count--;
            break;
        }
    }

    /* Free resources */
    free_ooo_list(stream->ooo_list);
    rte_free(stream->buffer);
    rte_free(stream);

    LOG_DEBUG("Destroyed stream, remaining=%u", g_stream_count);
}

int fr_stream_process(tcp_stream_t *stream, const uint8_t *data,
                       uint32_t len, uint32_t seq)
{
    uint32_t copy_len;

    if (stream == NULL || data == NULL) {
        return -DPI_EINVAL;
    }

    if (stream->closed) {
        return -DPI_EINVAL;
    }

    stream->segments_processed++;
    stream->total_bytes += len;

    /* Initialize sequence on first packet */
    if (!stream->seq_initialized) {
        stream->initial_seq = seq;
        stream->next_seq_expected = seq;
        stream->seq_initialized = true;
        LOG_DEBUG("Stream initialized: seq=%u", seq);
    }

    /* Check for out-of-order */
    if (seq != stream->next_seq_expected) {
        if (seq < stream->next_seq_expected) {
            /* Duplicate or retransmission */
            LOG_DEBUG("Duplicate segment: seq=%u expected=%u",
                      seq, stream->next_seq_expected);
            return DPI_SUCCESS;
        }

        /* Out-of-order, queue it */
        LOG_DEBUG("Out-of-order segment: seq=%u expected=%u",
                  seq, stream->next_seq_expected);
        return insert_ooo_segment(stream, seq, data, len);
    }

    /* In-order segment, copy to buffer */
    if (stream->data_len + len <= stream->buffer_size) {
        memcpy(stream->buffer + stream->data_len, data, len);
        stream->data_len += len;
        stream->next_seq_expected = seq + len;
    } else {
        LOG_WARN("Stream buffer overflow, truncating");
        copy_len = stream->buffer_size - stream->data_len;
        if (copy_len > 0) {
            memcpy(stream->buffer + stream->data_len, data, copy_len);
            stream->data_len = stream->buffer_size;
        }
        stream->next_seq_expected = seq + len;
    }

    /* Process any queued out-of-order segments */
    process_ooo_segments(stream);

    return DPI_SUCCESS;
}

int fr_stream_get_data(tcp_stream_t *stream, uint8_t **data, uint32_t *len)
{
    if (stream == NULL || data == NULL || len == NULL) {
        return -DPI_EINVAL;
    }

    *data = stream->buffer;
    *len = stream->data_len;

    return DPI_SUCCESS;
}
