/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * fr_stream.c - TCP Stream Reassembly Implementation with Window Management
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fr_stream.h"
#include "../common/log.h"
#include "../common/utils.h"
#include "../include/dpi_const.h"

/* ============================================================================
 * Internal Definitions
 * ============================================================================ */

/** Maximum number of out-of-order segments */
#define MAX_OOO_SEGMENTS    64

/** Duplicate ACK threshold for fast retransmit (RFC 5681) */
#define DUP_ACK_THRESHOLD   3

/** Default receive window (max uint16_t value for TCP header) */
#define DEFAULT_RCV_WND     65535

/** Maximum window scale (RFC 7323) */
#define MAX_WINDOW_SCALE    14

/** Zero window probe timeout (seconds) */
#define ZERO_WND_TIMEOUT    10

/* Memory allocation - use standard C functions */
static void *fr_malloc(size_t size) { return malloc(size); }
static void *fr_zalloc(size_t size) { return calloc(1, size); }
static void fr_free(void *ptr) { free(ptr); }

/**
 * @brief Out-of-order segment
 */
struct ooo_segment {
    uint32_t seq;
    uint32_t len;
    bool is_retransmit;
    uint8_t *data;
    struct ooo_segment *next;
};

/**
 * @brief TCP stream structure
 */
struct tcp_stream {
    struct flow_key key;

    /* Reassembly state */
    uint8_t *buffer;
    uint32_t buffer_size;
    uint32_t data_len;

    /* Sequence tracking */
    uint32_t next_seq_expected;
    uint32_t initial_seq;
    bool seq_initialized;

    /* Window management */
    struct tcp_window window;

    /* ACK tracking for fast retransmit */
    struct ack_tracker ack_tracker;

    /* Out-of-order segments */
    struct ooo_segment *ooo_list;
    uint32_t ooo_count;

    /* TCP state machine */
    tcp_state_t tcp_state;
    uint8_t last_flags;

    /* Statistics */
    struct tcp_stats stats;

    /* State */
    bool fin_received;
    bool closed;

    /* Callbacks */
    fr_callback_t fr_callback;
    void *fr_user_data;
    wnd_callback_t wnd_callback;
    void *wnd_user_data;
};

/* Global stream table */
#define MAX_STREAMS     10000
static struct tcp_stream *g_streams[MAX_STREAMS];
static uint32_t g_stream_count = 0;

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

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

static void free_ooo_list(struct ooo_segment *list)
{
    struct ooo_segment *seg, *next;
    for (seg = list; seg != NULL; seg = next) {
        next = seg->next;
        fr_free(seg->data);
        fr_free(seg);
    }
}

static bool is_retransmit(struct tcp_stream *stream, uint32_t seq)
{
    return seq < stream->next_seq_expected;
}

/**
 * @brief Apply window scale factor
 */
static uint32_t scale_window(uint32_t wnd, uint8_t scale)
{
    if (scale == 0 || wnd == 0) {
        return wnd;
    }
    /* Shift left, but cap at max value */
    if (scale > 16) {
        scale = 16;
    }
    uint64_t scaled = (uint64_t)wnd << scale;
    return scaled > UINT32_MAX ? UINT32_MAX : (uint32_t)scaled;
}

/**
 * @brief Process window update (RFC 793 Section 3.3)
 */
static wnd_result_t process_window_update(struct tcp_stream *stream,
                                           uint32_t ack,
                                           uint32_t wnd,
                                           uint32_t seq)
{
    struct tcp_window *w = &stream->window;
    wnd_result_t result = WND_RESULT_NONE;
    uint32_t scaled_wnd;

    /* Apply window scaling */
    if (w->scale.negotiated) {
        scaled_wnd = scale_window(wnd, w->scale.send_scale);
    } else {
        scaled_wnd = wnd;
    }

    /* Check for stale window update */
    if (seq < w->snd_wl1 || (seq == w->snd_wl1 && ack < w->snd_wl2)) {
        LOG_DEBUG("Stale window update: seq=%u wl1=%u ack=%u wl2=%u",
                  seq, w->snd_wl1, ack, w->snd_wl2);
        return WND_RESULT_STALE;
    }

    /* Check for window shrinkage (shouldn't happen, but track it) */
    if (scaled_wnd < w->snd_wnd && w->snd_wnd > 0) {
        LOG_WARN("Window shrunk: old=%u new=%u", w->snd_wnd, scaled_wnd);
        result = WND_RESULT_SHRINK;
    }

    /* Check for zero window */
    if (scaled_wnd == 0 && w->snd_wnd > 0) {
        LOG_DEBUG("%s", "Zero window detected");
        w->zero_wnd_count++;
        w->zero_wnd_time = (uint32_t)time(NULL);
        stream->stats.zero_windows++;
        result = WND_RESULT_ZERO;
    } else if (scaled_wnd > 0 && w->snd_wnd == 0) {
        LOG_DEBUG("Window opened from zero: %u", scaled_wnd);
        result = WND_RESULT_OPEN;
    } else if (scaled_wnd != w->snd_wnd) {
        result = WND_RESULT_UPDATE;
    }

    /* Update window state */
    w->snd_wnd = scaled_wnd;
    w->snd_wl1 = seq;
    w->snd_wl2 = ack;

    /* Track max window seen */
    if (scaled_wnd > w->max_snd_wnd) {
        w->max_snd_wnd = scaled_wnd;
    }

    stream->stats.window_updates++;

    return result;
}

static fr_result_t detect_duplicate_ack(struct tcp_stream *stream,
                                         uint32_t ack_num,
                                         uint8_t flags,
                                         uint16_t wnd)
{
    struct ack_tracker *at = &stream->ack_tracker;

    if (!(flags & TCP_FLAG_ACK)) {
        return FR_RESULT_NONE;
    }

    /* Check for duplicate ACK with same window */
    if (ack_num == at->last_ack_num && wnd == stream->window.snd_wnd) {
        at->dup_ack_count++;

        LOG_DEBUG("Duplicate ACK: ack=%u count=%u", ack_num, at->dup_ack_count);

        if (at->dup_ack_count >= DUP_ACK_THRESHOLD && !at->in_recovery) {
            at->in_recovery = true;
            at->recover_seq = stream->next_seq_expected;

            LOG_WARN("Fast retransmit detected: ack=%u seq=%u",
                     ack_num, stream->next_seq_expected);

            stream->stats.fast_rexmits++;
            return FR_RESULT_FAST_REXMIT;
        }

        return FR_RESULT_DUP_ACK;
    } else if (ack_num > at->last_ack_num) {
        at->last_ack_num = ack_num;
        at->dup_ack_count = 0;

        if (at->in_recovery && ack_num >= at->recover_seq) {
            at->in_recovery = false;
            LOG_DEBUG("Fast recovery complete: ack=%u", ack_num);
        }
    }

    return FR_RESULT_NONE;
}

static int insert_ooo_segment(struct tcp_stream *stream,
                               uint32_t seq, const uint8_t *data,
                               uint32_t len, bool is_retransmit)
{
    struct ooo_segment *seg, *prev, *curr;

    if (stream->ooo_count >= MAX_OOO_SEGMENTS) {
        LOG_WARN("%s", "Too many OOO segments, dropping");
        return -DPI_EOVERFLOW;
    }

    seg = fr_zalloc(sizeof(struct ooo_segment));
    if (seg == NULL) {
        return -DPI_ENOMEM;
    }

    seg->data = fr_malloc(len);
    if (seg->data == NULL) {
        fr_free(seg);
        return -DPI_ENOMEM;
    }

    memcpy(seg->data, data, len);
    seg->seq = seq;
    seg->len = len;
    seg->is_retransmit = is_retransmit;

    prev = NULL;
    for (curr = stream->ooo_list; curr != NULL; prev = curr, curr = curr->next) {
        if (seq < curr->seq) break;
    }

    seg->next = curr;
    if (prev == NULL) {
        stream->ooo_list = seg;
    } else {
        prev->next = seg;
    }

    stream->ooo_count++;
    stream->stats.ooo_segments++;

    LOG_DEBUG("Added OOO segment: seq=%u len=%u", seq, len);
    return DPI_SUCCESS;
}

static void process_ooo_segments(struct tcp_stream *stream)
{
    struct ooo_segment *seg;
    uint32_t copy_len;

    while ((seg = stream->ooo_list) != NULL) {
        if (seg->seq == stream->next_seq_expected) {
            stream->ooo_list = seg->next;
            stream->ooo_count--;

            if (seg->is_retransmit) {
                stream->stats.rxmit_segments++;
            }

            if (stream->data_len + seg->len <= stream->buffer_size) {
                memcpy(stream->buffer + stream->data_len, seg->data, seg->len);
                stream->data_len += seg->len;
                stream->next_seq_expected += seg->len;
            } else {
                LOG_WARN("%s", "Buffer overflow");
                copy_len = stream->buffer_size - stream->data_len;
                if (copy_len > 0) {
                    memcpy(stream->buffer + stream->data_len, seg->data, copy_len);
                    stream->data_len = stream->buffer_size;
                }
            }

            fr_free(seg->data);
            fr_free(seg);
        } else if (seg->seq < stream->next_seq_expected) {
            stream->ooo_list = seg->next;
            stream->ooo_count--;
            fr_free(seg->data);
            fr_free(seg);
        } else {
            break;
        }
    }
}

static void update_tcp_state(struct tcp_stream *stream, uint8_t flags)
{
    stream->last_flags = flags;

    switch (stream->tcp_state) {
    case TCP_STATE_CLOSED:
        if (flags & TCP_FLAG_SYN) {
            stream->tcp_state = (flags & TCP_FLAG_ACK) ?
                                TCP_STATE_SYN_RECEIVED : TCP_STATE_SYN_SENT;
        }
        break;
    case TCP_STATE_SYN_SENT:
        if (flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) {
            stream->tcp_state = TCP_STATE_ESTABLISHED;
        }
        break;
    case TCP_STATE_SYN_RECEIVED:
        if (flags & TCP_FLAG_ACK) {
            stream->tcp_state = TCP_STATE_ESTABLISHED;
        }
        break;
    case TCP_STATE_ESTABLISHED:
        if (flags & TCP_FLAG_FIN) {
            stream->fin_received = true;
            stream->tcp_state = TCP_STATE_FIN_WAIT_1;
        } else if (flags & TCP_FLAG_RST) {
            stream->tcp_state = TCP_STATE_CLOSED;
            stream->closed = true;
        }
        break;
    case TCP_STATE_FIN_WAIT_1:
        if (flags & TCP_FLAG_ACK) {
            stream->tcp_state = (flags & TCP_FLAG_FIN) ?
                                TCP_STATE_TIME_WAIT : TCP_STATE_FIN_WAIT_2;
        }
        break;
    case TCP_STATE_FIN_WAIT_2:
        if (flags & TCP_FLAG_FIN) {
            stream->tcp_state = TCP_STATE_TIME_WAIT;
        }
        break;
    default:
        break;
    }
}

static void invoke_fr_callback(struct tcp_stream *stream,
                                fr_result_t result, uint32_t seq)
{
    if (stream->fr_callback) {
        stream->fr_callback(stream, result, seq, stream->fr_user_data);
    }
}

static void invoke_wnd_callback(struct tcp_stream *stream,
                                 wnd_result_t result, uint32_t window)
{
    if (stream->wnd_callback) {
        stream->wnd_callback(stream, result, window, stream->wnd_user_data);
    }
}

/* ============================================================================
 * Public Functions
 * ============================================================================ */

int fr_stream_init(void)
{
    memset(g_streams, 0, sizeof(g_streams));
    g_stream_count = 0;
    LOG_DEBUG("%s", "Stream reassembly initialized");
    return DPI_SUCCESS;
}

struct tcp_stream *fr_stream_create(const struct flow_key *key)
{
    struct tcp_stream *stream;
    uint32_t i;

    if (key == NULL) return NULL;

    stream = find_stream(key);
    if (stream != NULL) return stream;

    for (i = 0; i < MAX_STREAMS; i++) {
        if (g_streams[i] == NULL) break;
    }

    if (i >= MAX_STREAMS) {
        LOG_ERROR("%s", "Stream table full");
        return NULL;
    }

    stream = fr_zalloc(sizeof(struct tcp_stream));
    if (stream == NULL) {
        LOG_ERROR("%s", "Failed to allocate stream");
        return NULL;
    }

    stream->buffer = fr_zalloc(DPI_FILE_BUFFER_SIZE);
    if (stream->buffer == NULL) {
        fr_free(stream);
        return NULL;
    }

    memcpy(&stream->key, key, sizeof(struct flow_key));
    stream->buffer_size = DPI_FILE_BUFFER_SIZE;
    stream->data_len = 0;
    stream->next_seq_expected = 0;
    stream->seq_initialized = false;
    stream->ooo_list = NULL;
    stream->ooo_count = 0;
    stream->tcp_state = TCP_STATE_CLOSED;
    stream->last_flags = 0;
    stream->fin_received = false;
    stream->closed = false;

    /* Initialize window state */
    memset(&stream->window, 0, sizeof(stream->window));
    stream->window.rcv_wnd = DEFAULT_RCV_WND;
    stream->window.max_rcv_wnd = DEFAULT_RCV_WND;
    stream->window.snd_wnd = DEFAULT_RCV_WND;  /* Assume peer has default window */

    memset(&stream->ack_tracker, 0, sizeof(stream->ack_tracker));
    memset(&stream->stats, 0, sizeof(stream->stats));

    g_streams[i] = stream;
    g_stream_count++;

    LOG_DEBUG("Created stream: total=%u", g_stream_count);
    return stream;
}

void fr_stream_destroy(struct tcp_stream *stream)
{
    uint32_t i;

    if (stream == NULL) return;

    for (i = 0; i < MAX_STREAMS; i++) {
        if (g_streams[i] == stream) {
            g_streams[i] = NULL;
            g_stream_count--;
            break;
        }
    }

    free_ooo_list(stream->ooo_list);
    fr_free(stream->buffer);
    fr_free(stream);

    LOG_DEBUG("Destroyed stream, remaining=%u", g_stream_count);
}

int fr_stream_process_full(struct tcp_stream *stream,
                            const uint8_t *data,
                            uint32_t len,
                            uint32_t seq,
                            uint32_t ack,
                            uint8_t flags,
                            uint16_t wnd)
{
    uint32_t copy_len;
    fr_result_t fr_result;
    wnd_result_t wnd_result;
    bool retransmit = false;

    if (stream == NULL || (len > 0 && data == NULL)) {
        return -DPI_EINVAL;
    }

    if (stream->closed) {
        return -DPI_EINVAL;
    }

    update_tcp_state(stream, flags);

    stream->stats.segments_in++;
    stream->stats.total_bytes += len;

    /* Process window update */
    if (flags & TCP_FLAG_ACK) {
        wnd_result = process_window_update(stream, ack, wnd, seq);
        invoke_wnd_callback(stream, wnd_result, stream->window.snd_wnd);
    }

    /* Detect duplicate ACK */
    fr_result = detect_duplicate_ack(stream, ack, flags, wnd);
    if (fr_result == FR_RESULT_FAST_REXMIT) {
        invoke_fr_callback(stream, FR_RESULT_FAST_REXMIT, seq);
    } else if (fr_result == FR_RESULT_DUP_ACK) {
        stream->stats.dup_acks++;
        invoke_fr_callback(stream, FR_RESULT_DUP_ACK, seq);
    }

    /* Update receive window tracking */
    if (flags & TCP_FLAG_SYN) {
        /* SYN: initialize sequence */
        stream->window.rcv_nxt = seq + 1;
    }

    if (flags & TCP_FLAG_RST) {
        stream->closed = true;
        stream->tcp_state = TCP_STATE_CLOSED;
        return DPI_SUCCESS;
    }

    if (len == 0) {
        return DPI_SUCCESS;
    }

    if (!stream->seq_initialized) {
        stream->initial_seq = seq;
        stream->next_seq_expected = seq;
        stream->seq_initialized = true;
        LOG_DEBUG("Stream initialized: seq=%u", seq);
    }

    retransmit = is_retransmit(stream, seq);
    if (retransmit) {
        stream->stats.retransmits++;
        stream->stats.rxmit_segments++;
        invoke_fr_callback(stream, FR_RESULT_RETRANSMIT, seq);
    }

    if (seq != stream->next_seq_expected) {
        if (seq < stream->next_seq_expected) {
            return DPI_SUCCESS;  /* Duplicate */
        }
        invoke_fr_callback(stream, FR_RESULT_OOO_DATA, seq);
        return insert_ooo_segment(stream, seq, data, len, retransmit);
    }

    if (stream->data_len + len <= stream->buffer_size) {
        memcpy(stream->buffer + stream->data_len, data, len);
        stream->data_len += len;
        stream->next_seq_expected = seq + len;
    } else {
        copy_len = stream->buffer_size - stream->data_len;
        if (copy_len > 0) {
            memcpy(stream->buffer + stream->data_len, data, copy_len);
            stream->data_len = stream->buffer_size;
        }
        stream->next_seq_expected = seq + len;
    }

    process_ooo_segments(stream);
    return DPI_SUCCESS;
}

int fr_stream_process_tcp(struct tcp_stream *stream,
                           const uint8_t *data,
                           uint32_t len,
                           uint32_t seq,
                           uint32_t ack,
                           uint8_t flags)
{
    /* Legacy API with default window */
    return fr_stream_process_full(stream, data, len, seq, ack, flags, DEFAULT_RCV_WND);
}

int fr_stream_process(struct tcp_stream *stream,
                       const uint8_t *data,
                       uint32_t len,
                       uint32_t seq)
{
    return fr_stream_process_tcp(stream, data, len, seq, 0, TCP_FLAG_ACK);
}

int fr_stream_get_data(struct tcp_stream *stream,
                        uint8_t **data,
                        uint32_t *len)
{
    if (stream == NULL || data == NULL || len == NULL) {
        return -DPI_EINVAL;
    }
    *data = stream->buffer;
    *len = stream->data_len;
    return DPI_SUCCESS;
}

/* ============================================================================
 * Window Management API
 * ============================================================================ */

void fr_stream_set_window_scale(struct tcp_stream *stream,
                                  uint8_t send_scale,
                                  uint8_t recv_scale)
{
    if (stream == NULL) return;

    if (send_scale > MAX_WINDOW_SCALE) send_scale = MAX_WINDOW_SCALE;
    if (recv_scale > MAX_WINDOW_SCALE) recv_scale = MAX_WINDOW_SCALE;

    stream->window.scale.send_scale = send_scale;
    stream->window.scale.recv_scale = recv_scale;
    stream->window.scale.negotiated = true;

    LOG_DEBUG("Window scale set: send=%u recv=%u", send_scale, recv_scale);
}

uint32_t fr_stream_get_send_window(struct tcp_stream *stream)
{
    if (stream == NULL) return 0;
    return stream->window.snd_wnd;
}

uint32_t fr_stream_get_recv_window(struct tcp_stream *stream)
{
    if (stream == NULL) return 0;
    return stream->window.rcv_wnd;
}

bool fr_stream_window_closed(struct tcp_stream *stream)
{
    return stream != NULL && stream->window.snd_wnd == 0;
}

uint32_t fr_stream_get_usable_window(struct tcp_stream *stream)
{
    if (stream == NULL) return 0;
    return stream->window.snd_wnd;
}

void fr_stream_get_window_state(struct tcp_stream *stream,
                                  struct tcp_window *wnd)
{
    if (stream != NULL && wnd != NULL) {
        memcpy(wnd, &stream->window, sizeof(*wnd));
    }
}

void fr_stream_set_window_callback(struct tcp_stream *stream,
                                     wnd_callback_t callback,
                                     void *user_data)
{
    if (stream != NULL) {
        stream->wnd_callback = callback;
        stream->wnd_user_data = user_data;
    }
}

wnd_result_t fr_stream_process_window_update(struct tcp_stream *stream,
                                              uint32_t ack,
                                              uint32_t wnd,
                                              uint32_t seq)
{
    if (stream == NULL) return WND_RESULT_NONE;
    return process_window_update(stream, ack, wnd, seq);
}

/* ============================================================================
 * Fast Retransmit API
 * ============================================================================ */

void fr_stream_set_callback(struct tcp_stream *stream,
                             fr_callback_t callback,
                             void *user_data)
{
    if (stream != NULL) {
        stream->fr_callback = callback;
        stream->fr_user_data = user_data;
    }
}

tcp_state_t fr_stream_get_state(struct tcp_stream *stream)
{
    return stream != NULL ? stream->tcp_state : TCP_STATE_CLOSED;
}

void fr_stream_get_stats(struct tcp_stream *stream,
                          struct tcp_stats *stats)
{
    if (stream != NULL && stats != NULL) {
        memcpy(stats, &stream->stats, sizeof(*stats));
    }
}

bool fr_stream_has_fast_rexmit(struct tcp_stream *stream)
{
    return stream != NULL && stream->stats.fast_rexmits > 0;
}

uint32_t fr_stream_dup_ack_count(struct tcp_stream *stream)
{
    return stream != NULL ? stream->ack_tracker.dup_ack_count : 0;
}

void fr_stream_reset_fr_state(struct tcp_stream *stream)
{
    if (stream != NULL) {
        stream->ack_tracker.dup_ack_count = 0;
        stream->ack_tracker.in_recovery = false;
        stream->ack_tracker.recover_seq = 0;
    }
}
