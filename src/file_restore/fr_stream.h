/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * fr_stream.h - TCP Stream Reassembly Header with Window Management
 */

#ifndef FR_STREAM_H
#define FR_STREAM_H

#include <stdint.h>
#include <stdbool.h>

#include "dpi_flow_types.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * TCP State Definitions
 * ============================================================================ */

/** TCP connection states */
typedef enum tcp_state {
    TCP_STATE_CLOSED = 0,
    TCP_STATE_LISTEN,
    TCP_STATE_SYN_SENT,
    TCP_STATE_SYN_RECEIVED,
    TCP_STATE_ESTABLISHED,
    TCP_STATE_FIN_WAIT_1,
    TCP_STATE_FIN_WAIT_2,
    TCP_STATE_CLOSE_WAIT,
    TCP_STATE_CLOSING,
    TCP_STATE_LAST_ACK,
    TCP_STATE_TIME_WAIT,
} tcp_state_t;

/** TCP segment flags */
typedef enum tcp_flags {
    TCP_FLAG_FIN = 0x01,
    TCP_FLAG_SYN = 0x02,
    TCP_FLAG_RST = 0x04,
    TCP_FLAG_PSH = 0x08,
    TCP_FLAG_ACK = 0x10,
    TCP_FLAG_URG = 0x20,
} tcp_flags_t;

/* ============================================================================
 * TCP Window Management
 * ============================================================================ */

/** Window scale option (RFC 7323) */
typedef struct tcp_window_scale {
    uint8_t send_scale;     /**< Scale factor for sending */
    uint8_t recv_scale;     /**< Scale factor for receiving */
    bool negotiated;        /**< Window scaling negotiated */
} tcp_window_scale_t;

/** Sliding window state */
typedef struct tcp_window {
    uint32_t snd_una;       /**< Send unacknowledged */
    uint32_t snd_nxt;       /**< Send next */
    uint32_t snd_wnd;       /**< Send window (advertised by peer) */
    uint32_t snd_wl1;       /**< Window update seq */
    uint32_t snd_wl2;       /**< Window update ack */
    uint32_t snd_max;       /**< Max sent sequence */

    uint32_t rcv_nxt;       /**< Receive next expected */
    uint32_t rcv_wnd;       /**< Receive window */
    uint32_t rcv_up;        /**< Receive urgent pointer */

    uint32_t max_snd_wnd;   /**< Maximum send window seen */
    uint32_t max_rcv_wnd;   /**< Maximum receive window */

    uint32_t zero_wnd_count; /**< Zero window probe count */
    uint32_t zero_wnd_time;  /**< Time of zero window */

    tcp_window_scale_t scale; /**< Window scaling */
} tcp_window_t;

/** Window update result */
typedef enum wnd_result {
    WND_RESULT_NONE = 0,        /**< No window change */
    WND_RESULT_UPDATE,          /**< Window updated */
    WND_RESULT_SHRINK,         /**< Window shrunk (warning) */
    WND_RESULT_ZERO,           /**< Zero window */
    WND_RESULT_OPEN,           /**< Window opened from zero */
    WND_RESULT_STALE,          /**< Stale window update */
} wnd_result_t;

/* ============================================================================
 * Fast Retransmit Detection
 * ============================================================================ */

/** Fast retransmit detection result */
typedef enum fr_result {
    FR_RESULT_NONE = 0,         /**< No action needed */
    FR_RESULT_FAST_REXMIT,     /**< Fast retransmit detected */
    FR_RESULT_DUP_ACK,         /**< Duplicate ACK received */
    FR_RESULT_OOO_DATA,       /**< Out-of-order data */
    FR_RESULT_RETRANSMIT,     /**< Retransmission detected */
} fr_result_t;

/** ACK tracking for fast retransmit detection */
struct ack_tracker {
    uint32_t last_ack_num;      /**< Last ACK number seen */
    uint32_t dup_ack_count;     /**< Duplicate ACK counter */
    uint32_t high_seq;          /**< Highest sequence sent */
    uint32_t recover_seq;       /**< Recovery sequence number */
    bool in_recovery;           /**< In fast recovery mode */
};

/** TCP stream statistics */
struct tcp_stats {
    uint64_t total_bytes;       /**< Total bytes received */
    uint32_t segments_in;       /**< Segments received */
    uint32_t segments_out;      /**< Segments sent (if tracking) */
    uint32_t retransmits;       /**< Retransmit events */
    uint32_t fast_rexmits;      /**< Fast retransmit events */
    uint32_t dup_acks;          /**< Duplicate ACKs received */
    uint32_t ooo_segments;      /**< Out-of-order segments */
    uint32_t rxmit_segments;    /**< Retransmitted segments */
    uint32_t zero_windows;      /**< Zero window events */
    uint32_t window_updates;    /**< Window update events */
};

/* ============================================================================
 * TCP Stream Types
 * ============================================================================ */

/* Forward declaration */
struct tcp_stream;

/** Callback for fast retransmit detection */
typedef void (*fr_callback_t)(struct tcp_stream *stream,
                              fr_result_t result,
                              uint32_t seq,
                              void *user_data);

/** Callback for window events */
typedef void (*wnd_callback_t)(struct tcp_stream *stream,
                                 wnd_result_t result,
                                 uint32_t window,
                                 void *user_data);

/* ============================================================================
 * Stream API
 * ============================================================================ */

/**
 * @brief Initialize stream reassembly module
 * @return DPI_SUCCESS on success
 */
int fr_stream_init(void);

/**
 * @brief Create new TCP stream
 * @param key Flow identifier
 * @return Stream handle or NULL on error
 */
struct tcp_stream *fr_stream_create(const struct flow_key *key);

/**
 * @brief Destroy TCP stream
 * @param stream Stream handle
 */
void fr_stream_destroy(struct tcp_stream *stream);

/**
 * @brief Process TCP segment with full TCP header
 * @param stream Stream handle
 * @param data Segment payload
 * @param len Payload length
 * @param seq Sequence number
 * @param ack ACK number
 * @param flags TCP flags
 * @param wnd Window size (from TCP header)
 * @return Processing result (DPI_SUCCESS or negative error)
 */
int fr_stream_process_full(struct tcp_stream *stream,
                            const uint8_t *data,
                            uint32_t len,
                            uint32_t seq,
                            uint32_t ack,
                            uint8_t flags,
                            uint16_t wnd);

/**
 * @brief Process TCP segment with full TCP header (legacy name)
 */
int fr_stream_process_tcp(struct tcp_stream *stream,
                           const uint8_t *data,
                           uint32_t len,
                           uint32_t seq,
                           uint32_t ack,
                           uint8_t flags);

/**
 * @brief Process TCP segment (legacy API)
 * @param stream Stream handle
 * @param data Segment payload
 * @param len Payload length
 * @param seq Sequence number
 * @return DPI_SUCCESS or negative error
 */
int fr_stream_process(struct tcp_stream *stream,
                       const uint8_t *data,
                       uint32_t len,
                       uint32_t seq);

/**
 * @brief Get reassembled data
 * @param stream Stream handle
 * @param data Output data pointer
 * @param len Output data length
 * @return DPI_SUCCESS or negative error
 */
int fr_stream_get_data(struct tcp_stream *stream,
                        uint8_t **data,
                        uint32_t *len);

/* ============================================================================
 * Window Management API
 * ============================================================================ */

/**
 * @brief Set window scale option (during SYN/SYN-ACK)
 * @param stream Stream handle
 * @param send_scale Send scale factor
 * @param recv_scale Receive scale factor
 */
void fr_stream_set_window_scale(struct tcp_stream *stream,
                                  uint8_t send_scale,
                                  uint8_t recv_scale);

/**
 * @brief Get current send window
 * @param stream Stream handle
 * @return Send window size (actual, after scaling)
 */
uint32_t fr_stream_get_send_window(struct tcp_stream *stream);

/**
 * @brief Get current receive window
 * @param stream Stream handle
 * @return Receive window size
 */
uint32_t fr_stream_get_recv_window(struct tcp_stream *stream);

/**
 * @brief Check if window is closed (zero window)
 * @param stream Stream handle
 * @return true if send window is zero
 */
bool fr_stream_window_closed(struct tcp_stream *stream);

/**
 * @brief Get usable window (min of cwnd and snd_wnd)
 * @param stream Stream handle
 * @return Usable window size
 */
uint32_t fr_stream_get_usable_window(struct tcp_stream *stream);

/**
 * @brief Get window state
 * @param stream Stream handle
 * @param wnd Output window state
 */
void fr_stream_get_window_state(struct tcp_stream *stream,
                                  struct tcp_window *wnd);

/**
 * @brief Set window event callback
 * @param stream Stream handle
 * @param callback Callback function
 * @param user_data User data for callback
 */
void fr_stream_set_window_callback(struct tcp_stream *stream,
                                     wnd_callback_t callback,
                                     void *user_data);

/**
 * @brief Process window update
 * @param stream Stream handle
 * @param ack ACK number
 * @param wnd New window
 * @param seq Sequence number of window update
 * @return Window update result
 */
wnd_result_t fr_stream_process_window_update(struct tcp_stream *stream,
                                              uint32_t ack,
                                              uint32_t wnd,
                                              uint32_t seq);

/* ============================================================================
 * Fast Retransmit Detection API
 * ============================================================================ */

/**
 * @brief Set fast retransmit callback
 * @param stream Stream handle
 * @param callback Callback function
 * @param user_data User data for callback
 */
void fr_stream_set_callback(struct tcp_stream *stream,
                             fr_callback_t callback,
                             void *user_data);

/**
 * @brief Get TCP connection state
 * @param stream Stream handle
 * @return TCP state
 */
tcp_state_t fr_stream_get_state(struct tcp_stream *stream);

/**
 * @brief Get TCP statistics
 * @param stream Stream handle
 * @param stats Output statistics
 */
void fr_stream_get_stats(struct tcp_stream *stream,
                          struct tcp_stats *stats);

/**
 * @brief Check if fast retransmit was detected
 * @param stream Stream handle
 * @return true if fast retransmit detected
 */
bool fr_stream_has_fast_rexmit(struct tcp_stream *stream);

/**
 * @brief Get duplicate ACK count
 * @param stream Stream handle
 * @return Number of duplicate ACKs received
 */
uint32_t fr_stream_dup_ack_count(struct tcp_stream *stream);

/**
 * @brief Reset fast retransmit detection state
 * @param stream Stream handle
 */
void fr_stream_reset_fr_state(struct tcp_stream *stream);

#ifdef __cplusplus
}
#endif

#endif /* FR_STREAM_H */
