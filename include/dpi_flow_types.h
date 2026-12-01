/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpi_flow_types.h - Flow and Protocol Type Definitions
 */

#ifndef DPI_FLOW_TYPES_H
#define DPI_FLOW_TYPES_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <time.h>

#include "dpi_ip_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Flow Identifier Types
 * ============================================================================ */

/**
 * @brief Flow identifier (5-tuple + VLAN)
 * Used for flow table lookup and identification
 * Supports both IPv4 and IPv6 addresses
 */
struct flow_key {
    struct dpi_ip_addr src_ip;       /**< Source IP address */
    struct dpi_ip_addr dst_ip;       /**< Destination IP address */
    uint16_t src_port;               /**< Source port (network order) */
    uint16_t dst_port;               /**< Destination port (network order) */
    uint8_t  protocol;               /**< IP protocol (TCP=6, UDP=17) */
    uint8_t  reserved;               /**< Reserved for alignment */
    uint16_t vlan_id;                /**< VLAN ID (0 if no VLAN) */
} __attribute__((packed));

/**
 * @brief Legacy IPv6 flow key (deprecated, use struct flow_key)
 * @deprecated Use struct flow_key instead
 */
struct flow_key_v6 {
    struct dpi_ip_addr src_ip;
    struct dpi_ip_addr dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  protocol;
    uint8_t  reserved;
    uint16_t vlan_id;
} __attribute__((packed));

/* ============================================================================
 * Custom Protocol IDs
 * ============================================================================ */

/* Custom protocol IDs (offset from NDPI_LAST_IMPLEMENTED_PROTOCOL).
 * Defined here (not in a parser module) because metadata extractors
 * register handlers under these IDs. */
#define PROTO_CUSTOM_BASE       1000
#define PROTO_CUSTOM_MYSQL     (PROTO_CUSTOM_BASE + 1)
#define PROTO_CUSTOM_REDIS     (PROTO_CUSTOM_BASE + 2)
#define PROTO_CUSTOM_MODBUS    (PROTO_CUSTOM_BASE + 3)
#define PROTO_CUSTOM_MQTT      (PROTO_CUSTOM_BASE + 4)
#define PROTO_CUSTOM_POSTGRES  (PROTO_CUSTOM_BASE + 5)
#define PROTO_CUSTOM_MAX       (PROTO_CUSTOM_BASE + 100)

/* ============================================================================
 * Protocol Types
 * ============================================================================ */

/**
 * @brief Protocol identification result
 */
struct dpi_proto_info {
    uint16_t protocol_id;        /**< nDPI protocol ID */
    const char *protocol_name;   /**< Protocol name string */
    uint8_t  master_protocol;    /**< Master protocol (e.g., HTTP over TLS) */
    uint8_t  confidence;         /**< Detection confidence (0-100) */
    uint8_t  detected_by;        /**< Detection method: 0=signature, 1=port, 2=heuristic */
};

/**
 * @brief Protocol category
 */
enum dpi_proto_category {
    DPI_PROTO_CAT_UNSPECIFIED = 0,
    DPI_PROTO_CAT_MEDIA,
    DPI_PROTO_CAT_WEB,
    DPI_PROTO_CAT_MAIL,
    DPI_PROTO_CAT_FILE_TRANSFER,
    DPI_PROTO_CAT_VOIP,
    DPI_PROTO_CAT_CHAT,
    DPI_PROTO_CAT_GAME,
    DPI_PROTO_CAT_TUNNEL,
    DPI_PROTO_CAT_VPN,
    DPI_PROTO_CAT_REMOTE_ACCESS,
    DPI_PROTO_CAT_DATABASE,
    DPI_PROTO_CAT_NETWORK,
    DPI_PROTO_CAT_SECURITY,
};

/* ============================================================================
 * Flow States
 * ============================================================================ */

/**
 * @brief TCP connection state machine
 */
enum dpi_tcp_state {
    DPI_TCP_CLOSED = 0,
    DPI_TCP_LISTEN,
    DPI_TCP_SYN_SENT,
    DPI_TCP_SYN_RECEIVED,
    DPI_TCP_ESTABLISHED,
    DPI_TCP_FIN_WAIT_1,
    DPI_TCP_FIN_WAIT_2,
    DPI_TCP_CLOSE_WAIT,
    DPI_TCP_CLOSING,
    DPI_TCP_LAST_ACK,
    DPI_TCP_TIME_WAIT,
};

/**
 * @brief Flow direction
 */
enum dpi_flow_direction {
    DPI_FLOW_DIR_IN = 0,    /**< Ingress direction */
    DPI_FLOW_DIR_OUT,       /**< Egress direction */
    DPI_FLOW_DIR_MAX,
};

/* ============================================================================
 * Flow Statistics
 * ============================================================================ */

/**
 * @brief Flow statistics
 */
struct dpi_flow_stats {
    uint64_t bytes_in;          /**< Total bytes from source */
    uint64_t bytes_out;         /**< Total bytes from destination */
    uint32_t packets_in;        /**< Total packets from source */
    uint32_t packets_out;       /**< Total packets from destination */
    time_t   start_time;        /**< Flow start timestamp */
    time_t   last_time;         /**< Last activity timestamp */
};

#ifdef __cplusplus
}
#endif

#endif /* DPI_FLOW_TYPES_H */