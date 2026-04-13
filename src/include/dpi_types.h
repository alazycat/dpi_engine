/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpi_types.h - Core Type Definitions
 */

#ifndef DPI_TYPES_H
#define DPI_TYPES_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Basic Types
 * ============================================================================ */

/**
 * @brief Flow identifier (5-tuple + VLAN)
 * Used for flow table lookup and identification
 */
struct flow_key {
    uint32_t src_ip;       /**< Source IP address (network order) */
    uint32_t dst_ip;       /**< Destination IP address (network order) */
    uint16_t src_port;     /**< Source port (network order) */
    uint16_t dst_port;     /**< Destination port (network order) */
    uint8_t  protocol;     /**< IP protocol (TCP=6, UDP=17) */
    uint8_t  reserved;     /**< Reserved for alignment */
    uint16_t vlan_id;      /**< VLAN ID (0 if no VLAN) */
} __attribute__((packed));

/**
 * @brief IPv6 address
 */
struct dpi_ipv6_addr {
    uint8_t addr[16];
};

/**
 * @brief Flow key for IPv6
 */
struct flow_key_v6 {
    struct dpi_ipv6_addr src_ip;
    struct dpi_ipv6_addr dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  protocol;
    uint8_t  reserved;
    uint16_t vlan_id;
} __attribute__((packed));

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

/* ============================================================================
 * Metadata Types
 * ============================================================================ */

/**
 * @brief Metadata type enumeration
 */
enum dpi_meta_type {
    DPI_META_HTTP = 1,
    DPI_META_TLS,
    DPI_META_DNS,
    DPI_META_SMTP,
    DPI_META_FTP,
    DPI_META_SSH,
    DPI_META_MAX,
};

/**
 * @brief Common metadata header
 */
struct dpi_metadata_hdr {
    enum dpi_meta_type type;
    uint32_t length;
    uint64_t flow_id;
    uint64_t timestamp;
};

/**
 * @brief HTTP metadata
 */
struct dpi_meta_http {
    struct dpi_metadata_hdr hdr;
    char method[8];             /**< GET, POST, PUT, etc. */
    char url[1024];             /**< Full URL */
    char host[256];             /**< Host header */
    char user_agent[512];       /**< User-Agent */
    char content_type[128];     /**< Content-Type */
    char referer[512];          /**< Referer */
    uint16_t status_code;       /**< Response status code */
};

/**
 * @brief TLS metadata
 */
struct dpi_meta_tls {
    struct dpi_metadata_hdr hdr;
    char sni[256];              /**< Server Name Indication */
    char issuer[256];           /**< Certificate issuer */
    char subject[256];          /**< Certificate subject */
    uint16_t cipher_suite;      /**< Cipher suite ID */
    uint8_t  tls_version;       /**< TLS version: 0x12=1.2, 0x13=1.3 */
    uint8_t  validation;        /**< Certificate validation result */
};

/**
 * @brief DNS metadata
 */
struct dpi_meta_dns {
    struct dpi_metadata_hdr hdr;
    char query_name[256];       /**< Query domain name */
    uint16_t query_type;        /**< Query type: A=1, AAAA=28, etc. */
    uint16_t query_class;       /**< Query class: IN=1 */
    uint32_t response_ips[16];  /**< Response IP addresses */
    uint16_t response_ip_count; /**< Number of response IPs */
    uint8_t  response_code;     /**< DNS response code */
};

/* ============================================================================
 * File Detection Types
 * ============================================================================ */

/**
 * @brief File transfer direction
 */
enum dpi_file_direction {
    DPI_FILE_DOWNLOAD = 0,      /**< File download */
    DPI_FILE_UPLOAD,            /**< File upload */
};

/**
 * @brief File detection info
 */
struct dpi_file_info {
    uint64_t file_id;           /**< Unique file identifier */
    uint64_t flow_id;           /**< Associated flow ID */
    char filename[256];         /**< Extracted filename */
    char content_type[128];     /**< MIME type */
    uint64_t file_size;         /**< File size (if known) */
    uint64_t bytes_transferred; /**< Bytes transferred so far */
    enum dpi_file_direction direction;
    uint8_t  complete;          /**< Transfer complete flag */
};

/* ============================================================================
 * Ring Queue Types
 * ============================================================================ */

/**
 * @brief IPC message type
 */
enum dpi_ipc_msg_type {
    DPI_IPC_MSG_FILE_START = 1,     /**< Start file restore */
    DPI_IPC_MSG_FILE_DATA,         /**< File data chunk */
    DPI_IPC_MSG_FILE_END,          /**< File transfer end */
    DPI_IPC_MSG_FILE_COMPLETE,     /**< File restore complete (response) */
    DPI_IPC_MSG_FLOW_EXPIRE,       /**< Flow expiration */
    DPI_IPC_MSG_ERROR,             /**< Error notification */
    DPI_IPC_MSG_MAX,
};

/**
 * @brief IPC message header
 */
struct dpi_ipc_msg_hdr {
    enum dpi_ipc_msg_type type;
    uint32_t length;
    uint64_t msg_id;           /**< Unique message ID */
    uint64_t flow_id;          /**< Associated flow ID */
};

/**
 * @brief File start message
 */
struct dpi_ipc_file_start {
    struct dpi_ipc_msg_hdr hdr;
    struct flow_key key;
    char filename[256];
    char content_type[64];
    uint64_t file_id;
};

/**
 * @brief File data message
 */
struct dpi_ipc_file_data {
    struct dpi_ipc_msg_hdr hdr;
    uint64_t file_id;
    uint32_t seq_num;
    uint32_t data_len;
    uint8_t  data[];          /**< Variable length data (flexible array member) */
};

/**
 * @brief File complete response
 */
struct dpi_ipc_file_complete {
    struct dpi_ipc_msg_hdr hdr;
    uint64_t file_id;
    char filepath[512];
    uint8_t  success;
    uint32_t file_size;
};

#ifdef __cplusplus
}
#endif

#endif /* DPI_TYPES_H */