/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpi_const.h - Constant Definitions
 */

#ifndef DPI_CONST_H
#define DPI_CONST_H

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Version Information
 * ============================================================================ */
#define DPI_VERSION_MAJOR    1
#define DPI_VERSION_MINOR    0
#define DPI_VERSION_PATCH    0
#define DPI_VERSION_STRING   "1.0.0"

/* ============================================================================
 * DPDK Constants
 * ============================================================================ */

/* Default DPDK parameters */
#define DPI_DEFAULT_MBUF_SIZE       2048        /**< Default mbuf data size */
#define DPI_DEFAULT_MBUF_CACHE_SIZE 512         /**< Per-core cache size (optimized for performance) */
#define DPI_DEFAULT_CACHE_SIZE      DPI_DEFAULT_MBUF_CACHE_SIZE /**< Alias for cache size */
#define DPI_DEFAULT_RING_SIZE       4096        /**< Default ring queue size */
#define DPI_DEFAULT_BURST_SIZE      32          /**< Default burst size */

/* Queue configuration */
#define DPI_MAX_RX_QUEUES           16          /**< Maximum RX queues per port */
#define DPI_MAX_TX_QUEUES           16          /**< Maximum TX queues per port */
#define DPI_DEFAULT_RX_DESC         1024        /**< Default RX descriptors */
#define DPI_DEFAULT_TX_DESC         1024        /**< Default TX descriptors */
#define DPI_MAX_RX_DESC             8192        /**< Maximum RX descriptors */
#define DPI_MAX_TX_DESC             8192        /**< Maximum TX descriptors */

/* Memory pool */
#define DPI_DEFAULT_MEMPOOL_SIZE    8192        /**< Default mempool size */
#define DPI_MAX_MEMPOOL_SIZE        65536       /**< Maximum mempool size */

/* ============================================================================
 * Flow Table Constants
 * ============================================================================ */

#define DPI_DEFAULT_FLOW_TABLE_SIZE 65536       /**< Default flow hash table size */
#define DPI_MAX_FLOW_TABLE_SIZE     1048576     /**< Maximum flow table size (1M) */
#define DPI_DEFAULT_MAX_FLOWS       1000000     /**< Default max concurrent flows */
#define DPI_MAX_FLOWS               10000000    /**< Maximum concurrent flows (10M) */

/* Flow timeout values (in seconds) */
#define DPI_DEFAULT_FLOW_TIMEOUT    300         /**< Default flow timeout (5 min) */
#define DPI_TCP_FLOW_TIMEOUT        3600        /**< TCP flow timeout (1 hour) */
#define DPI_UDP_FLOW_TIMEOUT        120         /**< UDP flow timeout (2 min) */
#define DPI_ICMP_FLOW_TIMEOUT       60          /**< ICMP flow timeout (1 min) */

/* Flow hash */
#define DPI_FLOW_HASH_KEY_SIZE      16          /**< Flow key size in bytes */

/* ============================================================================
 * Protocol Constants
 * ============================================================================ */

/* IP Protocols */
#define DPI_PROTO_ICMP              1
#define DPI_PROTO_TCP               6
#define DPI_PROTO_UDP               17
#define DPI_PROTO_SCTP              132

/* Well-known ports */
#define DPI_PORT_HTTP               80
#define DPI_PORT_HTTPS              443
#define DPI_PORT_DNS                53
#define DPI_PORT_FTP                21
#define DPI_PORT_FTP_DATA           20
#define DPI_PORT_SMTP               25
#define DPI_PORT_POP3               110
#define DPI_PORT_IMAP               143
#define DPI_PORT_SSH                22
#define DPI_PORT_TELNET             23

/* ============================================================================
 * Metadata Constants
 * ============================================================================ */

#define DPI_MAX_URL_LEN             1024        /**< Maximum URL length */
#define DPI_MAX_HOST_LEN            256         /**< Maximum hostname length */
#define DPI_MAX_USER_AGENT_LEN      512         /**< Maximum User-Agent length */
#define DPI_MAX_SNI_LEN             256         /**< Maximum SNI length */
#define DPI_MAX_DNS_NAME_LEN        256         /**< Maximum DNS name length */
#define DPI_MAX_FILENAME_LEN        256         /**< Maximum filename length */
#define DPI_MAX_CONTENT_TYPE_LEN    128         /**< Maximum Content-Type length */
#define DPI_MAX_HTTP_FILENAME_LEN   512         /**< Maximum Content-Disposition filename length */
#define DPI_MAX_HTTP_METHOD_LEN     8           /**< Maximum HTTP method length (GET/POST/...) */
#define DPI_MAX_HTTP_BOUNDARY_LEN   70          /**< Maximum multipart boundary length (RFC 2046) */
#define DPI_MAX_HTTP_PART_NAME_LEN  64          /**< Maximum multipart part form-field name length */
#define DPI_MAX_FILEPATH_LEN        512         /**< Maximum restored file path length */
#define DPI_MAX_DIR_PATH_LEN        256         /**< Maximum directory path length (config fields) */
#define DPI_MAX_POOL_NAME_LEN       64          /**< Maximum mempool name length */
#define DPI_MAX_ERROR_MSG_LEN       256         /**< Maximum IPC error message text length */

/* Metadata output batch */
#define DPI_META_BATCH_SIZE         1000        /**< Batch output size */
#define DPI_META_BATCH_TIMEOUT      5           /**< Batch timeout (seconds) */

/* ============================================================================
 * IPC Constants
 * ============================================================================ */

#define DPI_IPC_RING_SIZE           16384       /**< IPC ring size (optimized for high throughput) */
#define DPI_IPC_MEMPOOL_SIZE        65536       /**< IPC message mempool size (4x ring size) */
#define DPI_IPC_BULK_SIZE           64          /**< Optimal bulk operation size */
#define DPI_IPC_MAX_MSG_SIZE        65536       /**< Maximum message size (64KB) */
#define DPI_IPC_MSG_TIMEOUT         1000        /**< Message timeout (ms) */
#define DPI_IPC_MAX_RETRIES         3           /**< Maximum send retries */

/* ============================================================================
 * File Restore Constants
 * ============================================================================ */

#define DPI_FILE_MAX_CONCURRENT     10000       /**< Maximum concurrent files */
#define DPI_FILE_BUFFER_SIZE        (1024*1024) /**< File buffer size (1MB) */
#define DPI_FILE_MAX_SIZE           (100*1024*1024) /**< Maximum file size (100MB) */
#define DPI_FILE_OUTPUT_DIR         "/var/dpi_files" /**< Default output directory */

/* File transfer timeout */
#define DPI_FILE_TRANSFER_TIMEOUT   3600        /**< File transfer timeout (1 hour) */

/* ============================================================================
 * Log Constants
 * ============================================================================ */

/* Log levels */
#define DPI_LOG_LEVEL_DEBUG         0
#define DPI_LOG_LEVEL_INFO          1
#define DPI_LOG_LEVEL_WARN          2
#define DPI_LOG_LEVEL_ERROR         3

/* Log output */
#define DPI_LOG_DEFAULT_PATH        "/var/log/dpi" /**< Default log path */
#define DPI_LOG_MAX_SIZE            (10*1024*1024) /**< Max log file size (10MB) */
#define DPI_LOG_MAX_FILES           10          /**< Maximum rotated log files */

/* ============================================================================
 * Configuration Constants
 * ============================================================================ */

#define DPI_CONFIG_FILE_NAME        "dpi_engine.conf"     /**< Main config file */
#define DPI_PROTO_CONFIG_FILE       "protocols.conf"      /**< Protocol config */
#define DPI_CONFIG_MAX_LINE         1024                  /**< Max line length */
#define DPI_CONFIG_MAX_KEY          64                    /**< Max key length */
#define DPI_CONFIG_MAX_VALUE        1024                  /**< Max value length */

/* ============================================================================
 * Time Constants
 * ============================================================================ */

#define DPI_TICKS_PER_SEC           1000        /**< System ticks per second */
#define DPI_STATS_INTERVAL          60          /**< Stats interval (seconds) */
#define DPI_CLEANUP_INTERVAL        10          /**< Cleanup interval (seconds) */

/* ============================================================================
 * Network Constants
 * ============================================================================ */

#define DPI_ETHERTYPE_IPV4          0x0800      /**< IPv4 EtherType */
#define DPI_ETHERTYPE_IPV6          0x86DD      /**< IPv6 EtherType */
#define DPI_ETHERTYPE_VLAN          0x8100      /**< VLAN EtherType */
#define DPI_ETHERTYPE_ARP           0x0806      /**< ARP EtherType */

/* Ethernet header size */
#define DPI_ETHER_HDR_LEN           14          /**< Ethernet header length */
#define DPI_ETHER_ADDR_LEN          6           /**< MAC address length */

/* IP header sizes */
#define DPI_IPV4_HDR_LEN            20          /**< Minimum IPv4 header length */
#define DPI_IPV6_HDR_LEN            40          /**< IPv6 header length */

/* TCP/UDP header sizes */
#define DPI_TCP_HDR_LEN             20          /**< Minimum TCP header length */
#define DPI_UDP_HDR_LEN             8           /**< UDP header length */

/* ============================================================================
 * Process Constants
 * ============================================================================ */

#define DPI_PROC_NAME_PRIMARY       "dpi_main"          /**< Primary process name */
#define DPI_PROC_NAME_SECONDARY     "file_restore_main" /**< Secondary process name */
#define DPI_FILE_PREFIX             "dpi_engine"        /**< DPDK file prefix */

/* ============================================================================
 * Utility Macros
 * ============================================================================ */

/** Minimum of two values */
#ifndef MIN
#define MIN(a, b)   ((a) < (b) ? (a) : (b))
#endif

/** Maximum of two values */
#ifndef MAX
#define MAX(a, b)   ((a) > (b) ? (a) : (b))
#endif

/** Array size */
#ifndef ARRAY_SIZE
#define ARRAY_SIZE(a)   (sizeof(a) / sizeof((a)[0]))
#endif

/** Alignment */
#ifndef ALIGN
#define ALIGN(x, a)     (((x) + (a) - 1) & ~((a) - 1))
#endif

/** Check if power of 2 */
#define IS_POWER_OF_2(x)    (((x) & ((x) - 1)) == 0)

/** Convert seconds to milliseconds */
#define SEC_TO_MS(s)    ((s) * 1000)

/** Convert milliseconds to seconds */
#define MS_TO_SEC(ms)   ((ms) / 1000)

/** IP address formatting */
#define IPV4_ADDR_FMT   "%u.%u.%u.%u"
#define IPV4_ADDR(addr) \
    ((addr) >> 24) & 0xFF, ((addr) >> 16) & 0xFF, \
    ((addr) >> 8) & 0xFF, (addr) & 0xFF

#ifdef __cplusplus
}
#endif

#endif /* DPI_CONST_H */