/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * metadata_types.h - Metadata Type Definitions (Public Interface)
 *
 * This header contains all metadata type definitions for the DPI engine.
 * Structure fields marked as "@internal" are for parser implementation
 * only and should not be used by callers.
 */

#ifndef METADATA_TYPES_H
#define METADATA_TYPES_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include "dpi_const.h"
#include "dpi_ip_types.h"
#include "parser/tls_cert.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Field Size Constants
 *
 * Capacities of the string/array fields inside the metadata result
 * structures below. Grouped per protocol so capacities can be tuned
 * independently; fields matching a generic dpi_const.h limit reference
 * that macro instead. Values must stay in sync with parser truncation.
 * ============================================================================ */

/* HTTP */
#define DPI_META_HTTP_METHOD_LEN        8           /**< GET, POST, PUT, etc. */
#define DPI_META_HTTP_REFERER_LEN       512         /**< Referer header */

/* TLS */
#define DPI_META_TLS_CERT_FIELD_LEN     256         /**< Certificate issuer/subject */
#define DPI_META_TLS_FINGERPRINT_LEN    33          /**< 32 hex chars + NUL (JA3/JA3S) */
#define DPI_META_TLS_JA4_LEN            38          /**< 36 chars + NUL (JA4) */
#define DPI_META_TLS_ALPN_LEN           32          /**< ALPN protocol id */

/* meta_tls_state_t.cert_flags */
#define DPI_TLS_CERT_SELF_SIGNED        0x01        /**< subject == issuer */
#define DPI_TLS_CERT_EXPIRED            0x02        /**< notAfter is in the past */
#define DPI_TLS_CERT_SHA1_KNOWN         0x04        /**< nDPI extracted the SHA1 fp */

/* DNS */
#define DPI_META_DNS_MAX_RSP_ADDRS      16          /**< Response IP address slots */

/* SMTP */
#define DPI_META_SMTP_MAIL_FROM_LEN     256         /**< MAIL FROM address */
#define DPI_META_SMTP_RCPT_LEN          1024        /**< RCPT TO list */
#define DPI_META_SMTP_SUBJECT_LEN       512         /**< Email subject */
#define DPI_META_SMTP_AUTH_USER_LEN     128         /**< AUTH username */
#define DPI_META_SMTP_ID_LEN            256         /**< EHLO/220 identifiers */
#define DPI_META_SMTP_LINE_BUF_LEN      1024        /**< Partial line buffer */

/* FTP */
#define DPI_META_FTP_USER_LEN           128         /**< USER command value */
#define DPI_META_FTP_ID_LEN             256         /**< SYST/220 identifiers */
#define DPI_META_FTP_FILENAME_LEN       512         /**< Transfer filename */
#define DPI_META_FTP_DATA_IP_LEN        64          /**< Data channel IP string */
#define DPI_META_FTP_LINE_BUF_LEN       512         /**< Partial line buffer */

/* SSH */
#define DPI_META_SSH_VERSION_LEN        64          /**< Client/server version string */
#define DPI_META_SSH_HASSH_LEN          33          /**< HASSH fingerprint (MD5 hex + NUL) */
#define DPI_META_SSH_KEX_LEN            256         /**< Key exchange algorithm list */
#define DPI_META_SSH_CIPHER_LEN         128         /**< Encryption algorithm */
#define DPI_META_SSH_MAC_LEN            64          /**< MAC algorithm */
#define DPI_META_SSH_HOSTKEY_LEN        32          /**< Host key type */
#define DPI_META_SSH_LINE_BUF_LEN       512         /**< Partial line buffer */

/* MySQL / PostgreSQL shared */
#define DPI_META_SQL_USER_LEN           64          /**< Login username */
#define DPI_META_SQL_DB_LEN             64          /**< Database name */
#define DPI_META_SQL_VERSION_LEN        32          /**< Server/client version */
#define DPI_META_SQL_QUERY_LEN          2048        /**< SQL query text */
#define DPI_META_SQL_TABLE_LEN          128         /**< Extracted table name */
#define DPI_META_MYSQL_PLUGIN_LEN       32          /**< Auth plugin name */
#define DPI_META_MYSQL_FRAME_BUF_LEN    2048        /**< Partial frame buffer */
#define DPI_META_PG_ENCODING_LEN        32          /**< Client encoding */
#define DPI_META_PG_APP_NAME_LEN        64          /**< Application name parameter */
#define DPI_META_PG_ERR_LEN             256         /**< Error message */
#define DPI_META_PG_FRAME_BUF_LEN       2048        /**< Partial message buffer */

/* Redis */
#define DPI_META_REDIS_CMD_LEN          32          /**< Command name */
#define DPI_META_REDIS_KEY_LEN          512         /**< First key argument */
#define DPI_META_REDIS_PATTERN_LEN      256         /**< KEYS/SCAN pattern */
#define DPI_META_REDIS_ADDR_LEN         64          /**< Client address string */
#define DPI_META_REDIS_VERSION_LEN      16          /**< Server version */
#define DPI_META_REDIS_ERR_LEN          128         /**< Error message */

/* Modbus */
#define DPI_META_MODBUS_FRAME_BUF_LEN   300         /**< Partial frame buffer (MBAP 7 + PDU 253 + margin) */

/* MQTT */
#define DPI_META_MQTT_CLIENT_ID_LEN     128         /**< CONNECT client identifier */
#define DPI_META_MQTT_USER_LEN          64          /**< CONNECT username */
#define DPI_META_MQTT_TOPIC_LEN         256         /**< PUBLISH topic */
#define DPI_META_MQTT_FRAME_BUF_LEN     512         /**< Partial frame buffer */

/* ============================================================================
 * Metadata Type Enumeration
 * ============================================================================ */

/**
 * @brief Metadata type enumeration
 */
typedef enum meta_type {
    META_TYPE_NONE = 0,
    META_TYPE_HTTP,
    META_TYPE_TLS,
    META_TYPE_DNS,
    META_TYPE_SMTP,
    META_TYPE_FTP,
    META_TYPE_SSH,
    META_TYPE_MYSQL,
    META_TYPE_POSTGRES,
    META_TYPE_REDIS,
    META_TYPE_MODBUS,
    META_TYPE_MQTT,
    META_TYPE_MAX,
} meta_type_t;

/* ============================================================================
 * Metadata Header (for result structures)
 * ============================================================================ */

/**
 * @brief Common metadata header for output structures
 */
typedef struct metadata_hdr {
    meta_type_t type;               /**< Metadata type */
    uint32_t length;                /**< Total length */
    uint64_t flow_id;               /**< Associated flow ID */
    uint64_t timestamp;             /**< Extraction timestamp */
} metadata_hdr_t;

/* ============================================================================
 * Protocol-Related Enumerations
 * ============================================================================ */

/**
 * @brief SMTP authentication method
 */
typedef enum smtp_auth_method {
    SMTP_AUTH_NONE = 0,
    SMTP_AUTH_PLAIN,
    SMTP_AUTH_LOGIN,
    SMTP_AUTH_CRAM_MD5,
    SMTP_AUTH_DIGEST_MD5,
    SMTP_AUTH_XOAUTH2,
    SMTP_AUTH_OTHER,
} smtp_auth_method_t;

/**
 * @brief FTP transfer type
 */
typedef enum ftp_transfer_type {
    FTP_TYPE_ASCII = 0,
    FTP_TYPE_BINARY = 1,
} ftp_transfer_type_t;

/**
 * @brief FTP transfer direction
 */
typedef enum ftp_transfer_dir {
    FTP_DIR_DOWNLOAD = 0,           /**< RETR - download from server */
    FTP_DIR_UPLOAD = 1,             /**< STOR - upload to server */
} ftp_transfer_dir_t;

/**
 * @brief SSH authentication method
 */
typedef enum ssh_auth_method {
    SSH_AUTH_UNKNOWN = 0,
    SSH_AUTH_NONE,
    SSH_AUTH_PASSWORD,
    SSH_AUTH_PUBLICKEY,
    SSH_AUTH_KEYBOARD,
    SSH_AUTH_HOSTBASED,
    SSH_AUTH_GSSAPI,
} ssh_auth_method_t;

/**
 * @brief MySQL command type enumeration
 */
typedef enum mysql_command {
    MYSQL_CMD_SLEEP = 0,
    MYSQL_CMD_QUIT = 1,
    MYSQL_CMD_INIT_DB = 2,
    MYSQL_CMD_QUERY = 3,
    MYSQL_CMD_FIELD_LIST = 4,
    MYSQL_CMD_CREATE_DB = 5,
    MYSQL_CMD_DROP_DB = 6,
    MYSQL_CMD_REFRESH = 7,
    MYSQL_CMD_SHUTDOWN = 8,
    MYSQL_CMD_STATISTICS = 9,
    MYSQL_CMD_PROCESS_INFO = 10,
    MYSQL_CMD_CONNECT = 11,
    MYSQL_CMD_PROCESS_KILL = 12,
    MYSQL_CMD_DEBUG = 13,
    MYSQL_CMD_PING = 14,
    MYSQL_CMD_TIME = 15,
    MYSQL_CMD_DELAYED_INSERT = 16,
    MYSQL_CMD_CHANGE_USER = 17,
    MYSQL_CMD_BINLOG_DUMP = 18,
    MYSQL_CMD_TABLE_DUMP = 19,
    MYSQL_CMD_CONNECT_OUT = 20,
    MYSQL_CMD_REGISTER_SLAVE = 21,
    MYSQL_CMD_STMT_PREPARE = 22,
    MYSQL_CMD_STMT_EXECUTE = 23,
    MYSQL_CMD_STMT_SEND_LONG_DATA = 24,
    MYSQL_CMD_STMT_CLOSE = 25,
    MYSQL_CMD_STMT_RESET = 26,
    MYSQL_CMD_SET_OPTION = 27,
    MYSQL_CMD_STMT_FETCH = 28,
    MYSQL_CMD_RESET_CONNECTION = 31,
} mysql_command_t;

/**
 * @brief MySQL authentication method
 */
typedef enum mysql_auth_method {
    MYSQL_AUTH_UNKNOWN = 0,
    MYSQL_AUTH_NATIVE = 1,
    MYSQL_AUTH_SHA256 = 2,
    MYSQL_AUTH_CACHING_SHA2 = 3,
    MYSQL_AUTH_CLEAR = 4,
    MYSQL_AUTH_LDAP = 5,
    MYSQL_AUTH_PLUGIN = 6,
} mysql_auth_method_t;

/**
 * @brief PostgreSQL authentication method
 */
typedef enum pgsql_auth_method {
    PGSQL_AUTH_UNKNOWN = 0,
    PGSQL_AUTH_OK = 3,
    PGSQL_AUTH_KERBEROS = 4,
    PGSQL_AUTH_KERBEROS5 = 5,
    PGSQL_AUTH_CLEARTEXT = 6,
    PGSQL_AUTH_MD5 = 7,
    PGSQL_AUTH_GSS = 8,
    PGSQL_AUTH_GSS_CONTINUE = 9,
    PGSQL_AUTH_SSPI = 10,
    PGSQL_AUTH_SASL = 11,
    PGSQL_AUTH_SASL_CONTINUE = 12,
    PGSQL_AUTH_SASL_FINAL = 13,
} pgsql_auth_method_t;

/**
 * @brief Redis operation type enumeration
 */
typedef enum redis_op_type {
    REDIS_OP_READ = 0,
    REDIS_OP_WRITE = 1,
    REDIS_OP_DELETE = 2,
    REDIS_OP_ADMIN = 3,
    REDIS_OP_TRANS = 4,
} redis_op_type_t;

/* ============================================================================
 * HTTP Metadata
 * ============================================================================ */

/**
 * @brief HTTP metadata result
 */
typedef struct meta_http_state {
    /* Public fields */
    char method[DPI_META_HTTP_METHOD_LEN];  /**< GET, POST, PUT, etc. */
    char url[DPI_MAX_URL_LEN];              /**< Full URL */
    char host[DPI_MAX_HOST_LEN];            /**< Host header */
    char user_agent[DPI_MAX_USER_AGENT_LEN];    /**< User-Agent */
    char content_type[DPI_MAX_CONTENT_TYPE_LEN];/**< Content-Type */
    char referer[DPI_META_HTTP_REFERER_LEN];    /**< Referer */
    uint16_t status_code;           /**< Response status code */
} meta_http_state_t;

/* ============================================================================
 * TLS Metadata
 * ============================================================================ */

/**
 * @brief TLS metadata result
 */
typedef struct meta_tls_state {
    /* Public fields */
    char sni[DPI_MAX_SNI_LEN];              /**< Server Name Indication */
    char issuer[DPI_META_TLS_CERT_FIELD_LEN];   /**< Certificate issuer */
    char subject[DPI_META_TLS_CERT_FIELD_LEN];  /**< Certificate subject */
    uint16_t cipher_suite;          /**< Cipher suite ID */
    uint8_t tls_version;            /**< TLS version: 0x12=1.2, 0x13=1.3 */
    uint8_t validation;             /**< Certificate validation result */

    /* Fingerprints (all lowercase hex, "" when not available) */
    char ja3[DPI_META_TLS_FINGERPRINT_LEN];     /**< Client JA3 (we compute it) */
    char ja3s[DPI_META_TLS_FINGERPRINT_LEN];    /**< Server JA3S (from nDPI) */
    char ja4[DPI_META_TLS_JA4_LEN];             /**< Client JA4 (from nDPI) */
    char alpn[DPI_META_TLS_ALPN_LEN];           /**< Negotiated ALPN */

    /* Leaf certificate facts */
    uint32_t cert_not_before;       /**< Unix time, 0 = unknown */
    uint32_t cert_not_after;        /**< Unix time, 0 = unknown */
    uint8_t cert_flags;             /**< DPI_TLS_CERT_* bits */

    /* Certificate chain from our own parse of the Certificate message
     * (empty for TLS 1.3, which encrypts it). chain.cert[0] is the leaf. */
    struct tls_cert_chain chain;
} meta_tls_state_t;

/* ============================================================================
 * DNS Metadata
 * ============================================================================ */

/**
 * @brief DNS metadata result
 */
typedef struct meta_dns_state {
    /* Public fields */
    char query_name[DPI_MAX_DNS_NAME_LEN];  /**< Query domain name */
    uint16_t query_type;            /**< Query type: A=1, AAAA=28, etc. */
    uint16_t query_class;           /**< Query class: IN=1 */
    struct dpi_ip_addr response_ips[DPI_META_DNS_MAX_RSP_ADDRS]; /**< Response IP addresses */
    uint16_t response_ip_count;     /**< Number of response IPs */
    uint8_t response_code;          /**< DNS response code */
} meta_dns_state_t;

/* ============================================================================
 * SMTP Metadata
 * ============================================================================ */

/**
 * @brief SMTP metadata state (incremental protocol)
 *
 * Contains both public result fields and internal parser state.
 * Callers should only use public fields; internal fields are
 * for the handler implementation only.
 */
typedef struct meta_smtp_state {
    /* Public fields */
    char mail_from[DPI_META_SMTP_MAIL_FROM_LEN];    /**< MAIL FROM address */
    char rcpt_to[DPI_META_SMTP_RCPT_LEN];           /**< RCPT TO addresses (semicolon separated) */
    char subject[DPI_META_SMTP_SUBJECT_LEN];        /**< Email subject */
    char auth_user[DPI_META_SMTP_AUTH_USER_LEN];    /**< AUTH username */
    char client_id[DPI_META_SMTP_ID_LEN];           /**< EHLO client identifier */
    char server_id[DPI_META_SMTP_ID_LEN];           /**< Server 220 response identifier */
    uint32_t mail_size;             /**< Email size from SIZE command */
    uint8_t auth_method;            /**< Authentication method */
    uint8_t use_tls;                /**< STARTTLS flag */
    uint8_t login_success;          /**< Authentication success flag */

    /* @internal Parser state - do not use */
    uint8_t parse_state;            /**< @internal Parser state machine */
    uint8_t in_data_mode;           /**< @internal Currently receiving DATA content */
    uint8_t last_was_ehlo;          /**< @internal Last command was EHLO */
    char pending_line[DPI_META_SMTP_LINE_BUF_LEN];  /**< @internal Partial line buffer */
    uint16_t pending_len;           /**< @internal Pending line length */
} meta_smtp_state_t;

/* ============================================================================
 * FTP Metadata
 * ============================================================================ */

/**
 * @brief FTP metadata state (incremental protocol)
 *
 * Contains both public result fields and internal parser state.
 * Callers should only use public fields; internal fields are
 * for the handler implementation only.
 */
typedef struct meta_ftp_state {
    /* Public fields */
    char username[DPI_META_FTP_USER_LEN];           /**< USER command value */
    char client_id[DPI_META_FTP_ID_LEN];            /**< Client SYST response */
    char server_id[DPI_META_FTP_ID_LEN];            /**< Server 220 response */
    char filename[DPI_META_FTP_FILENAME_LEN];       /**< Current transfer filename */
    char data_channel_ip[DPI_META_FTP_DATA_IP_LEN]; /**< Data channel IP */
    uint16_t data_channel_port;     /**< Data channel port */
    uint64_t file_size;             /**< File size */
    uint32_t bytes_transferred;     /**< Bytes transferred */
    uint8_t transfer_type;          /**< ASCII or BINARY */
    uint8_t transfer_dir;           /**< Upload or download */
    uint8_t passive_mode;           /**< PASV (1) or PORT (0) */
    uint8_t login_success;          /**< Login success flag */

    /* @internal Parser state - do not use */
    uint8_t parse_state;            /**< @internal Parser state machine */
    uint8_t expecting_port;         /**< @internal Expecting PORT response */
    char pending_line[DPI_META_FTP_LINE_BUF_LEN];   /**< @internal Partial line buffer */
    uint16_t pending_len;           /**< @internal Pending line length */
} meta_ftp_state_t;

/* ============================================================================
 * SSH Metadata
 * ============================================================================ */

/**
 * @brief SSH metadata state (incremental protocol)
 *
 * Contains both public result fields and internal parser state.
 * Callers should only use public fields; internal fields are
 * for the handler implementation only.
 */
typedef struct meta_ssh_state {
    /* Public fields */
    char client_version[DPI_META_SSH_VERSION_LEN];  /**< Client version string */
    char server_version[DPI_META_SSH_VERSION_LEN];  /**< Server version string */
    char hassh_client[DPI_META_SSH_HASSH_LEN];      /**< HASSH client fingerprint */
    char hassh_server[DPI_META_SSH_HASSH_LEN];      /**< HASSH server fingerprint */
    char kex_algorithms[DPI_META_SSH_KEX_LEN];      /**< Key exchange algorithms */
    char encryption_client[DPI_META_SSH_CIPHER_LEN];/**< Client-to-server encryption */
    char encryption_server[DPI_META_SSH_CIPHER_LEN];/**< Server-to-client encryption */
    char mac_client[DPI_META_SSH_MAC_LEN];          /**< Client-to-server MAC */
    char mac_server[DPI_META_SSH_MAC_LEN];          /**< Server-to-client MAC */
    char host_key_type[DPI_META_SSH_HOSTKEY_LEN];   /**< Host key type */
    uint8_t auth_method;            /**< Authentication method */
    uint8_t auth_success;           /**< Authentication success flag */
    uint8_t protocol_version;       /**< SSH protocol version */
    uint8_t handshake_complete;     /**< Handshake completion flag */
    uint8_t obsolete_cipher;        /**< Obsolete cipher detected */

    /* @internal Parser state - do not use */
    uint8_t parse_state;            /**< @internal Parser state machine */
    uint8_t is_server;              /**< @internal Is server packet */
    uint8_t key_exchange_done;      /**< @internal Key exchange done */
    char pending_line[DPI_META_SSH_LINE_BUF_LEN];   /**< @internal Partial line buffer */
    uint16_t pending_len;           /**< @internal Pending line length */
} meta_ssh_state_t;

/* ============================================================================
 * MySQL Metadata
 * ============================================================================ */

/**
 * @brief MySQL metadata result
 */
typedef struct meta_mysql_state {
    /* Public fields */
    char username[DPI_META_SQL_USER_LEN];           /**< Login username */
    char database[DPI_META_SQL_DB_LEN];             /**< Current/selected database */
    char server_version[DPI_META_SQL_VERSION_LEN];  /**< MySQL server version */
    char client_version[DPI_META_SQL_VERSION_LEN];  /**< Client version */
    char query[DPI_META_SQL_QUERY_LEN];             /**< SQL query */
    char table[DPI_META_SQL_TABLE_LEN];             /**< Extracted table name */
    char auth_plugin[DPI_META_MYSQL_PLUGIN_LEN];    /**< Authentication plugin name */
    uint32_t connection_id;         /**< MySQL connection ID */
    uint16_t server_port;           /**< Server port */
    uint16_t error_code;            /**< Error code */
    uint8_t command;                /**< Current command type */
    uint8_t auth_method;            /**< Authentication method */
    uint8_t auth_success;           /**< Authentication success flag */
    uint8_t ssl_enabled;            /**< SSL/TLS connection flag */
    uint8_t is_admin;               /**< Admin command flag */
    uint8_t sensitive_op;           /**< Sensitive operation flag */

    /* @internal Frame boundary state - do not use */
    uint16_t pending_len;           /**< @internal Partial frame buffer length */
    uint16_t frame_need;            /**< @internal Total bytes needed for current frame (0 = awaiting header) */
    uint8_t pending[DPI_META_MYSQL_FRAME_BUF_LEN];  /**< @internal Partial frame buffer (4B header + truncated payload) */
} meta_mysql_state_t;

/* ============================================================================
 * PostgreSQL Metadata
 * ============================================================================ */

/**
 * @brief PostgreSQL metadata result
 */
typedef struct meta_postgres_state {
    /* Public fields */
    char username[DPI_META_SQL_USER_LEN];           /**< Login username */
    char database[DPI_META_SQL_DB_LEN];             /**< Target database */
    char server_version[DPI_META_SQL_VERSION_LEN];  /**< PostgreSQL server version */
    char client_encoding[DPI_META_PG_ENCODING_LEN]; /**< Client encoding */
    char query[DPI_META_SQL_QUERY_LEN];             /**< SQL query */
    char table[DPI_META_SQL_TABLE_LEN];             /**< Extracted table name */
    char error_message[DPI_META_PG_ERR_LEN];        /**< Error message */
    char application_name[DPI_META_PG_APP_NAME_LEN];/**< Application name parameter */
    uint32_t backend_pid;           /**< Backend process PID */
    uint32_t backend_key;           /**< Cancel key */
    uint16_t server_port;           /**< Server port */
    uint8_t auth_method;            /**< Authentication method */
    uint8_t auth_success;           /**< Authentication success flag */
    uint8_t ssl_used;               /**< SSL connection flag */
    uint8_t is_prepared;            /**< Prepared statement flag */
    uint8_t sensitive_op;           /**< Sensitive operation flag */

    /* @internal Frame boundary state - do not use */
    uint16_t pending_len;           /**< @internal Partial frame buffer length */
    uint16_t frame_need;            /**< @internal Total bytes needed for current message (0 = awaiting header) */
    uint8_t pending[DPI_META_PG_FRAME_BUF_LEN];     /**< @internal Partial message buffer */
} meta_postgres_state_t;

/* ============================================================================
 * Redis Metadata
 * ============================================================================ */

/**
 * @brief Redis metadata result
 */
typedef struct meta_redis_state {
    /* Public fields */
    char command[DPI_META_REDIS_CMD_LEN];           /**< Redis command */
    char key[DPI_META_REDIS_KEY_LEN];               /**< First key argument */
    char pattern[DPI_META_REDIS_PATTERN_LEN];       /**< Pattern for KEYS/SCAN */
    char client_addr[DPI_META_REDIS_ADDR_LEN];      /**< Client address */
    char server_version[DPI_META_REDIS_VERSION_LEN];/**< Redis version */
    char error_message[DPI_META_REDIS_ERR_LEN];     /**< Error message */
    uint32_t db_index;              /**< Current database index */
    uint32_t key_count;             /**< Number of keys */
    uint32_t value_size;            /**< Value size */
    uint8_t op_type;                /**< Operation type */
    uint8_t is_dangerous;           /**< Dangerous command flag */
    uint8_t auth_success;           /**< Authentication success flag */
    uint8_t is_cluster;             /**< Cluster command flag */
} meta_redis_state_t;

/* ============================================================================
 * Modbus Metadata
 * ============================================================================ */

/**
 * @brief Modbus/TCP metadata state (incremental protocol)
 *
 * Tracks the most recently parsed MBAP frame plus per-direction frame
 * counters. All numeric fields; no escaping needed in to_json.
 */
typedef struct meta_modbus_state {
    /* Public fields */
    uint16_t transaction_id;        /**< Most recent MBAP transaction ID */
    uint8_t unit_id;                /**< Slave unit address */
    uint8_t function_code;          /**< Most recent function code (low 7 bits on exception) */
    uint16_t start_addr;            /**< Read/write start address */
    uint16_t quantity;              /**< Quantity (register/coil count; value for fc 05/06) */
    uint8_t is_request;             /**< Most recent frame was a client request */
    uint8_t is_exception;           /**< Most recent response was a Modbus exception */
    uint8_t exception_code;         /**< Modbus exception code (1-11) */
    uint16_t request_count;         /**< Parsed request frames */
    uint16_t response_count;        /**< Parsed response frames */

    /* @internal Frame boundary state - do not use */
    uint8_t parse_state;            /**< @internal Reserved */
    uint16_t pending_len;           /**< @internal Partial frame buffer length */
    uint16_t frame_need;            /**< @internal Total bytes needed for current frame (0 = awaiting MBAP header) */
    uint8_t pending[DPI_META_MODBUS_FRAME_BUF_LEN]; /**< @internal Partial frame buffer (MBAP 7 + PDU 253 + margin) */
} meta_modbus_state_t;

/* ============================================================================
 * MQTT Metadata
 * ============================================================================ */

/**
 * @brief MQTT metadata state (incremental protocol)
 */
typedef struct meta_mqtt_state {
    /* Public fields */
    char client_id[DPI_META_MQTT_CLIENT_ID_LEN];    /**< CONNECT client identifier */
    char username[DPI_META_MQTT_USER_LEN];          /**< CONNECT username */
    char topic[DPI_META_MQTT_TOPIC_LEN];            /**< Most recent PUBLISH topic */
    uint8_t message_type;           /**< Most recent packet type (1-14) */
    uint8_t protocol_version;       /**< CONNECT protocol level (3=3.1, 4=3.1.1, 5=5.0) */
    uint8_t qos;                    /**< Most recent PUBLISH QoS level */
    uint8_t is_anonymous;           /**< CONNECT without username flag */
    uint16_t publish_count;         /**< PUBLISH packets observed */

    /* @internal Frame boundary state - do not use */
    uint8_t parse_state;            /**< @internal Reserved */
    uint16_t pending_len;           /**< @internal Partial frame buffer length */
    uint16_t frame_need;            /**< @internal Total bytes needed for current frame (0 = awaiting fixed header) */
    uint8_t pending[DPI_META_MQTT_FRAME_BUF_LEN];   /**< @internal Partial frame buffer (typical CONNECT/PUBLISH) */
} meta_mqtt_state_t;

/* ============================================================================
 * Metadata Result Union
 * ============================================================================ */

/**
 * @brief Metadata extraction result
 *
 * Union of all protocol metadata types. Callers must check type
 * to determine which union member is valid. Only use public fields;
 * internal parser state fields are for implementation only.
 */
typedef struct metadata_result {
    meta_type_t type;
    union {
        meta_http_state_t http;
        meta_tls_state_t tls;
        meta_dns_state_t dns;
        meta_smtp_state_t smtp;
        meta_ftp_state_t ftp;
        meta_ssh_state_t ssh;
        meta_mysql_state_t mysql;
        meta_postgres_state_t postgres;
        meta_redis_state_t redis;
        meta_modbus_state_t modbus;
        meta_mqtt_state_t mqtt;
    } data;
} metadata_result_t;

/* ============================================================================
 * Type Name Utilities
 * ============================================================================ */

/**
 * @brief Get metadata type name string
 * @param type Metadata type enumeration
 * @return Type name string or "UNKNOWN"
 */
const char *metadata_type_name(meta_type_t type);

#ifdef __cplusplus
}
#endif

#endif /* METADATA_TYPES_H */