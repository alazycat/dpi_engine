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
#include <string.h>
#include <time.h>
#include <arpa/inet.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * IP Address Types (Unified IPv4/IPv6)
 * ============================================================================ */

/**
 * @brief IP address family
 */
#define DPI_IP_FAMILY_IPV4  4
#define DPI_IP_FAMILY_IPV6  6

/**
 * @brief Unified IP address structure supporting IPv4 and IPv6
 */
struct dpi_ip_addr {
    uint8_t family;                 /**< Address family: DPI_IP_FAMILY_IPV4 or DPI_IP_FAMILY_IPV6 */
    union {
        uint32_t v4;                /**< IPv4 address (network byte order) */
        uint8_t v6[16];             /**< IPv6 address (network byte order) */
    };
} __attribute__((packed));

/**
 * @brief Initialize IPv4 address
 */
static inline void dpi_ip_addr_set_v4(struct dpi_ip_addr *addr, uint32_t ip)
{
    addr->family = DPI_IP_FAMILY_IPV4;
    addr->v4 = ip;
    memset(addr->v6 + 4, 0, 12);  /* Clear unused bytes */
}

/**
 * @brief Initialize IPv6 address
 */
static inline void dpi_ip_addr_set_v6(struct dpi_ip_addr *addr, const uint8_t *ip6)
{
    addr->family = DPI_IP_FAMILY_IPV6;
    memcpy(addr->v6, ip6, 16);
}

/**
 * @brief Check if address is IPv4
 */
static inline bool dpi_ip_addr_is_v4(const struct dpi_ip_addr *addr)
{
    return addr->family == DPI_IP_FAMILY_IPV4;
}

/**
 * @brief Check if address is IPv6
 */
static inline bool dpi_ip_addr_is_v6(const struct dpi_ip_addr *addr)
{
    return addr->family == DPI_IP_FAMILY_IPV6;
}

/**
 * @brief Compare two IP addresses
 * @return 0 if equal, -1 if a < b, 1 if a > b
 */
static inline int dpi_ip_addr_cmp(const struct dpi_ip_addr *a, const struct dpi_ip_addr *b)
{
    if (a->family != b->family) {
        return (int)a->family - (int)b->family;
    }

    if (a->family == DPI_IP_FAMILY_IPV4) {
        if (a->v4 < b->v4) return -1;
        if (a->v4 > b->v4) return 1;
        return 0;
    }

    /* IPv6 comparison */
    return memcmp(a->v6, b->v6, 16);
}

/**
 * @brief Format IP address to string
 * @param addr IP address
 * @param buf Output buffer (should be at least INET6_ADDRSTRLEN bytes)
 * @param size Buffer size
 * @return Pointer to buf on success, NULL on failure
 */
static inline const char *dpi_ip_addr_str(const struct dpi_ip_addr *addr,
                                           char *buf, size_t size)
{
    if (addr->family == DPI_IP_FAMILY_IPV4) {
        struct in_addr v4_addr = { .s_addr = addr->v4 };
        return inet_ntop(AF_INET, &v4_addr, buf, size);
    } else if (addr->family == DPI_IP_FAMILY_IPV6) {
        return inet_ntop(AF_INET6, addr->v6, buf, size);
    }
    return NULL;
}

/* ============================================================================
 * Basic Types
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
    DPI_META_MYSQL,      /* MySQL database */
    DPI_META_POSTGRES,   /* PostgreSQL database */
    DPI_META_REDIS,      /* Redis */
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
    char query_name[256];           /**< Query domain name */
    uint16_t query_type;           /**< Query type: A=1, AAAA=28, etc. */
    uint16_t query_class;          /**< Query class: IN=1 */
    struct dpi_ip_addr response_ips[16];  /**< Response IP addresses (IPv4 or IPv6) */
    uint16_t response_ip_count;    /**< Number of response IPs */
    uint8_t  response_code;        /**< DNS response code */
    uint8_t  reserved[7];          /**< Reserved for alignment */
};

/* ============================================================================
 * SMTP Metadata Types
 * ============================================================================ */

/**
 * @brief SMTP authentication method
 */
enum dpi_smtp_auth_method {
    DPI_SMTP_AUTH_NONE = 0,
    DPI_SMTP_AUTH_PLAIN,
    DPI_SMTP_AUTH_LOGIN,
    DPI_SMTP_AUTH_CRAM_MD5,
    DPI_SMTP_AUTH_DIGEST_MD5,
    DPI_SMTP_AUTH_XOAUTH2,
    DPI_SMTP_AUTH_OTHER,
};

/**
 * @brief SMTP metadata
 */
struct dpi_meta_smtp {
    struct dpi_metadata_hdr hdr;
    char mail_from[256];           /**< MAIL FROM address */
    char rcpt_to[1024];            /**< RCPT TO addresses (semicolon separated) */
    char subject[512];            /**< Email subject (raw, not MIME decoded) */
    char auth_user[128];           /**< AUTH username */
    char client_id[256];           /**< EHLO client identifier */
    char server_id[256];           /**< Server 220 response identifier */
    uint32_t mail_size;           /**< Email size from SIZE command */
    uint8_t  auth_method;         /**< Authentication method enum */
    uint8_t  use_tls;              /**< STARTTLS flag */
    uint8_t  login_success;        /**< Authentication success flag */
    uint8_t  reserved[5];          /**< Reserved for alignment */
};

/* ============================================================================
 * FTP Metadata Types
 * ============================================================================ */

/**
 * @brief FTP transfer type
 */
enum dpi_ftp_transfer_type {
    DPI_FTP_TYPE_ASCII = 0,
    DPI_FTP_TYPE_BINARY = 1,
};

/**
 * @brief FTP transfer direction
 */
enum dpi_ftp_transfer_dir {
    DPI_FTP_DIR_DOWNLOAD = 0,      /**< RETR - download from server */
    DPI_FTP_DIR_UPLOAD = 1,       /**< STOR - upload to server */
};

/**
 * @brief FTP metadata
 */
struct dpi_meta_ftp {
    struct dpi_metadata_hdr hdr;
    char username[128];           /**< USER command value */
    char client_id[256];          /**< Client SYST response */
    char server_id[256];          /**< Server 220 response */
    char filename[512];          /**< Current transfer filename */
    char data_channel_ip[64];    /**< Data channel IP (from PASV/PORT) */
    uint16_t data_channel_port; /**< Data channel port */
    uint64_t file_size;          /**< File size (from SIZE command or transfer) */
    uint32_t bytes_transferred;  /**< Bytes transferred so far */
    uint8_t  transfer_type;      /**< ASCII or BINARY */
    uint8_t  transfer_dir;       /**< Upload or download */
    uint8_t  passive_mode;       /**< PASV (1) or PORT (0) */
    uint8_t  login_success;      /**< Login success flag */
    uint8_t  reserved[7];        /**< Reserved for alignment */
};

/* ============================================================================
 * SSH Metadata Types
 * ============================================================================ */

/**
 * @brief SSH authentication method
 */
enum dpi_ssh_auth_method {
    DPI_SSH_AUTH_UNKNOWN = 0,
    DPI_SSH_AUTH_NONE,           /**< No authentication */
    DPI_SSH_AUTH_PASSWORD,       /**< Password authentication */
    DPI_SSH_AUTH_PUBLICKEY,     /**< Public key authentication */
    DPI_SSH_AUTH_KEYBOARD,      /**< Keyboard-interactive */
    DPI_SSH_AUTH_HOSTBASED,     /**< Host-based authentication */
    DPI_SSH_AUTH_GSSAPI,        /**< GSSAPI authentication */
};

/**
 * @brief SSH metadata
 */
struct dpi_meta_ssh {
    struct dpi_metadata_hdr hdr;
    char client_version[64];       /**< Client version string (SSH-2.0-OpenSSH_8.4) */
    char server_version[64];       /**< Server version string (SSH-2.0-OpenSSH_8.4p1) */
    char hassh_client[33];        /**< HASSH client fingerprint (MD5) */
    char hassh_server[33];        /**< HASSH server fingerprint (MD5) */
    char kex_algorithms[256];      /**< Key exchange algorithms */
    char encryption_client[128];   /**< Client-to-server encryption */
    char encryption_server[128];   /**< Server-to-client encryption */
    char mac_client[64];           /**< Client-to-server MAC */
    char mac_server[64];           /**< Server-to-client MAC */
    char host_key_type[32];        /**< Host key type (rsa-sha2-256, ecdsa, etc.) */
    uint8_t  auth_method;         /**< Authentication method enum */
    uint8_t  auth_success;        /**< Authentication success flag */
    uint8_t  protocol_version;    /**< SSH protocol version (1 or 2) */
    uint8_t  handshake_complete;  /**< Handshake completion flag */
    uint8_t  obsolete_cipher;     /**< Obsolete cipher detected flag */
};

/* ============================================================================
 * MySQL Metadata Types
 * ============================================================================ */

/**
 * @brief MySQL command type enumeration
 */
enum dpi_mysql_command {
    DPI_MYSQL_CMD_SLEEP = 0,
    DPI_MYSQL_CMD_QUIT = 1,
    DPI_MYSQL_CMD_INIT_DB = 2,
    DPI_MYSQL_CMD_QUERY = 3,
    DPI_MYSQL_CMD_FIELD_LIST = 4,
    DPI_MYSQL_CMD_CREATE_DB = 5,
    DPI_MYSQL_CMD_DROP_DB = 6,
    DPI_MYSQL_CMD_REFRESH = 7,
    DPI_MYSQL_CMD_SHUTDOWN = 8,
    DPI_MYSQL_CMD_STATISTICS = 9,
    DPI_MYSQL_CMD_PROCESS_INFO = 10,
    DPI_MYSQL_CMD_CONNECT = 11,
    DPI_MYSQL_CMD_PROCESS_KILL = 12,
    DPI_MYSQL_CMD_DEBUG = 13,
    DPI_MYSQL_CMD_PING = 14,
    DPI_MYSQL_CMD_TIME = 15,
    DPI_MYSQL_CMD_DELAYED_INSERT = 16,
    DPI_MYSQL_CMD_CHANGE_USER = 17,
    DPI_MYSQL_CMD_BINLOG_DUMP = 18,
    DPI_MYSQL_CMD_TABLE_DUMP = 19,
    DPI_MYSQL_CMD_CONNECT_OUT = 20,
    DPI_MYSQL_CMD_REGISTER_SLAVE = 21,
    DPI_MYSQL_CMD_STMT_PREPARE = 22,
    DPI_MYSQL_CMD_STMT_EXECUTE = 23,
    DPI_MYSQL_CMD_STMT_SEND_LONG_DATA = 24,
    DPI_MYSQL_CMD_STMT_CLOSE = 25,
    DPI_MYSQL_CMD_STMT_RESET = 26,
    DPI_MYSQL_CMD_SET_OPTION = 27,
    DPI_MYSQL_CMD_STMT_FETCH = 28,
    DPI_MYSQL_CMD_RESET_CONNECTION = 31,
};

/**
 * @brief MySQL authentication method
 */
enum dpi_mysql_auth_method {
    DPI_MYSQL_AUTH_UNKNOWN = 0,
    DPI_MYSQL_AUTH_NATIVE = 1,       /**< mysql_native_password */
    DPI_MYSQL_AUTH_SHA256 = 2,       /**< sha256_password */
    DPI_MYSQL_AUTH_CACHING_SHA2 = 3, /**< caching_sha2_password */
    DPI_MYSQL_AUTH_CLEAR = 4,        /**< mysql_clear_password */
    DPI_MYSQL_AUTH_LDAP = 5,         /**< authentication_ldap */
    DPI_MYSQL_AUTH_PLUGIN = 6,       /**< Other plugin-based auth */
};

/**
 * @brief MySQL metadata structure
 */
struct dpi_meta_mysql {
    struct dpi_metadata_hdr hdr;
    char username[64];              /**< Login username */
    char database[64];              /**< Current/selected database */
    char server_version[32];        /**< MySQL server version (e.g., "5.7.32-log") */
    char client_version[32];        /**< Client version (from greeting response) */
    char query[2048];               /**< SQL query (truncated to fit) */
    char table[128];                /**< Extracted table name */
    char auth_plugin[32];           /**< Authentication plugin name */
    uint32_t connection_id;         /**< MySQL connection ID */
    uint16_t server_port;           /**< Server port (default 3306) */
    uint16_t error_code;            /**< Error code (if error response) */
    uint8_t  command;               /**< Current command type */
    uint8_t  auth_method;           /**< Authentication method enum */
    uint8_t  auth_success;          /**< Authentication success flag */
    uint8_t  ssl_enabled;            /**< SSL/TLS connection flag */
    uint8_t  is_admin;               /**< Admin command flag */
    uint8_t  sensitive_op;           /**< Sensitive operation flag (DROP/DELETE/TRUNCATE) */
    uint8_t  reserved[3];           /**< Reserved for alignment */
};

/* ============================================================================
 * PostgreSQL Metadata Types
 * ============================================================================ */

/**
 * @brief PostgreSQL message type enumeration
 */
enum dpi_pgsql_msg_type {
    DPI_PGSQL_MSG_QUERY = 'Q',       /**< Simple Query */
    DPI_PGSQL_MSG_PARSE = 'P',       /**< Parse (prepared statement) */
    DPI_PGSQL_MSG_BIND = 'B',        /**< Bind parameters */
    DPI_PGSQL_MSG_EXECUTE = 'E',     /**< Execute */
    DPI_PGSQL_MSG_DESCRIBE = 'D',    /**< Describe portal/statement */
    DPI_PGSQL_MSG_SYNC = 'S',        /**< Sync */
    DPI_PGSQL_MSG_CLOSE = 'C',       /**< Close portal/statement */
    DPI_PGSQL_MSG_TERMINATE = 'X',   /**< Terminate connection */
    DPI_PGSQL_MSG_COPY_DATA = 'd',   /**< COPY data */
    DPI_PGSQL_MSG_COPY_DONE = 'c',   /**< COPY done */
    DPI_PGSQL_MSG_COPY_FAIL = 'f',   /**< COPY fail */
    DPI_PGSQL_MSG_AUTH = 'R',        /**< Authentication message (backend) */
    DPI_PGSQL_MSG_ERROR = 'E',       /**< Error response (backend) */
    DPI_PGSQL_MSG_NOTICE = 'N',      /**< Notice (backend) */
    DPI_PGSQL_MSG_PARAMETER = 'S',   /**< Parameter status (backend) */
    DPI_PGSQL_MSG_BACKEND_KEY = 'K', /**< Backend key data (backend) */
    DPI_PGSQL_MSG_READY = 'Z',       /**< Ready for query (backend) */
    DPI_PGSQL_MSG_ROW_DESC = 'T',    /**< Row description (backend) */
    DPI_PGSQL_MSG_DATA_ROW = 'D',    /**< Data row (backend) */
    DPI_PGSQL_MSG_COMPLETE = 'C',    /**< Command complete (backend) */
    DPI_PGSQL_MSG_EMPTY = 'I',       /**< Empty query (backend) */
};

/**
 * @brief PostgreSQL authentication method
 */
enum dpi_pgsql_auth_method {
    DPI_PGSQL_AUTH_UNKNOWN = 0,
    DPI_PGSQL_AUTH_OK = 3,           /**< AuthenticationOk */
    DPI_PGSQL_AUTH_KERBEROS = 4,     /**< KerberosV4 (obsolete) */
    DPI_PGSQL_AUTH_KERBEROS5 = 5,    /**< KerberosV5 */
    DPI_PGSQL_AUTH_CLEARTEXT = 6,    /**< CleartextPassword */
    DPI_PGSQL_AUTH_MD5 = 7,          /**< MD5Password */
    DPI_PGSQL_AUTH_GSS = 8,          /**< GSSAPI */
    DPI_PGSQL_AUTH_GSS_CONTINUE = 9, /**< GSSAPI continue */
    DPI_PGSQL_AUTH_SSPI = 10,        /**< SSPI (Windows) */
    DPI_PGSQL_AUTH_SASL = 11,        /**< SASL (SCRAM-SHA-256) */
    DPI_PGSQL_AUTH_SASL_CONTINUE = 12, /**< SASL continue */
    DPI_PGSQL_AUTH_SASL_FINAL = 13,  /**< SASL final */
};

/**
 * @brief PostgreSQL metadata structure
 */
struct dpi_meta_postgres {
    struct dpi_metadata_hdr hdr;
    char username[64];              /**< Login username */
    char database[64];              /**< Target database */
    char server_version[32];        /**< PostgreSQL server version (e.g., "14.2") */
    char client_encoding[32];       /**< Client encoding (UTF8, LATIN1, etc.) */
    char query[2048];               /**< SQL query (truncated to fit) */
    char table[128];                /**< Extracted table name */
    char error_message[256];        /**< Error message if failed */
    char application_name[64];      /**< Application name parameter */
    uint32_t backend_pid;           /**< Backend process PID */
    uint32_t backend_key;           /**< Cancel key */
    uint16_t server_port;           /**< Server port (default 5432) */
    uint8_t  msg_type;              /**< Current message type */
    uint8_t  auth_method;           /**< Authentication method enum */
    uint8_t  auth_success;          /**< Authentication success flag */
    uint8_t  ssl_used;              /**< SSL connection flag */
    uint8_t  is_prepared;           /**< Prepared statement flag */
    uint8_t  sensitive_op;          /**< Sensitive operation flag */
    uint8_t  reserved[3];           /**< Reserved for alignment */
};

/* ============================================================================
 * Redis Metadata Types
 * ============================================================================ */

/**
 * @brief Redis operation type enumeration
 */
enum dpi_redis_op_type {
    DPI_REDIS_OP_READ = 0,         /**< Read operations: GET, HGET, LPOP, RPOP, etc. */
    DPI_REDIS_OP_WRITE = 1,        /**< Write operations: SET, HSET, LPUSH, RPUSH, etc. */
    DPI_REDIS_OP_DELETE = 2,       /**< Delete operations: DEL, UNLINK, FLUSHDB, etc. */
    DPI_REDIS_OP_ADMIN = 3,        /**< Admin operations: CONFIG, SHUTDOWN, INFO, etc. */
    DPI_REDIS_OP_TRANS = 4,        /**< Transaction: MULTI, EXEC, WATCH, etc. */
};

/**
 * @brief Redis metadata structure
 */
struct dpi_meta_redis {
    struct dpi_metadata_hdr hdr;
    char command[32];              /**< Redis command (uppercase) */
    char key[512];                 /**< First key argument */
    char pattern[256];             /**< Pattern for KEYS/SCAN commands */
    char client_addr[64];          /**< Client address (from CLIENT LIST) */
    char server_version[16];       /**< Redis version (from INFO) */
    char error_message[128];       /**< Error message if failed */
    uint32_t db_index;             /**< Current database index (from SELECT) */
    uint32_t key_count;            /**< Number of keys in command */
    uint32_t value_size;           /**< Value size for SET/HSET */
    uint8_t  op_type;              /**< Operation type enum */
    uint8_t  is_dangerous;         /**< Dangerous command flag */
    uint8_t  auth_success;         /**< Authentication success flag */
    uint8_t  is_cluster;           /**< Cluster command flag */
    uint8_t  reserved[4];          /**< Reserved for alignment */
};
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