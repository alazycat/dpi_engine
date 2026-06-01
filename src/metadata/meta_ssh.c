/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_ssh.c - SSH Metadata Extraction Implementation
 */

#include <stdio.h>
#include <string.h>
#include <ctype.h>

#include <ndpi/ndpi_api.h>

#include "meta_ssh.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * SSH Auth Method Strings
 * ============================================================================ */

static const char *ssh_auth_strings[] = {
    [DPI_SSH_AUTH_UNKNOWN]   = "UNKNOWN",
    [DPI_SSH_AUTH_NONE]      = "none",
    [DPI_SSH_AUTH_PASSWORD]  = "password",
    [DPI_SSH_AUTH_PUBLICKEY] = "publickey",
    [DPI_SSH_AUTH_KEYBOARD]  = "keyboard-interactive",
    [DPI_SSH_AUTH_HOSTBASED] = "hostbased",
    [DPI_SSH_AUTH_GSSAPI]    = "gssapi-with-mic",
};

/* ============================================================================
 * SSH Protocol Constants
 * ============================================================================ */

#define SSH_MSG_KEXINIT     20
#define SSH_MSG_NEWKEYS     21
#define SSH_MSG_KEXDH_REPLY 31
#define SSH_MSG_USERAUTH    50
#define SSH_MSG_USERAUTH_SUCCESS 52
#define SSH_MSG_USERAUTH_FAILURE 51

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

/**
 * @brief Safe string copy with length check
 */
static void safe_strcpy(char *dest, const char *src, size_t dest_size)
{
    if (src == NULL || dest == NULL || dest_size == 0) {
        return;
    }

    size_t src_len = strlen(src);
    if (src_len >= dest_size) {
        src_len = dest_size - 1;
    }

    memcpy(dest, src, src_len);
    dest[src_len] = '\0';
}

/**
 * @brief Escape JSON string (basic implementation)
 */
static int json_escape(const char *src, char *dest, size_t dest_size)
{
    size_t i, j;

    if (src == NULL || dest == NULL || dest_size == 0) {
        return 0;
    }

    for (i = 0, j = 0; src[i] != '\0' && j < dest_size - 1; i++) {
        char c = src[i];
        if (c == '"' || c == '\\') {
            if (j + 1 < dest_size - 1) {
                dest[j++] = '\\';
                dest[j++] = c;
            }
        } else if (c >= 32 && c < 127) {
            dest[j++] = c;
        }
    }
    dest[j] = '\0';

    return (int)j;
}

/**
 * @brief Parse SSH version exchange string
 */
static int parse_version_exchange(const char *data, uint32_t len,
                                   char *version, size_t version_size)
{
    const char *end;
    size_t ver_len;

    if (data == NULL || len == 0 || version == NULL || version_size == 0) {
        return -DPI_EINVAL;
    }

    /* Find end of line */
    end = memchr(data, '\n', len);
    if (end == NULL) {
        end = data + len;
    }

    /* Skip CR if present */
    if (end > data && *(end - 1) == '\r') {
        end--;
    }

    ver_len = end - data;
    if (ver_len >= version_size) {
        ver_len = version_size - 1;
    }

    memcpy(version, data, ver_len);
    version[ver_len] = '\0';

    return DPI_SUCCESS;
}

/**
 * @brief Extract algorithm name from algorithm list
 * Algorithm lists in SSH are comma-separated
 */
static void extract_first_algorithm(const char *algs, char *buf, size_t buf_size)
{
    if (algs == NULL || buf == NULL || buf_size == 0) {
        return;
    }

    const char *end = strchr(algs, ',');
    if (end == NULL) {
        safe_strcpy(buf, algs, buf_size);
    } else {
        size_t len = end - algs;
        if (len >= buf_size) {
            len = buf_size - 1;
        }
        memcpy(buf, algs, len);
        buf[len] = '\0';
    }
}

/**
 * @brief Detect if cipher is obsolete/weak
 */
static bool is_obsolete_cipher(const char *cipher)
{
    static const char *obsolete_ciphers[] = {
        "aes128-cbc", "aes192-cbc", "aes256-cbc",
        "3des-cbc", "blowfish-cbc", "arcfour",
        NULL
    };

    if (cipher == NULL) {
        return false;
    }

    for (int i = 0; obsolete_ciphers[i] != NULL; i++) {
        /* Use strstr for substring match */
        if (strstr(cipher, obsolete_ciphers[i]) != NULL) {
            return true;
        }
    }

    return false;
}

/**
 * @brief Extract host key type from algorithm name
 */
static void extract_host_key_type(const char *alg, char *buf, size_t buf_size)
{
    static const struct {
        const char *pattern;
        const char *type;
    } key_types[] = {
        {"rsa-sha2-256", "rsa-sha2-256"},
        {"rsa-sha2-512", "rsa-sha2-512"},
        {"ssh-rsa", "ssh-rsa"},
        {"ecdsa-sha2-nistp256", "ecdsa-p256"},
        {"ecdsa-sha2-nistp384", "ecdsa-p384"},
        {"ecdsa-sha2-nistp521", "ecdsa-p521"},
        {"ssh-ed25519", "ed25519"},
        {"ssh-ed448", "ed448"},
        {"ssh-dss", "ssh-dss"},
        {NULL, NULL}
    };

    if (alg == NULL || buf == NULL || buf_size == 0) {
        return;
    }

    for (int i = 0; key_types[i].pattern != NULL; i++) {
        if (strstr(alg, key_types[i].pattern) != NULL) {
            safe_strcpy(buf, key_types[i].type, buf_size);
            return;
        }
    }

    /* Fallback: use first algorithm */
    extract_first_algorithm(alg, buf, buf_size);
}

/**
 * @brief Parse SSH KEXINIT packet
 */
static int parse_kexinit(const uint8_t *data, uint32_t len,
                          struct dpi_meta_ssh *ssh)
{
    uint32_t offset;
    uint32_t str_len;
    char tmp_buf[512];

    if (data == NULL || len < 17 || ssh == NULL) {
        return -DPI_EINVAL;
    }

    /* Check packet type */
    if (data[0] != SSH_MSG_KEXINIT) {
        return -DPI_EINVAL;
    }

    /* Skip: msg_type(1) + cookie(16) */
    offset = 17;

    /* Parse algorithm lists in order:
     * 1. kex_algorithms
     * 2. server_host_key_algorithms
     * 3. encryption_algorithms_client_to_server
     * 4. encryption_algorithms_server_to_client
     * 5. mac_algorithms_client_to_server
     * 6. mac_algorithms_server_to_client
     * 7. compression_algorithms_client_to_server
     * 8. compression_algorithms_server_to_client
     * 9. languages_client_to_server
     * 10. languages_server_to_client
     */

    /* Key exchange algorithms */
    if (offset + 4 > len) return -DPI_EINVAL;
    str_len = ntohl(*(uint32_t *)(data + offset));
    offset += 4;
    if (offset + str_len > len) return -DPI_EINVAL;
    if (str_len > 0 && str_len < sizeof(tmp_buf)) {
        memcpy(tmp_buf, data + offset, str_len);
        tmp_buf[str_len] = '\0';
        safe_strcpy(ssh->kex_algorithms, tmp_buf, sizeof(ssh->kex_algorithms));
    }
    offset += str_len;

    /* Server host key algorithms */
    if (offset + 4 > len) return -DPI_EINVAL;
    str_len = ntohl(*(uint32_t *)(data + offset));
    offset += 4;
    if (offset + str_len > len) return -DPI_EINVAL;
    if (str_len > 0 && str_len < sizeof(tmp_buf)) {
        memcpy(tmp_buf, data + offset, str_len);
        tmp_buf[str_len] = '\0';
        extract_host_key_type(tmp_buf, ssh->host_key_type, sizeof(ssh->host_key_type));
    }
    offset += str_len;

    /* Encryption client-to-server */
    if (offset + 4 > len) return -DPI_EINVAL;
    str_len = ntohl(*(uint32_t *)(data + offset));
    offset += 4;
    if (offset + str_len > len) return -DPI_EINVAL;
    if (str_len > 0 && str_len < sizeof(tmp_buf)) {
        memcpy(tmp_buf, data + offset, str_len);
        tmp_buf[str_len] = '\0';
        safe_strcpy(ssh->encryption_client, tmp_buf, sizeof(ssh->encryption_client));
        if (is_obsolete_cipher(tmp_buf)) {
            ssh->obsolete_cipher = 1;
        }
    }
    offset += str_len;

    /* Encryption server-to-client */
    if (offset + 4 > len) return -DPI_EINVAL;
    str_len = ntohl(*(uint32_t *)(data + offset));
    offset += 4;
    if (offset + str_len > len) return -DPI_EINVAL;
    if (str_len > 0 && str_len < sizeof(tmp_buf)) {
        memcpy(tmp_buf, data + offset, str_len);
        tmp_buf[str_len] = '\0';
        safe_strcpy(ssh->encryption_server, tmp_buf, sizeof(ssh->encryption_server));
        if (is_obsolete_cipher(tmp_buf)) {
            ssh->obsolete_cipher = 1;
        }
    }
    offset += str_len;

    /* MAC client-to-server */
    if (offset + 4 > len) return -DPI_EINVAL;
    str_len = ntohl(*(uint32_t *)(data + offset));
    offset += 4;
    if (offset + str_len > len) return -DPI_EINVAL;
    if (str_len > 0 && str_len < sizeof(tmp_buf)) {
        memcpy(tmp_buf, data + offset, str_len);
        tmp_buf[str_len] = '\0';
        safe_strcpy(ssh->mac_client, tmp_buf, sizeof(ssh->mac_client));
    }
    offset += str_len;

    /* MAC server-to-client */
    if (offset + 4 > len) return -DPI_EINVAL;
    str_len = ntohl(*(uint32_t *)(data + offset));
    offset += 4;
    if (offset + str_len > len) return -DPI_EINVAL;
    if (str_len > 0 && str_len < sizeof(tmp_buf)) {
        memcpy(tmp_buf, data + offset, str_len);
        tmp_buf[str_len] = '\0';
        safe_strcpy(ssh->mac_server, tmp_buf, sizeof(ssh->mac_server));
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Public Functions
 * ============================================================================ */

int meta_ssh_process_packet(const uint8_t *payload, uint32_t payload_len,
                              bool is_from_client, struct dpi_meta_ssh *ssh)
{
    char version_buf[128];

    if (payload == NULL || payload_len == 0 || ssh == NULL) {
        return -DPI_EINVAL;
    }

    /* Check for version exchange (starts with "SSH-") */
    if (payload_len >= 4 && memcmp(payload, "SSH-", 4) == 0) {
        /* Version exchange phase */
        if (parse_version_exchange((const char *)payload, payload_len,
                                    version_buf, sizeof(version_buf)) == DPI_SUCCESS) {
            if (is_from_client) {
                safe_strcpy(ssh->client_version, version_buf, sizeof(ssh->client_version));
                /* Parse protocol version */
                if (memcmp(payload, "SSH-2.", 6) == 0) {
                    ssh->protocol_version = 2;
                } else if (memcmp(payload, "SSH-1.", 6) == 0) {
                    ssh->protocol_version = 1;
                }
            } else {
                safe_strcpy(ssh->server_version, version_buf, sizeof(ssh->server_version));
            }
            ssh->hdr.timestamp = time(NULL);
        }
        return DPI_SUCCESS;
    }

    /* Check for KEXINIT packet */
    if (payload_len >= 1 && payload[0] == SSH_MSG_KEXINIT) {
        int ret = parse_kexinit(payload, payload_len, ssh);
        if (ret == DPI_SUCCESS) {
            ssh->handshake_complete = 1;
        }
        return ret;
    }

    /* Check for USERAUTH_SUCCESS */
    if (payload_len >= 1 && payload[0] == SSH_MSG_USERAUTH_SUCCESS) {
        ssh->auth_success = 1;
        return DPI_SUCCESS;
    }

    /* Check for USERAUTH_FAILURE */
    if (payload_len >= 1 && payload[0] == SSH_MSG_USERAUTH_FAILURE) {
        ssh->auth_success = 0;
        return DPI_SUCCESS;
    }

    return DPI_SUCCESS;
}

int meta_ssh_extract(struct ndpi_flow_struct *ndpi_flow,
                      struct dpi_meta_ssh *ssh)
{
    if (ndpi_flow == NULL || ssh == NULL) {
        return -DPI_EINVAL;
    }

    memset(ssh, 0, sizeof(struct dpi_meta_ssh));

    /* Extract version strings from nDPI signatures */
    if (ndpi_flow->protos.ssh.client_signature[0] != '\0') {
        safe_strcpy(ssh->client_version, ndpi_flow->protos.ssh.client_signature,
                    sizeof(ssh->client_version));
    }

    if (ndpi_flow->protos.ssh.server_signature[0] != '\0') {
        safe_strcpy(ssh->server_version, ndpi_flow->protos.ssh.server_signature,
                    sizeof(ssh->server_version));
    }

    /* Extract HASSH fingerprints */
    if (ndpi_flow->protos.ssh.hassh_client[0] != '\0') {
        safe_strcpy(ssh->hassh_client, ndpi_flow->protos.ssh.hassh_client,
                    sizeof(ssh->hassh_client));
    }

    if (ndpi_flow->protos.ssh.hassh_server[0] != '\0') {
        safe_strcpy(ssh->hassh_server, ndpi_flow->protos.ssh.hassh_server,
                    sizeof(ssh->hassh_server));
    }

    /* Note: obsolete_cipher would be detected during KEXINIT parsing */

    LOG_DEBUG("SSH extracted: client=%s, server=%s, hassh_c=%s, hassh_s=%s",
              ssh->client_version, ssh->server_version,
              ssh->hassh_client, ssh->hassh_server);

    return DPI_SUCCESS;
}

int meta_ssh_parse_version(const char *version_str,
                            uint8_t *proto_version,
                            char *software, size_t software_size)
{
    const char *dash;

    if (version_str == NULL || proto_version == NULL ||
        software == NULL || software_size == 0) {
        return -DPI_EINVAL;
    }

    /* Parse SSH-X.Y format */
    if (memcmp(version_str, "SSH-", 4) != 0) {
        return -DPI_EINVAL;
    }

    /* Extract protocol version */
    if (version_str[4] >= '0' && version_str[4] <= '9') {
        *proto_version = version_str[4] - '0';
    }

    /* Find software part after second dash */
    dash = strchr(version_str + 4, '-');
    if (dash != NULL) {
        dash++; /* Skip dash */
        /* Skip leading spaces */
        while (*dash == ' ') dash++;

        /* Extract until CR/LF or end */
        size_t i;
        for (i = 0; dash[i] != '\0' && dash[i] != '\r' && dash[i] != '\n' &&
             i < software_size - 1; i++) {
            software[i] = dash[i];
        }
        software[i] = '\0';
    } else {
        software[0] = '\0';
    }

    return DPI_SUCCESS;
}

bool meta_ssh_has_data(const struct ndpi_flow_struct *ndpi_flow)
{
    if (ndpi_flow == NULL) {
        return false;
    }

    /* Check if SSH signatures are populated */
    return (ndpi_flow->protos.ssh.client_signature[0] != '\0' ||
            ndpi_flow->protos.ssh.server_signature[0] != '\0');
}

const char *meta_ssh_auth_method_str(enum dpi_ssh_auth_method method)
{
    if (method >= 0 && method < (enum dpi_ssh_auth_method)ARRAY_SIZE(ssh_auth_strings)) {
        return ssh_auth_strings[method];
    }
    return "UNKNOWN";
}

int meta_ssh_to_json(const struct dpi_meta_ssh *ssh, char *buf, size_t size)
{
    char client_esc[128], server_esc[128];
    char hassh_c_esc[64], hassh_s_esc[64];
    char kex_esc[512], enc_c_esc[256], enc_s_esc[256];
    char mac_c_esc[128], mac_s_esc[128], key_esc[64];
    int n;

    if (ssh == NULL || buf == NULL || size == 0) {
        return -DPI_EINVAL;
    }

    json_escape(ssh->client_version, client_esc, sizeof(client_esc));
    json_escape(ssh->server_version, server_esc, sizeof(server_esc));
    json_escape(ssh->hassh_client, hassh_c_esc, sizeof(hassh_c_esc));
    json_escape(ssh->hassh_server, hassh_s_esc, sizeof(hassh_s_esc));
    json_escape(ssh->kex_algorithms, kex_esc, sizeof(kex_esc));
    json_escape(ssh->encryption_client, enc_c_esc, sizeof(enc_c_esc));
    json_escape(ssh->encryption_server, enc_s_esc, sizeof(enc_s_esc));
    json_escape(ssh->mac_client, mac_c_esc, sizeof(mac_c_esc));
    json_escape(ssh->mac_server, mac_s_esc, sizeof(mac_s_esc));
    json_escape(ssh->host_key_type, key_esc, sizeof(key_esc));

    n = snprintf(buf, size,
                 "{\"type\":\"SSH\",\"timestamp\":%lu,"
                 "\"client_version\":\"%s\",\"server_version\":\"%s\","
                 "\"hassh_client\":\"%s\",\"hassh_server\":\"%s\","
                 "\"kex_algorithms\":\"%s\","
                 "\"encryption_client\":\"%s\",\"encryption_server\":\"%s\","
                 "\"mac_client\":\"%s\",\"mac_server\":\"%s\","
                 "\"host_key_type\":\"%s\","
                 "\"auth_method\":\"%s\",\"auth_success\":%u,"
                 "\"protocol_version\":%u,\"handshake_complete\":%u,"
                 "\"obsolete_cipher\":%u}",
                 ssh->hdr.timestamp,
                 client_esc, server_esc,
                 hassh_c_esc, hassh_s_esc,
                 kex_esc,
                 enc_c_esc, enc_s_esc,
                 mac_c_esc, mac_s_esc,
                 key_esc,
                 meta_ssh_auth_method_str(ssh->auth_method),
                 ssh->auth_success,
                 ssh->protocol_version,
                 ssh->handshake_complete,
                 ssh->obsolete_cipher);

    return n;
}

int meta_ssh_to_log(const struct dpi_meta_ssh *ssh, char *buf, size_t size)
{
    char ts_buf[32];
    int n;

    if (ssh == NULL || buf == NULL || size == 0) {
        return -DPI_EINVAL;
    }

    dpi_time_format(ssh->hdr.timestamp, ts_buf, sizeof(ts_buf));

    n = snprintf(buf, size,
                 "[%s] SSH client=%s server=%s hassh_c=%s hassh_s=%s auth=%s",
                 ts_buf,
                 ssh->client_version,
                 ssh->server_version,
                 ssh->hassh_client,
                 ssh->hassh_server,
                 meta_ssh_auth_method_str(ssh->auth_method));

    return n;
}
