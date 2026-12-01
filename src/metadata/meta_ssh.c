/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_ssh.c - SSH Metadata Extraction Implementation
 */

#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <arpa/inet.h>

#include <ndpi/ndpi_api.h>
#include <ndpi/ndpi_protocol_ids.h>

#include "meta_ssh.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * SSH Auth Method Strings
 * ============================================================================ */

static const char *ssh_auth_strings[] = {
    [SSH_AUTH_UNKNOWN]   = "UNKNOWN",
    [SSH_AUTH_NONE]      = "none",
    [SSH_AUTH_PASSWORD]  = "password",
    [SSH_AUTH_PUBLICKEY] = "publickey",
    [SSH_AUTH_KEYBOARD]  = "keyboard-interactive",
    [SSH_AUTH_HOSTBASED] = "hostbased",
    [SSH_AUTH_GSSAPI]    = "gssapi-with-mic",
};

/* ============================================================================
 * SSH Protocol Constants
 * ============================================================================ */

#define SSH_MSG_KEXINIT     20
#define SSH_MSG_NEWKEYS     21
#define SSH_MSG_USERAUTH_SUCCESS 52
#define SSH_MSG_USERAUTH_FAILURE 51

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

static int parse_version_exchange(const char *data, uint32_t len,
                                   char *version, size_t version_size)
{
    const char *end;
    size_t ver_len;

    if (data == NULL || len == 0 || version == NULL || version_size == 0) {
        return -DPI_EINVAL;
    }

    end = memchr(data, '\n', len);
    if (end == NULL) {
        end = data + len;
    }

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

static void extract_first_algorithm(const char *algs, char *buf, size_t buf_size)
{
    if (algs == NULL || buf == NULL || buf_size == 0) {
        return;
    }

    const char *end = strchr(algs, ',');
    if (end == NULL) {
        dpi_strlcpy(buf, algs, buf_size);
    } else {
        size_t len = end - algs;
        if (len >= buf_size) {
            len = buf_size - 1;
        }
        memcpy(buf, algs, len);
        buf[len] = '\0';
    }
}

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
        if (strstr(cipher, obsolete_ciphers[i]) != NULL) {
            return true;
        }
    }

    return false;
}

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
            dpi_strlcpy(buf, key_types[i].type, buf_size);
            return;
        }
    }

    extract_first_algorithm(alg, buf, buf_size);
}

static int parse_kexinit(const uint8_t *data, uint32_t len, meta_ssh_state_t *ssh)
{
    uint32_t offset;
    uint32_t str_len;
    char tmp_buf[512];

    if (data == NULL || len < 17 || ssh == NULL) {
        return -DPI_EINVAL;
    }

    if (data[0] != SSH_MSG_KEXINIT) {
        return -DPI_EINVAL;
    }

    offset = 17;  /* Skip msg_type(1) + cookie(16) */

    /* Key exchange algorithms */
    if (offset + 4 > len) return -DPI_EINVAL;
    str_len = ntohl(*(uint32_t *)(data + offset));
    offset += 4;
    if (offset + str_len > len) return -DPI_EINVAL;
    if (str_len > 0 && str_len < sizeof(tmp_buf)) {
        memcpy(tmp_buf, data + offset, str_len);
        tmp_buf[str_len] = '\0';
        dpi_strlcpy(ssh->kex_algorithms, tmp_buf, sizeof(ssh->kex_algorithms));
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
        dpi_strlcpy(ssh->encryption_client, tmp_buf, sizeof(ssh->encryption_client));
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
        dpi_strlcpy(ssh->encryption_server, tmp_buf, sizeof(ssh->encryption_server));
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
        dpi_strlcpy(ssh->mac_client, tmp_buf, sizeof(ssh->mac_client));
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
        dpi_strlcpy(ssh->mac_server, tmp_buf, sizeof(ssh->mac_server));
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Handler Interface Implementation
 * ============================================================================ */

int meta_ssh_process_packet(const uint8_t *payload, uint16_t payload_len,
                              bool is_from_client, void *state)
{
    meta_ssh_state_t *ssh = (meta_ssh_state_t *)state;
    char version_buf[128];

    if (payload == NULL || payload_len == 0 || ssh == NULL) {
        return -DPI_EINVAL;
    }

    /* Check for version exchange */
    if (payload_len >= 4 && memcmp(payload, "SSH-", 4) == 0) {
        if (parse_version_exchange((const char *)payload, payload_len,
                                    version_buf, sizeof(version_buf)) == DPI_SUCCESS) {
            if (is_from_client) {
                dpi_strlcpy(ssh->client_version, version_buf, sizeof(ssh->client_version));
                if (memcmp(payload, "SSH-2.", 6) == 0) {
                    ssh->protocol_version = 2;
                } else if (memcmp(payload, "SSH-1.", 6) == 0) {
                    ssh->protocol_version = 1;
                }
            } else {
                dpi_strlcpy(ssh->server_version, version_buf, sizeof(ssh->server_version));
            }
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

int meta_ssh_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state)
{
    meta_ssh_state_t *ssh = (meta_ssh_state_t *)output;

    if (ndpi_flow == NULL || ssh == NULL) {
        return -DPI_EINVAL;
    }

    if (state != NULL) {
        meta_ssh_state_t *src = (meta_ssh_state_t *)state;
        memcpy(ssh, src, sizeof(meta_ssh_state_t));
        return DPI_SUCCESS;
    }

    memset(ssh, 0, sizeof(meta_ssh_state_t));
    if (ndpi_flow->protos.ssh.client_signature[0] != '\0') {
        dpi_strlcpy(ssh->client_version, ndpi_flow->protos.ssh.client_signature,
                    sizeof(ssh->client_version));
    }
    if (ndpi_flow->protos.ssh.server_signature[0] != '\0') {
        dpi_strlcpy(ssh->server_version, ndpi_flow->protos.ssh.server_signature,
                    sizeof(ssh->server_version));
    }
    if (ndpi_flow->protos.ssh.hassh_client[0] != '\0') {
        dpi_strlcpy(ssh->hassh_client, ndpi_flow->protos.ssh.hassh_client,
                    sizeof(ssh->hassh_client));
    }
    if (ndpi_flow->protos.ssh.hassh_server[0] != '\0') {
        dpi_strlcpy(ssh->hassh_server, ndpi_flow->protos.ssh.hassh_server,
                    sizeof(ssh->hassh_server));
    }

    return DPI_SUCCESS;
}

int meta_ssh_to_json(const void *meta, char *buf, size_t size)
{
    const meta_ssh_state_t *ssh = (const meta_ssh_state_t *)meta;
    char client_esc[128], server_esc[128];
    char hassh_c_esc[64], hassh_s_esc[64];
    char kex_esc[512], enc_c_esc[256], enc_s_esc[256];
    char mac_c_esc[128], mac_s_esc[128], key_esc[64];
    int n;

    if (ssh == NULL || buf == NULL || size == 0) {
        return -DPI_EINVAL;
    }

    dpi_json_escape(ssh->client_version, client_esc, sizeof(client_esc));
    dpi_json_escape(ssh->server_version, server_esc, sizeof(server_esc));
    dpi_json_escape(ssh->hassh_client, hassh_c_esc, sizeof(hassh_c_esc));
    dpi_json_escape(ssh->hassh_server, hassh_s_esc, sizeof(hassh_s_esc));
    dpi_json_escape(ssh->kex_algorithms, kex_esc, sizeof(kex_esc));
    dpi_json_escape(ssh->encryption_client, enc_c_esc, sizeof(enc_c_esc));
    dpi_json_escape(ssh->encryption_server, enc_s_esc, sizeof(enc_s_esc));
    dpi_json_escape(ssh->mac_client, mac_c_esc, sizeof(mac_c_esc));
    dpi_json_escape(ssh->mac_server, mac_s_esc, sizeof(mac_s_esc));
    dpi_json_escape(ssh->host_key_type, key_esc, sizeof(key_esc));

    n = snprintf(buf, size,
                 "{\"type\":\"SSH\","
                 "\"client_version\":\"%s\",\"server_version\":\"%s\","
                 "\"hassh_client\":\"%s\",\"hassh_server\":\"%s\","
                 "\"kex_algorithms\":\"%s\","
                 "\"encryption_client\":\"%s\",\"encryption_server\":\"%s\","
                 "\"mac_client\":\"%s\",\"mac_server\":\"%s\","
                 "\"host_key_type\":\"%s\","
                 "\"auth_method\":\"%s\",\"auth_success\":%u,"
                 "\"protocol_version\":%u,\"handshake_complete\":%u,"
                 "\"obsolete_cipher\":%u}",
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

const char *meta_ssh_auth_method_str(ssh_auth_method_t method)
{
    if (method >= 0 && method < (int)(sizeof(ssh_auth_strings) / sizeof(ssh_auth_strings[0]))) {
        return ssh_auth_strings[method];
    }
    return "UNKNOWN";
}

/* ============================================================================
 * Handler Registration
 * ============================================================================ */

static const metadata_handler_t ssh_handler = {
    .protocol_id = NDPI_PROTOCOL_SSH,
    .metadata_type = META_TYPE_SSH,
    .name = "SSH",
    .state_size = sizeof(meta_ssh_state_t),
    .process_packet = meta_ssh_process_packet,
    .extract = meta_ssh_extract,
    .to_json = meta_ssh_to_json,
};

const metadata_handler_t *meta_ssh_get_handler(void)
{
    return &ssh_handler;
}
