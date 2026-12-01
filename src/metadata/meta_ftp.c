/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_ftp.c - FTP Metadata Extraction Implementation
 */

#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <time.h>

#include <ndpi/ndpi_api.h>
#include <ndpi/ndpi_protocol_ids.h>

#include "meta_ftp.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * FTP Transfer Type Strings
 * ============================================================================ */

static const char *ftp_transfer_type_strings[] = {
    [FTP_TYPE_ASCII]  = "ASCII",
    [FTP_TYPE_BINARY] = "BINARY",
};

static const char *ftp_transfer_dir_strings[] = {
    [FTP_DIR_DOWNLOAD] = "DOWNLOAD",
    [FTP_DIR_UPLOAD]   = "UPLOAD",
};

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

static void extract_filename(const char *cmd, char *dest, size_t dest_size)
{
    const char *filename_start;
    if (cmd == NULL || dest == NULL || dest_size == 0) {
        return;
    }
    filename_start = strchr(cmd, ' ');
    if (filename_start != NULL) {
        filename_start++;
        while (*filename_start && isspace((unsigned char)*filename_start)) {
            filename_start++;
        }
        dpi_strlcpy(dest, filename_start, dest_size);
    }
}

static bool is_server_response(const char *line)
{
    return (line != NULL && isdigit((unsigned char)line[0]) &&
            isdigit((unsigned char)line[1]) && isdigit((unsigned char)line[2]));
}

static int parse_response_code(const char *line)
{
    if (line == NULL || !is_server_response(line)) {
        return 0;
    }
    return (line[0] - '0') * 100 + (line[1] - '0') * 10 + (line[2] - '0');
}

static void process_server_response(const char *line, meta_ftp_state_t *ftp)
{
    int code = parse_response_code(line);
    const char *msg = line + 4;

    switch (code) {
    case 220:
        dpi_strlcpy(ftp->server_id, msg, sizeof(ftp->server_id));
        break;
    case 230:
        ftp->login_success = 1;
        break;
    case 227: {
        int h1, h2, h3, h4, p1, p2;
        const char *start = strchr(line, '(');
        if (start && sscanf(start + 1, "%d,%d,%d,%d,%d,%d",
                           &h1, &h2, &h3, &h4, &p1, &p2) == 6) {
            snprintf(ftp->data_channel_ip, sizeof(ftp->data_channel_ip),
                     "%d.%d.%d.%d", h1, h2, h3, h4);
            ftp->data_channel_port = (uint16_t)(p1 * 256 + p2);
            ftp->passive_mode = 1;
        }
        break;
    }
    case 150: {
        const char *size_start = strrchr(line, '(');
        if (size_start != NULL) {
            unsigned long size;
            if (sscanf(size_start, "(%lu bytes)", &size) == 1 ||
                sscanf(size_start, "(%lu)", &size) == 1) {
                ftp->file_size = size;
            }
        }
        break;
    }
    case 530:
        ftp->login_success = 0;
        break;
    case 215:
        dpi_strlcpy(ftp->client_id, msg, sizeof(ftp->client_id));
        break;
    default:
        break;
    }
}

static void process_client_command(const char *line, meta_ftp_state_t *ftp)
{
    if (dpi_strncasecmp(line, "USER ", 5) == 0) {
        dpi_strlcpy(ftp->username, line + 5, sizeof(ftp->username));
        char *end = ftp->username + strlen(ftp->username) - 1;
        while (end > ftp->username && isspace((unsigned char)*end)) {
            *end-- = '\0';
        }
    }
    else if (dpi_strncasecmp(line, "PORT ", 5) == 0) {
        int h1, h2, h3, h4, p1, p2;
        const char *start = line + 5;
        if (sscanf(start, "%d,%d,%d,%d,%d,%d",
                   &h1, &h2, &h3, &h4, &p1, &p2) == 6) {
            snprintf(ftp->data_channel_ip, sizeof(ftp->data_channel_ip),
                     "%d.%d.%d.%d", h1, h2, h3, h4);
            ftp->data_channel_port = (uint16_t)(p1 * 256 + p2);
            ftp->passive_mode = 0;
        }
    }
    else if (dpi_strncasecmp(line, "TYPE ", 5) == 0) {
        const char *type = line + 5;
        while (*type && isspace((unsigned char)*type)) type++;
        if (toupper((unsigned char)type[0]) == 'A') {
            ftp->transfer_type = FTP_TYPE_ASCII;
        } else if (toupper((unsigned char)type[0]) == 'I') {
            ftp->transfer_type = FTP_TYPE_BINARY;
        }
    }
    else if (dpi_strncasecmp(line, "RETR ", 5) == 0) {
        extract_filename(line, ftp->filename, sizeof(ftp->filename));
        ftp->transfer_dir = FTP_DIR_DOWNLOAD;
    }
    else if (dpi_strncasecmp(line, "STOR ", 5) == 0) {
        extract_filename(line, ftp->filename, sizeof(ftp->filename));
        ftp->transfer_dir = FTP_DIR_UPLOAD;
    }
    else if (dpi_strncasecmp(line, "SIZE ", 5) == 0) {
        ftp->file_size = strtoull(line + 5, NULL, 10);
    }
}

/* ============================================================================
 * Handler Interface Implementation
 * ============================================================================ */

int meta_ftp_process_packet(const uint8_t *payload, uint16_t payload_len,
                             bool is_from_client, void *state)
{
    meta_ftp_state_t *ftp = (meta_ftp_state_t *)state;
    const char *data;
    const char *line_start, *line_end;
    char line_buf[1024];

    if (payload == NULL || payload_len == 0 || ftp == NULL) {
        return -DPI_EINVAL;
    }

    if (payload_len >= sizeof(line_buf)) {
        payload_len = sizeof(line_buf) - 1;
    }
    memcpy(line_buf, payload, payload_len);
    line_buf[payload_len] = '\0';
    data = line_buf;

    line_start = data;
    while (*line_start != '\0') {
        line_end = strchr(line_start, '\r');
        if (line_end == NULL) {
            line_end = strchr(line_start, '\n');
        }
        if (line_end == NULL) {
            line_end = line_start + strlen(line_start);
        }

        size_t line_len = line_end - line_start;
        if (line_len >= sizeof(line_buf)) {
            line_len = sizeof(line_buf) - 1;
        }
        char line[1024];
        memcpy(line, line_start, line_len);
        line[line_len] = '\0';

        if (line_len > 0) {
            if (is_from_client) {
                process_client_command(line, ftp);
            } else {
                process_server_response(line, ftp);
            }
        }

        if (*line_end == '\r' && line_end[1] == '\n') {
            line_start = line_end + 2;
        } else if (*line_end != '\0') {
            line_start = line_end + 1;
        } else {
            break;
        }
    }

    return DPI_SUCCESS;
}

int meta_ftp_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state)
{
    meta_ftp_state_t *ftp = (meta_ftp_state_t *)output;

    if (ftp == NULL) {
        return -DPI_EINVAL;
    }

    if (state != NULL) {
        meta_ftp_state_t *src = (meta_ftp_state_t *)state;
        memcpy(ftp, src, sizeof(meta_ftp_state_t));
        return DPI_SUCCESS;
    }

    memset(ftp, 0, sizeof(meta_ftp_state_t));

    if (ndpi_flow != NULL && ndpi_flow->host_server_name[0] != '\0') {
        dpi_strlcpy(ftp->server_id, ndpi_flow->host_server_name,
                    sizeof(ftp->server_id));
    }

    return DPI_SUCCESS;
}

int meta_ftp_to_json(const void *meta, char *buf, size_t size)
{
    const meta_ftp_state_t *ftp = (const meta_ftp_state_t *)meta;
    char user_esc[256], filename_esc[1024];
    char client_esc[512], server_esc[512];
    char data_ip_esc[128];
    int n;

    if (ftp == NULL || buf == NULL || size == 0) {
        return -DPI_EINVAL;
    }

    dpi_json_escape(ftp->username, user_esc, sizeof(user_esc));
    dpi_json_escape(ftp->filename, filename_esc, sizeof(filename_esc));
    dpi_json_escape(ftp->client_id, client_esc, sizeof(client_esc));
    dpi_json_escape(ftp->server_id, server_esc, sizeof(server_esc));
    dpi_json_escape(ftp->data_channel_ip, data_ip_esc, sizeof(data_ip_esc));

    n = snprintf(buf, size,
                 "{\"type\":\"FTP\","
                 "\"username\":\"%s\",\"client_id\":\"%s\","
                 "\"server_id\":\"%s\",\"filename\":\"%s\","
                 "\"data_channel_ip\":\"%s\",\"data_channel_port\":%u,"
                 "\"file_size\":%lu,\"transfer_type\":\"%s\","
                 "\"transfer_dir\":\"%s\",\"passive_mode\":%u,"
                 "\"login_success\":%u}",
                 user_esc, client_esc, server_esc, filename_esc,
                 data_ip_esc, ftp->data_channel_port,
                 (unsigned long)ftp->file_size,
                 meta_ftp_transfer_type_str(ftp->transfer_type),
                 meta_ftp_transfer_dir_str(ftp->transfer_dir),
                 ftp->passive_mode, ftp->login_success);

    return n;
}

const char *meta_ftp_transfer_type_str(ftp_transfer_type_t type)
{
    if (type >= 0 && type < (int)(sizeof(ftp_transfer_type_strings) / sizeof(ftp_transfer_type_strings[0]))) {
        return ftp_transfer_type_strings[type];
    }
    return "UNKNOWN";
}

const char *meta_ftp_transfer_dir_str(ftp_transfer_dir_t dir)
{
    if (dir >= 0 && dir < (int)(sizeof(ftp_transfer_dir_strings) / sizeof(ftp_transfer_dir_strings[0]))) {
        return ftp_transfer_dir_strings[dir];
    }
    return "UNKNOWN";
}

/* ============================================================================
 * Handler Registration
 * ============================================================================ */

static const metadata_handler_t ftp_handler = {
    .protocol_id = NDPI_PROTOCOL_FTP_CONTROL,
    .metadata_type = META_TYPE_FTP,
    .name = "FTP",
    .state_size = sizeof(meta_ftp_state_t),
    .process_packet = meta_ftp_process_packet,
    .extract = meta_ftp_extract,
    .to_json = meta_ftp_to_json,
};

const metadata_handler_t *meta_ftp_get_handler(void)
{
    return &ftp_handler;
}
