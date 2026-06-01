/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_ftp.c - FTP Metadata Extraction Implementation
 */

#include <stdio.h>
#include <string.h>
#include <ctype.h>

#include <ndpi/ndpi_api.h>

#include "meta_ftp.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * FTP Transfer Type Strings
 * ============================================================================ */

static const char *ftp_transfer_type_strings[] = {
    [DPI_FTP_TYPE_ASCII]  = "ASCII",
    [DPI_FTP_TYPE_BINARY] = "BINARY",
};

static const char *ftp_transfer_dir_strings[] = {
    [DPI_FTP_DIR_DOWNLOAD] = "DOWNLOAD",
    [DPI_FTP_DIR_UPLOAD]   = "UPLOAD",
};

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
 * @brief Extract filename from FTP command (RETR, STOR, etc.)
 */
static void extract_filename(const char *cmd, char *dest, size_t dest_size)
{
    const char *filename_start;

    if (cmd == NULL || dest == NULL || dest_size == 0) {
        return;
    }

    /* Find space after command */
    filename_start = strchr(cmd, ' ');
    if (filename_start != NULL) {
        filename_start++; /* Skip space */
        /* Skip leading whitespace */
        while (*filename_start && isspace((unsigned char)*filename_start)) {
            filename_start++;
        }
        safe_strcpy(dest, filename_start, dest_size);
    }
}

/* ============================================================================
 * FTP Parsing Helpers
 * ============================================================================ */

/**
 * @brief Check if line is a server response (starts with 3 digits)
 */
static bool is_server_response(const char *line)
{
    return (line != NULL && isdigit((unsigned char)line[0]) &&
            isdigit((unsigned char)line[1]) && isdigit((unsigned char)line[2]));
}

/**
 * @brief Parse server response code
 */
static int parse_response_code(const char *line)
{
    if (line == NULL || !is_server_response(line)) {
        return 0;
    }
    return (line[0] - '0') * 100 + (line[1] - '0') * 10 + (line[2] - '0');
}

/**
 * @brief Process server response
 */
static void process_server_response(const char *line, struct dpi_meta_ftp *ftp)
{
    int code = parse_response_code(line);
    const char *msg = line + 4; /* Skip "220 " */

    switch (code) {
    case 220: /* Server greeting */
        safe_strcpy(ftp->server_id, msg, sizeof(ftp->server_id));
        ftp->hdr.timestamp = time(NULL);
        break;

    case 230: /* User logged in */
        ftp->login_success = 1;
        break;

    case 227: /* Entering Passive Mode */
        meta_ftp_parse_pasv(line, ftp->data_channel_ip,
                           sizeof(ftp->data_channel_ip),
                           &ftp->data_channel_port);
        ftp->passive_mode = 1;
        break;

    case 200: /* Command OK (TYPE, etc.) */
        break;

    case 150: /* File status OK, about to open data connection */
        /* Extract file size if present: "150 Opening BINARY mode data connection for test.txt (1024 bytes)" */
        {
            const char *size_start = strrchr(line, '(');
            if (size_start != NULL) {
                unsigned long size;
                if (sscanf(size_start, "(%lu bytes)", &size) == 1 ||
                    sscanf(size_start, "(%lu)", &size) == 1) {
                    ftp->file_size = size;
                }
            }
        }
        break;

    case 226: /* Transfer complete */
        /* Transfer finished */
        break;

    case 530: /* Not logged in */
        ftp->login_success = 0;
        break;

    case 215: /* SYST response - system type */
        safe_strcpy(ftp->client_id, msg, sizeof(ftp->client_id));
        break;

    default:
        break;
    }
}

/**
 * @brief Process client command
 */
static void process_client_command(const char *line, struct dpi_meta_ftp *ftp)
{
    /* Parse FTP commands */
    if (dpi_strncasecmp(line, "USER ", 5) == 0) {
        safe_strcpy(ftp->username, line + 5, sizeof(ftp->username));
        /* Trim trailing whitespace/CR/LF */
        char *end = ftp->username + strlen(ftp->username) - 1;
        while (end > ftp->username && isspace((unsigned char)*end)) {
            *end-- = '\0';
        }
    }
    else if (dpi_strncasecmp(line, "PASS ", 5) == 0) {
        /* Do NOT store password - security compliance */
    }
    else if (dpi_strncasecmp(line, "PORT ", 5) == 0) {
        meta_ftp_parse_port(line, ftp->data_channel_ip,
                           sizeof(ftp->data_channel_ip),
                           &ftp->data_channel_port);
        ftp->passive_mode = 0;
    }
    else if (dpi_strncasecmp(line, "PASV", 4) == 0) {
        /* Response will set passive mode */
    }
    else if (dpi_strncasecmp(line, "TYPE ", 5) == 0) {
        const char *type = line + 5;
        while (*type && isspace((unsigned char)*type)) type++;
        if (toupper((unsigned char)type[0]) == 'A') {
            ftp->transfer_type = DPI_FTP_TYPE_ASCII;
        } else if (toupper((unsigned char)type[0]) == 'I') {
            ftp->transfer_type = DPI_FTP_TYPE_BINARY;
        }
    }
    else if (dpi_strncasecmp(line, "RETR ", 5) == 0) {
        extract_filename(line, ftp->filename, sizeof(ftp->filename));
        ftp->transfer_dir = DPI_FTP_DIR_DOWNLOAD;
    }
    else if (dpi_strncasecmp(line, "STOR ", 5) == 0) {
        extract_filename(line, ftp->filename, sizeof(ftp->filename));
        ftp->transfer_dir = DPI_FTP_DIR_UPLOAD;
    }
    else if (dpi_strncasecmp(line, "SIZE ", 5) == 0) {
        const char *size_str = line + 5;
        ftp->file_size = strtoull(size_str, NULL, 10);
    }
    else if (dpi_strncasecmp(line, "SYST", 4) == 0) {
        /* Response will contain system info */
    }
}

/* ============================================================================
 * Public Functions
 * ============================================================================ */

int meta_ftp_process_packet(const uint8_t *payload, uint32_t payload_len,
                              bool is_from_client, struct dpi_meta_ftp *ftp)
{
    const char *data;
    const char *line_start, *line_end;
    char line_buf[1024];

    if (payload == NULL || payload_len == 0 || ftp == NULL) {
        return -DPI_EINVAL;
    }

    /* Ensure null-terminated for string operations */
    if (payload_len >= sizeof(line_buf)) {
        payload_len = sizeof(line_buf) - 1;
    }
    memcpy(line_buf, payload, payload_len);
    line_buf[payload_len] = '\0';
    data = line_buf;

    /* Process each line */
    line_start = data;
    while (*line_start != '\0') {
        /* Find end of line */
        line_end = strchr(line_start, '\r');
        if (line_end == NULL) {
            line_end = strchr(line_start, '\n');
        }
        if (line_end == NULL) {
            line_end = line_start + strlen(line_start);
        }

        /* Extract line */
        size_t line_len = line_end - line_start;
        if (line_len >= sizeof(line_buf)) {
            line_len = sizeof(line_buf) - 1;
        }
        char line[1024];
        memcpy(line, line_start, line_len);
        line[line_len] = '\0';

        /* Skip empty lines */
        if (line_len > 0) {
            if (is_from_client) {
                process_client_command(line, ftp);
            } else {
                process_server_response(line, ftp);
            }
        }

        /* Move to next line */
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

int meta_ftp_extract(struct ndpi_flow_struct *ndpi_flow,
                      struct dpi_meta_ftp *ftp)
{
    if (ndpi_flow == NULL || ftp == NULL) {
        return -DPI_EINVAL;
    }

    memset(ftp, 0, sizeof(struct dpi_meta_ftp));

    /* Extract server_id from host_server_name (220 response) */
    if (ndpi_flow->host_server_name[0] != '\0') {
        safe_strcpy(ftp->server_id, ndpi_flow->host_server_name,
                    sizeof(ftp->server_id));
    }

    /* For flows processed without incremental parsing, we can only
     * extract what nDPI provides. Use meta_ftp_process_packet() for
     * complete extraction. */

    LOG_DEBUG("FTP extracted: server_id=%s",
              ftp->server_id);

    return DPI_SUCCESS;
}

bool meta_ftp_has_data(const struct ndpi_flow_struct *ndpi_flow)
{
    if (ndpi_flow == NULL) {
        return false;
    }

    /* Check if any FTP field is populated */
    return (ndpi_flow->host_server_name[0] != '\0');
}

int meta_ftp_parse_pasv(const char *response, char *ip, size_t ip_size,
                         uint16_t *port)
{
    int h1, h2, h3, h4, p1, p2;

    if (response == NULL || ip == NULL || ip_size == 0 || port == NULL) {
        return -DPI_EINVAL;
    }

    /* PASV response format: 227 Entering Passive Mode (h1,h2,h3,h4,p1,p2) */
    /* Also handle variations like "227 =h1,h2,h3,h4,p1,p2" */

    /* Find the parenthesis or = sign */
    const char *start = strchr(response, '(');
    if (start == NULL) {
        start = strchr(response, '=');
    }
    if (start == NULL) {
        /* Try to find numbers directly */
        start = response;
    } else {
        start++; /* Skip ( or = */
    }

    if (sscanf(start, "%d,%d,%d,%d,%d,%d",
               &h1, &h2, &h3, &h4, &p1, &p2) == 6) {
        snprintf(ip, ip_size, "%d.%d.%d.%d", h1, h2, h3, h4);
        *port = (uint16_t)(p1 * 256 + p2);
        return DPI_SUCCESS;
    }

    return -DPI_EINVAL;
}

int meta_ftp_parse_port(const char *command, char *ip, size_t ip_size,
                         uint16_t *port)
{
    int h1, h2, h3, h4, p1, p2;

    if (command == NULL || ip == NULL || ip_size == 0 || port == NULL) {
        return -DPI_EINVAL;
    }

    /* PORT command format: PORT h1,h2,h3,h4,p1,p2 */
    /* Skip "PORT " prefix */
    const char *start = strchr(command, ' ');
    if (start == NULL) {
        return -DPI_EINVAL;
    }
    start++; /* Skip space */

    if (sscanf(start, "%d,%d,%d,%d,%d,%d",
               &h1, &h2, &h3, &h4, &p1, &p2) == 6) {
        snprintf(ip, ip_size, "%d.%d.%d.%d", h1, h2, h3, h4);
        *port = (uint16_t)(p1 * 256 + p2);
        return DPI_SUCCESS;
    }

    return -DPI_EINVAL;
}

const char *meta_ftp_transfer_type_str(enum dpi_ftp_transfer_type type)
{
    if (type >= 0 && type < (enum dpi_ftp_transfer_type)ARRAY_SIZE(ftp_transfer_type_strings)) {
        return ftp_transfer_type_strings[type];
    }
    return "UNKNOWN";
}

const char *meta_ftp_transfer_dir_str(enum dpi_ftp_transfer_dir dir)
{
    if (dir >= 0 && dir < (enum dpi_ftp_transfer_dir)ARRAY_SIZE(ftp_transfer_dir_strings)) {
        return ftp_transfer_dir_strings[dir];
    }
    return "UNKNOWN";
}

int meta_ftp_to_json(const struct dpi_meta_ftp *ftp, char *buf, size_t size)
{
    char user_esc[256], filename_esc[1024];
    char client_esc[512], server_esc[512];
    char data_ip_esc[128];
    int n;

    if (ftp == NULL || buf == NULL || size == 0) {
        return -DPI_EINVAL;
    }

    json_escape(ftp->username, user_esc, sizeof(user_esc));
    json_escape(ftp->filename, filename_esc, sizeof(filename_esc));
    json_escape(ftp->client_id, client_esc, sizeof(client_esc));
    json_escape(ftp->server_id, server_esc, sizeof(server_esc));
    json_escape(ftp->data_channel_ip, data_ip_esc, sizeof(data_ip_esc));

    n = snprintf(buf, size,
                 "{\"type\":\"FTP\",\"timestamp\":%lu,"
                 "\"username\":\"%s\",\"client_id\":\"%s\","
                 "\"server_id\":\"%s\",\"filename\":\"%s\","
                 "\"data_channel_ip\":\"%s\",\"data_channel_port\":%u,"
                 "\"file_size\":%lu,\"bytes_transferred\":%u,"
                 "\"transfer_type\":\"%s\",\"transfer_dir\":\"%s\","
                 "\"passive_mode\":%u,\"login_success\":%u}",
                 ftp->hdr.timestamp,
                 user_esc,
                 client_esc,
                 server_esc,
                 filename_esc,
                 data_ip_esc,
                 ftp->data_channel_port,
                 ftp->file_size,
                 ftp->bytes_transferred,
                 meta_ftp_transfer_type_str(ftp->transfer_type),
                 meta_ftp_transfer_dir_str(ftp->transfer_dir),
                 ftp->passive_mode,
                 ftp->login_success);

    return n;
}

int meta_ftp_to_log(const struct dpi_meta_ftp *ftp, char *buf, size_t size)
{
    char ts_buf[32];
    int n;

    if (ftp == NULL || buf == NULL || size == 0) {
        return -DPI_EINVAL;
    }

    dpi_time_format(ftp->hdr.timestamp, ts_buf, sizeof(ts_buf));

    n = snprintf(buf, size,
                 "[%s] FTP user=%s file=%s size=%lu dir=%s data=%s:%u",
                 ts_buf,
                 ftp->username,
                 ftp->filename,
                 ftp->file_size,
                 meta_ftp_transfer_dir_str(ftp->transfer_dir),
                 ftp->data_channel_ip,
                 ftp->data_channel_port);

    return n;
}