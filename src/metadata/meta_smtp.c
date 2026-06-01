/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_smtp.c - SMTP Metadata Extraction Implementation
 */

#include <stdio.h>
#include <string.h>
#include <ctype.h>

#include <ndpi/ndpi_api.h>

#include "meta_smtp.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * SMTP Auth Method Strings
 * ============================================================================ */

static const char *smtp_auth_strings[] = {
    [DPI_SMTP_AUTH_NONE]      = "NONE",
    [DPI_SMTP_AUTH_PLAIN]     = "PLAIN",
    [DPI_SMTP_AUTH_LOGIN]     = "LOGIN",
    [DPI_SMTP_AUTH_CRAM_MD5]  = "CRAM-MD5",
    [DPI_SMTP_AUTH_DIGEST_MD5] = "DIGEST-MD5",
    [DPI_SMTP_AUTH_XOAUTH2]   = "XOAUTH2",
    [DPI_SMTP_AUTH_OTHER]     = "OTHER",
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
 * @brief Parse SMTP AUTH method from string
 */
static enum dpi_smtp_auth_method parse_auth_method(const char *auth_str)
{
    if (auth_str == NULL) {
        return DPI_SMTP_AUTH_NONE;
    }

    if (dpi_strcasecmp(auth_str, "PLAIN") == 0) {
        return DPI_SMTP_AUTH_PLAIN;
    } else if (dpi_strcasecmp(auth_str, "LOGIN") == 0) {
        return DPI_SMTP_AUTH_LOGIN;
    } else if (dpi_strcasecmp(auth_str, "CRAM-MD5") == 0) {
        return DPI_SMTP_AUTH_CRAM_MD5;
    } else if (dpi_strcasecmp(auth_str, "DIGEST-MD5") == 0) {
        return DPI_SMTP_AUTH_DIGEST_MD5;
    } else if (dpi_strcasecmp(auth_str, "XOAUTH2") == 0) {
        return DPI_SMTP_AUTH_XOAUTH2;
    }

    return DPI_SMTP_AUTH_OTHER;
}

/**
 * @brief Extract email address from MAIL FROM or RCPT TO command
 */
static void extract_email_address(const char *line, char *dest, size_t dest_size)
{
    const char *start, *end;

    if (line == NULL || dest == NULL || dest_size == 0) {
        return;
    }

    /* Find < symbol */
    start = strchr(line, '<');
    if (start != NULL) {
        start++; /* Skip < */
        end = strchr(start, '>');
        if (end != NULL) {
            size_t len = end - start;
            if (len >= dest_size) {
                len = dest_size - 1;
            }
            memcpy(dest, start, len);
            dest[len] = '\0';
            return;
        }
    }

    /* No angle brackets, try to extract after colon */
    start = strchr(line, ':');
    if (start != NULL) {
        start++; /* Skip : */
        /* Skip whitespace */
        while (*start && isspace((unsigned char)*start)) {
            start++;
        }
        safe_strcpy(dest, start, dest_size);
        return;
    }

    /* Fallback: copy whole line */
    safe_strcpy(dest, line, dest_size);
}

/**
 * @brief Extract Subject from email headers
 */
static void extract_subject(const char *data, char *dest, size_t dest_size)
{
    const char *line_start, *line_end;
    bool found_subject = false;
    size_t subject_len = 0;

    if (data == NULL || dest == NULL || dest_size == 0) {
        return;
    }

    dest[0] = '\0';

    /* Parse email headers line by line */
    line_start = data;
    while (line_start != NULL && *line_start != '\0') {
        line_end = strchr(line_start, '\n');
        const char *line_end2 = strchr(line_start, '\r');
        if (line_end2 != NULL && (line_end == NULL || line_end2 < line_end)) {
            line_end = line_end2;
        }

        size_t line_len;
        if (line_end != NULL) {
            line_len = line_end - line_start;
        } else {
            line_len = strlen(line_start);
        }

        /* Check for Subject: header */
        if (line_len >= 8 && dpi_strncasecmp(line_start, "Subject:", 8) == 0) {
            found_subject = true;
            const char *value = line_start + 8;
            /* Skip leading whitespace */
            while (*value && isspace((unsigned char)*value)) {
                value++;
            }
            size_t value_len = line_len - (value - line_start);
            if (value_len + subject_len < dest_size) {
                memcpy(dest + subject_len, value, value_len);
                subject_len += value_len;
            }
        } else if (found_subject) {
            /* Check for continuation line (starts with whitespace) */
            if (line_len > 0 && isspace((unsigned char)line_start[0])) {
                const char *value = line_start;
                size_t value_len = line_len;
                if (value_len + subject_len < dest_size) {
                    memcpy(dest + subject_len, value, value_len);
                    subject_len += value_len;
                }
            } else {
                /* End of subject (next header or end of headers) */
                break;
            }
        }

        /* Move to next line */
        if (line_end != NULL) {
            if (*line_end == '\r' && line_end[1] == '\n') {
                line_start = line_end + 2;
            } else {
                line_start = line_end + 1;
            }
        } else {
            break;
        }
    }

    if (subject_len > 0) {
        dest[subject_len] = '\0';
        /* Trim trailing whitespace */
        while (subject_len > 0 && isspace((unsigned char)dest[subject_len - 1])) {
            dest[--subject_len] = '\0';
        }
    }
}

/* ============================================================================
 * SMTP Parsing State
 * ============================================================================ */

/**
 * @brief SMTP parsing state machine
 */
enum smtp_parse_state {
    SMTP_STATE_INIT = 0,        /**< Waiting for server greeting */
    SMTP_STATE_GREETING,        /**< Received 220 greeting */
    SMTP_STATE_EHLO,            /**< Processing EHLO */
    SMTP_STATE_AUTH,            /**< Processing AUTH */
    SMTP_STATE_MAIL,            /**< Processing MAIL FROM */
    SMTP_STATE_RCPT,            /**< Processing RCPT TO */
    SMTP_STATE_DATA,            /**< In DATA mode */
    SMTP_STATE_COMPLETE,        /**< Email transaction complete */
};

/* ============================================================================
 * Internal Functions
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
static void process_server_response(const char *line, struct dpi_meta_smtp *smtp)
{
    int code = parse_response_code(line);
    const char *msg = line + 4; /* Skip "220 " */

    switch (code) {
    case 220: /* Server greeting */
        safe_strcpy(smtp->server_id, msg, sizeof(smtp->server_id));
        smtp->hdr.timestamp = time(NULL);
        break;

    case 235: /* Authentication successful */
        smtp->login_success = 1;
        break;

    case 250: /* OK response */
        /* Could be in response to various commands */
        break;

    case 535: /* Authentication failed */
        smtp->login_success = 0;
        break;

    default:
        break;
    }
}

/**
 * @brief Process client command
 */
static void process_client_command(const char *line, struct dpi_meta_smtp *smtp)
{
    /* Parse SMTP commands */
    if (dpi_strncasecmp(line, "EHLO ", 5) == 0 || dpi_strncasecmp(line, "HELO ", 5) == 0) {
        safe_strcpy(smtp->client_id, line + 5, sizeof(smtp->client_id));
    }
    else if (dpi_strncasecmp(line, "MAIL FROM:", 10) == 0 ||
             dpi_strncasecmp(line, "MAIL FROM:", 10) == 0) {
        extract_email_address(line + 10, smtp->mail_from, sizeof(smtp->mail_from));
    }
    else if (dpi_strncasecmp(line, "RCPT TO:", 8) == 0 ||
             dpi_strncasecmp(line, "RCPT TO:", 8) == 0) {
        char rcpt[256];
        extract_email_address(line + 8, rcpt, sizeof(rcpt));

        /* Append to rcpt_to list */
        if (smtp->rcpt_to[0] != '\0') {
            size_t len = strlen(smtp->rcpt_to);
            if (len + 2 + strlen(rcpt) < sizeof(smtp->rcpt_to)) {
                smtp->rcpt_to[len] = ';';
                strcpy(smtp->rcpt_to + len + 1, rcpt);
            }
        } else {
            safe_strcpy(smtp->rcpt_to, rcpt, sizeof(smtp->rcpt_to));
        }
    }
    else if (dpi_strncasecmp(line, "AUTH ", 5) == 0) {
        /* Parse AUTH method */
        const char *method = line + 5;
        while (*method && isspace((unsigned char)*method)) method++;

        /* Extract method name */
        char method_buf[32];
        int i;
        for (i = 0; i < 31 && method[i] && !isspace((unsigned char)method[i]); i++) {
            method_buf[i] = method[i];
        }
        method_buf[i] = '\0';

        smtp->auth_method = parse_auth_method(method_buf);
    }
    else if (dpi_strncasecmp(line, "STARTTLS", 8) == 0) {
        smtp->use_tls = 1;
    }
    else if (dpi_strncasecmp(line, "SIZE ", 5) == 0) {
        /* Extract SIZE value from MAIL FROM command */
        const char *size_str = strstr(line, "SIZE=");
        if (size_str != NULL) {
            smtp->mail_size = atoi(size_str + 5);
        }
    }
}

/* ============================================================================
 * Public Functions
 * ============================================================================ */

int meta_smtp_process_packet(const uint8_t *payload, uint32_t payload_len,
                              bool is_from_client, struct dpi_meta_smtp *smtp)
{
    const char *data;
    const char *line_start, *line_end;
    char line_buf[1024];

    if (payload == NULL || payload_len == 0 || smtp == NULL) {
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
                process_client_command(line, smtp);
            } else {
                process_server_response(line, smtp);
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

int meta_smtp_extract(struct ndpi_flow_struct *ndpi_flow,
                       struct dpi_meta_smtp *smtp)
{
    const char *line_start, *line_end;
    char line_buf[1024];

    if (ndpi_flow == NULL || smtp == NULL) {
        return -DPI_EINVAL;
    }

    memset(smtp, 0, sizeof(struct dpi_meta_smtp));

    /* Extract server_id from host_server_name (220 response) */
    if (ndpi_flow->host_server_name[0] != '\0') {
        safe_strcpy(smtp->server_id, ndpi_flow->host_server_name,
                    sizeof(smtp->server_id));
    }

    /* For flows processed without incremental parsing, we can only
     * extract what nDPI provides. Use meta_smtp_process_packet() for
     * complete extraction. */

    LOG_DEBUG("SMTP extracted: server_id=%s",
              smtp->server_id);

    return DPI_SUCCESS;
}

bool meta_smtp_has_data(const struct ndpi_flow_struct *ndpi_flow)
{
    if (ndpi_flow == NULL) {
        return false;
    }

    /* Check if any SMTP field is populated */
    return (ndpi_flow->host_server_name[0] != '\0');
}

const char *meta_smtp_auth_method_str(enum dpi_smtp_auth_method method)
{
    if (method >= 0 && method < (enum dpi_smtp_auth_method)ARRAY_SIZE(smtp_auth_strings)) {
        return smtp_auth_strings[method];
    }
    return "UNKNOWN";
}

int meta_smtp_to_json(const struct dpi_meta_smtp *smtp, char *buf, size_t size)
{
    char mail_from_esc[512], rcpt_to_esc[2048];
    char subject_esc[1024], auth_user_esc[256];
    char client_esc[512], server_esc[512];
    int n;

    if (smtp == NULL || buf == NULL || size == 0) {
        return -DPI_EINVAL;
    }

    json_escape(smtp->mail_from, mail_from_esc, sizeof(mail_from_esc));
    json_escape(smtp->rcpt_to, rcpt_to_esc, sizeof(rcpt_to_esc));
    json_escape(smtp->subject, subject_esc, sizeof(subject_esc));
    json_escape(smtp->auth_user, auth_user_esc, sizeof(auth_user_esc));
    json_escape(smtp->client_id, client_esc, sizeof(client_esc));
    json_escape(smtp->server_id, server_esc, sizeof(server_esc));

    n = snprintf(buf, size,
                 "{\"type\":\"SMTP\",\"timestamp\":%lu,"
                 "\"mail_from\":\"%s\",\"rcpt_to\":\"%s\","
                 "\"subject\":\"%s\",\"auth_user\":\"%s\","
                 "\"client_id\":\"%s\",\"server_id\":\"%s\","
                 "\"mail_size\":%u,\"auth_method\":\"%s\","
                 "\"use_tls\":%u,\"login_success\":%u}",
                 smtp->hdr.timestamp,
                 mail_from_esc,
                 rcpt_to_esc,
                 subject_esc,
                 auth_user_esc,
                 client_esc,
                 server_esc,
                 smtp->mail_size,
                 meta_smtp_auth_method_str(smtp->auth_method),
                 smtp->use_tls,
                 smtp->login_success);

    return n;
}

int meta_smtp_to_log(const struct dpi_meta_smtp *smtp, char *buf, size_t size)
{
    char ts_buf[32];
    int n;

    if (smtp == NULL || buf == NULL || size == 0) {
        return -DPI_EINVAL;
    }

    dpi_time_format(smtp->hdr.timestamp, ts_buf, sizeof(ts_buf));

    n = snprintf(buf, size,
                 "[%s] SMTP from=%s to=%s subject=\"%s\" auth=%s tls=%u",
                 ts_buf,
                 smtp->mail_from,
                 smtp->rcpt_to,
                 smtp->subject,
                 meta_smtp_auth_method_str(smtp->auth_method),
                 smtp->use_tls);

    return n;
}