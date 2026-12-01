/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_smtp.c - SMTP Metadata Extraction Implementation
 */

#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <time.h>

#include <ndpi/ndpi_api.h>
#include <ndpi/ndpi_protocol_ids.h>

#include "meta_smtp.h"
#include "../common/log.h"
#include "../common/utils.h"

/* ============================================================================
 * SMTP Auth Method Strings
 * ============================================================================ */

static const char *smtp_auth_strings[] = {
    [SMTP_AUTH_NONE]      = "NONE",
    [SMTP_AUTH_PLAIN]     = "PLAIN",
    [SMTP_AUTH_LOGIN]     = "LOGIN",
    [SMTP_AUTH_CRAM_MD5]  = "CRAM-MD5",
    [SMTP_AUTH_DIGEST_MD5] = "DIGEST-MD5",
    [SMTP_AUTH_XOAUTH2]   = "XOAUTH2",
    [SMTP_AUTH_OTHER]     = "OTHER",
};

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

static smtp_auth_method_t parse_auth_method(const char *auth_str)
{
    if (auth_str == NULL) {
        return SMTP_AUTH_NONE;
    }

    if (dpi_strcasecmp(auth_str, "PLAIN") == 0) {
        return SMTP_AUTH_PLAIN;
    } else if (dpi_strcasecmp(auth_str, "LOGIN") == 0) {
        return SMTP_AUTH_LOGIN;
    } else if (dpi_strcasecmp(auth_str, "CRAM-MD5") == 0) {
        return SMTP_AUTH_CRAM_MD5;
    } else if (dpi_strcasecmp(auth_str, "DIGEST-MD5") == 0) {
        return SMTP_AUTH_DIGEST_MD5;
    } else if (dpi_strcasecmp(auth_str, "XOAUTH2") == 0) {
        return SMTP_AUTH_XOAUTH2;
    }

    return SMTP_AUTH_OTHER;
}

static void extract_email_address(const char *line, char *dest, size_t dest_size)
{
    const char *start, *end;

    if (line == NULL || dest == NULL || dest_size == 0) {
        return;
    }

    start = strchr(line, '<');
    if (start != NULL) {
        start++;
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

    start = strchr(line, ':');
    if (start != NULL) {
        start++;
        while (*start && isspace((unsigned char)*start)) {
            start++;
        }
        dpi_strlcpy(dest, start, dest_size);
        return;
    }

    dpi_strlcpy(dest, line, dest_size);
}

/* ============================================================================
 * Server/Client Processing
 * ============================================================================ */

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

static void process_server_response(const char *line, meta_smtp_state_t *smtp)
{
    int code = parse_response_code(line);
    const char *msg = line + 4;

    switch (code) {
    case 220:
        dpi_strlcpy(smtp->server_id, msg, sizeof(smtp->server_id));
        break;
    case 235:
        smtp->login_success = 1;
        break;
    case 535:
        smtp->login_success = 0;
        break;
    default:
        break;
    }
}

static void process_client_command(const char *line, meta_smtp_state_t *smtp)
{
    if (dpi_strncasecmp(line, "EHLO ", 5) == 0 || dpi_strncasecmp(line, "HELO ", 5) == 0) {
        dpi_strlcpy(smtp->client_id, line + 5, sizeof(smtp->client_id));
    }
    else if (dpi_strncasecmp(line, "MAIL FROM:", 10) == 0) {
        extract_email_address(line + 10, smtp->mail_from, sizeof(smtp->mail_from));
    }
    else if (dpi_strncasecmp(line, "RCPT TO:", 8) == 0) {
        char rcpt[256];
        extract_email_address(line + 8, rcpt, sizeof(rcpt));

        if (smtp->rcpt_to[0] != '\0') {
            size_t len = strlen(smtp->rcpt_to);
            if (len + 2 + strlen(rcpt) < sizeof(smtp->rcpt_to)) {
                smtp->rcpt_to[len] = ';';
                strcpy(smtp->rcpt_to + len + 1, rcpt);
            }
        } else {
            dpi_strlcpy(smtp->rcpt_to, rcpt, sizeof(smtp->rcpt_to));
        }
    }
    else if (dpi_strncasecmp(line, "AUTH ", 5) == 0) {
        const char *method = line + 5;
        while (*method && isspace((unsigned char)*method)) method++;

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
        const char *size_str = strstr(line, "SIZE=");
        if (size_str != NULL) {
            smtp->mail_size = atoi(size_str + 5);
        }
    }
}

/* ============================================================================
 * Handler Interface Implementation
 * ============================================================================ */

int meta_smtp_process_packet(const uint8_t *payload, uint16_t payload_len,
                              bool is_from_client, void *state)
{
    meta_smtp_state_t *smtp = (meta_smtp_state_t *)state;
    const char *data;
    const char *line_start, *line_end;
    char line_buf[1024];

    if (payload == NULL || payload_len == 0 || smtp == NULL) {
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
                process_client_command(line, smtp);
            } else {
                process_server_response(line, smtp);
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

int meta_smtp_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state)
{
    meta_smtp_state_t *smtp = (meta_smtp_state_t *)output;

    if (ndpi_flow == NULL || smtp == NULL) {
        return -DPI_EINVAL;
    }

    /* If we have accumulated state, use it */
    if (state != NULL) {
        meta_smtp_state_t *src = (meta_smtp_state_t *)state;
        memcpy(smtp, src, sizeof(meta_smtp_state_t));
        return DPI_SUCCESS;
    }

    /* Otherwise, extract what we can from nDPI flow */
    memset(smtp, 0, sizeof(meta_smtp_state_t));

    if (ndpi_flow->host_server_name[0] != '\0') {
        dpi_strlcpy(smtp->server_id, ndpi_flow->host_server_name,
                    sizeof(smtp->server_id));
    }

    return DPI_SUCCESS;
}

int meta_smtp_to_json(const void *meta, char *buf, size_t size)
{
    const meta_smtp_state_t *smtp = (const meta_smtp_state_t *)meta;
    char mail_from_esc[512], rcpt_to_esc[2048];
    char subject_esc[1024], auth_user_esc[256];
    char client_esc[512], server_esc[512];
    int n;

    if (smtp == NULL || buf == NULL || size == 0) {
        return -DPI_EINVAL;
    }

    dpi_json_escape(smtp->mail_from, mail_from_esc, sizeof(mail_from_esc));
    dpi_json_escape(smtp->rcpt_to, rcpt_to_esc, sizeof(rcpt_to_esc));
    dpi_json_escape(smtp->subject, subject_esc, sizeof(subject_esc));
    dpi_json_escape(smtp->auth_user, auth_user_esc, sizeof(auth_user_esc));
    dpi_json_escape(smtp->client_id, client_esc, sizeof(client_esc));
    dpi_json_escape(smtp->server_id, server_esc, sizeof(server_esc));

    n = snprintf(buf, size,
                 "{\"type\":\"SMTP\","
                 "\"mail_from\":\"%s\",\"rcpt_to\":\"%s\","
                 "\"subject\":\"%s\",\"auth_user\":\"%s\","
                 "\"client_id\":\"%s\",\"server_id\":\"%s\","
                 "\"mail_size\":%u,\"auth_method\":\"%s\","
                 "\"use_tls\":%u,\"login_success\":%u}",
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

const char *meta_smtp_auth_method_str(smtp_auth_method_t method)
{
    if (method >= 0 && method < (smtp_auth_method_t)(sizeof(smtp_auth_strings) / sizeof(smtp_auth_strings[0]))) {
        return smtp_auth_strings[method];
    }
    return "UNKNOWN";
}

/* ============================================================================
 * Handler Registration
 * ============================================================================ */

static const metadata_handler_t smtp_handler = {
    .protocol_id = NDPI_PROTOCOL_MAIL_SMTP,
    .metadata_type = META_TYPE_SMTP,
    .name = "SMTP",
    .state_size = sizeof(meta_smtp_state_t),
    .process_packet = meta_smtp_process_packet,
    .extract = meta_smtp_extract,
    .to_json = meta_smtp_to_json,
};

const metadata_handler_t *meta_smtp_get_handler(void)
{
    return &smtp_handler;
}
