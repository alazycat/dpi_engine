/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ftp_parser.c - FTP Control Line Parsers (shared, stateless)
 */

#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <ctype.h>

#include "ftp_parser.h"
#include "dpi_errno.h"

/* Copy a bounded token from [start, start+len) into out (NUL-
 * terminated), trimming surrounding whitespace and trailing CR/LF. */
static void ftp_copy_token(const char *start, uint32_t len,
                           char *out, size_t out_size)
{
    const char *end = start + len;

    /* Trim leading whitespace */
    while (start < end && isspace((unsigned char)*start)) {
        start++;
    }
    /* Trim trailing whitespace / CR / LF */
    while (end > start &&
           (isspace((unsigned char)end[-1]) || end[-1] == '\r')) {
        end--;
    }
    if (start == end) {
        if (out_size > 0) {
            out[0] = '\0';
        }
        return;
    }
    if ((size_t)(end - start) >= out_size) {
        end = start + out_size - 1;
    }
    memcpy(out, start, (size_t)(end - start));
    out[end - start] = '\0';
}

int ftp_parse_command(const char *line, uint32_t len, ftp_cmd_t *cmd,
                      char *filename, size_t filename_size)
{
    if (line == NULL || cmd == NULL) {
        return -DPI_EINVAL;
    }
    *cmd = FTP_CMD_NONE;
    if (len == 0) {
        return -DPI_ENOENT;
    }

    /* "RETR"/"STOR" followed by a space, a line ending, or nothing */
    if (len >= 4 && strncasecmp(line, "RETR", 4) == 0 &&
        (len == 4 || line[4] == ' ' || line[4] == '\r' || line[4] == '\n')) {
        *cmd = FTP_CMD_RETR;
    } else if (len >= 4 && strncasecmp(line, "STOR", 4) == 0 &&
               (len == 4 || line[4] == ' ' || line[4] == '\r' ||
                line[4] == '\n')) {
        *cmd = FTP_CMD_STOR;
    } else {
        return -DPI_ENOENT;
    }

    if (filename != NULL && filename_size > 0) {
        if (len > 5) {
            ftp_copy_token(line + 5, len - 5, filename, filename_size);
        } else {
            filename[0] = '\0';
        }
    }
    return DPI_SUCCESS;
}

/**
 * @brief Extract the data port from the last "a,b,c,d,p1,p2" tuple on
 *        the line (shared by PORT and 227)
 *
 * Uses a bounded local copy so the input need not be NUL-terminated.
 * The parenthesised form (227) is matched first; otherwise scanning
 * starts after the first space (PORT).
 */
static int ftp_parse_address_tuple(const char *line, uint32_t len,
                                   uint16_t *port)
{
    char buf[128];
    uint32_t n = (len < sizeof(buf) - 1) ? len : (uint32_t)(sizeof(buf) - 1);
    unsigned v[6];
    int i;

    if (line == NULL || port == NULL || len == 0) {
        return -DPI_EINVAL;
    }

    memcpy(buf, line, n);
    buf[n] = '\0';

    /* Scan every digit position: the tuple may be parenthesised
     * ("...(a,b,c,d,p1,p2)"), bare after the reply text, or directly
     * after "PORT ". Leading numbers (e.g. "227") fail the 6-number
     * match and the scan continues. */
    {
        char *scan;
        int got = 0;

        for (scan = buf; *scan != '\0'; scan++) {
            if (!isdigit((unsigned char)*scan)) {
                continue;
            }
            got = sscanf(scan, "%u,%u,%u,%u,%u,%u",
                         &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]);
            if (got == 6) {
                break;
            }
        }
        if (got != 6) {
            return -DPI_EINVAL;
        }
    }
    for (i = 0; i < 6; i++) {
        if (v[i] > 255) {
            return -DPI_EINVAL;
        }
    }

    *port = (uint16_t)(v[4] * 256 + v[5]);
    return DPI_SUCCESS;
}

int ftp_parse_port(const char *line, uint32_t len, uint16_t *port)
{
    if (line == NULL || port == NULL || len < 5 ||
        strncasecmp(line, "PORT ", 5) != 0) {
        return -DPI_ENOENT;
    }
    return ftp_parse_address_tuple(line, len, port);
}

int ftp_parse_pasv_reply(const char *line, uint32_t len, uint16_t *port)
{
    if (line == NULL || port == NULL) {
        return -DPI_EINVAL;
    }
    if (len < 3 ||
        strncasecmp(line, "227", 3) != 0 ||
        /* FTP replies are exactly 3 digits: reject "2277 ..." */
        (len > 3 && isdigit((unsigned char)line[3]))) {
        return -DPI_ENOENT;
    }
    return ftp_parse_address_tuple(line, len, port);
}

int ftp_parse_transfer_size(const char *line, uint32_t len, uint64_t *size)
{
    const char *p, *end;
    const char *paren = NULL;

    if (line == NULL || size == NULL) {
        return -DPI_EINVAL;
    }
    if (len < 3 ||
        strncasecmp(line, "150", 3) != 0 ||
        /* Reject longer numeric prefixes like "1500 ..." */
        (len > 3 && isdigit((unsigned char)line[3]))) {
        return -DPI_ENOENT;
    }

    /* Look for "(<digits> bytes)" */
    end = line + len;
    for (p = line; p < end - 1; p++) {
        if (*p == '(') {
            paren = p + 1;
        }
    }
    if (paren == NULL) {
        return -DPI_ENOENT;
    }

    if (!isdigit((unsigned char)*paren)) {
        return -DPI_ENOENT;
    }
    *size = strtoull(paren, NULL, 10);
    return DPI_SUCCESS;
}
