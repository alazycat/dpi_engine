/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ftp_parser.h - FTP Control Line Parsers (shared, stateless)
 *
 * Line-level parsers for FTP control-channel commands and replies.
 * Used by the FTP file transfer handler to correlate the control
 * connection (RETR/STOR filename, PORT/PASV data port, 150 size
 * hint) with the FTP-DATA connection that carries the file bytes.
 */

#ifndef FTP_PARSER_H
#define FTP_PARSER_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief FTP transfer command type
 */
typedef enum ftp_cmd {
    FTP_CMD_NONE = 0,   /**< Not a transfer command */
    FTP_CMD_RETR,       /**< RETR: server-to-client (download) */
    FTP_CMD_STOR,       /**< STOR: client-to-server (upload) */
} ftp_cmd_t;

/**
 * @brief Parse a transfer command line (RETR/STOR <filename>)
 *
 * Leading whitespace and trailing CR/LF are tolerated. Anything after
 * the first whitespace run is taken as the filename.
 *
 * @param line Control line (need not be NUL-terminated)
 * @param len Line length
 * @param cmd Output: command type (FTP_CMD_NONE if not RETR/STOR)
 * @param filename Output buffer for the argument (may be NULL to skip)
 * @param filename_size Output buffer size
 * @return DPI_SUCCESS when the line was parsed as a command;
 *         -DPI_ENOENT when it is not RETR/STOR; -DPI_EINVAL on bad args
 */
int ftp_parse_command(const char *line, uint32_t len, ftp_cmd_t *cmd,
                      char *filename, size_t filename_size);

/**
 * @brief Parse a PORT command's data port
 *
 * Format: "PORT a,b,c,d,p1,p2" — data port is p1*256+p2.
 *
 * @return DPI_SUCCESS and the port when parsed; -DPI_ENOENT when the
 *         line is not PORT; -DPI_EINVAL on malformed address tuple
 */
int ftp_parse_port(const char *line, uint32_t len, uint16_t *port);

/**
 * @brief Parse a 227 Passive Mode reply's data port
 *
 * Format: "227 Entering Passive Mode (a,b,c,d,p1,p2)" — parentheses
 * are optional in the wild; the parser scans for the last numeric
 * h1,h2,h3,h4,p1,p2 tuple on the line.
 *
 * @return DPI_SUCCESS and the port when parsed; -DPI_ENOENT when the
 *         line is not 227; -DPI_EINVAL on malformed address tuple
 */
int ftp_parse_pasv_reply(const char *line, uint32_t len, uint16_t *port);

/**
 * @brief Parse a 150 reply's size hint
 *
 * Format: "150 Opening BINARY mode data connection for x.bin
 * (12345 bytes)" — extracts the byte count when present.
 *
 * @return DPI_SUCCESS and the size when parsed; -DPI_ENOENT when the
 *         line is not 150 or carries no size hint
 */
int ftp_parse_transfer_size(const char *line, uint32_t len, uint64_t *size);

#ifdef __cplusplus
}
#endif

#endif /* FTP_PARSER_H */
