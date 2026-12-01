/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * http_file_handler.h - HTTP File Transfer Handler Interface
 */

#ifndef HTTP_FILE_HANDLER_H
#define HTTP_FILE_HANDLER_H

#include "file_protocol_handler.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Get HTTP file handler instance
 *
 * Returns the singleton HTTP protocol handler for file transfer detection.
 * Register with file_detector at initialization.
 *
 * @return Pointer to HTTP file handler
 */
const file_protocol_handler_t *http_file_handler_get(void);

/**
 * @brief Parse chunked encoding size line
 *
 * Canonical implementation for parsing HTTP chunked transfer encoding.
 * Do not duplicate elsewhere - use this function.
 *
 * @param data Data starting at chunk size line
 * @param len Available data length
 * @param chunk_size Output: parsed chunk size (hex value)
 * @param line_len Output: total line length including \r\n
 * @return DPI_SUCCESS or -DPI_EINVAL if incomplete/invalid
 */
int http_parse_chunk_size(const uint8_t *data, uint32_t len,
                          uint32_t *chunk_size, uint32_t *line_len);

#ifdef __cplusplus
}
#endif

#endif /* HTTP_FILE_HANDLER_H */