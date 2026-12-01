/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpi_file_types.h - File Transfer Type Definitions
 */

#ifndef DPI_FILE_TYPES_H
#define DPI_FILE_TYPES_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * File Transfer Types
 * ============================================================================ */

/**
 * @brief File transfer direction
 */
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

#ifdef __cplusplus
}
#endif

#endif /* DPI_FILE_TYPES_H */