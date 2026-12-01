/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * file_magic.h - File Magic Number Detection Interface
 */

#ifndef FILE_MAGIC_H
#define FILE_MAGIC_H

#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * File Type Definitions
 * ============================================================================ */

/**
 * @brief Identified file type categories
 */
typedef enum file_category {
    FILE_CAT_UNKNOWN = 0,      /**< Unknown/unidentified file */
    FILE_CAT_IMAGE,            /**< Image files (PNG, JPEG, GIF, BMP, etc.) */
    FILE_CAT_DOCUMENT,         /**< Documents (PDF, DOC, XLS, etc.) */
    FILE_CAT_ARCHIVE,          /**< Archives (ZIP, RAR, 7Z, TAR, etc.) */
    FILE_CAT_VIDEO,            /**< Video files (MP4, AVI, MKV, etc.) */
    FILE_CAT_AUDIO,            /**< Audio files (MP3, WAV, FLAC, etc.) */
    FILE_CAT_EXECUTABLE,       /**< Executables (EXE, ELF, DLL, etc.) */
    FILE_CAT_TEXT,             /**< Text files (TXT, CSV, XML, etc.) */
    FILE_CAT_BINARY,           /**< Generic binary files */
} file_category_t;

/**
 * @brief Specific file type identifiers
 */
typedef enum file_type_id {
    FILE_TYPE_UNKNOWN = 0,

    /* Images */
    FILE_TYPE_PNG,
    FILE_TYPE_JPEG,
    FILE_TYPE_GIF,
    FILE_TYPE_BMP,
    FILE_TYPE_WEBP,
    FILE_TYPE_TIFF,
    FILE_TYPE_ICO,

    /* Documents */
    FILE_TYPE_PDF,
    FILE_TYPE_DOC,
    FILE_TYPE_DOCX,
    FILE_TYPE_XLS,
    FILE_TYPE_XLSX,
    FILE_TYPE_PPT,
    FILE_TYPE_PPTX,
    FILE_TYPE_RTF,

    /* Archives */
    FILE_TYPE_ZIP,
    FILE_TYPE_RAR,
    FILE_TYPE_7Z,
    FILE_TYPE_TAR,
    FILE_TYPE_GZ,
    FILE_TYPE_BZ2,
    FILE_TYPE_XZ,

    /* Video */
    FILE_TYPE_MP4,
    FILE_TYPE_AVI,
    FILE_TYPE_MKV,
    FILE_TYPE_MOV,
    FILE_TYPE_WMV,
    FILE_TYPE_FLV,
    FILE_TYPE_WEBM,

    /* Audio */
    FILE_TYPE_MP3,
    FILE_TYPE_WAV,
    FILE_TYPE_FLAC,
    FILE_TYPE_AAC,
    FILE_TYPE_OGG,
    FILE_TYPE_WMA,

    /* Executables */
    FILE_TYPE_EXE,
    FILE_TYPE_ELF,
    FILE_TYPE_DLL,
    FILE_TYPE_SO,
    FILE_TYPE_MACHO,

    /* Text/Binary */
    FILE_TYPE_TXT,
    FILE_TYPE_XML,
    FILE_TYPE_JSON,
    FILE_TYPE_HTML,
    FILE_TYPE_CSV,
    FILE_TYPE_SQLITE,
    FILE_TYPE_CLASS,          /**< Java class file */

    FILE_TYPE_MAX,
} file_type_id_t;

/**
 * @brief File type information structure
 */
typedef struct file_type_info {
    file_type_id_t type_id;    /**< File type identifier */
    file_category_t category;  /**< File category */
    const char *name;          /**< Human-readable type name */
    const char *extension;     /**< Typical file extension (without dot) */
    const char *mime_type;     /**< MIME type if known */
} file_type_info_t;

/* ============================================================================
 * Magic Number Detection
 * ============================================================================ */

/**
 * @brief Initialize magic number detection module
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int file_magic_init(void);

/**
 * @brief Cleanup magic number detection module
 */
void file_magic_cleanup(void);

/**
 * @brief Identify file type from magic number
 * @param data File data (first few bytes)
 * @param len Data length (at least 32 bytes recommended)
 * @return File type info, or NULL if unidentified
 *
 * The returned pointer is to internal static data and should not be freed.
 */
const file_type_info_t *file_magic_identify(const uint8_t *data, uint32_t len);

/**
 * @brief Identify file type with extended analysis
 * @param data File data
 * @param len Data length
 * @param offset Output: offset where magic was found
 * @return File type info, or NULL if unidentified
 *
 * Some file types have magic numbers at non-zero offsets (e.g., ZIP at 0,
 * but some variants at different positions).
 */
const file_type_info_t *file_magic_identify_ex(const uint8_t *data, uint32_t len,
                                                uint32_t *offset);

/**
 * @brief Get file type info by ID
 * @param type_id File type identifier
 * @return File type info, or NULL if invalid ID
 */
const file_type_info_t *file_magic_get_info(file_type_id_t type_id);

/**
 * @brief Get file type by extension
 * @param extension File extension (without dot, case-insensitive)
 * @return File type info, or NULL if unknown extension
 */
const file_type_info_t *file_magic_by_extension(const char *extension);

/**
 * @brief Get file type by MIME type
 * @param mime_type MIME type string
 * @return File type info, or NULL if unknown MIME type
 */
const file_type_info_t *file_magic_by_mime_type(const char *mime_type);

/**
 * @brief Check if data matches specific file type
 * @param data File data
 * @param len Data length
 * @param type_id Expected file type
 * @return true if matches, false otherwise
 */
bool file_magic_check_type(const uint8_t *data, uint32_t len,
                            file_type_id_t type_id);

/**
 * @brief Get minimum bytes needed for identification
 * @return Minimum bytes to provide for reliable identification
 */
uint32_t file_magic_min_bytes(void);

/**
 * @brief Get supported magic count
 * @return Number of supported magic signatures
 */
uint32_t file_magic_count(void);

#ifdef __cplusplus
}
#endif

#endif /* FILE_MAGIC_H */