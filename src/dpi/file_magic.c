/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * file_magic.c - File Magic Number Detection Implementation
 */

#include <string.h>
#include <ctype.h>

#include "file_magic.h"
#include "../common/log.h"

/* ============================================================================
 * Magic Signature Definitions
 * ============================================================================ */

/**
 * @brief Magic signature pattern
 */
struct magic_sig {
    uint8_t pattern[16];     /**< Magic bytes pattern */
    uint8_t mask[16];        /**< Mask for wildcard bytes (0xFF = must match) */
    uint16_t offset;         /**< Offset from file start (can be >255 for TAR) */
    uint8_t length;          /**< Pattern length */
    file_type_id_t type_id;  /**< File type identifier */
};

/* Magic byte macros for readability */
#define M_BYTE(v)  (uint8_t)(v), 0xFF
#define M_WILD    0x00, 0x00

/* Minimum bytes for identification (most magics are within first 32 bytes) */
#define MIN_IDENTIFY_BYTES  32

/* ============================================================================
 * Magic Signatures Table (sorted by length for efficiency)
 * ============================================================================ */

static const struct magic_sig g_magic_table[] = {
    /* PNG: 89 50 4E 47 0D 0A 1A 0A */
    { .pattern = {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 8, .type_id = FILE_TYPE_PNG },

    /* JPEG: FF D8 FF */
    { .pattern = {0xFF, 0xD8, 0xFF},
      .mask = {0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 3, .type_id = FILE_TYPE_JPEG },

    /* GIF87a: 47 49 46 38 37 61 */
    { .pattern = {'G', 'I', 'F', '8', '7', 'a'},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 6, .type_id = FILE_TYPE_GIF },

    /* GIF89a: 47 49 46 38 39 61 */
    { .pattern = {'G', 'I', 'F', '8', '9', 'a'},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 6, .type_id = FILE_TYPE_GIF },

    /* BMP: 42 4D */
    { .pattern = {'B', 'M'},
      .mask = {0xFF, 0xFF},
      .offset = 0, .length = 2, .type_id = FILE_TYPE_BMP },

    /* WEBP: 52 49 46 46 ?? ?? ?? ?? 57 45 42 50 */
    { .pattern = {'R', 'I', 'F', 'F', 0, 0, 0, 0, 'W', 'E', 'B', 'P'},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 12, .type_id = FILE_TYPE_WEBP },

    /* TIFF (little-endian): 49 49 2A 00 */
    { .pattern = {'I', 'I', 0x2A, 0x00},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 4, .type_id = FILE_TYPE_TIFF },

    /* TIFF (big-endian): 4D 4D 00 2A */
    { .pattern = {'M', 'M', 0x00, 0x2A},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 4, .type_id = FILE_TYPE_TIFF },

    /* ICO: 00 00 01 00 */
    { .pattern = {0x00, 0x00, 0x01, 0x00},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 4, .type_id = FILE_TYPE_ICO },

    /* PDF: %PDF */
    { .pattern = {'%', 'P', 'D', 'F'},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 4, .type_id = FILE_TYPE_PDF },

    /* ZIP: 50 4B 03 04 */
    { .pattern = {'P', 'K', 0x03, 0x04},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 4, .type_id = FILE_TYPE_ZIP },

    /* ZIP (empty): 50 4B 05 06 */
    { .pattern = {'P', 'K', 0x05, 0x06},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 4, .type_id = FILE_TYPE_ZIP },

    /* ZIP (spanned): 50 4B 07 08 */
    { .pattern = {'P', 'K', 0x07, 0x08},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 4, .type_id = FILE_TYPE_ZIP },

    /* RAR: 52 61 72 21 1A 07 */
    { .pattern = {'R', 'a', 'r', '!', 0x1A, 0x07},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 6, .type_id = FILE_TYPE_RAR },

    /* 7Z: 37 7A BC AF 27 1C */
    { .pattern = {'7', 'z', 0xBC, 0xAF, 0x27, 0x1C},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 6, .type_id = FILE_TYPE_7Z },

    /* GZIP: 1F 8B */
    { .pattern = {0x1F, 0x8B},
      .mask = {0xFF, 0xFF},
      .offset = 0, .length = 2, .type_id = FILE_TYPE_GZ },

    /* BZIP2: 42 5A */
    { .pattern = {'B', 'Z'},
      .mask = {0xFF, 0xFF},
      .offset = 0, .length = 2, .type_id = FILE_TYPE_BZ2 },

    /* XZ: FD 37 7A 58 5A 00 */
    { .pattern = {0xFD, '7', 'z', 'X', 'Z', 0x00},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 6, .type_id = FILE_TYPE_XZ },

    /* TAR: "ustar" at offset 257 */
    { .pattern = {'u', 's', 't', 'a', 'r'},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 257, .length = 5, .type_id = FILE_TYPE_TAR },

    /* MP4: ?? ?? ?? ?? 66 74 79 70 (ftyp box) */
    { .pattern = {0, 0, 0, 0, 'f', 't', 'y', 'p'},
      .mask = {0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 4, .length = 8, .type_id = FILE_TYPE_MP4 },

    /* AVI: 52 49 46 46 ?? ?? ?? ?? 41 56 49 20 */
    { .pattern = {'R', 'I', 'F', 'F', 0, 0, 0, 0, 'A', 'V', 'I', ' '},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 12, .type_id = FILE_TYPE_AVI },

    /* MKV: 1A 45 DF A3 */
    { .pattern = {0x1A, 0x45, 0xDF, 0xA3},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 4, .type_id = FILE_TYPE_MKV },

    /* MOV: ?? ?? ?? ?? 6D 6F 6F 76 (moov atom) or 66 72 65 65 (free) */
    { .pattern = {0, 0, 0, 0, 'm', 'o', 'o', 'v'},
      .mask = {0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 4, .length = 8, .type_id = FILE_TYPE_MOV },

    /* FLV: 46 4C 56 */
    { .pattern = {'F', 'L', 'V'},
      .mask = {0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 3, .type_id = FILE_TYPE_FLV },

    /* WebM: 1A 45 DF A3 (same as MKV, uses WebM container) */
    /* Note: WebM detection requires additional codec check */

    /* MP3 with ID3: 49 44 33 */
    { .pattern = {'I', 'D', '3'},
      .mask = {0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 3, .type_id = FILE_TYPE_MP3 },

    /* MP3 frame sync: FF FB or FF FA or FF F3 or FF F2 */
    { .pattern = {0xFF, 0xFB},
      .mask = {0xFF, 0xFF},
      .offset = 0, .length = 2, .type_id = FILE_TYPE_MP3 },
    { .pattern = {0xFF, 0xFA},
      .mask = {0xFF, 0xFF},
      .offset = 0, .length = 2, .type_id = FILE_TYPE_MP3 },
    { .pattern = {0xFF, 0xF3},
      .mask = {0xFF, 0xFF},
      .offset = 0, .length = 2, .type_id = FILE_TYPE_MP3 },
    { .pattern = {0xFF, 0xf2},
      .mask = {0xFF, 0xFF},
      .offset = 0, .length = 2, .type_id = FILE_TYPE_MP3 },

    /* WAV: 52 49 46 46 ?? ?? ?? ?? 57 41 56 45 */
    { .pattern = {'R', 'I', 'F', 'F', 0, 0, 0, 0, 'W', 'A', 'V', 'E'},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 12, .type_id = FILE_TYPE_WAV },

    /* FLAC: 66 4C 61 43 */
    { .pattern = {'f', 'L', 'a', 'C'},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 4, .type_id = FILE_TYPE_FLAC },

    /* OGG: 4F 67 67 53 */
    { .pattern = {'O', 'g', 'g', 'S'},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 4, .type_id = FILE_TYPE_OGG },

    /* M4A: ?? ?? ?? ?? 66 74 79 70 4D 34 41 */
    { .pattern = {0, 0, 0, 0, 'f', 't', 'y', 'p', 'M', '4', 'A'},
      .mask = {0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 4, .length = 11, .type_id = FILE_TYPE_AAC },

    /* EXE/DLL: 4D 5A */
    { .pattern = {'M', 'Z'},
      .mask = {0xFF, 0xFF},
      .offset = 0, .length = 2, .type_id = FILE_TYPE_EXE },

    /* ELF: 7F 45 4C 46 */
    { .pattern = {0x7F, 'E', 'L', 'F'},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 4, .type_id = FILE_TYPE_ELF },

    /* Mach-O (32-bit): FE ED FA CE */
    { .pattern = {0xFE, 0xED, 0xFA, 0xCE},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 4, .type_id = FILE_TYPE_MACHO },

    /* Mach-O (64-bit): FE ED FA CF */
    { .pattern = {0xFE, 0xED, 0xFA, 0xCF},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 4, .type_id = FILE_TYPE_MACHO },

    /* Mach-O (little-endian 32-bit): CE FA ED FE */
    { .pattern = {0xCE, 0xFA, 0xED, 0xFE},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 4, .type_id = FILE_TYPE_MACHO },

    /* Mach-O (little-endian 64-bit): CF FA ED FE */
    { .pattern = {0xCF, 0xFA, 0xED, 0xFE},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 4, .type_id = FILE_TYPE_MACHO },

    /* Java class: CA FE BA BE */
    { .pattern = {0xCA, 0xFE, 0xBA, 0xBE},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 4, .type_id = FILE_TYPE_CLASS },

    /* SQLite: 53 51 4C 69 74 65 20 66 6F 72 6D 61 74 20 33 00 */
    { .pattern = {'S', 'Q', 'L', 'i', 't', 'e', ' ', 'f', 'o', 'r', 'm', 'a', 't', ' ', '3', 0x00},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 16, .type_id = FILE_TYPE_SQLITE },

    /* DOC (OLE2): D0 CF 11 E0 A1 B1 1A E1 */
    { .pattern = {0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 8, .type_id = FILE_TYPE_DOC },

    /* RTF: 7B 5C 72 74 66 */
    { .pattern = {'{', '\\', 'r', 't', 'f'},
      .mask = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
      .offset = 0, .length = 5, .type_id = FILE_TYPE_RTF },
};

#define MAGIC_TABLE_SIZE (sizeof(g_magic_table) / sizeof(g_magic_table[0]))

/* ============================================================================
 * File Type Information Table
 * ============================================================================ */

static const file_type_info_t g_type_info_table[] = {
    [FILE_TYPE_UNKNOWN] = { FILE_TYPE_UNKNOWN, FILE_CAT_UNKNOWN, "unknown", "", NULL },

    /* Images */
    [FILE_TYPE_PNG]   = { FILE_TYPE_PNG, FILE_CAT_IMAGE, "PNG", "png", "image/png" },
    [FILE_TYPE_JPEG]  = { FILE_TYPE_JPEG, FILE_CAT_IMAGE, "JPEG", "jpg", "image/jpeg" },
    [FILE_TYPE_GIF]   = { FILE_TYPE_GIF, FILE_CAT_IMAGE, "GIF", "gif", "image/gif" },
    [FILE_TYPE_BMP]   = { FILE_TYPE_BMP, FILE_CAT_IMAGE, "BMP", "bmp", "image/bmp" },
    [FILE_TYPE_WEBP]  = { FILE_TYPE_WEBP, FILE_CAT_IMAGE, "WebP", "webp", "image/webp" },
    [FILE_TYPE_TIFF]  = { FILE_TYPE_TIFF, FILE_CAT_IMAGE, "TIFF", "tiff", "image/tiff" },
    [FILE_TYPE_ICO]   = { FILE_TYPE_ICO, FILE_CAT_IMAGE, "ICO", "ico", "image/x-icon" },

    /* Documents */
    [FILE_TYPE_PDF]   = { FILE_TYPE_PDF, FILE_CAT_DOCUMENT, "PDF", "pdf", "application/pdf" },
    [FILE_TYPE_DOC]   = { FILE_TYPE_DOC, FILE_CAT_DOCUMENT, "DOC", "doc", "application/msword" },
    [FILE_TYPE_DOCX]  = { FILE_TYPE_DOCX, FILE_CAT_DOCUMENT, "DOCX", "docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document" },
    [FILE_TYPE_XLS]   = { FILE_TYPE_XLS, FILE_CAT_DOCUMENT, "XLS", "xls", "application/vnd.ms-excel" },
    [FILE_TYPE_XLSX]  = { FILE_TYPE_XLSX, FILE_CAT_DOCUMENT, "XLSX", "xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" },
    [FILE_TYPE_PPT]   = { FILE_TYPE_PPT, FILE_CAT_DOCUMENT, "PPT", "ppt", "application/vnd.ms-powerpoint" },
    [FILE_TYPE_PPTX]  = { FILE_TYPE_PPTX, FILE_CAT_DOCUMENT, "PPTX", "pptx", "application/vnd.openxmlformats-officedocument.presentationml.presentation" },
    [FILE_TYPE_RTF]   = { FILE_TYPE_RTF, FILE_CAT_DOCUMENT, "RTF", "rtf", "application/rtf" },

    /* Archives */
    [FILE_TYPE_ZIP]   = { FILE_TYPE_ZIP, FILE_CAT_ARCHIVE, "ZIP", "zip", "application/zip" },
    [FILE_TYPE_RAR]   = { FILE_TYPE_RAR, FILE_CAT_ARCHIVE, "RAR", "rar", "application/x-rar-compressed" },
    [FILE_TYPE_7Z]    = { FILE_TYPE_7Z, FILE_CAT_ARCHIVE, "7Z", "7z", "application/x-7z-compressed" },
    [FILE_TYPE_TAR]   = { FILE_TYPE_TAR, FILE_CAT_ARCHIVE, "TAR", "tar", "application/x-tar" },
    [FILE_TYPE_GZ]    = { FILE_TYPE_GZ, FILE_CAT_ARCHIVE, "GZIP", "gz", "application/gzip" },
    [FILE_TYPE_BZ2]   = { FILE_TYPE_BZ2, FILE_CAT_ARCHIVE, "BZIP2", "bz2", "application/x-bzip2" },
    [FILE_TYPE_XZ]    = { FILE_TYPE_XZ, FILE_CAT_ARCHIVE, "XZ", "xz", "application/x-xz" },

    /* Video */
    [FILE_TYPE_MP4]   = { FILE_TYPE_MP4, FILE_CAT_VIDEO, "MP4", "mp4", "video/mp4" },
    [FILE_TYPE_AVI]   = { FILE_TYPE_AVI, FILE_CAT_VIDEO, "AVI", "avi", "video/x-msvideo" },
    [FILE_TYPE_MKV]   = { FILE_TYPE_MKV, FILE_CAT_VIDEO, "MKV", "mkv", "video/x-matroska" },
    [FILE_TYPE_MOV]   = { FILE_TYPE_MOV, FILE_CAT_VIDEO, "MOV", "mov", "video/quicktime" },
    [FILE_TYPE_WMV]   = { FILE_TYPE_WMV, FILE_CAT_VIDEO, "WMV", "wmv", "video/x-ms-wmv" },
    [FILE_TYPE_FLV]   = { FILE_TYPE_FLV, FILE_CAT_VIDEO, "FLV", "flv", "video/x-flv" },
    [FILE_TYPE_WEBM]  = { FILE_TYPE_WEBM, FILE_CAT_VIDEO, "WebM", "webm", "video/webm" },

    /* Audio */
    [FILE_TYPE_MP3]   = { FILE_TYPE_MP3, FILE_CAT_AUDIO, "MP3", "mp3", "audio/mpeg" },
    [FILE_TYPE_WAV]   = { FILE_TYPE_WAV, FILE_CAT_AUDIO, "WAV", "wav", "audio/wav" },
    [FILE_TYPE_FLAC]  = { FILE_TYPE_FLAC, FILE_CAT_AUDIO, "FLAC", "flac", "audio/flac" },
    [FILE_TYPE_AAC]   = { FILE_TYPE_AAC, FILE_CAT_AUDIO, "AAC", "aac", "audio/aac" },
    [FILE_TYPE_OGG]   = { FILE_TYPE_OGG, FILE_CAT_AUDIO, "OGG", "ogg", "audio/ogg" },
    [FILE_TYPE_WMA]   = { FILE_TYPE_WMA, FILE_CAT_AUDIO, "WMA", "wma", "audio/x-ms-wma" },

    /* Executables */
    [FILE_TYPE_EXE]   = { FILE_TYPE_EXE, FILE_CAT_EXECUTABLE, "EXE", "exe", "application/x-msdownload" },
    [FILE_TYPE_ELF]   = { FILE_TYPE_ELF, FILE_CAT_EXECUTABLE, "ELF", "elf", "application/x-elf" },
    [FILE_TYPE_DLL]   = { FILE_TYPE_DLL, FILE_CAT_EXECUTABLE, "DLL", "dll", "application/x-msdownload" },
    [FILE_TYPE_SO]    = { FILE_TYPE_SO, FILE_CAT_EXECUTABLE, "SO", "so", "application/x-sharedlib" },
    [FILE_TYPE_MACHO] = { FILE_TYPE_MACHO, FILE_CAT_EXECUTABLE, "Mach-O", "macho", "application/x-mach-binary" },

    /* Text/Binary */
    [FILE_TYPE_TXT]   = { FILE_TYPE_TXT, FILE_CAT_TEXT, "TXT", "txt", "text/plain" },
    [FILE_TYPE_XML]   = { FILE_TYPE_XML, FILE_CAT_TEXT, "XML", "xml", "application/xml" },
    [FILE_TYPE_JSON]  = { FILE_TYPE_JSON, FILE_CAT_TEXT, "JSON", "json", "application/json" },
    [FILE_TYPE_HTML]  = { FILE_TYPE_HTML, FILE_CAT_TEXT, "HTML", "html", "text/html" },
    [FILE_TYPE_CSV]   = { FILE_TYPE_CSV, FILE_CAT_TEXT, "CSV", "csv", "text/csv" },
    [FILE_TYPE_SQLITE]= { FILE_TYPE_SQLITE, FILE_CAT_BINARY, "SQLite", "sqlite", "application/x-sqlite3" },
    [FILE_TYPE_CLASS] = { FILE_TYPE_CLASS, FILE_CAT_BINARY, "Java", "class", "application/java-vm" },
};

#define TYPE_INFO_TABLE_SIZE (sizeof(g_type_info_table) / sizeof(g_type_info_table[0]))

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

/**
 * @brief Check if magic signature matches data
 */
static bool match_magic(const struct magic_sig *sig, const uint8_t *data, uint32_t len)
{
    uint32_t i;

    if (sig->offset + sig->length > len) {
        return false;
    }

    data += sig->offset;

    for (i = 0; i < sig->length; i++) {
        if ((data[i] & sig->mask[i]) != sig->pattern[i]) {
            return false;
        }
    }

    return true;
}

/**
 * @brief Check if data is likely text (UTF-8 or ASCII)
 */
static bool is_text_data(const uint8_t *data, uint32_t len)
{
    uint32_t i;
    uint32_t text_chars = 0;
    uint32_t control_chars = 0;

    /* Sample first 512 bytes max */
    if (len > 512) {
        len = 512;
    }

    for (i = 0; i < len; i++) {
        uint8_t c = data[i];

        if (c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c < 0x7F)) {
            text_chars++;
        } else if (c < 0x20 && c != '\n' && c != '\r' && c != '\t') {
            control_chars++;
        }
    }

    /* If mostly text and few control chars, likely text */
    if (len == 0) return false;
    return (text_chars * 100 / len) >= 85 && control_chars < 5;
}

/* ============================================================================
 * Public Functions
 * ============================================================================ */

int file_magic_init(void)
{
    LOG_DEBUG("%s", "File magic detection initialized");
    return 0;
}

void file_magic_cleanup(void)
{
    /* Nothing to cleanup */
}

const file_type_info_t *file_magic_identify(const uint8_t *data, uint32_t len)
{
    return file_magic_identify_ex(data, len, NULL);
}

const file_type_info_t *file_magic_identify_ex(const uint8_t *data, uint32_t len,
                                                 uint32_t *offset)
{
    uint32_t i;

    if (data == NULL || len == 0) {
        return NULL;
    }

    /* Try to match magic signatures */
    for (i = 0; i < MAGIC_TABLE_SIZE; i++) {
        if (match_magic(&g_magic_table[i], data, len)) {
            if (offset != NULL) {
                *offset = g_magic_table[i].offset;
            }
            return &g_type_info_table[g_magic_table[i].type_id];
        }
    }

    /* Check for text file patterns */
    if (len >= 5) {
        /* XML: <?xml or <xml */
        if (data[0] == '<' &&
            ((data[1] == '?' && data[2] == 'x' && data[3] == 'm' && data[4] == 'l') ||
             (data[1] == 'x' && data[2] == 'm' && data[3] == 'l'))) {
            if (offset) *offset = 0;
            return &g_type_info_table[FILE_TYPE_XML];
        }

        /* HTML: <!DOC or <html */
        if (data[0] == '<' &&
            ((data[1] == '!' && data[2] == 'D' && data[3] == 'O' && data[4] == 'C') ||
             (data[1] == 'h' && data[2] == 't' && data[3] == 'm' && data[4] == 'l'))) {
            if (offset) *offset = 0;
            return &g_type_info_table[FILE_TYPE_HTML];
        }

        /* JSON: starts with { or [ */
        if (data[0] == '{' || data[0] == '[') {
            /* Additional validation: check for JSON structure */
            bool looks_like_json = false;
            for (i = 0; i < len && i < 100; i++) {
                if (data[i] == ':') {
                    looks_like_json = true;
                    break;
                }
            }
            if (looks_like_json) {
                if (offset) *offset = 0;
                return &g_type_info_table[FILE_TYPE_JSON];
            }
        }
    }

    /* Check for generic text file */
    if (is_text_data(data, len)) {
        if (offset) *offset = 0;
        return &g_type_info_table[FILE_TYPE_TXT];
    }

    return NULL;
}

const file_type_info_t *file_magic_get_info(file_type_id_t type_id)
{
    if (type_id >= FILE_TYPE_MAX || type_id == FILE_TYPE_UNKNOWN) {
        return NULL;
    }

    return &g_type_info_table[type_id];
}

const file_type_info_t *file_magic_by_extension(const char *extension)
{
    uint32_t i;

    if (extension == NULL || *extension == '\0') {
        return NULL;
    }

    /* Skip leading dot if present */
    if (extension[0] == '.') {
        extension++;
    }

    for (i = 1; i < TYPE_INFO_TABLE_SIZE; i++) {
        if (g_type_info_table[i].extension != NULL &&
            strcasecmp(extension, g_type_info_table[i].extension) == 0) {
            return &g_type_info_table[i];
        }
    }

    return NULL;
}

const file_type_info_t *file_magic_by_mime_type(const char *mime_type)
{
    uint32_t i;

    if (mime_type == NULL || *mime_type == '\0') {
        return NULL;
    }

    for (i = 1; i < TYPE_INFO_TABLE_SIZE; i++) {
        if (g_type_info_table[i].mime_type != NULL &&
            strcasecmp(mime_type, g_type_info_table[i].mime_type) == 0) {
            return &g_type_info_table[i];
        }
    }

    return NULL;
}

bool file_magic_check_type(const uint8_t *data, uint32_t len, file_type_id_t type_id)
{
    const file_type_info_t *info;

    if (data == NULL || len == 0) {
        return false;
    }

    info = file_magic_identify(data, len);
    if (info == NULL) {
        return false;
    }

    return info->type_id == type_id;
}

uint32_t file_magic_min_bytes(void)
{
    return MIN_IDENTIFY_BYTES;
}

uint32_t file_magic_count(void)
{
    return MAGIC_TABLE_SIZE;
}
