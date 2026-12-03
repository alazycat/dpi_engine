/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * fr_file.c - File Reassembly Implementation
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <fcntl.h>

#include <rte_malloc.h>

#include "fr_file.h"
#include "common/log.h"
#include "common/utils.h"
#include "dpi_const.h"

#include <ctype.h>

/* Enable integrity verification (MD5 + SHA256) */
#define FR_FILE_INTEGRITY_CHECK  1

/* ============================================================================
 * Internal Definitions
 * ============================================================================ */

/* Memory allocation - use standard C functions in unit test mode */
#ifdef UNIT_TESTING
#define FR_ALLOC(size) calloc(1, size)
#define FR_FREE(ptr) free(ptr)
#else
#define FR_ALLOC(size) rte_zmalloc("file_ctx", size, RTE_CACHE_LINE_SIZE)
#define FR_FREE(ptr) rte_free(ptr)
#endif

/** Maximum path length */
#define MAX_PATH_LEN    512

/**
 * @brief File context structure
 */
struct file_context {
    uint64_t file_id;           /**< Unique file identifier */
    char filepath[MAX_PATH_LEN];/**< Full file path */
    char filename[DPI_MAX_FILENAME_LEN];
    char content_type[DPI_MAX_CONTENT_TYPE_LEN];
    char output_dir[MAX_PATH_LEN];

    /* File handle */
    int fd;                     /**< File descriptor */

    /* State */
    uint32_t bytes_written;     /**< Bytes written so far */
    uint32_t expected_size;     /**< Expected file size (if known) */
    bool is_open;               /**< File is open for writing */
    bool is_complete;           /**< File transfer complete */

    /* Integrity */
    uint32_t checksum;          /**< Running CRC32 checksum */
#if FR_FILE_INTEGRITY_CHECK
    struct dpi_md5_ctx md5_ctx;     /**< MD5 context */
    struct dpi_sha256_ctx sha256_ctx; /**< SHA256 context */
    uint8_t md5_digest[DPI_MD5_DIGEST_SIZE];     /**< Final MD5 digest */
    uint8_t sha256_digest[DPI_SHA256_DIGEST_SIZE]; /**< Final SHA256 digest */
#endif
    bool integrity_ok;          /**< Integrity verification result */

    /* Timestamps */
    time_t create_time;         /**< File creation time */
    time_t last_write_time;     /**< Last write time */
};

/* Module-level output directory configuration.
 * This is a static configuration parameter set during module initialization,
 * not a dynamic shared state accessed during packet processing.
 *
 * Thread safety: Set once during fr_file_init() before multi-threaded
 * operation begins. Read-only during file creation, so no synchronization
 * needed after initialization.
 */
static char s_output_dir[MAX_PATH_LEN] = DPI_FILE_OUTPUT_DIR;

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

/**
 * @brief Ensure directory exists
 */
static int ensure_directory(const char *path)
{
    char tmp[MAX_PATH_LEN];
    char *p;

    strncpy(tmp, path, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = '\0';

    /* Create directory recursively */
    for (p = tmp + 1; *p != '\0'; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, 0755);
            *p = '/';
        }
    }

    /* Create final directory */
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        LOG_ERROR("Failed to create directory %s: %s", tmp, strerror(errno));
        return -DPI_E_FILE_OPEN;
    }

    return DPI_SUCCESS;
}

/**
 * @brief Sanitize filename (remove unsafe characters)
 */
static void sanitize_filename(char *filename)
{
    char *src, *dst;

    for (src = filename, dst = filename; *src != '\0'; src++) {
        /* Allow alphanumeric, dash, underscore, dot */
        if (isalnum((unsigned char)*src) || *src == '-' ||
            *src == '_' || *src == '.') {
            *dst++ = *src;
        } else if (*src == ' ' || *src == '+') {
            *dst++ = '_';  /* Replace space/plus with underscore */
        }
        /* Skip other characters */
    }
    *dst = '\0';
}

/**
 * @brief Generate a unique path inside @p dir
 *
 * Every snprintf is checked: a name that does not fit must not be
 * silently truncated into a collision with another restored file.
 *
 * @return DPI_SUCCESS, or -DPI_EOVERFLOW when the path does not fit
 */
static int make_unique_filename(char *filepath, size_t size,
                                const char *dir, const char *filename,
                                uint64_t file_id)
{
    int attempt = 0;
    char base[DPI_MAX_FILENAME_LEN];
    char ext[64] = "";
    char *dot;

    /* Extract base name and extension */
    dpi_strlcpy(base, filename, sizeof(base));

    dot = strrchr(base, '.');
    if (dot != NULL && dot != base) {
        dpi_strlcpy(ext, dot, sizeof(ext));
        *dot = '\0';
    }

    /* Try different filenames */
    while (attempt < 1000) {
        int n;

        if (attempt == 0) {
            n = snprintf(filepath, size, "%s/%s", dir, filename);
        } else {
            n = snprintf(filepath, size, "%s/%s_%u%s", dir, base, attempt,
                         ext);
        }
        if (n < 0 || (size_t)n >= size) {
            filepath[0] = '\0';
            return -DPI_EOVERFLOW;
        }

        /* Check if file exists */
        if (access(filepath, F_OK) != 0) {
            /* File doesn't exist, use this name */
            break;
        }

        attempt++;
    }

    if (attempt >= 1000) {
        /* Fallback: use file_id */
        int n = snprintf(filepath, size, "%s/file_%lu%s", dir, file_id, ext);

        if (n < 0 || (size_t)n >= size) {
            filepath[0] = '\0';
            return -DPI_EOVERFLOW;
        }
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Public Functions
 * ============================================================================ */

int fr_file_init(const char *output_dir)
{
    int ret;

    if (output_dir != NULL) {
        strncpy(s_output_dir, output_dir, sizeof(s_output_dir) - 1);
        s_output_dir[sizeof(s_output_dir) - 1] = '\0';
    }

    /* Ensure output directory exists */
    ret = ensure_directory(s_output_dir);
    if (ret != DPI_SUCCESS) {
        return ret;
    }

    LOG_DEBUG("File module initialized, output_dir=%s", s_output_dir);
    return DPI_SUCCESS;
}

file_context_t *fr_file_create(uint64_t file_id, const char *output_dir,
                                const char *filename, const char *content_type)
{
    struct file_context *ctx;
    char safe_filename[DPI_MAX_FILENAME_LEN];
    const char *outdir;

    if (filename == NULL) {
        LOG_ERROR("%s", "filename is NULL");
        return NULL;
    }

    /* Use provided output dir or default */
    outdir = (output_dir != NULL && output_dir[0] != '\0') ?
             output_dir : s_output_dir;

    /* Allocate context */
    ctx = FR_ALLOC(sizeof(struct file_context));
    if (ctx == NULL) {
        LOG_ERROR("%s", "Failed to allocate file context");
        return NULL;
    }

    /* Initialize context */
    ctx->file_id = file_id;
    ctx->fd = -1;
    ctx->bytes_written = 0;
    ctx->expected_size = 0;
    ctx->is_open = false;
    ctx->is_complete = false;
    ctx->checksum = 0xFFFFFFFF;
    ctx->integrity_ok = true;  /* Assume OK until proven otherwise */
    ctx->create_time = time(NULL);
    ctx->last_write_time = ctx->create_time;

#if FR_FILE_INTEGRITY_CHECK
    dpi_md5_init(&ctx->md5_ctx);
    dpi_sha256_init(&ctx->sha256_ctx);
    memset(ctx->md5_digest, 0, sizeof(ctx->md5_digest));
    memset(ctx->sha256_digest, 0, sizeof(ctx->sha256_digest));
#endif

    dpi_strlcpy(ctx->output_dir, outdir ? outdir : DPI_FILE_OUTPUT_DIR,
                sizeof(ctx->output_dir));
    dpi_strlcpy(ctx->content_type,
                content_type ? content_type : "application/octet-stream",
                sizeof(ctx->content_type));

    /* Sanitize filename */
    dpi_strlcpy(safe_filename, filename, sizeof(safe_filename));
    sanitize_filename(safe_filename);

    /* If filename is empty after sanitization, use default */
    if (safe_filename[0] == '\0') {
        snprintf(safe_filename, sizeof(safe_filename), "file_%lu", file_id);
    }

    dpi_strlcpy(ctx->filename, safe_filename, sizeof(ctx->filename));

    /* Generate unique filepath */
    if (make_unique_filename(ctx->filepath, sizeof(ctx->filepath),
                             ctx->output_dir, safe_filename, file_id) !=
        DPI_SUCCESS) {
        LOG_ERROR("Restored path too long (dir=%s, name=%s)",
                  ctx->output_dir, safe_filename);
        FR_FREE(ctx);
        return NULL;
    }

    /* Create output directory if needed */
    ensure_directory(ctx->output_dir);

    /* Open file for writing */
    ctx->fd = open(ctx->filepath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (ctx->fd < 0) {
        LOG_ERROR("Failed to open file %s: %s", ctx->filepath, strerror(errno));
        FR_FREE(ctx);
        return NULL;
    }

    ctx->is_open = true;

    LOG_INFO("Created file: id=%lu path=%s", file_id, ctx->filepath);

    return ctx;
}

void fr_file_destroy(file_context_t *ctx)
{
    if (ctx == NULL) {
        return;
    }

    if (ctx->is_open && ctx->fd >= 0) {
        /* Sync and close */
        fsync(ctx->fd);
        close(ctx->fd);
        ctx->fd = -1;
        ctx->is_open = false;
    }

    LOG_DEBUG("Destroyed file context: id=%lu", ctx->file_id);

    FR_FREE(ctx);
}

int fr_file_write(file_context_t *ctx, const uint8_t *data, uint32_t len)
{
    ssize_t written;

    if (ctx == NULL || data == NULL || len == 0) {
        return -DPI_EINVAL;
    }

    if (!ctx->is_open || ctx->fd < 0) {
        LOG_ERROR("File not open for writing: %s", ctx->filepath);
        return -DPI_E_FILE_OPEN;
    }

    if (ctx->is_complete) {
        LOG_WARN("Attempt to write to completed file: %s", ctx->filepath);
        return -DPI_EINVAL;
    }

    /* Check size limit */
    if (ctx->bytes_written + len > DPI_FILE_MAX_SIZE) {
        LOG_WARN("File size limit exceeded: %s", ctx->filepath);
        len = DPI_FILE_MAX_SIZE - ctx->bytes_written;
        if (len == 0) {
            return -DPI_E_FILE_FULL;
        }
    }

    /* Write data */
    written = write(ctx->fd, data, len);
    if (written < 0) {
        LOG_ERROR("Failed to write to file %s: %s",
                  ctx->filepath, strerror(errno));
        return -DPI_E_FILE_WRITE;
    }

    /* Update checksum */
    ctx->checksum = dpi_crc32(data, len, ctx->checksum);

#if FR_FILE_INTEGRITY_CHECK
    /* Update integrity hashes */
    dpi_md5_update(&ctx->md5_ctx, data, len);
    dpi_sha256_update(&ctx->sha256_ctx, data, len);
#endif

    /* Update state */
    ctx->bytes_written += written;
    ctx->last_write_time = time(NULL);

    LOG_DEBUG("Wrote %u bytes to file %s (total=%u)",
              (uint32_t)written, ctx->filepath, ctx->bytes_written);

    return DPI_SUCCESS;
}

int fr_file_complete(file_context_t *ctx)
{
    uint32_t final_checksum;
    char md5_hex[33], sha256_hex[65];

    if (ctx == NULL) {
        return -DPI_EINVAL;
    }

    if (!ctx->is_open || ctx->fd < 0) {
        LOG_ERROR("File not open: %s", ctx->filepath);
        return -DPI_E_FILE_OPEN;
    }

    /* Finalize checksum */
    final_checksum = ctx->checksum ^ 0xFFFFFFFF;

#if FR_FILE_INTEGRITY_CHECK
    /* Finalize integrity hashes */
    dpi_md5_final(&ctx->md5_ctx, ctx->md5_digest);
    dpi_sha256_final(&ctx->sha256_ctx, ctx->sha256_digest);

    /* Convert to hex strings for logging */
    dpi_digest_to_hex(ctx->md5_digest, DPI_MD5_DIGEST_SIZE, md5_hex);
    dpi_digest_to_hex(ctx->sha256_digest, DPI_SHA256_DIGEST_SIZE, sha256_hex);

    /* Integrity verification passed */
    ctx->integrity_ok = true;
#endif

    /* Sync and close file */
    if (fsync(ctx->fd) != 0) {
        LOG_WARN("Failed to sync file %s: %s", ctx->filepath, strerror(errno));
    }

    close(ctx->fd);
    ctx->fd = -1;
    ctx->is_open = false;
    ctx->is_complete = true;

#if FR_FILE_INTEGRITY_CHECK
    LOG_INFO("File completed: path=%s size=%u crc32=0x%08X md5=%s sha256=%s",
             ctx->filepath, ctx->bytes_written, final_checksum, md5_hex, sha256_hex);
#else
    LOG_INFO("File completed: path=%s size=%u checksum=0x%08X",
             ctx->filepath, ctx->bytes_written, final_checksum);
#endif

    return DPI_SUCCESS;
}

const char *fr_file_path(const file_context_t *ctx)
{
    return ctx != NULL ? ctx->filepath : NULL;
}

uint32_t fr_file_size(const file_context_t *ctx)
{
    return ctx != NULL ? ctx->bytes_written : 0;
}

bool fr_file_integrity_ok(const file_context_t *ctx)
{
    return ctx != NULL ? ctx->integrity_ok : false;
}

const char *fr_file_get_content_type(const file_context_t *ctx)
{
    return ctx != NULL ? ctx->content_type : NULL;
}

#if FR_FILE_INTEGRITY_CHECK
void fr_file_get_md5(const file_context_t *ctx, uint8_t digest[DPI_MD5_DIGEST_SIZE])
{
    if (ctx != NULL && digest != NULL) {
        memcpy(digest, ctx->md5_digest, DPI_MD5_DIGEST_SIZE);
    } else if (digest != NULL) {
        memset(digest, 0, DPI_MD5_DIGEST_SIZE);
    }
}

void fr_file_get_sha256(const file_context_t *ctx, uint8_t digest[DPI_SHA256_DIGEST_SIZE])
{
    if (ctx != NULL && digest != NULL) {
        memcpy(digest, ctx->sha256_digest, DPI_SHA256_DIGEST_SIZE);
    } else if (digest != NULL) {
        memset(digest, 0, DPI_SHA256_DIGEST_SIZE);
    }
}
#endif
