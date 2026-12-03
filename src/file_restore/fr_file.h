/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * fr_file.h - File Reassembly Header
 */

#ifndef FR_FILE_H
#define FR_FILE_H

#include <stdint.h>
#include <stdbool.h>

#include "dpi_errno.h"
#include "common/utils.h"

#ifdef __cplusplus
extern "C" {
#endif

/* File context */
typedef struct file_context file_context_t;

/* Initialize file module */
int fr_file_init(const char *output_dir);

/* Create new file context */
file_context_t *fr_file_create(uint64_t file_id, const char *output_dir,
                                const char *filename, const char *content_type);

/* Destroy file context */
void fr_file_destroy(file_context_t *ctx);

/* Write data to file */
int fr_file_write(file_context_t *ctx, const uint8_t *data, uint32_t len);

/* Complete file and verify integrity */
int fr_file_complete(file_context_t *ctx);

/* Get file path */
const char *fr_file_path(const file_context_t *ctx);

/* Get file size */
uint32_t fr_file_size(const file_context_t *ctx);

/* Check if file integrity verification passed */
bool fr_file_integrity_ok(const file_context_t *ctx);

/* Get declared content type (from transport layer, never NULL for a
 * live context; defaults to "application/octet-stream") */
const char *fr_file_get_content_type(const file_context_t *ctx);

/* Get MD5 digest (16 bytes) */
void fr_file_get_md5(const file_context_t *ctx, uint8_t digest[DPI_MD5_DIGEST_SIZE]);

/* Get SHA256 digest (32 bytes) */
void fr_file_get_sha256(const file_context_t *ctx, uint8_t digest[DPI_SHA256_DIGEST_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* FR_FILE_H */