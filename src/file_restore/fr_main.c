/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * fr_main.c - File Restore Main Module Implementation
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <rte_malloc.h>

#include "fr_main.h"
#include "fr_stream.h"
#include "fr_file.h"
#include "fr_output.h"
#include "ipc/ipc_ring.h"
#include "ipc/ipc_msg.h"
#include "common/log.h"
#include "common/hash.h"
#include "common/utils.h"
#include "dpi_const.h"

/* ============================================================================
 * Internal Definitions
 * ============================================================================ */

/* Memory allocation - use standard C functions in unit test mode */
#ifdef UNIT_TESTING
#define FR_ALLOC(size) calloc(1, size)
#define FR_FREE(ptr) free(ptr)
#else
#define FR_ALLOC(size) rte_zmalloc("fr_ctx", size, RTE_CACHE_LINE_SIZE)
#define FR_FREE(ptr) rte_free(ptr)
#endif

/** Maximum concurrent files being processed */
#define MAX_ACTIVE_FILES    DPI_FILE_MAX_CONCURRENT

/**
 * @brief Active file entry
 */
struct active_file {
    uint64_t file_id;
    uint64_t flow_id;
    struct flow_key key;        /**< From FILE_START: 5-tuple for the event */
    uint8_t direction;          /**< 0 = download, 1 = upload */
    file_context_t *file_ctx;
    struct tcp_stream *stream;
    time_t last_activity;
    uint32_t timeout;
    uint8_t in_use;
};

/**
 * @brief File restore internal context
 */
struct fr_internal_ctx {
    struct active_file files[MAX_ACTIVE_FILES];
    uint32_t file_count;

    dpi_hash_t *file_hash;      /**< file_id -> active_file index */
    dpi_hash_t *flow_hash;      /**< flow_id -> active_file index */

    ipc_multi_ctx_t *ipc;
    char output_dir[256];

    /* Statistics */
    uint64_t files_started;
    uint64_t files_completed;
    uint64_t files_failed;
    uint64_t bytes_written;

    /* Timeout settings */
    uint32_t file_timeout;      /**< File transfer timeout (seconds) */

    /* Periodic tracking */
    time_t last_timeout_check;
    time_t last_stats;
};

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

/**
 * @brief Find free slot in files array
 */
static int find_free_slot(struct fr_internal_ctx *ctx)
{
    uint32_t i;

    for (i = 0; i < MAX_ACTIVE_FILES; i++) {
        if (!ctx->files[i].in_use) {
            return (int)i;
        }
    }

    return -1;
}

/**
 * @brief Find active file by file_id
 */
static struct active_file *find_file_by_id(struct fr_internal_ctx *ctx,
                                            uint64_t file_id)
{
    void *value;

    if (dpi_hash_lookup(ctx->file_hash, &file_id, &value) == DPI_SUCCESS) {
        uint32_t idx = (uint32_t)(uintptr_t)value;
        if (idx < MAX_ACTIVE_FILES && ctx->files[idx].in_use) {
            return &ctx->files[idx];
        }
    }

    return NULL;
}

/**
 * @brief Find active file by flow_id
 */
static struct active_file *find_file_by_flow(struct fr_internal_ctx *ctx,
                                              uint64_t flow_id)
{
    void *value;

    if (dpi_hash_lookup(ctx->flow_hash, &flow_id, &value) == DPI_SUCCESS) {
        uint32_t idx = (uint32_t)(uintptr_t)value;
        if (idx < MAX_ACTIVE_FILES && ctx->files[idx].in_use) {
            return &ctx->files[idx];
        }
    }

    return NULL;
}

/**
 * @brief Allocate new active file entry
 */
static struct active_file *alloc_file_entry(struct fr_internal_ctx *ctx,
                                             uint64_t file_id, uint64_t flow_id)
{
    int slot;
    struct active_file *entry;

    slot = find_free_slot(ctx);
    if (slot < 0) {
        LOG_WARN("%s", "No free file slots available");
        return NULL;
    }

    entry = &ctx->files[slot];
    memset(entry, 0, sizeof(*entry));

    entry->file_id = file_id;
    entry->flow_id = flow_id;
    entry->last_activity = time(NULL);
    entry->timeout = ctx->file_timeout;
    entry->in_use = 1;

    /* Add to hash tables */
    dpi_hash_add(ctx->file_hash, &file_id, (void *)(uintptr_t)slot);
    dpi_hash_add(ctx->flow_hash, &flow_id, (void *)(uintptr_t)slot);

    ctx->file_count++;

    return entry;
}

/**
 * @brief Free active file entry
 */
static void free_file_entry(struct fr_internal_ctx *ctx,
                             struct active_file *entry)
{
    if (entry == NULL || !entry->in_use) {
        return;
    }

    /* Remove from hash tables */
    dpi_hash_del(ctx->file_hash, &entry->file_id);
    dpi_hash_del(ctx->flow_hash, &entry->flow_id);

    /* Cleanup resources */
    if (entry->file_ctx != NULL) {
        fr_file_destroy(entry->file_ctx);
        entry->file_ctx = NULL;
    }

    if (entry->stream != NULL) {
        fr_stream_destroy(entry->stream);
        entry->stream = NULL;
    }

    entry->in_use = 0;
    ctx->file_count--;
}

/**
 * @brief Handle file start message
 */
static int handle_file_start(struct fr_internal_ctx *ctx,
                              struct ipc_msg_file_start *msg)
{
    struct active_file *entry;
    char *output_dir;

    LOG_INFO("File start: file_id=%lu flow_id=%lu name=%s",
             msg->file_id, msg->hdr.flow_id, msg->filename);

    /* Check if file already exists */
    entry = find_file_by_id(ctx, msg->file_id);
    if (entry != NULL) {
        LOG_WARN("File already exists: file_id=%lu", msg->file_id);
        return -DPI_EEXIST;
    }

    /* Allocate entry */
    entry = alloc_file_entry(ctx, msg->file_id, msg->hdr.flow_id);
    if (entry == NULL) {
        LOG_ERROR("%s", "Failed to allocate file entry");
        return -DPI_ENOMEM;
    }
    memcpy(&entry->key, &msg->key, sizeof(entry->key));
    entry->direction = msg->direction;

    /* Determine output directory */
    output_dir = ctx->output_dir[0] != '\0' ? ctx->output_dir : NULL;

    /* Create file context */
    entry->file_ctx = fr_file_create(msg->file_id, output_dir,
                                      msg->filename, msg->content_type);
    if (entry->file_ctx == NULL) {
        LOG_ERROR("%s", "Failed to create file context");
        free_file_entry(ctx, entry);
        ctx->files_failed++;
        return -DPI_E_FILE_OPEN;
    }

    ctx->files_started++;

    return DPI_SUCCESS;
}

/**
 * @brief Handle file data message
 */
static int handle_file_data(struct fr_internal_ctx *ctx,
                             struct ipc_msg_file_data *msg)
{
    struct active_file *entry;
    int ret;

    LOG_DEBUG("File data: file_id=%lu seq=%u len=%u",
              msg->file_id, msg->seq_num, msg->data_len);

    /* Find file entry */
    entry = find_file_by_id(ctx, msg->file_id);
    if (entry == NULL) {
        LOG_WARN("Unknown file_id for data: %lu", msg->file_id);
        return -DPI_ENOENT;
    }

    entry->last_activity = time(NULL);

    /* Write data directly to file */
    ret = fr_file_write(entry->file_ctx, msg->data, msg->data_len);
    if (ret != DPI_SUCCESS) {
        LOG_ERROR("Failed to write file data: %s", dpi_strerror(ret));
        return ret;
    }

    ctx->bytes_written += msg->data_len;

    return DPI_SUCCESS;
}

/**
 * @brief Handle file end message
 */
static int handle_file_end(struct fr_internal_ctx *ctx,
                            struct ipc_msg_file_end *msg)
{
    struct active_file *entry;
    int ret;
    const char *filepath;
    uint32_t file_size;
    uint8_t success;
    uint8_t integrity_ok;
    uint8_t md5[DPI_MD5_DIGEST_SIZE];
    uint8_t sha256[DPI_SHA256_DIGEST_SIZE];

    LOG_INFO("File end: file_id=%lu success=%u",
             msg->file_id, msg->success);

    /* Find file entry */
    entry = find_file_by_id(ctx, msg->file_id);
    if (entry == NULL) {
        LOG_WARN("Unknown file_id for end: %lu", msg->file_id);
        return -DPI_ENOENT;
    }

    success = msg->success;
    integrity_ok = 0;
    memset(md5, 0, sizeof(md5));
    memset(sha256, 0, sizeof(sha256));

    /* Complete file */
    if (success) {
        ret = fr_file_complete(entry->file_ctx);
        if (ret != DPI_SUCCESS) {
            LOG_ERROR("Failed to complete file: %s", dpi_strerror(ret));
            success = 0;
        } else {
            /* Get integrity verification result */
            integrity_ok = fr_file_integrity_ok(entry->file_ctx) ? 1 : 0;
            fr_file_get_md5(entry->file_ctx, md5);
            fr_file_get_sha256(entry->file_ctx, sha256);
        }
    }

    /* Get file info for response */
    filepath = fr_file_path(entry->file_ctx);
    file_size = fr_file_size(entry->file_ctx);

    LOG_INFO("File complete: file_id=%lu flow_id=%lu path=%s size=%u "
             "success=%u integrity=%u",
             msg->file_id, entry->flow_id,
             filepath ? filepath : "", file_size, success, integrity_ok);

    /* Structured completion record (phase 8): JSONL with digests on
     * success; failed events omit the digest fields. Content type is
     * declared at FILE_START so it is present on both paths. */
    fr_output_file_event(msg->file_id, entry->flow_id, &entry->key,
                         entry->direction, filepath,
                         fr_file_get_content_type(entry->file_ctx), file_size,
                         success != 0, integrity_ok != 0,
                         FR_OUTPUT_REASON_END,
                         success != 0 ? md5 : NULL,
                         success != 0 ? sha256 : NULL);

    /* Note: no FILE_COMPLETE response is sent back — the worker rings are
     * single-consumer and belong to the file restore process. Completion
     * reporting (logging/output channels) is handled here and will be
     * extended in phase 3. */

    /* Update statistics */
    if (success) {
        ctx->files_completed++;
    } else {
        ctx->files_failed++;
    }

    /* Cleanup entry */
    free_file_entry(ctx, entry);

    return DPI_SUCCESS;
}

/**
 * @brief Handle flow expire message
 */
static int handle_flow_expire(struct fr_internal_ctx *ctx,
                               struct ipc_msg_flow_expire *msg)
{
    struct active_file *entry;

    LOG_INFO("Flow expire: flow_id=%lu reason=%u",
             msg->flow_id, msg->reason);

    /* Find file by flow */
    entry = find_file_by_flow(ctx, msg->flow_id);
    if (entry == NULL) {
        /* No file for this flow, that's okay */
        return DPI_SUCCESS;
    }

    /* Mark as failed and cleanup */
    LOG_WARN("File transfer interrupted by flow expiry: file_id=%lu",
             entry->file_id);

    fr_output_file_event(entry->file_id, entry->flow_id, &entry->key,
                         entry->direction,
                         fr_file_path(entry->file_ctx),
                         fr_file_get_content_type(entry->file_ctx),
                         fr_file_size(entry->file_ctx),
                         false, false, FR_OUTPUT_REASON_FLOW_EXPIRE,
                         NULL, NULL);

    ctx->files_failed++;
    free_file_entry(ctx, entry);

    return DPI_SUCCESS;
}

/**
 * @brief Handle error message
 */
static int handle_error(struct fr_internal_ctx *ctx,
                         struct ipc_msg_error *msg)
{
    LOG_ERROR("Received error message: code=%d msg=%s",
              msg->error_code, msg->error_msg);
    return DPI_SUCCESS;
}

/**
 * @brief Check for timed out files
 */
static void check_timeouts(struct fr_internal_ctx *ctx)
{
    uint32_t i;
    time_t now;
    struct active_file *entry;

    now = time(NULL);

    for (i = 0; i < MAX_ACTIVE_FILES; i++) {
        entry = &ctx->files[i];

        if (!entry->in_use) {
            continue;
        }

        if (entry->last_activity + entry->timeout < now) {
            LOG_WARN("File transfer timeout: file_id=%lu", entry->file_id);

            LOG_INFO("File failed (timeout): file_id=%lu size=%u",
                     entry->file_id, fr_file_size(entry->file_ctx));

            fr_output_file_event(entry->file_id, entry->flow_id,
                                 &entry->key, entry->direction,
                                 fr_file_path(entry->file_ctx),
                                 fr_file_get_content_type(entry->file_ctx),
                                 fr_file_size(entry->file_ctx),
                                 false, false, FR_OUTPUT_REASON_TIMEOUT,
                                 NULL, NULL);

            /* No FILE_COMPLETE response: worker rings are consumed only
             * here (see handle_file_end note). */

            ctx->files_failed++;
            free_file_entry(ctx, entry);
        }
    }
}

/* ============================================================================
 * Public Functions
 * ============================================================================ */

int fr_process_init(fr_process_ctx_t *ctx)
{
    struct fr_internal_ctx *internal;
    hash_config_t hash_config;
    int ret;

    if (ctx == NULL) {
        return -DPI_EINVAL;
    }

    /* Initialize modules */
    ret = fr_stream_init();
    if (ret != DPI_SUCCESS) {
        LOG_ERROR("%s", "Failed to initialize stream module");
        return ret;
    }

    ret = fr_file_init(ctx->output_dir);
    if (ret != DPI_SUCCESS) {
        LOG_ERROR("%s", "Failed to initialize file module");
        return ret;
    }

    /* Allocate internal context */
    internal = FR_ALLOC(sizeof(struct fr_internal_ctx));
    if (internal == NULL) {
        LOG_ERROR("%s", "Failed to allocate internal context");
        return -DPI_ENOMEM;
    }

    /* Initialize hash tables */
    memset(&hash_config, 0, sizeof(hash_config));
    hash_config.entries = MAX_ACTIVE_FILES;
    hash_config.key_len = sizeof(uint64_t);

    internal->file_hash = dpi_hash_create(&hash_config);
    if (internal->file_hash == NULL) {
        LOG_ERROR("%s", "Failed to create file hash table");
        FR_FREE(internal);
        return -DPI_ENOMEM;
    }

    internal->flow_hash = dpi_hash_create(&hash_config);
    if (internal->flow_hash == NULL) {
        LOG_ERROR("%s", "Failed to create flow hash table");
        dpi_hash_destroy(internal->file_hash);
        FR_FREE(internal);
        return -DPI_ENOMEM;
    }

    /* Copy settings */
    dpi_strlcpy(internal->output_dir, ctx->output_dir, sizeof(internal->output_dir));
    internal->ipc = ctx->ipc;
    internal->file_timeout = DPI_FILE_TRANSFER_TIMEOUT;
    internal->last_timeout_check = 0;
    internal->last_stats = 0;

    /* Structured completion output (optional, disabled by default) */
    ret = fr_output_init(ctx->structured_output_dir);
    if (ret != DPI_SUCCESS) {
        LOG_WARN("File restore structured output disabled: cannot open "
                 "file in %s", ctx->structured_output_dir);
    } else if (ctx->structured_rotate_bytes > 0 ||
               ctx->structured_compress) {
        fr_output_set_rotation(ctx->structured_rotate_bytes,
                               ctx->structured_compress,
                               ctx->structured_compress_min_age_s);
        LOG_INFO("File restore output: rotate=%llu bytes, compress=%s",
                 (unsigned long long)ctx->structured_rotate_bytes,
                 ctx->structured_compress ? "yes (rotated files only)" : "no");
    }

    /* Store internal context */
    ctx->files_table = internal;

    LOG_INFO("File restore process initialized: max_files=%u timeout=%us",
             MAX_ACTIVE_FILES, internal->file_timeout);

    return DPI_SUCCESS;
}

void fr_process_cleanup(fr_process_ctx_t *ctx)
{
    struct fr_internal_ctx *internal;
    uint32_t i;

    if (ctx == NULL || ctx->files_table == NULL) {
        return;
    }

    internal = (struct fr_internal_ctx *)ctx->files_table;

    /* Cleanup all active files */
    for (i = 0; i < MAX_ACTIVE_FILES; i++) {
        if (internal->files[i].in_use) {
            free_file_entry(internal, &internal->files[i]);
        }
    }

    /* Destroy hash tables */
    if (internal->file_hash != NULL) {
        dpi_hash_destroy(internal->file_hash);
    }
    if (internal->flow_hash != NULL) {
        dpi_hash_destroy(internal->flow_hash);
    }

    /* Update statistics in context */
    ctx->files_processed = internal->files_completed;
    ctx->bytes_written = internal->bytes_written;

    /* Log final statistics */
    LOG_INFO("File restore stats: started=%lu completed=%lu failed=%lu bytes=%lu",
             internal->files_started, internal->files_completed,
             internal->files_failed, internal->bytes_written);

    fr_output_cleanup();

    FR_FREE(internal);
    ctx->files_table = NULL;

    LOG_DEBUG("%s", "File restore process cleaned up");
}

int fr_process_step(fr_process_ctx_t *ctx, uint32_t timeout_ms)
{
    struct fr_internal_ctx *internal;
    /* FILE_DATA messages carry up to ~32KB of payload: receiving into a
     * stack-allocated struct ipc_msg would overflow it. The wire layout
     * is the packed message itself, so receive into a flat buffer and
     * cast per message type. */
    static uint8_t recv_buf[DPI_IPC_MAX_MSG_SIZE];
    struct ipc_msg_header *hdr = (struct ipc_msg_header *)recv_buf;
    int ret;
    time_t now;

    if (ctx == NULL || ctx->files_table == NULL) {
        return -DPI_EINVAL;
    }

    internal = (struct fr_internal_ctx *)ctx->files_table;

    /* Check for messages from primary: poll all worker rings */
    ret = ipc_multi_ring_recv_any(internal->ipc, hdr, timeout_ms);

    if (ret == DPI_SUCCESS) {
        /* Process message based on type */
        switch (hdr->type) {
        case IPC_MSG_FILE_START:
            handle_file_start(internal, (struct ipc_msg_file_start *)recv_buf);
            break;

        case IPC_MSG_FILE_DATA:
            handle_file_data(internal, (struct ipc_msg_file_data *)recv_buf);
            break;

        case IPC_MSG_FILE_END:
            handle_file_end(internal, (struct ipc_msg_file_end *)recv_buf);
            break;

        case IPC_MSG_FLOW_EXPIRE:
            handle_flow_expire(internal, (struct ipc_msg_flow_expire *)recv_buf);
            break;

        case IPC_MSG_ERROR:
            handle_error(internal, (struct ipc_msg_error *)recv_buf);
            break;

        default:
            LOG_WARN("Unknown message type: %u", hdr->type);
            break;
        }
    }

    /* Periodic timeout check */
    now = time(NULL);
    if (now - internal->last_timeout_check >= 10) {
        check_timeouts(internal);
        internal->last_timeout_check = now;
    }

    /* Periodic statistics */
    if (now - internal->last_stats >= DPI_STATS_INTERVAL) {
        LOG_INFO("File restore stats: active=%u completed=%lu bytes=%lu",
                 internal->file_count, internal->files_completed,
                 internal->bytes_written);
        fr_output_flush();
        internal->last_stats = now;
    }

    /* Update context statistics */
    ctx->files_processed = internal->files_completed;
    ctx->bytes_written = internal->bytes_written;

    return ret;
}

void fr_process_get_stats(fr_process_ctx_t *ctx,
                           uint32_t *active_files,
                           uint64_t *files_completed,
                           uint64_t *files_failed,
                           uint64_t *bytes_written)
{
    struct fr_internal_ctx *internal;

    if (ctx == NULL || ctx->files_table == NULL) {
        if (active_files) *active_files = 0;
        if (files_completed) *files_completed = 0;
        if (files_failed) *files_failed = 0;
        if (bytes_written) *bytes_written = 0;
        return;
    }

    internal = (struct fr_internal_ctx *)ctx->files_table;

    if (active_files) *active_files = internal->file_count;
    if (files_completed) *files_completed = internal->files_completed;
    if (files_failed) *files_failed = internal->files_failed;
    if (bytes_written) *bytes_written = internal->bytes_written;
}
