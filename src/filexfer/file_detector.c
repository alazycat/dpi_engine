/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * file_detector.c - File Transfer Detection Implementation
 *
 * Protocol-agnostic file transfer detection. Delegates protocol-specific
 * parsing to registered file_protocol_handler instances.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "file_detector.h"
#include "http_file_handler.h"
#include "ftp_file_handler.h"
#include "file_protocol_handler.h"
#include "file_magic.h"
#include "common/log.h"
#include "common/utils.h"
#include "common/hash.h"
#include "ipc/ipc_msg.h"
#include "dpi/dpi_flow.h"
#include "dpi/dpi_flow_shard.h"

/* ============================================================================
 * Internal Definitions
 * ============================================================================ */

/* Forward declaration for global detector instance */
static file_detector_ctx_t *g_default_detector = NULL;

/** Default chunk size for IPC data messages */
#define DEFAULT_CHUNK_SIZE      (32 * 1024)  /* 32KB chunks */

/** Maximum active file transfers tracked */
#define MAX_ACTIVE_TRANSFERS    DPI_FILE_MAX_CONCURRENT

/** Magic buffer size for file type detection */
#define MAGIC_BUFFER_SIZE       256

/** Minimum file size to detect (bytes) */
#define MIN_FILE_SIZE           1024

/** Maximum registered protocol handlers */
#define MAX_PROTOCOL_HANDLERS   16

/**
 * @brief Active file transfer tracking
 */
struct active_transfer {
    uint64_t file_id;
    uint64_t flow_id;
    struct flow_key key;        /**< Flow 5-tuple for IPC messages */
    struct file_transfer_info info;
    uint8_t in_use;
    uint8_t magic_checked;              /**< Magic number already checked */
    uint8_t magic_buffer[MAGIC_BUFFER_SIZE]; /**< Buffer for magic detection */
    uint32_t magic_buffer_len;          /**< Bytes in magic buffer */
    const file_type_info_t *detected_type; /**< Detected file type */

    /* Protocol handler state (opaque) */
    void *protocol_state;               /**< Handler-specific state */
    const file_protocol_handler_t *handler; /**< Associated handler */
    bool is_chunked;                    /**< Cached from response info */
    bool is_upload;                     /**< multipart upload (pipeline mode) */
};

/**
 * @brief Protocol handler registry entry
 */
struct handler_entry {
    const file_protocol_handler_t *handler;
    uint8_t registered;
};

/**
 * @brief File detector internal context
 */
struct file_detector_ctx {
    struct active_transfer transfers[MAX_ACTIVE_TRANSFERS];
    uint32_t transfer_count;

    dpi_hash_t *file_hash;      /**< file_id -> transfer index */
    dpi_hash_t *flow_hash;      /**< flow_id -> transfer index */

    /* Protocol handler registry */
    struct handler_entry handlers[MAX_PROTOCOL_HANDLERS];
    uint32_t handler_count;

    ipc_multi_ctx_t *ipc;       /**< Multi-ring IPC context */

    /* Configuration */
    uint32_t chunk_size;
    uint32_t timeout;
    uint32_t min_file_size;     /**< Minimum file size to detect */
    bool enabled;
    bool use_magic_detection;   /**< Enable magic number detection */
    bool verify_content_type;   /**< Verify Content-Type matches magic */

    /* File type filter (optional) */
    file_category_t filter_category; /**< Filter by category */
    bool filter_enabled;

    /* Statistics */
    uint64_t files_started;
    uint64_t files_completed;
    uint64_t files_failed;
    uint64_t bytes_transferred;
    uint64_t magic_matches;     /**< Files confirmed by magic */
    uint64_t magic_mismatches;  /**< Content-Type mismatches */

    /* Next file ID */
    uint64_t next_file_id;

    /* Callback state (for protocol handler callbacks) */
    struct active_transfer *callback_transfer;  /**< Current transfer for callback */
    uint32_t callback_worker_id;                /**< Worker ring for callbacks */
};

/* ============================================================================
 * Handler Registry Implementation
 * ============================================================================ */

int file_detector_register_handler(const file_protocol_handler_t *handler)
{
    uint32_t i;

    if (handler == NULL) {
        return -DPI_EINVAL;
    }

    /* Check if already registered */
    for (i = 0; i < MAX_PROTOCOL_HANDLERS; i++) {
        if (g_default_detector != NULL &&
            g_default_detector->handlers[i].registered &&
            g_default_detector->handlers[i].handler->protocol_id == handler->protocol_id) {
            return -DPI_EEXIST;
        }
    }

    /* Find free slot */
    for (i = 0; i < MAX_PROTOCOL_HANDLERS; i++) {
        if (g_default_detector == NULL || !g_default_detector->handlers[i].registered) {
            g_default_detector->handlers[i].handler = handler;
            g_default_detector->handlers[i].registered = 1;
            g_default_detector->handler_count++;
            LOG_INFO("Registered file handler: %s (protocol=%u)",
                     handler->name, handler->protocol_id);
            return DPI_SUCCESS;
        }
    }

    return -DPI_ENOSPC;
}

int file_detector_unregister_handler(uint16_t protocol_id)
{
    uint32_t i;

    if (g_default_detector == NULL) {
        return -DPI_ENOENT;
    }

    for (i = 0; i < MAX_PROTOCOL_HANDLERS; i++) {
        if (g_default_detector->handlers[i].registered &&
            g_default_detector->handlers[i].handler->protocol_id == protocol_id) {
            g_default_detector->handlers[i].handler = NULL;
            g_default_detector->handlers[i].registered = 0;
            g_default_detector->handler_count--;
            LOG_INFO("Unregistered file handler for protocol %u", protocol_id);
            return DPI_SUCCESS;
        }
    }

    return -DPI_ENOENT;
}

const file_protocol_handler_t *file_detector_find_handler(uint16_t protocol_id)
{
    uint32_t i;

    if (g_default_detector == NULL) {
        return NULL;
    }

    for (i = 0; i < MAX_PROTOCOL_HANDLERS; i++) {
        if (g_default_detector->handlers[i].registered &&
            g_default_detector->handlers[i].handler->protocol_id == protocol_id) {
            return g_default_detector->handlers[i].handler;
        }
    }

    return NULL;
}

bool file_detector_has_handler(uint16_t protocol_id)
{
    return file_detector_find_handler(protocol_id) != NULL;
}

/* ============================================================================
 * File Download Detection
 * ============================================================================ */

/**
 * @brief Check if HTTP response indicates file download
 */
static bool is_file_download(const char *content_type, uint64_t content_length,
                              const uint8_t *body_data, uint32_t body_len,
                              file_detector_ctx_t *ctx)
{
    /* Check for common file content types */
    static const char *file_types[] = {
        "application/octet-stream",
        "application/pdf",
        "application/zip",
        "application/x-rar",
        "application/x-7z",
        "application/x-tar",
        "application/x-gzip",
        "application/vnd.ms-",
        "application/vnd.openxmlformats",
        "image/",
        "video/",
        "audio/",
        NULL
    };

    int i;
    const file_type_info_t *magic_type;

    /* Check content type first */
    if (content_type != NULL && content_type[0] != '\0') {
        for (i = 0; file_types[i] != NULL; i++) {
            if (strncasecmp(content_type, file_types[i], strlen(file_types[i])) == 0) {
                return true;
            }
        }
    }

    /* If magic detection enabled and we have body data, check magic */
    if (ctx->use_magic_detection && body_data != NULL && body_len >= file_magic_min_bytes()) {
        magic_type = file_magic_identify(body_data, body_len);
        if (magic_type != NULL) {
            /* Filter by category if enabled */
            if (ctx->filter_enabled) {
                return magic_type->category == ctx->filter_category;
            }
            /* Accept any identified file type */
            return magic_type->category != FILE_CAT_TEXT;  /* Exclude plain text */
        }
    }

    /* Use content length as heuristic if no content type */
    if (content_type == NULL || content_type[0] == '\0') {
        return content_length > ctx->min_file_size;
    }

    return false;
}

/* ============================================================================
 * Transfer Management
 * ============================================================================ */

/**
 * @brief Find free slot in transfers array
 */
static int find_free_slot(struct file_detector_ctx *ctx)
{
    uint32_t i;
    for (i = 0; i < MAX_ACTIVE_TRANSFERS; i++) {
        if (!ctx->transfers[i].in_use) {
            return (int)i;
        }
    }
    return -1;
}

/**
 * @brief Find transfer by flow_id
 */
static struct active_transfer *find_transfer_by_flow(struct file_detector_ctx *ctx,
                                                      uint64_t flow_id)
{
    void *value;
    if (dpi_hash_lookup(ctx->flow_hash, &flow_id, &value) == DPI_SUCCESS) {
        uint32_t idx = (uint32_t)(uintptr_t)value;
        if (idx < MAX_ACTIVE_TRANSFERS && ctx->transfers[idx].in_use) {
            return &ctx->transfers[idx];
        }
    }
    return NULL;
}

/**
 * @brief Allocate new transfer entry
 */
static struct active_transfer *alloc_transfer(struct file_detector_ctx *ctx,
                                               uint64_t flow_id,
                                               const struct flow_key *key,
                                               const file_protocol_handler_t *handler)
{
    int slot;
    struct active_transfer *entry;

    slot = find_free_slot(ctx);
    if (slot < 0) {
        LOG_WARN("%s", "No free transfer slots");
        return NULL;
    }

    entry = &ctx->transfers[slot];
    memset(entry, 0, sizeof(*entry));

    entry->file_id = ctx->next_file_id++;
    entry->flow_id = flow_id;
    if (key != NULL) {
        entry->key = *key;
    }
    entry->in_use = 1;
    entry->handler = handler;

    /* Create protocol state */
    if (handler != NULL && handler->create_state != NULL) {
        entry->protocol_state = handler->create_state();
        if (entry->protocol_state == NULL) {
            LOG_ERROR("%s", "Failed to create protocol state");
            entry->in_use = 0;
            return NULL;
        }
    }

    /* Add to hash tables */
    dpi_hash_add(ctx->file_hash, &entry->file_id, (void *)(uintptr_t)slot);
    dpi_hash_add(ctx->flow_hash, &flow_id, (void *)(uintptr_t)slot);

    ctx->transfer_count++;

    return entry;
}

/**
 * @brief Free transfer entry
 */
static void free_transfer(struct file_detector_ctx *ctx,
                           struct active_transfer *entry)
{
    if (entry == NULL || !entry->in_use) {
        return;
    }

    /* Destroy protocol state */
    if (entry->handler != NULL && entry->handler->destroy_state != NULL) {
        entry->handler->destroy_state(entry->protocol_state);
    }

    /* Remove from hash tables */
    dpi_hash_del(ctx->file_hash, &entry->file_id);
    dpi_hash_del(ctx->flow_hash, &entry->flow_id);

    entry->in_use = 0;
    entry->handler = NULL;
    entry->protocol_state = NULL;
    ctx->transfer_count--;
}

/* ============================================================================
 * IPC Message Sending
 * ============================================================================ */

/**
 * @brief Send file start message
 * @param worker_id Ring of the calling worker (per-worker SPSC rings)
 */
static int send_file_start(struct file_detector_ctx *ctx,
                            uint32_t worker_id,
                            struct active_transfer *transfer)
{
    struct ipc_msg_file_start msg;
    ipc_ctx_t *local_ring;

    /* Skip if no IPC context (unit testing mode) */
    if (ctx->ipc == NULL) {
        LOG_DEBUG("%s", "Skipping file start message (no IPC)");
        return DPI_SUCCESS;
    }

    local_ring = ipc_multi_ring_get(ctx->ipc, worker_id);
    if (local_ring == NULL) {
        LOG_ERROR("Invalid worker ring: %u", worker_id);
        return -DPI_EINVAL;
    }

    ipc_msg_file_start_init(&msg,
                             ipc_next_msg_id(ctx->ipc),
                             transfer->flow_id,
                             &transfer->key,
                             transfer->info.filename,
                             transfer->info.content_type,
                             transfer->file_id);

    msg.expected_size = transfer->info.expected_size;
    msg.direction = transfer->info.direction;

    LOG_INFO("File start: file_id=%lu flow_id=%lu name=%s size=%lu",
             transfer->file_id, transfer->flow_id,
             transfer->info.filename, transfer->info.expected_size);

    return ipc_ring_send(local_ring, &msg.hdr, 1000);
}

/**
 * @brief Send file data message
 */
static int send_file_data(struct file_detector_ctx *ctx,
                           uint32_t worker_id,
                           struct active_transfer *transfer,
                           const uint8_t *data, uint32_t len)
{
    /* Note: For large chunks, we need to allocate a larger message.
     * For simplicity, we send data in fixed-size chunks. */
    struct ipc_msg_file_data *msg;
    size_t msg_size;
    ipc_ctx_t *local_ring;
    int ret;

    /* Skip if no IPC context (unit testing mode) */
    if (ctx->ipc == NULL) {
        return DPI_SUCCESS;
    }

    local_ring = ipc_multi_ring_get(ctx->ipc, worker_id);
    if (local_ring == NULL) {
        LOG_ERROR("Invalid worker ring: %u", worker_id);
        return -DPI_EINVAL;
    }

    msg_size = sizeof(struct ipc_msg_file_data) + len;
    msg = calloc(1, msg_size);
    if (msg == NULL) {
        LOG_ERROR("%s", "Failed to allocate file data message");
        return -DPI_ENOMEM;
    }

    ipc_msg_file_data_init(msg,
                            ipc_next_msg_id(ctx->ipc),
                            transfer->flow_id,
                            transfer->file_id,
                            transfer->info.seq_num++,
                            data, len);

    ret = ipc_ring_send(local_ring, &msg->hdr, 1000);

    free(msg);

    return ret;
}

/**
 * @brief Send file end message
 */
static int send_file_end(struct file_detector_ctx *ctx,
                          uint32_t worker_id,
                          struct active_transfer *transfer,
                          uint8_t success)
{
    struct ipc_msg_file_end msg;
    ipc_ctx_t *local_ring;

    /* Skip if no IPC context (unit testing mode) */
    if (ctx->ipc == NULL) {
        LOG_DEBUG("%s", "Skipping file end message (no IPC)");
        return DPI_SUCCESS;
    }

    local_ring = ipc_multi_ring_get(ctx->ipc, worker_id);
    if (local_ring == NULL) {
        LOG_ERROR("Invalid worker ring: %u", worker_id);
        return -DPI_EINVAL;
    }

    ipc_msg_file_end_init(&msg,
                           ipc_next_msg_id(ctx->ipc),
                           transfer->flow_id,
                           transfer->file_id,
                           success);

    LOG_INFO("File end: file_id=%lu success=%u bytes=%lu",
             transfer->file_id, success, transfer->info.bytes_received);

    return ipc_ring_send(local_ring, &msg.hdr, 1000);
}

/* ============================================================================
 * Public Functions
 * ============================================================================ */

int file_detector_init(const file_detector_config_t *config,
                        ipc_multi_ctx_t *ipc_ctx,
                        file_detector_ctx_t **ctx)
{
    struct file_detector_ctx *internal;
    hash_config_t hash_config;
    int ret;

    if (ctx == NULL) {
        return -DPI_EINVAL;
    }

    *ctx = NULL;

    /* Initialize magic detection */
    ret = file_magic_init();
    if (ret != DPI_SUCCESS) {
        LOG_WARN("%s", "Magic detection init failed, continuing without");
    }

    /* Allocate context */
    internal = calloc(1, sizeof(struct file_detector_ctx));
    if (internal == NULL) {
        LOG_ERROR("%s", "Failed to allocate file detector context");
        return -DPI_ENOMEM;
    }

    /* Initialize hash tables */
    memset(&hash_config, 0, sizeof(hash_config));
    hash_config.entries = MAX_ACTIVE_TRANSFERS;
    hash_config.key_len = sizeof(uint64_t);

    internal->file_hash = dpi_hash_create(&hash_config);
    if (internal->file_hash == NULL) {
        LOG_ERROR("%s", "Failed to create file hash");
        free(internal);
        return -DPI_ENOMEM;
    }

    internal->flow_hash = dpi_hash_create(&hash_config);
    if (internal->flow_hash == NULL) {
        LOG_ERROR("%s", "Failed to create flow hash");
        dpi_hash_destroy(internal->file_hash);
        free(internal);
        return -DPI_ENOMEM;
    }

    /* Set configuration */
    if (config != NULL) {
        internal->chunk_size = config->chunk_size > 0 ? config->chunk_size : DEFAULT_CHUNK_SIZE;
        internal->timeout = config->timeout > 0 ? config->timeout : DPI_FILE_TRANSFER_TIMEOUT;
        internal->enabled = config->enabled;
    } else {
        internal->chunk_size = DEFAULT_CHUNK_SIZE;
        internal->timeout = DPI_FILE_TRANSFER_TIMEOUT;
        internal->enabled = true;
    }

    internal->ipc = ipc_ctx;
    internal->next_file_id = 1;
    internal->min_file_size = MIN_FILE_SIZE;
    internal->use_magic_detection = true;
    internal->verify_content_type = true;
    internal->filter_enabled = false;

    /* Set as default for handler registry */
    g_default_detector = internal;

    /* Register the built-in protocol handlers. Nothing else does this, and
     * an empty registry makes file_detector_check() return immediately, so
     * without these two calls no transfer is ever detected. */
    ret = file_detector_register_handler(http_file_handler_get());
    if (ret != DPI_SUCCESS && ret != -DPI_EEXIST) {
        LOG_WARN("Cannot register HTTP file handler: %s", dpi_strerror(ret));
    }
    /* FTP needs both halves: the control channel publishes the data
     * connection correlation consumed by the data-channel handler */
    ret = file_detector_register_handler(ftp_control_file_handler_get());
    if (ret != DPI_SUCCESS && ret != -DPI_EEXIST) {
        LOG_WARN("Cannot register FTP control handler: %s", dpi_strerror(ret));
    }
    ret = file_detector_register_handler(ftp_data_file_handler_get());
    if (ret != DPI_SUCCESS && ret != -DPI_EEXIST) {
        LOG_WARN("Cannot register FTP data handler: %s", dpi_strerror(ret));
    }

    *ctx = internal;

    LOG_INFO("File detector initialized: chunk_size=%u timeout=%us magic=%s",
             internal->chunk_size, internal->timeout,
             internal->use_magic_detection ? "enabled" : "disabled");

    return DPI_SUCCESS;
}

void file_detector_cleanup(file_detector_ctx_t *ctx)
{
    uint32_t i;

    if (ctx == NULL) {
        return;
    }

    /* Clear default detector reference */
    if (g_default_detector == ctx) {
        g_default_detector = NULL;
    }

    /* Cleanup any active transfers */
    for (i = 0; i < MAX_ACTIVE_TRANSFERS; i++) {
        if (ctx->transfers[i].in_use) {
            /* Send failure notification. Workers are already stopped at
             * cleanup time, so sending on ring 0 is safe. */
            if (ctx->ipc != NULL) {
                send_file_end(ctx, 0, &ctx->transfers[i], 0);
            }
            free_transfer(ctx, &ctx->transfers[i]);
        }
    }

    if (ctx->file_hash != NULL) {
        dpi_hash_destroy(ctx->file_hash);
    }
    if (ctx->flow_hash != NULL) {
        dpi_hash_destroy(ctx->flow_hash);
    }

    LOG_INFO("File detector stats: started=%lu completed=%lu failed=%lu bytes=%lu magic_match=%lu mismatch=%lu",
             ctx->files_started, ctx->files_completed,
             ctx->files_failed, ctx->bytes_transferred,
             ctx->magic_matches, ctx->magic_mismatches);

    free(ctx);

    /* Cleanup magic detection */
    file_magic_cleanup();
}

/**
 * @brief Callback for processing file data
 */
static int process_file_data_callback(const uint8_t *data, uint32_t len, void *user)
{
    struct file_detector_ctx *ctx = (struct file_detector_ctx *)user;
    struct active_transfer *transfer;

    if (ctx == NULL) {
        return -DPI_EINVAL;
    }

    /* Find current active transfer - we need to pass this differently */
    /* For now, we'll use a thread-local or context approach */
    transfer = ctx->callback_transfer;
    if (transfer == NULL) {
        return -DPI_EINVAL;
    }

    return send_file_data(ctx, ctx->callback_worker_id, transfer, data, len);
}

/**
 * @brief Process file data with magic detection
 */
static int process_file_data(struct file_detector_ctx *ctx,
                              uint32_t worker_id,
                              struct active_transfer *transfer,
                              const uint8_t *data, uint32_t len)
{
    const file_type_info_t *magic_type;
    int ret;

    /* Buffer initial data for magic detection */
    if (!transfer->magic_checked && transfer->magic_buffer_len < MAGIC_BUFFER_SIZE) {
        uint32_t to_copy = MAGIC_BUFFER_SIZE - transfer->magic_buffer_len;
        if (to_copy > len) {
            to_copy = len;
        }
        memcpy(transfer->magic_buffer + transfer->magic_buffer_len, data, to_copy);
        transfer->magic_buffer_len += to_copy;

        /* Check magic once we have enough data */
        if (transfer->magic_buffer_len >= file_magic_min_bytes()) {
            magic_type = file_magic_identify(transfer->magic_buffer,
                                              transfer->magic_buffer_len);
            if (magic_type != NULL) {
                transfer->detected_type = magic_type;
                ctx->magic_matches++;

                LOG_DEBUG("Magic detected: %s (ext: %s, mime: %s)",
                          magic_type->name, magic_type->extension,
                          magic_type->mime_type ? magic_type->mime_type : "N/A");

                /* Verify Content-Type matches magic detection */
                if (ctx->verify_content_type && transfer->info.content_type[0]) {
                    const file_type_info_t *ct_type;
                    ct_type = file_magic_by_mime_type(transfer->info.content_type);
                    if (ct_type != NULL && ct_type->type_id != magic_type->type_id) {
                        LOG_WARN("Content-Type mismatch: header=%s, magic=%s",
                                 transfer->info.content_type, magic_type->name);
                        ctx->magic_mismatches++;
                    }
                }
            }
            transfer->magic_checked = 1;

            /* Send buffered data */
            if (transfer->magic_buffer_len > 0) {
                ret = send_file_data(ctx, worker_id, transfer,
                                      transfer->magic_buffer,
                                      transfer->magic_buffer_len);
                if (ret != DPI_SUCCESS) {
                    return ret;
                }
            }
        }
        return DPI_SUCCESS;
    }

    /* Send data to file restore process */
    return send_file_data(ctx, worker_id, transfer, data, len);
}

/**
 * @brief Close the current multipart file and open the next one
 *
 * The handler's protocol state carries over to the new transfer (it
 * holds the upload pipeline phase and any backlog from the packet
 * that contained the file boundary), so set_mode is intentionally
 * skipped — its state memset would destroy that context.
 *
 * @param transfer_pp Current transfer; updated to the new one
 * @return DPI_SUCCESS or negative error
 */
static int detector_switch_upload_file(struct file_detector_ctx *ctx,
                                       uint16_t worker_id,
                                       struct active_transfer **transfer_pp)
{
    struct active_transfer *old = *transfer_pp;
    struct active_transfer *fresh;
    const file_protocol_handler_t *handler = old->handler;
    file_transfer_response_info_t info;
    void *state = old->protocol_state;
    uint64_t flow_id = old->flow_id;
    struct flow_key key = old->key;
    int ret;

    if (handler->next_file_info == NULL) {
        return -DPI_ENOTSUP;
    }
    ret = handler->next_file_info(state, &info);
    if (ret != DPI_SUCCESS) {
        return ret;
    }

    /* Close the finished file */
    send_file_end(ctx, worker_id, old, 1);
    ctx->files_completed++;
    ctx->bytes_transferred += old->info.bytes_received;
    ctx->callback_transfer = NULL;

    /* Handler state moves to the next transfer */
    old->protocol_state = NULL;
    free_transfer(ctx, old);

    fresh = alloc_transfer(ctx, flow_id, &key, handler);
    if (fresh == NULL) {
        handler->destroy_state(state);
        ctx->files_failed++;
        return -DPI_ENOMEM;
    }
    /* Replace the freshly created state with the carried-over one */
    if (handler->destroy_state != NULL) {
        handler->destroy_state(fresh->protocol_state);
    }
    fresh->protocol_state = state;

    fresh->info.file_id = fresh->file_id;
    fresh->info.flow_id = flow_id;
    fresh->info.expected_size = info.expected_size;
    fresh->info.direction = FILE_DIR_UPLOAD;
    fresh->info.state = FILE_STATE_STARTED;
    fresh->info.start_time = time(NULL);
    fresh->is_chunked = false;
    fresh->is_upload = true;
    dpi_strlcpy(fresh->info.filename, info.filename,
                sizeof(fresh->info.filename));

    ret = send_file_start(ctx, worker_id, fresh);
    if (ret != DPI_SUCCESS) {
        LOG_ERROR("Failed to send file start: %s", dpi_strerror(ret));
        free_transfer(ctx, fresh);
        ctx->files_failed++;
        return ret;
    }
    ctx->files_started++;
    fresh->info.state = FILE_STATE_DATA;
    LOG_INFO("Multipart file switch: %s", fresh->info.filename);

    *transfer_pp = fresh;
    return DPI_SUCCESS;
}

/**
 * @brief Drive the upload pipeline and react to COMPLETE/FILE_SWITCH
 *
 * @param data NULL triggers a backlog-only flush inside the handler
 * @return DPI_SUCCESS or negative error
 */
static int detector_run_upload_pipeline(struct file_detector_ctx *ctx,
                                        uint16_t worker_id,
                                        const file_protocol_handler_t *handler,
                                        struct active_transfer **transfer_pp,
                                        const uint8_t *data, uint32_t len)
{
    file_process_result_t pr;

    ctx->callback_transfer = *transfer_pp;
    ctx->callback_worker_id = worker_id;
    pr = handler->process_data((*transfer_pp)->protocol_state, data, len,
                               process_file_data_callback, ctx);
    ctx->callback_transfer = NULL;

    if (pr == FILE_PROCESS_ERROR) {
        LOG_ERROR("%s", "Failed to process pipeline data");
        return DPI_SUCCESS;
    }
    while (pr == FILE_PROCESS_FILE_SWITCH) {
        int ret = detector_switch_upload_file(ctx, worker_id, transfer_pp);
        if (ret != DPI_SUCCESS) {
            LOG_ERROR("Failed to switch multipart file: %s",
                      dpi_strerror(ret));
            return ret;
        }
        ctx->callback_transfer = *transfer_pp;
        ctx->callback_worker_id = worker_id;
        /* NULL data: flush the handler's switch backlog */
        pr = handler->process_data((*transfer_pp)->protocol_state, NULL, 0,
                                   process_file_data_callback, ctx);
        ctx->callback_transfer = NULL;
        if (pr == FILE_PROCESS_ERROR) {
            LOG_ERROR("%s", "Failed to flush pipeline backlog");
            return DPI_SUCCESS;
        }
    }
    if (pr == FILE_PROCESS_COMPLETE) {
        send_file_end(ctx, worker_id, *transfer_pp, 1);
        ctx->files_completed++;
        ctx->bytes_transferred += (*transfer_pp)->info.bytes_received;
        free_transfer(ctx, *transfer_pp);
        *transfer_pp = NULL;
    }
    return DPI_SUCCESS;
}

int file_detector_check(file_detector_ctx_t *ctx,
                         uint32_t worker_id,
                         struct dpi_flow_entry *flow,
                         const uint8_t *payload,
                         uint32_t payload_len)
{
    struct active_transfer *transfer;
    const file_protocol_handler_t *handler;
    file_transfer_response_info_t resp_info;
    const uint8_t *body_data;
    uint32_t body_len;
    bool is_upload;
    int ret;

    if (ctx == NULL || flow == NULL ||
        payload == NULL || payload_len == 0) {
        return -DPI_EINVAL;
    }

    /* If detector is disabled, return success without processing */
    if (!ctx->enabled) {
        return DPI_SUCCESS;
    }

    /* Find handler for this protocol */
    handler = file_detector_find_handler(flow->protocol_id);
    if (handler == NULL) {
        /* No handler registered for this protocol */
        return DPI_SUCCESS;
    }

    /* Cross-flow observation (e.g. FTP control channel publishes the
     * data-channel correlation consumed by the FTP-DATA handler) */
    if (handler->observe_packet != NULL) {
        handler->observe_packet(flow, payload, payload_len);
    }

    /* Check if this is a file transfer response start (or an upload
     * request start) */
    if (handler->is_file_response_start != NULL &&
        handler->is_file_response_start(flow, payload, payload_len)) {

        /* Parse response to extract file info */
        ret = handler->parse_file_response(flow, payload, payload_len,
                                           &resp_info);
        if (ret == DPI_SUCCESS) {
            body_data = payload + resp_info.body_offset;
            body_len = payload_len - resp_info.body_offset;
            is_upload = (resp_info.direction == FILE_DIR_UPLOAD);

            /* Uploads are already file-shaped (multipart file part
             * found by the handler); downloads need the heuristic */
            if (is_upload || is_file_download(resp_info.content_type,
                                              resp_info.expected_size,
                                              body_data, body_len, ctx)) {

                /* Check if we already have a transfer for this flow */
                transfer = find_transfer_by_flow(ctx, flow->flow_id);

                if (transfer == NULL) {
                    /* Start new file transfer */
                    transfer = alloc_transfer(ctx, flow->flow_id,
                                               &flow->key, handler);
                    if (transfer == NULL) {
                        return -DPI_ENOMEM;
                    }

                    /* Fill transfer info */
                    transfer->info.file_id = transfer->file_id;
                    transfer->info.flow_id = flow->flow_id;
                    transfer->info.expected_size = resp_info.expected_size;
                    transfer->info.direction = resp_info.direction;
                    transfer->info.state = FILE_STATE_STARTED;
                    transfer->info.start_time = time(NULL);
                    transfer->is_chunked = resp_info.is_chunked;
                    transfer->is_upload = is_upload;

                    /* Configure the handler pipeline mode */
                    if (handler->set_mode != NULL) {
                        ret = handler->set_mode(transfer->protocol_state,
                                                &resp_info);
                        if (ret != DPI_SUCCESS) {
                            LOG_ERROR("Failed to set handler mode: %s",
                                      dpi_strerror(ret));
                            free_transfer(ctx, transfer);
                            ctx->files_failed++;
                            return ret;
                        }
                    }

                    dpi_strlcpy(transfer->info.filename, resp_info.filename,
                                sizeof(transfer->info.filename));
                    dpi_strlcpy(transfer->info.content_type, resp_info.content_type,
                                sizeof(transfer->info.content_type));

                    /* Send file start message */
                    ret = send_file_start(ctx, worker_id, transfer);
                    if (ret != DPI_SUCCESS) {
                        LOG_ERROR("Failed to send file start: %s", dpi_strerror(ret));
                        free_transfer(ctx, transfer);
                        ctx->files_failed++;
                        return ret;
                    }

                    ctx->files_started++;
                    transfer->info.state = FILE_STATE_DATA;

                    LOG_INFO("Detected file %s: %s (%s)",
                             is_upload ? "upload" : "download",
                             transfer->info.filename,
                             resp_info.is_chunked ? "chunked" : "stream");

                    /* Process initial body data */
                    if (body_len > 0) {
                        if ((resp_info.is_chunked || is_upload) &&
                            handler->process_data != NULL) {
                            ret = detector_run_upload_pipeline(ctx, worker_id,
                                                               handler, &transfer,
                                                               body_data, body_len);
                            if (ret != DPI_SUCCESS) {
                                return ret;
                            }
                            if (transfer == NULL) {
                                /* Whole transfer arrived in this packet */
                                return DPI_SUCCESS;
                            }
                        } else {
                            ret = process_file_data(ctx, worker_id, transfer,
                                                    body_data, body_len);
                            if (ret != DPI_SUCCESS) {
                                LOG_ERROR("Failed to process file data: %s",
                                          dpi_strerror(ret));
                            }
                            transfer->info.bytes_received += body_len;
                        }
                    }
                }
            }
        }
    } else {
        /* Not a response start, might be data packet */
        transfer = find_transfer_by_flow(ctx, flow->flow_id);
        if (transfer != NULL && transfer->info.state == FILE_STATE_DATA) {
            /* Process data using handler pipeline (chunked download or
             * multipart upload) */
            if ((transfer->is_chunked || transfer->is_upload) &&
                handler->process_data != NULL) {
                ret = detector_run_upload_pipeline(ctx, worker_id, handler,
                                                   &transfer, payload, payload_len);
                if (ret != DPI_SUCCESS) {
                    return ret;
                }
                if (transfer == NULL) {
                    /* Transfer complete */
                    return DPI_SUCCESS;
                }
            } else {
                /* Non-chunked: direct processing */
                ret = process_file_data(ctx, worker_id, transfer, payload, payload_len);
                if (ret != DPI_SUCCESS) {
                    LOG_ERROR("Failed to process file data: %s", dpi_strerror(ret));
                }
                transfer->info.bytes_received += payload_len;
            }

            transfer->info.last_activity = time(NULL);
        }
    }

    /* Check for existing transfer - check completion */
    transfer = find_transfer_by_flow(ctx, flow->flow_id);
    if (transfer != NULL && transfer->info.state == FILE_STATE_DATA) {
        /* Check if complete (non-chunked) */
        if (!transfer->is_chunked &&
            transfer->info.expected_size > 0 &&
            transfer->info.bytes_received >= transfer->info.expected_size) {
            /* Send file end */
            send_file_end(ctx, worker_id, transfer, 1);
            ctx->files_completed++;
            ctx->bytes_transferred += transfer->info.bytes_received;
            free_transfer(ctx, transfer);
        }
    }

    return DPI_SUCCESS;
}

int file_detector_flow_end(file_detector_ctx_t *ctx,
                            uint32_t worker_id,
                            struct dpi_flow_entry *flow)
{
    struct active_transfer *transfer;

    if (ctx == NULL || flow == NULL) {
        return -DPI_EINVAL;
    }

    transfer = find_transfer_by_flow(ctx, flow->flow_id);
    if (transfer != NULL) {
        /* File transfer interrupted */
        LOG_WARN("File transfer interrupted: file_id=%lu flow_id=%lu",
                 transfer->file_id, flow->flow_id);

        send_file_end(ctx, worker_id, transfer, 0);
        ctx->files_failed++;
        free_transfer(ctx, transfer);
    }

    return DPI_SUCCESS;
}

uint32_t file_detector_active_count(file_detector_ctx_t *ctx)
{
    return ctx != NULL ? ctx->transfer_count : 0;
}

void file_detector_get_stats(file_detector_ctx_t *ctx,
                              uint64_t *started,
                              uint64_t *completed,
                              uint64_t *failed,
                              uint64_t *bytes)
{
    if (ctx == NULL) {
        if (started) *started = 0;
        if (completed) *completed = 0;
        if (failed) *failed = 0;
        if (bytes) *bytes = 0;
        return;
    }

    if (started) *started = ctx->files_started;
    if (completed) *completed = ctx->files_completed;
    if (failed) *failed = ctx->files_failed;
    if (bytes) *bytes = ctx->bytes_transferred;
}

void file_detector_handle_complete(file_detector_ctx_t *ctx,
                                    const struct ipc_msg_file_complete *response)
{
    struct active_transfer *transfer;
    void *value;

    if (ctx == NULL || response == NULL) {
        return;
    }

    /* Find transfer by file_id */
    if (dpi_hash_lookup(ctx->file_hash, &response->file_id, &value) == DPI_SUCCESS) {
        uint32_t idx = (uint32_t)(uintptr_t)value;
        if (idx < MAX_ACTIVE_TRANSFERS && ctx->transfers[idx].in_use) {
            transfer = &ctx->transfers[idx];

            LOG_INFO("File complete: file_id=%lu path=%s size=%u success=%u",
                     response->file_id, response->filepath,
                     response->file_size, response->success);

            if (response->success) {
                ctx->files_completed++;
            } else {
                ctx->files_failed++;
            }

            free_transfer(ctx, transfer);
        }
    }
}