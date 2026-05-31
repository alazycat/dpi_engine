/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * file_detector.c - File Transfer Detection Implementation
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "file_detector.h"
#include "file_magic.h"
#include "../common/log.h"
#include "../common/utils.h"
#include "../common/hash.h"
#include "../ipc/ipc_msg.h"
#include "dpi_flow.h"

/* ============================================================================
 * Internal Definitions
 * ============================================================================ */

/** Default chunk size for IPC data messages */
#define DEFAULT_CHUNK_SIZE      (32 * 1024)  /* 32KB chunks */

/** Maximum active file transfers tracked */
#define MAX_ACTIVE_TRANSFERS    DPI_FILE_MAX_CONCURRENT

/** Magic buffer size for file type detection */
#define MAGIC_BUFFER_SIZE       256

/** Minimum file size to detect (bytes) */
#define MIN_FILE_SIZE           1024

/**
 * @brief Active file transfer tracking
 */
struct active_transfer {
    uint64_t file_id;
    uint64_t flow_id;
    struct file_transfer_info info;
    uint8_t in_use;
    uint8_t magic_checked;              /**< Magic number already checked */
    uint8_t chunked_transfer;           /**< Using chunked encoding */
    uint32_t chunk_remaining;           /**< Bytes remaining in current chunk */
    uint8_t magic_buffer[MAGIC_BUFFER_SIZE]; /**< Buffer for magic detection */
    uint32_t magic_buffer_len;          /**< Bytes in magic buffer */
    const file_type_info_t *detected_type; /**< Detected file type */
};

/**
 * @brief File detector internal context
 */
struct file_detector_ctx {
    struct active_transfer transfers[MAX_ACTIVE_TRANSFERS];
    uint32_t transfer_count;

    dpi_hash_t *file_hash;      /**< file_id -> transfer index */
    dpi_hash_t *flow_hash;      /**< flow_id -> transfer index */

    ipc_ctx_t *ipc;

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
};

/* ============================================================================
 * HTTP Parsing Helpers
 * ============================================================================ */

/**
 * @brief Find HTTP body offset
 * @param data HTTP response data
 * @param len Data length
 * @param body_offset Output: offset to body start
 * @return DPI_SUCCESS if body found, error code otherwise
 */
static int find_http_body(const uint8_t *data, uint32_t len, uint32_t *body_offset)
{
    const char *ptr = (const char *)data;
    const char *header_end;
    uint32_t offset;

    if (len < 4) {
        return -DPI_EINVAL;
    }

    /* Find end of headers (\r\n\r\n or \n\n) */
    header_end = strstr(ptr, "\r\n\r\n");
    if (header_end != NULL) {
        offset = (header_end - ptr) + 4;
    } else {
        header_end = strstr(ptr, "\n\n");
        if (header_end != NULL) {
            offset = (header_end - ptr) + 2;
        } else {
            /* No body separator found */
            return -DPI_EINVAL;
        }
    }

    if (offset >= len) {
        return -DPI_EINVAL;
    }

    *body_offset = offset;
    return DPI_SUCCESS;
}

/**
 * @brief Parse chunked encoding size line
 * @param data Data starting after body offset
 * @param len Remaining data length
 * @param chunk_size Output: chunk size (0 = last chunk)
 * @param line_len Output: length of chunk size line
 * @return DPI_SUCCESS on success
 */
static int parse_chunk_size(const uint8_t *data, uint32_t len,
                             uint32_t *chunk_size, uint32_t *line_len)
{
    const char *ptr = (const char *)data;
    const char *end;
    char size_str[16];
    size_t str_len;

    if (len < 1) {
        return -DPI_EINVAL;
    }

    /* Find end of chunk size line */
    end = memchr(ptr, '\n', len);
    if (end == NULL) {
        return -DPI_EINVAL;
    }

    /* Extract size string (before \r\n or \n) */
    str_len = end - ptr;
    if (str_len > 0 && ptr[str_len - 1] == '\r') {
        str_len--;
    }

    if (str_len >= sizeof(size_str)) {
        str_len = sizeof(size_str) - 1;
    }

    memcpy(size_str, ptr, str_len);
    size_str[str_len] = '\0';

    /* Parse hex chunk size */
    *chunk_size = (uint32_t)strtoul(size_str, NULL, 16);
    *line_len = (end - ptr) + 1;  /* Include \n */

    return DPI_SUCCESS;
}

/**
 * @brief Parse HTTP response header to extract file info
 */
static int parse_http_response(const uint8_t *data, uint32_t len,
                                char *filename, size_t filename_size,
                                char *content_type, size_t ct_size,
                                uint64_t *content_length,
                                bool *chunked,
                                uint32_t *body_offset)
{
    const char *ptr = (const char *)data;
    const char *end = ptr + len;
    const char *line_start, *line_end;
    char line[512];
    int ret;

    if (len < 16) {
        return -DPI_EINVAL;
    }

    /* Initialize outputs */
    *content_length = 0;
    *chunked = false;
    if (filename_size > 0) *filename = '\0';
    if (ct_size > 0) *content_type = '\0';

    /* Skip status line */
    line_end = memchr(ptr, '\n', len);
    if (line_end == NULL) {
        return -DPI_EINVAL;
    }

    ptr = line_end + 1;

    /* Parse headers */
    while (ptr < end) {
        line_start = ptr;
        line_end = memchr(ptr, '\n', end - ptr);
        if (line_end == NULL) {
            break;
        }

        /* Extract line (skip \r\n) */
        size_t line_len = line_end - line_start;
        if (line_len > 0 && line_start[line_len - 1] == '\r') {
            line_len--;
        }

        if (line_len == 0) {
            /* End of headers */
            break;
        }

        /* Copy line and null-terminate */
        if (line_len >= sizeof(line)) {
            line_len = sizeof(line) - 1;
        }
        memcpy(line, line_start, line_len);
        line[line_len] = '\0';

        /* Parse Content-Length */
        if (strncasecmp(line, "Content-Length:", 15) == 0) {
            *content_length = strtoull(line + 15, NULL, 10);
        }
        /* Parse Content-Type */
        else if (strncasecmp(line, "Content-Type:", 13) == 0 && ct_size > 0) {
            char *start = line + 13;
            while (*start == ' ') start++;
            dpi_strlcpy(content_type, start, ct_size);
            /* Remove trailing parameters */
            char *semi = strchr(content_type, ';');
            if (semi) *semi = '\0';
        }
        /* Parse Content-Disposition for filename */
        else if (strncasecmp(line, "Content-Disposition:", 20) == 0 && filename_size > 0) {
            const char *fn = strstr(line, "filename=");
            if (fn != NULL) {
                fn += 9;  /* Skip "filename=" */
                if (*fn == '"') {
                    fn++;
                    char *end_quote = strchr((char *)fn, '"');
                    if (end_quote) {
                        size_t fn_len = end_quote - fn;
                        dpi_strlcpy(filename, fn, fn_len + 1 < filename_size ? fn_len + 1 : filename_size);
                    }
                } else {
                    /* No quotes, take until space or end */
                    char *end_fn = strchr((char *)fn, ' ');
                    if (end_fn == NULL) {
                        end_fn = strchr((char *)fn, ';');
                    }
                    if (end_fn) {
                        dpi_strlcpy(filename, fn, (end_fn - fn) + 1 < (int)filename_size ? (end_fn - fn) + 1 : filename_size);
                    } else {
                        dpi_strlcpy(filename, fn, filename_size);
                    }
                }
            }
        }
        /* Check for Transfer-Encoding: chunked */
        else if (strncasecmp(line, "Transfer-Encoding:", 18) == 0) {
            if (strcasestr(line + 18, "chunked") != NULL) {
                *chunked = true;
            }
        }

        ptr = line_end + 1;
    }

    /* Find body offset */
    ret = find_http_body(data, len, body_offset);
    if (ret != DPI_SUCCESS) {
        return ret;
    }

    return DPI_SUCCESS;
}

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
                                               uint64_t flow_id)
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
    entry->in_use = 1;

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

    /* Remove from hash tables */
    dpi_hash_del(ctx->file_hash, &entry->file_id);
    dpi_hash_del(ctx->flow_hash, &entry->flow_id);

    entry->in_use = 0;
    ctx->transfer_count--;
}

/* ============================================================================
 * IPC Message Sending
 * ============================================================================ */

/**
 * @brief Send file start message
 */
static int send_file_start(struct file_detector_ctx *ctx,
                            struct active_transfer *transfer)
{
    struct ipc_msg_file_start msg;
    struct flow_key key = {0};  /* TODO: Get from flow */

    /* Skip if no IPC context (unit testing mode) */
    if (ctx->ipc == NULL) {
        LOG_DEBUG("%s", "Skipping file start message (no IPC)");
        return DPI_SUCCESS;
    }

    ipc_msg_file_start_init(&msg,
                             ipc_ring_next_msg_id(ctx->ipc),
                             transfer->flow_id,
                             &key,
                             transfer->info.filename,
                             transfer->info.content_type,
                             transfer->file_id);

    msg.expected_size = transfer->info.expected_size;
    msg.direction = transfer->info.direction;

    LOG_INFO("File start: file_id=%lu flow_id=%lu name=%s size=%lu",
             transfer->file_id, transfer->flow_id,
             transfer->info.filename, transfer->info.expected_size);

    return ipc_ring_send(ctx->ipc, &msg.hdr, 1000);
}

/**
 * @brief Send file data message
 */
static int send_file_data(struct file_detector_ctx *ctx,
                           struct active_transfer *transfer,
                           const uint8_t *data, uint32_t len)
{
    /* Note: For large chunks, we need to allocate a larger message.
     * For simplicity, we send data in fixed-size chunks. */
    struct ipc_msg_file_data *msg;
    size_t msg_size;
    int ret;

    /* Skip if no IPC context (unit testing mode) */
    if (ctx->ipc == NULL) {
        return DPI_SUCCESS;
    }

    msg_size = sizeof(struct ipc_msg_file_data) + len;
    msg = calloc(1, msg_size);
    if (msg == NULL) {
        LOG_ERROR("%s", "Failed to allocate file data message");
        return -DPI_ENOMEM;
    }

    ipc_msg_file_data_init(msg,
                            ipc_ring_next_msg_id(ctx->ipc),
                            transfer->flow_id,
                            transfer->file_id,
                            transfer->info.seq_num++,
                            data, len);

    ret = ipc_ring_send(ctx->ipc, &msg->hdr, 1000);

    free(msg);

    return ret;
}

/**
 * @brief Send file end message
 */
static int send_file_end(struct file_detector_ctx *ctx,
                          struct active_transfer *transfer,
                          uint8_t success)
{
    struct ipc_msg_file_end msg;

    /* Skip if no IPC context (unit testing mode) */
    if (ctx->ipc == NULL) {
        LOG_DEBUG("%s", "Skipping file end message (no IPC)");
        return DPI_SUCCESS;
    }

    ipc_msg_file_end_init(&msg,
                           ipc_ring_next_msg_id(ctx->ipc),
                           transfer->flow_id,
                           transfer->file_id,
                           success);

    LOG_INFO("File end: file_id=%lu success=%u bytes=%lu",
             transfer->file_id, success, transfer->info.bytes_received);

    return ipc_ring_send(ctx->ipc, &msg.hdr, 1000);
}

/* ============================================================================
 * Public Functions
 * ============================================================================ */

int file_detector_init(const file_detector_config_t *config,
                        ipc_ctx_t *ipc_ctx,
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

    /* Cleanup any active transfers */
    for (i = 0; i < MAX_ACTIVE_TRANSFERS; i++) {
        if (ctx->transfers[i].in_use) {
            /* Send failure notification */
            if (ctx->ipc != NULL) {
                send_file_end(ctx, &ctx->transfers[i], 0);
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
 * @brief Process file data with magic detection
 */
static int process_file_data(struct file_detector_ctx *ctx,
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
                ret = send_file_data(ctx, transfer,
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
    return send_file_data(ctx, transfer, data, len);
}

/**
 * @brief Process chunked transfer encoding
 */
static int process_chunked_data(struct file_detector_ctx *ctx,
                                  struct active_transfer *transfer,
                                  const uint8_t *data, uint32_t len)
{
    const uint8_t *ptr = data;
    const uint8_t *end = data + len;
    uint32_t chunk_size, line_len;
    int ret;

    while (ptr < end) {
        if (transfer->chunk_remaining == 0) {
            /* Parse next chunk size */
            ret = parse_chunk_size(ptr, end - ptr,
                                    &chunk_size, &line_len);
            if (ret != DPI_SUCCESS) {
                /* Need more data */
                break;
            }

            ptr += line_len;
            transfer->chunk_remaining = chunk_size;

            if (chunk_size == 0) {
                /* Last chunk */
                return DPI_SUCCESS;
            }
        }

        /* Process chunk data */
        uint32_t available = end - ptr;
        uint32_t to_process = transfer->chunk_remaining;
        if (to_process > available) {
            to_process = available;
        }

        if (to_process > 0) {
            ret = process_file_data(ctx, transfer, ptr, to_process);
            if (ret != DPI_SUCCESS) {
                return ret;
            }

            ptr += to_process;
            transfer->chunk_remaining -= to_process;
            transfer->info.bytes_received += to_process;

            /* Skip trailing \r\n after chunk data */
            if (transfer->chunk_remaining == 0 && ptr + 2 <= end) {
                if (ptr[0] == '\r' && ptr[1] == '\n') {
                    ptr += 2;
                }
            }
        }
    }

    return DPI_SUCCESS;
}

int file_detector_check(file_detector_ctx_t *ctx,
                         struct dpi_flow_entry *flow,
                         const uint8_t *payload,
                         uint32_t payload_len)
{
    struct active_transfer *transfer;
    char filename[DPI_MAX_FILENAME_LEN] = {0};
    char content_type[DPI_MAX_CONTENT_TYPE_LEN] = {0};
    uint64_t content_length = 0;
    bool chunked = false;
    uint32_t body_offset = 0;
    const uint8_t *body_data;
    uint32_t body_len;
    int ret;

    if (ctx == NULL || flow == NULL ||
        payload == NULL || payload_len == 0) {
        return -DPI_EINVAL;
    }

    /* If detector is disabled, return success without processing */
    if (!ctx->enabled) {
        return DPI_SUCCESS;
    }

    /* Check if this is an HTTP response with file download */
    if (flow->protocol_id == NDPI_PROTOCOL_HTTP) {
        /* Parse HTTP response headers */
        if (payload_len > 4 && memcmp(payload, "HTTP", 4) == 0) {
            ret = parse_http_response(payload, payload_len,
                                       filename, sizeof(filename),
                                       content_type, sizeof(content_type),
                                       &content_length, &chunked, &body_offset);

            if (ret == DPI_SUCCESS) {
                body_data = payload + body_offset;
                body_len = payload_len - body_offset;

                if (is_file_download(content_type, content_length,
                                      body_data, body_len, ctx)) {
                    /* Check if we already have a transfer for this flow */
                    transfer = find_transfer_by_flow(ctx, flow->flow_id);

                    if (transfer == NULL) {
                        /* Start new file transfer */
                        transfer = alloc_transfer(ctx, flow->flow_id);
                        if (transfer == NULL) {
                            return -DPI_ENOMEM;
                        }

                        /* Fill transfer info */
                        transfer->info.file_id = transfer->file_id;
                        transfer->info.flow_id = flow->flow_id;
                        transfer->info.expected_size = content_length;
                        transfer->info.direction = FILE_DIR_DOWNLOAD;
                        transfer->info.state = FILE_STATE_STARTED;
                        transfer->info.start_time = time(NULL);
                        transfer->chunked_transfer = chunked;

                        dpi_strlcpy(transfer->info.filename,
                                    filename[0] ? filename : "download.dat",
                                    sizeof(transfer->info.filename));
                        dpi_strlcpy(transfer->info.content_type,
                                    content_type[0] ? content_type : "application/octet-stream",
                                    sizeof(transfer->info.content_type));

                        /* Send file start message */
                        ret = send_file_start(ctx, transfer);
                        if (ret != DPI_SUCCESS) {
                            LOG_ERROR("Failed to send file start: %s", dpi_strerror(ret));
                            free_transfer(ctx, transfer);
                            ctx->files_failed++;
                            return ret;
                        }

                        ctx->files_started++;
                        transfer->info.state = FILE_STATE_DATA;

                        LOG_INFO("Detected file download: %s (%lu bytes, %s)",
                                 transfer->info.filename, content_length,
                                 chunked ? "chunked" : "fixed-length");

                        /* Process initial body data */
                        if (body_len > 0) {
                            if (chunked) {
                                ret = process_chunked_data(ctx, transfer,
                                                            body_data, body_len);
                            } else {
                                ret = process_file_data(ctx, transfer,
                                                         body_data, body_len);
                                transfer->info.bytes_received += body_len;
                            }

                            if (ret != DPI_SUCCESS) {
                                LOG_ERROR("Failed to process file data: %s",
                                          dpi_strerror(ret));
                            }
                        }
                    }
                }
            }
        } else {
            /* Not an HTTP response header, might be data packet */
            transfer = find_transfer_by_flow(ctx, flow->flow_id);
            if (transfer != NULL && transfer->info.state == FILE_STATE_DATA) {
                /* Process data */
                if (transfer->chunked_transfer) {
                    ret = process_chunked_data(ctx, transfer, payload, payload_len);
                } else {
                    ret = process_file_data(ctx, transfer, payload, payload_len);
                    transfer->info.bytes_received += payload_len;
                }

                if (ret != DPI_SUCCESS) {
                    LOG_ERROR("Failed to process file data: %s", dpi_strerror(ret));
                }

                transfer->info.last_activity = time(NULL);
            }
        }

        /* Check for existing transfer - check completion */
        transfer = find_transfer_by_flow(ctx, flow->flow_id);
        if (transfer != NULL && transfer->info.state == FILE_STATE_DATA) {
            /* Check if complete */
            if (!transfer->chunked_transfer &&
                transfer->info.expected_size > 0 &&
                transfer->info.bytes_received >= transfer->info.expected_size) {
                /* Send file end */
                send_file_end(ctx, transfer, 1);
                ctx->files_completed++;
                ctx->bytes_transferred += transfer->info.bytes_received;
                free_transfer(ctx, transfer);
            }
        }
    }

    return DPI_SUCCESS;
}

int file_detector_flow_end(file_detector_ctx_t *ctx,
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

        send_file_end(ctx, transfer, 0);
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
