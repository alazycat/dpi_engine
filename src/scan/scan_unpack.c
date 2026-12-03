/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_unpack.c - L2 Recursive Archive Unpacking Stage
 *
 * Design: docs/FILE_SCAN_L2_UNPACK_DESIGN.md
 *
 * Archives are identified from the type L0 already resolved, regular-file
 * entries are written into a private temp tree under a flat sanitized
 * name, hashed on the way out (so the child's reputation lookup works)
 * and submitted back to the queue. Nested archives recurse up to
 * unpack_max_depth, and every level shares one budget object (entries,
 * bytes, wall time), so a recursion bomb cannot multiply the limits.
 *
 * Open policy (design §3, "raw 防呆"): the raw format is registered
 * only for gz/bz2/xz, and only counts when a decompression filter
 * actually engaged. Archive formats never get a raw fallback, so a
 * corrupt zip fails to produce a header instead of being "extracted"
 * as a copy of itself.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <archive.h>
#include <archive_entry.h>

#include "scan_unpack.h"
#include "common/log.h"
#include "common/utils.h"
#include "dpi_errno.h"
#include "filexfer/file_magic.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define UNPACK_DEFAULT_BYTES        (64ull * 1024 * 1024)
#define UNPACK_DEFAULT_ENTRY_BYTES  (16ull * 1024 * 1024)
#define UNPACK_DEFAULT_RATIO        200u

#define UNPACK_TEMP_DIR_LEN         512
#define UNPACK_READ_BUF             (64 * 1024)
#define UNPACK_MAGIC_BYTES          (64 * 1024)
#define UNPACK_NAME_STEM_MAX        96
#define UNPACK_NAME_EXT_MAX         16
#define UNPACK_NAME_PREFIX_LEN      8       /* "e00000_" */
#define UNPACK_CLOCK_STEP           (1024 * 1024)

/* Reasons owned by this stage (design §4.6) */
#define REASON_UNSUPPORTED  "archive_unsupported"
#define REASON_ENCRYPTED    "archive_encrypted"
#define REASON_BOMB         "archive_bomb_suspected"
#define REASON_TRUNCATED    "archive_entry_truncated"
#define REASON_PARTIAL      "archive_partial"
#define REASON_ENTRY_LIMIT  "archive_entries_limit"
#define REASON_DEPTH_LIMIT  "archive_depth_limit"
#define REASON_NOSPACE      "archive_nospace"

/* ============================================================================
 * Types
 * ============================================================================ */

/**
 * Per-root-tree unpacking budget (design §4.3). Children carry a raw
 * pointer to it inside scan_file_ctx; scan_queue copies the whole
 * struct, so the budget outlives every queued child by refcounting.
 */
struct scan_unpack_budget {
    uint64_t root_file_id;
    uint64_t deadline_us;      /**< Unpack budget deadline (0 = unlimited) */
    uint64_t bytes_left;       /**< Extracted bytes left for the tree */
    uint32_t entries_left;     /**< Entries left for the tree */
    uint32_t sub_id_next;      /**< Next per-tree child sequence number */
    uint32_t refs;             /**< Root scan + queued/live children */
    char root_dir[SCAN_PATH_LEN];
    struct scan_unpack_budget *next;
};

struct unpack_state {
    bool configured;
    char temp_dir[UNPACK_TEMP_DIR_LEN];
    uint32_t max_depth;
    uint32_t max_entries;
    uint64_t max_bytes;
    uint64_t max_entry_bytes;
    uint32_t max_ratio;
    bool flag_encrypted;
    uint32_t scan_timeout_ms;
    scan_submit_fn submit;
    void *submit_user;
};

/** Limit that stopped an entry early (design §4.6) */
typedef enum entry_limit {
    ENTRY_LIMIT_NONE = 0,
    ENTRY_LIMIT_TRUNCATED,   /**< Per-entry byte cap */
    ENTRY_LIMIT_BOMB,        /**< Expansion ratio / tree byte budget */
    ENTRY_LIMIT_PARTIAL,     /**< Read error, deadline or header failure */
    ENTRY_LIMIT_NOSPACE,     /**< Disk full */
} entry_limit_t;

/** Outcome of streaming one entry to disk */
struct entry_outcome {
    uint64_t written;
    char md5_hex[SCAN_MD5_HEX_LEN];
    char sha256_hex[SCAN_SHA256_HEX_LEN];
    entry_limit_t limit;       /**< Limit hit (NONE = nothing hit) */
    bool complete;             /**< The whole entry was extracted */
};

/* ============================================================================
 * Internal State
 * ============================================================================ */

static struct unpack_state s_state;
static struct scan_unpack_stats s_stats;
static struct scan_unpack_budget *s_budgets;

/* ============================================================================
 * Small Helpers
 * ============================================================================ */

static uint64_t now_us(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)(ts.tv_nsec / 1000);
}

static uint32_t clamp_u32(uint32_t value, uint32_t lo, uint32_t hi)
{
    if (value < lo) {
        return lo;
    }
    if (value > hi) {
        return hi;
    }
    return value;
}

/* Normalize the configured limits into a usable set (design §5 bounds) */
static void apply_limits(const struct scan_unpack_config *cfg)
{
    s_state.max_depth = clamp_u32(cfg->max_depth, 1u, SCAN_DEPTH_MAX);
    s_state.max_entries = clamp_u32(cfg->max_entries, 1u, 65535u);
    s_state.max_bytes = (cfg->max_bytes > 0) ? cfg->max_bytes
                                             : UNPACK_DEFAULT_BYTES;
    s_state.max_entry_bytes = (cfg->max_entry_bytes > 0)
                                  ? cfg->max_entry_bytes
                                  : UNPACK_DEFAULT_ENTRY_BYTES;
    s_state.max_ratio = clamp_u32(cfg->max_ratio, 1u, 100000u);
    s_state.flag_encrypted = cfg->flag_encrypted;
    s_state.scan_timeout_ms = cfg->scan_timeout_ms;
}

static void raise_suspicious(struct scan_file_result *result)
{
    if (result->verdict < SCAN_VERDICT_SUSPICIOUS) {
        result->verdict = SCAN_VERDICT_SUSPICIOUS;
    }
}

static int create_dir(const char *dir)
{
    struct stat st;

    if (mkdir(dir, 0700) == 0) {
        return DPI_SUCCESS;
    }
    if (errno == EEXIST && stat(dir, &st) == 0 && S_ISDIR(st.st_mode)) {
        return DPI_SUCCESS;
    }

    LOG_ERROR("Unpack: cannot create dir %s: %s", dir, strerror(errno));
    return (errno == EACCES) ? -DPI_EACCES : -DPI_EIO;
}

/* Remove the flat files of one extraction dir (never follows links) */
static void purge_dir(const char *dir)
{
    DIR *dp;
    struct dirent *de;

    dp = opendir(dir);
    if (dp == NULL) {
        return;
    }

    while ((de = readdir(dp)) != NULL) {
        char path[SCAN_PATH_LEN + SCAN_ENTRY_NAME_LEN + 2];
        struct stat st;

        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }
        if (snprintf(path, sizeof(path), "%s/%s", dir, de->d_name) >=
            (int)sizeof(path)) {
            continue;
        }
        if (lstat(path, &st) == 0 && S_ISREG(st.st_mode)) {
            unlink(path);
        }
    }

    closedir(dp);
}

/* Remove leftover extraction trees from a previous run (design §8):
 * without this a crash leaves up to unpack_max_bytes per root on disk */
static void sweep_temp_root(void)
{
    DIR *dp;
    struct dirent *de;

    dp = opendir(s_state.temp_dir);
    if (dp == NULL) {
        return;
    }

    while ((de = readdir(dp)) != NULL) {
        char dir[UNPACK_TEMP_DIR_LEN + 256];
        struct stat st;

        if (de->d_name[0] == '.') {
            continue;
        }
        if (snprintf(dir, sizeof(dir), "%s/%s", s_state.temp_dir,
                     de->d_name) >= (int)sizeof(dir)) {
            continue;
        }
        if (lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
            continue;
        }

        purge_dir(dir);
        if (rmdir(dir) == 0) {
            s_stats.tmp_dirs_removed++;
        }
    }

    closedir(dp);
}

/* ============================================================================
 * Budget Registry (design §4.3)
 * ============================================================================ */

static struct scan_unpack_budget *budget_find(uint64_t root_file_id)
{
    struct scan_unpack_budget *b;

    for (b = s_budgets; b != NULL; b = b->next) {
        if (b->root_file_id == root_file_id) {
            return b;
        }
    }
    return NULL;
}

static void budget_destroy(struct scan_unpack_budget *b)
{
    struct scan_unpack_budget **link;

    for (link = &s_budgets; *link != NULL; link = &(*link)->next) {
        if (*link == b) {
            *link = b->next;
            break;
        }
    }

    purge_dir(b->root_dir);
    if (rmdir(b->root_dir) == 0) {
        s_stats.tmp_dirs_removed++;
    }
    free(b);
}

static struct scan_unpack_budget *budget_create(uint64_t root_file_id)
{
    struct scan_unpack_budget *b;
    char dir[SCAN_PATH_LEN];

    if (snprintf(dir, sizeof(dir), "%s/%llu", s_state.temp_dir,
                 (unsigned long long)root_file_id) >= (int)sizeof(dir)) {
        LOG_WARN("Unpack: temp path too long for file_id %llu",
                 (unsigned long long)root_file_id);
        return NULL;
    }

    /* A stale tree from a previous run (at-least-once rescan after a
     * crash) must not be mixed with the new extraction */
    purge_dir(dir);
    if (create_dir(dir) != DPI_SUCCESS) {
        return NULL;
    }

    b = calloc(1, sizeof(*b));
    if (b == NULL) {
        rmdir(dir);
        return NULL;
    }

    b->root_file_id = root_file_id;
    b->deadline_us = (s_state.scan_timeout_ms > 0)
                         ? now_us() + (uint64_t)s_state.scan_timeout_ms * 1000ull
                         : 0;
    b->bytes_left = s_state.max_bytes;
    b->entries_left = s_state.max_entries;
    /* 1-based: sub_id 0 is reserved for the top-level file (scan.h) */
    b->sub_id_next = 1;
    b->refs = 1; /* the root scan itself */
    memcpy(b->root_dir, dir, sizeof(b->root_dir));

    b->next = s_budgets;
    s_budgets = b;

    return b;
}

/* A context may be released only while its budget is still registered;
 * the pointer check keeps a stray double release from touching freed
 * memory (design §4.3: exactly one release per popped context) */
static bool budget_is_live(const struct scan_unpack_budget *b)
{
    const struct scan_unpack_budget *it;

    for (it = s_budgets; it != NULL; it = it->next) {
        if (it == b) {
            return true;
        }
    }
    return false;
}

/* Drop one reference; the last one removes the tree */
static void budget_put(struct scan_unpack_budget *b)
{
    if (b == NULL || b->refs == 0) {
        return;
    }

    b->refs--;
    if (b->refs == 0) {
        budget_destroy(b);
    }
}

/* ============================================================================
 * Format Identification
 * ============================================================================ */

/**
 * Resolve the type for dispatch. L0 fills magic_type_id; the local probe
 * is only a fallback (L0 skips identification for content it cannot
 * classify, design §4.4).
 */
static file_type_id_t resolve_type(const struct scan_file_ctx *ctx,
                                   const struct scan_file_result *result)
{
    const file_type_info_t *info;
    uint8_t header[UNPACK_MAGIC_BYTES];
    ssize_t n;
    int fd;

    if (result->magic_type_id > 0) {
        return (file_type_id_t)result->magic_type_id;
    }

    fd = open(ctx->path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return FILE_TYPE_UNKNOWN;
    }
    n = read(fd, header, sizeof(header));
    close(fd);

    if (n <= 0) {
        return FILE_TYPE_UNKNOWN;
    }

    info = file_magic_identify(header, (uint32_t)n);
    return (info != NULL) ? info->type_id : FILE_TYPE_UNKNOWN;
}

static bool type_supported(file_type_id_t type)
{
    switch (type) {
    case FILE_TYPE_ZIP:
    case FILE_TYPE_TAR:
    case FILE_TYPE_GZ:
    case FILE_TYPE_BZ2:
    case FILE_TYPE_XZ:
    case FILE_TYPE_7Z:
    case FILE_TYPE_RAR:
        return true;
    default:
        return false;
    }
}

static bool type_is_raw_stream(file_type_id_t type)
{
    return type == FILE_TYPE_GZ || type == FILE_TYPE_BZ2 ||
           type == FILE_TYPE_XZ;
}

/**
 * Open an archive for reading (design §3 "raw 防呆").
 *
 * Archive formats never register format_raw: a corrupt zip then fails to
 * produce a header instead of being replayed as its own payload. Raw is
 * registered for single-file compressors only, and only counts when a
 * filter actually engaged (a plain file renamed .gz has none).
 */
static struct archive *open_archive(const struct scan_file_ctx *ctx,
                                    file_type_id_t type)
{
    struct archive *a;
    bool raw_mode = type_is_raw_stream(type);

    a = archive_read_new();
    if (a == NULL) {
        return NULL;
    }

    archive_read_support_filter_all(a);
    if (raw_mode) {
        archive_read_support_format_raw(a);
    } else {
        archive_read_support_format_zip(a);
        archive_read_support_format_tar(a);
        archive_read_support_format_7zip(a);
        archive_read_support_format_rar(a);
        archive_read_support_format_rar5(a);
    }

    if (archive_read_open_filename(a, ctx->path, UNPACK_READ_BUF) != ARCHIVE_OK) {
        LOG_WARN("Unpack: cannot open %s: %s", ctx->path,
                 archive_error_string(a));
        archive_read_free(a);
        return NULL;
    }

    if (raw_mode && archive_filter_code(a, 0) == ARCHIVE_FILTER_NONE) {
        archive_read_free(a);
        return NULL;
    }

    return a;
}

/* ============================================================================
 * Entry Naming (design §4.4: flat, sanitized, never the archive path)
 * ============================================================================ */

/* Truncate to max_len, keeping the extension when one fits */
static void truncate_keep_ext(char *name, size_t max_len)
{
    size_t len = strlen(name);
    const char *dot;
    size_t ext_len;

    if (len <= max_len) {
        return;
    }

    dot = strrchr(name, '.');
    if (dot != NULL && dot != name) {
        ext_len = strlen(dot); /* includes the dot */
        if (ext_len <= UNPACK_NAME_EXT_MAX && ext_len + 1 < max_len) {
            memmove(name + (max_len - ext_len), dot, ext_len + 1);
            return;
        }
    }

    name[max_len] = '\0';
}

static void build_entry_name(uint32_t idx, const char *raw_path,
                             char *out, size_t out_size)
{
    char clean[UNPACK_NAME_STEM_MAX + UNPACK_NAME_EXT_MAX + 2];
    const char *base = raw_path;
    const char *slash;
    size_t n = 0;
    size_t limit;

    if (base == NULL) {
        base = "";
    }
    /* Use the basename only: the archive's directory layout is never
     * reconstructed, so zip-slip is structurally impossible */
    slash = strrchr(base, '/');
    if (slash != NULL) {
        base = slash + 1;
    }
    slash = strrchr(base, '\\');
    if (slash != NULL) {
        base = slash + 1;
    }

    while (*base != '\0' && n < sizeof(clean) - 1) {
        unsigned char c = (unsigned char)*base++;

        if (c < 0x20 || c == 0x7f || c == '/' || c == '\\' || c == ':') {
            c = '_';
        }
        clean[n++] = (char)c;
    }
    clean[n] = '\0';

    /* Leading dots would produce hidden or "." / ".." style names */
    while (clean[0] == '.') {
        memmove(clean, clean + 1, strlen(clean));
    }
    if (clean[0] == '\0') {
        snprintf(clean, sizeof(clean), "entry");
    }

    limit = (out_size > UNPACK_NAME_PREFIX_LEN + 1)
                ? out_size - UNPACK_NAME_PREFIX_LEN - 1
                : 1;
    if (limit > sizeof(clean) - 1) {
        limit = sizeof(clean) - 1;
    }
    truncate_keep_ext(clean, limit);

    snprintf(out, out_size, "e%05u_%s", idx % 100000u, clean);
}

/* ============================================================================
 * Entry Extraction
 * ============================================================================ */

static const char *limit_reason_text(entry_limit_t limit)
{
    switch (limit) {
    case ENTRY_LIMIT_TRUNCATED: return REASON_TRUNCATED;
    case ENTRY_LIMIT_BOMB:      return REASON_BOMB;
    case ENTRY_LIMIT_PARTIAL:   return REASON_PARTIAL;
    case ENTRY_LIMIT_NOSPACE:   return REASON_NOSPACE;
    default:                    return NULL;
    }
}

static int write_all(int fd, const uint8_t *buf, size_t len)
{
    while (len > 0) {
        ssize_t n = write(fd, buf, len);

        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return (errno == ENOSPC) ? -DPI_ENOSPC : -DPI_EIO;
        }
        buf += n;
        len -= (size_t)n;
    }
    return DPI_SUCCESS;
}

/**
 * Stream one entry to @p path, hashing as we go.
 *
 * Hits of a limit (per-entry bytes, expansion ratio, tree bytes) stop
 * the stream and report the reason in @c limit; the caller then
 * drops the partial file, because a truncated file's digests would be
 * misleading.
 *
 * @return DPI_SUCCESS (see limit/complete), -DPI_ETIMEOUT,
 *         -DPI_ENOSPC or -DPI_EIO
 */
static int extract_entry(struct archive *a, const char *path,
                         struct scan_unpack_budget *budget,
                         struct entry_outcome *out)
{
    uint8_t buf[UNPACK_READ_BUF];
    struct dpi_md5_ctx md5;
    struct dpi_sha256_ctx sha;
    uint8_t md5_digest[DPI_MD5_DIGEST_SIZE];
    uint8_t sha_digest[DPI_SHA256_DIGEST_SIZE];
    la_int64_t entry_start;
    uint64_t next_clock = UNPACK_CLOCK_STEP;
    bool drained = false;
    int fd;
    int ret = DPI_SUCCESS;

    memset(out, 0, sizeof(*out));

    fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (fd < 0) {
        LOG_WARN("Unpack: cannot create %s: %s", path, strerror(errno));
        return (errno == ENOSPC) ? -DPI_ENOSPC : -DPI_EIO;
    }

    dpi_md5_init(&md5);
    dpi_sha256_init(&sha);
    entry_start = archive_filter_bytes(a, -1);

    for (;;) {
        la_ssize_t n;

        if (budget->deadline_us != 0 &&
            (out->written >= next_clock || out->written == 0)) {
            if (now_us() > budget->deadline_us) {
                out->limit = ENTRY_LIMIT_PARTIAL;
                ret = -DPI_ETIMEOUT;
                goto out;
            }
            next_clock = out->written + UNPACK_CLOCK_STEP;
        }

        n = archive_read_data(a, buf, sizeof(buf));
        if (n < 0) {
            LOG_WARN("Unpack: read error: %s", archive_error_string(a));
            out->limit = ENTRY_LIMIT_PARTIAL;
            ret = -DPI_EIO;
            goto out;
        }
        if (n == 0) {
            drained = true;
            break;
        }

        if (out->written + (uint64_t)n > s_state.max_entry_bytes) {
            n = (la_ssize_t)(s_state.max_entry_bytes - out->written);
        }

        ret = write_all(fd, buf, (size_t)n);
        if (ret != DPI_SUCCESS) {
            out->limit = (ret == -DPI_ENOSPC) ? ENTRY_LIMIT_NOSPACE
                                              : ENTRY_LIMIT_PARTIAL;
            goto out;
        }

        dpi_md5_update(&md5, buf, (size_t)n);
        dpi_sha256_update(&sha, buf, (size_t)n);
        out->written += (uint64_t)n;
        budget->bytes_left = ((uint64_t)n <= budget->bytes_left)
                                 ? budget->bytes_left - (uint64_t)n
                                 : 0;

        if (out->written >= s_state.max_entry_bytes) {
            out->limit = ENTRY_LIMIT_TRUNCATED;
            s_stats.truncated++;
            goto out;
        }

        /* Expansion-ratio guard: bytes written vs bytes consumed from
         * the archive so far -- works for every format (design §3) */
        {
            la_int64_t consumed = archive_filter_bytes(a, -1) - entry_start;

            if (consumed > 0 && out->written >
                                    (uint64_t)consumed *
                                        (uint64_t)s_state.max_ratio) {
                out->limit = ENTRY_LIMIT_BOMB;
                s_stats.bombs++;
                goto out;
            }
        }

        if (budget->bytes_left == 0) {
            out->limit = ENTRY_LIMIT_BOMB;
            s_stats.bombs++;
            goto out;
        }
    }

    out->complete = true;

out:
    if (!drained) {
        /* Abandoned mid-entry: libarchive needs the rest skipped before
         * the next header can be read */
        archive_read_data_skip(a);
    }
    if (close(fd) != 0 && ret == DPI_SUCCESS) {
        ret = -DPI_EIO;
    }

    dpi_md5_final(&md5, md5_digest);
    dpi_sha256_final(&sha, sha_digest);
    dpi_digest_to_hex(md5_digest, DPI_MD5_DIGEST_SIZE, out->md5_hex);
    dpi_digest_to_hex(sha_digest, DPI_SHA256_DIGEST_SIZE, out->sha256_hex);

    return ret;
}

/* ============================================================================
 * Child Submission
 * ============================================================================ */

static void build_child(struct scan_file_ctx *child,
                        const struct scan_file_ctx *parent,
                        const struct scan_unpack_budget *budget,
                        const char *path, const char *name, uint32_t sub_id,
                        const struct entry_outcome *outcome)
{
    memset(child, 0, sizeof(*child));

    child->file_id = parent->file_id;
    child->flow_id = parent->flow_id;
    dpi_strlcpy(child->path, path, sizeof(child->path));
    child->size = (outcome->written > UINT32_MAX)
                      ? UINT32_MAX
                      : (uint32_t)outcome->written;
    dpi_strlcpy(child->md5_hex, outcome->md5_hex, sizeof(child->md5_hex));
    dpi_strlcpy(child->sha256_hex, outcome->sha256_hex,
                sizeof(child->sha256_hex));

    child->depth = parent->depth + 1;
    child->sub_id = sub_id;
    child->parent_file_id = parent->file_id;
    dpi_strlcpy(child->parent_entry, name, sizeof(child->parent_entry));
    child->budget = (struct scan_unpack_budget *)budget;
}

/* ============================================================================
 * Interface Implementation
 * ============================================================================ */

int scan_unpack_init(const struct scan_unpack_config *cfg)
{
    scan_submit_fn submit = s_state.submit;
    void *submit_user = s_state.submit_user;
    size_t len;

    if (cfg == NULL || cfg->temp_dir == NULL || cfg->temp_dir[0] == '\0') {
        return -DPI_EINVAL;
    }

    len = strlen(cfg->temp_dir);
    if (len >= sizeof(s_state.temp_dir)) {
        LOG_ERROR("Unpack: temp dir path too long (%zu bytes)", len);
        return -DPI_EINVAL;
    }

    memset(&s_state, 0, sizeof(s_state));
    /* The sink is an injection, not configuration: re-init must not
     * silently disconnect the caller's submission path */
    s_state.submit = submit;
    s_state.submit_user = submit_user;
    apply_limits(cfg);

    memcpy(s_state.temp_dir, cfg->temp_dir, len + 1);

    if (create_dir(s_state.temp_dir) != DPI_SUCCESS) {
        memset(&s_state, 0, sizeof(s_state));
        return -DPI_EINVAL;
    }

    memset(&s_stats, 0, sizeof(s_stats));
    s_state.configured = true;
    sweep_temp_root();

    LOG_INFO("Unpack: L2 stage configured (temp=%s, depth=%u, entries=%u, "
             "bytes=%llu)", s_state.temp_dir, s_state.max_depth,
             s_state.max_entries, (unsigned long long)s_state.max_bytes);

    return DPI_SUCCESS;
}

void scan_unpack_cleanup(void)
{
    struct scan_unpack_budget *b;
    struct scan_unpack_budget *next;

    for (b = s_budgets; b != NULL; b = next) {
        next = b->next;
        purge_dir(b->root_dir);
        if (rmdir(b->root_dir) == 0) {
            s_stats.tmp_dirs_removed++;
        }
        free(b);
    }
    s_budgets = NULL;

    if (!s_state.configured) {
        return;
    }

    if (rmdir(s_state.temp_dir) != 0 && errno != ENOENT) {
        LOG_WARN("Unpack: temp dir not empty or not removable: %s (%s)",
                 s_state.temp_dir, strerror(errno));
    }

    memset(&s_state, 0, sizeof(s_state));
}

void scan_unpack_set_submit(scan_submit_fn fn, void *user)
{
    s_state.submit = fn;
    s_state.submit_user = user;
}

int scan_unpack_run(const struct scan_file_ctx *ctx,
                    struct scan_file_result *result)
{
    struct scan_unpack_budget *budget;
    const file_type_info_t *info;
    struct archive_entry *entry;
    struct archive *a;
    file_type_id_t type;
    uint32_t children = 0;
    bool stopped = false;
    bool any_entry = false;
    int r;

    if (ctx == NULL || result == NULL) {
        return -DPI_EINVAL;
    }
    if (!s_state.configured || s_state.submit == NULL) {
        return DPI_SUCCESS;
    }
    if (ctx->depth >= s_state.max_depth) {
        scan_result_add_reason(result, REASON_DEPTH_LIMIT);
        return DPI_SUCCESS;
    }

    type = resolve_type(ctx, result);
    info = file_magic_get_info(type);
    if (info == NULL || info->category != FILE_CAT_ARCHIVE) {
        return DPI_SUCCESS; /* not an archive: silent, no reasons */
    }
    s_stats.archives_identified++;

    if (!type_supported(type)) {
        scan_result_add_reason(result, REASON_UNSUPPORTED);
        return DPI_SUCCESS;
    }

    a = open_archive(ctx, type);
    if (a == NULL) {
        /* Unreadable/corrupt archive: the parent's L0/L1 results stand */
        scan_result_add_reason(result, REASON_UNSUPPORTED);
        s_stats.errors++;
        return DPI_SUCCESS;
    }

    /* Children carry the tree budget straight away; a top-level context
     * resolves through the registry (design §4.3) */
    budget = ctx->budget;
    if (budget == NULL) {
        budget = budget_find(ctx->file_id);
    }
    if (budget == NULL) {
        budget = budget_create(ctx->file_id);
    }
    if (budget == NULL) {
        scan_result_add_reason(result, REASON_NOSPACE);
        s_stats.errors++;
        archive_read_free(a);
        return DPI_SUCCESS;
    }

    while ((r = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
        char name[SCAN_ENTRY_NAME_LEN];
        char path[SCAN_PATH_LEN + SCAN_ENTRY_NAME_LEN + 2];
        struct entry_outcome outcome;
        struct scan_file_ctx child;
        uint32_t sub_id;
        int ret;

        any_entry = true;
        if (budget->deadline_us != 0 && now_us() > budget->deadline_us) {
            scan_result_add_reason(result, REASON_PARTIAL);
            stopped = true;
            break;
        }
        if (budget->entries_left == 0) {
            scan_result_add_reason(result, REASON_ENTRY_LIMIT);
            stopped = true;
            break;
        }
        if (budget->bytes_left == 0) {
            scan_result_add_reason(result, REASON_BOMB);
            raise_suspicious(result);
            stopped = true;
            break;
        }

        if (archive_entry_filetype(entry) != AE_IFREG) {
            /* Directories, links, devices: never create non-regular files */
            s_stats.entries_skipped++;
            continue;
        }
        if (archive_entry_is_encrypted(entry)) {
            s_stats.encrypted++;
            scan_result_add_reason(result, REASON_ENCRYPTED);
            if (s_state.flag_encrypted) {
                raise_suspicious(result);
            }
            continue;
        }

        sub_id = budget->sub_id_next++;
        build_entry_name(sub_id, archive_entry_pathname(entry), name,
                         sizeof(name));
        if (snprintf(path, sizeof(path), "%s/%s", budget->root_dir, name) >=
            (int)sizeof(path)) {
            LOG_WARN("Unpack: child path too long for entry %s", name);
            s_stats.entries_skipped++;
            continue;
        }

        budget->entries_left--;
        ret = extract_entry(a, path, budget, &outcome);
        s_stats.bytes_extracted += outcome.written;

        if (ret != DPI_SUCCESS || outcome.limit != ENTRY_LIMIT_NONE) {
            const char *reason = limit_reason_text(outcome.limit);

            /* Partial/limit-hit entry: drop it, a truncated file's
             * digests would be misleading */
            unlink(path);
            scan_result_add_reason(result,
                                   (reason != NULL) ? reason : REASON_PARTIAL);
            if (outcome.limit == ENTRY_LIMIT_BOMB) {
                raise_suspicious(result);
            }
            if (ret == -DPI_ETIMEOUT || ret == -DPI_ENOSPC ||
                outcome.limit == ENTRY_LIMIT_BOMB) {
                stopped = true;
                break;
            }
            continue;
        }

        if (outcome.written == 0) {
            /* Empty entry: nothing to detect on */
            unlink(path);
            s_stats.entries_skipped++;
            continue;
        }

        build_child(&child, ctx, budget, path, name, sub_id, &outcome);

        budget->refs++;
        if (s_state.submit(&child, s_state.submit_user) != DPI_SUCCESS) {
            budget->refs--;
            unlink(path);
            s_stats.children_dropped++;
            scan_result_add_reason(result, REASON_PARTIAL);
            stopped = true; /* backpressure: stop unpacking this archive */
            break;
        }

        s_stats.children_queued++;
        children++;
        if (child.depth > s_stats.max_depth_seen) {
            s_stats.max_depth_seen = child.depth;
        }
    }

    if (!stopped && r != ARCHIVE_EOF) {
        /* Header iteration failed: before the first entry the format
         * layer itself is broken (unsupported); afterwards it is a
         * partial extraction of a real archive (design §8) */
        LOG_WARN("Unpack: header iteration stopped: %s",
                 archive_error_string(a));
        scan_result_add_reason(result, any_entry ? REASON_PARTIAL
                                                 : REASON_UNSUPPORTED);
        s_stats.errors++;
    }

    if (children > 0) {
        s_stats.archives_unpacked++;
    }

    archive_read_free(a);
    return DPI_SUCCESS;
}

void scan_unpack_release(const struct scan_file_ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }

    if (ctx->budget != NULL) {
        if (budget_is_live(ctx->budget)) {
            budget_put(ctx->budget);
        }
        return;
    }

    /* Top-level context: resolve through the registry */
    budget_put(budget_find(ctx->file_id));
}

void scan_unpack_get_stats(struct scan_unpack_stats *out)
{
    if (out == NULL) {
        return;
    }
    *out = s_stats;
}
