/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_unpack.c - L2 Recursive Archive Unpacking Stage
 *
 * Step 1 (design §11): configuration, temp-area lifecycle and context
 * plumbing. The stage is registered as "l2" but performs no extraction
 * yet -- archive reading arrives with step 2 (libarchive).
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "scan_unpack.h"
#include "common/log.h"
#include "dpi_errno.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define UNPACK_DEFAULT_DEPTH        3u
#define UNPACK_DEFAULT_ENTRIES      256u
#define UNPACK_DEFAULT_BYTES        (64ull * 1024 * 1024)
#define UNPACK_DEFAULT_ENTRY_BYTES  (16ull * 1024 * 1024)
#define UNPACK_DEFAULT_RATIO        200u
#define UNPACK_DEFAULT_TIMEOUT_MS   10000u

#define UNPACK_TEMP_DIR_LEN         512

/* ============================================================================
 * Internal State
 * ============================================================================ */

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

static struct unpack_state s_state;
static struct scan_unpack_stats s_stats;

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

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

static int create_temp_root(const char *dir)
{
    if (mkdir(dir, 0700) == 0) {
        return DPI_SUCCESS;
    }
    if (errno == EEXIST) {
        struct stat st;

        if (stat(dir, &st) == 0 && S_ISDIR(st.st_mode)) {
            return DPI_SUCCESS;
        }
        LOG_ERROR("Unpack: %s exists but is not a directory", dir);
        return -DPI_EINVAL;
    }

    LOG_ERROR("Unpack: cannot create temp dir %s: %s", dir, strerror(errno));
    return (errno == EACCES) ? -DPI_EACCES : -DPI_EIO;
}

/* ============================================================================
 * Interface Implementation
 * ============================================================================ */

int scan_unpack_init(const struct scan_unpack_config *cfg)
{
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
    apply_limits(cfg);

    memcpy(s_state.temp_dir, cfg->temp_dir, len + 1);
    s_state.temp_dir[len] = '\0';

    if (create_temp_root(s_state.temp_dir) != DPI_SUCCESS) {
        memset(&s_state, 0, sizeof(s_state));
        return -DPI_EINVAL;
    }

    memset(&s_stats, 0, sizeof(s_stats));
    s_state.configured = true;

    LOG_INFO("Unpack: L2 stage configured (temp=%s, depth=%u, entries=%u, "
             "bytes=%lu)", s_state.temp_dir, s_state.max_depth,
             s_state.max_entries, (unsigned long)s_state.max_bytes);

    return DPI_SUCCESS;
}

void scan_unpack_cleanup(void)
{
    if (!s_state.configured) {
        return;
    }

    /* Step 3 adds the budget registry sweep here (design §4.3). The
     * temp root is removed only when nothing is left behind, so a
     * partially written tree is reported rather than silently deleted. */
    if (rmdir(s_state.temp_dir) == 0) {
        s_stats.tmp_dirs_removed++;
    } else if (errno != ENOENT) {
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
    if (ctx == NULL || result == NULL) {
        return -DPI_EINVAL;
    }

    /* Step 1 skeleton: identification and extraction land with step 2.
     * The stage is deliberately silent -- an unconfigured or unsupported
     * file must never add reasons (design §4.6). */
    return DPI_SUCCESS;
}

void scan_unpack_release(const struct scan_file_ctx *ctx)
{
    if (ctx == NULL || ctx->budget == NULL) {
        /* Top-level contexts resolve through the registry in step 3 */
        return;
    }

    if (!s_state.configured) {
        return;
    }

    /* Step 3: decrement refs, drop the tree at zero (design §4.3) */
}

void scan_unpack_get_stats(struct scan_unpack_stats *out)
{
    if (out == NULL) {
        return;
    }
    *out = s_stats;
}
