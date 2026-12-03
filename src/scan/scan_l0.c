/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_l0.c - L0 Lightweight Detection Stage
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>

#include "scan_l0.h"
#include "scan_repute.h"
#include "filexfer/file_magic.h"
#include "common/log.h"
#include "dpi_errno.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define L0_READ_BUF         (64 * 1024)
#define L0_SEGMENT_MIN      (1u * 1024 * 1024)  /**< Per-segment sample cap */

/**< Categories whose payload is legitimately high-entropy */
static const file_category_t entropy_exempt[] = {
    FILE_CAT_ARCHIVE,
    FILE_CAT_VIDEO,
    FILE_CAT_AUDIO,
};

/* ============================================================================
 * Internal State
 * ============================================================================ */

static struct scan_l0_config g_cfg = {
    .entropy_high = 7.5,
    .magic_sample_kb = 64,
    .entropy_sample_mb = 1,
    .scan_timeout_ms = 0,
};

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

static uint64_t now_us(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)(ts.tv_nsec / 1000);
}

/** Wall-time budget check (0 = unlimited); checked between read chunks
 *  so a pathological filesystem cannot stall the single scan thread */
static bool budget_exceeded(uint64_t t0)
{
    if (g_cfg.scan_timeout_ms == 0) {
        return false;
    }
    return (now_us() - t0) > (uint64_t)g_cfg.scan_timeout_ms * 1000ull;
}

static bool category_exempt(file_category_t cat)
{
    size_t i;

    for (i = 0; i < sizeof(entropy_exempt) / sizeof(entropy_exempt[0]); i++) {
        if (entropy_exempt[i] == cat) {
            return true;
        }
    }
    return false;
}

static bool declared_type_is_generic(const char *declared)
{
    /* Default/no-information types carry no checkable expectation */
    return declared == NULL || declared[0] == '\0' ||
           strcmp(declared, "application/octet-stream") == 0;
}

/**
 * @brief Shannon entropy over merged byte counts, in the 0..8 scale
 */
static double entropy_from_counts(const uint64_t counts[256], uint64_t total)
{
    double h = 0.0;
    int i;

    if (total == 0) {
        return 0.0;
    }

    for (i = 0; i < 256; i++) {
        double p;

        if (counts[i] == 0) {
            continue;
        }
        p = (double)counts[i] / (double)total;
        h -= p * log2(p);
    }

    return h;
}

/** Read [offset, offset+min(cap, avail)) into the counters */
static int count_range(int fd, uint64_t offset, uint64_t cap,
                       uint64_t counts[256], uint64_t *total, uint64_t t0)
{
    static uint8_t buf[L0_READ_BUF];
    uint64_t remaining = cap;

    if (lseek(fd, (off_t)offset, SEEK_SET) == (off_t)-1) {
        return -DPI_EIO;
    }

    while (remaining > 0) {
        size_t want = remaining > sizeof(buf) ? sizeof(buf) : (size_t)remaining;
        ssize_t n = read(fd, buf, want);
        ssize_t i;

        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -DPI_EIO;
        }
        if (n == 0) {
            break;
        }

        for (i = 0; i < n; i++) {
            counts[buf[i]]++;
        }
        *total += (uint64_t)n;
        remaining -= (uint64_t)n;

        if (budget_exceeded(t0)) {
            return -DPI_ETIMEOUT;
        }
    }

    return DPI_SUCCESS;
}

/**
 * @brief Sampled entropy: whole file when small, else head/mid/tail segments
 */
static int file_entropy(int fd, uint64_t file_size, double *out, uint64_t t0)
{
    uint64_t counts[256];
    uint64_t total = 0;
    uint64_t seg;
    int ret;

    memset(counts, 0, sizeof(counts));

    seg = (uint64_t)g_cfg.entropy_sample_mb * 1024 * 1024;
    if (seg == 0) {
        seg = L0_SEGMENT_MIN;
    }

    if (file_size <= seg * 3) {
        ret = count_range(fd, 0, file_size, counts, &total, t0);
        if (ret != DPI_SUCCESS) {
            return ret;
        }
    } else {
        /* Head / middle / tail segments defeat evasion that hides the
         * high-entropy payload away from the file head */
        ret = count_range(fd, 0, seg, counts, &total, t0);
        if (ret != DPI_SUCCESS) {
            return ret;
        }
        ret = count_range(fd, file_size / 2 - seg / 2, seg, counts, &total, t0);
        if (ret != DPI_SUCCESS) {
            return ret;
        }
        ret = count_range(fd, file_size - seg, seg, counts, &total, t0);
        if (ret != DPI_SUCCESS) {
            return ret;
        }
    }

    *out = entropy_from_counts(counts, total);

    return DPI_SUCCESS;
}

/**
 * @brief Magic cross-check: actual type vs declared MIME vs extension
 */
static int check_magic(int fd, const struct scan_file_ctx *ctx,
                       const file_type_info_t **actual_out,
                       struct scan_file_result *result)
{
    size_t sample_len;
    uint8_t *sample;
    ssize_t n;
    const file_type_info_t *actual;
    const file_type_info_t *expected;

    *actual_out = NULL;

    sample_len = (size_t)g_cfg.magic_sample_kb * 1024;
    if (sample_len == 0) {
        sample_len = 64 * 1024;
    }
    sample = malloc(sample_len);
    if (sample == NULL) {
        return -DPI_ENOMEM;
    }

    if (lseek(fd, 0, SEEK_SET) == (off_t)-1) {
        free(sample);
        return -DPI_EIO;
    }

    n = read(fd, sample, sample_len);
    if (n < 0) {
        free(sample);
        return (errno == EINTR) ? -DPI_EIO : -DPI_EIO;
    }

    actual = file_magic_identify(sample, (uint32_t)(n > 0 ? n : 0));
    free(sample);

    if (actual == NULL) {
        /* Unidentified content: no cross-check possible (file_magic
         * coverage is limited; not a suspicion by itself) */
        return DPI_SUCCESS;
    }

    *actual_out = actual;
    snprintf(result->magic_name, sizeof(result->magic_name), "%s", actual->name);
    /* Type id is what L2 dispatches on (design §4.2): the name string is
     * display-only and cannot be mapped back to a category */
    result->magic_type_id = (int)actual->type_id;

    /* Declared MIME category vs identified category */
    if (!declared_type_is_generic(ctx->declared_type)) {
        expected = file_magic_by_mime_type(ctx->declared_type);
        if (expected != NULL && expected->category != actual->category) {
            scan_result_add_reason(result, "type_mismatch");
        }
    }

    /* Filename extension vs identified category */
    {
        const char *base = strrchr(ctx->path, '/');
        const char *dot = strrchr(base != NULL ? base : ctx->path, '.');

        if (dot != NULL && dot[1] != '\0') {
            expected = file_magic_by_extension(dot + 1);
            if (expected != NULL && expected->category != actual->category) {
                scan_result_add_reason(result, "ext_mismatch");
            }
        }
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Interface Implementation
 * ============================================================================ */

void scan_result_add_reason(struct scan_file_result *result, const char *reason)
{
    if (result == NULL || reason == NULL) {
        return;
    }
    if (result->reason_count >= SCAN_REASON_MAX) {
        return;
    }
    snprintf(result->reasons[result->reason_count],
             sizeof(result->reasons[0]), "%s", reason);
    result->reason_count++;
}

void scan_l0_set_config(const struct scan_l0_config *cfg)
{
    if (cfg == NULL) {
        return;
    }
    g_cfg = *cfg;
}

int scan_l0_run(const struct scan_file_ctx *ctx, struct scan_file_result *result)
{
    const file_type_info_t *actual = NULL;
    const char *ti_label = NULL;
    uint64_t file_size;
    uint64_t t0 = now_us();
    struct stat st;
    scan_ti_hit_t ti;
    int fd;
    int ret;

    if (ctx == NULL || result == NULL || ctx->path[0] == '\0') {
        return -DPI_EINVAL;
    }

    /* O_NOFOLLOW: defense in depth against symlinked restore paths */
    fd = open(ctx->path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        LOG_WARN("Scan l0: cannot open %s: %s", ctx->path, strerror(errno));
        return (errno == EACCES) ? -DPI_EACCES :
               (errno == ENOENT) ? -DPI_ENOENT : -DPI_EIO;
    }

    if (fstat(fd, &st) != 0) {
        close(fd);
        return -DPI_EIO;
    }
    file_size = (uint64_t)st.st_size;

    /* 1. Magic cross-check */
    ret = check_magic(fd, ctx, &actual, result);
    if (ret != DPI_SUCCESS) {
        close(fd);
        return ret;
    }

    /* Budget checkpoint: magic_name (if identified) stays in the result
     * for the scan_timeout event (design §8) */
    if (budget_exceeded(t0)) {
        close(fd);
        return -DPI_ETIMEOUT;
    }

    /* 2. Entropy analysis */
    {
        double h = 0.0;

        ret = file_entropy(fd, file_size, &h, t0);
        if (ret != DPI_SUCCESS) {
            close(fd);
            return ret;
        }
        result->entropy = h;

        if (h > g_cfg.entropy_high &&
            (actual == NULL || !category_exempt(actual->category))) {
            scan_result_add_reason(result, "high_entropy");
        }
        if (h < 0.5 &&
            (actual == NULL ||
             actual->category == FILE_CAT_BINARY ||
             actual->category == FILE_CAT_EXECUTABLE ||
             actual->category == FILE_CAT_UNKNOWN)) {
            scan_result_add_reason(result, "low_entropy");
        }
    }

    /* 3. Hash reputation */
    ti = scan_repute_check(ctx->md5_hex, ctx->sha256_hex, &ti_label);
    if (ti == SCAN_TI_BLACK) {
        result->verdict = SCAN_VERDICT_MALICIOUS;
        snprintf(result->ti_label, sizeof(result->ti_label), "%s",
                 ti_label != NULL ? ti_label : "");
        close(fd);
        return DPI_SUCCESS;
    }

    /* Aggregation: whitelist suppresses suspicion (reasons kept for
     * audit); otherwise any reason -> suspicious */
    if (ti == SCAN_TI_WHITE) {
        result->verdict = SCAN_VERDICT_CLEAN;
    } else if (result->reason_count > 0) {
        result->verdict = SCAN_VERDICT_SUSPICIOUS;
    } else {
        result->verdict = SCAN_VERDICT_CLEAN;
    }

    close(fd);

    return DPI_SUCCESS;
}
