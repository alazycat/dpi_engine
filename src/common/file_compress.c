/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * file_compress.c - JSONL Rotation Compression (gzip)
 */

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <zlib.h>

#include "file_compress.h"
#include "log.h"
#include "utils.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define COMPRESS_DEFAULT_DEPTH 64
#define COMPRESS_PATH_LEN      640
#define COMPRESS_CHUNK         (64 * 1024)
#define COMPRESS_LEVEL         6

/* ============================================================================
 * State
 * ============================================================================ */

static struct {
    bool initialized;
    pthread_t worker;
    bool worker_started;
    pthread_mutex_t lock;
    pthread_cond_t cond;
    bool shutdown;

    char **queue;
    uint32_t depth;
    uint32_t head;
    uint32_t count;

    uint32_t min_age_s;
    struct file_compress_stats stats;
} g_state = {
    .lock = PTHREAD_MUTEX_INITIALIZER,
    .cond = PTHREAD_COND_INITIALIZER,
};

/* ============================================================================
 * Synchronous gzip
 * ============================================================================ */

/** Write @p len bytes from the source into the deflate stream */
static int deflate_all(gzFile dst, const uint8_t *buf, size_t len)
{
    while (len > 0) {
        unsigned int chunk = (len > COMPRESS_CHUNK) ? COMPRESS_CHUNK
                                                    : (unsigned int)len;
        int written = gzwrite(dst, buf, chunk);

        if (written <= 0) {
            return -DPI_EIO;
        }
        buf += chunk;
        len -= chunk;
    }
    return DPI_SUCCESS;
}

int file_compress_gzip(const char *src)
{
    char dst[COMPRESS_PATH_LEN];
    char tmp[COMPRESS_PATH_LEN + 8];
    uint8_t *buf = NULL;
    struct stat st;
    gzFile out = NULL;
    FILE *in = NULL;
    uint64_t in_bytes = 0;
    int ret = DPI_SUCCESS;

    if (src == NULL || src[0] == '\0') {
        return -DPI_EINVAL;
    }
    if (snprintf(dst, sizeof(dst), "%s.gz", src) >= (int)sizeof(dst) ||
        snprintf(tmp, sizeof(tmp), "%s.tmp", dst) >= (int)sizeof(tmp)) {
        return -DPI_EINVAL;
    }

    if (stat(src, &st) != 0) {
        return (errno == ENOENT) ? -DPI_ENOENT : -DPI_EIO;
    }

    in = fopen(src, "rb");
    if (in == NULL) {
        return -DPI_EIO;
    }

    out = gzopen(tmp, "wb");
    if (out == NULL) {
        fclose(in);
        return -DPI_EIO;
    }
    (void)gzsetparams(out, COMPRESS_LEVEL, Z_DEFAULT_STRATEGY);

    buf = malloc(COMPRESS_CHUNK);
    if (buf == NULL) {
        ret = -DPI_ENOMEM;
        goto out;
    }

    for (;;) {
        size_t n = fread(buf, 1, COMPRESS_CHUNK, in);

        if (n == 0) {
            break;
        }
        ret = deflate_all(out, buf, n);
        if (ret != DPI_SUCCESS) {
            goto out;
        }
        in_bytes += n;
    }

    if (ferror(in)) {
        ret = -DPI_EIO;
        goto out;
    }

out:
    free(buf);
    if (in != NULL) {
        fclose(in);
    }
    if (out != NULL) {
        if (gzclose(out) != Z_OK && ret == DPI_SUCCESS) {
            ret = -DPI_EIO;
        }
    }

    if (ret != DPI_SUCCESS) {
        unlink(tmp);
        return ret;
    }

    if (rename(tmp, dst) != 0) {
        unlink(tmp);
        return -DPI_EIO;
    }
    unlink(src);

    {
        struct stat out_st;

        pthread_mutex_lock(&g_state.lock);
        g_state.stats.compressed++;
        g_state.stats.bytes_in += in_bytes;
        if (stat(dst, &out_st) == 0) {
            g_state.stats.bytes_out += (uint64_t)out_st.st_size;
        }
        pthread_mutex_unlock(&g_state.lock);
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Async worker
 * ============================================================================ */

static void *compress_worker(void *arg)
{
    (void)arg;

    for (;;) {
        char *path = NULL;

        pthread_mutex_lock(&g_state.lock);
        while (!g_state.shutdown && g_state.count == 0) {
            pthread_cond_wait(&g_state.cond, &g_state.lock);
        }
        if (g_state.count == 0 && g_state.shutdown) {
            pthread_mutex_unlock(&g_state.lock);
            break;
        }

        path = g_state.queue[g_state.head];
        g_state.queue[g_state.head] = NULL;
        g_state.head = (g_state.head + 1) % g_state.depth;
        g_state.count--;
        pthread_mutex_unlock(&g_state.lock);

        if (path != NULL) {
            if (file_compress_gzip(path) != DPI_SUCCESS) {
                pthread_mutex_lock(&g_state.lock);
                g_state.stats.failed++;
                pthread_mutex_unlock(&g_state.lock);
            }
            free(path);
        }
    }

    return NULL;
}

int file_compress_async_init(uint32_t queue_depth, uint32_t min_age_s)
{
    if (g_state.initialized) {
        return DPI_SUCCESS;
    }

    g_state.depth = (queue_depth > 0) ? queue_depth : COMPRESS_DEFAULT_DEPTH;
    g_state.min_age_s = min_age_s;
    g_state.head = 0;
    g_state.count = 0;
    g_state.shutdown = false;
    memset(&g_state.stats, 0, sizeof(g_state.stats));

    g_state.queue = calloc(g_state.depth, sizeof(*g_state.queue));
    if (g_state.queue == NULL) {
        return -DPI_ENOMEM;
    }

    if (pthread_create(&g_state.worker, NULL, compress_worker, NULL) != 0) {
        free(g_state.queue);
        g_state.queue = NULL;
        return -DPI_EINTERNAL;
    }

    g_state.worker_started = true;
    g_state.initialized = true;
    return DPI_SUCCESS;
}

int file_compress_async(const char *path)
{
    char *copy;
    struct stat st;

    if (path == NULL || path[0] == '\0') {
        return -DPI_EINVAL;
    }
    if (!g_state.initialized) {
        return -DPI_EAGAIN;
    }

    /* A consumer may still be reading a just-rotated file */
    if (g_state.min_age_s > 0) {
        if (stat(path, &st) == 0 &&
            (uint64_t)time(NULL) < (uint64_t)st.st_mtime + g_state.min_age_s) {
            pthread_mutex_lock(&g_state.lock);
            g_state.stats.skipped_young++;
            pthread_mutex_unlock(&g_state.lock);
            return -DPI_EAGAIN;
        }
    }

    copy = strdup(path);
    if (copy == NULL) {
        return -DPI_ENOMEM;
    }

    pthread_mutex_lock(&g_state.lock);
    if (g_state.count >= g_state.depth) {
        g_state.stats.dropped++;
        pthread_mutex_unlock(&g_state.lock);
        free(copy);
        return -DPI_EAGAIN;
    }
    g_state.queue[(g_state.head + g_state.count) % g_state.depth] = copy;
    g_state.count++;
    pthread_cond_signal(&g_state.cond);
    pthread_mutex_unlock(&g_state.lock);

    return DPI_SUCCESS;
}

void file_compress_async_shutdown(void)
{
    uint32_t i;

    if (!g_state.initialized) {
        return;
    }

    pthread_mutex_lock(&g_state.lock);
    g_state.shutdown = true;
    pthread_cond_broadcast(&g_state.cond);
    pthread_mutex_unlock(&g_state.lock);

    if (g_state.worker_started) {
        pthread_join(g_state.worker, NULL);
        g_state.worker_started = false;
    }

    /* Anything still queued was dropped at shutdown; release the strings */
    for (i = 0; i < g_state.depth; i++) {
        free(g_state.queue[i]);
        g_state.queue[i] = NULL;
    }
    free(g_state.queue);
    g_state.queue = NULL;

    g_state.initialized = false;
    g_state.count = 0;
    g_state.head = 0;
}

bool file_compress_async_idle(void)
{
    bool idle;

    if (!g_state.initialized) {
        return true;
    }
    pthread_mutex_lock(&g_state.lock);
    idle = (g_state.count == 0);
    pthread_mutex_unlock(&g_state.lock);
    return idle;
}

void file_compress_get_stats(struct file_compress_stats *out)
{
    if (out == NULL) {
        return;
    }
    if (!g_state.initialized) {
        memset(out, 0, sizeof(*out));
        return;
    }

    pthread_mutex_lock(&g_state.lock);
    *out = g_state.stats;
    out->queued = g_state.count;
    pthread_mutex_unlock(&g_state.lock);
}
