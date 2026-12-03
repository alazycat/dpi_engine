/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * log.c - Logging System Implementation
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>

#include "log.h"
#include "dpi_errno.h"

/* ============================================================================
 * Internal Definitions
 * ============================================================================ */

/* ANSI color codes */
#define ANSI_RESET      "\033[0m"
#define ANSI_RED        "\033[31m"
#define ANSI_GREEN      "\033[32m"
#define ANSI_YELLOW     "\033[33m"
#define ANSI_BLUE       "\033[34m"
#define ANSI_MAGENTA    "\033[35m"
#define ANSI_CYAN       "\033[36m"
#define ANSI_WHITE      "\033[37m"

/* Log level colors */
static const char *level_colors[] = {
    [LOG_LEVEL_DEBUG] = ANSI_CYAN,
    [LOG_LEVEL_INFO]  = ANSI_GREEN,
    [LOG_LEVEL_WARN]  = ANSI_YELLOW,
    [LOG_LEVEL_ERROR] = ANSI_RED,
};

/* Log level strings */
static const char *level_strings[] = {
    [LOG_LEVEL_DEBUG] = "DEBUG",
    [LOG_LEVEL_INFO]  = "INFO",
    [LOG_LEVEL_WARN]  = "WARN",
    [LOG_LEVEL_ERROR] = "ERROR",
};

/* ============================================================================
 * Log Context Structure
 * ============================================================================ */

struct log_ctx {
    log_config_t config;
    FILE *fp;
    char current_file[256];
    uint32_t current_size;
    pthread_mutex_t mutex;
    int initialized;
};

/* Global log context */
static struct log_ctx g_log_ctx;

/* ============================================================================
 * Default Configuration
 * ============================================================================ */

static const log_config_t default_config = {
    .level = LOG_LEVEL_INFO,
    .output = LOG_OUTPUT_CONSOLE,
    .log_path = "",
    .max_file_size = DPI_LOG_MAX_SIZE,
    .max_files = DPI_LOG_MAX_FILES,
    .use_colors = true,
    .include_timestamp = true,
    .include_level = true,
    .include_location = false,
};

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

/**
 * @brief Check if terminal supports colors
 */
static bool supports_colors(void)
{
    return isatty(STDERR_FILENO) && getenv("TERM") != NULL;
}

/**
 * @brief Format timestamp
 */
static void format_timestamp(char *buf, size_t size)
{
    struct timespec ts;
    struct tm tm;

    clock_gettime(CLOCK_REALTIME, &ts);
    localtime_r(&ts.tv_sec, &tm);

    snprintf(buf, size, "%04d-%02d-%02d %02d:%02d:%02d.%03ld",
             tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
             tm.tm_hour, tm.tm_min, tm.tm_sec,
             ts.tv_nsec / 1000000);
}

/**
 * @brief Open log file
 */
static int open_log_file(struct log_ctx *ctx)
{
    if (ctx->fp != NULL) {
        fclose(ctx->fp);
        ctx->fp = NULL;
    }

    if (ctx->config.log_path[0] == '\0') {
        return -DPI_EINVAL;
    }

    /* Create directory if needed */
    char *dir = strdup(ctx->config.log_path);
    if (dir == NULL) {
        return -DPI_ENOMEM;
    }

    char *last_slash = strrchr(dir, '/');
    if (last_slash != NULL) {
        *last_slash = '\0';
        mkdir(dir, 0755);
    }
    free(dir);

    /* Open file in append mode */
    ctx->fp = fopen(ctx->config.log_path, "a");
    if (ctx->fp == NULL) {
        return -DPI_EIO;
    }

    /* Get current file size */
    fseek(ctx->fp, 0, SEEK_END);
    ctx->current_size = ftell(ctx->fp);

    /* Clamp the copy: the config string may be longer than the tracking
     * buffer, and strncpy would leave it unterminated (and warn). */
    {
        size_t len = strlen(ctx->config.log_path);

        if (len >= sizeof(ctx->current_file)) {
            len = sizeof(ctx->current_file) - 1;
        }
        memcpy(ctx->current_file, ctx->config.log_path, len);
        ctx->current_file[len] = '\0';
    }

    return DPI_SUCCESS;
}

/**
 * @brief Rotate log files
 */
static int rotate_log_files(struct log_ctx *ctx)
{
    char old_path[512];
    char new_path[512];
    int i;

    /* Close current file */
    if (ctx->fp != NULL) {
        fclose(ctx->fp);
        ctx->fp = NULL;
    }

    /* Remove oldest file */
    snprintf(old_path, sizeof(old_path), "%s.%d",
             ctx->config.log_path, ctx->config.max_files);
    unlink(old_path);

    /* Rename existing files */
    for (i = ctx->config.max_files - 1; i >= 1; i--) {
        snprintf(old_path, sizeof(old_path), "%s.%d",
                 ctx->config.log_path, i);
        snprintf(new_path, sizeof(new_path), "%s.%d",
                 ctx->config.log_path, i + 1);
        rename(old_path, new_path);
    }

    /* Rename current file to .1 */
    snprintf(new_path, sizeof(new_path), "%s.1",
             ctx->config.log_path);
    rename(ctx->config.log_path, new_path);

    /* Open new file */
    return open_log_file(ctx);
}

/* ============================================================================
 * Public Functions
 * ============================================================================ */

int log_init(const log_config_t *config)
{
    struct log_ctx *ctx = &g_log_ctx;
    int ret;

    if (ctx->initialized) {
        log_cleanup();
    }

    pthread_mutex_init(&ctx->mutex, NULL);

    if (config == NULL) {
        memcpy(&ctx->config, &default_config, sizeof(log_config_t));
    } else {
        memcpy(&ctx->config, config, sizeof(log_config_t));
    }

    ctx->config.use_colors = ctx->config.use_colors && supports_colors();

    /* Open log file if file output is enabled */
    if (ctx->config.output & LOG_OUTPUT_FILE) {
        ret = open_log_file(ctx);
        if (ret != DPI_SUCCESS) {
            pthread_mutex_destroy(&ctx->mutex);
            return ret;
        }
    }

    ctx->initialized = 1;

    return DPI_SUCCESS;
}

int log_init_default(void)
{
    return log_init(&default_config);
}

void log_cleanup(void)
{
    struct log_ctx *ctx = &g_log_ctx;

    if (!ctx->initialized) {
        return;
    }

    pthread_mutex_lock(&ctx->mutex);

    if (ctx->fp != NULL) {
        fflush(ctx->fp);
        fclose(ctx->fp);
        ctx->fp = NULL;
    }

    pthread_mutex_unlock(&ctx->mutex);
    pthread_mutex_destroy(&ctx->mutex);

    memset(ctx, 0, sizeof(struct log_ctx));
}

log_ctx_t *log_get_ctx(void)
{
    return g_log_ctx.initialized ? &g_log_ctx : NULL;
}

void log_set_level(log_level_t level)
{
    struct log_ctx *ctx = &g_log_ctx;

    if (level >= LOG_LEVEL_DEBUG && level < LOG_LEVEL_MAX) {
        pthread_mutex_lock(&ctx->mutex);
        ctx->config.level = level;
        pthread_mutex_unlock(&ctx->mutex);
    }
}

log_level_t log_get_level(void)
{
    return g_log_ctx.config.level;
}

void log_set_output(log_output_t output)
{
    struct log_ctx *ctx = &g_log_ctx;

    pthread_mutex_lock(&ctx->mutex);
    ctx->config.output = output;
    pthread_mutex_unlock(&ctx->mutex);
}

int log_set_file(const char *path)
{
    struct log_ctx *ctx = &g_log_ctx;
    int ret;

    if (path == NULL) {
        return -DPI_EINVAL;
    }

    pthread_mutex_lock(&ctx->mutex);

    strncpy(ctx->config.log_path, path, sizeof(ctx->config.log_path) - 1);
    ctx->config.output |= LOG_OUTPUT_FILE;

    ret = open_log_file(ctx);

    pthread_mutex_unlock(&ctx->mutex);

    return ret;
}

void log_write(log_level_t level, const char *file, int line,
               const char *func, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    log_write_v(level, file, line, func, fmt, ap);
    va_end(ap);
}

void log_write_v(log_level_t level, const char *file, int line,
                 const char *func, const char *fmt, va_list ap)
{
    struct log_ctx *ctx = &g_log_ctx;
    char timestamp[64];
    char msg[4096];
    const char *level_str;
    const char *color = "";
    const char *reset = "";
    int msg_len;

    if (!ctx->initialized) {
        return;
    }

    if (level < ctx->config.level) {
        return;
    }

    pthread_mutex_lock(&ctx->mutex);

    /* Format message */
    vsnprintf(msg, sizeof(msg), fmt, ap);
    msg_len = strlen(msg);

    /* Get level info */
    level_str = level_strings[level];
    if (ctx->config.use_colors) {
        color = level_colors[level];
        reset = ANSI_RESET;
    }

    /* Format and output */
    format_timestamp(timestamp, sizeof(timestamp));

    /* Console output */
    if (ctx->config.output & LOG_OUTPUT_CONSOLE) {
        if (ctx->config.include_location) {
            fprintf(stderr, "%s[%s] [%s] [%s:%d %s] %s%s\n",
                    color, timestamp, level_str, file, line, func, msg, reset);
        } else if (ctx->config.include_timestamp && ctx->config.include_level) {
            fprintf(stderr, "%s[%s] [%s] %s%s\n",
                    color, timestamp, level_str, msg, reset);
        } else if (ctx->config.include_level) {
            fprintf(stderr, "%s[%s] %s%s\n", color, level_str, msg, reset);
        } else {
            fprintf(stderr, "%s\n", msg);
        }
    }

    /* File output */
    if ((ctx->config.output & LOG_OUTPUT_FILE) && ctx->fp != NULL) {
        if (ctx->config.include_location) {
            fprintf(ctx->fp, "[%s] [%s] [%s:%d %s] %s\n",
                    timestamp, level_str, file, line, func, msg);
        } else {
            fprintf(ctx->fp, "[%s] [%s] %s\n",
                    timestamp, level_str, msg);
        }

        ctx->current_size += msg_len + 64; /* Approximate */

        /* Check rotation */
        if (ctx->current_size >= ctx->config.max_file_size) {
            rotate_log_files(ctx);
        }

        fflush(ctx->fp);
    }

    pthread_mutex_unlock(&ctx->mutex);
}

const char *log_level_to_string(log_level_t level)
{
    if (level >= LOG_LEVEL_DEBUG && level < LOG_LEVEL_MAX) {
        return level_strings[level];
    }
    return "UNKNOWN";
}

log_level_t log_string_to_level(const char *str)
{
    if (str == NULL) {
        return LOG_LEVEL_INFO;
    }

    if (strcasecmp(str, "DEBUG") == 0) {
        return LOG_LEVEL_DEBUG;
    } else if (strcasecmp(str, "INFO") == 0) {
        return LOG_LEVEL_INFO;
    } else if (strcasecmp(str, "WARN") == 0 || strcasecmp(str, "WARNING") == 0) {
        return LOG_LEVEL_WARN;
    } else if (strcasecmp(str, "ERROR") == 0) {
        return LOG_LEVEL_ERROR;
    }

    return LOG_LEVEL_INFO;
}

void log_flush(void)
{
    struct log_ctx *ctx = &g_log_ctx;

    pthread_mutex_lock(&ctx->mutex);

    if (ctx->fp != NULL) {
        fflush(ctx->fp);
    }

    pthread_mutex_unlock(&ctx->mutex);
}

int log_rotate(void)
{
    struct log_ctx *ctx = &g_log_ctx;
    int ret;

    pthread_mutex_lock(&ctx->mutex);
    ret = rotate_log_files(ctx);
    pthread_mutex_unlock(&ctx->mutex);

    return ret;
}