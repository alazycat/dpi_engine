/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * log.h - Logging System Interface
 */

#ifndef LOG_H
#define LOG_H

#include <stdio.h>
#include <stdarg.h>
#include <time.h>
#include <stdint.h>
#include <stdbool.h>

#include "dpi_const.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Log Levels
 * ============================================================================ */

/**
 * @brief Log level enumeration
 */
typedef enum log_level {
    LOG_LEVEL_DEBUG = DPI_LOG_LEVEL_DEBUG,
    LOG_LEVEL_INFO  = DPI_LOG_LEVEL_INFO,
    LOG_LEVEL_WARN  = DPI_LOG_LEVEL_WARN,
    LOG_LEVEL_ERROR = DPI_LOG_LEVEL_ERROR,
    LOG_LEVEL_MAX,
} log_level_t;

/* ============================================================================
 * Log Output Types
 * ============================================================================ */

/**
 * @brief Log output destination
 */
typedef enum log_output {
    LOG_OUTPUT_NONE     = 0,
    LOG_OUTPUT_CONSOLE  = (1 << 0),     /**< Output to console */
    LOG_OUTPUT_FILE     = (1 << 1),     /**< Output to file */
    LOG_OUTPUT_SYSLOG   = (1 << 2),     /**< Output to syslog */
    LOG_OUTPUT_CALLBACK = (1 << 3),     /**< Output via callback */
} log_output_t;

/* ============================================================================
 * Log Configuration
 * ============================================================================ */

/**
 * @brief Log configuration structure
 */
typedef struct log_config {
    log_level_t level;              /**< Minimum log level */
    log_output_t output;            /**< Output destinations */
    char log_path[DPI_MAX_DIR_PATH_LEN];        /**< Log file path */
    uint32_t max_file_size;         /**< Maximum log file size */
    uint32_t max_files;             /**< Maximum rotated files */
    bool use_colors;                /**< Use ANSI colors in console */
    bool include_timestamp;         /**< Include timestamp */
    bool include_level;             /**< Include level string */
    bool include_location;          /**< Include file:line location */
} log_config_t;

/* ============================================================================
 * Log Context
 * ============================================================================ */

/**
 * @brief Log context (opaque handle)
 */
typedef struct log_ctx log_ctx_t;

/* ============================================================================
 * Initialization and Cleanup
 * ============================================================================ */

/**
 * @brief Initialize logging system
 * @param config Log configuration
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int log_init(const log_config_t *config);

/**
 * @brief Initialize logging system with default configuration
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int log_init_default(void);

/**
 * @brief Cleanup logging system
 */
void log_cleanup(void);

/**
 * @brief Get global log context
 * @return Log context or NULL if not initialized
 */
log_ctx_t *log_get_ctx(void);

/* ============================================================================
 * Configuration Functions
 * ============================================================================ */

/**
 * @brief Set log level
 * @param level New log level
 */
void log_set_level(log_level_t level);

/**
 * @brief Get current log level
 * @return Current log level
 */
log_level_t log_get_level(void);

/**
 * @brief Set log output destinations
 * @param output Output flags (LOG_OUTPUT_*)
 */
void log_set_output(log_output_t output);

/**
 * @brief Set log file path
 * @param path Path to log file
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int log_set_file(const char *path);

/* ============================================================================
 * Core Logging Functions
 * ============================================================================ */

/**
 * @brief Log a message
 * @param level Log level
 * @param file Source file name
 * @param line Source line number
 * @param func Function name
 * @param fmt Printf-style format string
 * @param ... Format arguments
 */
void log_write(log_level_t level, const char *file, int line,
               const char *func, const char *fmt, ...)
    __attribute__((format(printf, 5, 6)));

/**
 * @brief Log a message (va_list version)
 */
void log_write_v(log_level_t level, const char *file, int line,
                 const char *func, const char *fmt, va_list ap);

/* ============================================================================
 * Convenience Macros
 * ============================================================================ */

/**
 * @brief Log debug message
 */
#define LOG_DEBUG(fmt, ...) \
    log_write(LOG_LEVEL_DEBUG, __FILE__, __LINE__, __func__, fmt, ##__VA_ARGS__)

/**
 * @brief Log info message
 */
#define LOG_INFO(fmt, ...) \
    log_write(LOG_LEVEL_INFO, __FILE__, __LINE__, __func__, fmt, ##__VA_ARGS__)

/**
 * @brief Log warning message
 */
#define LOG_WARN(fmt, ...) \
    log_write(LOG_LEVEL_WARN, __FILE__, __LINE__, __func__, fmt, ##__VA_ARGS__)

/**
 * @brief Log error message
 */
#define LOG_ERROR(fmt, ...) \
    log_write(LOG_LEVEL_ERROR, __FILE__, __LINE__, __func__, fmt, ##__VA_ARGS__)

/**
 * @brief Log error with error code
 */
#define LOG_ERROR_ERRNO(err, fmt, ...) \
    LOG_ERROR(fmt " (err=%d: %s)", ##__VA_ARGS__, err, dpi_strerror(err))

/* ============================================================================
 * Conditional Logging Macros
 * ============================================================================ */

/**
 * @brief Log only if condition is true
 */
#define LOG_DEBUG_IF(cond, fmt, ...) \
    do { if (cond) LOG_DEBUG(fmt, ##__VA_ARGS__); } while (0)

#define LOG_INFO_IF(cond, fmt, ...) \
    do { if (cond) LOG_INFO(fmt, ##__VA_ARGS__); } while (0)

#define LOG_WARN_IF(cond, fmt, ...) \
    do { if (cond) LOG_WARN(fmt, ##__VA_ARGS__); } while (0)

#define LOG_ERROR_IF(cond, fmt, ...) \
    do { if (cond) LOG_ERROR(fmt, ##__VA_ARGS__); } while (0)

/* ============================================================================
 * Utility Functions
 * ============================================================================ */

/**
 * @brief Convert log level to string
 * @param level Log level
 * @return Level string
 */
const char *log_level_to_string(log_level_t level);

/**
 * @brief Convert string to log level
 * @param str Level string
 * @return Log level or LOG_LEVEL_INFO if invalid
 */
log_level_t log_string_to_level(const char *str);

/**
 * @brief Flush log buffers
 */
void log_flush(void);

/**
 * @brief Rotate log files
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int log_rotate(void);

#ifdef __cplusplus
}
#endif

#endif /* LOG_H */