/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * config.h - Configuration Parsing Interface
 */

#ifndef CONFIG_H
#define CONFIG_H

#include <stdint.h>
#include <stdbool.h>

#include "dpi_types.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Configuration Value Types
 * ============================================================================ */

/**
 * @brief Configuration value type
 */
typedef enum config_type {
    CONFIG_TYPE_STRING,
    CONFIG_TYPE_INT,
    CONFIG_TYPE_UINT,
    CONFIG_TYPE_BOOL,
    CONFIG_TYPE_FLOAT,
} config_type_t;

/* ============================================================================
 * Configuration Context
 * ============================================================================ */

/**
 * @brief Configuration context (opaque handle)
 */
typedef struct config_ctx config_ctx_t;

/* ============================================================================
 * Initialization and Cleanup
 * ============================================================================ */

/**
 * @brief Initialize configuration system
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int config_init(void);

/**
 * @brief Cleanup configuration system
 */
void config_cleanup(void);

/**
 * @brief Load configuration from file
 * @param filepath Path to configuration file
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int config_load(const char *filepath);

/**
 * @brief Reload configuration from file
 * @param filepath Path to configuration file
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int config_reload(const char *filepath);

/* ============================================================================
 * Section Iteration
 * ============================================================================ */

/**
 * @brief Check if section exists
 * @param section Section name
 * @return true if section exists
 */
bool config_has_section(const char *section);

/**
 * @brief Get first section name
 * @param buf Buffer to store section name
 * @param size Buffer size
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int config_first_section(char *buf, size_t size);

/**
 * @brief Get next section name
 * @param buf Buffer to store section name
 * @param size Buffer size
 * @return DPI_SUCCESS on success, negative error code if no more sections
 */
int config_next_section(char *buf, size_t size);

/* ============================================================================
 * Key Access Functions
 * ============================================================================ */

/**
 * @brief Check if key exists
 * @param section Section name
 * @param key Key name
 * @return true if key exists
 */
bool config_has_key(const char *section, const char *key);

/**
 * @brief Get string value
 * @param section Section name
 * @param key Key name
 * @param default_val Default value if key not found
 * @return String value or default
 */
const char *config_get_string(const char *section, const char *key,
                               const char *default_val);

/**
 * @brief Get integer value
 * @param section Section name
 * @param key Key name
 * @param default_val Default value if key not found
 * @return Integer value or default
 */
int config_get_int(const char *section, const char *key, int default_val);

/**
 * @brief Get unsigned integer value
 * @param section Section name
 * @param key Key name
 * @param default_val Default value if key not found
 * @return Unsigned integer value or default
 */
uint32_t config_get_uint(const char *section, const char *key,
                          uint32_t default_val);

/**
 * @brief Get boolean value
 * @param section Section name
 * @param key Key name
 * @param default_val Default value if key not found
 * @return Boolean value or default
 */
bool config_get_bool(const char *section, const char *key, bool default_val);

/**
 * @brief Get float value
 * @param section Section name
 * @param key Key name
 * @param default_val Default value if key not found
 * @return Float value or default
 */
float config_get_float(const char *section, const char *key, float default_val);

/**
 * @brief Get value as string (allocates memory)
 * @param section Section name
 * @param key Key name
 * @param buf Output buffer
 * @param size Buffer size
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int config_get(const char *section, const char *key, char *buf, size_t size);

/* ============================================================================
 * Value Setting Functions
 * ============================================================================ */

/**
 * @brief Set string value
 * @param section Section name
 * @param key Key name
 * @param value Value to set
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int config_set_string(const char *section, const char *key, const char *value);

/**
 * @brief Set integer value
 * @param section Section name
 * @param key Key name
 * @param value Value to set
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int config_set_int(const char *section, const char *key, int value);

/**
 * @brief Set unsigned integer value
 * @param section Section name
 * @param key Key name
 * @param value Value to set
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int config_set_uint(const char *section, const char *key, uint32_t value);

/**
 * @brief Set boolean value
 * @param section Section name
 * @param key Key name
 * @param value Value to set
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int config_set_bool(const char *section, const char *key, bool value);

/* ============================================================================
 * Save and Export
 * ============================================================================ */

/**
 * @brief Save configuration to file
 * @param filepath Path to output file
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int config_save(const char *filepath);

/**
 * @brief Export configuration as INI string
 * @param buf Output buffer
 * @param size Buffer size
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int config_export(char *buf, size_t size);

/* ============================================================================
 * Configuration Helpers
 * ============================================================================ */

/**
 * @brief Parse CPU core mask string
 * @param str Core mask string (e.g., "0x0F", "0-3,5")
 * @param mask Output core mask
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int config_parse_coremask(const char *str, uint64_t *mask);

/**
 * @brief Parse port list string
 * @param str Port list string (e.g., "0,1,2")
 * @param ports Output port array
 * @param max_ports Maximum number of ports
 * @return Number of ports parsed, or negative error code
 */
int config_parse_port_list(const char *str, uint16_t *ports, uint16_t max_ports);

/**
 * @brief Parse size string with suffix (K, M, G)
 * @param str Size string (e.g., "1M", "1024K")
 * @param size Output size in bytes
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int config_parse_size(const char *str, uint64_t *size);

/**
 * @brief Parse time duration string
 * @param str Duration string (e.g., "10s", "5m", "1h")
 * @param seconds Output duration in seconds
 * @return DPI_SUCCESS on success, negative error code on failure
 */
int config_parse_duration(const char *str, uint32_t *seconds);

#ifdef __cplusplus
}
#endif

#endif /* CONFIG_H */