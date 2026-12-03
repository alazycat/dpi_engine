/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * config.c - Configuration Parsing Implementation
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <pthread.h>

#include "config.h"
#include "log.h"

/* ============================================================================
 * Internal Definitions
 * ============================================================================ */

#define MAX_SECTIONS    64
#define MAX_KEYS        256
#define MAX_KEY_LEN     64
#define MAX_VALUE_LEN   1024

/**
 * @brief Configuration key-value pair
 */
struct config_entry {
    char section[MAX_KEY_LEN];
    char key[MAX_KEY_LEN];
    char value[MAX_VALUE_LEN];
    struct config_entry *next;
};

/**
 * @brief Configuration context
 */
struct config_ctx {
    struct config_entry *entries;
    struct config_entry *iter;
    char current_section[MAX_KEY_LEN];
    pthread_mutex_t mutex;
    int initialized;
};

/* Global configuration context */
static struct config_ctx g_config_ctx;

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

/**
 * @brief Trim leading and trailing whitespace
 */
static char *trim(char *str)
{
    char *end;

    /* Trim leading space */
    while (isspace((unsigned char)*str)) {
        str++;
    }

    if (*str == '\0') {
        return str;
    }

    /* Trim trailing space */
    end = str + strlen(str) - 1;
    while (end > str && isspace((unsigned char)*end)) {
        end--;
    }
    end[1] = '\0';

    return str;
}

/**
 * @brief Find configuration entry
 */
static struct config_entry *find_entry(struct config_ctx *ctx,
                                        const char *section,
                                        const char *key)
{
    struct config_entry *entry;

    for (entry = ctx->entries; entry != NULL; entry = entry->next) {
        if (strcasecmp(entry->section, section) == 0 &&
            strcasecmp(entry->key, key) == 0) {
            return entry;
        }
    }

    return NULL;
}

/**
 * @brief Create new entry
 */
static struct config_entry *create_entry(struct config_ctx *ctx,
                                          const char *section,
                                          const char *key,
                                          const char *value)
{
    struct config_entry *entry;

    entry = calloc(1, sizeof(struct config_entry));
    if (entry == NULL) {
        return NULL;
    }

    strncpy(entry->section, section, MAX_KEY_LEN - 1);
    strncpy(entry->key, key, MAX_KEY_LEN - 1);
    strncpy(entry->value, value, MAX_VALUE_LEN - 1);

    entry->next = ctx->entries;
    ctx->entries = entry;

    return entry;
}

/**
 * @brief Free all entries
 */
static void free_entries(struct config_ctx *ctx)
{
    struct config_entry *entry, *next;

    for (entry = ctx->entries; entry != NULL; entry = next) {
        next = entry->next;
        free(entry);
    }

    ctx->entries = NULL;
}

/**
 * @brief Parse a single line
 */
static int parse_line(struct config_ctx *ctx, char *line, int line_num)
{
    char *p;
    char *section;
    char *key;
    char *value;
    char *comment;

    /* Skip empty lines and comments */
    p = trim(line);
    if (*p == '\0' || *p == '#' || *p == ';') {
        return DPI_SUCCESS;
    }

    /* Section header */
    if (*p == '[') {
        section = p + 1;
        p = strchr(section, ']');
        if (p == NULL) {
            LOG_ERROR("Config parse error at line %d: missing ']'", line_num);
            return -DPI_E_CONFIG_PARSE;
        }
        *p = '\0';
        strncpy(ctx->current_section, trim(section), MAX_KEY_LEN - 1);
        return DPI_SUCCESS;
    }

    /* Key-value pair */
    key = p;
    p = strchr(key, '=');
    if (p == NULL) {
        LOG_ERROR("Config parse error at line %d: missing '='", line_num);
        return -DPI_E_CONFIG_PARSE;
    }

    *p = '\0';
    value = trim(p + 1);

    /* Remove trailing comment */
    comment = strchr(value, '#');
    if (comment == NULL) {
        comment = strchr(value, ';');
    }
    if (comment != NULL) {
        *comment = '\0';
    }

    key = trim(key);
    value = trim(value);

    /* Store entry */
    if (ctx->current_section[0] == '\0') {
        LOG_ERROR("Config parse error at line %d: key without section", line_num);
        return -DPI_E_CONFIG_PARSE;
    }

    /* Check if entry already exists */
    struct config_entry *entry = find_entry(ctx, ctx->current_section, key);
    if (entry != NULL) {
        /* Update existing entry */
        strncpy(entry->value, value, MAX_VALUE_LEN - 1);
    } else {
        /* Create new entry */
        if (create_entry(ctx, ctx->current_section, key, value) == NULL) {
            return -DPI_ENOMEM;
        }
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Public Functions
 * ============================================================================ */

int config_init(void)
{
    struct config_ctx *ctx = &g_config_ctx;

    if (ctx->initialized) {
        config_cleanup();
    }

    pthread_mutex_init(&ctx->mutex, NULL);
    ctx->entries = NULL;
    ctx->current_section[0] = '\0';
    ctx->initialized = 1;

    return DPI_SUCCESS;
}

void config_cleanup(void)
{
    struct config_ctx *ctx = &g_config_ctx;

    if (!ctx->initialized) {
        return;
    }

    pthread_mutex_lock(&ctx->mutex);
    free_entries(ctx);
    pthread_mutex_unlock(&ctx->mutex);
    pthread_mutex_destroy(&ctx->mutex);

    memset(ctx, 0, sizeof(struct config_ctx));
}

int config_load(const char *filepath)
{
    struct config_ctx *ctx = &g_config_ctx;
    FILE *fp;
    char line[DPI_CONFIG_MAX_LINE];
    int line_num = 0;
    int ret = DPI_SUCCESS;

    if (filepath == NULL) {
        return -DPI_EINVAL;
    }

    if (!ctx->initialized) {
        ret = config_init();
        if (ret != DPI_SUCCESS) {
            return ret;
        }
    }

    fp = fopen(filepath, "r");
    if (fp == NULL) {
        LOG_ERROR("Failed to open config file: %s (%s)", filepath, strerror(errno));
        return -DPI_E_CONFIG_FILE;
    }

    pthread_mutex_lock(&ctx->mutex);
    free_entries(ctx);
    ctx->current_section[0] = '\0';

    while (fgets(line, sizeof(line), fp) != NULL) {
        line_num++;
        ret = parse_line(ctx, line, line_num);
        if (ret != DPI_SUCCESS) {
            break;
        }
    }

    pthread_mutex_unlock(&ctx->mutex);
    fclose(fp);

    if (ret == DPI_SUCCESS) {
        LOG_INFO("Loaded configuration from %s", filepath);
    }

    return ret;
}

int config_reload(const char *filepath)
{
    return config_load(filepath);
}

bool config_has_section(const char *section)
{
    struct config_ctx *ctx = &g_config_ctx;
    struct config_entry *entry;
    bool found = false;

    pthread_mutex_lock(&ctx->mutex);

    for (entry = ctx->entries; entry != NULL; entry = entry->next) {
        if (strcasecmp(entry->section, section) == 0) {
            found = true;
            break;
        }
    }

    pthread_mutex_unlock(&ctx->mutex);

    return found;
}

int config_first_section(char *buf, size_t size)
{
    struct config_ctx *ctx = &g_config_ctx;

    pthread_mutex_lock(&ctx->mutex);

    ctx->iter = ctx->entries;
    if (ctx->iter == NULL) {
        pthread_mutex_unlock(&ctx->mutex);
        return -DPI_ENOENT;
    }

    strncpy(buf, ctx->iter->section, size - 1);
    buf[size - 1] = '\0';

    pthread_mutex_unlock(&ctx->mutex);

    return DPI_SUCCESS;
}

int config_next_section(char *buf, size_t size)
{
    struct config_ctx *ctx = &g_config_ctx;
    const char *prev_section;

    pthread_mutex_lock(&ctx->mutex);

    if (ctx->iter == NULL) {
        pthread_mutex_unlock(&ctx->mutex);
        return -DPI_ENOENT;
    }

    prev_section = ctx->iter->section;

    /* Find next section */
    while (ctx->iter != NULL) {
        if (strcasecmp(ctx->iter->section, prev_section) != 0) {
            strncpy(buf, ctx->iter->section, size - 1);
            buf[size - 1] = '\0';
            pthread_mutex_unlock(&ctx->mutex);
            return DPI_SUCCESS;
        }
        ctx->iter = ctx->iter->next;
    }

    pthread_mutex_unlock(&ctx->mutex);

    return -DPI_ENOENT;
}

bool config_has_key(const char *section, const char *key)
{
    struct config_ctx *ctx = &g_config_ctx;
    bool found = false;

    pthread_mutex_lock(&ctx->mutex);
    found = (find_entry(ctx, section, key) != NULL);
    pthread_mutex_unlock(&ctx->mutex);

    return found;
}

const char *config_get_string(const char *section, const char *key,
                               const char *default_val)
{
    struct config_ctx *ctx = &g_config_ctx;
    struct config_entry *entry;
    const char *value = default_val;

    pthread_mutex_lock(&ctx->mutex);

    entry = find_entry(ctx, section, key);
    if (entry != NULL) {
        value = entry->value;
    }

    pthread_mutex_unlock(&ctx->mutex);

    return value;
}

int config_get_int(const char *section, const char *key, int default_val)
{
    const char *value = config_get_string(section, key, NULL);

    if (value == NULL) {
        return default_val;
    }

    /* Handle hex format */
    if (strncmp(value, "0x", 2) == 0 || strncmp(value, "0X", 2) == 0) {
        return (int)strtol(value, NULL, 16);
    }

    return atoi(value);
}

uint32_t config_get_uint(const char *section, const char *key,
                          uint32_t default_val)
{
    const char *value = config_get_string(section, key, NULL);

    if (value == NULL) {
        return default_val;
    }

    /* Handle hex format */
    if (strncmp(value, "0x", 2) == 0 || strncmp(value, "0X", 2) == 0) {
        return (uint32_t)strtoul(value, NULL, 16);
    }

    return (uint32_t)strtoul(value, NULL, 10);
}

bool config_get_bool(const char *section, const char *key, bool default_val)
{
    const char *value = config_get_string(section, key, NULL);

    if (value == NULL) {
        return default_val;
    }

    if (strcasecmp(value, "true") == 0 ||
        strcasecmp(value, "yes") == 0 ||
        strcasecmp(value, "on") == 0 ||
        strcmp(value, "1") == 0) {
        return true;
    }

    if (strcasecmp(value, "false") == 0 ||
        strcasecmp(value, "no") == 0 ||
        strcasecmp(value, "off") == 0 ||
        strcmp(value, "0") == 0) {
        return false;
    }

    return default_val;
}

float config_get_float(const char *section, const char *key, float default_val)
{
    const char *value = config_get_string(section, key, NULL);

    if (value == NULL) {
        return default_val;
    }

    return strtof(value, NULL);
}

int config_get(const char *section, const char *key, char *buf, size_t size)
{
    const char *value = config_get_string(section, key, NULL);

    if (value == NULL) {
        return -DPI_ENOENT;
    }

    strncpy(buf, value, size - 1);
    buf[size - 1] = '\0';

    return DPI_SUCCESS;
}

int config_set_string(const char *section, const char *key, const char *value)
{
    struct config_ctx *ctx = &g_config_ctx;
    struct config_entry *entry;
    int ret = DPI_SUCCESS;

    pthread_mutex_lock(&ctx->mutex);

    entry = find_entry(ctx, section, key);
    if (entry != NULL) {
        strncpy(entry->value, value, MAX_VALUE_LEN - 1);
    } else {
        if (create_entry(ctx, section, key, value) == NULL) {
            ret = -DPI_ENOMEM;
        }
    }

    pthread_mutex_unlock(&ctx->mutex);

    return ret;
}

int config_set_int(const char *section, const char *key, int value)
{
    char buf[32];
    snprintf(buf, sizeof(buf), "%d", value);
    return config_set_string(section, key, buf);
}

int config_set_uint(const char *section, const char *key, uint32_t value)
{
    char buf[32];
    snprintf(buf, sizeof(buf), "%u", value);
    return config_set_string(section, key, buf);
}

int config_set_bool(const char *section, const char *key, bool value)
{
    return config_set_string(section, key, value ? "true" : "false");
}

int config_save(const char *filepath)
{
    struct config_ctx *ctx = &g_config_ctx;
    FILE *fp;
    struct config_entry *entry;
    char prev_section[MAX_KEY_LEN] = "";
    int ret = DPI_SUCCESS;

    fp = fopen(filepath, "w");
    if (fp == NULL) {
        return -DPI_EIO;
    }

    pthread_mutex_lock(&ctx->mutex);

    /* Write entries grouped by section */
    for (entry = ctx->entries; entry != NULL; entry = entry->next) {
        if (strcasecmp(entry->section, prev_section) != 0) {
            if (prev_section[0] != '\0') {
                fprintf(fp, "\n");
            }
            fprintf(fp, "[%s]\n", entry->section);
            snprintf(prev_section, sizeof(prev_section), "%s",
                     entry->section);
        }
        fprintf(fp, "%s = %s\n", entry->key, entry->value);
    }

    pthread_mutex_unlock(&ctx->mutex);
    fclose(fp);

    return ret;
}

int config_export(char *buf, size_t size)
{
    struct config_ctx *ctx = &g_config_ctx;
    struct config_entry *entry;
    char prev_section[MAX_KEY_LEN] = "";
    size_t offset = 0;
    int n;

    pthread_mutex_lock(&ctx->mutex);

    for (entry = ctx->entries; entry != NULL && offset < size - 1; entry = entry->next) {
        if (strcasecmp(entry->section, prev_section) != 0) {
            if (prev_section[0] != '\0') {
                n = snprintf(buf + offset, size - offset, "\n");
                if (n < 0 || (size_t)n >= size - offset) {
                    offset = size;
                    break;
                }
                offset += (size_t)n;
            }
            n = snprintf(buf + offset, size - offset, "[%s]\n", entry->section);
            if (n < 0 || (size_t)n >= size - offset) {
                offset = size;
                break;
            }
            offset += (size_t)n;
            snprintf(prev_section, sizeof(prev_section), "%s", entry->section);
        }
        n = snprintf(buf + offset, size - offset, "%s = %s\n", entry->key,
                     entry->value);
        if (n < 0 || (size_t)n >= size - offset) {
            offset = size;
            break;
        }
        offset += (size_t)n;
    }

    pthread_mutex_unlock(&ctx->mutex);

    return offset < size ? DPI_SUCCESS : -DPI_EOVERFLOW;
}

/* ============================================================================
 * Configuration Helpers
 * ============================================================================ */

int config_parse_coremask(const char *str, uint64_t *mask)
{
    uint64_t m = 0;
    char *p, *token, *saveptr;
    char buf[256];

    if (str == NULL || mask == NULL) {
        return -DPI_EINVAL;
    }

    strncpy(buf, str, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';

    /* Handle hex format */
    if (strncmp(buf, "0x", 2) == 0 || strncmp(buf, "0X", 2) == 0) {
        *mask = strtoull(buf, NULL, 16);
        return DPI_SUCCESS;
    }

    /* Handle list format (e.g., "0-3,5,7-9") */
    token = strtok_r(buf, ",", &saveptr);
    while (token != NULL) {
        token = trim(token);

        /* Check for range */
        p = strchr(token, '-');
        if (p != NULL) {
            int start, end;
            *p = '\0';
            start = atoi(trim(token));
            end = atoi(trim(p + 1));
            for (int i = start; i <= end && i < 64; i++) {
                m |= (1ULL << i);
            }
        } else {
            int core = atoi(token);
            if (core >= 0 && core < 64) {
                m |= (1ULL << core);
            }
        }

        token = strtok_r(NULL, ",", &saveptr);
    }

    *mask = m;
    return DPI_SUCCESS;
}

int config_parse_port_list(const char *str, uint16_t *ports, uint16_t max_ports)
{
    char *token, *saveptr;
    char buf[256];
    uint16_t count = 0;

    if (str == NULL || ports == NULL || max_ports == 0) {
        return -DPI_EINVAL;
    }

    strncpy(buf, str, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';

    token = strtok_r(buf, ", ", &saveptr);
    while (token != NULL && count < max_ports) {
        ports[count++] = (uint16_t)atoi(trim(token));
        token = strtok_r(NULL, ", ", &saveptr);
    }

    return count;
}

int config_parse_size(const char *str, uint64_t *size)
{
    char *end;
    uint64_t value;

    if (str == NULL || size == NULL) {
        return -DPI_EINVAL;
    }

    value = strtoull(str, &end, 10);

    switch (*end) {
    case 'K':
    case 'k':
        value *= 1024;
        break;
    case 'M':
    case 'm':
        value *= 1024 * 1024;
        break;
    case 'G':
    case 'g':
        value *= 1024 * 1024 * 1024;
        break;
    case '\0':
        break;
    default:
        return -DPI_E_CONFIG_VALUE;
    }

    *size = value;
    return DPI_SUCCESS;
}

int config_parse_duration(const char *str, uint32_t *seconds)
{
    char *end;
    uint32_t value;

    if (str == NULL || seconds == NULL) {
        return -DPI_EINVAL;
    }

    value = strtoul(str, &end, 10);

    switch (*end) {
    case 's':
    case 'S':
        break;
    case 'm':
    case 'M':
        value *= 60;
        break;
    case 'h':
    case 'H':
        value *= 3600;
        break;
    case 'd':
    case 'D':
        value *= 86400;
        break;
    case '\0':
        break;
    default:
        return -DPI_E_CONFIG_VALUE;
    }

    *seconds = value;
    return DPI_SUCCESS;
}