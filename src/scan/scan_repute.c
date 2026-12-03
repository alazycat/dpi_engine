/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_repute.c - Local Hash Reputation Lists (L0)
 *
 * A list file may mix MD5 and SHA256 lines: 32-hex lines go to the
 * list's MD5 table, 64-hex lines to its SHA256 table (dpi_hash requires
 * a fixed key length, hence two tables per list).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>

#include "scan_repute.h"
#include "common/hash.h"
#include "common/log.h"
#include "dpi_errno.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define TI_LINE_MAX         256
#define TI_MD5_KEY_LEN      33   /* 32 hex + NUL */
#define TI_SHA256_KEY_LEN   65   /* 64 hex + NUL */

/* ============================================================================
 * Internal State
 * ============================================================================ */

/* Single-threaded scan process: no locking */
struct ti_list {
    dpi_hash_t *md5;            /* key = 32-char lowercase hex + NUL */
    dpi_hash_t *sha256;         /* key = 64-char lowercase hex + NUL */
    uint32_t md5_entries;
    uint32_t sha256_entries;
    char **labels;              /* owned label strings */
    uint32_t label_count;
    char path[512];
    bool configured;
};

static struct ti_list g_black;
static struct ti_list g_white;
static uint32_t g_max_entries = 100000;

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

static void hex_lower(char *s, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) {
        s[i] = (char)tolower((unsigned char)s[i]);
    }
}

static void ti_list_reset(struct ti_list *list)
{
    uint32_t i;

    if (list->md5 != NULL) {
        dpi_hash_destroy(list->md5);
        list->md5 = NULL;
    }
    if (list->sha256 != NULL) {
        dpi_hash_destroy(list->sha256);
        list->sha256 = NULL;
    }
    for (i = 0; i < list->label_count; i++) {
        free(list->labels[i]);
    }
    free(list->labels);
    list->labels = NULL;
    list->label_count = 0;
    list->md5_entries = 0;
    list->sha256_entries = 0;
}

static char *ti_list_add_label(struct ti_list *list, const char *label)
{
    char **grown;
    char *copy;

    grown = realloc(list->labels,
                    (list->label_count + 1) * sizeof(char *));
    if (grown == NULL) {
        return NULL;
    }
    list->labels = grown;

    copy = strdup(label);
    if (copy == NULL) {
        return NULL;
    }
    list->labels[list->label_count++] = copy;

    return copy;
}

static dpi_hash_t *ti_table_create(uint32_t key_len)
{
    hash_config_t cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.entries = g_max_entries > 0 ? g_max_entries : 1;
    cfg.key_len = key_len;
    cfg.socket_id = -1;

    return dpi_hash_create(&cfg);
}

/**
 * @brief Load one list file, splitting lines into its two tables
 * @return DPI_SUCCESS (also when the file is absent: lookup just yields
 *         no hits, per the design's failure policy), negative on fatal error
 */
static int ti_list_load(struct ti_list *list)
{
    FILE *fp;
    char line[TI_LINE_MAX];

    if (!list->configured) {
        return DPI_SUCCESS;
    }

    list->md5 = ti_table_create(TI_MD5_KEY_LEN);
    list->sha256 = ti_table_create(TI_SHA256_KEY_LEN);
    if (list->md5 == NULL || list->sha256 == NULL) {
        LOG_ERROR("Scan repute: cannot create TI tables for %s", list->path);
        return -DPI_ENOMEM;
    }

    fp = fopen(list->path, "r");
    if (fp == NULL) {
        /* Missing/unreadable list disables only the lookup (design §8) */
        LOG_WARN("Scan repute: cannot open TI list %s: %s",
                 list->path, strerror(errno));
        return DPI_SUCCESS;
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        char key[TI_SHA256_KEY_LEN];
        char *p = line;
        char *label;
        char *end;
        char *label_copy;
        size_t key_len;
        dpi_hash_t *table;
        uint32_t *counter;

        while (*p == ' ' || *p == '\t') {
            p++;
        }
        if (*p == '#' || *p == '\n' || *p == '\0') {
            continue;
        }

        /* First token = hash hex, second token = label */
        end = p;
        while (*end != '\0' && *end != ' ' && *end != '\t' &&
               *end != '\n' && *end != '\r') {
            end++;
        }
        key_len = (size_t)(end - p);
        if (key_len == TI_MD5_KEY_LEN - 1) {
            table = list->md5;
            counter = &list->md5_entries;
        } else if (key_len == TI_SHA256_KEY_LEN - 1) {
            table = list->sha256;
            counter = &list->sha256_entries;
        } else {
            continue;  /* not a supported hash length */
        }

        memcpy(key, p, key_len);
        key[key_len] = '\0';
        hex_lower(key, key_len);

        p = end;
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        label = p;
        end = label;
        while (*end != '\0' && *end != '\n' && *end != '\r') {
            end++;
        }
        *end = '\0';
        if (*label == '\0') {
            continue;
        }

        if (*counter >= g_max_entries) {
            LOG_WARN("Scan repute: TI list %s table exceeds max_entries=%u, "
                     "truncating", list->path, g_max_entries);
            break;
        }

        label_copy = ti_list_add_label(list, label);
        if (label_copy == NULL) {
            fclose(fp);
            return -DPI_ENOMEM;
        }

        if (dpi_hash_add(table, key, label_copy) == DPI_SUCCESS) {
            (*counter)++;
        } else {
            /* Duplicate key: keep the first occurrence */
            list->label_count--;
            free(label_copy);
        }
    }

    fclose(fp);

    LOG_INFO("Scan repute: loaded %s: md5=%u sha256=%u",
             list->path, list->md5_entries, list->sha256_entries);

    return DPI_SUCCESS;
}

/* ============================================================================
 * Interface Implementation
 * ============================================================================ */

int scan_repute_init(const char *blacklist_path, const char *whitelist_path,
                     uint32_t max_entries)
{
    int ret;

    g_max_entries = max_entries > 0 ? max_entries : 1;

    memset(&g_black, 0, sizeof(g_black));
    memset(&g_white, 0, sizeof(g_white));

    if (blacklist_path != NULL && blacklist_path[0] != '\0') {
        snprintf(g_black.path, sizeof(g_black.path), "%s", blacklist_path);
        g_black.configured = true;
    }
    if (whitelist_path != NULL && whitelist_path[0] != '\0') {
        snprintf(g_white.path, sizeof(g_white.path), "%s", whitelist_path);
        g_white.configured = true;
    }

    ret = ti_list_load(&g_black);
    if (ret != DPI_SUCCESS) {
        ti_list_load(&g_white);
        return ret;
    }

    return ti_list_load(&g_white);
}

void scan_repute_cleanup(void)
{
    ti_list_reset(&g_black);
    ti_list_reset(&g_white);
    g_black.configured = false;
    g_white.configured = false;
}

int scan_repute_reload(void)
{
    int ret;

    ti_list_reset(&g_black);
    ti_list_reset(&g_white);

    ret = ti_list_load(&g_black);
    if (ret != DPI_SUCCESS) {
        ti_list_load(&g_white);
        return ret;
    }

    return ti_list_load(&g_white);
}

scan_ti_hit_t scan_repute_check(const char *md5_hex, const char *sha256_hex,
                                const char **label_out)
{
    void *value;

    if (label_out != NULL) {
        *label_out = NULL;
    }

    if (g_black.md5 != NULL && md5_hex != NULL && md5_hex[0] != '\0' &&
        dpi_hash_lookup(g_black.md5, md5_hex, &value) == DPI_SUCCESS) {
        if (label_out != NULL) {
            *label_out = (const char *)value;
        }
        return SCAN_TI_BLACK;
    }
    if (g_black.sha256 != NULL && sha256_hex != NULL &&
        sha256_hex[0] != '\0' &&
        dpi_hash_lookup(g_black.sha256, sha256_hex, &value) == DPI_SUCCESS) {
        if (label_out != NULL) {
            *label_out = (const char *)value;
        }
        return SCAN_TI_BLACK;
    }

    if (g_white.md5 != NULL && md5_hex != NULL && md5_hex[0] != '\0' &&
        dpi_hash_lookup(g_white.md5, md5_hex, &value) == DPI_SUCCESS) {
        if (label_out != NULL) {
            *label_out = (const char *)value;
        }
        return SCAN_TI_WHITE;
    }
    if (g_white.sha256 != NULL && sha256_hex != NULL &&
        sha256_hex[0] != '\0' &&
        dpi_hash_lookup(g_white.sha256, sha256_hex, &value) == DPI_SUCCESS) {
        if (label_out != NULL) {
            *label_out = (const char *)value;
        }
        return SCAN_TI_WHITE;
    }

    return SCAN_TI_NONE;
}

void scan_repute_get_stats(struct scan_repute_stats *out)
{
    if (out == NULL) {
        return;
    }
    out->black_md5 = g_black.md5_entries;
    out->black_sha256 = g_black.sha256_entries;
    out->white_md5 = g_white.md5_entries;
    out->white_sha256 = g_white.sha256_entries;
}
