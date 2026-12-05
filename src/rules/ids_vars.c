/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ids_vars.c - Snort/Suricata Variables
 *
 * Values are stored as text and expanded textually: the rule header parser
 * then treats the expansion exactly like a literal, which is how
 * "[10.0.0.0/8, !10.1.0.0/16]" keeps its meaning. Expansion walks nested
 * references with a depth cap, so a cycle ($A -> $B -> $A) terminates as
 * an error instead of recursing.
 */

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ids_vars.h"

/* ============================================================================
 * Table
 * ============================================================================ */

struct ids_vars *ids_vars_create(void)
{
    return calloc(1, sizeof(struct ids_vars));
}

void ids_vars_free(struct ids_vars *vars)
{
    free(vars);
}

static bool name_ok(const char *name)
{
    size_t i;
    size_t len;

    if (name == NULL) {
        return false;
    }
    len = strlen(name);
    if (len == 0 || len >= IDS_VARS_NAME_LEN) {
        return false;
    }
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name[i];

        if (!isalnum(c) && c != '_' && c != '-' && c != '.') {
            return false;
        }
    }
    return true;
}

/** Strip surrounding whitespace and one layer of quotes */
static void clean_value(const char *in, char *out, size_t out_size)
{
    size_t len;

    while (*in == ' ' || *in == '\t') {
        in++;
    }
    snprintf(out, out_size, "%s", in);
    len = strlen(out);
    while (len > 0 && (out[len - 1] == ' ' || out[len - 1] == '\t' ||
                       out[len - 1] == '\r' || out[len - 1] == '\n')) {
        out[--len] = '\0';
    }
    if (len >= 2 && ((out[0] == '"' && out[len - 1] == '"') ||
                     (out[0] == '\'' && out[len - 1] == '\''))) {
        memmove(out, out + 1, len - 2);
        out[len - 2] = '\0';
    }
}

int ids_vars_set(struct ids_vars *vars, const char *name, const char *value,
                 bool is_port)
{
    uint32_t i;

    if (vars == NULL || !name_ok(name) || value == NULL) {
        return -DPI_EINVAL;
    }

    for (i = 0; i < vars->count; i++) {
        if (strcmp(vars->items[i].name, name) == 0) {
            clean_value(value, vars->items[i].value,
                        sizeof(vars->items[i].value));
            vars->items[i].is_port = is_port;
            return DPI_SUCCESS;
        }
    }
    if (vars->count >= IDS_VARS_MAX) {
        return -DPI_ENOMEM;
    }
    snprintf(vars->items[vars->count].name, IDS_VARS_NAME_LEN, "%s", name);
    clean_value(value, vars->items[vars->count].value,
                sizeof(vars->items[vars->count].value));
    vars->items[vars->count].is_port = is_port;
    vars->count++;
    return DPI_SUCCESS;
}

const char *ids_vars_get(const struct ids_vars *vars, const char *name)
{
    uint32_t i;

    if (vars == NULL || name == NULL) {
        return NULL;
    }
    for (i = 0; i < vars->count; i++) {
        if (strcmp(vars->items[i].name, name) == 0) {
            return vars->items[i].value;
        }
    }
    return NULL;
}

/* ============================================================================
 * Expansion
 * ============================================================================ */

/** Expand @p text, replacing $NAME with its (recursively expanded) value */
static int expand_text(const struct ids_vars *vars, const char *text,
                       char *out, size_t out_size, unsigned depth)
{
    size_t used = 0;

    if (depth > IDS_VARS_DEPTH) {
        return -DPI_EINVAL;             /* cycle or absurd nesting */
    }

    while (*text != '\0') {
        if (*text != '$') {
            if (used + 1 >= out_size) {
                return -DPI_EINVAL;
            }
            out[used++] = *text++;
            continue;
        }
        {
            char name[IDS_VARS_NAME_LEN];
            size_t n = 0;
            const char *value;
            char expanded[IDS_VARS_VAL_LEN];

            text++;                     /* skip '$' */
            if (*text == '{') {         /* ${NAME} form */
                text++;
                while (*text != '\0' && *text != '}' &&
                       n + 1 < sizeof(name)) {
                    name[n++] = *text++;
                }
                if (*text == '}') {
                    text++;
                }
            } else {
                while (*text != '\0' &&
                       (isalnum((unsigned char)*text) || *text == '_' ||
                        *text == '-' || *text == '.') &&
                       n + 1 < sizeof(name)) {
                    name[n++] = *text++;
                }
            }
            name[n] = '\0';
            if (n == 0) {
                return -DPI_EINVAL;     /* a lone '$' */
            }
            value = ids_vars_get(vars, name);
            if (value == NULL) {
                return -DPI_ENOENT;
            }
            if (expand_text(vars, value, expanded, sizeof(expanded),
                            depth + 1) != DPI_SUCCESS) {
                return -DPI_EINVAL;
            }
            {
                size_t vlen = strlen(expanded);

                if (used + vlen >= out_size) {
                    return -DPI_EINVAL;
                }
                memcpy(out + used, expanded, vlen);
                used += vlen;
            }
        }
    }
    out[used] = '\0';
    return DPI_SUCCESS;
}

int ids_vars_expand(const struct ids_vars *vars, const char *ref, char *out,
                    size_t out_size)
{
    if (vars == NULL || ref == NULL || out == NULL || out_size == 0) {
        return -DPI_EINVAL;
    }
    if (ref[0] != '$') {
        return -DPI_EINVAL;
    }
    return expand_text(vars, ref, out, out_size, 0);
}

/* ============================================================================
 * File Loading
 * ============================================================================ */

/** Trim leading/trailing whitespace in place; returns the new start */
static char *trim(char *s)
{
    size_t len;

    while (*s == ' ' || *s == '\t') {
        s++;
    }
    len = strlen(s);
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t' ||
                       s[len - 1] == '\r' || s[len - 1] == '\n')) {
        s[--len] = '\0';
    }
    return s;
}

int ids_vars_load_snort(struct ids_vars *vars, const char *path,
                        uint32_t *ignored)
{
    FILE *fp;
    char line[512];
    uint32_t found = 0;

    if (vars == NULL || path == NULL || path[0] == '\0') {
        return -DPI_EINVAL;
    }
    fp = fopen(path, "r");
    if (fp == NULL) {
        return -DPI_ENOENT;
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        char *p = trim(line);
        char *kind;
        char *name;
        char *value;

        if (p[0] == '\0' || p[0] == '#') {
            continue;
        }
        /* "var NAME VALUE" / "ipvar NAME VALUE" / "portvar NAME VALUE" */
        kind = p;
        name = strchr(p, ' ');
        if (name == NULL) {
            if (ignored != NULL) {
                (*ignored)++;
            }
            continue;
        }
        *name++ = '\0';
        name = trim(name);
        if (strcmp(kind, "var") != 0 && strcmp(kind, "ipvar") != 0 &&
            strcmp(kind, "portvar") != 0) {
            if (ignored != NULL) {
                (*ignored)++;
            }
            continue;
        }
        value = strchr(name, ' ');
        if (value == NULL) {
            if (ignored != NULL) {
                (*ignored)++;
            }
            continue;
        }
        *value++ = '\0';
        if (ids_vars_set(vars, name, trim(value),
                         strcmp(kind, "portvar") == 0) == DPI_SUCCESS) {
            found++;
        }
    }
    fclose(fp);
    return (found > 0) ? DPI_SUCCESS : -DPI_EINVAL;
}

int ids_vars_load_yaml(struct ids_vars *vars, const char *path,
                       uint32_t *ignored)
{
    FILE *fp;
    char line[512];
    int section = 0;                /* 1 = address-groups, 2 = port-groups */
    unsigned section_indent = 0;
    uint32_t found = 0;

    if (vars == NULL || path == NULL || path[0] == '\0') {
        return -DPI_EINVAL;
    }
    fp = fopen(path, "r");
    if (fp == NULL) {
        return -DPI_ENOENT;
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        char *p = trim(line);
        char *colon;
        unsigned indent = 0;

        while (line[indent] == ' ' || line[indent] == '\t') {
            indent++;
        }
        if (p[0] == '\0' || p[0] == '#') {
            continue;
        }

        /* The two sections live under "vars:" (indented), so they are
         * recognised at any indentation; a key at the same or shallower
         * indentation ends the block. */
        if (strncmp(p, "address-groups:", 15) == 0) {
            section = 1;
            section_indent = indent;
            continue;
        }
        if (strncmp(p, "port-groups:", 12) == 0) {
            section = 2;
            section_indent = indent;
            continue;
        }
        if (section == 0) {
            continue;
        }
        if (indent <= section_indent) {
            section = 0;            /* left the block */
            continue;
        }
        colon = strchr(p, ':');
        if (colon == NULL) {
            if (ignored != NULL) {
                (*ignored)++;
            }
            continue;
        }
        *colon++ = '\0';
        if (ids_vars_set(vars, trim(p), trim(colon), section == 2) ==
            DPI_SUCCESS) {
            found++;
        } else if (ignored != NULL) {
            (*ignored)++;
        }
    }
    fclose(fp);
    return (found > 0) ? DPI_SUCCESS : -DPI_EINVAL;
}
