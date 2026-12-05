/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ids_vars.h - Snort/Suricata Variables ($HOME_NET, $HTTP_PORTS, ...)
 *
 * Design: docs/IDS_RULES.md §9
 *
 * Measured on ET Open, 7.7% of the ruleset was skipped purely because the
 * header referenced $HOME_NET / $EXTERNAL_NET, so this is the cheapest
 * coverage win available. What is supported:
 *
 *   snort.conf style   var / ipvar / portvar NAME VALUE   (one per line)
 *   suricata.yaml      only the address-groups: and port-groups: maps,
 *                      one-line scalar values (no full YAML parser)
 *   rule usage         $NAME, !$NAME, and nested $A whose value uses $B
 *                      (expanded with a depth cap so cycles terminate)
 *
 * A variable's value is kept as *text* and expanded by re-running the same
 * address/port parsers the literal headers use, so "[10.0.0.0/8,
 * !10.1.0.0/16]" means exactly what it means in a rule.
 *
 * Undefined variables are not silently treated as "any": the rule is
 * skipped and the coverage report names it, because a rule that stops
 * constraining its addresses would match traffic it was never meant to.
 */

#ifndef IDS_VARS_H
#define IDS_VARS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

#define IDS_VARS_MAX      64    /**< Variables per rule set */
#define IDS_VARS_NAME_LEN 32
#define IDS_VARS_VAL_LEN  256
#define IDS_VARS_DEPTH    4     /**< Nested expansion depth */

/** One NAME -> text-value pair */
struct ids_var {
    char name[IDS_VARS_NAME_LEN];   /**< Without the '$' */
    char value[IDS_VARS_VAL_LEN];   /**< Raw text, may itself use $VAR */
    bool is_port;                   /**< portvar/port-groups (for reporting) */
};

/** Variable table (owned by the caller, borrowed by a rule set) */
struct ids_vars {
    struct ids_var items[IDS_VARS_MAX];
    uint32_t count;
};

/** @brief Create an empty table (free with ids_vars_free) */
struct ids_vars *ids_vars_create(void);

/** @brief Release a table (NULL is a no-op) */
void ids_vars_free(struct ids_vars *vars);

/**
 * @brief Define or redefine a variable
 *
 * Quotes and surrounding whitespace are stripped from @p value, so both
 * `var HOME_NET "192.168.0.0/16"` and `HOME_NET: "[192.168.0.0/16]"` end
 * up with the same text.
 *
 * @param name Name without the leading '$'
 * @param value Text value (not expanded yet)
 * @param is_port Mark it as a port group (only used in reports)
 * @return DPI_SUCCESS, -DPI_EINVAL (bad name/value), -DPI_ENOMEM (table full)
 */
int ids_vars_set(struct ids_vars *vars, const char *name, const char *value,
                 bool is_port);

/**
 * @brief Look a variable up
 * @return Raw text value, or NULL when undefined
 */
const char *ids_vars_get(const struct ids_vars *vars, const char *name);

/**
 * @brief Load Snort-style definitions from a file
 *
 * Accepted lines: `var NAME VALUE`, `ipvar NAME VALUE`,
 * `portvar NAME VALUE`; '#' starts a comment; indentation is ignored.
 * Anything else is counted in @p ignored (a snort.conf has plenty of
 * unrelated directives - ignoring them is the point).
 *
 * @return DPI_SUCCESS, -DPI_ENOENT/-DPI_EIO, or -DPI_EINVAL when the file
 *         has no variable definitions at all
 */
int ids_vars_load_snort(struct ids_vars *vars, const char *path,
                        uint32_t *ignored);

/**
 * @brief Load the vars from a suricata.yaml
 *
 * Only `address-groups:` and `port-groups:` are read, one `KEY: value`
 * scalar per line (quoted or not). This is deliberately not a YAML parser:
 * it covers the two sections that matter for rule headers and ignores the
 * rest, which keeps the dependency surface at zero.
 *
 * @return DPI_SUCCESS, -DPI_ENOENT/-DPI_EIO, or -DPI_EINVAL when neither
 *         section was found
 */
int ids_vars_load_yaml(struct ids_vars *vars, const char *path,
                      uint32_t *ignored);

/**
 * @brief Expand a "$NAME" reference into text
 *
 * Nested references are expanded up to IDS_VARS_DEPTH; the result is what
 * the address/port parsers concatenate with literal parts.
 *
 * @param ref Reference text (leading '$' optional)
 * @param out Output buffer
 * @param out_size Capacity
 * @return DPI_SUCCESS, -DPI_ENOENT (undefined), -DPI_EINVAL (cycle/too
 *         deep/overflow)
 */
int ids_vars_expand(const struct ids_vars *vars, const char *ref, char *out,
                    size_t out_size);

#ifdef __cplusplus
}
#endif

#endif /* IDS_VARS_H */
