/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_yara.h - L1 YARA Rules Detection Stage
 *
 * Compiles the rule files ("*.yar" inside <rules_dir>) into one
 * YR_RULES set at startup (and on SIGHUP hot reload) and matches
 * restored files against it as the second stage of the chain (after
 * L0). A match is a strong indicator: it upgrades the verdict to
 * MALICIOUS and records the rule name as a reason (scan.h stage
 * contract).
 *
 * Rule files must be named *.yar; each file becomes its own namespace.
 * An empty/unset rules directory leaves the stage registered but idle
 * (available() == false, run() succeeds without matching).
 */

#ifndef SCAN_YARA_H
#define SCAN_YARA_H

#include <stdbool.h>
#include <stdint.h>

#include "scan.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Initialize YARA and compile the rule set
 *
 * Per the pipeline's failure policy, a rules directory that cannot be
 * loaded disables only the YARA stage (warn, stage stays registered but
 * idle): this call succeeds unless allocation fails. rules_dir NULL or
 * empty = stage stays idle.
 *
 * @param rules_dir Directory holding *.yar rule files (may be NULL)
 * @param max_rules Load cap for total compiled rules; 0 = unlimited
 * @return DPI_SUCCESS or negative dpi_errno
 */
int scan_yara_init(const char *rules_dir, uint32_t max_rules);

/**
 * @brief Free the compiled rules and the YARA engine
 */
void scan_yara_cleanup(void);

/**
 * @brief Re-compile the rule set (SIGHUP hot reload)
 *
 * On failure the previously loaded rule set is kept active.
 *
 * @return DPI_SUCCESS or negative dpi_errno
 */
int scan_yara_reload(void);

/**
 * @brief Whether a non-empty rule set is loaded
 */
bool scan_yara_available(void);

/**
 * @brief Number of compiled rules
 */
uint32_t scan_yara_rule_count(void);

/**
 * @brief Set the per-file scan budget
 *
 * Rounds up to whole seconds for YARA's own scan timeout (0 = unlimited).
 * Call together with scan_l0_set_config to share scan_timeout_ms.
 */
void scan_yara_set_timeout(uint32_t scan_timeout_ms);

/**
 * @brief L1 stage: match the restored file against the rule set
 *
 * Scan stage contract (scan.h). Matching rules are appended as
 * "yara:<rule>" reasons and the verdict is upgraded to MALICIOUS
 * (yara_rules_dir unset -> idle success). On YARA's scan timeout
 * returns -DPI_ETIMEOUT with partial results kept.
 *
 * @param ctx File context (path)
 * @param result Result to fill (reasons/verdict/ti_label)
 * @return DPI_SUCCESS or negative dpi_errno
 */
int scan_yara_run(const struct scan_file_ctx *ctx,
                  struct scan_file_result *result);

#ifdef __cplusplus
}
#endif

#endif /* SCAN_YARA_H */
