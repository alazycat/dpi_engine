/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_yara.c - L1 YARA Rules Detection Stage
 */

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <yara.h>

#include "scan_yara.h"
#include "common/log.h"
#include "dpi_errno.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define SCAN_YARA_DIR_LEN       512
#define SCAN_YARA_MAX_FILES     1024   /**< Rule file load cap per directory */

/* ============================================================================
 * Internal State
 * ============================================================================ */

/* Single scan thread (file scan process main loop): no locking. */
static bool g_yara_ready;             /* yr_initialize() done */
static YR_COMPILER *g_compiler;       /* rules reference compiler arenas */
static YR_RULES *g_rules;
static uint32_t g_rule_count;
static char g_rules_dir[SCAN_YARA_DIR_LEN];
static uint32_t g_max_rules;
static uint32_t g_timeout_ms;         /* per-file scan budget (0 = unlimited) */

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

/* Compiler diagnostics (logging only): the error count comes from
 * yr_compiler_add_file's return value, which is the documented number
 * of errors. The callback's error_level uses libyara-internal values
 * (1 = error, 2 = warning) that are not part of the public headers. */
static void compile_cb(int error_level, const char *file_name,
                       int line_number, const YR_RULE *rule,
                       const char *message, void *user_data)
{
    (void)rule;
    (void)user_data;

    if (error_level == 1) {
        LOG_ERROR("YARA compile: %s:%d %s",
                  file_name != NULL ? file_name : "<inline>", line_number,
                  message);
    } else {
        LOG_WARN("YARA compile: %s:%d %s",
                 file_name != NULL ? file_name : "<inline>", line_number,
                 message);
    }
}

/* Scan callback: matching rules become "yara:<rule>" reasons and upgrade
 * the verdict to MALICIOUS (a YARA hit is a strong indicator by itself) */
static int scan_cb(YR_SCAN_CONTEXT *context, int message, void *message_data,
                   void *user_data)
{
    struct scan_file_result *result = user_data;

    (void)context;

    if (message == CALLBACK_MSG_RULE_MATCHING && message_data != NULL) {
        const YR_RULE *rule = message_data;
        char reason[SCAN_REASON_LEN];

        snprintf(reason, sizeof(reason), "yara:%s", rule->identifier);
        scan_result_add_reason(result, reason);

        /* First matching rule names the finding (joins the event log) */
        if (result->ti_label[0] == '\0') {
            snprintf(result->ti_label, sizeof(result->ti_label), "%s",
                     rule->identifier);
        }
        result->verdict = SCAN_VERDICT_MALICIOUS;
    }

    return CALLBACK_CONTINUE;
}

static int filter_yar(const struct dirent *entry)
{
    size_t len = strlen(entry->d_name);

    if (len > 4 && strcasecmp(entry->d_name + len - 4, ".yar") == 0) {
        return 1;
    }
    if (len > 5 && strcasecmp(entry->d_name + len - 5, ".yara") == 0) {
        return 1;
    }
    return 0;
}

/* Compile the "*.yar" files inside dir into a fresh rule set. On any
 * compile error the whole load fails and no outputs are produced
 * (reload keeps the old set). On success the caller owns the
 * compiler/rules pair. */
static int load_rules(const char *dir, uint32_t max_rules,
                      YR_COMPILER **out_compiler, YR_RULES **out_rules,
                      uint32_t *out_rule_count)
{
    struct dirent **files = NULL;
    YR_COMPILER *compiler = NULL;
    YR_RULES *rules = NULL;
    uint32_t errors_total = 0;
    uint32_t count = 0;
    int nfiles;
    int rc;
    int i;

    *out_compiler = NULL;
    *out_rules = NULL;
    *out_rule_count = 0;

    rc = yr_compiler_create(&compiler);
    if (rc != ERROR_SUCCESS) {
        LOG_WARN("YARA: compiler create failed (%d)", rc);
        return -DPI_ENOMEM;
    }
    yr_compiler_set_callback(compiler, compile_cb, NULL);

    nfiles = scandir(dir, &files, filter_yar, alphasort);
    if (nfiles < 0) {
        yr_compiler_destroy(compiler);
        return -DPI_EIO;
    }

    for (i = 0; i < nfiles && (uint32_t)i < SCAN_YARA_MAX_FILES; i++) {
        char path[SCAN_YARA_DIR_LEN];
        FILE *fp;

        snprintf(path, sizeof(path), "%s/%s", dir, files[i]->d_name);

        fp = fopen(path, "r");
        if (fp == NULL) {
            LOG_WARN("YARA: cannot open %s", path);
            free(files[i]);
            continue;
        }

        /* Each file gets its own namespace so identifiers never clash;
         * the return value is the number of compile errors */
        rc = yr_compiler_add_file(compiler, fp, "dpi", files[i]->d_name);
        fclose(fp);

        if (rc > 0) {
            errors_total += (uint32_t)rc;
            LOG_WARN("YARA: %d compile errors in %s", rc, files[i]->d_name);
        }
        free(files[i]);
    }
    for (; i < nfiles; i++) {
        free(files[i]);
    }
    free(files);

    if (errors_total > 0) {
        yr_compiler_destroy(compiler);
        return -DPI_EINVAL;
    }

    rc = yr_compiler_get_rules(compiler, &rules);
    if (rc != ERROR_SUCCESS) {
        yr_compiler_destroy(compiler);
        return -DPI_EIO;
    }

    /* Rules reference compiler-owned arenas: the caller must keep the
     * compiler alive as long as the rules are used */
    {
        YR_RULE *rule;

        yr_rules_foreach(rules, rule) {
            count++;
        }
    }

    if (max_rules > 0 && count > max_rules) {
        /* A hard per-rule cap would need incremental compilation; the
         * set loads whole and the excess is only reported */
        LOG_WARN("YARA: %u rules loaded, over the configured cap %u",
                 count, max_rules);
    }

    *out_compiler = compiler;
    *out_rules = rules;
    *out_rule_count = count;

    return DPI_SUCCESS;
}

/* ============================================================================
 * Interface Implementation
 * ============================================================================ */

int scan_yara_init(const char *rules_dir, uint32_t max_rules)
{
    YR_COMPILER *compiler = NULL;
    YR_RULES *rules = NULL;
    uint32_t count = 0;
    int rc;
    int ret;

    if (rules_dir == NULL || rules_dir[0] == '\0') {
        /* Not configured: stage stays registered but idle */
        g_rules_dir[0] = '\0';
        g_rules = NULL;
        g_rule_count = 0;
        return DPI_SUCCESS;
    }

    if (!g_yara_ready) {
        rc = yr_initialize();
        if (rc != ERROR_SUCCESS) {
            LOG_WARN("YARA: initialize failed (%d)", rc);
            return -DPI_EIO;
        }
        g_yara_ready = true;
    }

    ret = load_rules(rules_dir, max_rules, &compiler, &rules, &count);
    if (ret != DPI_SUCCESS) {
        LOG_WARN("YARA: rule load failed from %s (%s), stage disabled",
                 rules_dir, dpi_strerror(ret));
        g_rules_dir[0] = '\0';
        g_rules = NULL;
        g_rule_count = 0;
        return ret;
    }

    /* init owns a fresh engine: nothing to replace */
    snprintf(g_rules_dir, sizeof(g_rules_dir), "%s", rules_dir);
    g_max_rules = max_rules;
    g_compiler = compiler;
    g_rules = rules;
    g_rule_count = count;

    LOG_INFO("YARA: %u rules loaded from %s", g_rule_count, g_rules_dir);

    return DPI_SUCCESS;
}

void scan_yara_cleanup(void)
{
    if (g_rules != NULL) {
        yr_rules_destroy(g_rules);
        g_rules = NULL;
    }
    if (g_compiler != NULL) {
        yr_compiler_destroy(g_compiler);
        g_compiler = NULL;
    }
    if (g_yara_ready) {
        yr_finalize();
        g_yara_ready = false;
    }
    g_rule_count = 0;
    g_rules_dir[0] = '\0';
}

int scan_yara_reload(void)
{
    YR_COMPILER *compiler = NULL;
    YR_RULES *rules = NULL;
    uint32_t count = 0;
    int ret;

    if (!g_yara_ready) {
        return -DPI_EINVAL;
    }

    ret = load_rules(g_rules_dir, g_max_rules, &compiler, &rules, &count);
    if (ret != DPI_SUCCESS) {
        /* Keep the previously loaded set active (same policy as the TI
         * lists' hot reload) */
        LOG_WARN("YARA: reload failed, keeping previous rule set");
        return ret;
    }

    /* Swap in the new set, then release the previous pair */
    if (g_rules != NULL) {
        yr_rules_destroy(g_rules);
    }
    if (g_compiler != NULL) {
        yr_compiler_destroy(g_compiler);
    }
    g_compiler = compiler;
    g_rules = rules;
    g_rule_count = count;

    LOG_INFO("YARA: reloaded %u rules from %s", g_rule_count, g_rules_dir);

    return DPI_SUCCESS;
}

bool scan_yara_available(void)
{
    return g_yara_ready && g_rules != NULL && g_rule_count > 0;
}

uint32_t scan_yara_rule_count(void)
{
    return g_rule_count;
}

void scan_yara_set_timeout(uint32_t scan_timeout_ms)
{
    g_timeout_ms = scan_timeout_ms;
}

int scan_yara_run(const struct scan_file_ctx *ctx,
                  struct scan_file_result *result)
{
    int timeout_sec;
    int rc;

    if (ctx == NULL || result == NULL || ctx->path[0] == '\0') {
        return -DPI_EINVAL;
    }

    /* No rule set loaded (not configured / load failed): idle success,
     * the chain carries on with whatever earlier stages produced */
    if (!scan_yara_available()) {
        return DPI_SUCCESS;
    }

    /* YARA's own scan timeout in whole seconds (0 = unlimited): the
     * per-file millisecond budget rounds up. On timeout YARA aborts
     * the scan and we report -DPI_ETIMEOUT like L0 does */
    timeout_sec = (g_timeout_ms > 0) ? (int)((g_timeout_ms + 999) / 1000) : 0;

    rc = yr_rules_scan_file(g_rules, ctx->path, 0, scan_cb, result,
                            timeout_sec);

    switch (rc) {
    case ERROR_SUCCESS:
        return DPI_SUCCESS;
    case ERROR_SCAN_TIMEOUT:
        return -DPI_ETIMEOUT;
    case ERROR_COULD_NOT_OPEN_FILE:
    case ERROR_COULD_NOT_MAP_FILE:
        return -DPI_EIO;
    default:
        LOG_WARN("YARA scan error on %s (%d)", ctx->path, rc);
        return -DPI_EIO;
    }
}
