/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_ids.c - IDS Rules over Restored Files (scan stage)
 *
 * One read of the file, one pass of the rule set's automatons, a reason per
 * matching rule. The reason text is "ids:<sid>" (the message itself is not
 * repeated in every event - the collector resolves sid -> msg from the rule
 * file it already has), matching the "one reason per rule" convention the
 * L3 DLP stage uses.
 *
 * The file cap and the deadline exist for the same reason as in L3: a
 * restored file is attacker-influenced input, and the scan process must not
 * be stalled by one huge artifact.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "scan_ids.h"
#include "rules/ids_rule.h"
#include "rules/ids_vars.h"
#include "common/log.h"
#include "common/utils.h"

#define IDS_READ_BUF        (64 * 1024)
#define IDS_REASON_MAX      SCAN_REASON_LEN

static struct ids_ruleset *s_rules;
static struct ids_vars *s_vars;
/* Kept so a reload can rebuild the rule set from the same file */
static char s_rules_path[512];
static struct scan_ids_stats s_stats;
static uint32_t s_max_bytes;
static uint32_t s_max_hits;
static bool s_flag_suspicious;
static uint32_t s_timeout_ms;

static uint64_t now_us(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)(ts.tv_nsec / 1000);
}

int scan_ids_init(const struct scan_ids_config *cfg)
{
    struct ids_load_stats load_stats;

    scan_ids_cleanup();
    if (cfg == NULL || cfg->rules_file == NULL || cfg->rules_file[0] == '\0') {
        return DPI_SUCCESS;             /* disabled by configuration */
    }

    if (cfg->vars_file != NULL && cfg->vars_file[0] != '\0') {
        uint32_t ignored = 0;

        s_vars = ids_vars_create();
        if (s_vars != NULL &&
            ids_vars_load_snort(s_vars, cfg->vars_file, &ignored) !=
                DPI_SUCCESS) {
            LOG_WARN("Scan IDS: cannot use variables from %s, continuing "
                     "without them", cfg->vars_file);
            ids_vars_free(s_vars);
            s_vars = NULL;
        }
    }

    memset(&load_stats, 0, sizeof(load_stats));
    snprintf(s_rules_path, sizeof(s_rules_path), "%s", cfg->rules_file);
    s_rules = ids_ruleset_load_vars(cfg->rules_file, s_vars, &load_stats);
    if (s_rules == NULL || ids_ruleset_count(s_rules) == 0) {
        LOG_ERROR("Scan IDS: nothing usable in %s (%u skipped)",
                  cfg->rules_file, load_stats.rules_skipped);
        ids_ruleset_free(s_rules);
        s_rules = NULL;
        return -DPI_EINVAL;
    }

    s_max_bytes = (cfg->max_bytes > 0) ? cfg->max_bytes
                                       : SCAN_IDS_BYTES_DEFAULT;
    s_max_hits = (cfg->max_hits > 0) ? cfg->max_hits : 64;
    s_flag_suspicious = cfg->flag_suspicious;
    s_timeout_ms = cfg->scan_timeout_ms;

    s_stats.rules_loaded = load_stats.rules_loaded;
    s_stats.rules_skipped = load_stats.rules_skipped;

    LOG_INFO("Scan IDS: %u rule(s) loaded, %u skipped, max_bytes=%u",
             load_stats.rules_loaded, load_stats.rules_skipped, s_max_bytes);
    return DPI_SUCCESS;
}

int scan_ids_reload(void)
{
    struct ids_load_stats load_stats;
    struct ids_ruleset *fresh;

    if (s_rules == NULL || s_rules_path[0] == '\0') {
        return -DPI_EINVAL;         /* stage not enabled */
    }
    memset(&load_stats, 0, sizeof(load_stats));
    fresh = ids_ruleset_load_vars(s_rules_path, s_vars, &load_stats);
    if (fresh == NULL || ids_ruleset_count(fresh) == 0) {
        /* Keep the working rule set: a broken file must not disable the
         * stage silently. */
        ids_ruleset_free(fresh);
        LOG_ERROR("Scan IDS: reload failed, keeping the current rule set");
        return -DPI_EINVAL;
    }
    ids_ruleset_free(s_rules);
    s_rules = fresh;
    s_stats.rules_loaded = load_stats.rules_loaded;
    s_stats.rules_skipped = load_stats.rules_skipped;
    LOG_INFO("Scan IDS: reloaded %u rule(s) (%u skipped)",
             load_stats.rules_loaded, load_stats.rules_skipped);
    return DPI_SUCCESS;
}

void scan_ids_cleanup(void)
{
    ids_ruleset_free(s_rules);
    s_rules = NULL;
    ids_vars_free(s_vars);
    s_vars = NULL;
    s_rules_path[0] = '\0';
    memset(&s_stats, 0, sizeof(s_stats));
    s_max_bytes = 0;
    s_max_hits = 0;
    s_flag_suspicious = false;
    s_timeout_ms = 0;
}

bool scan_ids_available(void)
{
    return s_rules != NULL;
}

uint32_t scan_ids_rule_count(void)
{
    return ids_ruleset_count(s_rules);
}

int scan_ids_run(const struct scan_file_ctx *ctx,
                 struct scan_file_result *result)
{
    struct ids_match_hit hits[IDS_MAX_ALERTS];
    struct ids_packet pkt;
    uint8_t *buf;
    size_t total = 0;
    uint64_t deadline_us = 0;
    int matched;
    int fd;
    int i;
    int emitted = 0;

    if (ctx == NULL || result == NULL) {
        return -DPI_EINVAL;
    }
    if (s_rules == NULL) {
        return DPI_SUCCESS;
    }

    buf = malloc(s_max_bytes);
    if (buf == NULL) {
        s_stats.errors++;
        return DPI_SUCCESS;
    }

    fd = open(ctx->path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        free(buf);
        s_stats.errors++;
        return DPI_SUCCESS;
    }

    if (s_timeout_ms > 0) {
        deadline_us = now_us() + (uint64_t)s_timeout_ms * 1000ull;
    }

    while (total < s_max_bytes) {
        size_t want = s_max_bytes - total;
        ssize_t n;

        if (want > IDS_READ_BUF) {
            want = IDS_READ_BUF;
        }
        n = read(fd, buf + total, want);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            s_stats.errors++;
            break;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
        if (deadline_us != 0 && now_us() > deadline_us) {
            s_stats.timeouts++;
            break;
        }
    }
    close(fd);

    if (total == s_max_bytes) {
        s_stats.truncated++;
    }
    s_stats.files_scanned++;
    s_stats.bytes_scanned += total;

    if (total == 0) {
        free(buf);
        return DPI_SUCCESS;
    }

    /* Flow identity from the restore event. direction 0 = download, i.e.
     * the file travelled server -> client, so a rule that says
     * "-> $HOME_NET" is evaluated with to_server=false. */
    memset(&pkt, 0, sizeof(pkt));
    pkt.payload = buf;
    pkt.len = total;
    pkt.ip_proto = ctx->ip_proto;
    pkt.src_port = ctx->src_port;
    pkt.dst_port = ctx->dst_port;
    pkt.src_ip = ctx->src_ip;
    pkt.dst_ip = ctx->dst_ip;
    pkt.direction_known = (ctx->src_ip != 0 && ctx->dst_ip != 0);
    pkt.to_server = (ctx->direction == 1);

    matched = ids_ruleset_match(s_rules, &pkt, hits,
                                (s_max_hits < IDS_MAX_ALERTS) ? s_max_hits
                                                              : IDS_MAX_ALERTS);
    if (matched > 0) {
        for (i = 0; i < matched; i++) {
            char reason[IDS_REASON_MAX];

            snprintf(reason, sizeof(reason), "ids:%u", hits[i].sid);
            scan_result_add_reason(result, reason);
            emitted++;
        }
        result->ids_hits = (uint32_t)matched;
        s_stats.hits_total += (uint64_t)matched;
        s_stats.files_with_hits++;
        if (s_flag_suspicious && result->verdict < SCAN_VERDICT_SUSPICIOUS) {
            result->verdict = SCAN_VERDICT_SUSPICIOUS;
        }
    }

    free(buf);
    return DPI_SUCCESS;
}

void scan_ids_get_stats(struct scan_ids_stats *out)
{
    if (out == NULL) {
        return;
    }
    *out = s_stats;
}
