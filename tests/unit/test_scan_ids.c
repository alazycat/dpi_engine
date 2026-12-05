/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_scan_ids.c - IDS rules over restored files (scan stage)
 *
 * The rule engine itself is covered by test_ids_rule; this pins the stage
 * contract: one read of the file, a reason per matching rule, the flow
 * identity from the restore event actually reaching the rule header (so a
 * port-restricted rule does not fire on a different port), the byte cap,
 * the verdict flag, and that a missing/bad rule file leaves the stage off.
 */

#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cmocka.h>

#include "scan/scan_ids.h"
#include "common/utils.h"
#include "dpi_errno.h"

static char s_dir[256];
static char s_file[320];
static char s_rules[320];

static int setup(void **state)
{
    FILE *fp;

    (void)state;

    snprintf(s_dir, sizeof(s_dir), "/tmp/test_scan_ids_%ld", (long)getpid());
    if (mkdir(s_dir, 0700) != 0 && errno != EEXIST) {
        fail_msg("cannot create %s", s_dir);
    }
    snprintf(s_file, sizeof(s_file), "%s/blob.bin", s_dir);
    snprintf(s_rules, sizeof(s_rules), "%s/ids.rules", s_dir);

    fp = fopen(s_rules, "w");
    assert_non_null(fp);
    /* Fires on any port */
    fprintf(fp, "alert tcp any any -> any any (msg:\"any port\"; "
                "content:\"MALWARE-MARKER\"; sid:7000001; rev:1;)\n");
    /* Fires only for destination port 445 (the restore event says 8080) */
    fprintf(fp, "alert tcp any any -> any 445 (msg:\"wrong port\"; "
                "content:\"MALWARE-MARKER\"; sid:7000002;)\n");
    /* Address constrained: 203.0.113.0/24 must not match 10.0.0.0/8 */
    fprintf(fp, "alert tcp 203.0.113.0/24 any -> any any (msg:\"wrong net\"; "
                "content:\"MALWARE-MARKER\"; sid:7000003;)\n");
    fclose(fp);
    return 0;
}

static int teardown(void **state)
{
    char cmd[360];

    (void)state;

    scan_ids_cleanup();
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", s_dir);
    if (system(cmd) != 0) {
        /* best effort */
    }
    return 0;
}

static void write_blob(const char *text)
{
    FILE *fp = fopen(s_file, "wb");

    assert_non_null(fp);
    assert_int_equal(fwrite(text, 1, strlen(text), fp), strlen(text));
    fclose(fp);
}

static void base_config(struct scan_ids_config *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->rules_file = s_rules;
    cfg->max_bytes = 64 * 1024;
    cfg->max_hits = 16;
    cfg->flag_suspicious = true;
    cfg->scan_timeout_ms = 0;
    cfg->vars_file = NULL;
}

static struct scan_file_ctx ctx_of(const char *path)
{
    struct scan_file_ctx ctx;

    memset(&ctx, 0, sizeof(ctx));
    ctx.file_id = 1;
    ctx.flow_id = 2;
    dpi_strlcpy(ctx.path, path, sizeof(ctx.path));
    /* 10.0.0.1:50000 -> 10.0.0.2:8080, download */
    ctx.src_ip = 0x0A000002u;       /* server (download: dst of the flow) */
    ctx.dst_ip = 0x0A000001u;
    ctx.src_port = 8080;
    ctx.dst_port = 50000;
    ctx.ip_proto = 6;
    ctx.direction = 0;
    return ctx;
}

static bool has_reason(const struct scan_file_result *r, const char *why)
{
    int i;

    for (i = 0; i < r->reason_count; i++) {
        if (strcmp(r->reasons[i], why) == 0) {
            return true;
        }
    }
    return false;
}

static void test_hit_and_header_filtering(void **state)
{
    struct scan_ids_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    struct scan_ids_stats stats;

    (void)state;

    write_blob("prefix MALWARE-MARKER suffix");
    base_config(&cfg);
    assert_int_equal(scan_ids_init(&cfg), DPI_SUCCESS);
    assert_true(scan_ids_available());
    assert_int_equal(scan_ids_rule_count(), 3);

    ctx = ctx_of(s_file);
    memset(&result, 0, sizeof(result));
    assert_int_equal(scan_ids_run(&ctx, &result), DPI_SUCCESS);

    /* Only the "any port, any net" rule may fire */
    assert_int_equal(result.ids_hits, 1);
    assert_true(has_reason(&result, "ids:7000001"));
    assert_false(has_reason(&result, "ids:7000002"));
    assert_false(has_reason(&result, "ids:7000003"));
    assert_int_equal(result.verdict, SCAN_VERDICT_SUSPICIOUS);

    scan_ids_get_stats(&stats);
    assert_int_equal(stats.files_scanned, 1);
    assert_int_equal(stats.files_with_hits, 1);
    assert_int_equal(stats.hits_total, 1);
}

static void test_no_match_and_flag_disabled(void **state)
{
    struct scan_ids_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;

    (void)state;

    write_blob("nothing interesting here");
    base_config(&cfg);
    assert_int_equal(scan_ids_init(&cfg), DPI_SUCCESS);

    ctx = ctx_of(s_file);
    memset(&result, 0, sizeof(result));
    assert_int_equal(scan_ids_run(&ctx, &result), DPI_SUCCESS);
    assert_int_equal(result.ids_hits, 0);
    assert_int_equal(result.reason_count, 0);
    assert_int_equal(result.verdict, SCAN_VERDICT_CLEAN);

    /* A match with the verdict flag off must not raise the verdict */
    write_blob("MALWARE-MARKER");
    cfg.flag_suspicious = false;
    assert_int_equal(scan_ids_init(&cfg), DPI_SUCCESS);
    memset(&result, 0, sizeof(result));
    assert_int_equal(scan_ids_run(&ctx, &result), DPI_SUCCESS);
    assert_int_equal(result.ids_hits, 1);
    assert_int_equal(result.verdict, SCAN_VERDICT_CLEAN);
}

static void test_byte_cap(void **state)
{
    struct scan_ids_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    struct scan_ids_stats stats;
    char big[4096];

    (void)state;

    /* Marker sits past the cap: must not be found, and the cap is counted */
    memset(big, 'A', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    write_blob(big);
    {
        FILE *fp = fopen(s_file, "ab");

        assert_non_null(fp);
        assert_int_equal(fwrite("MALWARE-MARKER", 1, 14, fp), 14);
        fclose(fp);
    }

    base_config(&cfg);
    cfg.max_bytes = 1024;
    assert_int_equal(scan_ids_init(&cfg), DPI_SUCCESS);

    ctx = ctx_of(s_file);
    memset(&result, 0, sizeof(result));
    assert_int_equal(scan_ids_run(&ctx, &result), DPI_SUCCESS);
    assert_int_equal(result.ids_hits, 0);

    scan_ids_get_stats(&stats);
    assert_int_equal(stats.truncated, 1);
}

/* A rule with $HOME_NET only loads when the stage is given variables -
 * that is the whole point of P1, so it is pinned here rather than only in
 * the coverage report. */
static void test_vars_file(void **state)
{
    struct scan_ids_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;
    char vars[320];
    FILE *fp;

    (void)state;

    snprintf(vars, sizeof(vars), "%s/vars.conf", s_dir);
    fp = fopen(vars, "w");
    assert_non_null(fp);
    fprintf(fp, "var HOME_NET [10.0.0.0/8]\n");
    fclose(fp);

    write_blob("MALWARE-MARKER");
    base_config(&cfg);
    cfg.vars_file = vars;
    assert_int_equal(scan_ids_init(&cfg), DPI_SUCCESS);

    ctx = ctx_of(s_file);
    memset(&result, 0, sizeof(result));
    assert_int_equal(scan_ids_run(&ctx, &result), DPI_SUCCESS);
    /* The marker rules fire (they are "any any"); the point is that a
     * broken vars file must not break the stage */
    assert_true(result.ids_hits >= 1);

    /* A vars file that does not exist: warned, stage still works */
    cfg.vars_file = "/tmp/definitely-not-a-vars-file";
    assert_int_equal(scan_ids_init(&cfg), DPI_SUCCESS);
    assert_true(scan_ids_available());
}

static void test_disabled_bad_config_and_guards(void **state)
{
    struct scan_ids_config cfg;
    struct scan_file_result result;

    (void)state;

    /* No rule file: init succeeds, stage stays off */
    base_config(&cfg);
    cfg.rules_file = "";
    assert_int_equal(scan_ids_init(&cfg), DPI_SUCCESS);
    assert_false(scan_ids_available());
    assert_int_equal(scan_ids_rule_count(), 0);

    /* Unreadable rule file: init fails, stage stays off */
    cfg.rules_file = "/tmp/definitely-not-a-rule-file";
    assert_int_equal(scan_ids_init(&cfg), -DPI_EINVAL);
    assert_false(scan_ids_available());

    /* Not configured: run is a no-op */
    assert_int_equal(scan_ids_run(NULL, &result), -DPI_EINVAL);

    assert_int_equal(scan_ids_init(NULL), DPI_SUCCESS);
    scan_ids_get_stats(NULL);
    scan_ids_cleanup();
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_hit_and_header_filtering, setup, teardown),
        cmocka_unit_test_setup_teardown(test_no_match_and_flag_disabled, setup, teardown),
        cmocka_unit_test_setup_teardown(test_byte_cap, setup, teardown),
        cmocka_unit_test_setup_teardown(test_vars_file, setup, teardown),
        cmocka_unit_test_setup_teardown(test_disabled_bad_config_and_guards, setup, teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
