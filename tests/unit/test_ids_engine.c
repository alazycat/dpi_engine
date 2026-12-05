/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_ids_engine.c - Runtime tests (alert channel + per-flow dedup)
 *
 * The matcher is covered by test_ids_rule; this pins the runtime
 * behaviour around it: one alert per (flow, rule), the alert JSON fields
 * a collector joins on (flow_id/sid/msg/dir), and that a missing rule
 * file simply disables the engine instead of failing the process.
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

#include "rules/ids_engine.h"
#include "dpi_errno.h"

static char s_dir[256];
static char s_rules[320];

static int setup(void **state)
{
    FILE *fp;

    (void)state;

    snprintf(s_dir, sizeof(s_dir), "/tmp/test_ids_engine_%ld", (long)getpid());
    if (mkdir(s_dir, 0700) != 0 && errno != EEXIST) {
        fail_msg("cannot create %s", s_dir);
    }
    snprintf(s_rules, sizeof(s_rules), "%s/ids.rules", s_dir);
    fp = fopen(s_rules, "w");
    assert_non_null(fp);
    fprintf(fp, "alert tcp any any -> any 80 (msg:\"hit one\"; "
                "content:\"GET /x\"; sid:1000; rev:2;)\n");
    fprintf(fp, "alert tcp any any -> any 80 (msg:\"hit two\"; "
                "content:\"GET /x\"; content:\"Host: evil\"; sid:1001;)\n");
    fclose(fp);
    return 0;
}

static int teardown(void **state)
{
    char cmd[360];

    (void)state;

    ids_engine_cleanup();
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", s_dir);
    if (system(cmd) != 0) {
        /* best effort */
    }
    return 0;
}

static struct ids_engine_config base_config(void)
{
    struct ids_engine_config cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.rules_file = s_rules;
    cfg.backend = OUTPUT_BACKEND_FILE;
    cfg.dir = s_dir;
    cfg.file_prefix = "alerts";
    cfg.num_workers = 1;
    return cfg;
}

/** Concatenate every alerts_*.jsonl in the work dir */
static char *read_alerts(void)
{
    char cmd[512];
    char path[320];
    char *buf;
    FILE *fp;
    long size;

    snprintf(cmd, sizeof(cmd), "ls %s/alerts_w0_*.jsonl 2>/dev/null | head -1",
             s_dir);
    fp = popen(cmd, "r");
    assert_non_null(fp);
    path[0] = '\0';
    if (fgets(path, sizeof(path), fp) == NULL) {
        pclose(fp);
        return NULL;
    }
    pclose(fp);
    path[strcspn(path, "\n")] = '\0';

    fp = fopen(path, "rb");
    assert_non_null(fp);
    assert_int_equal(fseek(fp, 0, SEEK_END), 0);
    size = ftell(fp);
    assert_true(size >= 0);
    assert_int_equal(fseek(fp, 0, SEEK_SET), 0);
    buf = calloc(1, (size_t)size + 1);
    assert_non_null(buf);
    assert_int_equal(fread(buf, 1, (size_t)size, fp), (size_t)size);
    fclose(fp);
    return buf;
}

static void test_alerts_and_dedup(void **state)
{
    struct ids_engine_config cfg = base_config();
    struct ids_engine_stats stats;
    static const uint8_t payload[] = "GET /x HTTP/1.1\r\nHost: evil\r\n\r\n";
    char *alerts;

    (void)state;

    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);
    assert_true(ids_engine_enabled());

    /* Same flow, same payload twice: both rules fire once, not twice */
    assert_int_equal(ids_engine_inspect(0, 42, 0x0A000001u, 0xC0A80102u,
                                        40000, 80, 6, true, "HTTP", payload,
                                        sizeof(payload) - 1), 2);
    assert_int_equal(ids_engine_inspect(0, 42, 0x0A000001u, 0xC0A80102u,
                                        40000, 80, 6, true, "HTTP", payload,
                                        sizeof(payload) - 1), 0);
    /* Another flow: the rules fire again */
    assert_int_equal(ids_engine_inspect(0, 43, 0x0A000001u, 0xC0A80102u,
                                        40001, 80, 6, true, "HTTP", payload,
                                        sizeof(payload) - 1), 2);

    /* Wrong port: no rule matches */
    assert_int_equal(ids_engine_inspect(0, 44, 0x0A000001u, 0xC0A80102u,
                                        40002, 443, 6, true, "HTTP", payload,
                                        sizeof(payload) - 1), 0);

    ids_engine_get_stats(&stats);
    assert_int_equal(stats.alerts, 4);
    assert_int_equal(stats.alerts_suppressed, 2);
    assert_int_equal(stats.rules_loaded, 2);

    ids_engine_cleanup();
    alerts = read_alerts();
    assert_non_null(alerts);
    assert_non_null(strstr(alerts, "\"event\":\"ids_alert\""));
    assert_non_null(strstr(alerts, "\"flow_id\":42"));
    assert_non_null(strstr(alerts, "\"sid\":1000"));
    assert_non_null(strstr(alerts, "\"msg\":\"hit one\""));
    assert_non_null(strstr(alerts, "\"dir\":\"c2s\""));
    assert_non_null(strstr(alerts, "\"app\":\"HTTP\""));
    free(alerts);
}

static void test_disabled_and_bad_config(void **state)
{
    struct ids_engine_config cfg = base_config();
    struct ids_engine_stats stats;

    (void)state;

    /* No rule file: disabled, not an error, inspect is a no-op */
    cfg.rules_file = "";
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);
    assert_false(ids_engine_enabled());
    assert_int_equal(ids_engine_inspect(0, 1, 0, 0, 1, 80, 6, true, NULL,
                                        (const uint8_t *)"x", 1), 0);

    /* Unreadable rule file: init fails, engine stays off */
    cfg = base_config();
    cfg.rules_file = "/tmp/definitely-not-a-rule-file";
    assert_int_equal(ids_engine_init(&cfg), -DPI_EINVAL);
    assert_false(ids_engine_enabled());

    /* Workers must be sane when enabled */
    cfg = base_config();
    cfg.num_workers = 0;
    assert_int_equal(ids_engine_init(&cfg), -DPI_EINVAL);

    ids_engine_get_stats(&stats);
    assert_int_equal(stats.rules_loaded, 0);
}

static void test_null_sink_still_counts(void **state)
{
    struct ids_engine_config cfg = base_config();
    struct ids_engine_stats stats;
    static const uint8_t payload[] = "GET /x HTTP/1.1";

    (void)state;

    /* No channel configured: matching still happens and is counted, so a
     * deployment can measure rule volume before wiring the channel. */
    cfg.backend = OUTPUT_BACKEND_NONE;
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);
    assert_int_equal(ids_engine_inspect(0, 7, 0x0A000001u, 0xC0A80102u, 1, 80,
                                        6, true, NULL, payload,
                                        sizeof(payload) - 1), 1);
    ids_engine_get_stats(&stats);
    assert_int_equal(stats.alerts, 1);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_alerts_and_dedup, setup, teardown),
        cmocka_unit_test_setup_teardown(test_disabled_and_bad_config, setup, teardown),
        cmocka_unit_test_setup_teardown(test_null_sink_still_counts, setup, teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
