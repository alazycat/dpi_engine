/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_scan_dlp.c - Unit tests for the L3 sensitive data stage
 *
 * Every rule is tested with a positive case and at least one close
 * negative, because the value of a DLP stage is its precision: a
 * validator that accepts a one-digit-off ID card or a Luhn-broken card
 * number turns the feature into noise.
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

#include "scan/scan_dlp.h"
#include "dpi_errno.h"
#include "filexfer/file_magic.h"

/* ============================================================================
 * Helpers
 * ============================================================================ */

static char s_work_dir[256];
static char s_work_file[320];
static char s_keywords[320];

static void base_config(struct scan_dlp_config *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->rules = NULL;            /* all built-in rules */
    cfg->keywords_path = NULL;
    cfg->max_bytes = 1024 * 1024;
    cfg->max_hits = 64;
    cfg->flag_suspicious = true;
    cfg->scan_timeout_ms = 2000;
}

static void write_file(const char *path, const void *data, size_t len)
{
    FILE *fp = fopen(path, "wb");

    assert_non_null(fp);
    assert_int_equal(fwrite(data, 1, len, fp), len);
    fclose(fp);
}

/**
 * Run the stage over @p text (len = 0 means strlen) and return the result
 * via *out.
 */
static void run_text(const char *text, struct scan_file_result *out)
{
    struct scan_file_ctx ctx;
    size_t len = (text != NULL) ? strlen(text) : 0;

    if (text != NULL) {
        write_file(s_work_file, text, len);
    }

    memset(&ctx, 0, sizeof(ctx));
    ctx.file_id = 1;
    snprintf(ctx.path, sizeof(ctx.path), "%s", s_work_file);

    memset(out, 0, sizeof(*out));
    assert_int_equal(scan_dlp_run(&ctx, out), DPI_SUCCESS);
}

static bool has_reason(const struct scan_file_result *result, const char *why)
{
    int i;

    for (i = 0; i < result->reason_count; i++) {
        if (strcmp(result->reasons[i], why) == 0) {
            return true;
        }
    }
    return false;
}

/* ============================================================================
 * Fixtures
 * ============================================================================ */

static int setup(void **state)
{
    (void)state;

    snprintf(s_work_dir, sizeof(s_work_dir), "/tmp/test_scan_dlp_%ld",
             (long)getpid());
    snprintf(s_work_file, sizeof(s_work_file), "%s/blob.txt", s_work_dir);
    snprintf(s_keywords, sizeof(s_keywords), "%s/keywords.txt", s_work_dir);

    if (mkdir(s_work_dir, 0700) != 0 && errno != EEXIST) {
        fail_msg("cannot create %s", s_work_dir);
    }

    return 0;
}

static int teardown(void **state)
{
    char cmd[600];

    (void)state;

    scan_dlp_cleanup();
    snprintf(cmd, sizeof(cmd), "rm -rf %s", s_work_dir);
    if (system(cmd) != 0) {
        /* best effort */
    }

    return 0;
}

/* ============================================================================
 * Configuration
 * ============================================================================ */

static void test_init_rejects_null(void **state)
{
    (void)state;

    assert_int_equal(scan_dlp_init(NULL), -DPI_EINVAL);
}

static void test_init_unknown_rule_is_ignored(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_dlp_stats stats;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    cfg.rules = "email,no_such_rule";
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    scan_dlp_get_stats(&stats);
    assert_int_equal(stats.rules_enabled, 1);

    run_text("mail me at a@b.co", &result);
    assert_true(has_reason(&result, "dlp:email"));
}

static void test_no_rules_is_idle(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    cfg.rules = "no_such_rule";
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    run_text("mail me at a@b.co", &result);
    assert_int_equal(result.reason_count, 0);
    assert_int_equal(result.dlp_hits, 0);
}

static void test_run_rejects_null(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_ctx ctx;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    assert_int_equal(scan_dlp_run(NULL, &result), -DPI_EINVAL);

    memset(&ctx, 0, sizeof(ctx));
    assert_int_equal(scan_dlp_run(&ctx, NULL), -DPI_EINVAL);
}

/* ============================================================================
 * Rule: email
 * ============================================================================ */

static void test_email_hit(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    run_text("contact: alice.smith+tag@example.co.uk\n", &result);
    assert_true(has_reason(&result, "dlp:email"));
    assert_int_equal(result.dlp_hits, 1);
    assert_int_equal(result.verdict, SCAN_VERDICT_SUSPICIOUS);
}

static void test_email_near_misses(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    /* No dot in the domain, TLD too short, no local part */
    run_text("a@localhost b@c.d @example.com", &result);
    assert_int_equal(result.dlp_hits, 0);
    assert_int_equal(result.reason_count, 0);
}

/* ============================================================================
 * Rule: CN ID card (checksum + date)
 * ============================================================================ */

static void test_cn_id_valid_checksum(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    /* Canonical GB 11643 example: check digit X for 11010519491231002 */
    run_text("id=11010519491231002X\n", &result);
    assert_true(has_reason(&result, "dlp:cn_id"));
    assert_int_equal(result.dlp_hits, 1);
}

static void test_cn_id_bad_checksum_or_date(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    /* Same number with the check digit changed */
    run_text("id=110105194912310026", &result);
    assert_int_equal(result.dlp_hits, 0);

    /* Valid-looking digits but month 13 */
    run_text("id=11010519491331002X", &result);
    assert_int_equal(result.dlp_hits, 0);
}

static void test_cn_id_requires_digit_boundaries(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    /* Glued to further digits on both sides: not an ID card */
    run_text("9911010519491231002X99", &result);
    assert_int_equal(result.dlp_hits, 0);
}

/* ============================================================================
 * Rule: CN mobile
 * ============================================================================ */

static void test_phone_cn_hit_and_boundaries(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    run_text("call 13812345678 now", &result);
    assert_true(has_reason(&result, "dlp:phone_cn"));
    assert_int_equal(result.dlp_hits, 1);

    /* Inside a longer digit run or with an invalid prefix */
    run_text("order 9913812345678999 and 12812345678", &result);
    assert_int_equal(result.dlp_hits, 0);
}

/* ============================================================================
 * Rule: bank card (Luhn)
 * ============================================================================ */

static void test_card_luhn(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    run_text("card 4111111111111111 ok", &result);
    assert_true(has_reason(&result, "dlp:card"));
    assert_int_equal(result.dlp_hits, 1);

    /* Luhn failure: one digit off */
    run_text("card 4111111111111112 ok", &result);
    assert_int_equal(result.dlp_hits, 0);

    /* Too short (15 digits is below the 16-digit floor) */
    run_text("card 411111111111111 ok", &result);
    assert_int_equal(result.dlp_hits, 0);
}

/* ============================================================================
 * Rule: cloud credentials
 * ============================================================================ */

static void test_aws_key(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    run_text("aws_access_key_id = AKIAIOSFODNN7EXAMPLE", &result);
    assert_true(has_reason(&result, "dlp:aws_key"));
    assert_int_equal(result.dlp_hits, 1);

    /* Wrong prefix length and lowercase body are not keys */
    run_text("AKIAIOSFODNN7EXAMPL akiaiosfodnn7example", &result);
    assert_int_equal(result.dlp_hits, 0);
}

static void test_gcp_service_account(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    run_text("{ \"type\": \"service_account\",\n"
             "  \"private_key\": \"-----BEGIN PRIVATE KEY-----\" }", &result);
    assert_true(has_reason(&result, "dlp:gcp_key"));
    assert_true(has_reason(&result, "dlp:private_key"));

    /* Only one of the two markers: not a GCP credential */
    run_text("{ \"type\": \"service_account\" }", &result);
    assert_false(has_reason(&result, "dlp:gcp_key"));
}

static void test_jwt(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    run_text("Authorization: Bearer "
             "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
             "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
             "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", &result);
    assert_true(has_reason(&result, "dlp:jwt"));
    assert_int_equal(result.dlp_hits, 1);

    /* Two segments only: not a JWT */
    run_text("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0", &result);
    assert_int_equal(result.dlp_hits, 0);
}

/* The 'J' prefilter must not skip a candidate that starts one byte after
 * another 'e', and must not accept a lowercase 'j' header. */
static void test_jwt_prefilter_edges(void **state)
{
    static const char jwt[] =
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
    struct scan_dlp_config cfg;
    struct scan_file_result result;
    char buf[512];

    (void)state;

    base_config(&cfg);
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    /* Candidate starts at offset 1: memchr('J') must find it */
    snprintf(buf, sizeof(buf), "e%s", jwt);
    run_text(buf, &result);
    assert_int_equal(result.dlp_hits, 1);

    /* Two tokens back to back, with junk between */
    snprintf(buf, sizeof(buf), "%s zzz %s", jwt, jwt);
    run_text(buf, &result);
    assert_int_equal(result.dlp_hits, 2);

    /* Lowercase header is not a JWT ("eyj" != "eyJ") */
    snprintf(buf, sizeof(buf), "%s", jwt);
    buf[2] = 'j';
    run_text(buf, &result);
    assert_int_equal(result.dlp_hits, 0);

    /* Truncated token at the very end of the buffer */
    snprintf(buf, sizeof(buf), "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIx");
    run_text(buf, &result);
    assert_int_equal(result.dlp_hits, 0);
}

static void test_private_key_pem(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    run_text("-----BEGIN RSA PRIVATE KEY-----\nMIIEow...\n"
             "-----END RSA PRIVATE KEY-----\n", &result);
    assert_true(has_reason(&result, "dlp:private_key"));
    assert_int_equal(result.dlp_hits, 1);

    run_text("-----BEGIN CERTIFICATE-----\nMIIB...\n", &result);
    assert_false(has_reason(&result, "dlp:private_key"));
}

static void test_password_literal(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    run_text("db:\n  password: hunter2hunter2\n", &result);
    assert_true(has_reason(&result, "dlp:password"));

    /* Too short to be a useful secret */
    run_text("password=abc", &result);
    assert_false(has_reason(&result, "dlp:password"));

    /* No separator at all */
    run_text("password reset required", &result);
    assert_false(has_reason(&result, "dlp:password"));
}

/* ============================================================================
 * Rule: custom keywords
 * ============================================================================ */

static void test_keywords_case_insensitive(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;

    (void)state;

    write_file(s_keywords, "ProjectFalcon\n# comment\nACME-CONFIDENTIAL\n",
               strlen("ProjectFalcon\n# comment\nACME-CONFIDENTIAL\n"));

    base_config(&cfg);
    cfg.keywords_path = s_keywords;
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    run_text("this mentions projectfalcon twice: PROJECTFALCON", &result);
    assert_true(has_reason(&result, "dlp:kw:ProjectFalcon"));
    assert_int_equal(result.dlp_hits, 2);

    run_text("nothing sensitive here", &result);
    assert_int_equal(result.dlp_hits, 0);
}

static void test_keywords_rule_disabled_without_list(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_dlp_stats stats;

    (void)state;

    base_config(&cfg);
    cfg.rules = "keyword,email";
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    scan_dlp_get_stats(&stats);
    assert_int_equal(stats.rules_enabled, 1); /* keyword dropped */
}

/* ============================================================================
 * Shape pass (email + the three numeric rules share one pass)
 * ============================================================================ */

/* The merged pass must not lose findings that the separate scanners saw:
 * a digit run inside an e-mail domain is still a phone number, and the
 * e-mail is still reported. */
static void test_shape_rules_inside_email_domain(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    cfg.rules = "email,phone_cn";
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    run_text("contact user@13812345678.com now", &result);
    assert_true(has_reason(&result, "dlp:email"));
    assert_true(has_reason(&result, "dlp:phone_cn"));
    assert_int_equal(result.dlp_hits, 2);
}

/* Several shape rules in one file, one pass: every count and reason. */
static void test_shape_rules_one_pass_counts(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    cfg.rules = "email,phone_cn,card,cn_id";
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    run_text("a@x.io b@y.io card 4111111111111111 "
             "tel 13812345678 id 11010519491231002X", &result);
    assert_int_equal(result.dlp_hits, 5);
    assert_true(has_reason(&result, "dlp:email"));
    assert_true(has_reason(&result, "dlp:card"));
    assert_true(has_reason(&result, "dlp:phone_cn"));
    assert_true(has_reason(&result, "dlp:cn_id"));
}

/* Regression: the pre-merge CN ID scanner initialised its lookahead index
 * to the scan position (j = i) instead of 0, so an ID that did not start
 * within the first 18 bytes of the buffer was never found. */
static void test_cn_id_found_beyond_first_window(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    cfg.rules = "cn_id";
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    run_text("padding 0123456789 padding 0123456789 id 11010519491231002X",
             &result);
    assert_true(has_reason(&result, "dlp:cn_id"));
    assert_int_equal(result.dlp_hits, 1);
}

/* A run longer than the longest supported shape is not a card or an ID,
 * even when a Luhn-valid 16-digit prefix sits at its start. */
static void test_shape_overlong_digit_run_rejected(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    cfg.rules = "card,phone_cn,cn_id";
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    run_text("41111111111111111234", &result);      /* 20 digits */
    assert_int_equal(result.dlp_hits, 0);

    /* 17 digits + an X that is not an ID check digit either */
    run_text("41111111111111111X", &result);
    assert_int_equal(result.dlp_hits, 0);
}

/* The per-rule counters stop at the limit, and the shared budget caps the
 * total in rule order (email first). */
static void test_shape_budget_is_shared(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;
    struct scan_dlp_stats stats;

    (void)state;

    base_config(&cfg);
    cfg.rules = "email,phone_cn";
    cfg.max_hits = 2;
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    run_text("a@x.io b@y.io c@z.io 13812345678 13899998888", &result);
    assert_int_equal(result.dlp_hits, 2);
    assert_true(has_reason(&result, "dlp:email"));
    assert_false(has_reason(&result, "dlp:phone_cn"));

    scan_dlp_get_stats(&stats);
    assert_int_equal(stats.rule_hits[0], 2);        /* email */
    assert_int_equal(stats.rule_hits[2], 0);        /* phone_cn */
}

/* ============================================================================
 * Content gates and budgets
 * ============================================================================ */

static void test_binary_content_is_skipped(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;
    static const uint8_t blob[] = { 'a', 'b', 0x00, 'A', 'K', 'I', 'A',
                                    'A', 'B', 'C', 'D', 'E', 'F', 'G',
                                    'H', 'I', 'J', 'K', 'L', 'M', 'N',
                                    'O', 'P' };

    (void)state;

    base_config(&cfg);
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    write_file(s_work_file, blob, sizeof(blob));
    {
        struct scan_file_ctx ctx;

        memset(&ctx, 0, sizeof(ctx));
        snprintf(ctx.path, sizeof(ctx.path), "%s", s_work_file);
        memset(&result, 0, sizeof(result));
        assert_int_equal(scan_dlp_run(&ctx, &result), DPI_SUCCESS);
    }
    assert_int_equal(result.dlp_hits, 0);
}

static void test_magic_binary_category_short_circuits(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;
    struct scan_dlp_stats stats;

    (void)state;

    base_config(&cfg);
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    run_text("AKIAIOSFODNN7EXAMPLE alice@example.com", &result);
    assert_true(has_reason(&result, "dlp:aws_key"));

    /* Same text, but L0 said "archive": the stage must not even read it */
    memset(&result, 0, sizeof(result));
    result.magic_type_id = FILE_TYPE_ZIP;
    {
        struct scan_file_ctx ctx;

        memset(&ctx, 0, sizeof(ctx));
        snprintf(ctx.path, sizeof(ctx.path), "%s", s_work_file);
        assert_int_equal(scan_dlp_run(&ctx, &result), DPI_SUCCESS);
    }
    assert_int_equal(result.dlp_hits, 0);

    scan_dlp_get_stats(&stats);
    assert_true(stats.binary_skipped >= 1);
}

static void test_max_hits_caps_counting(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;
    char buf[512];
    int i;
    size_t off = 0;

    (void)state;

    base_config(&cfg);
    cfg.max_hits = 3;
    cfg.rules = "email";
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    for (i = 0; i < 10; i++) {
        off += (size_t)snprintf(buf + off, sizeof(buf) - off, "u%d@x.io ", i);
    }

    run_text(buf, &result);
    assert_int_equal(result.dlp_hits, 3);
}

static void test_max_bytes_truncates_read(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;
    struct scan_dlp_stats stats;
    char buf[4096 + 1];

    (void)state;

    base_config(&cfg);
    cfg.max_bytes = 64;
    cfg.rules = "aws_key";
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    memset(buf, 'a', 4096);
    buf[4096] = '\0';
    memcpy(buf, "AKIAIOSFODNN7EXAMPLE ", 21);   /* inside the window */
    memcpy(buf + 200, "AKIAIOSFODNN7EXAMPLE ", 21); /* past the window */

    run_text(buf, &result);
    assert_int_equal(result.dlp_hits, 1);

    scan_dlp_get_stats(&stats);
    assert_true(stats.truncated >= 1);
}

static void test_flag_suspicious_can_be_disabled(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;

    (void)state;

    base_config(&cfg);
    cfg.flag_suspicious = false;
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    run_text("alice@example.com", &result);
    assert_int_equal(result.dlp_hits, 1);
    assert_int_equal(result.verdict, SCAN_VERDICT_CLEAN);
}

static void test_malicious_verdict_is_not_downgraded(void **state)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;
    struct scan_file_ctx ctx;

    (void)state;

    base_config(&cfg);
    assert_int_equal(scan_dlp_init(&cfg), DPI_SUCCESS);

    write_file(s_work_file, "alice@example.com", 17);
    memset(&ctx, 0, sizeof(ctx));
    snprintf(ctx.path, sizeof(ctx.path), "%s", s_work_file);
    memset(&result, 0, sizeof(result));
    result.verdict = SCAN_VERDICT_MALICIOUS;

    assert_int_equal(scan_dlp_run(&ctx, &result), DPI_SUCCESS);
    assert_int_equal(result.verdict, SCAN_VERDICT_MALICIOUS);
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_init_rejects_null, setup, teardown),
        cmocka_unit_test_setup_teardown(test_init_unknown_rule_is_ignored, setup, teardown),
        cmocka_unit_test_setup_teardown(test_no_rules_is_idle, setup, teardown),
        cmocka_unit_test_setup_teardown(test_run_rejects_null, setup, teardown),
        cmocka_unit_test_setup_teardown(test_email_hit, setup, teardown),
        cmocka_unit_test_setup_teardown(test_email_near_misses, setup, teardown),
        cmocka_unit_test_setup_teardown(test_cn_id_valid_checksum, setup, teardown),
        cmocka_unit_test_setup_teardown(test_cn_id_bad_checksum_or_date, setup, teardown),
        cmocka_unit_test_setup_teardown(test_cn_id_requires_digit_boundaries, setup, teardown),
        cmocka_unit_test_setup_teardown(test_phone_cn_hit_and_boundaries, setup, teardown),
        cmocka_unit_test_setup_teardown(test_card_luhn, setup, teardown),
        cmocka_unit_test_setup_teardown(test_aws_key, setup, teardown),
        cmocka_unit_test_setup_teardown(test_gcp_service_account, setup, teardown),
        cmocka_unit_test_setup_teardown(test_jwt, setup, teardown),
        cmocka_unit_test_setup_teardown(test_jwt_prefilter_edges, setup, teardown),
        cmocka_unit_test_setup_teardown(test_private_key_pem, setup, teardown),
        cmocka_unit_test_setup_teardown(test_password_literal, setup, teardown),
        cmocka_unit_test_setup_teardown(test_keywords_case_insensitive, setup, teardown),
        cmocka_unit_test_setup_teardown(test_keywords_rule_disabled_without_list, setup, teardown),
        cmocka_unit_test_setup_teardown(test_shape_rules_inside_email_domain, setup, teardown),
        cmocka_unit_test_setup_teardown(test_shape_rules_one_pass_counts, setup, teardown),
        cmocka_unit_test_setup_teardown(test_cn_id_found_beyond_first_window, setup, teardown),
        cmocka_unit_test_setup_teardown(test_shape_overlong_digit_run_rejected, setup, teardown),
        cmocka_unit_test_setup_teardown(test_shape_budget_is_shared, setup, teardown),
        cmocka_unit_test_setup_teardown(test_binary_content_is_skipped, setup, teardown),
        cmocka_unit_test_setup_teardown(test_magic_binary_category_short_circuits, setup, teardown),
        cmocka_unit_test_setup_teardown(test_max_hits_caps_counting, setup, teardown),
        cmocka_unit_test_setup_teardown(test_max_bytes_truncates_read, setup, teardown),
        cmocka_unit_test_setup_teardown(test_flag_suspicious_can_be_disabled, setup, teardown),
        cmocka_unit_test_setup_teardown(test_malicious_verdict_is_not_downgraded, setup, teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
