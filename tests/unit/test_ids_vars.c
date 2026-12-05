/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_ids_vars.c - Snort/Suricata variable table
 *
 * Variables are what stood between the engine and 7.7% of ET Open, so the
 * tests cover the parsing shapes that rulesets actually use: snort.conf
 * var/ipvar/portvar, suricata.yaml's address-groups/port-groups, quoted
 * and bracketed values, negation, and nested references.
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

#include "rules/ids_vars.h"
#include "dpi_errno.h"

static char s_dir[256];

static int setup(void **state)
{
    (void)state;

    snprintf(s_dir, sizeof(s_dir), "/tmp/test_ids_vars_%ld", (long)getpid());
    if (mkdir(s_dir, 0700) != 0 && errno != EEXIST) {
        fail_msg("cannot create %s", s_dir);
    }
    return 0;
}

static int teardown(void **state)
{
    char cmd[360];

    (void)state;

    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", s_dir);
    if (system(cmd) != 0) {
        /* best effort */
    }
    return 0;
}

static void test_set_get(void **state)
{
    struct ids_vars *v = ids_vars_create();

    (void)state;

    assert_non_null(v);
    assert_int_equal(ids_vars_set(v, "HOME_NET", "[192.168.0.0/16]", false),
                     DPI_SUCCESS);
    assert_string_equal(ids_vars_get(v, "HOME_NET"), "[192.168.0.0/16]");

    /* Quotes and whitespace are stripped */
    assert_int_equal(ids_vars_set(v, "EXTERNAL_NET", "  \"!$HOME_NET\" ", false),
                     DPI_SUCCESS);
    assert_string_equal(ids_vars_get(v, "EXTERNAL_NET"), "!$HOME_NET");

    /* Redefining replaces */
    assert_int_equal(ids_vars_set(v, "HOME_NET", "10.0.0.0/8", false),
                     DPI_SUCCESS);
    assert_string_equal(ids_vars_get(v, "HOME_NET"), "10.0.0.0/8");

    assert_null(ids_vars_get(v, "MISSING"));
    assert_null(ids_vars_get(NULL, "HOME_NET"));
    assert_int_equal(ids_vars_set(v, "", "x", false), -DPI_EINVAL);
    assert_int_equal(ids_vars_set(v, "bad name", "x", false), -DPI_EINVAL);
    assert_int_equal(ids_vars_set(NULL, "A", "x", false), -DPI_EINVAL);
    ids_vars_free(v);
    ids_vars_free(NULL);
}

static void test_expand_and_nesting(void **state)
{
    struct ids_vars *v = ids_vars_create();
    char out[512];

    (void)state;

    assert_non_null(v);
    assert_int_equal(ids_vars_set(v, "HOME_NET", "[10.0.0.0/8]", false),
                     DPI_SUCCESS);
    assert_int_equal(ids_vars_set(v, "EXTERNAL_NET", "!$HOME_NET", false),
                     DPI_SUCCESS);
    assert_int_equal(ids_vars_set(v, "BOTH", "$HOME_NET,$EXTERNAL_NET", false),
                     DPI_SUCCESS);

    assert_int_equal(ids_vars_expand(v, "$HOME_NET", out, sizeof(out)),
                     DPI_SUCCESS);
    assert_string_equal(out, "[10.0.0.0/8]");

    /* One level of nesting */
    assert_int_equal(ids_vars_expand(v, "$EXTERNAL_NET", out, sizeof(out)),
                     DPI_SUCCESS);
    assert_string_equal(out, "![10.0.0.0/8]");

    /* Two references in one value */
    assert_int_equal(ids_vars_expand(v, "$BOTH", out, sizeof(out)),
                     DPI_SUCCESS);
    assert_string_equal(out, "[10.0.0.0/8],![10.0.0.0/8]");

    /* Undefined and malformed references */
    assert_int_equal(ids_vars_expand(v, "$NOPE", out, sizeof(out)),
                     -DPI_ENOENT);
    assert_int_equal(ids_vars_expand(v, "10.0.0.0/8", out, sizeof(out)),
                     -DPI_EINVAL);
    assert_int_equal(ids_vars_expand(v, "$", out, sizeof(out)), -DPI_EINVAL);
    /* Output too small must fail, never truncate silently */
    assert_int_equal(ids_vars_expand(v, "$BOTH", out, 8), -DPI_EINVAL);

    /* A cycle terminates as an error via the depth cap */
    assert_int_equal(ids_vars_set(v, "A", "$B", false), DPI_SUCCESS);
    assert_int_equal(ids_vars_set(v, "B", "$A", false), DPI_SUCCESS);
    assert_int_equal(ids_vars_expand(v, "$A", out, sizeof(out)),
                     -DPI_EINVAL);

    ids_vars_free(v);
}

static void test_load_snort(void **state)
{
    char path[320];
    FILE *fp;
    struct ids_vars *v = ids_vars_create();
    uint32_t ignored = 0;

    (void)state;

    assert_non_null(v);
    snprintf(path, sizeof(path), "%s/snort.conf", s_dir);
    fp = fopen(path, "w");
    assert_non_null(fp);
    fprintf(fp, "# a comment\n");
    fprintf(fp, "var HOME_NET [10.0.0.0/8,192.168.0.0/16]\n");
    fprintf(fp, "   ipvar EXTERNAL_NET !$HOME_NET\n");
    fprintf(fp, "portvar HTTP_PORTS [80,8080]\n");
    fprintf(fp, "config checksum_mode: all\n");     /* unrelated directive */
    fclose(fp);

    assert_int_equal(ids_vars_load_snort(v, path, &ignored), DPI_SUCCESS);
    assert_string_equal(ids_vars_get(v, "HOME_NET"),
                        "[10.0.0.0/8,192.168.0.0/16]");
    assert_string_equal(ids_vars_get(v, "EXTERNAL_NET"), "!$HOME_NET");
    assert_string_equal(ids_vars_get(v, "HTTP_PORTS"), "[80,8080]");
    assert_int_equal(ignored, 1);
    ids_vars_free(v);

    /* A file with no definitions is an error, not a silent empty table */
    snprintf(path, sizeof(path), "%s/empty.conf", s_dir);
    fp = fopen(path, "w");
    assert_non_null(fp);
    fprintf(fp, "# nothing here\n");
    fclose(fp);
    v = ids_vars_create();
    assert_int_equal(ids_vars_load_snort(v, path, NULL), -DPI_EINVAL);
    ids_vars_free(v);

    assert_int_equal(ids_vars_load_snort(NULL, path, NULL), -DPI_EINVAL);
}

static void test_load_yaml(void **state)
{
    char path[320];
    FILE *fp;
    struct ids_vars *v = ids_vars_create();
    uint32_t ignored = 0;

    (void)state;

    assert_non_null(v);
    snprintf(path, sizeof(path), "%s/suricata.yaml", s_dir);
    fp = fopen(path, "w");
    assert_non_null(fp);
    fprintf(fp, "vars:\n");
    fprintf(fp, "  address-groups:\n");
    fprintf(fp, "    HOME_NET: \"[10.0.0.0/8,192.168.0.0/16]\"\n");
    fprintf(fp, "    EXTERNAL_NET: \"!$HOME_NET\"\n");
    fprintf(fp, "    DNS_SERVERS: $HOME_NET\n");
    fprintf(fp, "  port-groups:\n");
    fprintf(fp, "    HTTP_PORTS: \"80\"\n");
    fprintf(fp, "    SHELLCODE_PORTS: \"!80\"\n");
    fprintf(fp, "  # unrelated section must not leak in\n");
    fprintf(fp, "outputs:\n");
    fprintf(fp, "  - eve-log:\n");
    fprintf(fp, "      enabled: yes\n");
    fclose(fp);

    assert_int_equal(ids_vars_load_yaml(v, path, &ignored), DPI_SUCCESS);
    assert_string_equal(ids_vars_get(v, "HOME_NET"),
                        "[10.0.0.0/8,192.168.0.0/16]");
    assert_string_equal(ids_vars_get(v, "EXTERNAL_NET"), "!$HOME_NET");
    assert_string_equal(ids_vars_get(v, "DNS_SERVERS"), "$HOME_NET");
    assert_string_equal(ids_vars_get(v, "HTTP_PORTS"), "80");
    assert_string_equal(ids_vars_get(v, "SHELLCODE_PORTS"), "!80");
    assert_null(ids_vars_get(v, "enabled"));
    ids_vars_free(v);

    /* No address-groups/port-groups at all: error */
    snprintf(path, sizeof(path), "%s/other.yaml", s_dir);
    fp = fopen(path, "w");
    assert_non_null(fp);
    fprintf(fp, "outputs:\n  - eve-log:\n");
    fclose(fp);
    v = ids_vars_create();
    assert_int_equal(ids_vars_load_yaml(v, path, NULL), -DPI_EINVAL);
    ids_vars_free(v);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_set_get, setup, teardown),
        cmocka_unit_test_setup_teardown(test_expand_and_nesting, setup, teardown),
        cmocka_unit_test_setup_teardown(test_load_snort, setup, teardown),
        cmocka_unit_test_setup_teardown(test_load_yaml, setup, teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
