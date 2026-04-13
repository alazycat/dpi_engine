/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_config.c - Unit tests for configuration module
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <cmocka.h>

#include "common/config.h"
#include "include/dpi_errno.h"

/* ============================================================================
 * Test Helpers
 * ============================================================================ */

#define TEST_CONFIG_FILE "/tmp/dpi_test_config.conf"

static int create_test_config(const char *content)
{
    FILE *fp = fopen(TEST_CONFIG_FILE, "w");
    if (fp == NULL) {
        return -1;
    }
    fprintf(fp, "%s", content);
    fclose(fp);
    return 0;
}

static void remove_test_config(void)
{
    unlink(TEST_CONFIG_FILE);
}

/* ============================================================================
 * Test Setup/Teardown
 * ============================================================================ */

static int test_setup(void **state)
{
    config_init();
    return 0;
}

static int test_teardown(void **state)
{
    remove_test_config();
    config_cleanup();
    return 0;
}

/* ============================================================================
 * config_init Tests
 * ============================================================================ */

static void test_config_init_normal(void **state)
{
    /* Already initialized in setup */
    config_cleanup();

    int ret = config_init();
    assert_int_equal(ret, DPI_SUCCESS);

    config_cleanup();
}

/* ============================================================================
 * config_load Tests
 * ============================================================================ */

static void test_config_load_normal(void **state)
{
    const char *config_content =
        "# DPI Engine Configuration\n"
        "[dpdk]\n"
        "port_count = 2\n"
        "queue_count = 4\n"
        "hugepage_path = /dev/hugepages\n"
        "\n"
        "[dpi]\n"
        "max_flows = 1000000\n"
        "flow_timeout_tcp = 3600\n"
        "flow_timeout_udp = 120\n"
        "\n"
        "[log]\n"
        "level = info\n"
        "output = console\n";

    create_test_config(config_content);

    int ret = config_load(TEST_CONFIG_FILE);
    assert_int_equal(ret, DPI_SUCCESS);

    /* Verify loaded values */
    assert_true(config_has_section("dpdk"));
    assert_true(config_has_section("dpi"));
    assert_true(config_has_section("log"));

    assert_int_equal(config_get_int("dpdk", "port_count", 0), 2);
    assert_int_equal(config_get_int("dpdk", "queue_count", 0), 4);
    assert_int_equal(config_get_int("dpi", "max_flows", 0), 1000000);
}

static void test_config_load_null_path(void **state)
{
    int ret = config_load(NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_config_load_not_found(void **state)
{
    int ret = config_load("/nonexistent/config.conf");
    assert_int_equal(ret, -DPI_E_CONFIG_FILE);
}

static void test_config_load_empty(void **state)
{
    create_test_config("");

    int ret = config_load(TEST_CONFIG_FILE);
    /* Empty config should still load successfully */
    assert_int_equal(ret, DPI_SUCCESS);
}

/* ============================================================================
 * config_get_int Tests
 * ============================================================================ */

static void test_config_get_int_normal(void **state)
{
    const char *config_content =
        "[test]\n"
        "value = 42\n"
        "negative = -10\n";

    create_test_config(config_content);
    config_load(TEST_CONFIG_FILE);

    int value = config_get_int("test", "value", 0);
    assert_int_equal(value, 42);

    value = config_get_int("test", "negative", 0);
    assert_int_equal(value, -10);
}

static void test_config_get_int_default(void **state)
{
    const char *config_content =
        "[test]\n";

    create_test_config(config_content);
    config_load(TEST_CONFIG_FILE);

    int value = config_get_int("test", "missing", 99);
    assert_int_equal(value, 99);
}

static void test_config_get_int_invalid(void **state)
{
    const char *config_content =
        "[test]\n"
        "invalid = not_a_number\n";

    create_test_config(config_content);
    config_load(TEST_CONFIG_FILE);

    /* Invalid number returns 0 (atoi behavior) */
    int value = config_get_int("test", "invalid", 42);
    assert_int_equal(value, 0);  /* atoi returns 0 for invalid input */
}

/* ============================================================================
 * config_get_string Tests
 * ============================================================================ */

static void test_config_get_string_normal(void **state)
{
    const char *config_content =
        "[test]\n"
        "path = /var/log/dpi\n";

    create_test_config(config_content);
    config_load(TEST_CONFIG_FILE);

    const char *value = config_get_string("test", "path", "default");
    assert_non_null(value);
    assert_string_equal(value, "/var/log/dpi");
}

static void test_config_get_string_default(void **state)
{
    const char *config_content =
        "[test]\n";

    create_test_config(config_content);
    config_load(TEST_CONFIG_FILE);

    const char *value = config_get_string("test", "missing", "default_value");
    assert_string_equal(value, "default_value");
}

/* ============================================================================
 * config_get_bool Tests
 * ============================================================================ */

static void test_config_get_bool_normal(void **state)
{
    const char *config_content =
        "[test]\n"
        "enabled = true\n"
        "disabled = false\n"
        "yes_val = yes\n"
        "no_val = no\n";

    create_test_config(config_content);
    config_load(TEST_CONFIG_FILE);

    assert_true(config_get_bool("test", "enabled", false));
    assert_false(config_get_bool("test", "disabled", true));
    assert_true(config_get_bool("test", "yes_val", false));
    assert_false(config_get_bool("test", "no_val", true));
}

static void test_config_get_bool_default(void **state)
{
    const char *config_content =
        "[test]\n";

    create_test_config(config_content);
    config_load(TEST_CONFIG_FILE);

    assert_true(config_get_bool("test", "missing", true));
    assert_false(config_get_bool("test", "missing", false));
}

/* ============================================================================
 * config_has_section Tests
 * ============================================================================ */

static void test_config_has_section_found(void **state)
{
    const char *config_content =
        "[section1]\n"
        "key = value\n"
        "[section2]\n"
        "key = value\n";

    create_test_config(config_content);
    config_load(TEST_CONFIG_FILE);

    assert_true(config_has_section("section1"));
    assert_true(config_has_section("section2"));
}

static void test_config_has_section_not_found(void **state)
{
    const char *config_content =
        "[test]\n";

    create_test_config(config_content);
    config_load(TEST_CONFIG_FILE);

    assert_false(config_has_section("nonexistent"));
}

/* ============================================================================
 * config_has_key Tests
 * ============================================================================ */

static void test_config_has_key_found(void **state)
{
    const char *config_content =
        "[test]\n"
        "key = value\n";

    create_test_config(config_content);
    config_load(TEST_CONFIG_FILE);

    assert_true(config_has_key("test", "key"));
}

static void test_config_has_key_not_found(void **state)
{
    const char *config_content =
        "[test]\n";

    create_test_config(config_content);
    config_load(TEST_CONFIG_FILE);

    assert_false(config_has_key("test", "missing"));
}

/* ============================================================================
 * config_set Tests
 * ============================================================================ */

static void test_config_set_string(void **state)
{
    const char *config_content =
        "[test]\n";

    create_test_config(config_content);
    config_load(TEST_CONFIG_FILE);

    int ret = config_set_string("test", "new_key", "new_value");
    assert_int_equal(ret, DPI_SUCCESS);

    const char *value = config_get_string("test", "new_key", NULL);
    assert_string_equal(value, "new_value");
}

static void test_config_set_int(void **state)
{
    const char *config_content =
        "[test]\n";

    create_test_config(config_content);
    config_load(TEST_CONFIG_FILE);

    int ret = config_set_int("test", "number", 42);
    assert_int_equal(ret, DPI_SUCCESS);

    int value = config_get_int("test", "number", 0);
    assert_int_equal(value, 42);
}

/* ============================================================================
 * config_save Tests
 * ============================================================================ */

static void test_config_save(void **state)
{
    const char *config_content =
        "[test]\n"
        "key = value\n";

    create_test_config(config_content);
    config_load(TEST_CONFIG_FILE);

    config_set_string("test", "new_key", "new_value");

    int ret = config_save("/tmp/dpi_test_save.conf");
    assert_int_equal(ret, DPI_SUCCESS);

    /* Verify saved content */
    config_load("/tmp/dpi_test_save.conf");
    assert_string_equal(config_get_string("test", "new_key", NULL), "new_value");

    unlink("/tmp/dpi_test_save.conf");
}

/* ============================================================================
 * config_parse Helpers Tests
 * ============================================================================ */

static void test_config_parse_coremask(void **state)
{
    uint64_t mask;
    int ret;

    ret = config_parse_coremask("0x0F", &mask);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(mask, 0x0F);

    ret = config_parse_coremask("0-3,5", &mask);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_true(mask & 0x01);
    assert_true(mask & 0x02);
    assert_true(mask & 0x04);
    assert_true(mask & 0x08);
    assert_true(mask & 0x20);
}

static void test_config_parse_size(void **state)
{
    uint64_t size;
    int ret;

    ret = config_parse_size("1024", &size);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(size, 1024);

    ret = config_parse_size("1K", &size);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(size, 1024);

    ret = config_parse_size("1M", &size);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(size, 1024 * 1024);

    ret = config_parse_size("1G", &size);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(size, 1024 * 1024 * 1024);
}

static void test_config_parse_duration(void **state)
{
    uint32_t seconds;
    int ret;

    ret = config_parse_duration("10s", &seconds);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(seconds, 10);

    ret = config_parse_duration("5m", &seconds);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(seconds, 300);

    ret = config_parse_duration("1h", &seconds);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(seconds, 3600);
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* config_init tests */
        cmocka_unit_test(test_config_init_normal),

        /* config_load tests */
        cmocka_unit_test_setup_teardown(test_config_load_normal, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_config_load_null_path, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_config_load_not_found, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_config_load_empty, test_setup, test_teardown),

        /* config_get_int tests */
        cmocka_unit_test_setup_teardown(test_config_get_int_normal, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_config_get_int_default, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_config_get_int_invalid, test_setup, test_teardown),

        /* config_get_string tests */
        cmocka_unit_test_setup_teardown(test_config_get_string_normal, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_config_get_string_default, test_setup, test_teardown),

        /* config_get_bool tests */
        cmocka_unit_test_setup_teardown(test_config_get_bool_normal, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_config_get_bool_default, test_setup, test_teardown),

        /* config_has_section tests */
        cmocka_unit_test_setup_teardown(test_config_has_section_found, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_config_has_section_not_found, test_setup, test_teardown),

        /* config_has_key tests */
        cmocka_unit_test_setup_teardown(test_config_has_key_found, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_config_has_key_not_found, test_setup, test_teardown),

        /* config_set tests */
        cmocka_unit_test_setup_teardown(test_config_set_string, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_config_set_int, test_setup, test_teardown),

        /* config_save tests */
        cmocka_unit_test_setup_teardown(test_config_save, test_setup, test_teardown),

        /* Helper tests */
        cmocka_unit_test_setup_teardown(test_config_parse_coremask, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_config_parse_size, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_config_parse_duration, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
