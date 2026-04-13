/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_log.c - Unit tests for logging module
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <unistd.h>

#include <cmocka.h>

#include "common/log.h"
#include "common/utils.h"
#include "include/dpi_errno.h"

/* ============================================================================
 * Test Setup/Teardown
 * ============================================================================ */

static int test_setup(void **state)
{
    /* Initialize with console output for tests */
    log_config_t config = {
        .level = LOG_LEVEL_DEBUG,
        .output = LOG_OUTPUT_CONSOLE,
    };

    int ret = log_init(&config);
    return ret == DPI_SUCCESS ? 0 : -1;
}

static int test_teardown(void **state)
{
    log_cleanup();
    return 0;
}

/* ============================================================================
 * log_init Tests
 * ============================================================================ */

static void test_log_init_normal(void **state)
{
    log_config_t config = {
        .level = LOG_LEVEL_INFO,
        .output = LOG_OUTPUT_CONSOLE,
    };

    int ret = log_init(&config);
    assert_int_equal(ret, DPI_SUCCESS);

    log_cleanup();
}

static void test_log_init_null_config(void **state)
{
    /* NULL config should use defaults and succeed */
    int ret = log_init(NULL);
    assert_int_equal(ret, DPI_SUCCESS);
    log_cleanup();
}

static void test_log_init_file_output(void **state)
{
    log_config_t config = {
        .level = LOG_LEVEL_INFO,
        .output = LOG_OUTPUT_FILE,
    };
    dpi_strlcpy(config.log_path, "/tmp/dpi_test.log", sizeof(config.log_path));

    int ret = log_init(&config);
    assert_int_equal(ret, DPI_SUCCESS);

    log_cleanup();

    /* Cleanup test file */
    unlink("/tmp/dpi_test.log");
}

/* ============================================================================
 * log_string_to_level Tests
 * ============================================================================ */

static void test_log_string_to_level_valid(void **state)
{
    assert_int_equal(log_string_to_level("debug"), LOG_LEVEL_DEBUG);
    assert_int_equal(log_string_to_level("info"), LOG_LEVEL_INFO);
    assert_int_equal(log_string_to_level("warn"), LOG_LEVEL_WARN);
    assert_int_equal(log_string_to_level("error"), LOG_LEVEL_ERROR);
}

static void test_log_string_to_level_invalid(void **state)
{
    /* Invalid level should return default */
    log_level_t level = log_string_to_level("invalid");
    assert_int_equal(level, LOG_LEVEL_INFO);  /* Default */
}

static void test_log_string_to_level_null(void **state)
{
    log_level_t level = log_string_to_level(NULL);
    assert_int_equal(level, LOG_LEVEL_INFO);  /* Default */
}

/* ============================================================================
 * log_level_to_string Tests
 * ============================================================================ */

static void test_log_level_to_string_valid(void **state)
{
    assert_string_equal(log_level_to_string(LOG_LEVEL_DEBUG), "DEBUG");
    assert_string_equal(log_level_to_string(LOG_LEVEL_INFO), "INFO");
    assert_string_equal(log_level_to_string(LOG_LEVEL_WARN), "WARN");
    assert_string_equal(log_level_to_string(LOG_LEVEL_ERROR), "ERROR");
}

/* ============================================================================
 * Logging Function Tests
 * ============================================================================ */

static void test_log_debug(void **state)
{
    /* Should not crash */
    LOG_DEBUG("Test debug message: %d", 42);
}

static void test_log_info(void **state)
{
    /* Should not crash */
    LOG_INFO("Test info message: %s", "test");
}

static void test_log_warn(void **state)
{
    /* Should not crash */
    LOG_WARN("Test warning message");
}

static void test_log_error(void **state)
{
    /* Should not crash */
    LOG_ERROR("Test error message: errno=%d", 1);
}

/* ============================================================================
 * log_set_level Tests
 * ============================================================================ */

static void test_log_set_level(void **state)
{
    log_set_level(LOG_LEVEL_WARN);

    /* These should not crash */
    LOG_DEBUG("Should be filtered");
    LOG_INFO("Should be filtered");
    LOG_WARN("Should appear");
    LOG_ERROR("Should appear");
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* log_init tests */
        cmocka_unit_test_setup_teardown(test_log_init_normal, NULL, NULL),
        cmocka_unit_test(test_log_init_null_config),
        cmocka_unit_test(test_log_init_file_output),

        /* log_string_to_level tests */
        cmocka_unit_test(test_log_string_to_level_valid),
        cmocka_unit_test(test_log_string_to_level_invalid),
        cmocka_unit_test(test_log_string_to_level_null),

        /* log_level_to_string tests */
        cmocka_unit_test(test_log_level_to_string_valid),

        /* Logging function tests */
        cmocka_unit_test_setup_teardown(test_log_debug, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_log_info, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_log_warn, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_log_error, test_setup, test_teardown),

        /* log_set_level tests */
        cmocka_unit_test_setup_teardown(test_log_set_level, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
