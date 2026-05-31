/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_fr_file.c - Unit tests for File Reassembly (Edge Cases)
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

#include <cmocka.h>

#include "file_restore/fr_file.h"
#include "include/dpi_errno.h"

/* ============================================================================
 * Test Cases - Edge Cases Only
 * ============================================================================ */

static void test_fr_file_path_null(void **state)
{
    const char *path;

    path = fr_file_path(NULL);
    assert_null(path);
}

static void test_fr_file_size_null(void **state)
{
    uint32_t size;

    size = fr_file_size(NULL);
    assert_int_equal(size, 0);
}

static void test_fr_file_destroy_null(void **state)
{
    /* Should not crash */
    fr_file_destroy(NULL);
}

static void test_fr_file_complete_null(void **state)
{
    int ret;

    ret = fr_file_complete(NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_fr_file_write_null_ctx(void **state)
{
    uint8_t data[10] = {0};
    int ret;

    ret = fr_file_write(NULL, data, 10);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_fr_file_write_null_data(void **state)
{
    int ret;

    ret = fr_file_write((file_context_t *)0x1, NULL, 10);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_fr_file_write_zero_len(void **state)
{
    uint8_t data[10] = {0};
    int ret;

    ret = fr_file_write((file_context_t *)0x1, data, 0);
    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * Test Runner
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* Edge case tests - no DPDK required */
        cmocka_unit_test(test_fr_file_path_null),
        cmocka_unit_test(test_fr_file_size_null),
        cmocka_unit_test(test_fr_file_destroy_null),
        cmocka_unit_test(test_fr_file_complete_null),
        cmocka_unit_test(test_fr_file_write_null_ctx),
        cmocka_unit_test(test_fr_file_write_null_data),
        cmocka_unit_test(test_fr_file_write_zero_len),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
