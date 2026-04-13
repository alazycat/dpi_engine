/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_hash.c - Unit tests for hash table
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>

#include "common/hash.h"
#include "include/dpi_errno.h"

/* ============================================================================
 * Test Setup/Teardown
 * ============================================================================ */

static dpi_hash_t *g_hash = NULL;

static int test_setup(void **state)
{
    hash_config_t config = {
        .entries = 64,
        .key_len = sizeof(uint32_t),
    };

    g_hash = dpi_hash_create(&config);
    assert_non_null(g_hash);

    *state = g_hash;
    return 0;
}

static int test_teardown(void **state)
{
    dpi_hash_t *hash = (dpi_hash_t *)*state;

    if (hash != NULL) {
        dpi_hash_destroy(hash);
    }

    return 0;
}

/* ============================================================================
 * dpi_hash_create Tests
 * ============================================================================ */

static void test_hash_create_normal(void **state)
{
    hash_config_t config = {
        .entries = 128,
        .key_len = sizeof(uint64_t),
    };

    dpi_hash_t *hash = dpi_hash_create(&config);
    assert_non_null(hash);

    dpi_hash_destroy(hash);
}

static void test_hash_create_null_config(void **state)
{
    dpi_hash_t *hash = dpi_hash_create(NULL);
    assert_null(hash);
}

static void test_hash_create_zero_entries(void **state)
{
    hash_config_t config = {
        .entries = 0,
        .key_len = sizeof(uint32_t),
    };

    dpi_hash_t *hash = dpi_hash_create(&config);
    /* Should fail or create with minimum size */
    if (hash != NULL) {
        dpi_hash_destroy(hash);
    }
}

/* ============================================================================
 * dpi_hash_add Tests
 * ============================================================================ */

static void test_hash_add_normal(void **state)
{
    dpi_hash_t *hash = (dpi_hash_t *)*state;
    uint32_t key = 12345;
    void *value = (void *)0xDEADBEEF;
    int ret;

    ret = dpi_hash_add(hash, &key, value);
    assert_int_equal(ret, DPI_SUCCESS);
}

static void test_hash_add_null_key(void **state)
{
    dpi_hash_t *hash = (dpi_hash_t *)*state;
    int ret;

    ret = dpi_hash_add(hash, NULL, (void *)0x1234);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_hash_add_null_hash(void **state)
{
    uint32_t key = 12345;
    int ret;

    ret = dpi_hash_add(NULL, &key, (void *)0x1234);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_hash_add_duplicate(void **state)
{
    dpi_hash_t *hash = (dpi_hash_t *)*state;
    uint32_t key = 12345;
    int ret;

    /* First add should succeed */
    ret = dpi_hash_add(hash, &key, (void *)0x1111);
    assert_int_equal(ret, DPI_SUCCESS);

    /* Second add with same key should fail or update */
    ret = dpi_hash_add(hash, &key, (void *)0x2222);
    /* Implementation may allow update or return error */
}

/* ============================================================================
 * dpi_hash_lookup Tests
 * ============================================================================ */

static void test_hash_lookup_found(void **state)
{
    dpi_hash_t *hash = (dpi_hash_t *)*state;
    uint32_t key = 12345;
    void *value = (void *)0xDEADBEEF;
    void *found = NULL;
    int ret;

    ret = dpi_hash_add(hash, &key, value);
    assert_int_equal(ret, DPI_SUCCESS);

    ret = dpi_hash_lookup(hash, &key, &found);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_ptr_equal(found, value);
}

static void test_hash_lookup_not_found(void **state)
{
    dpi_hash_t *hash = (dpi_hash_t *)*state;
    uint32_t key = 99999;
    void *found = NULL;
    int ret;

    ret = dpi_hash_lookup(hash, &key, &found);
    assert_int_equal(ret, -DPI_ENOENT);
}

static void test_hash_lookup_null_params(void **state)
{
    dpi_hash_t *hash = (dpi_hash_t *)*state;
    uint32_t key = 12345;
    void *found = NULL;
    int ret;

    ret = dpi_hash_lookup(NULL, &key, &found);
    assert_int_equal(ret, -DPI_EINVAL);

    ret = dpi_hash_lookup(hash, NULL, &found);
    assert_int_equal(ret, -DPI_EINVAL);

    /* NULL value parameter is allowed (for existence check) */
    ret = dpi_hash_lookup(hash, &key, NULL);
    /* Returns -DPI_ENOENT because key doesn't exist, not because value is NULL */
    assert_int_equal(ret, -DPI_ENOENT);
}

/* ============================================================================
 * dpi_hash_del Tests
 * ============================================================================ */

static void test_hash_del_normal(void **state)
{
    dpi_hash_t *hash = (dpi_hash_t *)*state;
    uint32_t key = 12345;
    void *value = (void *)0xDEADBEEF;
    int ret;

    ret = dpi_hash_add(hash, &key, value);
    assert_int_equal(ret, DPI_SUCCESS);

    ret = dpi_hash_del(hash, &key);
    assert_int_equal(ret, DPI_SUCCESS);

    /* Lookup should fail after delete */
    void *found = NULL;
    ret = dpi_hash_lookup(hash, &key, &found);
    assert_int_equal(ret, -DPI_ENOENT);
}

static void test_hash_del_not_found(void **state)
{
    dpi_hash_t *hash = (dpi_hash_t *)*state;
    uint32_t key = 99999;
    int ret;

    ret = dpi_hash_del(hash, &key);
    assert_int_equal(ret, -DPI_ENOENT);
}

static void test_hash_del_null_params(void **state)
{
    uint32_t key = 12345;
    int ret;

    ret = dpi_hash_del(NULL, &key);
    assert_int_equal(ret, -DPI_EINVAL);

    ret = dpi_hash_del((dpi_hash_t *)1, NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * Hash Capacity Tests
 * ============================================================================ */

static void test_hash_capacity(void **state)
{
    dpi_hash_t *hash;
    hash_config_t config = {
        .entries = 32,
        .key_len = sizeof(uint32_t),
    };

    hash = dpi_hash_create(&config);
    assert_non_null(hash);

    /* Add entries up to capacity */
    uint32_t i;
    int ret;
    for (i = 0; i < 30; i++) {
        ret = dpi_hash_add(hash, &i, (void *)(uintptr_t)i);
        assert_int_equal(ret, DPI_SUCCESS);
    }

    dpi_hash_destroy(hash);
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* dpi_hash_create tests */
        cmocka_unit_test(test_hash_create_normal),
        cmocka_unit_test(test_hash_create_null_config),
        cmocka_unit_test(test_hash_create_zero_entries),

        /* dpi_hash_add tests */
        cmocka_unit_test_setup_teardown(test_hash_add_normal, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_hash_add_null_key, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_hash_add_null_hash, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_hash_add_duplicate, test_setup, test_teardown),

        /* dpi_hash_lookup tests */
        cmocka_unit_test_setup_teardown(test_hash_lookup_found, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_hash_lookup_not_found, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_hash_lookup_null_params, test_setup, test_teardown),

        /* dpi_hash_del tests */
        cmocka_unit_test_setup_teardown(test_hash_del_normal, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_hash_del_not_found, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_hash_del_null_params, test_setup, test_teardown),

        /* Capacity tests */
        cmocka_unit_test(test_hash_capacity),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
