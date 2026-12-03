/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_scan_queue.c - Unit tests for the bounded scan FIFO
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

#include <cmocka.h>

#include "scan/scan_queue.h"

/* ============================================================================
 * Helpers
 * ============================================================================ */

static void make_item(uint64_t file_id, struct scan_file_ctx *out)
{
    memset(out, 0, sizeof(*out));
    out->file_id = file_id;
    out->flow_id = file_id * 100;
    snprintf(out->path, sizeof(out->path), "/tmp/item_%lu.bin",
             (unsigned long)file_id);
    out->size = (uint32_t)file_id;
}

static void assert_item_equal(const struct scan_file_ctx *a,
                              const struct scan_file_ctx *b)
{
    assert_int_equal(a->file_id, b->file_id);
    assert_int_equal(a->flow_id, b->flow_id);
    assert_int_equal(a->size, b->size);
    assert_string_equal(a->path, b->path);
}

/* ============================================================================
 * Tests
 * ============================================================================ */

static void test_create_invalid_depth(void **state)
{
    (void)state;

    assert_null(scan_queue_create(0));
}

static void test_null_safety(void **state)
{
    struct scan_file_ctx item;

    (void)state;

    make_item(1, &item);

    /* Every call tolerates a NULL queue without crashing */
    assert_false(scan_queue_push(NULL, &item));
    assert_false(scan_queue_pop(NULL, &item));
    assert_int_equal(scan_queue_count(NULL), 0);
    assert_int_equal(scan_queue_capacity(NULL), 0);
    assert_false(scan_queue_full(NULL));
    scan_queue_destroy(NULL);
}

static void test_fifo_order(void **state)
{
    scan_queue_t *q = scan_queue_create(4);
    struct scan_file_ctx a, b, c, out;

    (void)state;
    assert_non_null(q);

    make_item(1, &a);
    make_item(2, &b);
    make_item(3, &c);

    assert_true(scan_queue_push(q, &a));
    assert_true(scan_queue_push(q, &b));
    assert_true(scan_queue_push(q, &c));
    assert_int_equal(scan_queue_count(q), 3);

    assert_true(scan_queue_pop(q, &out));
    assert_item_equal(&out, &a);
    assert_true(scan_queue_pop(q, &out));
    assert_item_equal(&out, &b);
    assert_true(scan_queue_pop(q, &out));
    assert_item_equal(&out, &c);
    assert_false(scan_queue_pop(q, &out));

    scan_queue_destroy(q);
}

static void test_full_and_backpressure(void **state)
{
    scan_queue_t *q = scan_queue_create(2);
    struct scan_file_ctx a, b, c, out;

    (void)state;
    assert_non_null(q);

    make_item(1, &a);
    make_item(2, &b);
    make_item(3, &c);

    assert_false(scan_queue_full(q));
    assert_true(scan_queue_push(q, &a));
    assert_true(scan_queue_push(q, &b));
    assert_true(scan_queue_full(q));

    /* Full queue rejects further entries: the tail callback treats this
     * as backpressure and leaves events on disk */
    assert_false(scan_queue_push(q, &c));
    assert_int_equal(scan_queue_count(q), 2);

    /* Freeing one slot lets a push succeed again */
    assert_true(scan_queue_pop(q, &out));
    assert_item_equal(&out, &a);
    assert_false(scan_queue_full(q));
    assert_true(scan_queue_push(q, &c));
    assert_int_equal(scan_queue_count(q), 2);

    scan_queue_destroy(q);
}

static void test_ring_wraparound(void **state)
{
    scan_queue_t *q = scan_queue_create(3);
    struct scan_file_ctx item, out;
    uint64_t id;

    (void)state;
    assert_non_null(q);

    /* Push/pop cycles past the capacity: head must wrap modulo cap and
     * preserve FIFO order across wraparounds */
    for (id = 1; id <= 20; id++) {
        make_item(id, &item);
        assert_true(scan_queue_push(q, &item));
        assert_true(scan_queue_pop(q, &out));
        assert_item_equal(&out, &item);
    }

    assert_int_equal(scan_queue_count(q), 0);

    scan_queue_destroy(q);
}

static void test_pop_null_out_rejected(void **state)
{
    scan_queue_t *q = scan_queue_create(2);
    struct scan_file_ctx item;

    (void)state;
    assert_non_null(q);

    make_item(1, &item);
    assert_true(scan_queue_push(q, &item));
    assert_false(scan_queue_pop(q, NULL));
    assert_int_equal(scan_queue_count(q), 1);

    scan_queue_destroy(q);
}

static void test_push_null_item_rejected(void **state)
{
    scan_queue_t *q = scan_queue_create(2);

    (void)state;
    assert_non_null(q);

    assert_false(scan_queue_push(q, NULL));
    assert_int_equal(scan_queue_count(q), 0);

    scan_queue_destroy(q);
}

static void test_capacity_reporting(void **state)
{
    scan_queue_t *q = scan_queue_create(7);

    (void)state;
    assert_non_null(q);

    assert_int_equal(scan_queue_capacity(q), 7);
    assert_int_equal(scan_queue_count(q), 0);

    scan_queue_destroy(q);
}

/* ============================================================================
 * Test Group
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_create_invalid_depth),
        cmocka_unit_test(test_null_safety),
        cmocka_unit_test(test_fifo_order),
        cmocka_unit_test(test_full_and_backpressure),
        cmocka_unit_test(test_ring_wraparound),
        cmocka_unit_test(test_pop_null_out_rejected),
        cmocka_unit_test(test_push_null_item_rejected),
        cmocka_unit_test(test_capacity_reporting),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
