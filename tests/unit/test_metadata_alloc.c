/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_metadata_alloc.c - Injectable metadata state allocator
 *
 * The metadata handlers normally take their per-flow state from a DPDK
 * mempool, which needs rte_eal_init(). This group proves the injected
 * allocator path works without EAL: registry init, handler enumeration,
 * state alloc/free accounting and one real parser (Redis) end to end.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <cmocka.h>

#include "metadata/metadata_handler.h"
#include "metadata/metadata_types.h"
#include "dpi_errno.h"

/* ============================================================================
 * Test Allocator
 * ============================================================================ */

/* A static slot pool instead of malloc: the test only needs to prove the
 * injected allocator is used and that the framework zeroes the block, and
 * heap traffic would just give cmocka's leak checker something to argue
 * about. Slots are pre-filled with a poison byte so zeroing is visible. */
#define POOL_SLOTS      4
#define POOL_SLOT_SIZE  (64 * 1024)
#define POOL_POISON     0xA5

static uint8_t s_pool[POOL_SLOTS][POOL_SLOT_SIZE];
static bool s_slot_used[POOL_SLOTS];
static int s_allocs;
static int s_frees;
static size_t s_last_size;

static void pool_reset(void)
{
    memset(s_pool, POOL_POISON, sizeof(s_pool));
    memset(s_slot_used, 0, sizeof(s_slot_used));
    s_allocs = 0;
    s_frees = 0;
    s_last_size = 0;
}

static void *slot_alloc(size_t size, void *user)
{
    int i;

    (void)user;

    for (i = 0; i < POOL_SLOTS; i++) {
        if (!s_slot_used[i] && size <= POOL_SLOT_SIZE) {
            s_slot_used[i] = true;
            s_allocs++;
            s_last_size = size;
            return s_pool[i];
        }
    }
    return NULL;
}

static void slot_free(void *state, void *user)
{
    int i;

    (void)user;

    for (i = 0; i < POOL_SLOTS; i++) {
        if (state == s_pool[i]) {
            if (s_slot_used[i]) {
                s_slot_used[i] = false;
                s_frees++;
            }
            return;
        }
    }
}

static const metadata_handler_t *first_stateful_handler(void)
{
    uint32_t i;

    for (i = 0; i < metadata_handler_count(); i++) {
        const metadata_handler_t *h = metadata_handler_at(i);

        if (h != NULL && h->state_size > 0) {
            return h;
        }
    }
    return NULL;
}

/* ============================================================================
 * Fixtures
 * ============================================================================ */

static int setup(void **state)
{
    (void)state;

    pool_reset();

    /* Must run before the first allocation: no EAL, no mempool */
    assert_int_equal(metadata_handler_set_allocator(slot_alloc, slot_free,
                                                    NULL),
                     DPI_SUCCESS);
    assert_int_equal(metadata_handlers_init(16, -1), DPI_SUCCESS);

    return 0;
}

static int teardown(void **state)
{
    (void)state;

    metadata_handlers_cleanup();
    (void)metadata_handler_set_allocator(NULL, NULL, NULL);

    return 0;
}

/* ============================================================================
 * Tests
 * ============================================================================ */

static void test_registry_enumerates_handlers(void **state)
{
    uint32_t count;
    uint32_t i;
    bool saw_http = false;

    (void)state;

    count = metadata_handler_count();
    assert_true(count >= 11);

    for (i = 0; i < count; i++) {
        const metadata_handler_t *h = metadata_handler_at(i);

        assert_non_null(h);
        assert_non_null(h->name);
        assert_int_equal(metadata_handler_find(h->protocol_id), h);
        if (strcmp(h->name, "HTTP") == 0) {
            saw_http = true;
        }
    }
    assert_true(saw_http);

    /* Out of range must be NULL, not a crash */
    assert_null(metadata_handler_at(count));
    assert_null(metadata_handler_at(9999));
}

static void test_alloc_uses_injected_allocator(void **state)
{
    const metadata_handler_t *h;
    void *handler_state;

    (void)state;

    h = first_stateful_handler();
    assert_non_null(h);

    handler_state = metadata_state_alloc(h);
    assert_non_null(handler_state);
    assert_int_equal(s_allocs, 1);
    assert_int_equal(s_last_size, h->state_size);

    /* Zeroed by the framework (the slot was poisoned in pool_reset), so a
     * parser's "field not seen yet" checks work without the allocator
     * having to care */
    {
        const uint8_t *bytes = handler_state;
        size_t i;

        assert_true(handler_state == (void *)s_pool[0]);
        for (i = 0; i < h->state_size; i++) {
            assert_int_equal(bytes[i], 0);
        }
    }

    metadata_state_free(handler_state);
    assert_int_equal(s_frees, 1);
}

static void test_alloc_rejects_stateless_handler(void **state)
{
    const metadata_handler_t *h = NULL;
    uint32_t i;

    (void)state;

    for (i = 0; i < metadata_handler_count(); i++) {
        if (metadata_handler_at(i)->state_size == 0) {
            h = metadata_handler_at(i);
            break;
        }
    }
    assert_non_null(h);

    assert_null(metadata_state_alloc(h));
    assert_int_equal(s_allocs, 0);
}

static void test_null_safety(void **state)
{
    (void)state;

    assert_null(metadata_state_alloc(NULL));
    metadata_state_free(NULL);
    assert_int_equal(s_frees, 0);
    assert_null(metadata_handler_find(65535));
    assert_false(metadata_handler_exists(65535));
}

static void test_real_parser_end_to_end(void **state)
{
    static const uint8_t cmd[] = "*2\r\n$3\r\nGET\r\n$4\r\nkey1\r\n";
    const metadata_handler_t *redis = NULL;
    metadata_result_t out;
    char json[1024];
    void *handler_state;
    uint32_t i;
    int n;

    (void)state;

    for (i = 0; i < metadata_handler_count(); i++) {
        const metadata_handler_t *h = metadata_handler_at(i);

        if (strcmp(h->name, "Redis") == 0) {
            redis = h;
            break;
        }
    }
    assert_non_null(redis);
    assert_non_null(redis->process_packet);
    assert_non_null(redis->extract);
    assert_non_null(redis->to_json);

    handler_state = metadata_state_alloc(redis);
    assert_non_null(handler_state);
    assert_int_equal(redis->process_packet(cmd, (uint16_t)sizeof(cmd) - 1, true,
                                           handler_state),
                     DPI_SUCCESS);

    memset(&out, 0, sizeof(out));
    assert_int_equal(redis->extract(NULL, &out, handler_state), DPI_SUCCESS);

    memset(json, 0, sizeof(json));
    n = redis->to_json(&out, json, sizeof(json));
    assert_true(n > 0);
    /* to_json emits {"type":"Redis",...} */
    assert_non_null(strstr(json, "\"type\":\"Redis\""));

    metadata_state_free(handler_state);
    assert_int_equal(s_allocs, 1);
    assert_int_equal(s_frees, 1);
}

static void test_allocator_can_be_cleared(void **state)
{
    (void)state;

    /* No states are checked out and no mempool was ever created, so
     * swapping back to the default allocator is allowed */
    metadata_handlers_cleanup();
    assert_int_equal(metadata_handler_set_allocator(NULL, NULL, NULL),
                     DPI_SUCCESS);
    assert_int_equal(metadata_handlers_init(16, -1), DPI_SUCCESS);
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_registry_enumerates_handlers,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_alloc_uses_injected_allocator,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_alloc_rejects_stateless_handler,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_null_safety, setup, teardown),
        cmocka_unit_test_setup_teardown(test_real_parser_end_to_end,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_allocator_can_be_cleared,
                                        setup, teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
