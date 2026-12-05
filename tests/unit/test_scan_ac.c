/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_scan_ac.c - Unit tests for the Aho-Corasick matcher
 *
 * The engine is the hot path of the L3 DLP stage, so the tests pin the
 * two things that make it useful: every pattern is found exactly once per
 * occurrence (including the failure-link cases where a match ends inside
 * another pattern), and both abort paths (match callback, deadline poll)
 * stop the scan without reading past the buffer.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <cmocka.h>

#include "scan/scan_ac.h"

/* ============================================================================
 * Collectors
 * ============================================================================ */

#define MAX_RECORDED 64

struct collector {
    uint32_t pat[MAX_RECORDED];
    size_t end[MAX_RECORDED];
    size_t n;
    size_t stop_after;      /**< 0 = never abort */
    size_t polls;
    size_t poll_stop_after; /**< 0 = never abort on poll */
    bool aborted;
};

static bool collect(void *user, uint32_t pattern, size_t end)
{
    struct collector *c = user;

    if (c->n < MAX_RECORDED) {
        c->pat[c->n] = pattern;
        c->end[c->n] = end;
    }
    c->n++;
    if (c->stop_after != 0 && c->n >= c->stop_after) {
        return false;
    }
    return true;
}

static bool poll_count(void *user)
{
    struct collector *c = user;

    c->polls++;
    if (c->poll_stop_after != 0 && c->polls >= c->poll_stop_after) {
        return false;
    }
    return true;
}

static size_t run(const struct scan_ac *ac, const char *text,
                  struct collector *c)
{
    struct scan_ac_hooks hooks = { collect, poll_count, c };

    memset(c, 0, sizeof(*c));
    return scan_ac_scan(ac, (const uint8_t *)text, strlen(text), &hooks,
                        &c->aborted);
}

/** True when (pattern, end) was reported at least once */
static bool saw(const struct collector *c, uint32_t pattern, size_t end)
{
    size_t i;

    for (i = 0; i < c->n && i < MAX_RECORDED; i++) {
        if (c->pat[i] == pattern && c->end[i] == end) {
            return true;
        }
    }
    return false;
}

/* ============================================================================
 * Build
 * ============================================================================ */

static void test_build_rejects_invalid(void **state)
{
    const char *one[] = { "abc" };
    const char *empty[] = { "" };
    const char *with_null[] = { "abc", NULL };

    (void)state;

    assert_null(scan_ac_build(NULL, 1));
    assert_null(scan_ac_build(one, 0));
    assert_null(scan_ac_build(empty, 1));
    assert_null(scan_ac_build(with_null, 2));

    /* NULL automaton is inert, not fatal */
    assert_int_equal(scan_ac_pattern_count(NULL), 0);
    assert_int_equal(scan_ac_scan(NULL, (const uint8_t *)"abc", 3, NULL, NULL),
                     0);
    scan_ac_free(NULL);
}

static void test_pattern_count_preserved(void **state)
{
    const char *pats[] = { "alpha", "beta", "gamma" };
    struct scan_ac *ac = scan_ac_build(pats, 3);

    (void)state;

    assert_non_null(ac);
    assert_int_equal(scan_ac_pattern_count(ac), 3);
    scan_ac_free(ac);
}

/* ============================================================================
 * Matching
 * ============================================================================ */

static void test_single_pattern_offsets(void **state)
{
    const char *pats[] = { "needle" };
    struct scan_ac *ac = scan_ac_build(pats, 1);
    struct collector c;

    (void)state;

    assert_non_null(ac);
    assert_int_equal(run(ac, "a needle here", &c), 1);
    assert_true(saw(&c, 0, 8));     /* "needle" ends at index 8 */
    assert_false(c.aborted);

    /* Occurrence at the very end and at the very start */
    assert_int_equal(run(ac, "needle", &c), 1);
    assert_true(saw(&c, 0, 6));
    assert_int_equal(run(ac, "needlenotneedle", &c), 2);
    assert_true(saw(&c, 0, 6));
    assert_true(saw(&c, 0, 15));

    /* No match at all */
    assert_int_equal(run(ac, "needl", &c), 0);
    assert_int_equal(c.n, 0);

    /* Empty buffer */
    assert_int_equal(scan_ac_scan(ac, (const uint8_t *)"", 0, NULL, NULL), 0);

    scan_ac_free(ac);
}

static void test_failure_links_report_suffix_matches(void **state)
{
    /* The textbook automaton: "he" must be reported inside "she", and
     * "hers" must not swallow the "he" that starts it. */
    const char *pats[] = { "he", "she", "his", "hers" };
    struct scan_ac *ac = scan_ac_build(pats, 4);
    struct collector c;

    (void)state;

    assert_non_null(ac);
    assert_int_equal(run(ac, "ushers", &c), 3);   /* she, he, hers */
    assert_true(saw(&c, 0, 4));     /* he  */
    assert_true(saw(&c, 1, 4));     /* she */
    assert_true(saw(&c, 3, 6));     /* hers */

    /* his / hers+he / he / she+he / she+he+hers */
    assert_int_equal(run(ac, "his hers he she ushers", &c), 9);
    assert_true(saw(&c, 2, 3));     /* his */

    scan_ac_free(ac);
}

static void test_case_insensitive(void **state)
{
    const char *pats[] = { "HeLLo", "ProjectFalcon" };
    struct scan_ac *ac = scan_ac_build(pats, 2);
    struct collector c;

    (void)state;

    assert_non_null(ac);
    assert_int_equal(run(ac, "hello HELLO hElLo", &c), 3);
    assert_true(saw(&c, 0, 5));
    assert_true(saw(&c, 0, 11));
    assert_true(saw(&c, 0, 17));

    assert_int_equal(run(ac, "projectfalcon PROJECTFALCON", &c), 2);
    assert_true(saw(&c, 1, 13));

    scan_ac_free(ac);
}

static void test_overlapping_occurrences(void **state)
{
    const char *pats[] = { "aa", "aba" };
    struct scan_ac *ac = scan_ac_build(pats, 2);
    struct collector c;

    (void)state;

    assert_non_null(ac);
    /* "aaaa" holds "aa" at 0, 1 and 2: overlapping hits are reported */
    assert_int_equal(run(ac, "aaaa", &c), 3);
    assert_true(saw(&c, 0, 2));
    assert_true(saw(&c, 0, 3));
    assert_true(saw(&c, 0, 4));

    assert_int_equal(run(ac, "ababa", &c), 2);    /* aba at 0 and 2 */
    assert_true(saw(&c, 1, 3));
    assert_true(saw(&c, 1, 5));

    scan_ac_free(ac);
}

static void test_shared_prefix_and_sibling_branches(void **state)
{
    /* Three patterns with the same first byte exercise the shared-prefix
     * trie and the root table (the bug that shipped a trie per pattern). */
    const char *pats[] = { "alpha", "alto", "alpine", "beta" };
    struct scan_ac *ac = scan_ac_build(pats, 4);
    struct collector c;

    (void)state;

    assert_non_null(ac);
    assert_int_equal(run(ac, "alpha alto alpine alphabet beta", &c), 5);
    assert_true(saw(&c, 0, 5));
    assert_true(saw(&c, 0, 23));    /* "alphabet" starts with "alpha" */
    assert_true(saw(&c, 1, 10));
    assert_true(saw(&c, 2, 17));
    assert_true(saw(&c, 3, 31));

    scan_ac_free(ac);
}

static void test_non_ascii_bytes(void **state)
{
    const char *pats[] = { "\xe4\xb8\xad\xe6\x96\x87", "caf\xc3\xa9" };
    struct scan_ac *ac = scan_ac_build(pats, 2);
    struct collector c;

    (void)state;

    assert_non_null(ac);
    assert_int_equal(run(ac, "prefix \xe4\xb8\xad\xe6\x96\x87 suffix", &c), 1);
    assert_true(saw(&c, 0, 13));
    assert_int_equal(run(ac, "un caf\xc3\xa9 noir", &c), 1);
    assert_true(saw(&c, 1, 8));

    scan_ac_free(ac);
}

static void test_long_pattern_at_buffer_end(void **state)
{
    char pattern[201];
    char text[512];
    const char *pats[1];
    struct scan_ac *ac;
    struct collector c;
    size_t i;

    (void)state;

    for (i = 0; i < sizeof(pattern) - 1; i++) {
        pattern[i] = (char)('a' + (int)(i % 26));
    }
    pattern[sizeof(pattern) - 1] = '\0';

    snprintf(text, sizeof(text), "x%sy", pattern);
    pats[0] = pattern;

    ac = scan_ac_build(pats, 1);
    assert_non_null(ac);

    assert_int_equal(run(ac, text, &c), 1);
    assert_true(saw(&c, 0, 201));

    scan_ac_free(ac);
}

/* ============================================================================
 * Abort Paths
 * ============================================================================ */

static void test_match_callback_aborts(void **state)
{
    const char *pats[] = { "ab" };
    struct scan_ac *ac = scan_ac_build(pats, 1);
    struct collector c;
    size_t hits;

    (void)state;

    assert_non_null(ac);

    /* run() clears the collector, so arm it afterwards */
    assert_int_equal(run(ac, "ab ab ab ab", &c), 4);
    assert_false(c.aborted);

    memset(&c, 0, sizeof(c));
    c.stop_after = 2;
    hits = scan_ac_scan(ac, (const uint8_t *)"ab ab ab ab", 11,
                        &(struct scan_ac_hooks){ collect, NULL, &c },
                        &c.aborted);
    assert_int_equal(hits, 2);
    assert_true(c.aborted);

    /* Bounded work: the scan stops on the first hit, not at the end */
    memset(&c, 0, sizeof(c));
    c.stop_after = 1;
    hits = scan_ac_scan(ac, (const uint8_t *)"ab ab ab ab", 11,
                        &(struct scan_ac_hooks){ collect, NULL, &c },
                        &c.aborted);
    assert_int_equal(hits, 1);
    assert_true(c.aborted);

    scan_ac_free(ac);
}

static void test_poll_aborts_large_buffer(void **state)
{
    const char *pats[] = { "zzz" };
    struct scan_ac *ac = scan_ac_build(pats, 1);
    struct collector c;
    uint8_t *buf;
    struct scan_ac_hooks hooks = { collect, poll_count, &c };
    size_t len = SCAN_AC_POLL_STEP * 3;

    (void)state;

    buf = malloc(len);
    assert_non_null(buf);
    memset(buf, 'q', len);

    assert_non_null(ac);
    memset(&c, 0, sizeof(c));
    c.poll_stop_after = 2;
    assert_int_equal(scan_ac_scan(ac, buf, len, &hooks, &c.aborted), 0);
    assert_true(c.aborted);
    assert_int_equal(c.polls, 2);

    /* Without an early stop every poll step is visited */
    memset(&c, 0, sizeof(c));
    assert_int_equal(scan_ac_scan(ac, buf, len, &hooks, &c.aborted), 0);
    assert_false(c.aborted);
    assert_int_equal(c.polls, 3);

    free(buf);
    scan_ac_free(ac);
}

/* ============================================================================
 * Scale
 * ============================================================================ */

#define MANY_PATTERNS 300

struct tally {
    uint32_t seen[MANY_PATTERNS];
    size_t matches;
};

static bool tally_match(void *user, uint32_t pattern, size_t end)
{
    struct tally *t = user;

    (void)end;
    assert_true(pattern < MANY_PATTERNS);
    t->seen[pattern]++;
    t->matches++;
    return true;
}

static void test_many_patterns_all_found(void **state)
{
    char storage[MANY_PATTERNS][32];
    const char *pats[MANY_PATTERNS];
    struct scan_ac *ac;
    struct tally t;
    char text[64 * MANY_PATTERNS];
    struct scan_ac_hooks hooks = { tally_match, NULL, &t };
    bool aborted = false;
    size_t off = 0;
    int i;

    (void)state;

    for (i = 0; i < MANY_PATTERNS; i++) {
        snprintf(storage[i], sizeof(storage[i]), "kw%03d-%s", i, "token");
        pats[i] = storage[i];
        off += (size_t)snprintf(text + off, sizeof(text) - off, "%s ", pats[i]);
    }
    /* One occurrence of each, plus a trailing non-match */
    off += (size_t)snprintf(text + off, sizeof(text) - off, "kw999-nope");

    ac = scan_ac_build(pats, MANY_PATTERNS);
    assert_non_null(ac);

    memset(&t, 0, sizeof(t));
    assert_int_equal(scan_ac_scan(ac, (const uint8_t *)text, strlen(text),
                                  &hooks, &aborted), MANY_PATTERNS);
    assert_false(aborted);
    assert_int_equal(t.matches, MANY_PATTERNS);
    for (i = 0; i < MANY_PATTERNS; i++) {
        assert_int_equal(t.seen[i], 1);
    }

    scan_ac_free(ac);
}

/* ============================================================================
 * Test Group
 * ============================================================================ */

/* Rule anchors are binary: a pattern may start with a NUL byte, which the
 * C-string form cannot express (strlen says 0). The length-aware form has to
 * match it like any other byte. */
static void test_binary_patterns(void **state)
{
    static const uint8_t p0[] = { 0x00, 0x01, 0x86, 0xA0 };
    static const uint8_t p1[] = { 'e', 'v', 'i', 'l', 0x00 };
    static const uint8_t *const pats[] = { p0, p1 };
    static const size_t lens[] = { sizeof(p0), sizeof(p1) };
    static const uint8_t hay[] = { 'x', 0x00, 0x01, 0x86, 0xA0, 'y' };
    static const uint8_t hay2[] = { 'z', 'e', 'v', 'i', 'l', 0x00, 'z' };
    struct collector c;
    struct scan_ac_hooks hooks;
    struct scan_ac *ac;

    (void)state;

    ac = scan_ac_build_bin(pats, lens, 2, false);
    assert_non_null(ac);
    hooks.on_match = collect;
    hooks.on_poll = poll_count;
    hooks.user = &c;

    memset(&c, 0, sizeof(c));
    assert_int_equal(scan_ac_scan(ac, hay, sizeof(hay), &hooks, &c.aborted),
                     1);
    assert_true(saw(&c, 0, 5));         /* ends right after the pattern */

    memset(&c, 0, sizeof(c));
    assert_int_equal(scan_ac_scan(ac, hay2, sizeof(hay2), &hooks, &c.aborted),
                     1);
    assert_true(saw(&c, 1, 6));

    scan_ac_free(ac);

    /* The C-string form still works for text patterns */
    {
        static const char *const txt[] = { "admin", "login" };
        struct scan_ac *t = scan_ac_build_ex(txt, 2, false);

        assert_non_null(t);
        memset(&c, 0, sizeof(c));
        assert_int_equal(scan_ac_scan(t, (const uint8_t *)"x/login", 7, &hooks,
                                      &c.aborted), 1);
        assert_true(saw(&c, 1, 7));     /* "login" ends at the last byte */
        scan_ac_free(t);
    }
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_build_rejects_invalid),
        cmocka_unit_test(test_pattern_count_preserved),
        cmocka_unit_test(test_single_pattern_offsets),
        cmocka_unit_test(test_failure_links_report_suffix_matches),
        cmocka_unit_test(test_case_insensitive),
        cmocka_unit_test(test_overlapping_occurrences),
        cmocka_unit_test(test_shared_prefix_and_sibling_branches),
        cmocka_unit_test(test_non_ascii_bytes),
        cmocka_unit_test(test_long_pattern_at_buffer_end),
        cmocka_unit_test(test_match_callback_aborts),
        cmocka_unit_test(test_poll_aborts_large_buffer),
        cmocka_unit_test(test_many_patterns_all_found),
        cmocka_unit_test(test_binary_patterns),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
