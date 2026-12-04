/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * fuzz_scan_ac.c - Fuzz target for the Aho-Corasick matcher
 *
 * The input is split into a NUL-separated pattern list and a haystack:
 *
 *     pattern\0pattern\0...pattern\0 haystack
 *
 * Both the build (alphabet compression, trie, failure links, edge
 * layout) and the scan are exercised with attacker-influenced patterns,
 * which is the shape that matters for the DLP stage (the keyword list is
 * operator-supplied, the haystack is file content).
 *
 * Beyond not crashing, the target asserts a semantic invariant: every
 * reported match must really be the pattern at that position, compared
 * case-insensitively. A broken failure link shows up as a false positive
 * here instead of as a wrong detection in production.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fuzz_driver.h"
#include "scan/scan_ac.h"
#include "common/utils.h"

#define MAX_INPUT       (64 * 1024)
#define MAX_PATTERNS    64
#define MAX_REPORTED    4096

/** Pattern descriptor carved out of the input */
struct slice {
    const uint8_t *data;
    size_t len;
};

static char s_patterns[MAX_PATTERNS][256];
static struct slice s_slices[MAX_PATTERNS];

static uint8_t fold(uint8_t c)
{
    return (c >= 'A' && c <= 'Z') ? (uint8_t)(c - 'A' + 'a') : c;
}

/** True when @p pattern equals buf[end-len, end) case-insensitively */
static bool match_is_real(const struct slice *pat, const uint8_t *hay,
                          size_t hay_len, size_t end)
{
    size_t i;

    if (end < pat->len || end > hay_len) {
        return false;
    }
    for (i = 0; i < pat->len; i++) {
        if (fold(pat->data[i]) != fold(hay[end - pat->len + i])) {
            return false;
        }
    }
    return true;
}

struct verify {
    const uint8_t *hay;
    size_t hay_len;
    size_t matches;
    size_t bogus;
};

static bool on_match(void *user, uint32_t pattern, size_t end)
{
    struct verify *v = user;

    v->matches++;
    if (pattern >= MAX_PATTERNS ||
        !match_is_real(&s_slices[pattern], v->hay, v->hay_len, end)) {
        v->bogus++;
    }
    /* Bounded work per input: no need to walk a pathological match storm */
    return v->matches < MAX_REPORTED;
}

int fuzz_one(const uint8_t *data, size_t size)
{
    struct scan_ac *ac;
    struct scan_ac_hooks hooks;
    struct verify v;
    bool aborted = false;
    size_t count = 0;
    size_t off = 0;
    size_t i;
    const uint8_t *hay;
    size_t hay_len;

    if (size < 4 || size > MAX_INPUT) {
        return 0;
    }

    /* Carve patterns: every NUL ends a pattern, the rest is the haystack.
     * Empty patterns are rejected by the API, so stop the list there. */
    while (off < size && count < MAX_PATTERNS) {
        const uint8_t *nul = memchr(data + off, '\0', size - off);
        size_t len;

        if (nul == NULL) {
            break;
        }
        len = (size_t)(nul - (data + off));
        if (len == 0 || len >= sizeof(s_patterns[0])) {
            break;
        }
        memcpy(s_patterns[count], data + off, len);
        s_patterns[count][len] = '\0';
        s_slices[count].data = (const uint8_t *)s_patterns[count];
        s_slices[count].len = len;
        count++;
        off += len + 1;
    }

    hay = data + off;
    hay_len = size - off;

    if (count == 0) {
        /* No usable pattern: the API must refuse the build, scan nothing */
        const char *bad[] = { "" };

        if (scan_ac_build(bad, 1) != NULL) {
            return 1;
        }
        return 0;
    }

    {
        const char *patterns[MAX_PATTERNS];

        for (i = 0; i < count; i++) {
            patterns[i] = s_patterns[i];
        }
        ac = scan_ac_build(patterns, count);
    }
    if (ac == NULL) {
        return 0;
    }

    memset(&v, 0, sizeof(v));
    v.hay = hay;
    v.hay_len = hay_len;
    hooks.on_match = on_match;
    hooks.on_poll = NULL;
    hooks.user = &v;

    (void)scan_ac_scan(ac, hay, hay_len, &hooks, &aborted);

    if (v.bogus != 0) {
        fprintf(stderr, "[fuzz] ac: %zu bogus matches of %zu\n", v.bogus,
                v.matches);
        scan_ac_free(ac);
        return 1;
    }

    scan_ac_free(ac);
    return 0;
}

void fuzz_get_builtin_seeds(const struct fuzz_seed **seeds, size_t *count)
{
    /* patterns\0...\0haystack */
    static const uint8_t s_basic[] =
        "he\0she\0his\0hers\0"
        "ushers projectfalcon he she hers his";
    static const uint8_t s_case[] =
        "Password\0PRIVATE KEY\0-----BEGIN \0"
        "PASSWORD password PaSsWoRd private key -----BEGIN RSA";
    static const uint8_t s_binary[] = {
        'A', 'K', 'I', 'A', 0x00, 0xc3, 0xa9, 0x00,
        'a', 'k', 'i', 'a', 0xc3, 0xa9, 0xe4, 0xb8, 0xad, 0x00,
        'x', 'a', 'k', 'i', 'a', 0xc3, 0xa9, 'x', 0xe4, 0xb8, 0xad
    };
    static const uint8_t s_single[] = "aa\0aaaa";
    static struct fuzz_seed s_seeds[4];
    static bool s_ready;

    if (!s_ready) {
        s_seeds[0].data = s_basic;
        s_seeds[0].size = sizeof(s_basic) - 1;
        s_seeds[1].data = s_case;
        s_seeds[1].size = sizeof(s_case) - 1;
        s_seeds[2].data = s_binary;
        s_seeds[2].size = sizeof(s_binary);
        s_seeds[3].data = s_single;
        s_seeds[3].size = sizeof(s_single) - 1;
        s_ready = true;
    }

    *seeds = s_seeds;
    *count = sizeof(s_seeds) / sizeof(s_seeds[0]);
}

#ifdef FUZZ_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    (void)fuzz_one(data, size);
    return 0;
}
#endif
