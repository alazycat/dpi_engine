/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_ac.c - Aho-Corasick multi-pattern matcher
 *
 * Design notes (see scan_ac.h for the why):
 *
 * - Alphabet compression: only the bytes that appear in the patterns get
 *   a symbol, everything else maps to one "other" symbol that has no
 *   transition anywhere, so an unknown byte always falls back to the
 *   root in O(1) without touching the node arrays.
 * - Transitions are sparse (per-node edge slice, linear scan). A trie of
 *   long keywords has ~1-2 children per node and the root is handled by a
 *   dense 256-entry table, so nothing scans a wide edge list on the hot
 *   path; memory is ~36 B/node + 8 B/edge, bounded exactly by the total
 *   pattern length (no realloc, no growth).
 * - The trie is built with first-child/next-sibling links, then the edges
 *   are laid out contiguously per node (L2 pass) before the failure links
 *   are computed in BFS order.
 */

#include <stdlib.h>
#include <string.h>

#include "scan_ac.h"

#define AC_NO_NODE      0xFFFFFFFFu
#define AC_NO_PATTERN   0xFFFFFFFFu

struct ac_node {
    uint32_t first;     /**< TRIE: first child node; FINAL: first edge index */
    uint32_t nedge;     /**< FINAL: edges of this node */
    uint32_t link;      /**< TRIE: next sibling; FINAL: first node with an
                         *   output on this node's output chain */
    uint32_t fail;
    uint32_t olink;     /**< nearest fail-ancestor that has an output */
    uint32_t out;       /**< first pattern ending here */
    uint16_t sym;       /**< symbol on the incoming edge (root: unused) */
};

struct ac_edge {
    uint16_t sym;
    uint32_t node;
};

struct scan_ac {
    struct ac_node *nodes;
    struct ac_edge *edges;
    uint32_t *out_next;             /**< next pattern ending at the same node */
    uint32_t *root_next;            /**< byte -> root child (0 when absent) */
    uint16_t map[256];              /**< byte -> symbol */
    uint16_t other;                 /**< symbol used for bytes outside the map */
    uint32_t node_count;
    uint32_t edge_count;
    uint32_t count;                 /**< patterns */
    bool ignore_case;               /**< fold A-Z at build and scan time */
};

static uint8_t fold(uint8_t c)
{
    return (c >= 'A' && c <= 'Z') ? (uint8_t)(c - 'A' + 'a') : c;
}


/** Transition by symbol; AC_NO_NODE when the node has no such edge */
static uint32_t ac_child(const struct scan_ac *ac, uint32_t node, uint16_t sym)
{
    const struct ac_node *n = &ac->nodes[node];
    uint32_t i;

    for (i = 0; i < n->nedge; i++) {
        const struct ac_edge *e = &ac->edges[n->first + i];

        if (e->sym == sym) {
            return e->node;
        }
    }
    return AC_NO_NODE;
}

/**
 * Trie-phase lookup: the per-node edge slice does not exist yet, the
 * children are still a first-child/next-sibling list. Without this the
 * trie degenerates into one chain per pattern and nodes with the same
 * symbol under the root become unreachable after the layout pass.
 */
static uint32_t ac_trie_child(const struct scan_ac *ac, uint32_t node,
                              uint16_t sym)
{
    uint32_t child = ac->nodes[node].first;

    while (child != AC_NO_NODE) {
        if (ac->nodes[child].sym == sym) {
            return child;
        }
        child = ac->nodes[child].link;
    }
    return AC_NO_NODE;
}

/**
 * Completed goto used at build time only: walk the failure chain until a
 * transition exists. Failure links of shallower nodes are already final
 * when BFS reaches this node, so the walk terminates.
 */
static uint32_t ac_goto_build(const struct scan_ac *ac, uint32_t node,
                              uint16_t sym)
{
    for (;;) {
        uint32_t child = ac_child(ac, node, sym);

        if (child != AC_NO_NODE) {
            return child;
        }
        if (node == 0) {
            return 0;
        }
        node = ac->nodes[node].fail;
    }
}

/** Append a child node to @p parent's trie child list, return its index */
static uint32_t ac_add_child(struct scan_ac *ac, uint32_t parent, uint16_t sym)
{
    uint32_t node = ac->node_count++;

    memset(&ac->nodes[node], 0, sizeof(ac->nodes[node]));
    ac->nodes[node].first = AC_NO_NODE;
    ac->nodes[node].link = ac->nodes[parent].first;
    ac->nodes[node].fail = AC_NO_NODE;
    ac->nodes[node].olink = AC_NO_NODE;
    ac->nodes[node].out = AC_NO_PATTERN;
    ac->nodes[node].sym = sym;
    ac->nodes[parent].first = node;

    return node;
}

/**
 * Build an automaton from explicit (bytes, length) patterns.
 *
 * The length-aware form exists because rule anchors are binary: a pattern
 * like "|00 01 86 A0|" starts with a NUL, which a C-string interface would
 * read as an empty pattern.
 */
static struct scan_ac *ac_build(const uint8_t *const *patterns,
                                const size_t *lens, size_t count,
                                bool ignore_case)
{
    struct scan_ac *ac = NULL;
    uint16_t rank[256];
    uint32_t *queue = NULL;
    bool used[256] = { false };
    uint16_t next_rank = 0;
    size_t total = 0;
    size_t i;
    uint32_t n;
    unsigned b;

    if (patterns == NULL || count == 0 || count > 0x00FFFFFFu) {
        return NULL;
    }

    /* Validate, measure and collect the alphabet (folded bytes) */
    for (i = 0; i < count; i++) {
        size_t len;
        size_t k;

        if (patterns[i] == NULL || lens[i] == 0) {
            return NULL;
        }
        len = lens[i];
        total += len;
        for (k = 0; k < len; k++) {
            uint8_t c = (uint8_t)patterns[i][k];

            used[ignore_case ? fold(c) : c] = true;
        }
    }
    if (total == 0 || total >= SCAN_AC_MAX_PATTERN_BYTES) {
        return NULL;
    }

    for (b = 0; b < 256; b++) {
        if (used[b]) {
            rank[b] = next_rank++;
        }
    }

    ac = calloc(1, sizeof(*ac));
    if (ac == NULL) {
        return NULL;
    }
    ac->count = (uint32_t)count;
    ac->ignore_case = ignore_case;
    ac->other = next_rank;      /* next_rank <= 256, uint16_t holds it */

    /* map: byte -> symbol; bytes not in any pattern land on "other" */
    for (b = 0; b < 256; b++) {
        uint8_t f = ignore_case ? fold((uint8_t)b) : (uint8_t)b;

        ac->map[b] = used[f] ? rank[f] : ac->other;
    }

    /* Exact sizing: at most one node and one edge per pattern byte */
    ac->nodes = calloc(total + 1, sizeof(*ac->nodes));
    ac->edges = calloc(total, sizeof(*ac->edges));
    ac->out_next = calloc(count, sizeof(*ac->out_next));
    queue = calloc(total + 1, sizeof(*queue));
    if (ac->nodes == NULL || ac->edges == NULL || ac->out_next == NULL ||
        queue == NULL) {
        goto fail;
    }
    ac->node_count = 1;         /* node 0 = root */
    ac->nodes[0].first = AC_NO_NODE;
    ac->nodes[0].fail = 0;
    ac->nodes[0].olink = AC_NO_NODE;
    ac->nodes[0].out = AC_NO_PATTERN;

    /* --- Trie ------------------------------------------------------- */
    for (i = 0; i < count; i++) {
        const uint8_t *pat = patterns[i];
        uint32_t node = 0;
        size_t k;

        for (k = 0; k < lens[i]; k++) {
            uint16_t sym = ac->map[pat[k]];
            uint32_t child = ac_trie_child(ac, node, sym);

            if (child == AC_NO_NODE) {
                child = ac_add_child(ac, node, sym);
            }
            node = child;
        }
        ac->out_next[i] = ac->nodes[node].out;
        ac->nodes[node].out = (uint32_t)i;
    }

    /* --- Lay the edges out contiguously per node -------------------- */
    {
        uint32_t e = 0;

        for (n = 0; n < ac->node_count; n++) {
            uint32_t child = ac->nodes[n].first;
            uint32_t first = e;

            while (child != AC_NO_NODE) {
                ac->edges[e].sym = ac->nodes[child].sym;
                ac->edges[e].node = child;
                e++;
                child = ac->nodes[child].link;
            }
            ac->nodes[n].nedge = e - first;
            ac->nodes[n].first = first;
            ac->nodes[n].link = AC_NO_NODE;
        }
        ac->edge_count = e;
    }

    /* --- Root table: byte -> root child, O(1) on the hot path ------- */
    ac->root_next = calloc(256, sizeof(*ac->root_next));
    if (ac->root_next == NULL) {
        goto fail;
    }
    for (b = 0; b < 256; b++) {
        uint16_t sym = ac->map[b];
        uint32_t child = (sym == ac->other) ? AC_NO_NODE
                                           : ac_child(ac, 0, sym);

        ac->root_next[b] = (child == AC_NO_NODE) ? 0 : child;
    }

    /* --- Failure links, dictionary links, output chain heads (BFS) -- */
    {
        uint32_t head = 0;
        uint32_t tail = 0;

        queue[tail++] = 0;
        while (head < tail) {
            uint32_t node = queue[head++];
            uint32_t idx;

            for (idx = 0; idx < ac->nodes[node].nedge; idx++) {
                const struct ac_edge *e =
                    &ac->edges[ac->nodes[node].first + idx];
                uint32_t f;

                if (node == 0) {
                    f = 0;
                } else {
                    f = ac_goto_build(ac, ac->nodes[node].fail, e->sym);
                }
                ac->nodes[e->node].fail = f;
                ac->nodes[e->node].olink =
                    (ac->nodes[f].out != AC_NO_PATTERN) ? f
                                                        : ac->nodes[f].olink;
                queue[tail++] = e->node;
            }
        }
    }

    for (n = 0; n < ac->node_count; n++) {
        ac->nodes[n].link = (ac->nodes[n].out != AC_NO_PATTERN)
                                ? n
                                : ac->nodes[n].olink;
    }

    free(queue);
    return ac;

fail:
    free(queue);
    scan_ac_free(ac);
    return NULL;
}

struct scan_ac *scan_ac_build_ex(const char *const *patterns, size_t count,
                                 bool ignore_case)
{
    size_t *lens;
    size_t i;
    struct scan_ac *ac;

    if (patterns == NULL || count == 0) {
        return NULL;
    }
    lens = calloc(count, sizeof(*lens));
    if (lens == NULL) {
        return NULL;
    }
    for (i = 0; i < count; i++) {
        lens[i] = (patterns[i] != NULL) ? strlen(patterns[i]) : 0;
    }
    ac = ac_build((const uint8_t *const *)patterns, lens, count, ignore_case);
    free(lens);
    return ac;
}

struct scan_ac *scan_ac_build_bin(const uint8_t *const *patterns,
                                  const size_t *lens, size_t count,
                                  bool ignore_case)
{
    if (patterns == NULL || lens == NULL) {
        return NULL;
    }
    return ac_build(patterns, lens, count, ignore_case);
}

struct scan_ac *scan_ac_build(const char *const *patterns, size_t count)
{
    return scan_ac_build_ex(patterns, count, true);
}

void scan_ac_free(struct scan_ac *ac)
{
    if (ac == NULL) {
        return;
    }
    free(ac->nodes);
    free(ac->edges);
    free(ac->out_next);
    free(ac->root_next);
    free(ac);
}

uint32_t scan_ac_pattern_count(const struct scan_ac *ac)
{
    return (ac == NULL) ? 0 : ac->count;
}

size_t scan_ac_scan(const struct scan_ac *ac, const uint8_t *buf, size_t len,
                    const struct scan_ac_hooks *hooks, bool *aborted)
{
    struct scan_ac_scan_state {
        size_t matches;
        bool stop;
    } st = { 0, false };
    uint32_t state = 0;
    size_t i;

    if (aborted != NULL) {
        *aborted = false;
    }
    if (ac == NULL || buf == NULL || len == 0 || hooks == NULL ||
        hooks->on_match == NULL) {
        return 0;
    }

    for (i = 0; i < len; i++) {
        uint8_t b = buf[i];
        uint32_t next;

        if (state == 0) {
            /* Root: a byte-keyed table, no symbol lookup and no fail walk */
            next = ac->root_next[b];
        } else {
            uint16_t sym = ac->map[b];
            uint32_t node = state;

            for (;;) {
                uint32_t child;

                if (sym == ac->other) {
                    /* No pattern holds this byte: only the root survives */
                    next = 0;
                    break;
                }
                child = ac_child(ac, node, sym);
                if (child != AC_NO_NODE) {
                    next = child;
                    break;
                }
                if (node == 0) {
                    next = ac->root_next[b];
                    break;
                }
                node = ac->nodes[node].fail;
            }
        }
        state = next;

        /* Root never ends a pattern, and most bytes are root transitions,
         * so the output-chain walk sits behind one predicted branch. */
        if (state != 0) {
            uint32_t oh = ac->nodes[state].link;

            while (oh != AC_NO_NODE) {
                uint32_t pat;

                for (pat = ac->nodes[oh].out; pat != AC_NO_PATTERN;
                     pat = ac->out_next[pat]) {
                    st.matches++;
                    if (!hooks->on_match(hooks->user, pat, i + 1)) {
                        st.stop = true;
                        goto done;
                    }
                }
                oh = ac->nodes[oh].olink;
            }
        }

        if (hooks->on_poll != NULL &&
            ((i + 1) & (SCAN_AC_POLL_STEP - 1)) == 0 &&
            !hooks->on_poll(hooks->user)) {
            st.stop = true;
            break;
        }
    }

done:
    if (aborted != NULL) {
        *aborted = st.stop;
    }
    return st.matches;
}
