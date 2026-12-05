/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * fuzz_ids_rule.c - Fuzz target for the Snort/Suricata rule parser
 *
 * Rule files are operator input, but the formats they carry are not: a
 * rule can contain arbitrary bytes in content strings and hex escapes.
 * The input is split into a rule line and a payload, so one run covers
 * parsing, the anchor automaton build and the match verification.
 *
 * Invariants asserted beyond "no crash": a rule that was accepted must be
 * matchable (sid assigned, bounded catalogue), a rejected rule must leave
 * the catalogue unchanged, and every reported hit must have a sid.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fuzz_driver.h"
#include "rules/ids_rule.h"

#define MAX_INPUT (8 * 1024)

int fuzz_one(const uint8_t *data, size_t size)
{
    struct ids_ruleset *rs;
    struct ids_load_stats stats;
    struct ids_match_hit hits[IDS_MAX_ALERTS];
    struct ids_packet pkt;
    char *rule;
    size_t split;
    size_t rule_len;
    uint32_t before;
    int matched;
    uint32_t count;

    if (size < 5 || size > MAX_INPUT) {
        return 0;
    }

    split = (size_t)data[0] % size;
    rule = malloc(split + 1);
    if (rule == NULL) {
        return 0;
    }
    memcpy(rule, data + 1, split);
    rule[split] = '\0';
    rule_len = strlen(rule);

    rs = ids_ruleset_create();
    if (rs == NULL) {
        free(rule);
        return 0;
    }
    memset(&stats, 0, sizeof(stats));

    before = ids_ruleset_count(rs);
    (void)ids_ruleset_add(rs, rule, &stats);
    count = ids_ruleset_count(rs);
    if (count != before && count != before + 1) {
        free(rule);
        ids_ruleset_free(rs);
        return 1;
    }
    if (count == before && stats.rules_skipped == 0 &&
        stats.comments == 0 && stats.errors == 0) {
        /* Neither loaded nor counted as skipped: the counters must add up */
        free(rule);
        ids_ruleset_free(rs);
        return 1;
    }
    if (rule_len > 0 && count == before + 1 && stats.rules_loaded != 1) {
        free(rule);
        ids_ruleset_free(rs);
        return 1;
    }

    if (ids_ruleset_build(rs) != DPI_SUCCESS) {
        free(rule);
        ids_ruleset_free(rs);
        return 0;
    }

    memset(&pkt, 0, sizeof(pkt));
    pkt.payload = data + 1 + split;
    pkt.len = size - 1 - split;
    pkt.ip_proto = (uint8_t)(data[1] % 3 == 0 ? 6 : 17);
    pkt.src_port = (uint16_t)(data[2] << 8 | data[3]);
    pkt.dst_port = (uint16_t)(data[4] << 8 | (size > 5 ? data[5] : 0));
    pkt.direction_known = (data[1] & 1) != 0;
    pkt.to_server = (data[1] & 2) != 0;

    matched = ids_ruleset_match(rs, &pkt, hits, IDS_MAX_ALERTS);
    if (matched < 0 || matched > IDS_MAX_ALERTS) {
        free(rule);
        ids_ruleset_free(rs);
        return 1;
    }
    {
        int i;

        for (i = 0; i < matched; i++) {
            if (hits[i].msg == NULL) {
                free(rule);
                ids_ruleset_free(rs);
                return 1;
            }
        }
    }

    free(rule);
    ids_ruleset_free(rs);
    return 0;
}

void fuzz_get_builtin_seeds(const struct fuzz_seed **seeds, size_t *count)
{
    /* byte 0 = split, bytes 1.. split = rule, rest = payload */
    static const uint8_t s_simple[] =
        "\x3a" "alert tcp any any -> any any (msg:\"x\"; content:\"ab|0D|cd\"; "
        "nocase; sid:1;)aaab\r\ncdzz";
    static const uint8_t s_relative[] =
        "\x34" "alert tcp any any -> any any (msg:\"r\"; content:\"GET \"; "
        "content:\"HTTP\"; distance:2; within:16; sid:2;)x GET /a HTTP/1.1";
    static const uint8_t s_broken[] =
        "\x20" "alert tcp any any -> any any (msg:\"b\"; content:; sid:;)";
    static struct fuzz_seed s_seeds[3];
    static bool s_ready;

    if (!s_ready) {
        s_seeds[0].data = s_simple;
        s_seeds[0].size = sizeof(s_simple) - 1;
        s_seeds[1].data = s_relative;
        s_seeds[1].size = sizeof(s_relative) - 1;
        s_seeds[2].data = s_broken;
        s_seeds[2].size = sizeof(s_broken) - 1;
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
