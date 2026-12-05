/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_ids_rule.c - Unit tests for the Snort/Suricata rule subset
 *
 * The tests pin three things:
 *   - parsing: header syntax (addresses, ports, direction), content
 *     decoding (hex escapes), sticky modifiers, and the "skip the whole
 *     rule" policy for options we cannot honour (a half-applied rule would
 *     fire on traffic it was never meant to match);
 *   - matching semantics: case sensitivity, absolute (offset/depth) and
 *     relative (distance/within) windows, negated contents, flow, ports,
 *     addresses, dsize, and one alert per rule per payload;
 *   - the loader: comments, line continuations, and the skip counters.
 */

#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <cmocka.h>

#include "rules/ids_rule.h"
#include "rules/ids_vars.h"
#include "rules/ids_pcre.h"
#include "dpi_errno.h"

/* ============================================================================
 * Helpers
 * ============================================================================ */

static struct ids_packet pkt_of(const char *text)
{
    struct ids_packet pkt;

    memset(&pkt, 0, sizeof(pkt));
    pkt.payload = (const uint8_t *)text;
    pkt.len = strlen(text);
    pkt.ip_proto = 6;
    pkt.src_port = 40000;
    pkt.dst_port = 80;
    return pkt;
}

/** Offer one buffer to the matcher, the way a provider does */
static void put(struct ids_buffer_set *set, enum ids_buffer id,
                const void *buf, size_t len)
{
    if (buf == NULL || len == 0) {
        return;
    }
    set->buf[id] = buf;
    set->len[id] = len;
    set->mask |= 1u << id;
}


/** Build a rule set from one rule and match @p payload against it */
static int match_one(const char *rule, struct ids_packet pkt,
                     struct ids_match_hit *hit)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;
    int rc;

    assert_non_null(rs);
    memset(&stats, 0, sizeof(stats));
    assert_int_equal(ids_ruleset_add(rs, rule, &stats), DPI_SUCCESS);
    assert_int_equal(stats.rules_loaded, 1);
    assert_int_equal(ids_ruleset_build(rs), DPI_SUCCESS);

    rc = ids_ruleset_match(rs, &pkt, hit, 1);
    ids_ruleset_free(rs);
    return rc;
}

/* ============================================================================
 * Parsing
 * ============================================================================ */

static void test_parse_basic_fields(void **state)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;
    struct ids_match_hit hit;

    (void)state;

    memset(&stats, 0, sizeof(stats));
    assert_int_equal(ids_ruleset_add(
        rs, "alert tcp any any -> any any (msg:\"ET TEST Simple\"; "
            "content:\"GET /evil\"; sid:1000001; rev:3; "
            "classtype:web-application-attack;)",
        &stats), DPI_SUCCESS);
    assert_int_equal(stats.rules_loaded, 1);
    assert_int_equal(stats.rules_skipped, 0);
    assert_int_equal(ids_ruleset_build(rs), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_count(rs), 1);

    {
        struct ids_packet pkt = pkt_of("x GET /evil y");

        assert_int_equal(ids_ruleset_match(rs, &pkt, &hit, 1), 1);
        assert_int_equal(hit.sid, 1000001);
        assert_int_equal(hit.rev, 3);
        assert_string_equal(hit.msg, "ET TEST Simple");
        assert_int_equal(hit.severity, IDS_SEV_HIGH);   /* classtype */
    }
    ids_ruleset_free(rs);
}

static void test_parse_hex_content_and_nocase(void **state)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;
    struct ids_match_hit hit;

    (void)state;

    memset(&stats, 0, sizeof(stats));
    assert_int_equal(ids_ruleset_add(
        rs, "alert tcp any any -> any any (msg:\"hex\"; "
            "content:\"|0D 0A|Set-Cookie|3A| pa|73|s\"; nocase; sid:2;)", &stats),
        DPI_SUCCESS);
    assert_int_equal(ids_ruleset_build(rs), DPI_SUCCESS);

    {
        struct ids_packet pkt = pkt_of("HTTP/1.1 200\r\nset-cookie: PASSWORD=x");

        assert_int_equal(ids_ruleset_match(rs, &pkt, &hit, 1), 1);
    }
    ids_ruleset_free(rs);
}

static void test_parse_unsupported_rules_are_skipped(void **state)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;
    const char *const bad[] = {
        /* Rewrite action: IPS-only, out of scope for a bypass sensor */
        "alert tcp any any -> any any (msg:\"replace\"; content:\"a\"; "
        "replace:\"a\",\"b\"; sid:10;)",
        /* Bodies are kept *decoded*; a rule asking for the raw body cannot
         * be answered, so it is refused instead of matching the wrong bytes */
        "alert tcp any any -> any any (msg:\"rawbody\"; http_raw_body; "
        "content:\"/admin\"; sid:11;)",
        /* Unknown option: refusing beats guessing */
        "alert tcp any any -> any any (msg:\"unk\"; content:\"a\"; "
        "some_new_option:1; sid:12;)",
        /* Modifier without a content */
        "alert tcp any any -> any any (msg:\"sticky\"; nocase; "
        "content:\"a\"; sid:13;)",
        /* Missing sid: nothing to report */
        "alert tcp any any -> any any (msg:\"nosid\"; content:\"a\";)",
        /* Header we cannot parse (hostname, not a CIDR) */
        "alert tcp example.test any -> any any (msg:\"dns\"; "
        "content:\"a\"; sid:14;)",
    };
    size_t i;

    (void)state;

    memset(&stats, 0, sizeof(stats));
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        assert_int_equal(ids_ruleset_add(rs, bad[i], &stats), DPI_SUCCESS);
    }
    assert_int_equal(stats.rules_loaded, 0);
    assert_int_equal(stats.rules_skipped, (uint32_t)(sizeof(bad) / sizeof(bad[0])));
    assert_int_equal(ids_ruleset_build(rs), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_count(rs), 0);

    ids_ruleset_free(rs);
}

static void test_parse_ignorable_options_counted(void **state)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;

    (void)state;

    memset(&stats, 0, sizeof(stats));
    assert_int_equal(ids_ruleset_add(
        rs, "alert tcp any any -> any any (msg:\"m\"; "
            "reference:url,example.test/x; metadata:created_at 2026_01_01; "
            "content:\"x\"; sid:20; rev:1; fast_pattern;)", &stats),
        DPI_SUCCESS);
    assert_int_equal(stats.rules_loaded, 1);
    assert_true(stats.options_ignored >= 3);
    ids_ruleset_free(rs);
}

static void test_parse_comments_and_blank(void **state)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;

    (void)state;

    memset(&stats, 0, sizeof(stats));
    assert_int_equal(ids_ruleset_add(rs, "# a comment", &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs, "", &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs, "   ", &stats), DPI_SUCCESS);
    assert_int_equal(stats.comments, 3);
    assert_int_equal(stats.rules_loaded, 0);
    ids_ruleset_free(rs);
}

/* The coverage report is only as good as the reasons it is given: each
 * rejection has to name the real blocker (variable, app-layer protocol,
 * option) instead of a generic "syntax". */
static void test_reject_reasons(void **state)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats st;
    uint32_t i;
    bool saw_variable = false;
    bool saw_app_proto = false;
    bool saw_replace = false;
    bool saw_sid = false;
    static const char *const rules[] = {
        "alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:\"v\"; "
        "content:\"a\"; sid:1;)",
        "alert ntp any any -> any any (msg:\"h\"; content:\"a\"; sid:2;)",
        "alert tcp any any -> any any (msg:\"b\"; replace:\"a\",\"b\"; "
        "sid:3;)",
        "alert tcp any any -> any any (msg:\"nodid\"; content:\"a\";)",
        "not a rule at all",
    };
    size_t k;

    (void)state;

    memset(&st, 0, sizeof(st));
    for (k = 0; k < sizeof(rules) / sizeof(rules[0]); k++) {
        assert_int_equal(ids_ruleset_add(rs, rules[k], &st), DPI_SUCCESS);
    }
    assert_int_equal(st.rules_loaded, 0);
    assert_int_equal(st.rules_skipped, 5);

    ids_load_stats_sort(&st);
    for (i = 0; i < st.rejected_count; i++) {
        if (strcmp(st.rejected[i].name, "variable") == 0) saw_variable = true;
        if (strcmp(st.rejected[i].name, "app-proto") == 0) saw_app_proto = true;
        if (strcmp(st.rejected[i].name, "replace") == 0) saw_replace = true;
        if (strcmp(st.rejected[i].name, "sid") == 0) saw_sid = true;
    }
    assert_true(saw_variable);
    assert_true(saw_app_proto);
    assert_true(saw_replace);
    assert_true(saw_sid);
    /* Sorted by descending count: at least one bucket has two entries is
     * not guaranteed here, but the sort must keep the sum intact */
    {
        uint32_t sum = 0;

        for (i = 0; i < st.rejected_count; i++) {
            sum += st.rejected[i].count;
        }
        assert_int_equal(sum, st.rules_skipped);
    }
    ids_ruleset_free(rs);
}

/* ============================================================================
 * Header matching
 * ============================================================================ */

static void test_header_ports_and_proto(void **state)
{
    struct ids_match_hit hit;
    struct ids_packet pkt;

    (void)state;

    pkt = pkt_of("payload-x");
    pkt.dst_port = 8080;
    assert_int_equal(match_one("alert tcp any any -> any 8080 "
                               "(msg:\"p\"; content:\"payload-x\"; sid:30;)",
                               pkt, &hit), 1);
    pkt.dst_port = 80;
    assert_int_equal(match_one("alert tcp any any -> any 8080 "
                               "(msg:\"p\"; content:\"payload-x\"; sid:30;)",
                               pkt, &hit), 0);
    /* UDP rule against a TCP packet */
    assert_int_equal(match_one("alert udp any any -> any any "
                               "(msg:\"u\"; content:\"payload-x\"; sid:31;)",
                               pkt, &hit), 0);
    /* Port range and negation */
    assert_int_equal(match_one("alert tcp any any -> any 8000:9000 "
                               "(msg:\"r\"; content:\"payload-x\"; sid:32;)",
                               pkt_of("payload-x"), &hit), 0);
    {
        struct ids_packet p2 = pkt_of("payload-x");

        p2.dst_port = 8081;
        assert_int_equal(match_one("alert tcp any any -> any 8000:9000 "
                                   "(msg:\"r\"; content:\"payload-x\"; sid:33;)",
                                   p2, &hit), 1);
        assert_int_equal(match_one("alert tcp any any -> any !8080 "
                                   "(msg:\"n\"; content:\"payload-x\"; sid:34;)",
                                   p2, &hit), 1);
        p2.dst_port = 8080;
        assert_int_equal(match_one("alert tcp any any -> any !8080 "
                                   "(msg:\"n\"; content:\"payload-x\"; sid:34;)",
                                   p2, &hit), 0);
    }
}

static void test_header_addresses(void **state)
{
    struct ids_match_hit hit;
    struct ids_packet pkt = pkt_of("needle-in-here");

    (void)state;

    pkt.src_ip = 0x0A000001u;       /* 10.0.0.1 */
    pkt.dst_ip = 0xC0A80105u;       /* 192.168.1.5 */

    assert_int_equal(match_one("alert tcp 10.0.0.0/8 any -> 192.168.0.0/16 any "
                               "(msg:\"a\"; content:\"needle\"; sid:40;)",
                               pkt, &hit), 1);
    assert_int_equal(match_one("alert tcp 172.16.0.0/12 any -> any any "
                               "(msg:\"a\"; content:\"needle\"; sid:41;)",
                               pkt, &hit), 0);
    assert_int_equal(match_one("alert tcp !172.16.0.0/12 any -> any any "
                               "(msg:\"a\"; content:\"needle\"; sid:42;)",
                               pkt, &hit), 1);
    /* Unknown addresses: address constraints are not evaluated */
    pkt.src_ip = 0;
    pkt.dst_ip = 0;
    assert_int_equal(match_one("alert tcp 172.16.0.0/12 any -> any any "
                               "(msg:\"a\"; content:\"needle\"; sid:43;)",
                               pkt, &hit), 1);
}

static void test_flow_and_direction(void **state)
{
    struct ids_match_hit hit;
    struct ids_packet pkt = pkt_of("flow-needle");

    (void)state;

    pkt.direction_known = true;
    pkt.to_server = true;

    assert_int_equal(match_one("alert tcp any any -> any any "
                               "(msg:\"f\"; content:\"flow-needle\"; "
                               "flow:to_server,established; sid:50;)",
                               pkt, &hit), 1);
    assert_int_equal(match_one("alert tcp any any -> any any "
                               "(msg:\"f\"; content:\"flow-needle\"; "
                               "flow:from_server,established; sid:51;)",
                               pkt, &hit), 0);

    /* "<>" also matches the reversed orientation (server -> client rule
     * evaluated against a client -> server packet) */
    assert_int_equal(match_one("alert tcp any 80 -> any any "
                               "(msg:\"r\"; content:\"flow-needle\"; sid:52;)",
                               pkt, &hit), 0);
    assert_int_equal(match_one("alert tcp any 80 <> any any "
                               "(msg:\"r\"; content:\"flow-needle\"; sid:53;)",
                               pkt, &hit), 1);
}

static void test_dsize(void **state)
{
    struct ids_match_hit hit;
    struct ids_packet pkt = pkt_of("0123456789");

    (void)state;

    assert_int_equal(match_one("alert ip any any -> any any "
                               "(msg:\"d\"; content:\"45\"; dsize:10; sid:60;)",
                               pkt, &hit), 1);
    assert_int_equal(match_one("alert ip any any -> any any "
                               "(msg:\"d\"; content:\"45\"; dsize:>10; sid:61;)",
                               pkt, &hit), 0);
    assert_int_equal(match_one("alert ip any any -> any any "
                               "(msg:\"d\"; content:\"45\"; dsize:4<>9; sid:62;)",
                               pkt, &hit), 0);
}

/* Three syntax details that real rulesets rely on and that cost coverage
 * when missed (measured on ET Open: they were the bulk of the "syntax"
 * bucket): Suricata's tcp-pkt/tcp-stream protocol variants, bracketed port
 * lists, and a space after the option colon ("flow: established"). */
static void test_real_world_syntax(void **state)
{
    struct ids_match_hit hit;
    struct ids_packet pkt = pkt_of("GNUTELLA ok");

    (void)state;

    /* tcp-pkt is a packet-level TCP rule */
    assert_int_equal(match_one("alert tcp-pkt any any -> any any "
                               "(msg:\"pkt\"; content:\"GNUTELLA\"; sid:140;)",
                               pkt, &hit), 1);
    assert_int_equal(match_one("alert tcp-stream any any -> any any "
                               "(msg:\"stream\"; content:\"GNUTELLA\"; sid:141;)",
                               pkt, &hit), 1);
    /* udp-pkt must not match a TCP packet */
    assert_int_equal(match_one("alert udp-pkt any any -> any any "
                               "(msg:\"u\"; content:\"GNUTELLA\"; sid:142;)",
                               pkt, &hit), 0);

    /* Bracketed port list on both sides */
    pkt.src_port = 22;
    pkt.dst_port = 8080;
    assert_int_equal(match_one("alert tcp any [21,22,80] -> any [8080,8443] "
                               "(msg:\"b\"; content:\"GNUTELLA\"; sid:143;)",
                               pkt, &hit), 1);
    pkt.dst_port = 9000;
    assert_int_equal(match_one("alert tcp any [21,22,80] -> any [8080,8443] "
                               "(msg:\"b\"; content:\"GNUTELLA\"; sid:144;)",
                               pkt, &hit), 0);

    /* Space after the colon, as most ET rules write it */
    pkt.dst_port = 80;
    pkt.direction_known = true;
    pkt.to_server = true;
    assert_int_equal(match_one("alert tcp any any -> any any "
                               "(msg:\"f\"; content:\"GNUTELLA\"; "
                               "flow: established,to_server; dsize: >5; sid:145;)",
                               pkt, &hit), 1);
    assert_int_equal(match_one("alert tcp any any -> any any "
                               "(msg:\"f\"; content:\"GNUTELLA\"; "
                               "flow: from_server,established; sid:146;)",
                               pkt, &hit), 0);
}

/* Variables in the header must expand into the same address/port lists a
 * literal would produce, and an undefined variable must skip the rule
 * rather than quietly constraining nothing. */
static void test_variable_expansion(void **state)
{
    struct ids_vars *vars = ids_vars_create();
    struct ids_match_hit hits[IDS_MAX_ALERTS];
    struct ids_ruleset *rs;
    struct ids_load_stats stats;
    struct ids_packet pkt;
    static const char *const rules[] = {
        "alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:\"v\"; "
        "content:\"needle\"; sid:150;)",
        "alert tcp any any -> any $HTTP_PORTS (msg:\"p\"; "
        "content:\"needle\"; sid:151;)",
        "alert tcp $UNDEFINED any -> any any (msg:\"u\"; "
        "content:\"needle\"; sid:152;)",
    };

    (void)state;

    assert_non_null(vars);
    assert_int_equal(ids_vars_set(vars, "HOME_NET", "[10.0.0.0/8]", false),
                     DPI_SUCCESS);
    assert_int_equal(ids_vars_set(vars, "EXTERNAL_NET", "!$HOME_NET", false),
                     DPI_SUCCESS);
    assert_int_equal(ids_vars_set(vars, "HTTP_PORTS", "[80,8080]", true),
                     DPI_SUCCESS);

    rs = ids_ruleset_create();
    assert_non_null(rs);
    ids_ruleset_set_vars(rs, vars);
    memset(&stats, 0, sizeof(stats));
    {
        size_t i;

        for (i = 0; i < sizeof(rules) / sizeof(rules[0]); i++) {
            assert_int_equal(ids_ruleset_add(rs, rules[i], &stats),
                             DPI_SUCCESS);
        }
    }
    /* The undefined variable only skips its own rule */
    assert_int_equal(stats.rules_loaded, 2);
    assert_int_equal(stats.rules_skipped, 1);
    assert_int_equal(ids_ruleset_build(rs), DPI_SUCCESS);

    memset(&pkt, 0, sizeof(pkt));
    pkt.payload = (const uint8_t *)"needle";
    pkt.len = 6;
    pkt.ip_proto = 6;
    pkt.src_port = 40000;
    pkt.dst_port = 8080;
    pkt.src_ip = 0x0A000001u;       /* 10.0.0.1 -> inside $HOME_NET */
    pkt.dst_ip = 0xC0000201u;       /* 192.0.2.1 -> inside $EXTERNAL_NET */
    assert_int_equal(ids_ruleset_match(rs, &pkt, hits, IDS_MAX_ALERTS), 2);

    /* Same payload, address now inside HOME_NET: the "-> $EXTERNAL_NET"
     * rule must not fire (proves the negation survived expansion) */
    pkt.dst_ip = 0x0A000002u;
    assert_int_equal(ids_ruleset_match(rs, &pkt, hits, IDS_MAX_ALERTS), 1);
    assert_int_equal(hits[0].sid, 151);

    /* Port group: 8443 is not in [80,8080] */
    pkt.dst_ip = 0xC0000201u;
    pkt.dst_port = 8443;
    assert_int_equal(ids_ruleset_match(rs, &pkt, hits, IDS_MAX_ALERTS), 1);
    assert_int_equal(hits[0].sid, 150);

    ids_ruleset_free(rs);
    ids_vars_free(vars);
}

/* ============================================================================
 * Content semantics
 * ============================================================================ */

static void test_case_sensitivity(void **state)
{
    struct ids_match_hit hit;
    struct ids_packet pkt = pkt_of("GET /EVIL/path");

    (void)state;

    /* Without nocase the match is case-sensitive */
    assert_int_equal(match_one("alert tcp any any -> any any "
                               "(msg:\"c\"; content:\"/evil\"; sid:70;)",
                               pkt, &hit), 0);
    assert_int_equal(match_one("alert tcp any any -> any any "
                               "(msg:\"c\"; content:\"/evil\"; nocase; sid:71;)",
                               pkt, &hit), 1);
    /* And the anchor automaton must respect it both ways */
    pkt = pkt_of("get /evil/path");
    assert_int_equal(match_one("alert tcp any any -> any any "
                               "(msg:\"c\"; content:\"GET \"; sid:72;)",
                               pkt, &hit), 0);
    assert_int_equal(match_one("alert tcp any any -> any any "
                               "(msg:\"c\"; content:\"GET \"; nocase; sid:73;)",
                               pkt, &hit), 1);
}

static void test_offset_depth(void **state)
{
    struct ids_match_hit hit;
    struct ids_packet pkt = pkt_of("HEADERS....PAYLOADMARKER");

    (void)state;

    /* The pattern is at offset 11 */
    assert_int_equal(match_one("alert tcp any any -> any any "
                               "(msg:\"o\"; content:\"PAYLOADMARKER\"; "
                               "offset:11; depth:13; sid:80;)", pkt, &hit), 1);
    /* Same pattern, window too early */
    assert_int_equal(match_one("alert tcp any any -> any any "
                               "(msg:\"o\"; content:\"PAYLOADMARKER\"; "
                               "offset:0; depth:10; sid:81;)", pkt, &hit), 0);
    /* startswith anchors at position 0 */
    assert_int_equal(match_one("alert tcp any any -> any any "
                               "(msg:\"s\"; content:\"HEAD\"; startswith; sid:82;)",
                               pkt, &hit), 1);
    assert_int_equal(match_one("alert tcp any any -> any any "
                               "(msg:\"s\"; content:\"PAYLOAD\"; startswith; sid:83;)",
                               pkt, &hit), 0);
    /* endswith anchors at the end of the payload */
    assert_int_equal(match_one("alert tcp any any -> any any "
                               "(msg:\"e\"; content:\"MARKER\"; endswith; sid:84;)",
                               pkt, &hit), 1);
    assert_int_equal(match_one("alert tcp any any -> any any "
                               "(msg:\"e\"; content:\"HEAD\"; endswith; sid:85;)",
                               pkt, &hit), 0);
}

static void test_sequential_contents(void **state)
{
    struct ids_match_hit hit;
    struct ids_packet pkt = pkt_of("aa11bb22cc");

    (void)state;

    /* Ordered: "bb" must follow "aa" */
    assert_int_equal(match_one("alert tcp any any -> any any "
                               "(msg:\"q\"; content:\"aa\"; content:\"bb\"; sid:90;)",
                               pkt, &hit), 1);
    /* Out of order in the payload */
    assert_int_equal(match_one("alert tcp any any -> any any "
                               "(msg:\"q\"; content:\"bb\"; content:\"aa\"; sid:91;)",
                               pkt, &hit), 0);
    /* within: "cc" must be at most 6 bytes after "aa" ends (aa11bb22cc -> 8) */
    assert_int_equal(match_one("alert tcp any any -> any any "
                               "(msg:\"w\"; content:\"aa\"; content:\"cc\"; "
                               "within:8; sid:92;)", pkt, &hit), 1);
    assert_int_equal(match_one("alert tcp any any -> any any "
                               "(msg:\"w\"; content:\"aa\"; content:\"cc\"; "
                               "within:4; sid:93;)", pkt, &hit), 0);
    /* distance counts from the end of the previous match: "aa" ends at 2
     * and "cc" starts at 8, so exactly 6 bytes of distance fit. */
    assert_int_equal(match_one("alert tcp any any -> any any "
                               "(msg:\"d\"; content:\"aa\"; content:\"cc\"; "
                               "distance:7; sid:94;)", pkt, &hit), 0);
    assert_int_equal(match_one("alert tcp any any -> any any "
                               "(msg:\"d\"; content:\"aa\"; content:\"cc\"; "
                               "distance:6; sid:95;)", pkt, &hit), 1);
}

static void test_negated_content(void **state)
{
    struct ids_match_hit hit;
    struct ids_packet pkt = pkt_of("cmd=run&safe=1");

    (void)state;

    assert_int_equal(match_one("alert tcp any any -> any any "
                               "(msg:\"n\"; content:\"cmd=\"; "
                               "content:!\"blocked\"; sid:100;)", pkt, &hit), 1);
    pkt = pkt_of("cmd=run&blocked=1");
    assert_int_equal(match_one("alert tcp any any -> any any "
                               "(msg:\"n\"; content:\"cmd=\"; "
                               "content:!\"blocked\"; sid:101;)", pkt, &hit), 0);
}

static void test_one_alert_per_rule_per_payload(void **state)
{
    struct ids_match_hit hits[IDS_MAX_ALERTS];
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;
    struct ids_packet pkt = pkt_of("evil evil evil");

    (void)state;

    memset(&stats, 0, sizeof(stats));
    assert_int_equal(ids_ruleset_add(rs, "alert tcp any any -> any any "
                                         "(msg:\"dup\"; content:\"evil\"; "
                                         "sid:110;)", &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_build(rs), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_match(rs, &pkt, hits, IDS_MAX_ALERTS), 1);
    ids_ruleset_free(rs);
}

static void test_multiple_rules_and_order(void **state)
{
    struct ids_match_hit hits[IDS_MAX_ALERTS];
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;
    struct ids_packet pkt = pkt_of("alpha beta");

    (void)state;

    memset(&stats, 0, sizeof(stats));
    assert_int_equal(ids_ruleset_add(rs, "alert tcp any any -> any any "
                                         "(msg:\"a\"; content:\"alpha\"; "
                                         "sid:120;)", &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs, "alert tcp any any -> any any "
                                         "(msg:\"b\"; content:\"beta\"; "
                                         "sid:121;)", &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs, "alert tcp any any -> any any "
                                         "(msg:\"c\"; content:\"gamma\"; "
                                         "sid:122;)", &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_build(rs), DPI_SUCCESS);

    assert_int_equal(ids_ruleset_match(rs, &pkt, hits, IDS_MAX_ALERTS), 2);
    /* An alert is reported once per rule; the two hits are the two rules */
    assert_true((hits[0].sid == 120 && hits[1].sid == 121) ||
                (hits[0].sid == 121 && hits[1].sid == 120));

    /* max limits the report (matches are still counted... here capped) */
    assert_int_equal(ids_ruleset_match(rs, &pkt, hits, 1), 1);
    ids_ruleset_free(rs);
}

static void test_rules_without_content(void **state)
{
    struct ids_match_hit hit;
    struct ids_packet pkt = pkt_of("anything");

    (void)state;

    /* Header-only rule: evaluated without an anchor */
    assert_int_equal(match_one("alert tcp any any -> any 80 "
                               "(msg:\"h\"; sid:130;)", pkt, &hit), 1);
    pkt.dst_port = 443;
    assert_int_equal(match_one("alert tcp any any -> any 80 "
                               "(msg:\"h\"; sid:131;)", pkt, &hit), 0);
}

/* Sticky buffers: a rule anchored in http_uri must not match the same
 * bytes in the raw payload, and must match when the URI buffer is offered. */
static void test_sticky_buffers(void **state)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;
    struct ids_packet pkt;
    struct ids_buffer_set bufs;
    struct ids_match_hit hits[IDS_MAX_ALERTS];
    static const uint8_t uri[] = "/admin/login.php?id=1";
    static const uint8_t host[] = "evil.example";
    static const uint8_t ua[] = "curl/8.0";
    static const uint8_t method[] = "GET";
    static const uint8_t hdr[] =
        "GET /admin/login.php?id=1 HTTP/1.1\r\nHost: evil.example\r\n"
        "User-Agent: curl/8.0\r\n\r\n";

    (void)state;

    memset(&stats, 0, sizeof(stats));
    assert_int_equal(ids_ruleset_add(rs,
        "alert http any any -> any any (msg:\"uri\"; http_uri; "
        "content:\"/admin/login.php\"; sid:160;)", &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs,
        "alert http any any -> any any (msg:\"host\"; http_host; "
        "content:\"evil.example\"; sid:161;)", &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs,
        "alert http any any -> any any (msg:\"ua\"; http_user_agent; "
        "content:\"curl\"; sid:162;)", &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs,
        "alert http any any -> any any (msg:\"m\"; http_method; "
        "content:\"GET\"; sid:163;)", &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs,
        "alert http any any -> any any (msg:\"hdr\"; http_header; "
        "content:\"User-Agent: curl\"; sid:164;)", &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs,
        "alert tcp any any -> any any (msg:\"raw\"; "
        "content:\"curl/8.0\"; sid:165;)", &stats), DPI_SUCCESS);
    assert_int_equal(stats.rules_loaded, 6);
    assert_int_equal(ids_ruleset_build(rs), DPI_SUCCESS);

    /* Raw stream pass: only the RAW rule can fire, even though every URI
     * byte is present in the payload */
    memset(&pkt, 0, sizeof(pkt));
    pkt.payload = hdr;
    pkt.len = sizeof(hdr) - 1;
    pkt.buffers = NULL;
    pkt.app_proto = IDS_RULE_APP_HTTP;
    assert_int_equal(ids_ruleset_match(rs, &pkt, hits, IDS_MAX_ALERTS), 1);
    assert_int_equal(hits[0].sid, 165);

    /* HTTP message pass: the five buffer rules fire, the RAW one does not
     * (its buffer is not offered in this pass) */
    memset(&bufs, 0, sizeof(bufs));
    put(&bufs, IDS_BUF_HTTP_URI, uri, sizeof(uri) - 1);
    put(&bufs, IDS_BUF_HTTP_HOST, host, sizeof(host) - 1);
    put(&bufs, IDS_BUF_HTTP_UA, ua, sizeof(ua) - 1);
    put(&bufs, IDS_BUF_HTTP_METHOD, method, sizeof(method) - 1);
    put(&bufs, IDS_BUF_HTTP_HEADER, hdr, sizeof(hdr) - 1);
    pkt.buffers = &bufs;
    assert_int_equal(ids_ruleset_match(rs, &pkt, hits, IDS_MAX_ALERTS), 5);
    {
        int i;
        bool saw_raw = false;

        for (i = 0; i < 5; i++) {
            if (hits[i].sid == 165) {
                saw_raw = true;
            }
        }
        assert_false(saw_raw);
    }

    ids_ruleset_free(rs);
}

/* Suricata 6 spells the sticky buffers with dots (ET Open's dominant form),
 * plus three options that ride on the same machinery: status code buffer,
 * cookie value buffer, and urilen. */
static void test_dotted_buffers_and_urilen(void **state)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;
    struct ids_packet pkt;
    struct ids_buffer_set bufs;
    struct ids_match_hit hits[IDS_MAX_ALERTS];
    static const uint8_t uri[] = "/a/very/long/target.php";
    static const uint8_t host[] = "evil.example";
    static const uint8_t ua[] = "curl/8.0";
    static const uint8_t method[] = "GET";
    static const uint8_t status[] = "404";
    static const uint8_t cookie[] = "session=abc123";
    static const uint8_t hdr[] = "GET /a/very/long/target.php HTTP/1.1\r\n"
                                 "Host: evil.example\r\n\r\n";

    (void)state;

    memset(&stats, 0, sizeof(stats));
    /* Dotted spellings */
    assert_int_equal(ids_ruleset_add(rs, "alert http any any -> any any "
                                         "(msg:\"d.uri\"; http.uri; "
                                         "content:\"target.php\"; sid:170;)",
                                     &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs, "alert http any any -> any any "
                                         "(msg:\"d.host\"; http.host; "
                                         "content:\"evil.example\"; sid:171;)",
                                     &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs, "alert http any any -> any any "
                                         "(msg:\"d.ua\"; http.user_agent; "
                                         "content:\"curl\"; sid:172;)",
                                     &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs, "alert http any any -> any any "
                                         "(msg:\"d.method\"; http.method; "
                                         "content:\"GET\"; sid:173;)",
                                     &stats), DPI_SUCCESS);
    /* Status code buffer */
    assert_int_equal(ids_ruleset_add(rs, "alert http any any -> any any "
                                         "(msg:\"code\"; http.stat_code; "
                                         "content:\"404\"; sid:174;)",
                                     &stats), DPI_SUCCESS);
    /* Cookie value buffer */
    assert_int_equal(ids_ruleset_add(rs, "alert http any any -> any any "
                                         "(msg:\"ck\"; http.cookie; "
                                         "content:\"session=abc\"; sid:175;)",
                                     &stats), DPI_SUCCESS);
    /* urilen: the URI above is 25 bytes */
    assert_int_equal(ids_ruleset_add(rs, "alert http any any -> any any "
                                         "(msg:\"u1\"; http_uri; urilen:>20; "
                                         "content:\"target\"; sid:176;)",
                                     &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs, "alert http any any -> any any "
                                         "(msg:\"u2\"; http_uri; urilen:<10; "
                                         "content:\"target\"; sid:177;)",
                                     &stats), DPI_SUCCESS);
    assert_int_equal(stats.rules_loaded, 8);
    assert_int_equal(ids_ruleset_build(rs), DPI_SUCCESS);

    memset(&bufs, 0, sizeof(bufs));
    put(&bufs, IDS_BUF_HTTP_URI, uri, sizeof(uri) - 1);
    put(&bufs, IDS_BUF_HTTP_HOST, host, sizeof(host) - 1);
    put(&bufs, IDS_BUF_HTTP_UA, ua, sizeof(ua) - 1);
    put(&bufs, IDS_BUF_HTTP_METHOD, method, sizeof(method) - 1);
    put(&bufs, IDS_BUF_HTTP_STAT_CODE, status, sizeof(status) - 1);
    put(&bufs, IDS_BUF_HTTP_COOKIE, cookie, sizeof(cookie) - 1);
    put(&bufs, IDS_BUF_HTTP_HEADER, hdr, sizeof(hdr) - 1);

    memset(&pkt, 0, sizeof(pkt));
    pkt.payload = hdr;
    pkt.len = sizeof(hdr) - 1;
    pkt.buffers = &bufs;
    pkt.app_proto = IDS_RULE_APP_HTTP;
    /* Every rule except the too-small urilen fires */
    assert_int_equal(ids_ruleset_match(rs, &pkt, hits, IDS_MAX_ALERTS), 7);
    {
        int i;

        for (i = 0; i < 7; i++) {
            assert_true(hits[i].sid != 177);
        }
    }

    ids_ruleset_free(rs);
}

/* bsize (length of the anchor buffer) and the three buffers added after the
 * second coverage measurement. */
static void test_bsize_and_extra_buffers(void **state)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;
    struct ids_packet pkt;
    struct ids_buffer_set bufs;
    struct ids_match_hit hits[IDS_MAX_ALERTS];
    static const uint8_t uri[] = "/short";
    static const uint8_t ct[] = "application/x-msdownload";
    static const uint8_t line[] = "GET /short HTTP/1.1";
    static const uint8_t names[] = "Host\r\nUser-Agent\r\nContent-Type\r\n";
    static const uint8_t method[] = "GET";

    (void)state;

    memset(&stats, 0, sizeof(stats));
    /* URI is 6 bytes: >5 fires, <5 does not */
    assert_int_equal(ids_ruleset_add(rs, "alert http any any -> any any "
                                         "(msg:\"b1\"; http_uri; bsize:>5; "
                                         "content:\"short\"; sid:180;)",
                                     &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs, "alert http any any -> any any "
                                         "(msg:\"b2\"; http_uri; bsize:<5; "
                                         "content:\"short\"; sid:181;)",
                                     &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs, "alert http any any -> any any "
                                         "(msg:\"ct\"; http.content_type; "
                                         "content:\"msdownload\"; sid:182;)",
                                     &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs, "alert http any any -> any any "
                                         "(msg:\"rl\"; http.request_line; "
                                         "content:\"GET /short\"; sid:183;)",
                                     &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs, "alert http any any -> any any "
                                         "(msg:\"hn\"; http.header_names; "
                                         "content:\"Content-Type|0d 0a|\"; "
                                         "sid:184;)", &stats), DPI_SUCCESS);
    assert_int_equal(stats.rules_loaded, 5);
    assert_int_equal(ids_ruleset_build(rs), DPI_SUCCESS);

    memset(&bufs, 0, sizeof(bufs));
    put(&bufs, IDS_BUF_HTTP_URI, uri, sizeof(uri) - 1);
    put(&bufs, IDS_BUF_HTTP_CONTENT_TYPE, ct, sizeof(ct) - 1);
    put(&bufs, IDS_BUF_HTTP_REQUEST_LINE, line, sizeof(line) - 1);
    put(&bufs, IDS_BUF_HTTP_HEADER_NAMES, names, sizeof(names) - 1);
    put(&bufs, IDS_BUF_HTTP_METHOD, method, sizeof(method) - 1);

    memset(&pkt, 0, sizeof(pkt));
    pkt.payload = line;
    pkt.len = sizeof(line) - 1;
    pkt.buffers = &bufs;
    pkt.app_proto = IDS_RULE_APP_HTTP;
    assert_int_equal(ids_ruleset_match(rs, &pkt, hits, IDS_MAX_ALERTS), 4);
    {
        int i;

        for (i = 0; i < 4; i++) {
            assert_true(hits[i].sid != 181);    /* bsize:<5 must not fire */
        }
    }

    ids_ruleset_free(rs);
}

/* DNS rules: dns.query buffer, dotprefix (label boundary) and the
 * app-protocol constraint (an `alert dns` rule must not fire on HTTP). */
static void test_dns_query_and_dotprefix(void **state)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;
    struct ids_packet pkt;
    struct ids_buffer_set bufs;
    struct ids_match_hit hits[IDS_MAX_ALERTS];
    static const uint8_t qname[] = "not-evil.example.com";
    static const uint8_t qname2[] = "sub.evil.example.com";

    (void)state;

    memset(&stats, 0, sizeof(stats));
    assert_int_equal(ids_ruleset_add(rs, "alert dns any any -> any any "
                                         "(msg:\"q\"; dns.query; "
                                         "content:\"example.com\"; sid:190;)",
                                     &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs, "alert dns any any -> any any "
                                         "(msg:\"dp\"; dns.query; "
                                         "content:\"evil.example.com\"; "
                                         "dotprefix; sid:191;)", &stats),
                     DPI_SUCCESS);
    assert_int_equal(stats.rules_loaded, 2);
    assert_int_equal(ids_ruleset_build(rs), DPI_SUCCESS);

    memset(&bufs, 0, sizeof(bufs));
    put(&bufs, IDS_BUF_DNS_QUERY, qname, sizeof(qname) - 1);

    memset(&pkt, 0, sizeof(pkt));
    pkt.payload = qname;
    pkt.len = sizeof(qname) - 1;
    pkt.buffers = &bufs;
    pkt.app_proto = IDS_RULE_APP_DNS;
    /* The plain content matches inside the name; dotprefix does not, because
     * "not-evil" is not a label boundary */
    assert_int_equal(ids_ruleset_match(rs, &pkt, hits, IDS_MAX_ALERTS), 1);
    assert_int_equal(hits[0].sid, 190);

    /* A real label boundary fires both */
    put(&bufs, IDS_BUF_DNS_QUERY, qname2, sizeof(qname2) - 1);
    assert_int_equal(ids_ruleset_match(rs, &pkt, hits, IDS_MAX_ALERTS), 2);

    /* Same buffers on a flow that is not DNS: no rule may fire */
    pkt.app_proto = IDS_RULE_APP_HTTP;
    assert_int_equal(ids_ruleset_match(rs, &pkt, hits, IDS_MAX_ALERTS), 0);

    /* And a DNS flow without the buffer (raw pass) fires nothing either */
    pkt.app_proto = IDS_RULE_APP_DNS;
    pkt.buffers = NULL;
    assert_int_equal(ids_ruleset_match(rs, &pkt, hits, IDS_MAX_ALERTS), 0);

    ids_ruleset_free(rs);
}

/* isdataat: "at least N bytes remain" after the last content match, with the
 * negated form meaning "fewer than N" (the way rules say "content is last"). */
static void test_isdataat(void **state)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;
    struct ids_match_hit hit[2];

    (void)state;

    memset(&stats, 0, sizeof(stats));
    assert_int_equal(ids_ruleset_add(rs,
        "alert tcp any any -> any any (msg:\"rel\"; content:\"MMcS\"; "
        "isdataat:4,relative; sid:240;)", &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs,
        "alert tcp any any -> any any (msg:\"neg\"; content:\"END\"; "
        "isdataat:!1,relative; sid:241;)", &stats), DPI_SUCCESS);
    assert_int_equal(stats.rules_loaded, 2);
    assert_int_equal(ids_ruleset_build(rs), DPI_SUCCESS);

    /* relative: 4 bytes after "MMcS" */
    {
        struct ids_packet p = pkt_of("MMcSABCD");

        assert_int_equal(ids_ruleset_match(rs, &p, hit, 2), 1);
        assert_int_equal(hit[0].sid, 240);
        p = pkt_of("MMcSAB");           /* only 2 left */
        assert_int_equal(ids_ruleset_match(rs, &p, hit, 2), 0);
    }
    /* negated relative: nothing left after "END" */
    {
        struct ids_packet p = pkt_of("the END");

        assert_int_equal(ids_ruleset_match(rs, &p, hit, 2), 1);
        assert_int_equal(hit[0].sid, 241);
        p = pkt_of("the ENDx");         /* one byte left: negated form fails */
        assert_int_equal(ids_ruleset_match(rs, &p, hit, 2), 0);
    }
    ids_ruleset_free(rs);
}

/* byte_test: read 1-4 bytes at an offset (relative to the last content
 * match or absolute) and compare, honouring endianness and negation. */
static void test_byte_test(void **state)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;
    struct ids_match_hit hit[5];
    static const uint8_t big[] = "HDR\x01\x02";
    static const uint8_t lit[] = "HDRabc";
    static const uint8_t guard[] = "MMcS\x00\x00";
    static const uint8_t skipl[] = "HDRabA";
    struct ids_packet p;

    (void)state;

    memset(&stats, 0, sizeof(stats));
    assert_int_equal(ids_ruleset_add(rs,
        "alert tcp any any -> any any (msg:\"eq\"; content:\"HDR\"; "
        "byte_test:2,=,0x0102,0,relative; sid:250;)", &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs,
        "alert tcp any any -> any any (msg:\"le\"; content:\"HDR\"; "
        "byte_test:2,=,0x0201,0,relative,little; sid:251;)", &stats),
        DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs,
        "alert tcp any any -> any any (msg:\"str\"; content:\"HDR\"; "
        "byte_test:3,=,abc,0,relative,string; sid:252;)", &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs,
        "alert tcp any any -> any any (msg:\"and\"; content:\"MMcS\"; "
        "byte_test:2,!&,0xFFFF,0,relative; sid:253;)", &stats), DPI_SUCCESS);
    /* Non-zero relative offset: the byte 2 after the match must be 'A' */
    assert_int_equal(ids_ruleset_add(rs,
        "alert tcp any any -> any any (msg:\"off\"; content:\"HDR\"; "
        "byte_test:1,=,0x41,2,relative; sid:254;)", &stats), DPI_SUCCESS);
    assert_int_equal(stats.rules_loaded, 5);
    assert_int_equal(ids_ruleset_build(rs), DPI_SUCCESS);

    memset(&p, 0, sizeof(p));
    p.payload = big;
    p.len = sizeof(big) - 1;
    /* 250 reads 0x0102 big endian, 251 the same bytes little endian */
    {
        int n = ids_ruleset_match(rs, &p, hit, 5);
        bool saw_big = false;
        bool saw_little = false;
        int k;

        assert_int_equal(n, 2);
        for (k = 0; k < n; k++) {
            if (hit[k].sid == 250) {
                saw_big = true;
            } else if (hit[k].sid == 251) {
                saw_little = true;
            }
        }
        assert_true(saw_big);
        assert_true(saw_little);
    }

    p.payload = lit;
    p.len = sizeof(lit) - 1;
    assert_int_equal(ids_ruleset_match(rs, &p, hit, 5), 1); /* 252 */
    assert_int_equal(hit[0].sid, 252);

    /* "!&" : the two bytes AND 0xFFFF are zero, so the negated test holds */
    p.payload = guard;
    p.len = sizeof(guard) - 1;
    assert_int_equal(ids_ruleset_match(rs, &p, hit, 5), 1);
    assert_int_equal(hit[0].sid, 253);

    /* Offset arithmetic: 2 bytes past the match */
    p.payload = skipl;
    p.len = sizeof(skipl) - 1;
    assert_int_equal(ids_ruleset_match(rs, &p, hit, 5), 1);
    assert_int_equal(hit[0].sid, 254);

    /* Reading past the end must not match (and must not read memory) */
    p.payload = (const uint8_t *)"HDR";
    p.len = 3;
    assert_int_equal(ids_ruleset_match(rs, &p, hit, 5), 0);

    ids_ruleset_free(rs);
}

/* byte_jump: read a length and move the cursor, so a following content with
 * distance:0 starts where the jump landed. This is how the RPC rules in ET
 * walk a stub (jump, jump, then match). */
static void test_byte_jump(void **state)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;
    struct ids_match_hit hit[3];
    /* anchor | value(2 bytes) | skipped | 'Z' */
    static const uint8_t jumped[] = { 0x00, 0x01, 0x00, 0x02, 0xAA, 0xBB, 'Z' };
    static const uint8_t aligned[] = { 0x00, 0x01, 0x00, 0x02, 0xAA, 0xBB,
                                       0xCC, 0xDD, 'Z' };
    static const uint8_t no_tail[] = { 0x00, 0x01, 0x00, 0x02, 0xAA, 0xBB };
    static const uint8_t two_jumps[] = { 0x00, 0x01, 0x00, 0x02, 0xAA, 0xBB,
                                         0x00, 0x02, 0xCC, 0xDD, 'Z' };
    struct ids_packet p;

    (void)state;

    memset(&stats, 0, sizeof(stats));
    assert_int_equal(ids_ruleset_add(rs,
        "alert tcp any any -> any any (msg:\"jump\"; content:\"|00 01|\"; "
        "byte_jump:2,0,relative; content:\"Z\"; distance:0; sid:270;)",
        &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs,
        "alert tcp any any -> any any (msg:\"align\"; "
        "content:\"|00 01|\"; byte_jump:2,0,relative,align; "
        "content:\"Z\"; distance:0; sid:271;)", &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs,
        "alert tcp any any -> any any (msg:\"two\"; content:\"|00 01|\"; "
        "byte_jump:2,0,relative; byte_jump:2,0,relative; content:\"Z\"; "
        "distance:0; sid:272;)", &stats), DPI_SUCCESS);
    assert_int_equal(stats.rules_loaded, 3);
    assert_int_equal(ids_ruleset_build(rs), DPI_SUCCESS);

    memset(&p, 0, sizeof(p));
    p.payload = jumped;
    p.len = sizeof(jumped);
    assert_int_equal(ids_ruleset_match(rs, &p, hit, 3), 1);
    assert_int_equal(hit[0].sid, 270);

    /* align rounds the 2-byte value up to 4: the same payload misses */
    assert_int_equal(ids_ruleset_match(rs, &p, hit, 3), 1);
    p.payload = aligned;                 /* 'Z' at the aligned position */
    p.len = sizeof(aligned);
    assert_int_equal(ids_ruleset_match(rs, &p, hit, 3), 2); /* 270 + 271 */

    /* Two jumps in sequence: first to 6, read 2 bytes there, then to 10.
     * `distance:0` searches *forward* from the cursor (Suricata semantics),
     * so the single-jump rules reach the same 'Z' - all three match, and
     * the point here is that the two-jump rule lands exactly on it. */
    p.payload = two_jumps;
    p.len = sizeof(two_jumps);
    {
        int n = ids_ruleset_match(rs, &p, hit, 3);
        bool saw_two = false;
        int k;

        assert_int_equal(n, 3);
        for (k = 0; k < n; k++) {
            if (hit[k].sid == 272) {
                saw_two = true;
            }
        }
        assert_true(saw_two);
    }

    /* No bytes where the jump lands: no match, no read past the end */
    p.payload = no_tail;
    p.len = sizeof(no_tail);
    assert_int_equal(ids_ruleset_match(rs, &p, hit, 3), 0);

    ids_ruleset_free(rs);
}

/* Address/port lists carry per-entry negation ("[!10.0.0.0/8,$HOME]"): the
 * negated entries exclude, the positive ones select. */
static void test_negated_list_entries(void **state)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;
    struct ids_match_hit hit;
    struct ids_packet p;

    (void)state;

    memset(&stats, 0, sizeof(stats));
    assert_int_equal(ids_ruleset_add(rs,
        "alert tcp 10.0.0.1 any -> 1.2.3.4 [!80,443] (msg:\"np\"; "
        "content:\"x\"; sid:280;)", &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs,
        "alert tcp [!10.0.0.1,10.0.0.2] any -> any any (msg:\"na\"; "
        "content:\"x\"; sid:281;)", &stats), DPI_SUCCESS);
    assert_int_equal(stats.rules_loaded, 2);
    assert_int_equal(ids_ruleset_build(rs), DPI_SUCCESS);

    memset(&p, 0, sizeof(p));
    p.payload = (const uint8_t *)"x";
    p.len = 1;
    p.ip_proto = 6;
    p.direction_known = true;
    p.to_server = true;
    p.src_ip = 0x0A000001u;             /* 10.0.0.1 */
    p.dst_ip = 0x01020304u;             /* 1.2.3.4 */
    p.src_port = 1234;
    /* Port 80 is a negated entry for 280, and 10.0.0.1 is negated for 281:
     * neither rule can fire here. */
    p.dst_port = 80;
    assert_int_equal(ids_ruleset_match(rs, &p, &hit, 2), 0);

    /* A positive entry selects (the list is "443, but not 80"): port 443
     * matches 280, while 281 still excludes the source. */
    p.dst_port = 443;
    assert_int_equal(ids_ruleset_match(rs, &p, &hit, 2), 1);
    assert_int_equal(hit.sid, 280);

    /* A positive entry of 281 (10.0.0.2), which is not the negated one */
    p.src_ip = 0x0A000002u;
    assert_int_equal(ids_ruleset_match(rs, &p, &hit, 2), 1);
    assert_int_equal(hit.sid, 281);

    ids_ruleset_free(rs);
}

/* threshold/detection_filter: parsed into the rule, applied by the engine */
static void test_threshold_option(void **state)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;
    struct ids_match_hit hit[2];

    (void)state;

    memset(&stats, 0, sizeof(stats));
    assert_int_equal(ids_ruleset_add(rs,
        "alert tcp any any -> any any (msg:\"lim\"; content:\"x\"; "
        "threshold: type limit,track by_src,count 5,seconds 30; sid:290;)",
        &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs,
        "alert tcp any any -> any any (msg:\"thr\"; content:\"x\"; "
        "threshold: type threshold,track by_dst,count 3,seconds 10; sid:291;)",
        &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs,
        "alert tcp any any -> any any (msg:\"bad\"; content:\"x\"; "
        "threshold: type sideways,track by_src,count 5; sid:292;)", &stats),
        DPI_SUCCESS);
    assert_int_equal(stats.rules_loaded, 2);   /* the third is rejected */
    assert_int_equal(stats.rules_skipped, 1);
    assert_int_equal(ids_ruleset_build(rs), DPI_SUCCESS);

    {
        struct ids_packet p = pkt_of("x");

        int n = ids_ruleset_match(rs, &p, hit, 2);
        const struct ids_threshold *lim = NULL;
        const struct ids_threshold *thr = NULL;
        int k;

        assert_int_equal(n, 2);
        /* Hits come in automaton order, not sid order */
        for (k = 0; k < n; k++) {
            if (hit[k].sid == 290) {
                lim = hit[k].threshold;
            } else if (hit[k].sid == 291) {
                thr = hit[k].threshold;
            }
        }
        assert_non_null(lim);
        assert_non_null(thr);
        assert_int_equal(lim->type, IDS_THR_LIMIT);
        assert_int_equal(lim->count, 5);
        assert_int_equal(lim->seconds, 30);
        assert_int_equal(lim->track, IDS_THR_BY_SRC);
        assert_int_equal(thr->type, IDS_THR_THRESHOLD);
        assert_int_equal(thr->track, IDS_THR_BY_DST);
    }
    ids_ruleset_free(rs);
}

/* The extra HTTP header value buffers are selectable and independent: a rule
 * only sees the header it names. */
static void test_http_header_buffers(void **state)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;
    struct ids_packet pkt;
    struct ids_buffer_set bufs;
    struct ids_match_hit hit[4];
    static const uint8_t accept[] = "application/json";
    static const uint8_t referer[] = "http://evil.example/";
    static const uint8_t conn[] = "keep-alive";
    static const uint8_t clen[] = "1234";

    (void)state;

    memset(&stats, 0, sizeof(stats));
    assert_int_equal(ids_ruleset_add(rs, "alert http any any -> any any "
                                         "(msg:\"acc\"; http.accept; "
                                         "content:\"json\"; sid:300;)", &stats),
                     DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs, "alert http any any -> any any "
                                         "(msg:\"ref\"; http.referer; "
                                         "content:\"evil\"; sid:301;)", &stats),
                     DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs, "alert http any any -> any any "
                                         "(msg:\"con\"; http.connection; "
                                         "content:\"keep-alive\"; sid:302;)",
                                     &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs, "alert http any any -> any any "
                                         "(msg:\"cl\"; http.content_len; "
                                         "content:\"1234\"; sid:303;)", &stats),
                     DPI_SUCCESS);
    assert_int_equal(stats.rules_loaded, 4);
    assert_int_equal(ids_ruleset_build(rs), DPI_SUCCESS);

    memset(&pkt, 0, sizeof(pkt));
    memset(&bufs, 0, sizeof(bufs));
    put(&bufs, IDS_BUF_HTTP_ACCEPT, accept, sizeof(accept) - 1);
    put(&bufs, IDS_BUF_HTTP_REFERER, referer, sizeof(referer) - 1);
    put(&bufs, IDS_BUF_HTTP_CONNECTION, conn, sizeof(conn) - 1);
    put(&bufs, IDS_BUF_HTTP_CONTENT_LEN, clen, sizeof(clen) - 1);
    pkt.buffers = &bufs;
    pkt.app_proto = IDS_RULE_APP_HTTP;

    assert_int_equal(ids_ruleset_match(rs, &pkt, hit, 4), 4);

    /* Only Accept offered: just that one rule can fire */
    memset(&bufs, 0, sizeof(bufs));
    put(&bufs, IDS_BUF_HTTP_ACCEPT, accept, sizeof(accept) - 1);
    assert_int_equal(ids_ruleset_match(rs, &pkt, hit, 4), 1);
    assert_int_equal(hit[0].sid, 300);

    ids_ruleset_free(rs);
}

/* Body buffers: the message body is offered under three names (request,
 * response, file.data) and each rule only sees the one it named. */
static void test_body_buffers(void **state)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;
    struct ids_packet pkt;
    struct ids_buffer_set bufs;
    struct ids_match_hit hit[3];
    static const uint8_t body[] = "cmd=whoami&x=1";

    (void)state;

    memset(&stats, 0, sizeof(stats));
    assert_int_equal(ids_ruleset_add(rs, "alert http any any -> any any "
                                         "(msg:\"rb\"; http.request_body; "
                                         "content:\"whoami\"; sid:310;)",
                                     &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs, "alert http any any -> any any "
                                         "(msg:\"sb\"; http.response_body; "
                                         "content:\"whoami\"; sid:311;)",
                                     &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs, "alert http any any -> any any "
                                         "(msg:\"fd\"; file_data; "
                                         "content:\"whoami\"; sid:312;)",
                                     &stats), DPI_SUCCESS);
    assert_int_equal(stats.rules_loaded, 3);
    assert_int_equal(ids_ruleset_build(rs), DPI_SUCCESS);

    memset(&pkt, 0, sizeof(pkt));
    memset(&bufs, 0, sizeof(bufs));
    put(&bufs, IDS_BUF_HTTP_REQUEST_BODY, body, sizeof(body) - 1);
    put(&bufs, IDS_BUF_FILE_DATA, body, sizeof(body) - 1);
    pkt.buffers = &bufs;
    pkt.app_proto = IDS_RULE_APP_HTTP;

    /* request body pass: 310 and 312, never 311 (that is the response) */
    {
        int n = ids_ruleset_match(rs, &pkt, hit, 3);
        bool saw_req = false;
        bool saw_file = false;
        bool saw_resp = false;
        int k;

        assert_int_equal(n, 2);
        for (k = 0; k < n; k++) {
            if (hit[k].sid == 310) {
                saw_req = true;
            } else if (hit[k].sid == 312) {
                saw_file = true;
            } else if (hit[k].sid == 311) {
                saw_resp = true;
            }
        }
        assert_true(saw_req);
        assert_true(saw_file);
        assert_false(saw_resp);
    }

    ids_ruleset_free(rs);
}

/* tls.certs: the leaf certificate bytes are a buffer of their own, so a
 * rule can match the DER header or an OID inside it. */
static void test_tls_certs_buffer(void **state)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;
    struct ids_packet pkt;
    struct ids_buffer_set bufs;
    struct ids_match_hit hit[2];
    static const uint8_t der[] = { 0x30, 0x82, 0x01, 0x23, 0x30, 0x81, 0xEB };

    (void)state;

    memset(&stats, 0, sizeof(stats));
    assert_int_equal(ids_ruleset_add(rs, "alert tls any any -> any any "
                                         "(msg:\"der\"; tls.certs; "
                                         "content:\"|30 82|\"; sid:260;)",
                                     &stats), DPI_SUCCESS);
    assert_int_equal(stats.rules_loaded, 1);
    assert_int_equal(ids_ruleset_build(rs), DPI_SUCCESS);

    memset(&pkt, 0, sizeof(pkt));
    memset(&bufs, 0, sizeof(bufs));
    put(&bufs, IDS_BUF_TLS_CERTS, der, sizeof(der));
    pkt.buffers = &bufs;
    pkt.app_proto = IDS_RULE_APP_TLS;

    assert_int_equal(ids_ruleset_match(rs, &pkt, hit, 2), 1);
    assert_int_equal(hit[0].sid, 260);

    /* The same bytes offered as SNI must not match: a rule sees only the
     * buffer it names */
    memset(&bufs, 0, sizeof(bufs));
    put(&bufs, IDS_BUF_TLS_SNI, der, sizeof(der));
    assert_int_equal(ids_ruleset_match(rs, &pkt, hit, 2), 0);

    ids_ruleset_free(rs);
}

/* The `pcre` option: a rule that reads a
 * buffer without anchoring a content on it (urilen) still needs it, or the
 * module would allocate nothing and the rule could never fire. */
static void test_used_buffers(void **state)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;

    (void)state;

    memset(&stats, 0, sizeof(stats));
    assert_int_equal(ids_ruleset_add(rs, "alert tcp any any -> any any "
                                         "(msg:\"raw\"; content:\"GET \"; "
                                         "sid:230;)", &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs, "alert http any any -> any any "
                                         "(msg:\"uri\"; http_uri; "
                                         "content:\"/x\"; sid:231;)", &stats),
                     DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs, "alert http any any -> any any "
                                         "(msg:\"len only\"; urilen:>10; "
                                         "sid:232;)", &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs, "alert tls any any -> any any "
                                         "(msg:\"sni\"; tls.sni; "
                                         "content:\"x\"; sid:233;)", &stats),
                     DPI_SUCCESS);
    assert_int_equal(stats.rules_loaded, 4);

    {
        uint32_t used = ids_ruleset_used_buffers(rs);

        assert_true((used & (1u << IDS_BUF_RAW)) != 0);
        assert_true((used & (1u << IDS_BUF_HTTP_URI)) != 0);  /* content */
        assert_true((used & (1u << IDS_BUF_TLS_SNI)) != 0);
        /* urilen alone pulls the URI buffer in as well */
        assert_true((used & (1u << IDS_BUF_HTTP_HOST)) == 0);
    }

    ids_ruleset_free(rs);

    /* A urilen-only ruleset still asks for the URI buffer */
    rs = ids_ruleset_create();
    memset(&stats, 0, sizeof(stats));
    assert_int_equal(ids_ruleset_add(rs, "alert http any any -> any any "
                                         "(msg:\"len only\"; urilen:>10; "
                                         "sid:234;)", &stats), DPI_SUCCESS);
    {
        uint32_t used = ids_ruleset_used_buffers(rs);

        assert_true((used & (1u << IDS_BUF_HTTP_URI)) != 0);
        assert_true((used & (1u << IDS_BUF_RAW)) == 0);
    }
    ids_ruleset_free(rs);
}

/* The `pcre` option: full regexes through the optional PCRE2 dependency.
 * When the engine was built without it the rule must be skipped (counted),
 * never silently never-matching - both behaviours are pinned here. */
static void test_pcre_option(void **state)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;
    struct ids_packet pkt;
    struct ids_match_hit hit;

    (void)state;

    memset(&stats, 0, sizeof(stats));
    assert_int_equal(ids_ruleset_add(rs, "alert tcp any any -> any any "
                                         "(msg:\"re\"; content:\"GET \"; "
                                         "pcre:\"/admin[0-9]+\\.php/i\"; "
                                         "sid:210;)", &stats), DPI_SUCCESS);

    if (!ids_pcre_available()) {
        /* Optional dependency absent: skipped and counted */
        assert_int_equal(stats.rules_loaded, 0);
        assert_int_equal(stats.rules_skipped, 1);
        assert_int_equal(stats.rejected_count, 1);
        assert_string_equal(stats.rejected[0].name, "pcre");
        ids_ruleset_free(rs);
        return;
    }

    assert_int_equal(stats.rules_loaded, 1);
    /* An unsupported flag must reject the rule (it changes semantics) */
    assert_int_equal(ids_ruleset_add(rs, "alert tcp any any -> any any "
                                         "(msg:\"bad flag\"; content:\"GET \"; "
                                         "pcre:\"/x/P\"; sid:211;)", &stats),
                     DPI_SUCCESS);
    assert_int_equal(stats.rules_skipped, 1);
    assert_int_equal(ids_ruleset_build(rs), DPI_SUCCESS);

    /* Case-insensitive match via the /i flag */
    {
        struct ids_packet p = pkt_of("GET /ADMIN42.php HTTP/1.1");

        memset(&hit, 0, sizeof(hit));
        assert_int_equal(ids_ruleset_match(rs, &p, &hit, 1), 1);
        assert_int_equal(hit.sid, 210);
    }
    /* Content matches but the regex does not: no alert */
    {
        struct ids_packet p = pkt_of("GET /admin.php HTTP/1.1");

        assert_int_equal(ids_ruleset_match(rs, &p, &hit, 1), 0);
    }

    /* A pcre-only rule (no content anchor) is evaluated directly */
    {
        struct ids_ruleset *rs2 = ids_ruleset_create();
        struct ids_load_stats st2;

        memset(&st2, 0, sizeof(st2));
        assert_int_equal(ids_ruleset_add(rs2,
            "alert tcp any any -> any any (msg:\"only\"; "
            "pcre:\"/^SSH-[0-9.]+/\"; sid:212;)", &st2), DPI_SUCCESS);
        assert_int_equal(st2.rules_loaded, 1);
        assert_int_equal(ids_ruleset_build(rs2), DPI_SUCCESS);
        {
            struct ids_packet p = pkt_of("SSH-2.0-OpenSSH_9.6");

            assert_int_equal(ids_ruleset_match(rs2, &p, &hit, 1), 1);
            p = pkt_of("GET / HTTP/1.1");
            assert_int_equal(ids_ruleset_match(rs2, &p, &hit, 1), 0);
        }
        ids_ruleset_free(rs2);
    }

    /* /R: the regex must match *after* the last content match */
    {
        struct ids_ruleset *rs3 = ids_ruleset_create();
        struct ids_load_stats st3;

        memset(&st3, 0, sizeof(st3));
        assert_int_equal(ids_ruleset_add(rs3,
            "alert tcp any any -> any any (msg:\"rel\"; "
            "content:\"USER \"; pcre:\"/^admin1/R\"; sid:213;)", &st3),
            DPI_SUCCESS);
        assert_int_equal(st3.rules_loaded, 1);
        assert_int_equal(ids_ruleset_build(rs3), DPI_SUCCESS);
        {
            struct ids_packet p = pkt_of("USER admin1");

            assert_int_equal(ids_ruleset_match(rs3, &p, &hit, 1), 1);
            /* "admin1" appears before the content: relative match fails */
            p = pkt_of("admin1 USER x");
            assert_int_equal(ids_ruleset_match(rs3, &p, &hit, 1), 0);
        }
        ids_ruleset_free(rs3);
    }

    (void)pkt;
    ids_ruleset_free(rs);
}

/* A quoted content keeps the whitespace inside the quotes: "USER " must
 * not be silently reduced to "USER" (that would change what the rule
 * matches, and it is how the /R relative test found the bug). */
static void test_content_keeps_quoted_spaces(void **state)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;
    struct ids_match_hit hit;
    struct ids_packet pkt = pkt_of("USER admin");

    (void)state;

    memset(&stats, 0, sizeof(stats));
    assert_int_equal(ids_ruleset_add(rs, "alert tcp any any -> any any "
                                         "(msg:\"sp\"; content:\"USER \"; "
                                         "sid:220;)", &stats), DPI_SUCCESS);
    assert_int_equal(ids_ruleset_add(rs, "alert tcp any any -> any any "
                                         "(msg:\"no sp\"; content:\"USER\"; "
                                         "content:\"xyz\"; sid:221;)", &stats),
                     DPI_SUCCESS);
    assert_int_equal(stats.rules_loaded, 2);
    assert_int_equal(ids_ruleset_build(rs), DPI_SUCCESS);

    /* Only the rule whose pattern carries the space can match (sid 221 also
     * needs "xyz") */
    assert_int_equal(ids_ruleset_match(rs, &pkt, &hit, IDS_MAX_ALERTS), 1);
    assert_int_equal(hit.sid, 220);

    /* Without the space the quoted pattern cannot match a glued form */
    {
        struct ids_packet p = pkt_of("USERadmin");

        assert_int_equal(ids_ruleset_match(rs, &p, &hit, IDS_MAX_ALERTS), 0);
    }

    ids_ruleset_free(rs);
}

/* ============================================================================
 * Loader
 * ============================================================================ */

static void test_load_file(void **state)
{
    char path[256];
    char dir[192];
    FILE *fp;
    struct ids_ruleset *rs;
    struct ids_load_stats stats;
    struct ids_match_hit hit;
    struct ids_packet pkt = pkt_of("GET /evil.php HTTP/1.1");

    (void)state;

    snprintf(dir, sizeof(dir), "/tmp/test_ids_rule_%ld", (long)getpid());
    if (mkdir(dir, 0700) != 0 && errno != EEXIST) {
        fail_msg("cannot create %s", dir);
    }
    snprintf(path, sizeof(path), "%s/rules.rules", dir);

    fp = fopen(path, "w");
    assert_non_null(fp);
    fprintf(fp, "# comment line\n");
    fprintf(fp, "\n");
    fprintf(fp, "alert tcp any any -> any any (msg:\"file\"; "
                "content:\"/evil.php\"; sid:200; rev:2;)\n");
    /* One rule split across two lines with a trailing backslash */
    fprintf(fp, "alert tcp any any -> any any (msg:\"split\"; \\\n");
    fprintf(fp, "content:\"HTTP/1.1\"; sid:201;)\n");
    /* Unsupported rule must be counted, not fatal */
    fprintf(fp, "alert tcp any any -> any any (msg:\"rep\"; "
                "replace:\"a\",\"b\"; sid:202;)\n");
    fclose(fp);

    memset(&stats, 0, sizeof(stats));
    rs = ids_ruleset_load(path, &stats);
    assert_non_null(rs);
    assert_int_equal(stats.rules_loaded, 2);
    assert_int_equal(stats.rules_skipped, 1);
    assert_int_equal(stats.comments, 2);
    assert_int_equal(ids_ruleset_count(rs), 2);
    assert_int_equal(ids_ruleset_match(rs, &pkt, &hit, 1), 1);
    ids_ruleset_free(rs);

    /* Unreadable path: NULL, not a crash */
    assert_null(ids_ruleset_load("/tmp/definitely-not-a-rule-file", NULL));
    assert_null(ids_ruleset_load(NULL, NULL));

    {
        char cmd[320];

        snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
        if (system(cmd) != 0) {
            /* best effort */
        }
    }
}

static void test_api_guards(void **state)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;
    struct ids_match_hit hit;
    struct ids_packet pkt = pkt_of("x");

    (void)state;

    memset(&stats, 0, sizeof(stats));
    assert_int_equal(ids_ruleset_add(NULL, "alert ip any any -> any any "
                                          "(msg:\"x\"; content:\"x\"; sid:1;)",
                                     &stats), -DPI_EINVAL);
    assert_int_equal(ids_ruleset_add(rs, NULL, &stats), -DPI_EINVAL);
    assert_int_equal(ids_ruleset_match(NULL, &pkt, &hit, 1), -DPI_EINVAL);
    assert_int_equal(ids_ruleset_match(rs, NULL, &hit, 1), -DPI_EINVAL);
    assert_int_equal(ids_ruleset_match(rs, &pkt, NULL, 1), -DPI_EINVAL);
    assert_int_equal(ids_ruleset_match(rs, &pkt, &hit, 0), -DPI_EINVAL);
    /* Empty payload / unbuilt set: no matches, no crash */
    assert_int_equal(ids_ruleset_match(rs, &pkt, &hit, 1), 0);
    assert_int_equal(ids_ruleset_count(NULL), 0);
    ids_ruleset_free(NULL);
    ids_ruleset_free(rs);
}

static void test_content_limit(void **state)
{
    struct ids_ruleset *rs = ids_ruleset_create();
    struct ids_load_stats stats;
    char rule[2048];
    size_t off = 0;
    int i;

    (void)state;

    memset(&stats, 0, sizeof(stats));
    off += (size_t)snprintf(rule + off, sizeof(rule) - off,
                            "alert tcp any any -> any any (msg:\"many\"; ");
    for (i = 0; i < IDS_MAX_CONTENTS + 1; i++) {
        off += (size_t)snprintf(rule + off, sizeof(rule) - off,
                                "content:\"c%d\"; ", i);
    }
    snprintf(rule + off, sizeof(rule) - off, "sid:300;)");
    assert_int_equal(ids_ruleset_add(rs, rule, &stats), DPI_SUCCESS);
    assert_int_equal(stats.rules_loaded, 0);    /* one content too many */
    assert_int_equal(stats.rules_skipped, 1);
    ids_ruleset_free(rs);
}

/* ============================================================================
 * Test Group
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* parsing */
        cmocka_unit_test(test_parse_basic_fields),
        cmocka_unit_test(test_parse_hex_content_and_nocase),
        cmocka_unit_test(test_parse_unsupported_rules_are_skipped),
        cmocka_unit_test(test_parse_ignorable_options_counted),
        cmocka_unit_test(test_parse_comments_and_blank),
        /* header */
        cmocka_unit_test(test_reject_reasons),
        cmocka_unit_test(test_header_ports_and_proto),
        cmocka_unit_test(test_header_addresses),
        cmocka_unit_test(test_flow_and_direction),
        cmocka_unit_test(test_dsize),
        /* content */
        cmocka_unit_test(test_variable_expansion),
        cmocka_unit_test(test_sticky_buffers),
        cmocka_unit_test(test_dotted_buffers_and_urilen),
        cmocka_unit_test(test_bsize_and_extra_buffers),
        cmocka_unit_test(test_dns_query_and_dotprefix),
        cmocka_unit_test(test_negated_list_entries),
        cmocka_unit_test(test_threshold_option),
        cmocka_unit_test(test_http_header_buffers),
        cmocka_unit_test(test_body_buffers),
        cmocka_unit_test(test_byte_jump),
        cmocka_unit_test(test_tls_certs_buffer),
        cmocka_unit_test(test_isdataat),
        cmocka_unit_test(test_byte_test),
        cmocka_unit_test(test_used_buffers),
        cmocka_unit_test(test_content_keeps_quoted_spaces),
        cmocka_unit_test(test_pcre_option),
        cmocka_unit_test(test_real_world_syntax),
        cmocka_unit_test(test_case_sensitivity),
        cmocka_unit_test(test_offset_depth),
        cmocka_unit_test(test_sequential_contents),
        cmocka_unit_test(test_negated_content),
        cmocka_unit_test(test_one_alert_per_rule_per_payload),
        cmocka_unit_test(test_multiple_rules_and_order),
        cmocka_unit_test(test_rules_without_content),
        /* loader and limits */
        cmocka_unit_test(test_load_file),
        cmocka_unit_test(test_api_guards),
        cmocka_unit_test(test_content_limit),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
