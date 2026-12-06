/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_ids_engine.c - Runtime tests (alert channel + per-flow dedup)
 *
 * The matcher is covered by test_ids_rule; this pins the runtime
 * behaviour around it: one alert per (flow, rule), the alert JSON fields
 * a collector joins on (flow_id/sid/msg/dir), and that a missing rule
 * file simply disables the engine instead of failing the process.
 */

#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cmocka.h>

#include "rules/ids_engine.h"
#include "rules/ids_http.h"
#include "rules/ids_tls.h"
#include "dpi_errno.h"

static char s_dir[256];
static char s_rules[320];

static int setup(void **state)
{
    FILE *fp;

    (void)state;

    snprintf(s_dir, sizeof(s_dir), "/tmp/test_ids_engine_%ld", (long)getpid());
    if (mkdir(s_dir, 0700) != 0 && errno != EEXIST) {
        fail_msg("cannot create %s", s_dir);
    }
    snprintf(s_rules, sizeof(s_rules), "%s/ids.rules", s_dir);
    fp = fopen(s_rules, "w");
    assert_non_null(fp);
    fprintf(fp, "alert tcp any any -> any 80 (msg:\"hit one\"; "
                "content:\"GET /x\"; sid:1000; rev:2;)\n");
    fprintf(fp, "alert http any any -> any any (msg:\"uri\"; http_uri; "
                "content:\"/evil.php\"; sid:2000;)\n");
    fprintf(fp, "alert http any any -> any any (msg:\"host\"; http_host; "
                "content:\"evil.example\"; sid:2001;)\n");
    fprintf(fp, "alert tls any any -> any any (msg:\"sni\"; tls.sni; "
                "content:\"bad.example\"; sid:3000;)\n");
    fprintf(fp, "alert tcp any any -> any 80 (msg:\"hit two\"; "
                "content:\"GET /x\"; content:\"Host: evil\"; sid:1001;)\n");
    fprintf(fp, "alert udp any any -> any 53 (msg:\"dns raw\"; "
                "content:\"|AA BB|\"; sid:1002;)\n");
    fprintf(fp, "alert udp any any -> any 53 (msg:\"dns q\"; dns_query; "
                "content:\"evil\"; sid:1003;)\n");
    fclose(fp);
    return 0;
}

static int teardown(void **state)
{
    char cmd[360];

    (void)state;

    ids_engine_cleanup();
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", s_dir);
    if (system(cmd) != 0) {
        /* best effort */
    }
    return 0;
}

static struct ids_engine_config base_config(void)
{
    struct ids_engine_config cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.rules_file = s_rules;
    cfg.backend = OUTPUT_BACKEND_FILE;
    cfg.dir = s_dir;
    cfg.file_prefix = "alerts";
    cfg.num_workers = 1;
    cfg.stream_enabled = false;     /* per-test opt-in */
    return cfg;
}

/** Concatenate every alerts_*.jsonl in the work dir */
static char *read_alerts(void)
{
    char cmd[512];
    char path[320];
    char *buf;
    FILE *fp;
    long size;

    snprintf(cmd, sizeof(cmd), "ls %s/alerts_w0_*.jsonl 2>/dev/null | head -1",
             s_dir);
    fp = popen(cmd, "r");
    assert_non_null(fp);
    path[0] = '\0';
    if (fgets(path, sizeof(path), fp) == NULL) {
        pclose(fp);
        return NULL;
    }
    pclose(fp);
    path[strcspn(path, "\n")] = '\0';

    fp = fopen(path, "rb");
    assert_non_null(fp);
    assert_int_equal(fseek(fp, 0, SEEK_END), 0);
    size = ftell(fp);
    assert_true(size >= 0);
    assert_int_equal(fseek(fp, 0, SEEK_SET), 0);
    buf = calloc(1, (size_t)size + 1);
    assert_non_null(buf);
    assert_int_equal(fread(buf, 1, (size_t)size, fp), (size_t)size);
    fclose(fp);
    return buf;
}

static void test_alerts_and_dedup(void **state)
{
    struct ids_engine_config cfg = base_config();
    struct ids_engine_stats stats;
    static const uint8_t payload[] = "GET /x HTTP/1.1\r\nHost: evil\r\n\r\n";
    char *alerts;

    (void)state;

    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);
    assert_true(ids_engine_enabled());

    /* Same flow, same payload twice: both rules fire once, not twice */
    assert_int_equal(ids_engine_inspect(0, 42, NULL, 0, false, 0x0A000001u,
                                        0xC0A80102u, 40000, 80, 6, true,
                                        "HTTP", IDS_APP_UNKNOWN, payload, sizeof(payload) - 1),
                     2);
    assert_int_equal(ids_engine_inspect(0, 42, NULL, 0, false, 0x0A000001u,
                                        0xC0A80102u, 40000, 80, 6, true,
                                        "HTTP", IDS_APP_UNKNOWN, payload, sizeof(payload) - 1),
                     0);
    /* Another flow: the rules fire again */
    assert_int_equal(ids_engine_inspect(0, 43, NULL, 0, false, 0x0A000001u,
                                        0xC0A80102u, 40001, 80, 6, true,
                                        "HTTP", IDS_APP_UNKNOWN, payload, sizeof(payload) - 1),
                     2);

    /* Wrong port: no rule matches */
    assert_int_equal(ids_engine_inspect(0, 44, NULL, 0, false, 0x0A000001u,
                                        0xC0A80102u, 40002, 443, 6, true,
                                        "HTTP", IDS_APP_UNKNOWN, payload, sizeof(payload) - 1),
                     0);

    ids_engine_get_stats(&stats);
    assert_int_equal(stats.alerts, 4);
    assert_int_equal(stats.alerts_suppressed, 2);
    assert_int_equal(stats.rules_loaded, 7);   /* + 2 DNS rules (udp/53) */

    ids_engine_cleanup();
    alerts = read_alerts();
    assert_non_null(alerts);
    assert_non_null(strstr(alerts, "\"event\":\"ids_alert\""));
    assert_non_null(strstr(alerts, "\"flow_id\":42"));
    assert_non_null(strstr(alerts, "\"sid\":1000"));
    assert_non_null(strstr(alerts, "\"msg\":\"hit one\""));
    assert_non_null(strstr(alerts, "\"dir\":\"c2s\""));
    assert_non_null(strstr(alerts, "\"app\":\"HTTP\""));
    free(alerts);
}

static void test_disabled_and_bad_config(void **state)
{
    struct ids_engine_config cfg = base_config();
    struct ids_engine_stats stats;

    (void)state;

    /* No rule file: disabled, not an error, inspect is a no-op */
    cfg.rules_file = "";
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);
    assert_false(ids_engine_enabled());
    assert_int_equal(ids_engine_inspect(0, 1, NULL, 0, false, 0, 0, 1, 80, 6,
                                        true, NULL, IDS_APP_UNKNOWN,
                                        (const uint8_t *)"x", 1), 0);

    /* Unreadable rule file: init fails, engine stays off */
    cfg = base_config();
    cfg.rules_file = "/tmp/definitely-not-a-rule-file";
    assert_int_equal(ids_engine_init(&cfg), -DPI_EINVAL);
    assert_false(ids_engine_enabled());

    /* Workers must be sane when enabled */
    cfg = base_config();
    cfg.num_workers = 0;
    assert_int_equal(ids_engine_init(&cfg), -DPI_EINVAL);

    ids_engine_get_stats(&stats);
    assert_int_equal(stats.rules_loaded, 0);
}

static void test_null_sink_still_counts(void **state)
{
    struct ids_engine_config cfg = base_config();
    struct ids_engine_stats stats;
    static const uint8_t payload[] = "GET /x HTTP/1.1";

    (void)state;

    /* No channel configured: matching still happens and is counted, so a
     * deployment can measure rule volume before wiring the channel. */
    cfg.backend = OUTPUT_BACKEND_NONE;
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);
    assert_int_equal(ids_engine_inspect(0, 7, NULL, 0, false, 0x0A000001u,
                                        0xC0A80102u, 1, 80, 6, true, NULL,
                                        IDS_APP_UNKNOWN, payload,
                                        sizeof(payload) - 1), 1);
    ids_engine_get_stats(&stats);
    assert_int_equal(stats.alerts, 1);
}

/* The reason P0 exists: a content pattern that spans two TCP segments is
 * invisible to packet-level matching and must be found once the stream is
 * reassembled. Rule 1001 needs "GET /x" followed by "Host: evil"; the
 * capture below splits "evil" across the segment boundary, so only the
 * streamed run can see it. */
static void test_cross_segment_match(void **state)
{
    struct ids_engine_config cfg = base_config();
    struct ids_engine_stats stats;
    struct flow_key key;
    static const uint8_t seg1[] = "GET /x HTTP/1.1\r\nHost: ev";
    static const uint8_t seg2[] = "il.example\r\n\r\n";
    char *alerts;

    (void)state;

    memset(&key, 0, sizeof(key));
    key.src_ip.family = DPI_IP_FAMILY_IPV4;
    key.dst_ip.family = DPI_IP_FAMILY_IPV4;
    key.src_ip.v4 = 0x0100000Au;    /* 10.0.0.1, network order */
    key.dst_ip.v4 = 0x0201A8C0u;
    key.src_port = 0x9C40u;
    key.dst_port = 0x0050u;
    key.protocol = 6;

    /* Packet level only: sid 1000 fires (its content fits in seg1), sid
     * 1001 cannot, because "evil" is cut in half */
    cfg.stream_enabled = false;
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);
    assert_int_equal(ids_engine_inspect(0, 5, &key, 1000, true, 0x0A000001u,
                                        0xC0A80102u, 40000, 80, 6, true,
                                        "HTTP", IDS_APP_UNKNOWN, seg1, sizeof(seg1) - 1), 1);
    assert_int_equal(ids_engine_inspect(0, 5, &key,
                                        1000 + (uint32_t)sizeof(seg1) - 1,
                                        true, 0x0A000001u, 0xC0A80102u,
                                        40000, 80, 6, true, "HTTP", IDS_APP_UNKNOWN, seg2,
                                        sizeof(seg2) - 1), 0);
    ids_engine_get_stats(&stats);
    assert_int_equal(stats.alerts, 1);
    ids_engine_cleanup();
    alerts = read_alerts();
    assert_non_null(alerts);
    assert_null(strstr(alerts, "\"sid\":1001"));
    free(alerts);

    /* Same payloads, reassembly on: the overlap makes the pattern
     * contiguous and sid 1001 fires exactly once */
    cfg.stream_enabled = true;
    cfg.stream_slots = 16;
    cfg.stream_window_kb = 4;
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);
    assert_int_equal(ids_engine_inspect(0, 5, &key, 1000, true, 0x0A000001u,
                                        0xC0A80102u, 40000, 80, 6, true,
                                        "HTTP", IDS_APP_UNKNOWN, seg1, sizeof(seg1) - 1), 1);
    assert_int_equal(ids_engine_inspect(0, 5, &key,
                                        1000 + (uint32_t)sizeof(seg1) - 1,
                                        true, 0x0A000001u, 0xC0A80102u,
                                        40000, 80, 6, true, "HTTP", IDS_APP_UNKNOWN, seg2,
                                        sizeof(seg2) - 1), 1);
    ids_engine_get_stats(&stats);
    assert_true(stats.stream_emits >= 2);
    assert_int_equal(stats.alerts, 2);
    ids_engine_cleanup();

    alerts = read_alerts();
    assert_non_null(alerts);
    assert_non_null(strstr(alerts, "\"sid\":1001"));
    free(alerts);
}

/* P2 minimal loop: a rule written for HTTP (`alert http` + http_uri) is
 * never matched against raw bytes; it fires from the transaction pass,
 * with the URI reassembled across the segment boundary. */
static void test_http_sticky_buffers(void **state)
{
    struct ids_engine_config cfg = base_config();
    struct ids_engine_stats stats;
    struct flow_key key;
    static const uint8_t seg1[] = "GET /evil";
    static const uint8_t seg2[] = ".php?id=1 HTTP/1.1\r\nHost: evil.example\r\n\r\n";
    char *alerts;

    (void)state;

    memset(&key, 0, sizeof(key));
    key.src_ip.family = DPI_IP_FAMILY_IPV4;
    key.dst_ip.family = DPI_IP_FAMILY_IPV4;
    key.src_ip.v4 = 0x0100000Au;
    key.dst_ip.v4 = 0x0201A8C0u;
    key.src_port = 0x9C40u;
    key.dst_port = 0x0050u;
    key.protocol = 6;

    cfg.backend = OUTPUT_BACKEND_FILE;
    cfg.stream_enabled = true;
    cfg.stream_slots = 16;
    cfg.stream_window_kb = 4;
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);

    /* The URI is split across the two segments: only the streamed HTTP
     * message pass can see "/evil.php" as one buffer */
    assert_int_equal(ids_engine_inspect(0, 9, &key, 1000, true, 0x0A000001u,
                                        0xC0A80102u, 40000, 80, 6, true,
                                        "HTTP", IDS_APP_HTTP, seg1,
                                        sizeof(seg1) - 1), 0);
    assert_int_equal(ids_engine_inspect(0, 9, &key,
                                        1000 + (uint32_t)sizeof(seg1) - 1,
                                        true, 0x0A000001u, 0xC0A80102u,
                                        40000, 80, 6, true, "HTTP",
                                        IDS_APP_HTTP, seg2,
                                        sizeof(seg2) - 1), 2);

    ids_engine_get_stats(&stats);
    assert_int_equal(stats.alerts, 2);
    assert_true(stats.app_sets >= 1);

    ids_engine_cleanup();
    alerts = read_alerts();
    assert_non_null(alerts);
    assert_non_null(strstr(alerts, "\"sid\":2000"));
    assert_non_null(strstr(alerts, "\"sid\":2001"));
    free(alerts);
}

/* tls.sni: the ClientHello is reassembled across segments and the SNI is
 * decoded before matching (the buffer never exists in the raw bytes). */
static size_t build_hello(uint8_t *out, const char *host)
{
    uint8_t body[256];
    size_t pos = 0;
    size_t host_len = strlen(host);
    size_t sni_ext_len = 2 + 3 + host_len;
    uint8_t *o = out;
    size_t hs_len;
    size_t i;

    body[pos++] = 0x03;
    body[pos++] = 0x03;
    for (i = 0; i < 32; i++) {
        body[pos++] = (uint8_t)i;
    }
    body[pos++] = 0;
    body[pos++] = 0x00;
    body[pos++] = 0x02;
    body[pos++] = 0x13;
    body[pos++] = 0x01;
    body[pos++] = 1;
    body[pos++] = 0;
    body[pos++] = (uint8_t)((sni_ext_len + 4) >> 8);
    body[pos++] = (uint8_t)((sni_ext_len + 4) & 0xFF);
    body[pos++] = 0;
    body[pos++] = 0;
    body[pos++] = (uint8_t)(sni_ext_len >> 8);
    body[pos++] = (uint8_t)(sni_ext_len & 0xFF);
    body[pos++] = (uint8_t)((host_len + 3) >> 8);
    body[pos++] = (uint8_t)((host_len + 3) & 0xFF);
    body[pos++] = 0;
    body[pos++] = (uint8_t)(host_len >> 8);
    body[pos++] = (uint8_t)(host_len & 0xFF);
    memcpy(body + pos, host, host_len);
    pos += host_len;

    hs_len = pos + 4;
    o[0] = 0x16;
    o[1] = 0x03;
    o[2] = 0x01;
    o[3] = (uint8_t)(hs_len >> 8);
    o[4] = (uint8_t)(hs_len & 0xFF);
    o[5] = 0x01;
    o[6] = (uint8_t)(pos >> 16);
    o[7] = (uint8_t)(pos >> 8);
    o[8] = (uint8_t)(pos & 0xFF);
    memcpy(o + 9, body, pos);
    return 9 + pos;
}

/* The datagram path offers the provider's buffers *and* runs the raw pass
 * over the same bytes. Before the provider seam the DNS branch returned
 * early, so a plain content rule could never fire on a flow nDPI had
 * labelled DNS - and neither could a dns_query rule coexist with one. */
static void test_raw_rules_on_dns_flow(void **state)
{
    struct ids_engine_config cfg = base_config();
    struct ids_engine_stats stats;
    struct flow_key key;
    static const uint8_t msg[] = {
        0xAA, 0xBB, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x04, 'e', 'v', 'i', 'l', 0x00, 0x00, 0x01, 0x00, 0x01,
    };
    char *alerts;

    (void)state;

    memset(&key, 0, sizeof(key));
    key.src_ip.family = DPI_IP_FAMILY_IPV4;
    key.dst_ip.family = DPI_IP_FAMILY_IPV4;
    key.src_ip.v4 = 0x0100000Au;
    key.dst_ip.v4 = 0x0201A8C0u;
    key.src_port = 0x15B3u;
    key.dst_port = 0x0035u;
    key.protocol = 17;

    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);
    assert_int_equal(ids_engine_inspect(0, 31, &key, 0, false, 0x0A000001u,
                                        0xC0A80102u, 5555, 53, 17, true,
                                        "DNS", IDS_APP_DNS, msg,
                                        sizeof(msg)), 2);

    ids_engine_get_stats(&stats);
    assert_int_equal(stats.alerts, 2);      /* raw + dns_query, no double */
    assert_int_equal(stats.app_sets, 1);

    ids_engine_cleanup();
    alerts = read_alerts();
    assert_non_null(alerts);
    assert_non_null(strstr(alerts, "\"sid\":1002"));
    assert_non_null(strstr(alerts, "\"sid\":1003"));
    free(alerts);
}

/* A recycled stream slot must not hand its parser state to the next flow:
 * without the reset, a flow that reuses the slot completes the previous
 * flow's half-read ClientHello and alerts on bytes it never sent. */
static void test_slot_reuse_drops_provider_state(void **state)
{
    struct ids_engine_config cfg = base_config();
    struct ids_engine_stats stats;
    struct flow_key a;
    struct flow_key b;
    struct flow_key c;
    uint8_t rec[512];
    size_t len;

    (void)state;

    memset(&a, 0, sizeof(a));
    a.src_ip.family = DPI_IP_FAMILY_IPV4;
    a.dst_ip.family = DPI_IP_FAMILY_IPV4;
    a.src_ip.v4 = 0x0100000Au;
    a.dst_ip.v4 = 0x0201A8C0u;
    a.src_port = 0x9C40u;
    a.dst_port = 0x01BBu;
    a.protocol = 6;
    b = a;
    b.src_port = 0x9C41u;
    c = a;
    c.src_port = 0x9C42u;

    len = build_hello(rec, "bad.example");

    cfg.stream_enabled = true;
    cfg.stream_slots = 2;           /* force eviction on the third flow */
    cfg.stream_window_kb = 4;
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);

    /* Flow A: half a ClientHello. No alert, nothing complete yet. */
    assert_int_equal(ids_engine_inspect(0, 51, &a, 7000, true, 0x0A000001u,
                                        0xC0A80102u, 40000, 443, 6, true,
                                        "TLS", IDS_APP_TLS, rec, 20), 0);
    /* Flow B takes the second slot (no provider work: unknown protocol) */
    assert_int_equal(ids_engine_inspect(0, 52, &b, 9000, true, 0x0A000001u,
                                        0xC0A80102u, 40001, 443, 6, true,
                                        "", IDS_APP_UNKNOWN,
                                        (const uint8_t *)"zz", 2), 0);
    /* Flow C recycles the least recently used slot (A's) and sends the
     * rest of A's ClientHello bytes: they must not complete A's record. */
    assert_int_equal(ids_engine_inspect(0, 53, &c, 7020, true, 0x0A000001u,
                                        0xC0A80102u, 40002, 443, 6, true,
                                        "TLS", IDS_APP_TLS, rec + 20,
                                        len - 20), 0);

    ids_engine_get_stats(&stats);
    assert_int_equal(stats.alerts, 0);
    assert_int_equal(stats.app_sets, 0);
    assert_int_equal(stats.stream_evictions, 1);
    ids_engine_cleanup();
}

/* Slot state is allocated only for the providers the ruleset needs, and the
 * amount is exactly one pool: a raw ruleset pays nothing, an http.* ruleset
 * pays for HTTP only, a tls.* ruleset for TLS only. */
static void write_rules(const char *name, const char *line)
{
    char path[320];
    FILE *fp;

    snprintf(path, sizeof(path), "%s/%s", s_dir, name);
    fp = fopen(path, "w");
    assert_non_null(fp);
    fprintf(fp, "%s", line);
    fclose(fp);
}

static void test_need_driven_allocation(void **state)
{
    struct ids_engine_config cfg = base_config();
    struct ids_engine_stats stats;
    char path[320];
    const uint64_t per_slot = 2u;   /* two directions */
    const uint64_t slots = 32u;

    (void)state;

    cfg.stream_enabled = true;
    cfg.stream_slots = (uint32_t)slots;
    cfg.stream_window_kb = 4;

    write_rules("raw.rules", "alert tcp any any -> any any (msg:\"raw\"; "
                             "content:\"GET \"; sid:4000;)\n");
    write_rules("http.rules", "alert http any any -> any any (msg:\"uri\"; "
                              "http_uri; content:\"/x\"; sid:4001;)\n");
    write_rules("tls.rules", "alert tls any any -> any any (msg:\"sni\"; "
                             "tls.sni; content:\"x\"; sid:4002;)\n");
    write_rules("hdr.rules", "alert http any any -> any any (msg:\"h\"; "
                             "http_uri; content:\"/x\"; sid:4003;)\n");
    write_rules("body.rules", "alert http any any -> any any (msg:\"b\"; "
                              "http_request_body; content:\"x\"; sid:4004;)\n");

    snprintf(path, sizeof(path), "%s/raw.rules", s_dir);
    cfg.rules_file = path;
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);
    ids_engine_get_stats(&stats);
    assert_int_equal(stats.rules_loaded, 1);
    assert_int_equal(stats.app_pool_bytes, 0);      /* no app-layer state */
    ids_engine_cleanup();

    snprintf(path, sizeof(path), "%s/http.rules", s_dir);
    cfg.rules_file = path;
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);
    ids_engine_get_stats(&stats);
    assert_int_equal(stats.app_pool_bytes,
                     slots * per_slot * sizeof(struct ids_http_stream));
    ids_engine_cleanup();

    snprintf(path, sizeof(path), "%s/tls.rules", s_dir);
    cfg.rules_file = path;
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);
    ids_engine_get_stats(&stats);
    assert_int_equal(stats.app_pool_bytes,
                     slots * per_slot * sizeof(struct ids_tls_stream));
    ids_engine_cleanup();

    /* Header-only HTTP rules pay for the stream state but not for the body
     * buffer, which the body rule below does pay for. */
    snprintf(path, sizeof(path), "%s/hdr.rules", s_dir);
    cfg.rules_file = path;
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);
    ids_engine_get_stats(&stats);
    assert_int_equal(stats.app_pool_bytes,
                     slots * per_slot * sizeof(struct ids_http_stream));
    ids_engine_cleanup();

    snprintf(path, sizeof(path), "%s/body.rules", s_dir);
    cfg.rules_file = path;
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);
    ids_engine_get_stats(&stats);
    assert_int_equal(stats.app_pool_bytes,
                     slots * per_slot *
                         (sizeof(struct ids_http_stream) + IDS_HTTP_BODY_MAX));
    ids_engine_cleanup();
}

/* threshold is applied where alerts are emitted: the rule counts across
 * flows (by_src here), not per flow like the dedup ring. */
static void test_threshold_limits_alerts(void **state)
{
    struct ids_engine_config cfg = base_config();
    struct ids_engine_stats stats;
    char path[320];
    FILE *fp;
    int i;

    (void)state;

    snprintf(path, sizeof(path), "%s/thr.rules", s_dir);
    fp = fopen(path, "w");
    assert_non_null(fp);
    fprintf(fp, "alert tcp any any -> any any (msg:\"lim\"; content:\"xyz\"; "
                "threshold: type limit,track by_src,count 2,seconds 60; "
                "sid:5000;)\n");
    fclose(fp);
    cfg.rules_file = path;
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);
    ids_engine_get_stats(&stats);
    assert_int_equal(stats.rules_loaded, 1);    /* the rule must load */

    /* Four alerts on four flows, same source: the first two pass, the rest
     * are held back by the limit */
    for (i = 0; i < 4; i++) {
        int expect = (i < 2) ? 1 : 0;

        assert_int_equal(ids_engine_inspect(0, 600 + (uint64_t)i, NULL, 0,
                                            false, 0x0A000009u, 0xC0A80102u,
                                            40000, 80, 6, true, "HTTP",
                                            IDS_APP_UNKNOWN,
                                            (const uint8_t *)"xyz", 3), expect);
    }
    ids_engine_get_stats(&stats);
    assert_int_equal(stats.rules_loaded, 1);
    assert_int_equal(stats.alerts, 2);
    assert_int_equal(stats.alerts_thresholded, 2);
    ids_engine_cleanup();
}

/* Capacity: a feed larger than the old 8,192 cap must load completely, and
 * the rules at the end of the file must actually be evaluated. This is the
 * regression for a rule set that silently kept only its first 8,192 rules -
 * the coverage tool measured parseability, not what the engine installed. */
static void test_rule_capacity(void **state)
{
    struct ids_engine_config cfg = base_config();
    struct ids_engine_stats stats;
    char path[320];
    FILE *fp;
    const unsigned total = 8300;
    unsigned i;

    (void)state;

    snprintf(path, sizeof(path), "%s/big.rules", s_dir);
    fp = fopen(path, "w");
    assert_non_null(fp);
    for (i = 0; i < total; i++) {
        fprintf(fp, "alert tcp any any -> any any (msg:\"r%u\"; "
                    "content:\"T%05u\"; sid:%u;)\n", i, i, 100000 + i);
    }
    fclose(fp);

    cfg.rules_file = path;
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);

    ids_engine_get_stats(&stats);
    assert_int_equal(stats.rules_loaded, total);
    /* A partial rule set must be visible to the caller, not only in a log */
    assert_false(stats.rules_capped);

    /* The last rule of the file must be in the rule set, not dropped */
    assert_int_equal(ids_engine_inspect(0, 700, NULL, 0, false, 0x0A000001u,
                                        0xC0A80102u, 40000, 80, 6, true,
                                        "HTTP", IDS_APP_UNKNOWN,
                                        (const uint8_t *)"T08299", 6), 1);
    ids_engine_get_stats(&stats);
    assert_int_equal(stats.alerts, 1);
    ids_engine_cleanup();
}

/* Hot reload: the new rules take effect, the old ones stop firing, and a
 * broken file leaves the working rule set in place. */
static void test_reload(void **state)
{
    struct ids_engine_config cfg = base_config();
    struct ids_engine_stats stats;
    char path[320];

    (void)state;

    snprintf(path, sizeof(path), "%s/reload.rules", s_dir);
    cfg.rules_file = path;

    write_rules("reload.rules", "alert tcp any any -> any any (msg:\"one\"; "
                                "content:\"AAA\"; sid:6000;)\n");
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);
    assert_int_equal(ids_engine_inspect(0, 900, NULL, 0, false, 0x0A000001u,
                                        0xC0A80102u, 40000, 80, 6, true,
                                        "HTTP", IDS_APP_UNKNOWN,
                                        (const uint8_t *)"AAA", 3), 1);

    /* A new rule set: sid 6001 replaces sid 6000 */
    write_rules("reload.rules", "alert tcp any any -> any any (msg:\"two\"; "
                                "content:\"BBB\"; sid:6001;)\n");
    assert_int_equal(ids_engine_reload(), DPI_SUCCESS);
    ids_engine_get_stats(&stats);
    assert_int_equal(stats.rules_loaded, 1);

    assert_int_equal(ids_engine_inspect(0, 901, NULL, 0, false, 0x0A000001u,
                                        0xC0A80102u, 40000, 80, 6, true,
                                        "HTTP", IDS_APP_UNKNOWN,
                                        (const uint8_t *)"AAA", 3), 0);
    assert_int_equal(ids_engine_inspect(0, 902, NULL, 0, false, 0x0A000001u,
                                        0xC0A80102u, 40000, 80, 6, true,
                                        "HTTP", IDS_APP_UNKNOWN,
                                        (const uint8_t *)"BBB", 3), 1);

    /* A file with junk keeps the working generation */
    {
        FILE *fp = fopen(path, "w");

        assert_non_null(fp);
        fprintf(fp, "this is not a rule\n");
        fclose(fp);
    }
    assert_int_not_equal(ids_engine_reload(), DPI_SUCCESS);
    assert_int_equal(ids_engine_inspect(0, 903, NULL, 0, false, 0x0A000001u,
                                        0xC0A80102u, 40000, 80, 6, true,
                                        "HTTP", IDS_APP_UNKNOWN,
                                        (const uint8_t *)"BBB", 3), 1);

    ids_engine_cleanup();
}

/* A reload that starts needing app-layer buffers must allocate their pool:
 * otherwise the new rules would load and silently never match. */
static void test_reload_pool_follows_rules(void **state)
{
    struct ids_engine_config cfg = base_config();
    struct ids_engine_stats stats;
    char path[320];

    (void)state;

    snprintf(path, sizeof(path), "%s/pool.rules", s_dir);
    cfg.rules_file = path;
    cfg.stream_enabled = true;
    cfg.stream_slots = 8;
    cfg.stream_window_kb = 4;

    write_rules("pool.rules", "alert tcp any any -> any any (msg:\"raw\"; "
                              "content:\"AAA\"; sid:6100;)\n");
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);
    ids_engine_get_stats(&stats);
    assert_int_equal(stats.app_pool_bytes, 0);

    write_rules("pool.rules", "alert tls any any -> any any (msg:\"sni\"; "
                              "tls.sni; content:\"x\"; sid:6101;)\n");
    assert_int_equal(ids_engine_reload(), DPI_SUCCESS);
    ids_engine_get_stats(&stats);
    assert_int_equal(stats.rules_loaded, 1);
    assert_true(stats.app_pool_bytes > 0);

    ids_engine_cleanup();
}

/* Content chains across segment boundaries.
 *
 * Two things had to be fixed for this to work at all: a window that reaches
 * past the current buffer is open-ended (find_in_buf() used to reject it
 * outright, so even the whole buffer did not match), and the anchor's absolute
 * position has to survive the boundary, because the stream only re-offers as
 * many bytes as the longest anchor.
 *
 * Each case splits the payload at *every* byte boundary and requires every
 * split to match. The stream table is sized for one flow per split: evicting a
 * slot drops that flow's reassembly, and with it the chain - that is correct,
 * and test_chain_survives_without_eviction() below shows the difference.
 */
struct chain_case {
    const char *rule;
    const char *tag;
};

static size_t chain_splits(const char *rule, const char *text, size_t len,
                           uint32_t slots)
{
    struct ids_engine_config cfg = base_config();
    char path[320];
    size_t split;
    size_t missed = 0;

    snprintf(path, sizeof(path), "%s/chain.rules", s_dir);
    write_rules("chain.rules", rule);
    cfg.rules_file = path;
    cfg.stream_enabled = true;
    cfg.stream_slots = slots;
    cfg.stream_window_kb = 4;
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);
    for (split = 1; split < len; split++) {
        struct flow_key key;
        uint16_t port = (uint16_t)(20000 + split);

        memset(&key, 0, sizeof(key));
        key.src_ip.family = DPI_IP_FAMILY_IPV4;
        key.dst_ip.family = DPI_IP_FAMILY_IPV4;
        key.src_ip.v4 = 0x0100000Au;
        key.dst_ip.v4 = 0x0201A8C0u;
        key.src_port = port;
        key.dst_port = 80;
        key.protocol = 6;

        (void)ids_engine_inspect(0, 3000 + split, &key, 7000, true,
                                 0x0A000001u, 0xC0A80102u, port, 80, 6, true,
                                 "HTTP", IDS_APP_UNKNOWN,
                                 (const uint8_t *)text, split);
        if (ids_engine_inspect(0, 3000 + split, &key, 7000 + (uint32_t)split,
                               true, 0x0A000001u, 0xC0A80102u, port, 80, 6,
                               true, "HTTP", IDS_APP_UNKNOWN,
                               (const uint8_t *)text + split,
                               len - split) <= 0) {
            missed++;
        }
    }
    ids_engine_cleanup();
    return missed;
}

/* Window wider than the buffer it is evaluated against */
static void test_chain_window_past_buffer(void **state)
{
    static const char text[] =
        "AAAA........................................BBBB";

    (void)state;
    assert_int_equal(chain_splits(
        "alert tcp any any -> any any (msg:\"w\"; content:\"AAAA\"; "
        "content:\"BBBB\"; within:64; sid:6200;)", text, sizeof(text) - 1,
        128), 0);
}

/* The gap (200 bytes) is far beyond the re-offered overlap, so the chain can
 * only continue from remembered absolute positions. */
static void test_chain_beyond_overlap(void **state)
{
    static char text[208];

    (void)state;
    memset(text, '.', sizeof(text));
    memcpy(text, "AAAA", 4);
    memcpy(text + sizeof(text) - 5, "BBBB", 4);
    assert_int_equal(chain_splits(
        "alert tcp any any -> any any (msg:\"f\"; content:\"AAAA\"; "
        "content:\"BBBB\"; within:256; sid:6201;)", text, sizeof(text) - 1,
        512), 0);
}

/* Three contents, two gaps: the continuation has to carry the chain over
 * more than one boundary. */
static void test_chain_three_steps(void **state)
{
    static char text[212];

    (void)state;
    memset(text, '.', sizeof(text));
    memcpy(text, "AAAA", 4);
    memcpy(text + 104, "BBBB", 4);
    memcpy(text + 207, "CCCC", 4);        /* last byte inside len-1 */
    assert_int_equal(chain_splits(
        "alert tcp any any -> any any (msg:\"3\"; content:\"AAAA\"; "
        "content:\"BBBB\"; within:256; content:\"CCCC\"; within:256; "
        "sid:6202;)", text, sizeof(text) - 1, 512), 0);
}

/* Eviction is the honest boundary: when the stream table recycles a flow's
 * slot, its reassembly is gone, so a chain that depended on it is gone too. */
static void test_chain_survives_without_eviction(void **state)
{
    static char text[208];
    size_t with_slots;
    size_t without_slots;

    (void)state;
    memset(text, '.', sizeof(text));
    memcpy(text, "AAAA", 4);
    memcpy(text + sizeof(text) - 5, "BBBB", 4);

    with_slots = chain_splits(
        "alert tcp any any -> any any (msg:\"e\"; content:\"AAAA\"; "
        "content:\"BBBB\"; within:256; sid:6203;)", text, sizeof(text) - 1,
        512);
    without_slots = chain_splits(
        "alert tcp any any -> any any (msg:\"e\"; content:\"AAAA\"; "
        "content:\"BBBB\"; within:256; sid:6203;)", text, sizeof(text) - 1,
        4);

    assert_int_equal(with_slots, 0);
    assert_true(without_slots > 0);   /* slots recycled: chains lost */
}

/* Enrichment: an alert carries the HTTP facts of the flow, and a flow with no
 * app layer carries none (rather than empty fields a collector must filter). */
static void test_alert_enrichment(void **state)
{
    struct ids_engine_config cfg = base_config();
    struct flow_key key;
    static const uint8_t seg1[] = "GET /evil";
    static const uint8_t seg2[] =
        ".php?id=1 HTTP/1.1\r\nHost: evil.example\r\n"
        "User-Agent: curl/8.0\r\nAccept: */*\r\n\r\n";
    char *alerts;

    (void)state;

    memset(&key, 0, sizeof(key));
    key.src_ip.family = DPI_IP_FAMILY_IPV4;
    key.dst_ip.family = DPI_IP_FAMILY_IPV4;
    key.src_ip.v4 = 0x0100000Au;
    key.dst_ip.v4 = 0x0201A8C0u;
    key.src_port = 0x9C40u;
    key.dst_port = 0x0050u;
    key.protocol = 6;

    cfg.stream_enabled = true;
    cfg.stream_slots = 16;
    cfg.stream_window_kb = 4;
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);

    /* A raw-content rule fires on the stream, and the alert must still say
     * what the HTTP message looked like */
    (void)ids_engine_inspect(0, 21, &key, 1000, true, 0x0A000001u,
                             0xC0A80102u, 40000, 80, 6, true, "HTTP",
                             IDS_APP_HTTP, seg1, sizeof(seg1) - 1);
    (void)ids_engine_inspect(0, 21, &key, 1000 + (uint32_t)sizeof(seg1) - 1,
                             true, 0x0A000001u, 0xC0A80102u, 40000, 80, 6,
                             true, "HTTP", IDS_APP_HTTP, seg2,
                             sizeof(seg2) - 1);

    /* Nothing alerts yet (the rules file has GET /x, not GET /evil): the
     * point is the context captured for whatever fires next. */
    assert_int_equal(ids_engine_inspect(0, 21, &key,
                                        1000 + (uint32_t)sizeof(seg1) - 1 +
                                            (uint32_t)sizeof(seg2) - 1,
                                        true, 0x0A000001u, 0xC0A80102u, 40000,
                                        80, 6, true, "HTTP", IDS_APP_HTTP,
                                        (const uint8_t *)"GET /x", 6), 1);

    ids_engine_cleanup();
    alerts = read_alerts();
    assert_non_null(alerts);
    assert_non_null(strstr(alerts, "\"http\":{"));
    assert_non_null(strstr(alerts, "\"host\":\"evil.example\""));
    assert_non_null(strstr(alerts, "\"uri\":\"/evil.php?id=1\""));
    assert_non_null(strstr(alerts, "\"method\":\"GET\""));
    assert_non_null(strstr(alerts, "\"user_agent\":\"curl/8.0\""));
    assert_non_null(strstr(alerts, "\"pkt_size\":"));
    assert_non_null(strstr(alerts, "\"stream_offset\":"));
    free(alerts);
}

/* Enrichment covers the other app layers too: a DNS datagram and a TLS
 * handshake each put their own block on the alert, and neither carries the
 * other's. */
static void test_alert_enrichment_dns_tls(void **state)
{
    struct ids_engine_config cfg = base_config();
    struct flow_key key;
    char path[320];
    static const uint8_t dns_msg[] = {
        0xAA, 0xBB, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x04, 'e', 'v', 'i', 'l', 0x00, 0x00, 0x01, 0x00, 0x01,
    };
    char *alerts;

    (void)state;

    snprintf(path, sizeof(path), "%s/enrich.rules", s_dir);
    cfg.rules_file = path;
    write_rules("enrich.rules", "alert udp any any -> any 53 (msg:\"dns raw\"; "
                                "content:\"|AA BB|\"; sid:6300;)\n");
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);

    memset(&key, 0, sizeof(key));
    key.src_ip.family = DPI_IP_FAMILY_IPV4;
    key.dst_ip.family = DPI_IP_FAMILY_IPV4;
    key.src_ip.v4 = 0x0100000Au;
    key.dst_ip.v4 = 0x0201A8C0u;
    key.src_port = 0x15B3u;
    key.dst_port = 0x0035u;
    key.protocol = 17;

    /* The rule matches the raw datagram; the dns block comes from the
     * provider's set for the same packet. */
    assert_int_equal(ids_engine_inspect(0, 41, &key, 0, false, 0x0A000001u,
                                        0xC0A80102u, 5555, 53, 17, true,
                                        "DNS", IDS_APP_DNS, dns_msg,
                                        sizeof(dns_msg)), 1);
    ids_engine_cleanup();

    alerts = read_alerts();
    assert_non_null(alerts);
    assert_non_null(strstr(alerts, "\"dns\":{\"query\":\"evil\""));
    assert_null(strstr(alerts, "\"http\":{"));
    assert_null(strstr(alerts, "\"tls\":{"));
    free(alerts);
}

/* Verdicts: the rule's action decides, drop wins over pass and alert, and a
 * flow with no matching rule is forwarded (fail-open). */
static void test_verdict(void **state)
{
    struct ids_engine_config cfg = base_config();
    struct flow_key key;
    enum ids_verdict verdict;
    char path[320];

    (void)state;

    memset(&key, 0, sizeof(key));
    key.src_ip.family = DPI_IP_FAMILY_IPV4;
    key.dst_ip.family = DPI_IP_FAMILY_IPV4;
    key.src_ip.v4 = 0x0100000Au;
    key.dst_ip.v4 = 0x0201A8C0u;
    key.src_port = 0x9C40u;
    key.dst_port = 0x0050u;
    key.protocol = 6;

    snprintf(path, sizeof(path), "%s/verdict.rules", s_dir);
    cfg.rules_file = path;
    write_rules("verdict.rules",
                "alert tcp any any -> any any (msg:\"a\"; content:\"AAA\"; "
                "sid:6400;)\n"
                "pass tcp any any -> any 80 (msg:\"p\"; content:\"PPP\"; "
                "sid:6401;)\n"
                "drop tcp any any -> any 80 (msg:\"d\"; content:\"DDD\"; "
                "sid:6402;)\n"
                "reject tcp any any -> any 80 (msg:\"r\"; content:\"RRR\"; "
                "sid:6403;)\n");
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);

    /* No rule matches: forward */
    assert_int_equal(ids_engine_inspect_v(0, 51, &key, 0, false, 0x0A000001u,
                                          0xC0A80102u, 40000, 80, 6, true,
                                          "HTTP", IDS_APP_UNKNOWN,
                                          (const uint8_t *)"zzz", 3,
                                          &verdict), 0);
    assert_int_equal(verdict, IDS_VERDICT_NONE);

    /* Alert only: detection, still forwarded */
    assert_int_equal(ids_engine_inspect_v(0, 52, &key, 0, false, 0x0A000001u,
                                          0xC0A80102u, 40000, 80, 6, true,
                                          "HTTP", IDS_APP_UNKNOWN,
                                          (const uint8_t *)"AAA", 3,
                                          &verdict), 1);
    assert_int_equal(verdict, IDS_VERDICT_NONE);

    /* pass rule */
    assert_int_equal(ids_engine_inspect_v(0, 53, &key, 0, false, 0x0A000001u,
                                          0xC0A80102u, 40000, 80, 6, true,
                                          "HTTP", IDS_APP_UNKNOWN,
                                          (const uint8_t *)"PPP", 3,
                                          &verdict), 1);
    assert_int_equal(verdict, IDS_VERDICT_PASS);

    /* drop rule, and drop wins when an alert rule matches too */
    assert_int_equal(ids_engine_inspect_v(0, 54, &key, 0, false, 0x0A000001u,
                                          0xC0A80102u, 40000, 80, 6, true,
                                          "HTTP", IDS_APP_UNKNOWN,
                                          (const uint8_t *)"DDD", 3,
                                          &verdict), 1);
    assert_int_equal(verdict, IDS_VERDICT_DROP);
    assert_int_equal(ids_engine_inspect_v(0, 55, &key, 0, false, 0x0A000001u,
                                          0xC0A80102u, 40000, 80, 6, true,
                                          "HTTP", IDS_APP_UNKNOWN,
                                          (const uint8_t *)"AAADDD", 6,
                                          &verdict), 2);
    assert_int_equal(verdict, IDS_VERDICT_DROP);

    /* "reject" blocks *and* asks for a reset */
    assert_int_equal(ids_engine_inspect_v(0, 56, &key, 0, false, 0x0A000001u,
                                          0xC0A80102u, 40000, 80, 6, true,
                                          "HTTP", IDS_APP_UNKNOWN,
                                          (const uint8_t *)"RRR", 3,
                                          &verdict), 1);
    assert_int_equal(verdict, IDS_VERDICT_REJECT);

    /* drop outranks reject: no reset is needed to block silently */
    assert_int_equal(ids_engine_inspect_v(0, 58, &key, 0, false, 0x0A000001u,
                                          0xC0A80102u, 40000, 80, 6, true,
                                          "HTTP", IDS_APP_UNKNOWN,
                                          (const uint8_t *)"DDDRRR", 6,
                                          &verdict), 2);
    assert_int_equal(verdict, IDS_VERDICT_DROP);

    ids_engine_cleanup();

    /* Engine disabled (no rules file): the sensor stays a sensor */
    cfg.rules_file = NULL;
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);
    assert_int_equal(ids_engine_inspect_v(0, 57, &key, 0, false, 0x0A000001u,
                                          0xC0A80102u, 40000, 80, 6, true,
                                          "HTTP", IDS_APP_UNKNOWN,
                                          (const uint8_t *)"DDD", 3,
                                          &verdict), 0);
    assert_int_equal(verdict, IDS_VERDICT_NONE);
    ids_engine_cleanup();
}

/* The old entry point must keep working and stay detection-only. */
static void test_inspect_without_verdict(void **state)
{
    struct ids_engine_config cfg = base_config();

    (void)state;
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);
    assert_int_equal(ids_engine_inspect(0, 58, NULL, 0, false, 0x0A000001u,
                                        0xC0A80102u, 40000, 80, 6, true,
                                        "HTTP", IDS_APP_UNKNOWN,
                                        (const uint8_t *)"GET /x", 6), 1);
    ids_engine_cleanup();
}

static void test_tls_sni_across_segments(void **state)
{
    struct ids_engine_config cfg = base_config();
    struct ids_engine_stats stats;
    struct flow_key key;
    uint8_t rec[512];
    size_t len;

    (void)state;

    memset(&key, 0, sizeof(key));
    key.src_ip.family = DPI_IP_FAMILY_IPV4;
    key.dst_ip.family = DPI_IP_FAMILY_IPV4;
    key.src_ip.v4 = 0x0100000Au;
    key.dst_ip.v4 = 0x0201A8C0u;
    key.src_port = 0x9C40u;
    key.dst_port = 0x01BBu;
    key.protocol = 6;

    len = build_hello(rec, "bad.example");

    cfg.stream_enabled = true;
    cfg.stream_slots = 16;
    cfg.stream_window_kb = 4;
    assert_int_equal(ids_engine_init(&cfg), DPI_SUCCESS);

    /* Split inside the record: only reassembly produces a complete hello */
    assert_int_equal(ids_engine_inspect(0, 11, &key, 5000, true, 0x0A000001u,
                                        0xC0A80102u, 40000, 443, 6, true,
                                        "TLS", IDS_APP_TLS, rec, 20), 0);
    assert_int_equal(ids_engine_inspect(0, 11, &key, 5020, true, 0x0A000001u,
                                        0xC0A80102u, 40000, 443, 6, true,
                                        "TLS", IDS_APP_TLS, rec + 20,
                                        len - 20), 1);

    ids_engine_get_stats(&stats);
    assert_int_equal(stats.alerts, 1);
    assert_int_equal(stats.app_sets, 1);    /* one ClientHello -> one set */
    assert_true(stats.app_pool_bytes > 0);  /* tls.* rules need the pool */
    ids_engine_cleanup();

    {
        char *alerts = read_alerts();

        assert_non_null(alerts);
        assert_non_null(strstr(alerts, "\"sid\":3000"));
        free(alerts);
    }
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_alerts_and_dedup, setup, teardown),
        cmocka_unit_test_setup_teardown(test_disabled_and_bad_config, setup, teardown),
        cmocka_unit_test_setup_teardown(test_null_sink_still_counts, setup, teardown),
        cmocka_unit_test_setup_teardown(test_cross_segment_match, setup, teardown),
        cmocka_unit_test_setup_teardown(test_http_sticky_buffers, setup, teardown),
        cmocka_unit_test_setup_teardown(test_raw_rules_on_dns_flow, setup, teardown),
        cmocka_unit_test_setup_teardown(test_threshold_limits_alerts, setup,
                                        teardown),
        cmocka_unit_test_setup_teardown(test_rule_capacity, setup, teardown),
        cmocka_unit_test_setup_teardown(test_verdict, setup, teardown),
        cmocka_unit_test_setup_teardown(test_inspect_without_verdict, setup,
                                        teardown),
        cmocka_unit_test_setup_teardown(test_alert_enrichment, setup,
                                        teardown),
        cmocka_unit_test_setup_teardown(test_alert_enrichment_dns_tls, setup,
                                        teardown),
        cmocka_unit_test_setup_teardown(test_chain_window_past_buffer, setup,
                                        teardown),
        cmocka_unit_test_setup_teardown(test_chain_beyond_overlap, setup,
                                        teardown),
        cmocka_unit_test_setup_teardown(test_chain_three_steps, setup,
                                        teardown),
        cmocka_unit_test_setup_teardown(test_chain_survives_without_eviction,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_reload, setup, teardown),
        cmocka_unit_test_setup_teardown(test_reload_pool_follows_rules, setup,
                                        teardown),
        cmocka_unit_test_setup_teardown(test_slot_reuse_drops_provider_state,
                                        setup, teardown),
        cmocka_unit_test_setup_teardown(test_need_driven_allocation, setup,
                                        teardown),
        cmocka_unit_test_setup_teardown(test_tls_sni_across_segments, setup, teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
