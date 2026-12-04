/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_audit_output.c - Flow audit trail writer
 *
 * Covers the rendered record (v4 and v6 addresses, ports, directions, file
 * flag), the disabled path, rotation and cleanup. Nothing here needs DPDK:
 * the audit record is a plain struct.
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

#include "audit/audit_output.h"
#include "dpi_errno.h"

/* ============================================================================
 * Helpers
 * ============================================================================ */

#define AUDIT_TEST_DIR "/tmp/dpi_audit_test_%d"

static char s_dir[256];

static void make_record(struct audit_flow_record *rec, uint64_t flow_id,
                        bool v6, const char *app, bool file)
{
    memset(rec, 0, sizeof(*rec));

    rec->flow_id = flow_id;
    rec->key.src_ip.family = v6 ? DPI_IP_FAMILY_IPV6 : DPI_IP_FAMILY_IPV4;
    rec->key.dst_ip.family = v6 ? DPI_IP_FAMILY_IPV6 : DPI_IP_FAMILY_IPV4;

    if (v6) {
        static const uint8_t src6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                                          0, 0, 0, 0, 0, 0, 0, 1 };
        static const uint8_t dst6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                                          0, 0, 0, 0, 0, 0, 0, 2 };

        memcpy(rec->key.src_ip.v6, src6, sizeof(src6));
        memcpy(rec->key.dst_ip.v6, dst6, sizeof(dst6));
    } else {
        rec->key.src_ip.v4 = htonl(0x0a000001);
        rec->key.dst_ip.v4 = htonl(0x0a000002);
    }

    rec->key.src_port = htons(40000);
    rec->key.dst_port = htons(443);
    rec->key.protocol = 6;
    rec->key.vlan_id = 42;
    rec->protocol_id = 91;
    rec->protocol_name = app;
    rec->tcp_state = 5;
    rec->file_detected = file;
    rec->first_seen = 1700000000;
    rec->last_seen = 1700000012;
    rec->bytes_client = 1500;
    rec->bytes_server = 9000;
    rec->packets_client = 3;
    rec->packets_server = 7;
}

static char *slurp(const char *path, size_t *len)
{
    FILE *fp = fopen(path, "rb");
    char *buf;
    long size;

    assert_non_null(fp);
    assert_int_equal(fseek(fp, 0, SEEK_END), 0);
    size = ftell(fp);
    assert_true(size >= 0);
    fseek(fp, 0, SEEK_SET);

    buf = malloc((size_t)size + 1);
    assert_non_null(buf);
    assert_int_equal(fread(buf, 1, (size_t)size, fp), (size_t)size);
    fclose(fp);
    buf[size] = '\0';
    *len = (size_t)size;
    return buf;
}

/** Only channel of a single-worker run */
static bool find_channel(char *out, size_t size)
{
    char cmd[512];
    FILE *fp;
    bool found = false;

    snprintf(cmd, sizeof(cmd), "ls -1 %s/*.jsonl 2>/dev/null | head -1", s_dir);
    fp = popen(cmd, "r");
    if (fp == NULL) {
        return false;
    }
    if (fgets(out, (int)size, fp) != NULL) {
        out[strcspn(out, "\n")] = '\0';
        found = (out[0] != '\0');
    }
    pclose(fp);
    return found;
}

/* ============================================================================
 * Fixtures
 * ============================================================================ */

static int setup(void **state)
{
    (void)state;

    snprintf(s_dir, sizeof(s_dir), AUDIT_TEST_DIR, (int)getpid());
    if (mkdir(s_dir, 0700) != 0 && errno != EEXIST) {
        fail_msg("cannot create %s", s_dir);
    }

    return 0;
}

static int teardown(void **state)
{
    char cmd[600];

    (void)state;

    audit_output_cleanup();
    snprintf(cmd, sizeof(cmd), "rm -rf %s", s_dir);
    if (system(cmd) != 0) {
        /* best effort */
    }

    return 0;
}

/* ============================================================================
 * Tests
 * ============================================================================ */

static void test_disabled_by_default(void **state)
{
    struct audit_config cfg;
    struct audit_flow_record rec;
    struct audit_stats stats;

    (void)state;

    memset(&cfg, 0, sizeof(cfg));
    cfg.dir = NULL;
    cfg.num_workers = 1;

    assert_int_equal(audit_output_init(&cfg), DPI_SUCCESS);
    assert_false(audit_output_enabled());

    make_record(&rec, 1, false, "TLS", false);
    assert_int_equal(audit_output_flow(0, &rec), -DPI_ENOTSUP);

    audit_output_get_stats(&stats);
    assert_int_equal(stats.flows_written, 0);

    audit_output_cleanup();
    audit_output_cleanup(); /* idempotent */
}

static void test_ipv4_record_layout(void **state)
{
    struct audit_config cfg;
    struct audit_flow_record rec;
    struct audit_stats stats;
    char path[512];
    char *content;
    size_t len = 0;

    (void)state;

    memset(&cfg, 0, sizeof(cfg));
    cfg.dir = s_dir;
    cfg.num_workers = 1;
    assert_int_equal(audit_output_init(&cfg), DPI_SUCCESS);
    assert_true(audit_output_enabled());

    make_record(&rec, 77, false, "TLS", true);
    assert_int_equal(audit_output_flow(0, &rec), DPI_SUCCESS);
    audit_output_flush();

    assert_true(find_channel(path, sizeof(path)));
    content = slurp(path, &len);
    assert_true(len > 0);

    assert_non_null(strstr(content, "\"event\":\"flow\""));
    assert_non_null(strstr(content, "\"flow_id\":77"));
    assert_non_null(strstr(content, "\"src\":\"10.0.0.1\""));
    assert_non_null(strstr(content, "\"dst\":\"10.0.0.2\""));
    assert_non_null(strstr(content, "\"src_port\":40000"));
    assert_non_null(strstr(content, "\"dst_port\":443"));
    assert_non_null(strstr(content, "\"vlan\":42"));
    assert_non_null(strstr(content, "\"app\":\"TLS\""));
    assert_non_null(strstr(content, "\"app_id\":91"));
    assert_non_null(strstr(content, "\"duration_s\":12"));
    assert_non_null(strstr(content, "\"bytes_c2s\":1500"));
    assert_non_null(strstr(content, "\"bytes_s2c\":9000"));
    assert_non_null(strstr(content, "\"pkts_c2s\":3"));
    assert_non_null(strstr(content, "\"pkts_s2c\":7"));
    assert_non_null(strstr(content, "\"file\":true"));

    audit_output_get_stats(&stats);
    assert_int_equal(stats.flows_written, 1);
    assert_int_equal(stats.write_errors, 0);

    free(content);
}

static void test_ipv6_record_layout(void **state)
{
    struct audit_config cfg;
    struct audit_flow_record rec;
    char path[512];
    char *content;
    size_t len = 0;

    (void)state;

    memset(&cfg, 0, sizeof(cfg));
    cfg.dir = s_dir;
    cfg.num_workers = 1;
    assert_int_equal(audit_output_init(&cfg), DPI_SUCCESS);

    make_record(&rec, 78, true, "HTTP", false);
    assert_int_equal(audit_output_flow(0, &rec), DPI_SUCCESS);
    audit_output_flush();

    assert_true(find_channel(path, sizeof(path)));
    content = slurp(path, &len);
    assert_non_null(strstr(content, "\"src\":\"2001:db8::1\""));
    assert_non_null(strstr(content, "\"dst\":\"2001:db8::2\""));
    assert_non_null(strstr(content, "\"file\":false"));
    free(content);
}

static void test_null_protocol_name(void **state)
{
    struct audit_config cfg;
    struct audit_flow_record rec;
    char path[512];
    char *content;
    size_t len = 0;

    (void)state;

    memset(&cfg, 0, sizeof(cfg));
    cfg.dir = s_dir;
    cfg.num_workers = 1;
    assert_int_equal(audit_output_init(&cfg), DPI_SUCCESS);

    /* Undetected protocol: the name is NULL, the record still renders */
    make_record(&rec, 79, false, NULL, false);
    assert_int_equal(audit_output_flow(0, &rec), DPI_SUCCESS);
    audit_output_flush();

    assert_true(find_channel(path, sizeof(path)));
    content = slurp(path, &len);
    assert_non_null(strstr(content, "\"app\":\"\""));
    free(content);
}

static void test_rotation_creates_sequence(void **state)
{
    struct audit_config cfg;
    struct audit_flow_record rec;
    char cmd[512];
    int i;

    (void)state;

    memset(&cfg, 0, sizeof(cfg));
    cfg.dir = s_dir;
    cfg.num_workers = 1;
    cfg.rotate_mb = 1;   /* rotation is MB-granular: push past 1 MB */
    assert_int_equal(audit_output_init(&cfg), DPI_SUCCESS);

    for (i = 0; i < 6000; i++) {
        make_record(&rec, (uint64_t)i, false, "TLS", false);
        assert_int_equal(audit_output_flow(0, &rec), DPI_SUCCESS);
    }
    audit_output_flush();

    /* A rotated file with the zero-padded sequence suffix must exist */
    snprintf(cmd, sizeof(cmd), "ls %s/*.r0001.jsonl 2>/dev/null", s_dir);
    {
        FILE *fp = popen(cmd, "r");
        char out[512] = "";

        assert_non_null(fp);
        if (fgets(out, sizeof(out), fp) == NULL) {
            out[0] = '\0';
        }
        pclose(fp);
        assert_true(out[0] != '\0');
    }
}

static void test_worker_index_bounds(void **state)
{
    struct audit_config cfg;
    struct audit_flow_record rec;

    (void)state;

    memset(&cfg, 0, sizeof(cfg));
    cfg.dir = s_dir;
    cfg.num_workers = 2;
    assert_int_equal(audit_output_init(&cfg), DPI_SUCCESS);

    make_record(&rec, 80, false, "DNS", false);
    assert_int_equal(audit_output_flow(0, &rec), DPI_SUCCESS);
    assert_int_equal(audit_output_flow(1, &rec), DPI_SUCCESS);
    /* Out-of-range worker: refused, never a wild write */
    assert_int_equal(audit_output_flow(2, &rec), -DPI_ENOTSUP);
    assert_int_equal(audit_output_flow(0, NULL), -DPI_EINVAL);
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_disabled_by_default, setup, teardown),
        cmocka_unit_test_setup_teardown(test_ipv4_record_layout, setup, teardown),
        cmocka_unit_test_setup_teardown(test_ipv6_record_layout, setup, teardown),
        cmocka_unit_test_setup_teardown(test_null_protocol_name, setup, teardown),
        cmocka_unit_test_setup_teardown(test_rotation_creates_sequence, setup, teardown),
        cmocka_unit_test_setup_teardown(test_worker_index_bounds, setup, teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
