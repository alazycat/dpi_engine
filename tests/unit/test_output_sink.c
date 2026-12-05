/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_output_sink.c - Unit tests for the pluggable event sink
 *
 * Two things are worth pinning here: the file backend keeps the contract
 * the channels relied on (per-worker file, rotate before the record that
 * would overflow, "<base>.r<seq>.jsonl", line termination), and the syslog
 * backend really produces RFC 5424 datagrams/streams that a collector can
 * split. The syslog tests therefore stand up a real collector - a unix
 * datagram socket and a loopback TCP listener in a temp dir - instead of
 * asserting on formatting helpers.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cmocka.h>

#include "common/output_sink.h"
#include "dpi_errno.h"

/* ============================================================================
 * Helpers
 * ============================================================================ */

static char s_dir[256];

static int setup(void **state)
{
    (void)state;

    snprintf(s_dir, sizeof(s_dir), "/tmp/test_output_sink_%ld", (long)getpid());
    if (mkdir(s_dir, 0700) != 0 && errno != EEXIST) {
        fail_msg("cannot create %s", s_dir);
    }
    return 0;
}

static int teardown(void **state)
{
    char cmd[360];

    (void)state;

    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", s_dir);
    if (system(cmd) != 0) {
        /* best effort */
    }
    return 0;
}

/** Read a whole file into a NUL-terminated heap buffer */
static char *read_file(const char *path, size_t *out_len)
{
    FILE *fp = fopen(path, "rb");
    long size;
    char *buf;
    size_t got;

    assert_non_null(fp);
    assert_int_equal(fseek(fp, 0, SEEK_END), 0);
    size = ftell(fp);
    assert_true(size >= 0);
    assert_int_equal(fseek(fp, 0, SEEK_SET), 0);
    buf = calloc(1, (size_t)size + 1);
    assert_non_null(buf);
    got = fread(buf, 1, (size_t)size, fp);
    assert_int_equal(got, (size_t)size);
    fclose(fp);
    if (out_len != NULL) {
        *out_len = got;
    }
    return buf;
}

static struct output_sink_config base_file_config(const char *dir,
                                                  const char *prefix)
{
    struct output_sink_config cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.backend = OUTPUT_BACKEND_FILE;
    cfg.channel = "test";
    cfg.file_prefix = prefix;
    cfg.dir = dir;
    cfg.num_workers = 2;
    return cfg;
}

/* ============================================================================
 * Backend parsing
 * ============================================================================ */

static void test_backend_parse(void **state)
{
    (void)state;

    assert_int_equal(output_sink_backend_parse(NULL), OUTPUT_BACKEND_NONE);
    assert_int_equal(output_sink_backend_parse(""), OUTPUT_BACKEND_NONE);
    assert_int_equal(output_sink_backend_parse("file"), OUTPUT_BACKEND_FILE);
    assert_int_equal(output_sink_backend_parse("JSONL"), OUTPUT_BACKEND_FILE);
    assert_int_equal(output_sink_backend_parse("SysLog"),
                     OUTPUT_BACKEND_SYSLOG);
    assert_int_equal(output_sink_backend_parse("kafka"), OUTPUT_BACKEND_NONE);

    assert_string_equal(output_sink_backend_name(OUTPUT_BACKEND_FILE), "file");
    assert_string_equal(output_sink_backend_name(OUTPUT_BACKEND_SYSLOG),
                        "syslog");
    assert_string_equal(output_sink_backend_name(OUTPUT_BACKEND_NONE), "none");
}

static void test_create_rejects_invalid(void **state)
{
    struct output_sink_config cfg;

    (void)state;

    assert_null(output_sink_create(NULL));

    memset(&cfg, 0, sizeof(cfg));
    cfg.backend = OUTPUT_BACKEND_FILE;
    cfg.num_workers = 1;            /* no dir/prefix */
    assert_null(output_sink_create(&cfg));

    cfg.backend = OUTPUT_BACKEND_NONE;
    assert_null(output_sink_create(&cfg));

    /* NULL sink is inert, not fatal */
    assert_false(output_sink_enabled(NULL));
    assert_int_equal(output_sink_write(NULL, 0, "x", 1), -DPI_ENOTSUP);
    output_sink_flush(NULL);
    output_sink_destroy(NULL);
}

/* ============================================================================
 * File backend
 * ============================================================================ */

static void test_file_per_worker_and_terminators(void **state)
{
    struct output_sink_config cfg = base_file_config(s_dir, "ev");
    struct output_sink *sink;
    char path[OUTPUT_SINK_PATH_LEN];
    char *content;

    (void)state;

    sink = output_sink_create(&cfg);
    assert_non_null(sink);
    assert_true(output_sink_enabled(sink));

    /* Worker 0 gets a line without a newline, worker 1 one with it: both
     * must land as exactly one terminated line. */
    assert_int_equal(output_sink_write(sink, 0, "{\"a\":1}", 7), DPI_SUCCESS);
    assert_int_equal(output_sink_write(sink, 1, "{\"b\":2}\n", 8), DPI_SUCCESS);
    assert_int_equal(output_sink_write(sink, 2, "{\"c\":3}", 7), -DPI_EINVAL);
    assert_int_equal(output_sink_write(sink, 0, NULL, 1), -DPI_EINVAL);
    assert_int_equal(output_sink_write(sink, 0, "x", 0), DPI_SUCCESS);

    output_sink_flush(sink);
    assert_true(output_sink_worker_path(sink, 0, path, sizeof(path)));
    assert_non_null(strstr(path, "ev_w0_"));
    assert_non_null(strstr(path, ".jsonl"));

    content = read_file(path, NULL);
    assert_string_equal(content, "{\"a\":1}\n");
    free(content);

    assert_true(output_sink_worker_path(sink, 1, path, sizeof(path)));
    assert_non_null(strstr(path, "ev_w1_"));
    content = read_file(path, NULL);
    assert_string_equal(content, "{\"b\":2}\n");
    free(content);

    {
        struct output_sink_stats st;

        output_sink_get_stats(sink, &st);
        assert_int_equal(st.events, 2);
        assert_int_equal(st.bytes, 15);
        assert_int_equal(st.workers, 2);
        assert_int_equal(st.errors, 0);
    }
    output_sink_destroy(sink);
}

static void test_file_rotation(void **state)
{
    struct output_sink_config cfg = base_file_config(s_dir, "rot");
    struct output_sink *sink;
    char path[OUTPUT_SINK_PATH_LEN];
    char rotated[OUTPUT_SINK_PATH_LEN];
    char *first;
    char *second;
    char line[64];

    (void)state;

    cfg.rotate_bytes = 100;         /* rotate early so the test is short */
    sink = output_sink_create(&cfg);
    assert_non_null(sink);

    /* 40 bytes per event: the third one crosses the 100-byte threshold */
    memset(line, 'x', 39);
    line[39] = '\0';
    assert_int_equal(output_sink_write(sink, 0, line, 39), DPI_SUCCESS);
    assert_int_equal(output_sink_write(sink, 0, line, 39), DPI_SUCCESS);
    assert_int_equal(output_sink_write(sink, 0, line, 39), DPI_SUCCESS);

    assert_true(output_sink_worker_path(sink, 0, path, sizeof(path)));
    assert_non_null(strstr(path, ".r0001.jsonl"));   /* zero-padded */

    /* The first two events live in the rotated file, the third in the
     * current one - rotation happens *before* the overflowing record. */
    snprintf(rotated, sizeof(rotated), "%s", path);
    *strstr(rotated, ".r0001.jsonl") = '\0';
    strcat(rotated, ".jsonl");

    output_sink_flush(sink);
    first = read_file(rotated, NULL);
    assert_int_equal(strlen(first), 80);
    free(first);
    second = read_file(path, NULL);
    assert_int_equal(strlen(second), 40);
    free(second);

    output_sink_destroy(sink);
}

static void test_file_rotation_keeps_oversized_record_whole(void **state)
{
    struct output_sink_config cfg = base_file_config(s_dir, "big");
    struct output_sink *sink;
    char path[OUTPUT_SINK_PATH_LEN];
    char line[200];
    char *content;

    (void)state;

    cfg.rotate_bytes = 10;          /* every record is larger than this */
    sink = output_sink_create(&cfg);
    assert_non_null(sink);

    memset(line, 'y', 150);
    line[150] = '\0';
    assert_int_equal(output_sink_write(sink, 0, line, 150), DPI_SUCCESS);
    assert_int_equal(output_sink_write(sink, 0, line, 150), DPI_SUCCESS);

    /* Each record rotated into its own file instead of being split */
    output_sink_flush(sink);
    assert_true(output_sink_worker_path(sink, 0, path, sizeof(path)));
    assert_non_null(strstr(path, ".r0001.jsonl"));
    content = read_file(path, NULL);
    assert_int_equal(strlen(content), 151);
    free(content);

    output_sink_destroy(sink);
}

static void test_write_rejects_overlong_line(void **state)
{
    struct output_sink_config cfg = base_file_config(s_dir, "long");
    struct output_sink *sink;
    struct output_sink_stats st;
    char *big = calloc(1, OUTPUT_SINK_MAX_LINE + 2);

    (void)state;

    assert_non_null(big);
    memset(big, 'z', OUTPUT_SINK_MAX_LINE + 1);
    sink = output_sink_create(&cfg);
    assert_non_null(sink);

    assert_int_equal(output_sink_write(sink, 0, big, OUTPUT_SINK_MAX_LINE + 1),
                     -DPI_EOVERFLOW);
    output_sink_get_stats(sink, &st);
    assert_int_equal(st.dropped, 1);
    assert_int_equal(st.events, 0);

    free(big);
    output_sink_destroy(sink);
}

/* ============================================================================
 * Syslog backend: unix datagram collector
 * ============================================================================ */

struct collector {
    int fd;             /**< bound socket (unix dgram) or listener (tcp) */
    char path[256];
    int conn;           /**< accepted connection (tcp) */
};

static void collector_open_unix(struct collector *c)
{
    struct sockaddr_un addr;

    memset(c, 0, sizeof(*c));
    c->fd = -1;
    c->conn = -1;
    snprintf(c->path, sizeof(c->path), "%.120s/syslog.sock", s_dir);

    c->fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    assert_true(c->fd >= 0);
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%.100s", c->path);
    unlink(c->path);
    assert_int_equal(bind(c->fd, (struct sockaddr *)&addr, sizeof(addr)), 0);
}

/** Receive one datagram, NUL-terminated (asserts on failure) */
static void collector_recv(struct collector *c, char *buf, size_t size)
{
    ssize_t n = recv(c->fd, buf, size - 1, 0);

    assert_true(n > 0);
    buf[n] = '\0';
}

static void test_syslog_unix_format(void **state)
{
    struct collector c;
    struct output_sink_config cfg;
    struct output_sink *sink;
    struct output_sink_stats st;
    char target[300];
    char msg[2048];

    (void)state;

    collector_open_unix(&c);
    snprintf(target, sizeof(target), "unix:%s", c.path);

    memset(&cfg, 0, sizeof(cfg));
    cfg.backend = OUTPUT_BACKEND_SYSLOG;
    cfg.channel = "audit";
    cfg.syslog.target = target;
    cfg.syslog.tag = "dpi_test";
    cfg.syslog.facility = 17;       /* LOG_LOCAL1 */
    cfg.num_workers = 1;

    sink = output_sink_create(&cfg);
    assert_non_null(sink);

    assert_int_equal(output_sink_write(sink, 0, "{\"event\":\"flow\"}", 16),
                     DPI_SUCCESS);
    collector_recv(&c, msg, sizeof(msg));

    /* RFC 5424: PRI = facility*8 + severity(6) = 142 */
    assert_int_equal(strncmp(msg, "<142>1 ", 7), 0);
    assert_non_null(strstr(msg, " dpi_test-audit "));   /* APP-NAME */
    assert_non_null(strstr(msg, " audit - "));          /* MSGID + SD */
    assert_non_null(strstr(msg, "{\"event\":\"flow\"}"));
    /* No trailing newline inside the MSG field */
    assert_null(strchr(msg + strlen(msg) - 1, '\n'));

    /* Second event on the same sink */
    assert_int_equal(output_sink_write(sink, 0, "{\"n\":2}\n", 8),
                     DPI_SUCCESS);
    collector_recv(&c, msg, sizeof(msg));
    assert_non_null(strstr(msg, "{\"n\":2}"));

    output_sink_get_stats(sink, &st);
    assert_int_equal(st.events, 2);
    assert_int_equal(st.dropped, 0);
    assert_int_equal(st.errors, 0);

    output_sink_destroy(sink);
    close(c.fd);
}

static void test_syslog_unavailable_collector_counts_drops(void **state)
{
    struct output_sink_config cfg;
    struct output_sink *sink;
    struct output_sink_stats st;

    (void)state;

    memset(&cfg, 0, sizeof(cfg));
    cfg.backend = OUTPUT_BACKEND_SYSLOG;
    cfg.channel = "audit";
    cfg.syslog.target = "unix:/tmp/definitely-not-here.sock";
    cfg.num_workers = 1;

    /* Creating the sink must succeed: a collector that is not up yet is a
     * runtime condition, not a configuration error. */
    sink = output_sink_create(&cfg);
    assert_non_null(sink);

    assert_int_equal(output_sink_write(sink, 0, "{\"a\":1}", 7), DPI_SUCCESS);
    output_sink_get_stats(sink, &st);
    assert_int_equal(st.events, 0);
    assert_int_equal(st.dropped, 1);

    output_sink_destroy(sink);
}

/* ============================================================================
 * Syslog backend: TCP collector (octet-counted framing)
 * ============================================================================ */

static void test_syslog_tcp_framing(void **state)
{
    int listener;
    int port;
    struct sockaddr_in addr;
    socklen_t addr_len = sizeof(addr);
    struct output_sink_config cfg;
    struct output_sink *sink;
    char target[64];
    char frame[4096];
    ssize_t n;
    size_t off;
    unsigned frames = 0;

    (void)state;

    listener = socket(AF_INET, SOCK_STREAM, 0);
    assert_true(listener >= 0);
    {
        int one = 1;

        setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;                          /* any free port */
    assert_int_equal(bind(listener, (struct sockaddr *)&addr, sizeof(addr)), 0);
    assert_int_equal(getsockname(listener, (struct sockaddr *)&addr,
                                 &addr_len), 0);
    port = ntohs(addr.sin_port);
    assert_int_equal(listen(listener, 4), 0);

    snprintf(target, sizeof(target), "tcp:127.0.0.1:%d", port);
    memset(&cfg, 0, sizeof(cfg));
    cfg.backend = OUTPUT_BACKEND_SYSLOG;
    cfg.channel = "metadata";
    cfg.syslog.target = target;
    cfg.syslog.facility = 17;       /* LOG_LOCAL1 -> PRI 142 */
    cfg.num_workers = 1;

    sink = output_sink_create(&cfg);
    assert_non_null(sink);

    assert_int_equal(output_sink_write(sink, 0, "{\"e\":1}", 7), DPI_SUCCESS);
    assert_int_equal(output_sink_write(sink, 0, "{\"e\":2}", 7), DPI_SUCCESS);

    {
        int conn = accept(listener, NULL, NULL);

        assert_true(conn >= 0);
        {
            struct timeval tv = { 2, 0 };

            setsockopt(conn, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        }
        n = recv(conn, frame, sizeof(frame) - 1, 0);
        if (n <= 0) {
            fail_msg("recv failed: n=%ld errno=%d (%s)", (long)n, errno,
                     strerror(errno));
        }
        frame[n] = '\0';

        /* Octet-counted: "<len> <rfc5424 message>" per frame */
        for (off = 0; off < (size_t)n;) {
            char *end = NULL;
            long len = strtol(frame + off, &end, 10);

            assert_non_null(end);
            assert_int_equal(*end, ' ');
            assert_true(len > 0);
            end++;                              /* skip the space */
            assert_true((size_t)(end - frame) + (size_t)len <= (size_t)n);
            assert_int_equal(strncmp(end, "<142>1 ", 7), 0);
            frames++;
            off = (size_t)(end - frame) + (size_t)len;
        }
        close(conn);
    }

    assert_int_equal(frames, 2);
    output_sink_destroy(sink);
    close(listener);
}

/* ============================================================================
 * Test Group
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_backend_parse, setup, teardown),
        cmocka_unit_test_setup_teardown(test_create_rejects_invalid, setup, teardown),
        cmocka_unit_test_setup_teardown(test_file_per_worker_and_terminators, setup, teardown),
        cmocka_unit_test_setup_teardown(test_file_rotation, setup, teardown),
        cmocka_unit_test_setup_teardown(test_file_rotation_keeps_oversized_record_whole, setup, teardown),
        cmocka_unit_test_setup_teardown(test_write_rejects_overlong_line, setup, teardown),
        cmocka_unit_test_setup_teardown(test_syslog_unix_format, setup, teardown),
        cmocka_unit_test_setup_teardown(test_syslog_unavailable_collector_counts_drops, setup, teardown),
        cmocka_unit_test_setup_teardown(test_syslog_tcp_framing, setup, teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
