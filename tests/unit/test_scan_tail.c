/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_scan_tail.c - Unit tests for the JSONL tail state machine
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cmocka.h>

#include "scan/scan_tail.h"
#include "dpi_errno.h"

/* ============================================================================
 * Test Fixtures
 * ============================================================================ */

#define MAX_CAPTURED 64

static char g_dir[256];
static char g_state[512];

/* Captured lines from the callback */
static char g_lines[MAX_CAPTURED][256];
static size_t g_line_count;
static size_t g_cb_calls;     /* lines that reached the callback (all) */
static int g_cb_default;      /* return code for normal lines */
static int g_cb_override_ret; /* when non-zero, override return once */
static size_t g_cb_override_at;

static int group_setup(void **state)
{
    (void)state;

    snprintf(g_dir, sizeof(g_dir), "/tmp/dpi_scan_tail_test_%d", (int)getpid());
    snprintf(g_state, sizeof(g_state), "%s/state.json", g_dir);

    return 0;
}

static int dir_setup(void **state)
{
    (void)state;

    assert_return_code(mkdir(g_dir, 0755), 0);
    g_line_count = 0;
    g_cb_calls = 0;
    g_cb_default = SCAN_TAIL_CB_CONSUME;
    g_cb_override_ret = 0;
    g_cb_override_at = 0;

    return 0;
}

static int dir_teardown(void **state)
{
    char cmd[512];

    (void)state;

    snprintf(cmd, sizeof(cmd), "rm -rf %s", g_dir);
    if (system(cmd) != 0) {
        /* ignore */
    }

    return 0;
}

static void write_file(const char *path, const char *content)
{
    FILE *fp = fopen(path, "w");

    assert_non_null(fp);
    assert_int_not_equal(fputs(content, fp), EOF);
    fclose(fp);
}

static void append_file(const char *path, const char *content)
{
    FILE *fp = fopen(path, "a");

    assert_non_null(fp);
    assert_int_not_equal(fputs(content, fp), EOF);
    fclose(fp);
}

static void read_file(const char *path, char *buf, size_t size)
{
    FILE *fp;
    size_t n;

    fp = fopen(path, "r");
    assert_non_null(fp);
    n = fread(buf, 1, size - 1, fp);
    fclose(fp);
    buf[n] = '\0';
}

/* Names sort lexicographically like real timestamped files */
static const char *name_a = "file_restore_20261201_000001.jsonl";
static const char *name_b = "file_restore_20261201_000002.jsonl";
static const char *name_c = "file_restore_20261201_000003.jsonl";

static int capture_cb(void *user, const char *line, size_t len)
{
    size_t call = g_cb_calls++;

    (void)user;

    assert_true(len < sizeof(g_lines[0]));

    if (g_cb_override_ret != 0 && call == g_cb_override_at) {
        return g_cb_override_ret;
    }

    snprintf(g_lines[g_line_count], sizeof(g_lines[0]), "%s", line);
    g_line_count++;

    return g_cb_default;
}

/* ============================================================================
 * Tests
 * ============================================================================ */

static void test_create_invalid_args(void **state)
{
    (void)state;

    assert_null(scan_tail_create(NULL, NULL, capture_cb, NULL));
    assert_null(scan_tail_create("", NULL, capture_cb, NULL));
    assert_null(scan_tail_create(g_dir, NULL, NULL, NULL));
}

static void test_no_state_starts_latest(void **state)
{
    scan_tail_t *tail;
    struct scan_tail_stats stats;
    char path[512];

    (void)state;

    /* Older file, an irrelevant file, and the newest: tail must pick
     * the newest restore JSONL and ignore unrelated files */
    snprintf(path, sizeof(path), "%s/%s", g_dir, name_a);
    write_file(path, "{\"file_id\":1}\n{\"file_id\":2}\n");
    snprintf(path, sizeof(path), "%s/other.log", g_dir);
    write_file(path, "garbage\n");
    snprintf(path, sizeof(path), "%s/%s", g_dir, name_b);
    write_file(path, "{\"file_id\":3}\n{\"file_id\":4}\n");

    tail = scan_tail_create(g_dir, NULL, capture_cb, NULL);
    assert_non_null(tail);

    assert_int_equal(scan_tail_poll(tail), 2);
    assert_int_equal(g_line_count, 2);
    assert_string_equal(g_lines[0], "{\"file_id\":3}");
    assert_string_equal(g_lines[1], "{\"file_id\":4}");

    scan_tail_get_stats(tail, &stats);
    assert_int_equal(stats.lines_total, 2);
    assert_int_equal(stats.parse_errors, 0);
    assert_int_equal(stats.lag_bytes, 0);
    assert_int_equal(stats.files_switched, 0);

    scan_tail_destroy(tail);
}

static void test_partial_line_not_consumed(void **state)
{
    scan_tail_t *tail;
    char path[512];

    (void)state;

    snprintf(path, sizeof(path), "%s/%s", g_dir, name_a);
    write_file(path, "{\"file_id\":1}\n{\"file_id\":2}");

    tail = scan_tail_create(g_dir, NULL, capture_cb, NULL);
    assert_non_null(tail);

    /* Only the complete first line is consumed; the trailing partial
     * line stays for a later poll */
    assert_int_equal(scan_tail_poll(tail), 1);
    assert_int_equal(g_line_count, 1);
    assert_string_equal(g_lines[0], "{\"file_id\":1}");

    /* Writer completes the line; the next poll picks it up */
    append_file(path, "\n{\"file_id\":3}\n");
    assert_int_equal(scan_tail_poll(tail), 2);
    assert_int_equal(g_line_count, 3);
    assert_string_equal(g_lines[1], "{\"file_id\":2}");
    assert_string_equal(g_lines[2], "{\"file_id\":3}");

    scan_tail_destroy(tail);
}

static void test_checkpoint_resume(void **state)
{
    scan_tail_t *tail;
    char path[512];
    char content[512];

    (void)state;

    snprintf(path, sizeof(path), "%s/%s", g_dir, name_a);
    write_file(path, "{\"file_id\":1}\n{\"file_id\":2}\n");

    tail = scan_tail_create(g_dir, g_state, capture_cb, NULL);
    assert_non_null(tail);
    assert_int_equal(scan_tail_poll(tail), 2);
    scan_tail_destroy(tail);

    /* Checkpoint was persisted */
    read_file(g_state, content, sizeof(content));
    assert_non_null(strstr(content, "\"last_file\":"));
    assert_non_null(strstr(content, name_a));
    assert_non_null(strstr(content, "\"last_offset\":"));

    /* New events arrive; a fresh tail must consume only the delta */
    append_file(path, "{\"file_id\":3}\n");

    g_line_count = 0;
    tail = scan_tail_create(g_dir, g_state, capture_cb, NULL);
    assert_non_null(tail);
    assert_int_equal(scan_tail_poll(tail), 1);
    assert_int_equal(g_line_count, 1);
    assert_string_equal(g_lines[0], "{\"file_id\":3}");
    scan_tail_destroy(tail);
}

static void test_state_missing_file_falls_to_latest(void **state)
{
    scan_tail_t *tail;
    char path[512];

    (void)state;

    /* Checkpoint points at a file that no longer exists */
    write_file(g_state,
               "{\"last_file\":\"file_restore_20251101_000001.jsonl\","
               "\"last_offset\":100}\n");

    snprintf(path, sizeof(path), "%s/%s", g_dir, name_a);
    write_file(path, "{\"file_id\":1}\n");

    tail = scan_tail_create(g_dir, g_state, capture_cb, NULL);
    assert_non_null(tail);

    assert_int_equal(scan_tail_poll(tail), 1);
    assert_int_equal(g_line_count, 1);
    assert_string_equal(g_lines[0], "{\"file_id\":1}");

    scan_tail_destroy(tail);
}

static void test_state_malformed_falls_to_latest(void **state)
{
    scan_tail_t *tail;
    char path[512];

    (void)state;

    write_file(g_state, "not a checkpoint\n");
    snprintf(path, sizeof(path), "%s/%s", g_dir, name_a);
    write_file(path, "{\"file_id\":7}\n");

    tail = scan_tail_create(g_dir, g_state, capture_cb, NULL);
    assert_non_null(tail);

    assert_int_equal(scan_tail_poll(tail), 1);
    assert_string_equal(g_lines[0], "{\"file_id\":7}");

    scan_tail_destroy(tail);
}

static void test_rotation_switches_to_newer(void **state)
{
    scan_tail_t *tail;
    char path[512];
    struct scan_tail_stats stats;

    (void)state;

    snprintf(path, sizeof(path), "%s/%s", g_dir, name_a);
    write_file(path, "{\"file_id\":1}\n");

    tail = scan_tail_create(g_dir, NULL, capture_cb, NULL);
    assert_non_null(tail);
    assert_int_equal(scan_tail_poll(tail), 1);

    /* Writer restart: a newer timestamped JSONL appears */
    snprintf(path, sizeof(path), "%s/%s", g_dir, name_b);
    write_file(path, "{\"file_id\":2}\n{\"file_id\":3}\n");

    assert_int_equal(scan_tail_poll(tail), 2);
    assert_int_equal(g_line_count, 3);
    assert_string_equal(g_lines[1], "{\"file_id\":2}");
    assert_string_equal(g_lines[2], "{\"file_id\":3}");

    scan_tail_get_stats(tail, &stats);
    assert_int_equal(stats.files_switched, 1);

    scan_tail_destroy(tail);
}

static void test_rotation_waits_for_eof(void **state)
{
    scan_tail_t *tail;
    char path[512];
    struct scan_tail_stats stats;

    (void)state;

    snprintf(path, sizeof(path), "%s/%s", g_dir, name_a);
    write_file(path, "{\"file_id\":1}\n{\"file_id\":2}\n{\"file_id\":3}\n");

    tail = scan_tail_create(g_dir, NULL, capture_cb, NULL);
    assert_non_null(tail);
    assert_int_equal(scan_tail_poll(tail), 3);

    /* New data in the current file plus a newer JSONL; backpressure
     * stops the round before EOF: rotation must not happen even
     * though the newer file already exists */
    append_file(path, "{\"file_id\":4}\n{\"file_id\":5}\n");
    snprintf(path, sizeof(path), "%s/%s", g_dir, name_b);
    write_file(path, "{\"file_id\":9}\n");

    g_cb_override_ret = SCAN_TAIL_CB_BACKPRESSURE;
    g_cb_override_at = 4;
    assert_int_equal(scan_tail_poll(tail), 1);
    assert_int_equal(g_line_count, 4);
    assert_string_equal(g_lines[3], "{\"file_id\":4}");

    scan_tail_get_stats(tail, &stats);
    assert_int_equal(stats.files_switched, 0);

    /* Backpressure released: finish the current file to EOF, then
     * rotate and consume the newer file within the same round */
    g_cb_override_ret = 0;
    assert_int_equal(scan_tail_poll(tail), 2);
    assert_int_equal(g_line_count, 6);
    assert_string_equal(g_lines[4], "{\"file_id\":5}");
    assert_string_equal(g_lines[5], "{\"file_id\":9}");

    scan_tail_get_stats(tail, &stats);
    assert_int_equal(stats.files_switched, 1);

    scan_tail_destroy(tail);
}

static void test_backpressure_replays_line(void **state)
{
    scan_tail_t *tail;
    char path[512];

    (void)state;

    snprintf(path, sizeof(path), "%s/%s", g_dir, name_a);
    write_file(path, "{\"file_id\":1}\n{\"file_id\":2}\n{\"file_id\":3}\n");

    tail = scan_tail_create(g_dir, NULL, capture_cb, NULL);
    assert_non_null(tail);

    /* Second line hits backpressure: the round stops, the line is not
     * consumed and reappears on the next poll */
    g_cb_override_ret = SCAN_TAIL_CB_BACKPRESSURE;
    g_cb_override_at = 1;
    assert_int_equal(scan_tail_poll(tail), 1);
    assert_int_equal(g_line_count, 1);

    g_cb_override_ret = 0;
    assert_int_equal(scan_tail_poll(tail), 2);
    assert_int_equal(g_line_count, 3);
    assert_string_equal(g_lines[1], "{\"file_id\":2}");
    assert_string_equal(g_lines[2], "{\"file_id\":3}");

    scan_tail_destroy(tail);
}

static void test_skip_counts_parse_errors(void **state)
{
    scan_tail_t *tail;
    struct scan_tail_stats stats;
    char path[512];

    (void)state;

    snprintf(path, sizeof(path), "%s/%s", g_dir, name_a);
    write_file(path, "{\"a\":1}\nbroken\n{\"b\":2}\n");

    tail = scan_tail_create(g_dir, NULL, capture_cb, NULL);
    assert_non_null(tail);

    g_cb_default = SCAN_TAIL_CB_CONSUME;
    g_cb_override_ret = SCAN_TAIL_CB_SKIP;
    g_cb_override_at = 1;

    assert_int_equal(scan_tail_poll(tail), 2);
    assert_int_equal(g_line_count, 2);
    assert_string_equal(g_lines[0], "{\"a\":1}");
    assert_string_equal(g_lines[1], "{\"b\":2}");

    scan_tail_get_stats(tail, &stats);
    assert_int_equal(stats.parse_errors, 1);
    assert_int_equal(stats.lines_total, 2);

    scan_tail_destroy(tail);
}

static void test_truncate_realigns(void **state)
{
    scan_tail_t *tail;
    char path[512];

    (void)state;

    snprintf(path, sizeof(path), "%s/%s", g_dir, name_a);
    write_file(path, "{\"file_id\":1}\n{\"file_id\":2}\n");

    tail = scan_tail_create(g_dir, NULL, capture_cb, NULL);
    assert_non_null(tail);
    assert_int_equal(scan_tail_poll(tail), 2);

    /* External truncation: tail must realign to 0 and replay */
    write_file(path, "{\"file_id\":10}\n");
    g_line_count = 0;

    assert_int_equal(scan_tail_poll(tail), 1);
    assert_int_equal(g_line_count, 1);
    assert_string_equal(g_lines[0], "{\"file_id\":10}");

    scan_tail_destroy(tail);
}

static void test_idle_when_no_files(void **state)
{
    scan_tail_t *tail;

    (void)state;

    tail = scan_tail_create(g_dir, NULL, capture_cb, NULL);
    assert_non_null(tail);

    /* Empty directory: idle poll, zero lines, no error */
    assert_int_equal(scan_tail_poll(tail), 0);
    assert_int_equal(g_line_count, 0);

    scan_tail_destroy(tail);
}

static void test_state_tmp_cleanup(void **state)
{
    scan_tail_t *tail;
    char path[512];
    char tmp[600];
    char content[512];
    struct stat st;

    (void)state;

    snprintf(path, sizeof(path), "%s/%s", g_dir, name_a);
    write_file(path, "{\"file_id\":1}\n");

    tail = scan_tail_create(g_dir, g_state, capture_cb, NULL);
    assert_non_null(tail);
    assert_int_equal(scan_tail_poll(tail), 1);

    /* Explicit save succeeds and leaves no tmp file behind */
    assert_int_equal(scan_tail_save_state(tail), DPI_SUCCESS);
    snprintf(tmp, sizeof(tmp), "%s.tmp", g_state);
    assert_int_equal(stat(tmp, &st), -1);
    assert_int_equal(errno, ENOENT);

    read_file(g_state, content, sizeof(content));
    assert_non_null(strstr(content, "\"last_offset\":"));

    scan_tail_destroy(tail);
}

static void test_poll_null_returns_einval(void **state)
{
    (void)state;

    assert_int_equal(scan_tail_poll(NULL), -DPI_EINVAL);
}

static void test_get_stats_null_safe(void **state)
{
    struct scan_tail_stats stats;

    (void)state;

    /* Neither argument being NULL may crash */
    scan_tail_get_stats(NULL, &stats);
    scan_tail_get_stats(NULL, NULL);
}

static void test_save_state_noop_when_disabled(void **state)
{
    scan_tail_t *tail;
    char path[512];
    struct stat st;

    (void)state;

    /* No state file configured: explicit save is a no-op success and
     * writes nothing to disk */
    snprintf(path, sizeof(path), "%s/%s", g_dir, name_a);
    write_file(path, "{\"file_id\":1}\n");

    tail = scan_tail_create(g_dir, NULL, capture_cb, NULL);
    assert_non_null(tail);
    assert_int_equal(scan_tail_poll(tail), 1);
    assert_int_equal(scan_tail_save_state(tail), DPI_SUCCESS);
    assert_int_equal(stat(g_state, &st), -1);
    assert_int_equal(errno, ENOENT);

    scan_tail_destroy(tail);
}

static void test_invalid_state_name_falls_to_latest(void **state)
{
    scan_tail_t *tail;
    char path[512];

    (void)state;

    /* Well-formed checkpoint whose file name is not a restore JSONL:
     * the name is rejected and the tail falls back to the newest file */
    write_file(g_state,
               "{\"last_file\":\"some_other.log\",\"last_offset\":50}\n");

    snprintf(path, sizeof(path), "%s/%s", g_dir, name_a);
    write_file(path, "{\"file_id\":1}\n{\"file_id\":2}\n");

    tail = scan_tail_create(g_dir, g_state, capture_cb, NULL);
    assert_non_null(tail);
    assert_int_equal(scan_tail_poll(tail), 2);
    assert_string_equal(g_lines[0], "{\"file_id\":1}");

    scan_tail_destroy(tail);
}

static void test_checkpoint_midfile_resume(void **state)
{
    scan_tail_t *tail;
    char path[512];
    char state_buf[512];
    size_t first_len;

    (void)state;

    snprintf(path, sizeof(path), "%s/%s", g_dir, name_a);
    write_file(path, "{\"file_id\":1}\n{\"file_id\":2}\n{\"file_id\":3}\n");

    /* Hand-crafted checkpoint parked at the end of the first line */
    first_len = strlen("{\"file_id\":1}\n");
    snprintf(state_buf, sizeof(state_buf),
             "{\"last_file\":\"%s\",\"last_offset\":%zu}\n",
             name_a, first_len);
    write_file(g_state, state_buf);

    tail = scan_tail_create(g_dir, g_state, capture_cb, NULL);
    assert_non_null(tail);
    assert_int_equal(scan_tail_poll(tail), 2);
    assert_string_equal(g_lines[0], "{\"file_id\":2}");
    assert_string_equal(g_lines[1], "{\"file_id\":3}");

    scan_tail_destroy(tail);
}

static void test_checkpoint_offset_beyond_size_replays(void **state)
{
    scan_tail_t *tail;
    char path[512];
    char state_buf[512];

    (void)state;

    /* Offset past EOF is treated like an externally truncated file:
     * realign to 0 and replay the whole file */
    snprintf(path, sizeof(path), "%s/%s", g_dir, name_a);
    write_file(path, "{\"file_id\":1}\n{\"file_id\":2}\n");

    snprintf(state_buf, sizeof(state_buf),
             "{\"last_file\":\"%s\",\"last_offset\":999999}\n", name_a);
    write_file(g_state, state_buf);

    tail = scan_tail_create(g_dir, g_state, capture_cb, NULL);
    assert_non_null(tail);
    assert_int_equal(scan_tail_poll(tail), 2);
    assert_string_equal(g_lines[0], "{\"file_id\":1}");

    scan_tail_destroy(tail);
}

static void test_empty_lines_consumed(void **state)
{
    scan_tail_t *tail;
    char path[512];

    (void)state;

    /* Empty lines are complete lines: consumed (and usually skipped as
     * parse errors by the consumer callback, still advancing offset) */
    snprintf(path, sizeof(path), "%s/%s", g_dir, name_a);
    write_file(path, "\n\n{\"file_id\":1}\n");

    tail = scan_tail_create(g_dir, NULL, capture_cb, NULL);
    assert_non_null(tail);
    assert_int_equal(scan_tail_poll(tail), 3);
    assert_string_equal(g_lines[0], "");
    assert_string_equal(g_lines[2], "{\"file_id\":1}");

    scan_tail_destroy(tail);
}

static void test_lag_bytes_reports_partial_tail(void **state)
{
    scan_tail_t *tail;
    char path[512];
    struct scan_tail_stats stats;

    (void)state;

    /* One complete line plus a trailing partial line: the offset parks
     * at the complete line end and lag_bytes reports the remainder */
    snprintf(path, sizeof(path), "%s/%s", g_dir, name_a);
    write_file(path, "{\"file_id\":1}\n{\"file_id\":2}");

    tail = scan_tail_create(g_dir, NULL, capture_cb, NULL);
    assert_non_null(tail);
    assert_int_equal(scan_tail_poll(tail), 1);

    scan_tail_get_stats(tail, &stats);
    assert_int_equal(stats.lag_bytes, strlen("{\"file_id\":2}"));

    /* Writer completes the line: next poll consumes it, lag drops to 0 */
    append_file(path, "\n");
    assert_int_equal(scan_tail_poll(tail), 1);
    scan_tail_get_stats(tail, &stats);
    assert_int_equal(stats.lag_bytes, 0);
    assert_int_equal(stats.lines_total, 2);

    scan_tail_destroy(tail);
}

static void test_rotation_walks_intermediates(void **state)
{
    scan_tail_t *tail;
    char path[512];
    struct scan_tail_stats stats;

    (void)state;

    /* Checkpoint on file A; then B and C appear while A is being
     * consumed. Design §4.2: intermediate files are walked in order,
     * never skipped (no dropped events) */
    snprintf(path, sizeof(path), "%s/%s", g_dir, name_a);
    write_file(path, "{\"file_id\":1}\n");

    tail = scan_tail_create(g_dir, g_state, capture_cb, NULL);
    assert_non_null(tail);
    assert_int_equal(scan_tail_poll(tail), 1);

    snprintf(path, sizeof(path), "%s/%s", g_dir, name_b);
    write_file(path, "{\"file_id\":2}\n{\"file_id\":3}\n");
    snprintf(path, sizeof(path), "%s/%s", g_dir, name_c);
    write_file(path, "{\"file_id\":4}\n{\"file_id\":5}\n");

    g_line_count = 0;
    assert_int_equal(scan_tail_poll(tail), 4);
    assert_string_equal(g_lines[0], "{\"file_id\":2}");
    assert_string_equal(g_lines[3], "{\"file_id\":5}");

    scan_tail_get_stats(tail, &stats);
    assert_int_equal(stats.files_switched, 2);
    assert_int_equal(stats.lines_total, 5);

    scan_tail_destroy(tail);
}

static void test_old_file_appends_not_reread(void **state)
{
    scan_tail_t *tail;
    char path[512];
    struct scan_tail_stats stats;

    (void)state;

    snprintf(path, sizeof(path), "%s/%s", g_dir, name_a);
    write_file(path, "{\"file_id\":1}\n");

    tail = scan_tail_create(g_dir, NULL, capture_cb, NULL);
    assert_non_null(tail);
    assert_int_equal(scan_tail_poll(tail), 1);

    /* Writer restart: rotate to B, then late data lands in A. A is
     * closed for good: the append must never be re-read */
    snprintf(path, sizeof(path), "%s/%s", g_dir, name_b);
    write_file(path, "{\"file_id\":2}\n");
    assert_int_equal(scan_tail_poll(tail), 1);

    snprintf(path, sizeof(path), "%s/%s", g_dir, name_a);
    append_file(path, "{\"late\":true}\n");

    assert_int_equal(scan_tail_poll(tail), 0);
    assert_int_equal(g_line_count, 2);
    assert_string_equal(g_lines[1], "{\"file_id\":2}");

    scan_tail_get_stats(tail, &stats);
    assert_int_equal(stats.lines_total, 2);

    scan_tail_destroy(tail);
}

static void test_missing_dir_idles(void **state)
{
    scan_tail_t *tail;
    char missing[256];

    (void)state;

    /* Input directory does not exist at all: poll idles with 0 lines
     * instead of failing (restore side may not be up yet) */
    snprintf(missing, sizeof(missing), "/tmp/dpi_scan_tail_missing_%d",
             (int)getpid());
    tail = scan_tail_create(missing, NULL, capture_cb, NULL);
    assert_non_null(tail);
    assert_int_equal(scan_tail_poll(tail), 0);
    assert_int_equal(g_line_count, 0);

    scan_tail_destroy(tail);
}

/* ============================================================================
 * Test Group
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_create_invalid_args),
        cmocka_unit_test_setup_teardown(test_no_state_starts_latest, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_partial_line_not_consumed, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_checkpoint_resume, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_state_missing_file_falls_to_latest, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_state_malformed_falls_to_latest, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_rotation_switches_to_newer, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_rotation_waits_for_eof, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_backpressure_replays_line, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_skip_counts_parse_errors, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_truncate_realigns, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_idle_when_no_files, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_state_tmp_cleanup, dir_setup, dir_teardown),

        cmocka_unit_test(test_poll_null_returns_einval),
        cmocka_unit_test(test_get_stats_null_safe),
        cmocka_unit_test_setup_teardown(test_save_state_noop_when_disabled, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_invalid_state_name_falls_to_latest, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_checkpoint_midfile_resume, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_checkpoint_offset_beyond_size_replays, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_empty_lines_consumed, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_lag_bytes_reports_partial_tail, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_rotation_walks_intermediates, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_old_file_appends_not_reread, dir_setup, dir_teardown),
        cmocka_unit_test_setup_teardown(test_missing_dir_idles, dir_setup, dir_teardown),
    };

    return cmocka_run_group_tests(tests, group_setup, NULL);
}
