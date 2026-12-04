/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_file_detector.c - Unit tests for HTTP File Transfer Detection
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <stdlib.h>

#include <cmocka.h>

#include "filexfer/file_detector.h"
#include "filexfer/file_protocol_handler.h"
#include "filexfer/http_file_handler.h"
#include "filexfer/file_magic.h"
#include "dpi/dpi_flow.h"
#include "dpi/dpi_flow_shard.h"  /* For struct dpi_flow_entry */
#include "dpi_errno.h"

/* ============================================================================
 * Test HTTP Response Data
 * ============================================================================ */

/* HTTP response with PDF download */
static const char http_pdf_response[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: application/pdf\r\n"
    "Content-Length: 1024\r\n"
    "Content-Disposition: attachment; filename=\"test.pdf\"\r\n"
    "\r\n"
    "%PDF-1.4\n"  /* PDF magic in body */
    "1 0 obj\n"
    "<< /Type /Catalog >>\n"
    "endobj\n";

/* HTTP response with PNG image */
static const char http_png_response[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: image/png\r\n"
    "Content-Length: 256\r\n"
    "\r\n"
    "\x89PNG\r\n\x1a\n"  /* PNG magic */
    "IHDR\x00\x00\x00\x10";

/* HTTP response with chunked encoding */
static const char http_chunked_response[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: application/octet-stream\r\n"
    "Transfer-Encoding: chunked\r\n"
    "\r\n"
    "100\r\n"  /* Chunk size: 256 bytes (hex) */
    "This is chunked data content that will be sent in multiple chunks.\r\n"
    "More data follows...\r\n";

/* HTTP response with small file (below threshold) */
static const char http_small_response[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: application/octet-stream\r\n"
    "Content-Length: 512\r\n"
    "\r\n"
    "Small file content";

/* HTTP response without Content-Type */
static const char http_no_ct_response[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Length: 20480\r\n"
    "\r\n"
    "Large binary content";

/* HTTP response that's not a file (HTML) */
static const char http_html_response[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: text/html\r\n"
    "Content-Length: 1024\r\n"
    "\r\n"
    "<!DOCTYPE html>\n"
    "<html><head><title>Test</title></head></html>";

/* ============================================================================
 * Test State
 * ============================================================================ */

static file_detector_ctx_t *g_detector = NULL;

static int test_setup(void **state)
{
    file_detector_config_t config = {
        .max_concurrent = DPI_FILE_MAX_CONCURRENT,
        .chunk_size = 32 * 1024,
        .timeout = DPI_FILE_TRANSFER_TIMEOUT,
        .enabled = true,
    };
    int ret;

    /* NULL IPC: unit tests cannot send restore messages. The built-in
     * handlers (HTTP + both FTP halves) must be registered by init itself;
     * test_builtin_handlers_registered guards that. */
    ret = file_detector_init(&config, NULL, &g_detector);
    if (ret != DPI_SUCCESS) {
        return -1;
    }

    return 0;
}

static int test_teardown(void **state)
{
    if (g_detector != NULL) {
        file_detector_cleanup(g_detector);
        g_detector = NULL;
    }

    return 0;
}

/* ============================================================================
 * HTTP Parsing Tests
 * ============================================================================ */

static void test_detect_pdf_download(void **state)
{
    struct dpi_flow_entry flow = {0};
    int ret;

    flow.protocol_id = NDPI_PROTOCOL_HTTP;
    flow.flow_id = 12345;

    ret = file_detector_check(g_detector, 0, &flow,
                               (const uint8_t *)http_pdf_response,
                               strlen(http_pdf_response));

    /* Should detect file download */
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(file_detector_active_count(g_detector), 1);
}

static void test_detect_png_download(void **state)
{
    struct dpi_flow_entry flow = {0};
    int ret;

    flow.protocol_id = NDPI_PROTOCOL_HTTP;
    flow.flow_id = 12346;

    ret = file_detector_check(g_detector, 0, &flow,
                               (const uint8_t *)http_png_response,
                               strlen(http_png_response));

    assert_int_equal(ret, DPI_SUCCESS);
    /* PNG is an image type, should be detected */
    assert_int_equal(file_detector_active_count(g_detector), 1);
}

static void test_detect_chunked_transfer(void **state)
{
    struct dpi_flow_entry flow = {0};
    int ret;

    flow.protocol_id = NDPI_PROTOCOL_HTTP;
    flow.flow_id = 12347;

    ret = file_detector_check(g_detector, 0, &flow,
                               (const uint8_t *)http_chunked_response,
                               strlen(http_chunked_response));

    assert_int_equal(ret, DPI_SUCCESS);
}

/* ============================================================================
 * HTTP Upload Detection Tests
 * ============================================================================ */

/* multipart POST with an unterminated file part */
static const char http_upload_start[] =
    "POST /upload HTTP/1.1\r\n"
    "Host: up.example.com\r\n"
    "Content-Type: multipart/form-data; boundary=UPB\r\n"
    "Content-Length: 512\r\n"
    "\r\n"
    "--UPB\r\n"
    "Content-Disposition: form-data; name=\"file\"; "
    "filename=\"up.bin\"\r\n"
    "Content-Type: application/octet-stream\r\n"
    "\r\n"
    "partial-upload-data";

static void test_detect_upload_start(void **state)
{
    struct dpi_flow_entry flow = {0};
    int ret;

    flow.protocol_id = NDPI_PROTOCOL_HTTP;
    flow.flow_id = 12350;

    ret = file_detector_check(g_detector, 0, &flow,
                               (const uint8_t *)http_upload_start,
                               strlen(http_upload_start));

    /* multipart upload with a file part: transfer tracked */
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(file_detector_active_count(g_detector), 1);
}

static void test_detect_upload_complete(void **state)
{
    struct dpi_flow_entry flow = {0};
    static const char finish[] = "\r\n--UPB--\r\n";
    int ret;

    flow.protocol_id = NDPI_PROTOCOL_HTTP;
    flow.flow_id = 12351;

    ret = file_detector_check(g_detector, 0, &flow,
                               (const uint8_t *)http_upload_start,
                               strlen(http_upload_start));
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(file_detector_active_count(g_detector), 1);

    /* Terminating delimiter packet completes and frees the transfer */
    ret = file_detector_check(g_detector, 0, &flow,
                               (const uint8_t *)finish, strlen(finish));
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(file_detector_active_count(g_detector), 0);
}

static void test_detect_upload_multi_file(void **state)
{
    struct dpi_flow_entry flow = {0};
    /* Second part carries a filename: closes file one, opens file two;
     * its body is flushed into the new transfer */
    static const char second[] =
        "\r\n--UPB\r\n"
        "Content-Disposition: form-data; name=\"f2\"; "
        "filename=\"two.txt\"\r\n"
        "Content-Type: text/plain\r\n"
        "\r\n"
        "second-file-payload";
    static const char finish[] = "\r\n--UPB--\r\n";
    uint64_t started, completed, failed, bytes;
    int ret;

    flow.protocol_id = NDPI_PROTOCOL_HTTP;
    flow.flow_id = 12352;

    /* First file part: one tracked transfer */
    ret = file_detector_check(g_detector, 0, &flow,
                               (const uint8_t *)http_upload_start,
                               strlen(http_upload_start));
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(file_detector_active_count(g_detector), 1);

    /* Second part header: switch (transfer stays active, count grows) */
    ret = file_detector_check(g_detector, 0, &flow,
                               (const uint8_t *)second, strlen(second));
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(file_detector_active_count(g_detector), 1);

    /* Closing delimiter completes the second file */
    ret = file_detector_check(g_detector, 0, &flow,
                               (const uint8_t *)finish, strlen(finish));
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(file_detector_active_count(g_detector), 0);

    /* Both files went through start/end exactly once */
    file_detector_get_stats(g_detector, &started, &completed, &failed,
                            &bytes);
    assert_int_equal(started, 2);
    assert_int_equal(completed, 2);
    assert_int_equal(failed, 0);
}

static void test_no_file_html(void **state)
{
    struct dpi_flow_entry flow = {0};
    int ret;

    flow.protocol_id = NDPI_PROTOCOL_HTTP;
    flow.flow_id = 12348;

    ret = file_detector_check(g_detector, 0, &flow,
                               (const uint8_t *)http_html_response,
                               strlen(http_html_response));

    assert_int_equal(ret, DPI_SUCCESS);
    /* HTML should not be treated as file download */
    assert_int_equal(file_detector_active_count(g_detector), 0);
}

static void test_large_file_no_content_type(void **state)
{
    struct dpi_flow_entry flow = {0};
    int ret;

    flow.protocol_id = NDPI_PROTOCOL_HTTP;
    flow.flow_id = 12349;

    ret = file_detector_check(g_detector, 0, &flow,
                               (const uint8_t *)http_no_ct_response,
                               strlen(http_no_ct_response));

    assert_int_equal(ret, DPI_SUCCESS);
    /* Large file without Content-Type should be detected */
    assert_int_equal(file_detector_active_count(g_detector), 1);
}

static void test_small_file_no_detect(void **state)
{
    struct dpi_flow_entry flow = {0};
    int ret;

    flow.protocol_id = NDPI_PROTOCOL_HTTP;
    flow.flow_id = 12350;

    ret = file_detector_check(g_detector, 0, &flow,
                               (const uint8_t *)http_small_response,
                               strlen(http_small_response));

    assert_int_equal(ret, DPI_SUCCESS);
    /* Small file below threshold should not be detected */
    /* Note: threshold is configurable, this test assumes default */
}

static void test_flow_end_cleanup(void **state)
{
    struct dpi_flow_entry flow = {0};
    int ret;

    flow.protocol_id = NDPI_PROTOCOL_HTTP;
    flow.flow_id = 12351;

    /* Start a file transfer */
    ret = file_detector_check(g_detector, 0, &flow,
                               (const uint8_t *)http_pdf_response,
                               strlen(http_pdf_response));
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(file_detector_active_count(g_detector), 1);

    /* End the flow */
    ret = file_detector_flow_end(g_detector, 0, &flow);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(file_detector_active_count(g_detector), 0);
}

/* ============================================================================
 * Magic Detection Integration Tests
 * ============================================================================ */

static void test_magic_detection_pdf(void **state)
{
    const uint8_t pdf_body[] = "%PDF-1.4\n1 0 obj\n";
    const file_type_info_t *info;

    info = file_magic_identify(pdf_body, sizeof(pdf_body));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_PDF);
    assert_string_equal(info->extension, "pdf");
}

static void test_magic_detection_png(void **state)
{
    const uint8_t png_body[] = "\x89PNG\r\n\x1a\nIHDR\x00\x00\x00\x10";
    const file_type_info_t *info;

    info = file_magic_identify(png_body, sizeof(png_body));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_PNG);
    assert_string_equal(info->extension, "png");
}

static void test_magic_detection_from_http(void **state)
{
    /* Find body offset in HTTP response */
    const char *response = http_png_response;
    const char *body_start = strstr(response, "\r\n\r\n");
    assert_non_null(body_start);

    body_start += 4;  /* Skip header terminator */

    const file_type_info_t *info;
    info = file_magic_identify((const uint8_t *)body_start,
                                strlen(body_start));
    assert_non_null(info);
    assert_int_equal(info->type_id, FILE_TYPE_PNG);
}

/* ============================================================================
 * Statistics Tests
 * ============================================================================ */

static void test_get_stats(void **state)
{
    uint64_t started, completed, failed, bytes;

    file_detector_get_stats(g_detector, &started, &completed, &failed, &bytes);

    /* Initial stats should be zero */
    assert_int_equal(started, 0);
    assert_int_equal(completed, 0);
    assert_int_equal(failed, 0);
    assert_int_equal(bytes, 0);
}

static void test_stats_after_detection(void **state)
{
    struct dpi_flow_entry flow = {0};
    uint64_t started, completed, failed, bytes;

    flow.protocol_id = NDPI_PROTOCOL_HTTP;
    flow.flow_id = 12352;

    file_detector_check(g_detector, 0, &flow,
                         (const uint8_t *)http_pdf_response,
                         strlen(http_pdf_response));

    file_detector_get_stats(g_detector, &started, &completed, &failed, &bytes);

    /* Should have started a file */
    assert_true(started >= 1);
}

/* ============================================================================
 * Configuration Tests
 * ============================================================================ */

static void test_disabled_detector(void **state)
{
    file_detector_config_t config = {
        .enabled = false,  /* Disabled */
    };
    file_detector_ctx_t *detector = NULL;
    struct dpi_flow_entry flow = {0};
    int ret;

    ret = file_detector_init(&config, NULL, &detector);
    assert_int_equal(ret, DPI_SUCCESS);

    /* Register HTTP handler for this detector too */
    ret = file_detector_register_handler(http_file_handler_get());
    assert_true(ret == DPI_SUCCESS || ret == -DPI_EEXIST);

    flow.protocol_id = NDPI_PROTOCOL_HTTP;
    flow.flow_id = 12353;

    ret = file_detector_check(detector, 0, &flow,
                               (const uint8_t *)http_pdf_response,
                               strlen(http_pdf_response));

    /* Should return success but not detect anything */
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(file_detector_active_count(detector), 0);

    file_detector_cleanup(detector);
}

/* ============================================================================
 * Edge Cases
 * ============================================================================ */

static void test_null_inputs(void **state)
{
    struct dpi_flow_entry flow = {0};
    int ret;

    ret = file_detector_check(NULL, 0, &flow,
                               (const uint8_t *)http_pdf_response,
                               strlen(http_pdf_response));
    assert_int_equal(ret, -DPI_EINVAL);

    ret = file_detector_check(g_detector, 0, NULL,
                               (const uint8_t *)http_pdf_response,
                               strlen(http_pdf_response));
    assert_int_equal(ret, -DPI_EINVAL);

    ret = file_detector_check(g_detector, 0, &flow, NULL, 0);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_non_http_protocol(void **state)
{
    struct dpi_flow_entry flow = {0};
    int ret;

    flow.protocol_id = NDPI_PROTOCOL_DNS;  /* Not HTTP */
    flow.flow_id = 12354;

    ret = file_detector_check(g_detector, 0, &flow,
                               (const uint8_t *)http_pdf_response,
                               strlen(http_pdf_response));

    assert_int_equal(ret, DPI_SUCCESS);
    /* Should not detect file for non-HTTP protocol */
    assert_int_equal(file_detector_active_count(g_detector), 0);
}

/* Regression: file_detector_init() must register the built-in handlers.
 *
 * It did not, so file_detector_find_handler() always returned NULL,
 * file_detector_check() returned immediately and no transfer was ever
 * detected -- in the pipeline as well as in this test, which used to
 * register the handler itself and therefore hid the bug. */
static void test_builtin_handlers_registered(void **state)
{
    (void)state;

    assert_true(file_detector_has_handler(NDPI_PROTOCOL_HTTP));
    assert_true(file_detector_has_handler(NDPI_PROTOCOL_FTP_CONTROL));
    assert_true(file_detector_has_handler(NDPI_PROTOCOL_FTP_DATA));

    /* An unhandled protocol must not report a handler */
    assert_false(file_detector_has_handler(NDPI_PROTOCOL_DNS));
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_builtin_handlers_registered,
                                        test_setup, test_teardown),
        /* HTTP parsing tests */
        cmocka_unit_test_setup_teardown(test_detect_pdf_download,
                                          test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_detect_png_download,
                                          test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_detect_chunked_transfer,
                                          test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_no_file_html,
                                          test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_detect_upload_start,
                                          test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_detect_upload_complete,
                                          test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_detect_upload_multi_file,
                                          test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_large_file_no_content_type,
                                          test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_small_file_no_detect,
                                          test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_flow_end_cleanup,
                                          test_setup, test_teardown),

        /* Magic detection tests */
        cmocka_unit_test_setup_teardown(test_magic_detection_pdf,
                                          test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_magic_detection_png,
                                          test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_magic_detection_from_http,
                                          test_setup, test_teardown),

        /* Statistics tests */
        cmocka_unit_test_setup_teardown(test_get_stats,
                                          test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_stats_after_detection,
                                          test_setup, test_teardown),

        /* Configuration tests */
        cmocka_unit_test_setup_teardown(test_disabled_detector,
                                          test_setup, test_teardown),

        /* Edge cases */
        cmocka_unit_test_setup_teardown(test_null_inputs,
                                          test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_non_http_protocol,
                                          test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}