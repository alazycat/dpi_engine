/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_http_file_handler.c - Unit tests for HTTP File Handler
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <stdlib.h>

#include <cmocka.h>

#include "filexfer/http_file_handler.h"
#include "filexfer/file_protocol_handler.h"
#include "parser/http_parser.h"
#include "dpi/dpi_engine.h"
#include "dpi_errno.h"
#include "common/utils.h"

/* ============================================================================
 * Test Data
 * ============================================================================ */

/* HTTP response with PDF download */
static const char http_pdf_response[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: application/pdf\r\n"
    "Content-Length: 1024\r\n"
    "Content-Disposition: attachment; filename=\"test.pdf\"\r\n"
    "\r\n"
    "%PDF-1.4\n";

/* HTTP response with chunked encoding */
static const char http_chunked_start[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: application/octet-stream\r\n"
    "Transfer-Encoding: chunked\r\n"
    "\r\n"
    "10\r\n"  /* 16 bytes */
    "This is 16 bytes\r\n"
    "0\r\n\r\n";  /* End chunk */

/* ============================================================================
 * Chunk Size Parsing Tests
 * ============================================================================ */

static void test_parse_chunk_size_valid(void **state)
{
    const char data[] = "100\r\n";
    uint32_t chunk_size, line_len;
    int ret;

    ret = http_parse_chunk_size((const uint8_t *)data, strlen(data),
                                &chunk_size, &line_len);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(chunk_size, 256);  /* 0x100 = 256 */
    assert_int_equal(line_len, 5);  /* "100\r\n" = 5 bytes */
}

static void test_parse_chunk_size_zero(void **state)
{
    const char data[] = "0\r\n";
    uint32_t chunk_size, line_len;
    int ret;

    ret = http_parse_chunk_size((const uint8_t *)data, strlen(data),
                                &chunk_size, &line_len);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(chunk_size, 0);  /* Last chunk */
    assert_int_equal(line_len, 3);
}

static void test_parse_chunk_size_with_extension(void **state)
{
    const char data[] = "100;name=value\r\n";
    uint32_t chunk_size, line_len;
    int ret;

    ret = http_parse_chunk_size((const uint8_t *)data, strlen(data),
                                &chunk_size, &line_len);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(chunk_size, 256);  /* Extension stripped */
}

static void test_parse_chunk_size_incomplete(void **state)
{
    const char data[] = "10";  /* No \r\n */
    uint32_t chunk_size, line_len;
    int ret;

    ret = http_parse_chunk_size((const uint8_t *)data, strlen(data),
                                &chunk_size, &line_len);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_parse_chunk_size_empty(void **state)
{
    uint32_t chunk_size, line_len;
    int ret;

    ret = http_parse_chunk_size(NULL, 0, &chunk_size, &line_len);

    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * Handler Interface Tests
 * ============================================================================ */

static void test_handler_get(void **state)
{
    const file_protocol_handler_t *handler;

    handler = http_file_handler_get();

    assert_non_null(handler);
    assert_int_equal(handler->protocol_id, NDPI_PROTOCOL_HTTP);
    assert_non_null(handler->is_file_response_start);
    assert_non_null(handler->parse_file_response);
    assert_non_null(handler->create_state);
    assert_non_null(handler->destroy_state);
    assert_non_null(handler->reset_state);
    assert_non_null(handler->process_data);
    assert_string_equal(handler->name, "http_file_handler");
}

static void test_is_file_response_start(void **state)
{
    const file_protocol_handler_t *handler = http_file_handler_get();

    assert_true(handler->is_file_response_start(NULL,
(const uint8_t *)http_pdf_response, strlen(http_pdf_response)));

    /* Not HTTP */
    assert_false(handler->is_file_response_start(NULL,
(const uint8_t *)"GET /path\r\n", 11));

    assert_false(handler->is_file_response_start(NULL,
(const uint8_t *)"SMTP", 4));
}

static void test_parse_file_response(void **state)
{
    const file_protocol_handler_t *handler = http_file_handler_get();
    file_transfer_response_info_t info;
    int ret;

    ret = handler->parse_file_response(NULL,
(const uint8_t *)http_pdf_response, strlen(http_pdf_response),
        &info);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_string_equal(info.filename, "test.pdf");
    assert_string_equal(info.content_type, "application/pdf");
    assert_int_equal(info.expected_size, 1024);
    assert_true(info.has_expected_size);
    assert_false(info.is_chunked);
    assert_int_equal(info.direction, FILE_DIR_DOWNLOAD);
}

static void test_parse_chunked_response(void **state)
{
    const file_protocol_handler_t *handler = http_file_handler_get();
    file_transfer_response_info_t info;
    int ret;

    ret = handler->parse_file_response(NULL,
(const uint8_t *)http_chunked_start, strlen(http_chunked_start),
        &info);

    assert_int_equal(ret, DPI_SUCCESS);
    assert_true(info.is_chunked);
}

/* ============================================================================
 * Multipart Upload Tests
 * ============================================================================ */

/* POST multipart with a text field followed by a file part */
static const char http_upload_request[] =
    "POST /upload HTTP/1.1\r\n"
    "Host: up.example.com\r\n"
    "Content-Type: multipart/form-data; boundary=XBNDY\r\n"
    "Content-Length: 999\r\n"
    "\r\n"
    "--XBNDY\r\n"
    "Content-Disposition: form-data; name=\"note\"\r\n"
    "\r\n"
    "text field\r\n"
    "--XBNDY\r\n"
    "Content-Disposition: form-data; name=\"f\"; "
    "filename=\"doc.zip\"\r\n"
    "Content-Type: application/zip\r\n"
    "\r\n"
    "PK\x03\x04zipdata-payload"
    "\r\n--XBNDY--\r\n";

/* Collected output of the upload pipeline */
#define UPBUF_CAP 4096
static uint8_t upbuf[UPBUF_CAP];
static uint32_t upbuf_len;

static int upload_collect_cb(const uint8_t *data, uint32_t len, void *user)
{
    (void)user;
    assert_true(upbuf_len + len <= UPBUF_CAP);
    memcpy(upbuf + upbuf_len, data, len);
    upbuf_len += len;
    return DPI_SUCCESS;
}

static void test_upload_start_detection(void **state)
{
    const file_protocol_handler_t *handler = http_file_handler_get();

    (void)state;

    assert_true(handler->is_file_response_start(NULL,
(const uint8_t *)"POST /u HTTP/1.1\r\n", 19));
    assert_false(handler->is_file_response_start(NULL,
(const uint8_t *)"GET /u HTTP/1.1\r\n", 17));
    assert_false(handler->is_file_response_start(NULL,
(const uint8_t *)"POSTED/x", 8));  /* no space after POST */
}

static void test_upload_parse(void **state)
{
    const file_protocol_handler_t *handler = http_file_handler_get();
    file_transfer_response_info_t info;
    int ret;

    (void)state;

    ret = handler->parse_file_response(NULL, (const uint8_t *)http_upload_request,
                                       (uint32_t)sizeof(http_upload_request) - 1,
                                       &info);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(info.direction, FILE_DIR_UPLOAD);
    assert_string_equal(info.filename, "doc.zip");
    assert_string_equal(info.content_type, "application/zip");
    assert_string_equal(info.boundary, "XBNDY");
    assert_false(info.is_chunked);
    assert_false(info.has_expected_size);
    assert_int_equal(info.expected_size, 0);

    /* body_offset must point at the file part body ("PK\x03\x04...") */
    assert_int_equal(memcmp(http_upload_request + info.body_offset,
                            "PK\x03\x04", 4), 0);
}

static void test_upload_parse_not_multipart(void **state)
{
    const file_protocol_handler_t *handler = http_file_handler_get();
    file_transfer_response_info_t info;
    const char *raw = "POST /api HTTP/1.1\r\n"
                      "Content-Type: application/json\r\n"
                      "Content-Length: 2\r\n\r\n{}";

    (void)state;

    assert_int_equal(handler->parse_file_response(NULL, (const uint8_t *)raw,
                                                  (uint32_t)strlen(raw),
                                                  &info),
                     -DPI_ENOENT);
}

static void test_upload_process_single_packet(void **state)
{
    const file_protocol_handler_t *handler = http_file_handler_get();
    file_transfer_response_info_t info;
    void *s;
    file_process_result_t pret;
    const uint8_t *body;

    (void)state;
    upbuf_len = 0;

    assert_int_equal(handler->parse_file_response(NULL,
(const uint8_t *)http_upload_request,
                         (uint32_t)sizeof(http_upload_request) - 1, &info),
                     DPI_SUCCESS);
    s = handler->create_state();
    assert_non_null(s);
    assert_int_equal(handler->set_mode(s, &info), DPI_SUCCESS);

    body = (const uint8_t *)http_upload_request + info.body_offset;
    pret = handler->process_data(s, body,
                                 (uint32_t)(sizeof(http_upload_request) - 1 -
                                            info.body_offset),
                                 upload_collect_cb, NULL);
    assert_int_equal(pret, FILE_PROCESS_COMPLETE);
    assert_int_equal(upbuf_len, strlen("PK\x03\x04zipdata-payload"));
    assert_int_equal(memcmp(upbuf, "PK\x03\x04zipdata-payload", upbuf_len), 0);

    handler->destroy_state(s);
}

static void test_upload_process_split_delimiter(void **state)
{
    const file_protocol_handler_t *handler = http_file_handler_get();
    file_transfer_response_info_t info;
    void *s;
    file_process_result_t pret;
    /* File part body "ABCDEFGHIJ" + delimiter "\r\n--XBNDY" split after
     * "\r\n--", then the final delimiter marker */
    const char pkt1[] = "ABCDEFGHIJ\r\n--";
    const char pkt2[] = "XBNDY--\r\n";

    (void)state;
    upbuf_len = 0;

    assert_int_equal(handler->parse_file_response(NULL,
(const uint8_t *)http_upload_request,
                         (uint32_t)sizeof(http_upload_request) - 1, &info),
                     DPI_SUCCESS);
    s = handler->create_state();
    assert_non_null(s);
    assert_int_equal(handler->set_mode(s, &info), DPI_SUCCESS);

    pret = handler->process_data(s, (const uint8_t *)pkt1,
                                 (uint32_t)strlen(pkt1),
                                 upload_collect_cb, NULL);
    assert_int_equal(pret, FILE_PROCESS_OK);
    assert_int_equal(upbuf_len, strlen("ABCDEF"));  /* tail held back */

    pret = handler->process_data(s, (const uint8_t *)pkt2,
                                 (uint32_t)strlen(pkt2),
                                 upload_collect_cb, NULL);
    assert_int_equal(pret, FILE_PROCESS_COMPLETE);
    assert_int_equal(upbuf_len, strlen("ABCDEFGHIJ"));
    assert_int_equal(memcmp(upbuf, "ABCDEFGHIJ", upbuf_len), 0);

    handler->destroy_state(s);
}

static void test_upload_process_multi_packet(void **state)
{
    const file_protocol_handler_t *handler = http_file_handler_get();
    file_transfer_response_info_t info;
    void *s;
    file_process_result_t pret;
    /* Three packets; delimiter only completes in the last one */
    const char p1[] = "0123456789ABCDEFGHIJ";       /* 20B, no delim part */
    const char p2[] = "0123456789\r\n--X";           /* data + partial delim */
    const char p3[] = "BNDY--\r\n";                  /* completes delimiter */

    (void)state;
    upbuf_len = 0;

    assert_int_equal(handler->parse_file_response(NULL,
(const uint8_t *)http_upload_request,
                         (uint32_t)sizeof(http_upload_request) - 1, &info),
                     DPI_SUCCESS);
    s = handler->create_state();
    assert_non_null(s);
    assert_int_equal(handler->set_mode(s, &info), DPI_SUCCESS);

    pret = handler->process_data(s, (const uint8_t *)p1,
                                 (uint32_t)strlen(p1), upload_collect_cb, NULL);
    assert_int_equal(pret, FILE_PROCESS_OK);

    pret = handler->process_data(s, (const uint8_t *)p2,
                                 (uint32_t)strlen(p2), upload_collect_cb, NULL);
    assert_int_equal(pret, FILE_PROCESS_OK);

    pret = handler->process_data(s, (const uint8_t *)p3,
                                 (uint32_t)strlen(p3), upload_collect_cb, NULL);
    assert_int_equal(pret, FILE_PROCESS_COMPLETE);

    /* Every body byte forwarded exactly once, in order */
    assert_int_equal(upbuf_len, strlen("0123456789ABCDEFGHIJ"
                                       "0123456789"));
    {
        const char *expect = "0123456789ABCDEFGHIJ0123456789";
        assert_int_equal(memcmp(upbuf, expect, strlen(expect)), 0);
    }

    handler->destroy_state(s);
}

static void test_upload_process_two_files(void **state)
{
    const file_protocol_handler_t *handler = http_file_handler_get();
    file_transfer_response_info_t info, info2;
    void *s;
    file_process_result_t pret;
    const uint8_t *body;
    /* File part "a.zip" followed by file part "b.txt", then the
     * closing delimiter */
    const char req[] =
        "POST /upload HTTP/1.1\r\n"
        "Host: up.example.com\r\n"
        "Content-Type: multipart/form-data; boundary=XBNDY\r\n"
        "Content-Length: 999\r\n"
        "\r\n"
        "--XBNDY\r\n"
        "Content-Disposition: form-data; name=\"f1\"; "
        "filename=\"a.zip\"\r\n"
        "Content-Type: application/zip\r\n"
        "\r\n"
        "ZIPDATA1"
        "\r\n--XBNDY\r\n"
        "Content-Disposition: form-data; name=\"f2\"; "
        "filename=\"b.txt\"\r\n"
        "Content-Type: text/plain\r\n"
        "\r\n"
        "TEXTDATA2"
        "\r\n--XBNDY--\r\n";

    (void)state;
    upbuf_len = 0;

    assert_int_equal(handler->parse_file_response(NULL,
(const uint8_t *)req, (uint32_t)sizeof(req) - 1, &info), DPI_SUCCESS);
    s = handler->create_state();
    assert_non_null(s);
    assert_int_equal(handler->set_mode(s, &info), DPI_SUCCESS);

    body = (const uint8_t *)req + info.body_offset;
    pret = handler->process_data(s, body,
                                 (uint32_t)(sizeof(req) - 1 - info.body_offset),
                                 upload_collect_cb, NULL);
    /* First delimiter carries a filename: switch, not complete */
    assert_int_equal(pret, FILE_PROCESS_FILE_SWITCH);
    assert_int_equal(upbuf_len, strlen("ZIPDATA1"));
    assert_int_equal(memcmp(upbuf, "ZIPDATA1", upbuf_len), 0);

    assert_int_equal(handler->next_file_info(s, &info2), DPI_SUCCESS);
    assert_string_equal(info2.filename, "b.txt");
    assert_string_equal(info2.content_type, "text/plain");
    assert_int_equal(info2.direction, FILE_DIR_UPLOAD);
    /* One-shot: a second query has nothing left */
    assert_int_equal(handler->next_file_info(s, &info2), -DPI_ENOENT);

    /* NULL data flushes the backlog saved at the switch */
    pret = handler->process_data(s, NULL, 0, upload_collect_cb, NULL);
    assert_int_equal(pret, FILE_PROCESS_COMPLETE);
    assert_int_equal(upbuf_len, strlen("ZIPDATA1TEXTDATA2"));
    assert_int_equal(memcmp(upbuf, "ZIPDATA1TEXTDATA2", upbuf_len), 0);

    handler->destroy_state(s);
}

static void test_upload_process_field_between_files(void **state)
{
    const file_protocol_handler_t *handler = http_file_handler_get();
    file_transfer_response_info_t info, info2;
    void *s;
    file_process_result_t pret;
    const uint8_t *body;
    /* File part, then a plain form field (dropped), then a file part */
    const char req[] =
        "POST /upload HTTP/1.1\r\n"
        "Host: up.example.com\r\n"
        "Content-Type: multipart/form-data; boundary=XBNDY\r\n"
        "Content-Length: 999\r\n"
        "\r\n"
        "--XBNDY\r\n"
        "Content-Disposition: form-data; name=\"f1\"; "
        "filename=\"a.zip\"\r\n"
        "Content-Type: application/zip\r\n"
        "\r\n"
        "ZIPDATA1"
        "\r\n--XBNDY\r\n"
        "Content-Disposition: form-data; name=\"note\"\r\n"
        "\r\n"
        "IGNORED"
        "\r\n--XBNDY\r\n"
        "Content-Disposition: form-data; name=\"f2\"; "
        "filename=\"b.txt\"\r\n"
        "Content-Type: text/plain\r\n"
        "\r\n"
        "TEXTDATA2"
        "\r\n--XBNDY--\r\n";

    (void)state;
    upbuf_len = 0;

    assert_int_equal(handler->parse_file_response(NULL,
(const uint8_t *)req, (uint32_t)sizeof(req) - 1, &info), DPI_SUCCESS);
    s = handler->create_state();
    assert_non_null(s);
    assert_int_equal(handler->set_mode(s, &info), DPI_SUCCESS);

    body = (const uint8_t *)req + info.body_offset;
    pret = handler->process_data(s, body,
                                 (uint32_t)(sizeof(req) - 1 - info.body_offset),
                                 upload_collect_cb, NULL);
    assert_int_equal(pret, FILE_PROCESS_FILE_SWITCH);
    /* Field payload must not leak into the file stream */
    assert_int_equal(upbuf_len, strlen("ZIPDATA1"));
    assert_int_equal(memcmp(upbuf, "ZIPDATA1", upbuf_len), 0);

    assert_int_equal(handler->next_file_info(s, &info2), DPI_SUCCESS);
    assert_string_equal(info2.filename, "b.txt");

    pret = handler->process_data(s, NULL, 0, upload_collect_cb, NULL);
    assert_int_equal(pret, FILE_PROCESS_COMPLETE);
    assert_int_equal(upbuf_len, strlen("ZIPDATA1TEXTDATA2"));
    assert_int_equal(memcmp(upbuf, "ZIPDATA1TEXTDATA2", upbuf_len), 0);

    handler->destroy_state(s);
}

static void test_upload_switch_split_packets(void **state)
{
    const file_protocol_handler_t *handler = http_file_handler_get();
    file_transfer_response_info_t info, info2;
    void *s;
    file_process_result_t pret;
    /* Part 1 body + half a delimiter; the rest of the delimiter and
     * part 2's headers arrive in the next packet */
    const char pkt1[] = "ZIPDATA1\r\n--";
    const char pkt2[] =
        "XBNDY\r\n"
        "Content-Disposition: form-data; name=\"f2\"; "
        "filename=\"b.txt\"\r\n"
        "Content-Type: text/plain\r\n"
        "\r\n"
        "TEXTDATA2";
    const char pkt3[] = "\r\n--XBNDY--\r\n";

    (void)state;
    upbuf_len = 0;

    memset(&info, 0, sizeof(info));
    info.direction = FILE_DIR_UPLOAD;
    dpi_strlcpy(info.filename, "a.zip", sizeof(info.filename));
    dpi_strlcpy(info.content_type, "application/zip",
                sizeof(info.content_type));
    dpi_strlcpy(info.boundary, "XBNDY", sizeof(info.boundary));

    s = handler->create_state();
    assert_non_null(s);
    assert_int_equal(handler->set_mode(s, &info), DPI_SUCCESS);

    pret = handler->process_data(s, (const uint8_t *)pkt1,
                                 (uint32_t)strlen(pkt1),
                                 upload_collect_cb, NULL);
    assert_int_equal(pret, FILE_PROCESS_OK);
    assert_int_equal(upbuf_len, strlen("ZIPD"));  /* tail held back */

    /* Delimiter completes here; part 2 headers trigger the switch and
     * its body lands in the backlog */
    pret = handler->process_data(s, (const uint8_t *)pkt2,
                                 (uint32_t)strlen(pkt2),
                                 upload_collect_cb, NULL);
    assert_int_equal(pret, FILE_PROCESS_FILE_SWITCH);
    assert_int_equal(upbuf_len, strlen("ZIPDATA1"));
    assert_int_equal(memcmp(upbuf, "ZIPDATA1", upbuf_len), 0);

    assert_int_equal(handler->next_file_info(s, &info2), DPI_SUCCESS);
    assert_string_equal(info2.filename, "b.txt");

    pret = handler->process_data(s, NULL, 0, upload_collect_cb, NULL);
    assert_int_equal(pret, FILE_PROCESS_OK);  /* backlog flush, no delim */
    /* Trailing reserve bytes stay cached until the next packet */
    assert_int_equal(upbuf_len, strlen("ZIPDATA1T"));
    assert_int_equal(memcmp(upbuf, "ZIPDATA1T", upbuf_len), 0);

    pret = handler->process_data(s, (const uint8_t *)pkt3,
                                 (uint32_t)strlen(pkt3),
                                 upload_collect_cb, NULL);
    assert_int_equal(pret, FILE_PROCESS_COMPLETE);
    assert_int_equal(upbuf_len, strlen("ZIPDATA1TEXTDATA2"));
    assert_int_equal(memcmp(upbuf, "ZIPDATA1TEXTDATA2", upbuf_len), 0);

    handler->destroy_state(s);
}

/* ============================================================================
 * Test Group
 * ============================================================================ */

/* ============================================================================
 * State Lifecycle Tests
 * ============================================================================ */

static void test_create_destroy_state(void **state)
{
    const file_protocol_handler_t *handler = http_file_handler_get();
    void *state1, *state2;

    state1 = handler->create_state();
    assert_non_null(state1);

    state2 = handler->create_state();
    assert_non_null(state2);
    assert_ptr_not_equal(state1, state2);  /* Different instances */

    handler->destroy_state(state1);
    handler->destroy_state(state2);

    /* Should handle NULL */
    handler->destroy_state(NULL);
}

static void test_reset_state(void **state)
{
    const file_protocol_handler_t *handler = http_file_handler_get();
    void *s;

    s = handler->create_state();
    assert_non_null(s);

    handler->reset_state(s);

    handler->destroy_state(s);

    /* Should handle NULL */
    handler->reset_state(NULL);
}

/* ============================================================================
 * Process Data Tests
 * ============================================================================ */

/* Simple callback that counts bytes */
static int test_data_callback(const uint8_t *data, uint32_t len, void *user)
{
    uint32_t *total = (uint32_t *)user;
    *total += len;
    return DPI_SUCCESS;
}

static void test_process_data_non_chunked(void **state)
{
    const file_protocol_handler_t *handler = http_file_handler_get();
    void *s;
    uint32_t total = 0;
    file_process_result_t ret;
    /* Chunked data: size "5", data "Hello", final chunk "0" */
    const char chunked_data[] = "5\r\nHello\r\n0\r\n\r\n";
    file_transfer_response_info_t info;

    memset(&info, 0, sizeof(info));
    info.is_chunked = true;

    s = handler->create_state();
    assert_non_null(s);
    assert_int_equal(handler->set_mode(s, &info), DPI_SUCCESS);

    /* Process chunked data - this is what HTTP handler supports */
    ret = handler->process_data(s, (const uint8_t *)chunked_data, strlen(chunked_data),
                                test_data_callback, &total);

    /* Chunked mode should decode and complete */
    assert_int_equal(ret, FILE_PROCESS_COMPLETE);
    assert_int_equal(total, 5);  /* "Hello" = 5 bytes */

    handler->destroy_state(s);
}

static void test_process_data_chunked_complete(void **state)
{
    const file_protocol_handler_t *handler = http_file_handler_get();
    void *s;
    uint32_t total = 0;
    file_process_result_t ret;

    /* Parse response to get body offset */
    file_transfer_response_info_t info;
    handler->parse_file_response(NULL,
(const uint8_t *)http_chunked_start, strlen(http_chunked_start),
        &info);

    s = handler->create_state();
    assert_non_null(s);
    assert_int_equal(handler->set_mode(s, &info), DPI_SUCCESS);

    /* Process body data (starting after headers) */
    const uint8_t *body = (const uint8_t *)http_chunked_start + info.body_offset;
    uint32_t body_len = strlen(http_chunked_start) - info.body_offset;

    ret = handler->process_data(s, body, body_len,
                                test_data_callback, &total);

    /* Should process chunk and reach completion */
    assert_int_equal(ret, FILE_PROCESS_COMPLETE);
    assert_int_equal(total, 16);  /* "This is 16 bytes" */

    handler->destroy_state(s);
}

static void test_process_data_partial(void **state)
{
    const file_protocol_handler_t *handler = http_file_handler_get();
    void *s;
    uint32_t total = 0;
    file_process_result_t ret;
    file_transfer_response_info_t info;

    memset(&info, 0, sizeof(info));
    info.is_chunked = true;

    s = handler->create_state();
    assert_non_null(s);
    assert_int_equal(handler->set_mode(s, &info), DPI_SUCCESS);

    /* Send incomplete chunk size line */
    ret = handler->process_data(s, (const uint8_t *)"1", 1,
                                test_data_callback, &total);

    assert_int_equal(ret, FILE_PROCESS_NEED_MORE);
    assert_int_equal(total, 0);

    handler->destroy_state(s);
}

/* ============================================================================
 * Edge Cases
 * ============================================================================ */

static void test_parse_null_response(void **state)
{
    const file_protocol_handler_t *handler = http_file_handler_get();
    file_transfer_response_info_t info;
    int ret;

    ret = handler->parse_file_response(NULL, NULL, 0, &info);
    assert_int_equal(ret, -DPI_EINVAL);

    ret = handler->parse_file_response(NULL,
(const uint8_t *)http_pdf_response, strlen(http_pdf_response), NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_process_data_null(void **state)
{
    const file_protocol_handler_t *handler = http_file_handler_get();
    void *s;
    uint32_t total = 0;
    file_process_result_t ret;

    s = handler->create_state();

    ret = handler->process_data(NULL, (const uint8_t *)"data", 4,
                                test_data_callback, &total);
    assert_int_equal(ret, FILE_PROCESS_ERROR);

    ret = handler->process_data(s, (const uint8_t *)"data", 4,
                                NULL, &total);
    assert_int_equal(ret, FILE_PROCESS_ERROR);

    handler->destroy_state(s);
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* Chunk size parsing */
        cmocka_unit_test(test_parse_chunk_size_valid),
        cmocka_unit_test(test_parse_chunk_size_zero),
        cmocka_unit_test(test_parse_chunk_size_with_extension),
        cmocka_unit_test(test_parse_chunk_size_incomplete),
        cmocka_unit_test(test_parse_chunk_size_empty),

        /* Handler interface */
        cmocka_unit_test(test_handler_get),
        cmocka_unit_test(test_is_file_response_start),
        cmocka_unit_test(test_parse_file_response),
        cmocka_unit_test(test_parse_chunked_response),

        /* State lifecycle */
        cmocka_unit_test(test_create_destroy_state),
        cmocka_unit_test(test_reset_state),

        /* Process data */
        cmocka_unit_test(test_process_data_non_chunked),
        cmocka_unit_test(test_process_data_chunked_complete),
        cmocka_unit_test(test_process_data_partial),
        cmocka_unit_test(test_upload_start_detection),
        cmocka_unit_test(test_upload_parse),
        cmocka_unit_test(test_upload_parse_not_multipart),
        cmocka_unit_test(test_upload_process_single_packet),
        cmocka_unit_test(test_upload_process_split_delimiter),
        cmocka_unit_test(test_upload_process_multi_packet),
        cmocka_unit_test(test_upload_process_two_files),
        cmocka_unit_test(test_upload_process_field_between_files),
        cmocka_unit_test(test_upload_switch_split_packets),

        /* Edge cases */
        cmocka_unit_test(test_parse_null_response),
        cmocka_unit_test(test_process_data_null),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}