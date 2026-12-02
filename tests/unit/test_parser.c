/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_parser.c - Unit tests for the shared parser layer (http_parser)
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

#include <cmocka.h>

#include "parser/http_parser.h"
#include "dpi_errno.h"

/* ============================================================================
 * Helpers
 * ============================================================================ */

/* Parse a NUL-terminated literal (length derived via strlen) */
static int parse_str(const char *data, proto_http_response_t *resp)
{
    return parse_http_response((const uint8_t *)data, (uint32_t)strlen(data),
                               resp);
}

/* Offset of the body: everything after the first header terminator */
static size_t body_offset_of(const char *full)
{
    const char *body = strstr(full, "\r\n\r\n");

    if (body != NULL) {
        return (size_t)(body - full) + 4;
    }
    body = strstr(full, "\n\n");
    assert_non_null(body);
    return (size_t)(body - full) + 2;
}

/* ============================================================================
 * Argument / length validation
 * ============================================================================ */

static void test_null_args(void **state)
{
    proto_http_response_t resp;

    (void)state;

    assert_int_equal(parse_http_response(NULL, 100, &resp), -DPI_EINVAL);
    assert_int_equal(parse_http_response((const uint8_t *)"HTTP/1.1", 8, NULL),
                     -DPI_EINVAL);
}

static void test_too_short(void **state)
{
    proto_http_response_t resp;

    (void)state;

    assert_int_equal(parse_str("HTTP/1.", &resp), -DPI_EINVAL);
    assert_int_equal(parse_str("HTTP/1.1 200", &resp), -DPI_EINVAL);
}

static void test_no_header_terminator(void **state)
{
    proto_http_response_t resp;

    (void)state;

    /* Headers present but no blank line separating the body */
    assert_int_equal(parse_str("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n",
                               &resp),
                     -DPI_EINVAL);
}

/* ============================================================================
 * Status line parsing
 * ============================================================================ */

static void test_status_codes(void **state)
{
    proto_http_response_t resp;

    (void)state;

    assert_int_equal(parse_str("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc",
                               &resp),
                     DPI_SUCCESS);
    assert_int_equal(resp.status_code, 200);

    assert_int_equal(parse_str("HTTP/1.1 404 Not Found\r\n"
                               "Content-Length: 3\r\n\r\nabc", &resp),
                     DPI_SUCCESS);
    assert_int_equal(resp.status_code, 404);

    assert_int_equal(parse_str("HTTP/1.0 500 Internal Server Error\r\n"
                               "Content-Length: 3\r\n\r\nabc", &resp),
                     DPI_SUCCESS);
    assert_int_equal(resp.status_code, 500);
}

static void test_non_http_first_line(void **state)
{
    proto_http_response_t resp;

    (void)state;

    /* Not an HTTP response: parsed tolerantly, status stays 0 */
    assert_int_equal(parse_str("GET /x HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc",
                               &resp),
                     DPI_SUCCESS);
    assert_int_equal(resp.status_code, 0);
}

/* ============================================================================
 * Header field parsing
 * ============================================================================ */

static void test_basic_fields(void **state)
{
    const char *raw = "HTTP/1.1 200 OK\r\n"
                      "Server: test\r\n"
                      "Content-Type: application/pdf\r\n"
                      "Content-Length: 1024\r\n"
                      "\r\n"
                      "BODY";
    proto_http_response_t resp;

    (void)state;

    assert_int_equal(parse_str(raw, &resp), DPI_SUCCESS);
    assert_int_equal(resp.status_code, 200);
    assert_string_equal(resp.content_type, "application/pdf");
    assert_true(resp.has_content_length);
    assert_int_equal(resp.content_length, 1024);
    assert_false(resp.chunked);
    assert_false(resp.has_content_disposition);
    assert_int_equal(resp.filename[0], '\0');
    assert_int_equal(resp.body_offset, body_offset_of(raw));
}

static void test_content_type_params_stripped(void **state)
{
    proto_http_response_t resp;

    (void)state;

    assert_int_equal(parse_str("HTTP/1.1 200 OK\r\n"
                               "Content-Type: text/html; charset=utf-8\r\n"
                               "Content-Length: 3\r\n\r\nabc", &resp),
                     DPI_SUCCESS);
    assert_string_equal(resp.content_type, "text/html");
}

static void test_header_names_case_insensitive(void **state)
{
    proto_http_response_t resp;

    (void)state;

    assert_int_equal(parse_str("HTTP/1.1 200 OK\r\n"
                               "content-type: application/zip\r\n"
                               "content-length: 7\r\n\r\nabcdefg", &resp),
                     DPI_SUCCESS);
    assert_string_equal(resp.content_type, "application/zip");
    assert_true(resp.has_content_length);
    assert_int_equal(resp.content_length, 7);
}

static void test_missing_headers_flagged(void **state)
{
    proto_http_response_t resp;

    (void)state;

    assert_int_equal(parse_str("HTTP/1.1 200 OK\r\nServer: x\r\n\r\nbody",
                               &resp),
                     DPI_SUCCESS);
    assert_false(resp.has_content_length);
    assert_int_equal(resp.content_length, 0);
    assert_false(resp.has_content_disposition);
    assert_int_equal(resp.content_type[0], '\0');
    assert_false(resp.chunked);
}

/* ============================================================================
 * Content-Disposition filename
 * ============================================================================ */

static void test_filename_quoted(void **state)
{
    proto_http_response_t resp;

    (void)state;

    assert_int_equal(parse_str("HTTP/1.1 200 OK\r\n"
                               "Content-Disposition: attachment; "
                               "filename=\"my file.zip\"\r\n"
                               "Content-Length: 3\r\n\r\nabc", &resp),
                     DPI_SUCCESS);
    assert_true(resp.has_content_disposition);
    assert_string_equal(resp.filename, "my file.zip");
}

static void test_filename_unquoted(void **state)
{
    proto_http_response_t resp;

    (void)state;

    /* Unquoted value ends at ';' */
    assert_int_equal(parse_str("HTTP/1.1 200 OK\r\n"
                               "Content-Disposition: attachment; "
                               "filename=report.pdf; size=1\r\n"
                               "Content-Length: 3\r\n\r\nabc", &resp),
                     DPI_SUCCESS);
    assert_string_equal(resp.filename, "report.pdf");
}

static void test_filename_unquoted_line_end(void **state)
{
    proto_http_response_t resp;

    (void)state;

    /* Unquoted value with no trailing ';' or ' ' runs to line end */
    assert_int_equal(parse_str("HTTP/1.1 200 OK\r\n"
                               "Content-Disposition: attachment; "
                               "filename=report.pdf\r\n"
                               "Content-Length: 3\r\n\r\nabc", &resp),
                     DPI_SUCCESS);
    assert_string_equal(resp.filename, "report.pdf");
}

static void test_filename_without_filename_param(void **state)
{
    proto_http_response_t resp;

    (void)state;

    assert_int_equal(parse_str("HTTP/1.1 200 OK\r\n"
                               "Content-Disposition: inline\r\n"
                               "Content-Length: 3\r\n\r\nabc", &resp),
                     DPI_SUCCESS);
    assert_true(resp.has_content_disposition);
    assert_int_equal(resp.filename[0], '\0');
}

static void test_long_filename_truncated(void **state)
{
    char raw[1024];
    proto_http_response_t resp;
    size_t i;
    size_t fn_len;

    (void)state;

    /* Unquoted filename longer than the parser's internal line buffer:
     * the value must be truncated and stay NUL-terminated (the internal
     * line[512] clips first, so the result is shorter than the field) */
    strcpy(raw, "HTTP/1.1 200 OK\r\n"
                "Content-Disposition: attachment; filename=");
    for (i = 0; i < 600; i++) {
        strcat(raw, "x");
    }
    strcat(raw, "\r\nContent-Length: 1\r\n\r\nz");

    assert_int_equal(parse_str(raw, &resp), DPI_SUCCESS);
    fn_len = strlen(resp.filename);
    assert_true(fn_len > 0);
    assert_true(fn_len < 600);
    assert_true(fn_len < sizeof(resp.filename));
    assert_int_equal(resp.filename[fn_len], '\0');
    /* Prefix of the original value survives */
    assert_int_equal(resp.filename[0], 'x');
}

/* ============================================================================
 * Transfer-Encoding
 * ============================================================================ */

static void test_chunked(void **state)
{
    proto_http_response_t resp;

    (void)state;

    assert_int_equal(parse_str("HTTP/1.1 200 OK\r\n"
                               "Transfer-Encoding: chunked\r\n\r\n5\r\nhello", &resp),
                     DPI_SUCCESS);
    assert_true(resp.chunked);

    /* Non-chunked transfer encoding must not set the flag */
    assert_int_equal(parse_str("HTTP/1.1 200 OK\r\n"
                               "Transfer-Encoding: identity\r\n\r\nhello", &resp),
                     DPI_SUCCESS);
    assert_false(resp.chunked);
}

/* ============================================================================
 * Body offset / LF-only line endings
 * ============================================================================ */

static void test_body_offset_lf_only(void **state)
{
    const char *raw = "HTTP/1.1 200 OK\nContent-Length: 3\n\nabc";
    proto_http_response_t resp;

    (void)state;

    assert_int_equal(parse_str(raw, &resp), DPI_SUCCESS);
    assert_int_equal(resp.status_code, 200);
    assert_true(resp.has_content_length);
    assert_int_equal(resp.body_offset, body_offset_of(raw));
    /* Body starts exactly at body_offset */
    assert_int_equal(memcmp(raw + resp.body_offset, "abc", 3), 0);
}

static void test_body_offset_exact(void **state)
{
    const char *raw = "HTTP/1.1 200 OK\r\nContent-Type: a/b\r\n\r\nXYZ";
    proto_http_response_t resp;

    (void)state;

    assert_int_equal(parse_str(raw, &resp), DPI_SUCCESS);
    assert_int_equal(resp.body_offset, body_offset_of(raw));
    assert_int_equal(memcmp(raw + resp.body_offset, "XYZ", 3), 0);
}

/* ============================================================================
 * Test Group
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_null_args),
        cmocka_unit_test(test_too_short),
        cmocka_unit_test(test_no_header_terminator),
        cmocka_unit_test(test_status_codes),
        cmocka_unit_test(test_non_http_first_line),
        cmocka_unit_test(test_basic_fields),
        cmocka_unit_test(test_content_type_params_stripped),
        cmocka_unit_test(test_header_names_case_insensitive),
        cmocka_unit_test(test_missing_headers_flagged),
        cmocka_unit_test(test_filename_quoted),
        cmocka_unit_test(test_filename_unquoted),
        cmocka_unit_test(test_filename_unquoted_line_end),
        cmocka_unit_test(test_filename_without_filename_param),
        cmocka_unit_test(test_long_filename_truncated),
        cmocka_unit_test(test_chunked),
        cmocka_unit_test(test_body_offset_lf_only),
        cmocka_unit_test(test_body_offset_exact),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
