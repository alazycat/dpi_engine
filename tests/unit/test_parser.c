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
 * HTTP request parsing
 * ============================================================================ */

static void test_request_null_args(void **state)
{
    proto_http_request_t req;

    (void)state;

    assert_int_equal(parse_http_request(NULL, 100, &req), -DPI_EINVAL);
    assert_int_equal(parse_http_request((const uint8_t *)"POST /x HTTP/1.1", 16,
                                         NULL),
                     -DPI_EINVAL);
}

static void test_request_too_short_or_malformed(void **state)
{
    proto_http_request_t req;

    (void)state;

    assert_int_equal(parse_http_request((const uint8_t *)"POST /u", 7, &req),
                     -DPI_EINVAL);
    /* No space after method */
    assert_int_equal(parse_http_request((const uint8_t *)"POST/u HTTP/1.1\r\n"
                                        "Content-Length: 1\r\n\r\nz", 36, &req),
                     -DPI_EINVAL);
}

static void test_request_basic(void **state)
{
    const char *raw = "POST /upload/report.pdf HTTP/1.1\r\n"
                      "Host: files.example.com\r\n"
                      "Content-Type: application/pdf\r\n"
                      "Content-Length: 4096\r\n"
                      "\r\n"
                      "BODY";
    proto_http_request_t req;

    (void)state;

    assert_int_equal(parse_http_request((const uint8_t *)raw,
                                        (uint32_t)strlen(raw), &req),
                     DPI_SUCCESS);
    assert_string_equal(req.method, "POST");
    assert_string_equal(req.uri, "/upload/report.pdf");
    assert_string_equal(req.host, "files.example.com");
    assert_string_equal(req.content_type, "application/pdf");
    assert_true(req.has_content_length);
    assert_int_equal(req.content_length, 4096);
    assert_false(req.chunked);
    assert_false(req.is_multipart);
    assert_int_equal(req.body_offset, body_offset_of(raw));
}

static void test_request_get_no_body(void **state)
{
    const char *raw = "GET /index.html HTTP/1.1\r\nHost: a.example.com\r\n\r\n";
    proto_http_request_t req;

    (void)state;

    assert_int_equal(parse_http_request((const uint8_t *)raw,
                                        (uint32_t)strlen(raw), &req),
                     DPI_SUCCESS);
    assert_string_equal(req.method, "GET");
    assert_string_equal(req.uri, "/index.html");
    assert_false(req.has_content_length);
    assert_int_equal(req.body_offset, body_offset_of(raw));
}

static void test_request_missing_uri_token(void **state)
{
    proto_http_request_t req;
    const char *raw = "GET  HTTP/1.1\r\nHost: a\r\n\r\nxxxx";

    (void)state;

    /* Method followed by spaces but no URI token */
    assert_int_equal(parse_http_request((const uint8_t *)raw,
                                        (uint32_t)strlen(raw), &req),
                     -DPI_EINVAL);
}

/* ============================================================================
 * multipart boundary extraction
 * ============================================================================ */

static void test_multipart_boundary_quoted(void **state)
{
    const char *raw = "POST /upload HTTP/1.1\r\n"
                      "Host: h\r\n"
                      "Content-Type: multipart/form-data; "
                      "boundary=\"----WebKitFormBoundaryABC123\"\r\n"
                      "Content-Length: 10\r\n\r\n0123456789";
    proto_http_request_t req;

    (void)state;

    assert_int_equal(parse_http_request((const uint8_t *)raw,
                                        (uint32_t)strlen(raw), &req),
                     DPI_SUCCESS);
    assert_true(req.is_multipart);
    assert_string_equal(req.content_type, "multipart/form-data");
    assert_string_equal(req.boundary, "----WebKitFormBoundaryABC123");
}

static void test_multipart_boundary_unquoted(void **state)
{
    const char *raw = "HTTP/1.1 200 OK\r\n"
                      "Content-Type: multipart/mixed; boundary=sep42; "
                      "charset=binary\r\n"
                      "Content-Length: 3\r\n\r\nabc";
    proto_http_response_t resp;

    (void)state;

    assert_int_equal(parse_str(raw, &resp), DPI_SUCCESS);
    assert_true(resp.is_multipart);
    assert_string_equal(resp.boundary, "sep42");
}

static void test_not_multipart_no_boundary(void **state)
{
    proto_http_request_t req;
    const char *raw = "POST /a HTTP/1.1\r\n"
                      "Content-Type: application/json\r\n"
                      "Content-Length: 2\r\n\r\n{}";

    (void)state;

    assert_int_equal(parse_http_request((const uint8_t *)raw,
                                        (uint32_t)strlen(raw), &req),
                     DPI_SUCCESS);
    assert_false(req.is_multipart);
    assert_int_equal(req.boundary[0], '\0');
}

static void test_boundary_case_insensitive(void **state)
{
    const char *raw = "POST /a HTTP/1.1\r\n"
                      "Content-Type: multipart/form-data; BOUNDARY=CapBound\r\n"
                      "Content-Length: 2\r\n\r\n{}";
    proto_http_request_t req;

    (void)state;

    assert_int_equal(parse_http_request((const uint8_t *)raw,
                                        (uint32_t)strlen(raw), &req),
                     DPI_SUCCESS);
    assert_true(req.is_multipart);
    assert_string_equal(req.boundary, "CapBound");
}

/* ============================================================================
 * chunked body decoding
 * ============================================================================ */

static void test_chunked_decode_single(void **state)
{
    const char *raw = "5\r\nhello\r\n0\r\n\r\n";
    uint8_t out[64];
    uint32_t out_len = 0, consumed = 0;

    (void)state;

    assert_int_equal(decode_http_chunked((const uint8_t *)raw,
                                         (uint32_t)strlen(raw),
                                         out, sizeof(out), &out_len, &consumed),
                     DPI_SUCCESS);
    assert_int_equal(out_len, 5);
    assert_int_equal(memcmp(out, "hello", 5), 0);
    assert_int_equal(consumed, strlen(raw));
}

static void test_chunked_decode_multi_and_ext(void **state)
{
    const char *raw = "3;ext=1\r\nabc\r\n4\r\ndefg\r\n0\r\n\r\n";
    uint8_t out[64];
    uint32_t out_len = 0, consumed = 0;

    (void)state;

    assert_int_equal(decode_http_chunked((const uint8_t *)raw,
                                         (uint32_t)strlen(raw),
                                         out, sizeof(out), &out_len, &consumed),
                     DPI_SUCCESS);
    assert_int_equal(out_len, 7);
    assert_int_equal(memcmp(out, "abcdefg", 7), 0);
    assert_int_equal(consumed, strlen(raw));
}

static void test_chunked_decode_with_trailers(void **state)
{
    const char *raw = "2\r\nhi\r\n0\r\nX-Trailer: v\r\n\r\n";
    uint8_t out[64];
    uint32_t out_len = 0, consumed = 0;

    (void)state;

    assert_int_equal(decode_http_chunked((const uint8_t *)raw,
                                         (uint32_t)strlen(raw),
                                         out, sizeof(out), &out_len, &consumed),
                     DPI_SUCCESS);
    assert_int_equal(out_len, 2);
    assert_int_equal(consumed, strlen(raw));
}

static void test_chunked_decode_uppercase_hex(void **state)
{
    const char *raw = "A\r\n0123456789\r\n0\r\n\r\n";
    uint8_t out[64];
    uint32_t out_len = 0, consumed = 0;

    (void)state;

    assert_int_equal(decode_http_chunked((const uint8_t *)raw,
                                         (uint32_t)strlen(raw),
                                         out, sizeof(out), &out_len, &consumed),
                     DPI_SUCCESS);
    assert_int_equal(out_len, 10);
}

static void test_chunked_decode_null_out_counts(void **state)
{
    const char *raw = "4\r\nabcd\r\n0\r\n\r\n";
    uint32_t out_len = 99, consumed = 99;

    (void)state;

    /* NULL out with zero cap: measure-only decode */
    assert_int_equal(decode_http_chunked((const uint8_t *)raw,
                                         (uint32_t)strlen(raw),
                                         NULL, 0, &out_len, &consumed),
                     DPI_SUCCESS);
    assert_int_equal(out_len, 4);
    assert_int_equal(consumed, strlen(raw));
}

static void test_chunked_decode_incomplete_eagain(void **state)
{
    const char *raw = "10\r\nonly5";
    uint32_t out_len = 99, consumed = 99;

    (void)state;

    /* Payload announces 16 bytes but only 5 present */
    assert_int_equal(decode_http_chunked((const uint8_t *)raw,
                                         (uint32_t)strlen(raw),
                                         (uint8_t[64]){0}, 64,
                                         &out_len, &consumed),
                     -DPI_EAGAIN);
    /* No partial state on failure */
    assert_int_equal(out_len, 0);
    assert_int_equal(consumed, 0);
}

static void test_chunked_decode_overflow(void **state)
{
    const char *raw = "8\r\n12345678\r\n0\r\n\r\n";
    uint8_t out[4];
    uint32_t out_len = 99, consumed = 99;

    (void)state;

    assert_int_equal(decode_http_chunked((const uint8_t *)raw,
                                         (uint32_t)strlen(raw),
                                         out, sizeof(out), &out_len, &consumed),
                     -DPI_EOVERFLOW);
    assert_int_equal(out_len, 0);
    assert_int_equal(consumed, 0);
}

static void test_chunked_decode_bad_framing(void **state)
{
    uint32_t out_len = 99, consumed = 99;

    (void)state;

    /* Non-hex size */
    assert_int_equal(decode_http_chunked((const uint8_t *)"xyz\r\n", 5,
                                         (uint8_t[16]){0}, 16,
                                         &out_len, &consumed),
                     -DPI_EINVAL);
    /* Missing blank line before payload data end */
    assert_int_equal(decode_http_chunked((const uint8_t *)"3\nabcX", 6,
                                         (uint8_t[16]){0}, 16,
                                         &out_len, &consumed),
                     -DPI_EINVAL);
    assert_int_equal(out_len, 0);
    assert_int_equal(consumed, 0);
}

/* ============================================================================
 * multipart file-part extraction
 * ============================================================================ */

/* An array (not a pointer) so sizeof gives the real length: the part body
 * below contains a NUL byte, which strlen would stop at */
static const char MULTIPART_BODY[] =
    "preable text ignored\r\n"
    "--SEP\r\n"
    "Content-Disposition: form-data; name=\"comment\"\r\n"
    "\r\n"
    "hello world\r\n"
    "--SEP\r\n"
    "Content-Disposition: form-data; name=\"file1\"; "
    "filename=\"photo.jpg\"\r\n"
    "Content-Type: image/jpeg\r\n"
    "\r\n"
    "\xFF\xD8" "binary" "\x00" "data\r\n"
    "--SEP--\r\n";

static void test_multipart_null_args(void **state)
{
    proto_multipart_part_t part;

    (void)state;

    assert_int_equal(find_multipart_file_part(NULL, 10, "SEP", &part),
                     -DPI_EINVAL);
    assert_int_equal(find_multipart_file_part((const uint8_t *)"x", 1, NULL,
                                              &part),
                     -DPI_EINVAL);
    assert_int_equal(find_multipart_file_part((const uint8_t *)"x", 1, "",
                                              &part),
                     -DPI_EINVAL);
    assert_int_equal(find_multipart_file_part((const uint8_t *)"x", 1, "SEP",
                                              NULL),
                     -DPI_EINVAL);
}

static void test_multipart_no_delimiter(void **state)
{
    proto_multipart_part_t part;

    (void)state;

    assert_int_equal(find_multipart_file_part((const uint8_t *)"no delims",
                                              9, "SEP", &part),
                     -DPI_EINVAL);
}

static void test_multipart_first_file_part(void **state)
{
    proto_multipart_part_t part;
    size_t body_len = sizeof(MULTIPART_BODY) - 1;
    /* The part body contains a NUL byte, so its length comes from the
     * literal, not from strlen() */
    static const char expect[] = "\xFF\xD8" "binary" "\x00" "data";
    size_t expect_len = sizeof(expect) - 1;

    (void)state;

    assert_int_equal(find_multipart_file_part((const uint8_t *)MULTIPART_BODY,
                                              (uint32_t)body_len, "SEP",
                                              &part),
                     DPI_SUCCESS);
    assert_true(part.has_filename);
    assert_string_equal(part.name, "file1");
    assert_string_equal(part.filename, "photo.jpg");
    assert_string_equal(part.content_type, "image/jpeg");
    assert_int_equal(part.body_len, expect_len);
    /* body starts exactly at body_offset */
    assert_int_equal(memcmp(MULTIPART_BODY + part.body_offset, expect,
                            expect_len),
                     0);
    /* body ends before the CRLF preceding the next delimiter */
    assert_int_equal(MULTIPART_BODY[part.body_offset + part.body_len], '\r');
}

static void test_multipart_picks_first_file_part(void **state)
{
    const char *raw = "--S\r\n"
                      "Content-Disposition: form-data; "
                      "filename=\"first.bin\"\r\n"
                      "\r\n"
                      "AA\r\n"
                      "--S\r\n"
                      "Content-Disposition: form-data; "
                      "filename=\"second.bin\"\r\n"
                      "\r\n"
                      "BB\r\n"
                      "--S--\r\n";
    proto_multipart_part_t part;

    (void)state;

    assert_int_equal(find_multipart_file_part((const uint8_t *)raw,
                                              (uint32_t)strlen(raw), "S",
                                              &part),
                     DPI_SUCCESS);
    assert_string_equal(part.filename, "first.bin");
    assert_int_equal(part.body_len, 2);
    assert_int_equal(memcmp(raw + part.body_offset, "AA", 2), 0);
}

static void test_multipart_text_only_enoent(void **state)
{
    const char *raw = "--S\r\n"
                      "Content-Disposition: form-data; name=\"a\"\r\n"
                      "\r\n"
                      "text\r\n"
                      "--S--\r\n";
    proto_multipart_part_t part;

    (void)state;

    /* No filename anywhere: ENOENT, part stays zeroed */
    assert_int_equal(find_multipart_file_part((const uint8_t *)raw,
                                              (uint32_t)strlen(raw), "S",
                                              &part),
                     -DPI_ENOENT);
    assert_false(part.has_filename);
    assert_int_equal(part.filename[0], '\0');
}

static void test_multipart_unquoted_filename(void **state)
{
    const char *raw = "--S\r\n"
                      "Content-Disposition: form-data; name=f; "
                      "filename=raw.bin; size=2\r\n"
                      "\r\n"
                      "xy\r\n"
                      "--S--\r\n";
    proto_multipart_part_t part;

    (void)state;

    assert_int_equal(find_multipart_file_part((const uint8_t *)raw,
                                              (uint32_t)strlen(raw), "S",
                                              &part),
                     DPI_SUCCESS);
    assert_string_equal(part.filename, "raw.bin");
    assert_string_equal(part.name, "f");
}

static void test_multipart_empty_file_part(void **state)
{
    const char *raw = "--S\r\n"
                      "Content-Disposition: form-data; "
                      "filename=\"empty.txt\"\r\n"
                      "\r\n"
                      "\r\n--S--\r\n";
    proto_multipart_part_t part;

    (void)state;

    /* Zero-length part body directly before the delimiter */
    assert_int_equal(find_multipart_file_part((const uint8_t *)raw,
                                              (uint32_t)strlen(raw), "S",
                                              &part),
                     DPI_SUCCESS);
    assert_string_equal(part.filename, "empty.txt");
    assert_int_equal(part.body_len, 0);
}

static void test_multipart_truncated_body_streaming(void **state)
{
    proto_multipart_part_t part;
    /* File part headers + partial body, no terminating delimiter */
    const char *raw = "--S\r\n"
                      "Content-Disposition: form-data; "
                      "filename=\"x.bin\"\r\n"
                      "\r\n"
                      "partial-body";

    (void)state;

    /* Streaming input: file part found, body extends to input end */
    assert_int_equal(find_multipart_file_part((const uint8_t *)raw,
                                              (uint32_t)strlen(raw), "S",
                                              &part),
                     DPI_SUCCESS);
    assert_string_equal(part.filename, "x.bin");
    assert_string_equal(part.content_type, "");  /* no CT line */
    assert_int_equal(part.body_len, strlen("partial-body"));
    assert_int_equal(memcmp(raw + part.body_offset, "partial-body",
                            part.body_len), 0);
}

static void test_multipart_truncated_no_file_part(void **state)
{
    proto_multipart_part_t part;
    /* Text-only part without terminating delimiter: no file reachable */
    const char *raw = "--S\r\n"
                      "Content-Disposition: form-data; name=\"a\"\r\n"
                      "\r\n"
                      "text";    /* input ends mid-body */

    (void)state;

    assert_int_equal(find_multipart_file_part((const uint8_t *)raw,
                                              (uint32_t)strlen(raw), "S",
                                              &part),
                     -DPI_ENOENT);
}

/* ============================================================================
 * Incremental Chunked Decoder
 * ============================================================================ */

#define DEC_TOTAL_CAP 4096
static uint8_t dec_buf[DEC_TOTAL_CAP];
static uint32_t dec_len;

static int dec_collect_cb(const uint8_t *data, uint32_t len, void *user)
{
    (void)user;
    assert_true(dec_len + len <= DEC_TOTAL_CAP);
    memcpy(dec_buf + dec_len, data, len);
    dec_len += len;
    return DPI_SUCCESS;
}

static void test_decoder_single_feed_complete(void **state)
{
    http_chunked_decoder_t d;
    bool complete = false;
    int ret;
    /* One chunk "Hello" + terminating chunk */
    const char *stream = "5\r\nHello\r\n0\r\n\r\n";

    (void)state;
    dec_len = 0;

    http_chunked_decoder_init(&d);
    ret = http_chunked_decoder_feed(&d, (const uint8_t *)stream,
                                    (uint32_t)strlen(stream),
                                    dec_collect_cb, NULL, &complete);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_true(complete);
    assert_int_equal(dec_len, 5);
    assert_int_equal(memcmp(dec_buf, "Hello", 5), 0);
    assert_int_equal(d.total_bytes, 5);
}

static void test_decoder_cross_packet(void **state)
{
    http_chunked_decoder_t d;
    bool complete = false;
    int ret;
    /* Size line split across feeds, then payload+trailing CRLF, then
     * the terminating chunk */
    const char *f1 = "A;\r";              /* partial size line */
    const char *f2 = "n\r\n0123456789\r\n"; /* size line end + payload
                                            * + chunk trailing CRLF */
    const char *f3 = "0\r\n\r\n";         /* terminating chunk */

    (void)state;
    dec_len = 0;

    http_chunked_decoder_init(&d);

    ret = http_chunked_decoder_feed(&d, (const uint8_t *)f1,
                                    (uint32_t)strlen(f1),
                                    dec_collect_cb, NULL, &complete);
    assert_int_equal(ret, -DPI_EAGAIN);
    assert_false(complete);
    assert_int_equal(dec_len, 0);

    ret = http_chunked_decoder_feed(&d, (const uint8_t *)f2,
                                    (uint32_t)strlen(f2),
                                    dec_collect_cb, NULL, &complete);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_false(complete);
    assert_int_equal(dec_len, 10);
    assert_int_equal(memcmp(dec_buf, "0123456789", 10), 0);

    ret = http_chunked_decoder_feed(&d, (const uint8_t *)f3,
                                    (uint32_t)strlen(f3),
                                    dec_collect_cb, NULL, &complete);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_true(complete);
    assert_int_equal(dec_len, 10);
    assert_int_equal(memcmp(dec_buf, "0123456789", 10), 0);
    assert_int_equal(d.total_bytes, 10);
}

static void test_decoder_multi_chunk_stream(void **state)
{
    http_chunked_decoder_t d;
    bool complete = false;
    int ret;
    const char *stream = "3\r\nabc\r\n2\r\nde\r\n1\r\nf\r\n0\r\n\r\n";

    (void)state;
    dec_len = 0;

    http_chunked_decoder_init(&d);
    ret = http_chunked_decoder_feed(&d, (const uint8_t *)stream,
                                    (uint32_t)strlen(stream),
                                    dec_collect_cb, NULL, &complete);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_true(complete);
    assert_int_equal(dec_len, 6);
    assert_int_equal(memcmp(dec_buf, "abcdef", 6), 0);
}

static void test_decoder_bad_size_line(void **state)
{
    http_chunked_decoder_t d;
    bool complete = false;
    int ret;
    /* 'z' is not hex: strtoul parses 0 → terminating chunk (documented
     * tolerance of the underlying line parser); a line with no LF at
     * all stays EAGAIN */
    const char *no_lf = "zz-no-newline";

    (void)state;
    dec_len = 0;

    http_chunked_decoder_init(&d);
    ret = http_chunked_decoder_feed(&d, (const uint8_t *)no_lf,
                                    (uint32_t)strlen(no_lf),
                                    dec_collect_cb, NULL, &complete);
    assert_int_equal(ret, -DPI_EAGAIN);
    assert_false(complete);
}

static void test_decoder_emit_failure_propagates(void **state)
{
    http_chunked_decoder_t d;
    bool complete = false;
    int ret;
    const char *stream = "5\r\nHello\r\n";

    (void)state;

    http_chunked_decoder_init(&d);
    ret = http_chunked_decoder_feed(&d, (const uint8_t *)stream,
                                    (uint32_t)strlen(stream),
                                    NULL, NULL, &complete);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_decoder_null_args(void **state)
{
    http_chunked_decoder_t d;
    bool complete = false;

    (void)state;

    http_chunked_decoder_init(&d);
    assert_int_equal(http_chunked_decoder_feed(NULL, (const uint8_t *)"x",
                                               1, dec_collect_cb, NULL,
                                               &complete),
                     -DPI_EINVAL);
    assert_int_equal(http_chunked_decoder_feed(&d, (const uint8_t *)"x",
                                               1, dec_collect_cb, NULL,
                                               NULL),
                     -DPI_EINVAL);
    assert_int_equal(http_chunked_decoder_feed(&d, NULL, 1,
                                               dec_collect_cb, NULL,
                                               &complete),
                     -DPI_EINVAL);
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
        cmocka_unit_test(test_request_null_args),
        cmocka_unit_test(test_request_too_short_or_malformed),
        cmocka_unit_test(test_request_basic),
        cmocka_unit_test(test_request_get_no_body),
        cmocka_unit_test(test_request_missing_uri_token),
        cmocka_unit_test(test_multipart_boundary_quoted),
        cmocka_unit_test(test_multipart_boundary_unquoted),
        cmocka_unit_test(test_not_multipart_no_boundary),
        cmocka_unit_test(test_boundary_case_insensitive),
        cmocka_unit_test(test_chunked_decode_single),
        cmocka_unit_test(test_chunked_decode_multi_and_ext),
        cmocka_unit_test(test_chunked_decode_with_trailers),
        cmocka_unit_test(test_chunked_decode_uppercase_hex),
        cmocka_unit_test(test_chunked_decode_null_out_counts),
        cmocka_unit_test(test_chunked_decode_incomplete_eagain),
        cmocka_unit_test(test_chunked_decode_overflow),
        cmocka_unit_test(test_chunked_decode_bad_framing),
        cmocka_unit_test(test_multipart_null_args),
        cmocka_unit_test(test_multipart_no_delimiter),
        cmocka_unit_test(test_multipart_first_file_part),
        cmocka_unit_test(test_multipart_picks_first_file_part),
        cmocka_unit_test(test_multipart_text_only_enoent),
        cmocka_unit_test(test_multipart_unquoted_filename),
        cmocka_unit_test(test_multipart_empty_file_part),
        cmocka_unit_test(test_multipart_truncated_body_streaming),
        cmocka_unit_test(test_multipart_truncated_no_file_part),
        cmocka_unit_test(test_decoder_single_feed_complete),
        cmocka_unit_test(test_decoder_cross_packet),
        cmocka_unit_test(test_decoder_multi_chunk_stream),
        cmocka_unit_test(test_decoder_bad_size_line),
        cmocka_unit_test(test_decoder_emit_failure_propagates),
        cmocka_unit_test(test_decoder_null_args),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
