/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_meta_smtp.c - Unit tests for SMTP metadata extraction
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#endif

#include <cmocka.h>

#include "include/dpi_types.h"
#include "metadata/meta_smtp.h"
#include "include/dpi_errno.h"

/* ============================================================================
 * Test Data
 * ============================================================================ */

/* ============================================================================
 * Test Setup/Teardown
 * ============================================================================ */

static int test_setup(void **state)
{
    return 0;
}

static int test_teardown(void **state)
{
    return 0;
}

/* ============================================================================
 * Auth Method String Tests
 * ============================================================================ */

static void test_auth_method_str_plain(void **state)
{
    const char *str = meta_smtp_auth_method_str(DPI_SMTP_AUTH_PLAIN);
    assert_string_equal(str, "PLAIN");
}

static void test_auth_method_str_login(void **state)
{
    const char *str = meta_smtp_auth_method_str(DPI_SMTP_AUTH_LOGIN);
    assert_string_equal(str, "LOGIN");
}

static void test_auth_method_str_cram_md5(void **state)
{
    const char *str = meta_smtp_auth_method_str(DPI_SMTP_AUTH_CRAM_MD5);
    assert_string_equal(str, "CRAM-MD5");
}

static void test_auth_method_str_none(void **state)
{
    const char *str = meta_smtp_auth_method_str(DPI_SMTP_AUTH_NONE);
    assert_string_equal(str, "NONE");
}

static void test_auth_method_str_unknown(void **state)
{
    const char *str = meta_smtp_auth_method_str((enum dpi_smtp_auth_method)99);
    assert_string_equal(str, "UNKNOWN");
}

/* ============================================================================
 * SMTP Extract Tests
 * ============================================================================ */

static void test_smtp_extract_null_flow(void **state)
{
    struct dpi_meta_smtp smtp;
    int ret;

    ret = meta_smtp_extract(NULL, &smtp);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_smtp_extract_null_output(void **state)
{
    struct ndpi_flow_struct flow;
    int ret;

    memset(&flow, 0, sizeof(flow));
    ret = meta_smtp_extract(&flow, NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_smtp_extract_empty_flow(void **state)
{
    struct ndpi_flow_struct flow;
    struct dpi_meta_smtp smtp;
    int ret;

    memset(&flow, 0, sizeof(flow));
    ret = meta_smtp_extract(&flow, &smtp);
    assert_int_equal(ret, DPI_SUCCESS);
}

static void test_smtp_has_data_null(void **state)
{
    bool has = meta_smtp_has_data(NULL);
    assert_false(has);
}

static void test_smtp_has_data_empty(void **state)
{
    struct ndpi_flow_struct flow;
    bool has;

    memset(&flow, 0, sizeof(flow));
    has = meta_smtp_has_data(&flow);
    assert_false(has);
}

static void test_smtp_has_data_with_server_name(void **state)
{
    struct ndpi_flow_struct flow;

    memset(&flow, 0, sizeof(flow));
    strcpy(flow.host_server_name, "mail.example.com");

    bool has = meta_smtp_has_data(&flow);
    assert_true(has);
}

/* ============================================================================
 * JSON Output Tests
 * ============================================================================ */

static void test_smtp_to_json_basic(void **state)
{
    struct dpi_meta_smtp smtp;
    char buf[1024];
    int ret;

    memset(&smtp, 0, sizeof(smtp));
    strcpy(smtp.mail_from, "sender@example.com");
    strcpy(smtp.rcpt_to, "recipient@example.com");
    strcpy(smtp.subject, "Test Subject");
    smtp.auth_method = DPI_SMTP_AUTH_LOGIN;
    smtp.use_tls = 1;
    smtp.hdr.timestamp = 1700000000;

    ret = meta_smtp_to_json(&smtp, buf, sizeof(buf));
    assert_true(ret > 0);
    assert_non_null(strstr(buf, "\"type\":\"SMTP\""));
    assert_non_null(strstr(buf, "sender@example.com"));
    assert_non_null(strstr(buf, "recipient@example.com"));
    assert_non_null(strstr(buf, "Test Subject"));
    assert_non_null(strstr(buf, "LOGIN"));
}

static void test_smtp_to_json_null(void **state)
{
    char buf[1024];
    int ret;

    ret = meta_smtp_to_json(NULL, buf, sizeof(buf));
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_smtp_to_json_null_buf(void **state)
{
    struct dpi_meta_smtp smtp;
    int ret;

    memset(&smtp, 0, sizeof(smtp));
    ret = meta_smtp_to_json(&smtp, NULL, 0);
    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * Log Output Tests
 * ============================================================================ */

static void test_smtp_to_log_basic(void **state)
{
    struct dpi_meta_smtp smtp;
    char buf[1024];
    int ret;

    memset(&smtp, 0, sizeof(smtp));
    strcpy(smtp.mail_from, "sender@example.com");
    strcpy(smtp.rcpt_to, "recipient@example.com");
    strcpy(smtp.subject, "Test Subject");
    smtp.auth_method = DPI_SMTP_AUTH_PLAIN;
    smtp.hdr.timestamp = 1700000000;

    ret = meta_smtp_to_log(&smtp, buf, sizeof(buf));
    assert_true(ret > 0);
    assert_non_null(strstr(buf, "SMTP"));
    assert_non_null(strstr(buf, "sender@example.com"));
    assert_non_null(strstr(buf, "recipient@example.com"));
}

/* ============================================================================
 * Process Packet Tests
 * ============================================================================ */

static void test_smtp_process_server_greeting(void **state)
{
    struct dpi_meta_smtp smtp;
    const char *greeting = "220 mail.example.com ESMTP Postfix\r\n";
    int ret;

    memset(&smtp, 0, sizeof(smtp));
    ret = meta_smtp_process_packet((const uint8_t *)greeting, strlen(greeting),
                                    false, &smtp);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_string_equal(smtp.server_id, "mail.example.com ESMTP Postfix");
}

static void test_smtp_process_ehlo(void **state)
{
    struct dpi_meta_smtp smtp;
    const char *ehlo = "EHLO client.example.com\r\n";
    int ret;

    memset(&smtp, 0, sizeof(smtp));
    ret = meta_smtp_process_packet((const uint8_t *)ehlo, strlen(ehlo),
                                    true, &smtp);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_string_equal(smtp.client_id, "client.example.com");
}

static void test_smtp_process_mail_from(void **state)
{
    struct dpi_meta_smtp smtp;
    const char *mail_from = "MAIL FROM:<sender@example.com>\r\n";
    int ret;

    memset(&smtp, 0, sizeof(smtp));
    ret = meta_smtp_process_packet((const uint8_t *)mail_from, strlen(mail_from),
                                    true, &smtp);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_string_equal(smtp.mail_from, "sender@example.com");
}

static void test_smtp_process_rcpt_to(void **state)
{
    struct dpi_meta_smtp smtp;
    const char *rcpt_to = "RCPT TO:<recipient@example.com>\r\n";
    int ret;

    memset(&smtp, 0, sizeof(smtp));
    ret = meta_smtp_process_packet((const uint8_t *)rcpt_to, strlen(rcpt_to),
                                    true, &smtp);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_string_equal(smtp.rcpt_to, "recipient@example.com");
}

static void test_smtp_process_auth(void **state)
{
    struct dpi_meta_smtp smtp;
    const char *auth = "AUTH LOGIN\r\n";
    int ret;

    memset(&smtp, 0, sizeof(smtp));
    ret = meta_smtp_process_packet((const uint8_t *)auth, strlen(auth),
                                    true, &smtp);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(smtp.auth_method, DPI_SMTP_AUTH_LOGIN);
}

static void test_smtp_process_auth_success(void **state)
{
    struct dpi_meta_smtp smtp;
    const char *response = "235 2.7.0 Authentication successful\r\n";
    int ret;

    memset(&smtp, 0, sizeof(smtp));
    ret = meta_smtp_process_packet((const uint8_t *)response, strlen(response),
                                    false, &smtp);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(smtp.login_success, 1);
}

static void test_smtp_process_starttls(void **state)
{
    struct dpi_meta_smtp smtp;
    const char *starttls = "STARTTLS\r\n";
    int ret;

    memset(&smtp, 0, sizeof(smtp));
    ret = meta_smtp_process_packet((const uint8_t *)starttls, strlen(starttls),
                                    true, &smtp);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(smtp.use_tls, 1);
}

static void test_smtp_process_null_payload(void **state)
{
    struct dpi_meta_smtp smtp;
    int ret;

    memset(&smtp, 0, sizeof(smtp));
    ret = meta_smtp_process_packet(NULL, 0, true, &smtp);
    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* Auth method string tests */
        cmocka_unit_test_setup_teardown(test_auth_method_str_plain, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_auth_method_str_login, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_auth_method_str_cram_md5, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_auth_method_str_none, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_auth_method_str_unknown, test_setup, test_teardown),

        /* SMTP extract tests */
        cmocka_unit_test_setup_teardown(test_smtp_extract_null_flow, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_smtp_extract_null_output, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_smtp_extract_empty_flow, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_smtp_has_data_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_smtp_has_data_empty, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_smtp_has_data_with_server_name, test_setup, test_teardown),

        /* JSON output tests */
        cmocka_unit_test_setup_teardown(test_smtp_to_json_basic, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_smtp_to_json_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_smtp_to_json_null_buf, test_setup, test_teardown),

        /* Log output tests */
        cmocka_unit_test_setup_teardown(test_smtp_to_log_basic, test_setup, test_teardown),

        /* Process packet tests */
        cmocka_unit_test_setup_teardown(test_smtp_process_server_greeting, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_smtp_process_ehlo, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_smtp_process_mail_from, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_smtp_process_rcpt_to, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_smtp_process_auth, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_smtp_process_auth_success, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_smtp_process_starttls, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_smtp_process_null_payload, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}