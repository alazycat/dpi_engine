/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_meta_ssh.c - Unit tests for SSH metadata extraction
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
#include "metadata/meta_ssh.h"
#include "include/dpi_errno.h"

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

static void test_auth_method_str_unknown(void **state)
{
    const char *str = meta_ssh_auth_method_str(DPI_SSH_AUTH_UNKNOWN);
    assert_string_equal(str, "UNKNOWN");
}

static void test_auth_method_str_password(void **state)
{
    const char *str = meta_ssh_auth_method_str(DPI_SSH_AUTH_PASSWORD);
    assert_string_equal(str, "password");
}

static void test_auth_method_str_publickey(void **state)
{
    const char *str = meta_ssh_auth_method_str(DPI_SSH_AUTH_PUBLICKEY);
    assert_string_equal(str, "publickey");
}

static void test_auth_method_str_invalid(void **state)
{
    const char *str = meta_ssh_auth_method_str((enum dpi_ssh_auth_method)99);
    assert_string_equal(str, "UNKNOWN");
}

/* ============================================================================
 * Version Parse Tests
 * ============================================================================ */

static void test_parse_version_standard(void **state)
{
    const char *version = "SSH-2.0-OpenSSH_8.4";
    uint8_t proto;
    char software[64];
    int ret;

    ret = meta_ssh_parse_version(version, &proto, software, sizeof(software));
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(proto, 2);
    assert_string_equal(software, "OpenSSH_8.4");
}

static void test_parse_version_with_comment(void **state)
{
    const char *version = "SSH-2.0-OpenSSH_8.4p1 Ubuntu-5";
    uint8_t proto;
    char software[64];
    int ret;

    ret = meta_ssh_parse_version(version, &proto, software, sizeof(software));
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(proto, 2);
}

static void test_parse_version_ssh1(void **state)
{
    const char *version = "SSH-1.5-1.2.26";
    uint8_t proto;
    char software[64];
    int ret;

    ret = meta_ssh_parse_version(version, &proto, software, sizeof(software));
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(proto, 1);
}

static void test_parse_version_null(void **state)
{
    uint8_t proto;
    char software[64];
    int ret;

    ret = meta_ssh_parse_version(NULL, &proto, software, sizeof(software));
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_parse_version_invalid(void **state)
{
    const char *version = "Invalid version string";
    uint8_t proto;
    char software[64];
    int ret;

    ret = meta_ssh_parse_version(version, &proto, software, sizeof(software));
    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * Process Packet Tests
 * ============================================================================ */

static void test_ssh_process_client_version(void **state)
{
    struct dpi_meta_ssh ssh;
    const char *version = "SSH-2.0-OpenSSH_8.4\r\n";
    int ret;

    memset(&ssh, 0, sizeof(ssh));
    ret = meta_ssh_process_packet((const uint8_t *)version, strlen(version),
                                   true, &ssh);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_string_equal(ssh.client_version, "SSH-2.0-OpenSSH_8.4");
    assert_int_equal(ssh.protocol_version, 2);
}

static void test_ssh_process_server_version(void **state)
{
    struct dpi_meta_ssh ssh;
    const char *version = "SSH-2.0-OpenSSH_8.4p1 Ubuntu-5\r\n";
    int ret;

    memset(&ssh, 0, sizeof(ssh));
    ret = meta_ssh_process_packet((const uint8_t *)version, strlen(version),
                                   false, &ssh);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_string_equal(ssh.server_version, "SSH-2.0-OpenSSH_8.4p1 Ubuntu-5");
}

static void test_ssh_process_null_payload(void **state)
{
    struct dpi_meta_ssh ssh;
    int ret;

    memset(&ssh, 0, sizeof(ssh));
    ret = meta_ssh_process_packet(NULL, 0, true, &ssh);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_ssh_process_null_output(void **state)
{
    const uint8_t data[] = "SSH-2.0-Test";
    int ret;

    ret = meta_ssh_process_packet(data, sizeof(data), true, NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * Extract Tests
 * ============================================================================ */

static void test_ssh_extract_null_flow(void **state)
{
    struct dpi_meta_ssh ssh;
    int ret;

    ret = meta_ssh_extract(NULL, &ssh);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_ssh_extract_null_output(void **state)
{
    struct ndpi_flow_struct flow;
    int ret;

    memset(&flow, 0, sizeof(flow));
    ret = meta_ssh_extract(&flow, NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_ssh_extract_empty_flow(void **state)
{
    struct ndpi_flow_struct flow;
    struct dpi_meta_ssh ssh;
    int ret;

    memset(&flow, 0, sizeof(flow));
    ret = meta_ssh_extract(&flow, &ssh);
    assert_int_equal(ret, DPI_SUCCESS);
}

static void test_ssh_has_data_null(void **state)
{
    bool has = meta_ssh_has_data(NULL);
    assert_false(has);
}

static void test_ssh_has_data_with_client_sig(void **state)
{
    struct ndpi_flow_struct flow;

    memset(&flow, 0, sizeof(flow));
    strcpy(flow.protos.ssh.client_signature, "SSH-2.0-OpenSSH_8.4");

    bool has = meta_ssh_has_data(&flow);
    assert_true(has);
}

static void test_ssh_has_data_with_server_sig(void **state)
{
    struct ndpi_flow_struct flow;

    memset(&flow, 0, sizeof(flow));
    strcpy(flow.protos.ssh.server_signature, "SSH-2.0-OpenSSH_8.4");

    bool has = meta_ssh_has_data(&flow);
    assert_true(has);
}

static void test_ssh_extract_with_signatures(void **state)
{
    struct ndpi_flow_struct flow;
    struct dpi_meta_ssh ssh;

    memset(&flow, 0, sizeof(flow));
    strcpy(flow.protos.ssh.client_signature, "SSH-2.0-OpenSSH_8.4");
    strcpy(flow.protos.ssh.server_signature, "SSH-2.0-OpenSSH_8.4p1");
    strcpy(flow.protos.ssh.hassh_client, "abc123def456");
    strcpy(flow.protos.ssh.hassh_server, "789xyz012abc");

    int ret = meta_ssh_extract(&flow, &ssh);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_string_equal(ssh.client_version, "SSH-2.0-OpenSSH_8.4");
    assert_string_equal(ssh.server_version, "SSH-2.0-OpenSSH_8.4p1");
    assert_string_equal(ssh.hassh_client, "abc123def456");
    assert_string_equal(ssh.hassh_server, "789xyz012abc");
}

/* ============================================================================
 * JSON Output Tests
 * ============================================================================ */

static void test_ssh_to_json_basic(void **state)
{
    struct dpi_meta_ssh ssh;
    char buf[2048];
    int ret;

    memset(&ssh, 0, sizeof(ssh));
    strcpy(ssh.client_version, "SSH-2.0-OpenSSH_8.4");
    strcpy(ssh.server_version, "SSH-2.0-OpenSSH_8.4p1");
    strcpy(ssh.hassh_client, "abc123");
    strcpy(ssh.hassh_server, "def456");
    ssh.protocol_version = 2;
    ssh.hdr.timestamp = 1700000000;

    ret = meta_ssh_to_json(&ssh, buf, sizeof(buf));
    assert_true(ret > 0);
    assert_non_null(strstr(buf, "\"type\":\"SSH\""));
    assert_non_null(strstr(buf, "OpenSSH_8.4"));
    assert_non_null(strstr(buf, "abc123"));
    assert_non_null(strstr(buf, "def456"));
}

static void test_ssh_to_json_null(void **state)
{
    char buf[1024];
    int ret;

    ret = meta_ssh_to_json(NULL, buf, sizeof(buf));
    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * Log Output Tests
 * ============================================================================ */

static void test_ssh_to_log_basic(void **state)
{
    struct dpi_meta_ssh ssh;
    char buf[1024];
    int ret;

    memset(&ssh, 0, sizeof(ssh));
    strcpy(ssh.client_version, "SSH-2.0-OpenSSH_8.4");
    strcpy(ssh.server_version, "SSH-2.0-OpenSSH_8.4p1");
    strcpy(ssh.hassh_client, "abc123");
    ssh.hdr.timestamp = 1700000000;

    ret = meta_ssh_to_log(&ssh, buf, sizeof(buf));
    assert_true(ret > 0);
    assert_non_null(strstr(buf, "SSH"));
    assert_non_null(strstr(buf, "OpenSSH_8.4"));
}

static void test_ssh_to_log_null(void **state)
{
    char buf[1024];
    int ret;

    ret = meta_ssh_to_log(NULL, buf, sizeof(buf));
    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* Auth method string tests */
        cmocka_unit_test_setup_teardown(test_auth_method_str_unknown, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_auth_method_str_password, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_auth_method_str_publickey, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_auth_method_str_invalid, test_setup, test_teardown),

        /* Version parse tests */
        cmocka_unit_test_setup_teardown(test_parse_version_standard, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_version_with_comment, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_version_ssh1, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_version_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_version_invalid, test_setup, test_teardown),

        /* Process packet tests */
        cmocka_unit_test_setup_teardown(test_ssh_process_client_version, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ssh_process_server_version, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ssh_process_null_payload, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ssh_process_null_output, test_setup, test_teardown),

        /* Extract tests */
        cmocka_unit_test_setup_teardown(test_ssh_extract_null_flow, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ssh_extract_null_output, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ssh_extract_empty_flow, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ssh_has_data_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ssh_has_data_with_client_sig, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ssh_has_data_with_server_sig, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ssh_extract_with_signatures, test_setup, test_teardown),

        /* JSON output tests */
        cmocka_unit_test_setup_teardown(test_ssh_to_json_basic, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ssh_to_json_null, test_setup, test_teardown),

        /* Log output tests */
        cmocka_unit_test_setup_teardown(test_ssh_to_log_basic, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ssh_to_log_null, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
