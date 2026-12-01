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

#include "dpi_ip_types.h"
#include "dpi_flow_types.h"
#include "dpi_ipc_types.h"
#include "dpi_file_types.h"
#include "metadata/metadata_types.h"
#include "metadata/meta_ssh.h"
#include "dpi_errno.h"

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
    const char *str = meta_ssh_auth_method_str(SSH_AUTH_UNKNOWN);
    assert_string_equal(str, "UNKNOWN");
}

static void test_auth_method_str_password(void **state)
{
    const char *str = meta_ssh_auth_method_str(SSH_AUTH_PASSWORD);
    assert_string_equal(str, "password");
}

static void test_auth_method_str_publickey(void **state)
{
    const char *str = meta_ssh_auth_method_str(SSH_AUTH_PUBLICKEY);
    assert_string_equal(str, "publickey");
}

static void test_auth_method_str_invalid(void **state)
{
    const char *str = meta_ssh_auth_method_str((ssh_auth_method_t)99);
    assert_string_equal(str, "UNKNOWN");
}

/* ============================================================================
 * Process Packet Tests
 * ============================================================================ */

static void test_ssh_process_client_version(void **state)
{
    meta_ssh_state_t ssh;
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
    meta_ssh_state_t ssh;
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
    meta_ssh_state_t ssh;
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
    meta_ssh_state_t ssh;
    int ret;

    ret = meta_ssh_extract(NULL, &ssh, NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_ssh_extract_null_output(void **state)
{
    struct ndpi_flow_struct flow;
    int ret;

    memset(&flow, 0, sizeof(flow));
    ret = meta_ssh_extract(&flow, NULL, NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_ssh_extract_empty_flow(void **state)
{
    struct ndpi_flow_struct flow;
    meta_ssh_state_t ssh;
    int ret;

    memset(&flow, 0, sizeof(flow));
    ret = meta_ssh_extract(&flow, &ssh, NULL);
    assert_int_equal(ret, DPI_SUCCESS);
}

static void test_ssh_extract_with_signatures(void **state)
{
    struct ndpi_flow_struct flow;
    meta_ssh_state_t ssh;

    memset(&flow, 0, sizeof(flow));
    strcpy(flow.protos.ssh.client_signature, "SSH-2.0-OpenSSH_8.4");
    strcpy(flow.protos.ssh.server_signature, "SSH-2.0-OpenSSH_8.4p1");
    strcpy(flow.protos.ssh.hassh_client, "abc123def456");
    strcpy(flow.protos.ssh.hassh_server, "789xyz012abc");

    int ret = meta_ssh_extract(&flow, &ssh, NULL);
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
    meta_ssh_state_t ssh;
    char buf[2048];
    int ret;

    memset(&ssh, 0, sizeof(ssh));
    strcpy(ssh.client_version, "SSH-2.0-OpenSSH_8.4");
    strcpy(ssh.server_version, "SSH-2.0-OpenSSH_8.4p1");
    strcpy(ssh.hassh_client, "abc123");
    strcpy(ssh.hassh_server, "def456");
    ssh.protocol_version = 2;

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

        /* Process packet tests */
        cmocka_unit_test_setup_teardown(test_ssh_process_client_version, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ssh_process_server_version, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ssh_process_null_payload, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ssh_process_null_output, test_setup, test_teardown),

        /* Extract tests */
        cmocka_unit_test_setup_teardown(test_ssh_extract_null_flow, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ssh_extract_null_output, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ssh_extract_empty_flow, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ssh_extract_with_signatures, test_setup, test_teardown),

        /* JSON output tests */
        cmocka_unit_test_setup_teardown(test_ssh_to_json_basic, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ssh_to_json_null, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
