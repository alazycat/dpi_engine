/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_meta_ftp.c - Unit tests for FTP metadata extraction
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
#include "metadata/meta_ftp.h"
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
 * Transfer Type String Tests
 * ============================================================================ */

static void test_transfer_type_ascii(void **state)
{
    const char *str = meta_ftp_transfer_type_str(FTP_TYPE_ASCII);
    assert_string_equal(str, "ASCII");
}

static void test_transfer_type_binary(void **state)
{
    const char *str = meta_ftp_transfer_type_str(FTP_TYPE_BINARY);
    assert_string_equal(str, "BINARY");
}

static void test_transfer_type_unknown(void **state)
{
    const char *str = meta_ftp_transfer_type_str((ftp_transfer_type_t)99);
    assert_string_equal(str, "UNKNOWN");
}

/* ============================================================================
 * Transfer Direction String Tests
 * ============================================================================ */

static void test_transfer_dir_download(void **state)
{
    const char *str = meta_ftp_transfer_dir_str(FTP_DIR_DOWNLOAD);
    assert_string_equal(str, "DOWNLOAD");
}

static void test_transfer_dir_upload(void **state)
{
    const char *str = meta_ftp_transfer_dir_str(FTP_DIR_UPLOAD);
    assert_string_equal(str, "UPLOAD");
}

static void test_transfer_dir_unknown(void **state)
{
    const char *str = meta_ftp_transfer_dir_str((ftp_transfer_dir_t)99);
    assert_string_equal(str, "UNKNOWN");
}

/* ============================================================================
 * FTP Extract Tests
 * ============================================================================ */

static void test_ftp_extract_null_output(void **state)
{
    struct ndpi_flow_struct flow;
    int ret;

    memset(&flow, 0, sizeof(flow));
    ret = meta_ftp_extract(&flow, NULL, NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_ftp_extract_with_state(void **state)
{
    struct ndpi_flow_struct flow;
    meta_ftp_state_t src_state;
    meta_ftp_state_t ftp;
    int ret;

    memset(&flow, 0, sizeof(flow));
    memset(&src_state, 0, sizeof(src_state));
    strcpy(src_state.username, "testuser");
    strcpy(src_state.filename, "test.txt");
    src_state.data_channel_port = 49941;
    src_state.transfer_dir = FTP_DIR_DOWNLOAD;

    ret = meta_ftp_extract(&flow, &ftp, &src_state);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_string_equal(ftp.username, "testuser");
    assert_string_equal(ftp.filename, "test.txt");
    assert_int_equal(ftp.data_channel_port, 49941);
    assert_int_equal(ftp.transfer_dir, FTP_DIR_DOWNLOAD);
}

static void test_ftp_extract_without_state(void **state)
{
    struct ndpi_flow_struct flow;
    meta_ftp_state_t ftp;
    int ret;

    memset(&flow, 0, sizeof(flow));
    strcpy(flow.host_server_name, "ftp.example.com");

    ret = meta_ftp_extract(&flow, &ftp, NULL);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_string_equal(ftp.server_id, "ftp.example.com");
}

static void test_ftp_extract_empty_flow(void **state)
{
    struct ndpi_flow_struct flow;
    meta_ftp_state_t ftp;
    int ret;

    memset(&flow, 0, sizeof(flow));
    ret = meta_ftp_extract(&flow, &ftp, NULL);
    assert_int_equal(ret, DPI_SUCCESS);
}

/* ============================================================================
 * JSON Output Tests
 * ============================================================================ */

static void test_ftp_to_json_basic(void **state)
{
    meta_ftp_state_t ftp;
    char buf[1024];
    int ret;

    memset(&ftp, 0, sizeof(ftp));
    strcpy(ftp.username, "testuser");
    strcpy(ftp.filename, "test.txt");
    strcpy(ftp.data_channel_ip, "192.168.1.100");
    ftp.data_channel_port = 49941;
    ftp.file_size = 1024;
    ftp.transfer_dir = FTP_DIR_DOWNLOAD;
    ftp.passive_mode = 1;

    ret = meta_ftp_to_json(&ftp, buf, sizeof(buf));
    assert_true(ret > 0);
    assert_non_null(strstr(buf, "\"type\":\"FTP\""));
    assert_non_null(strstr(buf, "testuser"));
    assert_non_null(strstr(buf, "test.txt"));
    assert_non_null(strstr(buf, "192.168.1.100"));
    assert_non_null(strstr(buf, "DOWNLOAD"));
}

static void test_ftp_to_json_null(void **state)
{
    char buf[1024];
    int ret;

    ret = meta_ftp_to_json(NULL, buf, sizeof(buf));
    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * Process Packet Tests
 * ============================================================================ */

static void test_ftp_process_server_greeting(void **state)
{
    meta_ftp_state_t ftp;
    const char *greeting = "220 FTP Server ready\r\n";
    int ret;

    memset(&ftp, 0, sizeof(ftp));
    ret = meta_ftp_process_packet((const uint8_t *)greeting, strlen(greeting),
                                   false, &ftp);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_string_equal(ftp.server_id, "FTP Server ready");
}

static void test_ftp_process_user(void **state)
{
    meta_ftp_state_t ftp;
    const char *user = "USER testuser\r\n";
    int ret;

    memset(&ftp, 0, sizeof(ftp));
    ret = meta_ftp_process_packet((const uint8_t *)user, strlen(user),
                                   true, &ftp);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_string_equal(ftp.username, "testuser");
}

static void test_ftp_process_login_success(void **state)
{
    meta_ftp_state_t ftp;
    const char *response = "230 User logged in\r\n";
    int ret;

    memset(&ftp, 0, sizeof(ftp));
    ret = meta_ftp_process_packet((const uint8_t *)response, strlen(response),
                                   false, &ftp);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(ftp.login_success, 1);
}

static void test_ftp_process_pasv_response(void **state)
{
    meta_ftp_state_t ftp;
    const char *pasv = "227 Entering Passive Mode (192,168,1,100,195,21)\r\n";
    int ret;

    memset(&ftp, 0, sizeof(ftp));
    ret = meta_ftp_process_packet((const uint8_t *)pasv, strlen(pasv),
                                   false, &ftp);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_string_equal(ftp.data_channel_ip, "192.168.1.100");
    assert_int_equal(ftp.data_channel_port, 49941);
    assert_int_equal(ftp.passive_mode, 1);
}

static void test_ftp_process_port_command(void **state)
{
    meta_ftp_state_t ftp;
    const char *port = "PORT 192,168,1,100,195,21\r\n";
    int ret;

    memset(&ftp, 0, sizeof(ftp));
    ret = meta_ftp_process_packet((const uint8_t *)port, strlen(port),
                                   true, &ftp);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_string_equal(ftp.data_channel_ip, "192.168.1.100");
    assert_int_equal(ftp.data_channel_port, 49941);
    assert_int_equal(ftp.passive_mode, 0);
}

static void test_ftp_process_type_ascii(void **state)
{
    meta_ftp_state_t ftp;
    const char *type = "TYPE A\r\n";
    int ret;

    memset(&ftp, 0, sizeof(ftp));
    ret = meta_ftp_process_packet((const uint8_t *)type, strlen(type),
                                   true, &ftp);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(ftp.transfer_type, FTP_TYPE_ASCII);
}

static void test_ftp_process_type_binary(void **state)
{
    meta_ftp_state_t ftp;
    const char *type = "TYPE I\r\n";
    int ret;

    memset(&ftp, 0, sizeof(ftp));
    ret = meta_ftp_process_packet((const uint8_t *)type, strlen(type),
                                   true, &ftp);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(ftp.transfer_type, FTP_TYPE_BINARY);
}

static void test_ftp_process_retr(void **state)
{
    meta_ftp_state_t ftp;
    const char *retr = "RETR test.txt\r\n";
    int ret;

    memset(&ftp, 0, sizeof(ftp));
    ret = meta_ftp_process_packet((const uint8_t *)retr, strlen(retr),
                                   true, &ftp);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_string_equal(ftp.filename, "test.txt");
    assert_int_equal(ftp.transfer_dir, FTP_DIR_DOWNLOAD);
}

static void test_ftp_process_stor(void **state)
{
    meta_ftp_state_t ftp;
    const char *stor = "STOR upload.txt\r\n";
    int ret;

    memset(&ftp, 0, sizeof(ftp));
    ret = meta_ftp_process_packet((const uint8_t *)stor, strlen(stor),
                                   true, &ftp);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_string_equal(ftp.filename, "upload.txt");
    assert_int_equal(ftp.transfer_dir, FTP_DIR_UPLOAD);
}

static void test_ftp_process_null_payload(void **state)
{
    meta_ftp_state_t ftp;
    int ret;

    memset(&ftp, 0, sizeof(ftp));
    ret = meta_ftp_process_packet(NULL, 0, true, &ftp);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_ftp_process_null_state(void **state)
{
    const char *user = "USER testuser\r\n";
    int ret;

    ret = meta_ftp_process_packet((const uint8_t *)user, strlen(user),
                                   true, NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * Handler Registration Tests
 * ============================================================================ */

static void test_ftp_get_handler(void **state)
{
    const metadata_handler_t *handler = meta_ftp_get_handler();

    assert_non_null(handler);
    assert_string_equal(handler->name, "FTP");
    assert_int_equal(handler->metadata_type, META_TYPE_FTP);
    assert_true(handler->state_size > 0);
    assert_non_null(handler->process_packet);
    assert_non_null(handler->extract);
    assert_non_null(handler->to_json);
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* Transfer type string tests */
        cmocka_unit_test_setup_teardown(test_transfer_type_ascii, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_transfer_type_binary, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_transfer_type_unknown, test_setup, test_teardown),

        /* Transfer direction string tests */
        cmocka_unit_test_setup_teardown(test_transfer_dir_download, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_transfer_dir_upload, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_transfer_dir_unknown, test_setup, test_teardown),

        /* FTP extract tests */
        cmocka_unit_test_setup_teardown(test_ftp_extract_null_output, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ftp_extract_with_state, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ftp_extract_without_state, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ftp_extract_empty_flow, test_setup, test_teardown),

        /* JSON output tests */
        cmocka_unit_test_setup_teardown(test_ftp_to_json_basic, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ftp_to_json_null, test_setup, test_teardown),

        /* Process packet tests */
        cmocka_unit_test_setup_teardown(test_ftp_process_server_greeting, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ftp_process_user, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ftp_process_login_success, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ftp_process_pasv_response, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ftp_process_port_command, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ftp_process_type_ascii, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ftp_process_type_binary, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ftp_process_retr, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ftp_process_stor, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ftp_process_null_payload, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ftp_process_null_state, test_setup, test_teardown),

        /* Handler registration tests */
        cmocka_unit_test_setup_teardown(test_ftp_get_handler, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
