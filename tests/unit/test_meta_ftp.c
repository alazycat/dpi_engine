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

#include "include/dpi_types.h"
#include "metadata/meta_ftp.h"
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
 * PASV Parsing Tests
 * ============================================================================ */

static void test_parse_pasv_standard(void **state)
{
    const char *response = "227 Entering Passive Mode (192,168,1,100,195,21)";
    char ip[64];
    uint16_t port;
    int ret;

    ret = meta_ftp_parse_pasv(response, ip, sizeof(ip), &port);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_string_equal(ip, "192.168.1.100");
    assert_int_equal(port, 49941);  /* 195 * 256 + 21 = 49941 */
}

static void test_parse_pasv_alternative_format(void **state)
{
    const char *response = "227 =192,168,1,100,195,21";
    char ip[64];
    uint16_t port;
    int ret;

    ret = meta_ftp_parse_pasv(response, ip, sizeof(ip), &port);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_string_equal(ip, "192.168.1.100");
    assert_int_equal(port, 49941);
}

static void test_parse_pasv_null_response(void **state)
{
    char ip[64];
    uint16_t port;
    int ret;

    ret = meta_ftp_parse_pasv(NULL, ip, sizeof(ip), &port);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_parse_pasv_null_ip(void **state)
{
    const char *response = "227 Entering Passive Mode (192,168,1,100,195,21)";
    uint16_t port;
    int ret;

    ret = meta_ftp_parse_pasv(response, NULL, 0, &port);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_parse_pasv_null_port(void **state)
{
    const char *response = "227 Entering Passive Mode (192,168,1,100,195,21)";
    char ip[64];
    int ret;

    ret = meta_ftp_parse_pasv(response, ip, sizeof(ip), NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_parse_pasv_invalid_format(void **state)
{
    const char *response = "227 Invalid response";
    char ip[64];
    uint16_t port;
    int ret;

    ret = meta_ftp_parse_pasv(response, ip, sizeof(ip), &port);
    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * PORT Parsing Tests
 * ============================================================================ */

static void test_parse_port_standard(void **state)
{
    const char *command = "PORT 192,168,1,100,195,21";
    char ip[64];
    uint16_t port;
    int ret;

    ret = meta_ftp_parse_port(command, ip, sizeof(ip), &port);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_string_equal(ip, "192.168.1.100");
    assert_int_equal(port, 49941);
}

static void test_parse_port_null_command(void **state)
{
    char ip[64];
    uint16_t port;
    int ret;

    ret = meta_ftp_parse_port(NULL, ip, sizeof(ip), &port);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_parse_port_invalid_format(void **state)
{
    const char *command = "PORT invalid";
    char ip[64];
    uint16_t port;
    int ret;

    ret = meta_ftp_parse_port(command, ip, sizeof(ip), &port);
    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * Transfer Type String Tests
 * ============================================================================ */

static void test_transfer_type_ascii(void **state)
{
    const char *str = meta_ftp_transfer_type_str(DPI_FTP_TYPE_ASCII);
    assert_string_equal(str, "ASCII");
}

static void test_transfer_type_binary(void **state)
{
    const char *str = meta_ftp_transfer_type_str(DPI_FTP_TYPE_BINARY);
    assert_string_equal(str, "BINARY");
}

static void test_transfer_type_unknown(void **state)
{
    const char *str = meta_ftp_transfer_type_str((enum dpi_ftp_transfer_type)99);
    assert_string_equal(str, "UNKNOWN");
}

/* ============================================================================
 * Transfer Direction String Tests
 * ============================================================================ */

static void test_transfer_dir_download(void **state)
{
    const char *str = meta_ftp_transfer_dir_str(DPI_FTP_DIR_DOWNLOAD);
    assert_string_equal(str, "DOWNLOAD");
}

static void test_transfer_dir_upload(void **state)
{
    const char *str = meta_ftp_transfer_dir_str(DPI_FTP_DIR_UPLOAD);
    assert_string_equal(str, "UPLOAD");
}

static void test_transfer_dir_unknown(void **state)
{
    const char *str = meta_ftp_transfer_dir_str((enum dpi_ftp_transfer_dir)99);
    assert_string_equal(str, "UNKNOWN");
}

/* ============================================================================
 * FTP Extract Tests
 * ============================================================================ */

static void test_ftp_extract_null_flow(void **state)
{
    struct dpi_meta_ftp ftp;
    int ret;

    ret = meta_ftp_extract(NULL, &ftp);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_ftp_extract_null_output(void **state)
{
    struct ndpi_flow_struct flow;
    int ret;

    memset(&flow, 0, sizeof(flow));
    ret = meta_ftp_extract(&flow, NULL);
    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_ftp_extract_empty_flow(void **state)
{
    struct ndpi_flow_struct flow;
    struct dpi_meta_ftp ftp;
    int ret;

    memset(&flow, 0, sizeof(flow));
    ret = meta_ftp_extract(&flow, &ftp);
    assert_int_equal(ret, DPI_SUCCESS);
}

static void test_ftp_has_data_null(void **state)
{
    bool has = meta_ftp_has_data(NULL);
    assert_false(has);
}

static void test_ftp_has_data_with_server_name(void **state)
{
    struct ndpi_flow_struct flow;

    memset(&flow, 0, sizeof(flow));
    strcpy(flow.host_server_name, "ftp.example.com");

    bool has = meta_ftp_has_data(&flow);
    assert_true(has);
}

/* ============================================================================
 * JSON Output Tests
 * ============================================================================ */

static void test_ftp_to_json_basic(void **state)
{
    struct dpi_meta_ftp ftp;
    char buf[1024];
    int ret;

    memset(&ftp, 0, sizeof(ftp));
    strcpy(ftp.username, "testuser");
    strcpy(ftp.filename, "test.txt");
    strcpy(ftp.data_channel_ip, "192.168.1.100");
    ftp.data_channel_port = 49941;
    ftp.file_size = 1024;
    ftp.transfer_dir = DPI_FTP_DIR_DOWNLOAD;
    ftp.passive_mode = 1;
    ftp.hdr.timestamp = 1700000000;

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
 * Log Output Tests
 * ============================================================================ */

static void test_ftp_to_log_basic(void **state)
{
    struct dpi_meta_ftp ftp;
    char buf[1024];
    int ret;

    memset(&ftp, 0, sizeof(ftp));
    strcpy(ftp.username, "testuser");
    strcpy(ftp.filename, "test.txt");
    ftp.file_size = 1024;
    ftp.transfer_dir = DPI_FTP_DIR_UPLOAD;
    strcpy(ftp.data_channel_ip, "192.168.1.100");
    ftp.data_channel_port = 49941;
    ftp.hdr.timestamp = 1700000000;

    ret = meta_ftp_to_log(&ftp, buf, sizeof(buf));
    assert_true(ret > 0);
    assert_non_null(strstr(buf, "FTP"));
    assert_non_null(strstr(buf, "testuser"));
    assert_non_null(strstr(buf, "test.txt"));
    assert_non_null(strstr(buf, "UPLOAD"));
}

/* ============================================================================
 * Process Packet Tests
 * ============================================================================ */

static void test_ftp_process_server_greeting(void **state)
{
    struct dpi_meta_ftp ftp;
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
    struct dpi_meta_ftp ftp;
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
    struct dpi_meta_ftp ftp;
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
    struct dpi_meta_ftp ftp;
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
    struct dpi_meta_ftp ftp;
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
    struct dpi_meta_ftp ftp;
    const char *type = "TYPE A\r\n";
    int ret;

    memset(&ftp, 0, sizeof(ftp));
    ret = meta_ftp_process_packet((const uint8_t *)type, strlen(type),
                                   true, &ftp);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(ftp.transfer_type, DPI_FTP_TYPE_ASCII);
}

static void test_ftp_process_type_binary(void **state)
{
    struct dpi_meta_ftp ftp;
    const char *type = "TYPE I\r\n";
    int ret;

    memset(&ftp, 0, sizeof(ftp));
    ret = meta_ftp_process_packet((const uint8_t *)type, strlen(type),
                                   true, &ftp);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_int_equal(ftp.transfer_type, DPI_FTP_TYPE_BINARY);
}

static void test_ftp_process_retr(void **state)
{
    struct dpi_meta_ftp ftp;
    const char *retr = "RETR test.txt\r\n";
    int ret;

    memset(&ftp, 0, sizeof(ftp));
    ret = meta_ftp_process_packet((const uint8_t *)retr, strlen(retr),
                                   true, &ftp);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_string_equal(ftp.filename, "test.txt");
    assert_int_equal(ftp.transfer_dir, DPI_FTP_DIR_DOWNLOAD);
}

static void test_ftp_process_stor(void **state)
{
    struct dpi_meta_ftp ftp;
    const char *stor = "STOR upload.txt\r\n";
    int ret;

    memset(&ftp, 0, sizeof(ftp));
    ret = meta_ftp_process_packet((const uint8_t *)stor, strlen(stor),
                                   true, &ftp);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_string_equal(ftp.filename, "upload.txt");
    assert_int_equal(ftp.transfer_dir, DPI_FTP_DIR_UPLOAD);
}

static void test_ftp_process_null_payload(void **state)
{
    struct dpi_meta_ftp ftp;
    int ret;

    memset(&ftp, 0, sizeof(ftp));
    ret = meta_ftp_process_packet(NULL, 0, true, &ftp);
    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* PASV parsing tests */
        cmocka_unit_test_setup_teardown(test_parse_pasv_standard, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_pasv_alternative_format, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_pasv_null_response, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_pasv_null_ip, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_pasv_null_port, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_pasv_invalid_format, test_setup, test_teardown),

        /* PORT parsing tests */
        cmocka_unit_test_setup_teardown(test_parse_port_standard, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_port_null_command, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_parse_port_invalid_format, test_setup, test_teardown),

        /* Transfer type string tests */
        cmocka_unit_test_setup_teardown(test_transfer_type_ascii, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_transfer_type_binary, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_transfer_type_unknown, test_setup, test_teardown),

        /* Transfer direction string tests */
        cmocka_unit_test_setup_teardown(test_transfer_dir_download, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_transfer_dir_upload, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_transfer_dir_unknown, test_setup, test_teardown),

        /* FTP extract tests */
        cmocka_unit_test_setup_teardown(test_ftp_extract_null_flow, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ftp_extract_null_output, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ftp_extract_empty_flow, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ftp_has_data_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ftp_has_data_with_server_name, test_setup, test_teardown),

        /* JSON output tests */
        cmocka_unit_test_setup_teardown(test_ftp_to_json_basic, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ftp_to_json_null, test_setup, test_teardown),

        /* Log output tests */
        cmocka_unit_test_setup_teardown(test_ftp_to_log_basic, test_setup, test_teardown),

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
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}