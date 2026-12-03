/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_ftp_file_handler.c - Unit tests for the FTP file handlers
 *
 * Covers the control→data correlation: control-channel observation
 * publishes the port map, the FTP-DATA handler consumes it.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>

#include <cmocka.h>

#include <ndpi/ndpi_api.h>

#include "filexfer/ftp_file_handler.h"
#include "filexfer/file_protocol_handler.h"
#include "dpi_ip_types.h"
#include "dpi_errno.h"

/* Mock flow entries (ports are network byte order) */
static struct dpi_flow_entry mk_control_flow(void)
{
    struct dpi_flow_entry flow = {0};

    flow.protocol_id = NDPI_PROTOCOL_FTP_CONTROL;
    flow.key.src_port = htons(51000);
    flow.key.dst_port = htons(21);
    return flow;
}

/* Control flow from a specific IPv4 client (host-order address) */
static struct dpi_flow_entry mk_control_flow4(uint32_t client_ip)
{
    struct dpi_flow_entry flow = mk_control_flow();

    flow.key.src_ip.family = DPI_IP_FAMILY_IPV4;
    flow.key.src_ip.v4 = htonl(client_ip);
    return flow;
}

static struct dpi_flow_entry mk_data_flow(uint16_t host_port)
{
    struct dpi_flow_entry flow = {0};

    flow.protocol_id = NDPI_PROTOCOL_FTP_DATA;
    /* Server listening port on one side of the data connection */
    flow.key.src_port = htons(host_port);
    flow.key.dst_port = htons(51001);
    return flow;
}

/* Data flow from a specific IPv4 client (host-order address) */
static struct dpi_flow_entry mk_data_flow4(uint16_t host_port, uint32_t client_ip)
{
    struct dpi_flow_entry flow = mk_data_flow(host_port);

    flow.key.src_ip.family = DPI_IP_FAMILY_IPV4;
    flow.key.src_ip.v4 = htonl(client_ip);
    return flow;
}

/* --- Control observation builds a pending entry ------------------------ */

static void test_observe_pasv_retr(void **state)
{
    const file_protocol_handler_t *ctl = ftp_control_file_handler_get();
    const file_protocol_handler_t *data = ftp_data_file_handler_get();
    struct dpi_flow_entry control = mk_control_flow();
    struct dpi_flow_entry data_flow = mk_data_flow(50253);
    file_transfer_response_info_t info;
    const char *pasv = "227 Entering Passive Mode (192,168,1,5,196,77)\r\n";
    const char *retr = "RETR report.pdf\r\n";
    const char *reply150 =
        "150 Opening BINARY mode data connection for report.pdf "
        "(2048 bytes)\r\n";

    (void)state;

    /* Control flow never starts a transfer directly */
    assert_false(ctl->is_file_response_start(&control,
                                             (const uint8_t *)pasv, 10));

    /* Observe: PASV port announcement, RETR, 150 size hint */
    ctl->observe_packet(&control, (const uint8_t *)pasv,
                        (uint32_t)strlen(pasv));
    ctl->observe_packet(&control, (const uint8_t *)retr,
                        (uint32_t)strlen(retr));
    ctl->observe_packet(&control, (const uint8_t *)reply150,
                        (uint32_t)strlen(reply150));

    /* Data connection with the announced port starts a transfer */
    assert_true(data->is_file_response_start(&data_flow,
                                             (const uint8_t *)"PK", 2));
    assert_int_equal(data->parse_file_response(&data_flow,
                                               (const uint8_t *)"PK", 2,
                                               &info),
                     DPI_SUCCESS);
    assert_int_equal(info.direction, FILE_DIR_DOWNLOAD);
    assert_string_equal(info.filename, "report.pdf");
    assert_int_equal(info.expected_size, 2048);
    assert_true(info.has_expected_size);
    assert_false(info.is_chunked);
    assert_int_equal(info.body_offset, 0);

    /* Entry consumed: a second data flow on the same port does not */
    assert_false(data->is_file_response_start(&data_flow,
                                              (const uint8_t *)"PK", 2));
}

static void test_observe_port_stor(void **state)
{
    const file_protocol_handler_t *ctl = ftp_control_file_handler_get();
    const file_protocol_handler_t *data = ftp_data_file_handler_get();
    struct dpi_flow_entry control = mk_control_flow();
    struct dpi_flow_entry data_flow = mk_data_flow(5125);
    file_transfer_response_info_t info;
    const char *port = "PORT 10,0,0,1,20,5\r\n";
    const char *stor = "STOR backup.tar\r\n";

    (void)state;

    ctl->observe_packet(&control, (const uint8_t *)port,
                        (uint32_t)strlen(port));
    ctl->observe_packet(&control, (const uint8_t *)stor,
                        (uint32_t)strlen(stor));

    assert_true(data->is_file_response_start(&data_flow,
                                             (const uint8_t *)"xx", 2));
    assert_int_equal(data->parse_file_response(&data_flow,
                                               (const uint8_t *)"xx", 2,
                                               &info),
                     DPI_SUCCESS);
    assert_int_equal(info.direction, FILE_DIR_UPLOAD);
    assert_string_equal(info.filename, "backup.tar");
    /* No 150 seen: no size hint, flow-end finalises */
    assert_false(info.has_expected_size);
    assert_int_equal(info.expected_size, 0);
}

static void test_data_flow_no_pending_entry(void **state)
{
    const file_protocol_handler_t *data = ftp_data_file_handler_get();
    struct dpi_flow_entry data_flow = mk_data_flow(60000);

    (void)state;

    /* No control-channel announcement for this port */
    assert_false(data->is_file_response_start(&data_flow,
                                              (const uint8_t *)"xx", 2));
    assert_int_equal(data->parse_file_response(&data_flow,
                                               (const uint8_t *)"xx", 2,
                                               NULL),
                     -DPI_EINVAL);
}

static void test_observe_trailing_line_without_lf(void **state)
{
    const file_protocol_handler_t *ctl = ftp_control_file_handler_get();
    const file_protocol_handler_t *data = ftp_data_file_handler_get();
    struct dpi_flow_entry control = mk_control_flow();
    struct dpi_flow_entry data_flow = mk_data_flow(5003);
    file_transfer_response_info_t info;
    /* PASV announcement, then a RETR command without trailing CRLF
     * (packet boundary mid-line) */
    const char *pasv = "227 Entering Passive Mode (10,0,0,1,19,139)\r\n";
    const char *retr = "RETR last.bin";

    (void)state;

    ctl->observe_packet(&control, (const uint8_t *)pasv,
                        (uint32_t)strlen(pasv));
    ctl->observe_packet(&control, (const uint8_t *)retr,
                        (uint32_t)strlen(retr));

    assert_true(data->is_file_response_start(&data_flow,
                                             (const uint8_t *)"d", 1));
    assert_int_equal(data->parse_file_response(&data_flow,
                                               (const uint8_t *)"d", 1,
                                               &info),
                     DPI_SUCCESS);
    assert_string_equal(info.filename, "last.bin");
    assert_int_equal(info.direction, FILE_DIR_DOWNLOAD);
}

/* --- Concurrent control connections are isolated ----------------------- */

static void test_concurrent_controls_no_crosstalk(void **state)
{
    const file_protocol_handler_t *ctl = ftp_control_file_handler_get();
    const file_protocol_handler_t *data = ftp_data_file_handler_get();
    struct dpi_flow_entry ctl_a = mk_control_flow4(0x0A000001); /* 10.0.0.1 */
    struct dpi_flow_entry ctl_b = mk_control_flow4(0x0A000002); /* 10.0.0.2 */
    struct dpi_flow_entry data_a = mk_data_flow4(51001, 0x0A000001);
    struct dpi_flow_entry data_b = mk_data_flow4(51002, 0x0A000002);
    file_transfer_response_info_t info;
    const char *port_a = "PORT 10,0,0,1,199,57\r\n";   /* 51001 */
    const char *port_b = "PORT 10,0,0,2,199,58\r\n";   /* 51002 */
    const char *retr_a = "RETR a.zip\r\n";
    const char *retr_b = "RETR b.zip\r\n";

    (void)state;

    /* Interleaved announcements: B's PORT lands between A's PORT and
     * A's RETR — the old global-pending model would bind A's command
     * to B's port */
    ctl->observe_packet(&ctl_a, (const uint8_t *)port_a,
                        (uint32_t)strlen(port_a));
    ctl->observe_packet(&ctl_b, (const uint8_t *)port_b,
                        (uint32_t)strlen(port_b));
    ctl->observe_packet(&ctl_a, (const uint8_t *)retr_a,
                        (uint32_t)strlen(retr_a));
    ctl->observe_packet(&ctl_b, (const uint8_t *)retr_b,
                        (uint32_t)strlen(retr_b));

    /* Each data flow gets its own connection's file */
    assert_true(data->is_file_response_start(&data_a,
                                             (const uint8_t *)"ZA", 2));
    assert_int_equal(data->parse_file_response(&data_a,
                                               (const uint8_t *)"ZA", 2,
                                               &info), DPI_SUCCESS);
    assert_string_equal(info.filename, "a.zip");

    assert_true(data->is_file_response_start(&data_b,
                                             (const uint8_t *)"ZB", 2));
    assert_int_equal(data->parse_file_response(&data_b,
                                               (const uint8_t *)"ZB", 2,
                                               &info), DPI_SUCCESS);
    assert_string_equal(info.filename, "b.zip");
}

static void test_size_reply_scoped_to_owner(void **state)
{
    const file_protocol_handler_t *ctl = ftp_control_file_handler_get();
    const file_protocol_handler_t *data = ftp_data_file_handler_get();
    /* Fresh owner addresses: the port map is process-global and other
     * tests in this binary may have left entries behind */
    struct dpi_flow_entry ctl_a = mk_control_flow4(0x0A000004); /* 10.0.0.4 */
    struct dpi_flow_entry ctl_b = mk_control_flow4(0x0A000005); /* 10.0.0.5 */
    struct dpi_flow_entry data_a = mk_data_flow4(52001, 0x0A000004);
    struct dpi_flow_entry data_b = mk_data_flow4(52002, 0x0A000005);
    file_transfer_response_info_t info;
    const char *pasv_a = "227 Entering Passive Mode (10,0,0,4,203,33)\r\n";
    const char *pasv_b = "227 Entering Passive Mode (10,0,0,5,203,34)\r\n";
    const char *retr_a = "RETR small.bin\r\n";
    const char *retr_b = "RETR big.bin\r\n";
    const char *reply150_b =
        "150 Opening BINARY mode data connection for big.bin "
        "(65536 bytes)\r\n";

    (void)state;

    ctl->observe_packet(&ctl_a, (const uint8_t *)pasv_a,
                        (uint32_t)strlen(pasv_a));
    ctl->observe_packet(&ctl_b, (const uint8_t *)pasv_b,
                        (uint32_t)strlen(pasv_b));
    ctl->observe_packet(&ctl_a, (const uint8_t *)retr_a,
                        (uint32_t)strlen(retr_a));
    ctl->observe_packet(&ctl_b, (const uint8_t *)retr_b,
                        (uint32_t)strlen(retr_b));
    /* B's 150 arrives last: it must attach to B's entry only */
    ctl->observe_packet(&ctl_b, (const uint8_t *)reply150_b,
                        (uint32_t)strlen(reply150_b));

    assert_int_equal(data->parse_file_response(&data_b,
                                               (const uint8_t *)"x", 1,
                                               &info), DPI_SUCCESS);
    assert_string_equal(info.filename, "big.bin");
    assert_int_equal(info.expected_size, 65536);
    assert_true(info.has_expected_size);

    /* A's entry untouched by B's size reply */
    assert_int_equal(data->parse_file_response(&data_a,
                                               (const uint8_t *)"x", 1,
                                               &info), DPI_SUCCESS);
    assert_string_equal(info.filename, "small.bin");
    assert_false(info.has_expected_size);
    assert_int_equal(info.expected_size, 0);
}

static void test_same_port_different_clients(void **state)
{
    const file_protocol_handler_t *ctl = ftp_control_file_handler_get();
    const file_protocol_handler_t *data = ftp_data_file_handler_get();
    struct dpi_flow_entry ctl_a = mk_control_flow4(0x0A000006); /* 10.0.0.6 */
    struct dpi_flow_entry ctl_c = mk_control_flow4(0x0A000007); /* 10.0.0.7 */
    file_transfer_response_info_t info;
    /* Both clients announce the same data port (e.g. fixed NAT rule);
     * 207*256+8 = 53000 */
    struct dpi_flow_entry data_a = mk_data_flow4(53000, 0x0A000006);
    struct dpi_flow_entry data_c = mk_data_flow4(53000, 0x0A000007);
    const char *port_a = "PORT 10,0,0,6,207,8\r\n";    /* 53000 */
    const char *port_c = "PORT 10,0,0,7,207,8\r\n";
    const char *retr_a = "RETR mine.bin\r\n";
    const char *retr_c = "RETR theirs.bin\r\n";

    (void)state;

    ctl->observe_packet(&ctl_a, (const uint8_t *)port_a,
                        (uint32_t)strlen(port_a));
    ctl->observe_packet(&ctl_c, (const uint8_t *)port_c,
                        (uint32_t)strlen(port_c));
    ctl->observe_packet(&ctl_a, (const uint8_t *)retr_a,
                        (uint32_t)strlen(retr_a));
    ctl->observe_packet(&ctl_c, (const uint8_t *)retr_c,
                        (uint32_t)strlen(retr_c));

    /* Port alone is ambiguous; the owner address disambiguates */
    assert_int_equal(data->parse_file_response(&data_a,
                                               (const uint8_t *)"x", 1,
                                               &info), DPI_SUCCESS);
    assert_string_equal(info.filename, "mine.bin");

    assert_int_equal(data->parse_file_response(&data_c,
                                               (const uint8_t *)"x", 1,
                                               &info), DPI_SUCCESS);
    assert_string_equal(info.filename, "theirs.bin");
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_observe_pasv_retr),
        cmocka_unit_test(test_observe_port_stor),
        cmocka_unit_test(test_data_flow_no_pending_entry),
        cmocka_unit_test(test_observe_trailing_line_without_lf),
        cmocka_unit_test(test_concurrent_controls_no_crosstalk),
        cmocka_unit_test(test_size_reply_scoped_to_owner),
        cmocka_unit_test(test_same_port_different_clients),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
