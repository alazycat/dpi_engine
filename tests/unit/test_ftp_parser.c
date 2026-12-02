/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_ftp_parser.c - Unit tests for FTP control line parsers
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>

#include <cmocka.h>

#include "parser/ftp_parser.h"
#include "dpi_errno.h"

static void test_command_retr(void **state)
{
    ftp_cmd_t cmd;
    char filename[256];

    (void)state;

    assert_int_equal(ftp_parse_command("RETR file.zip\r\n", 14, &cmd,
                                       filename, sizeof(filename)),
                     DPI_SUCCESS);
    assert_int_equal(cmd, FTP_CMD_RETR);
    assert_string_equal(filename, "file.zip");
}

static void test_command_stor(void **state)
{
    ftp_cmd_t cmd;
    char filename[256];

    (void)state;

    assert_int_equal(ftp_parse_command("STOR upload.dat\n", 16, &cmd,
                                       filename, sizeof(filename)),
                     DPI_SUCCESS);
    assert_int_equal(cmd, FTP_CMD_STOR);
    assert_string_equal(filename, "upload.dat");
}

static void test_command_filename_with_space(void **state)
{
    ftp_cmd_t cmd;
    char filename[256];

    (void)state;

    assert_int_equal(ftp_parse_command("RETR my report.pdf\r\n", 19, &cmd,
                                       filename, sizeof(filename)),
                     DPI_SUCCESS);
    assert_int_equal(cmd, FTP_CMD_RETR);
    assert_string_equal(filename, "my report.pdf");
}

static void test_command_not_transfer(void **state)
{
    ftp_cmd_t cmd;

    (void)state;

    assert_int_equal(ftp_parse_command("USER alice\r\n", 12, &cmd,
                                       NULL, 0), -DPI_ENOENT);
    assert_int_equal(ftp_parse_command("LIST\r\n", 6, &cmd, NULL, 0),
                     -DPI_ENOENT);
    assert_int_equal(ftp_parse_command("", 0, &cmd, NULL, 0), -DPI_ENOENT);
}

static void test_command_null_args(void **state)
{
    ftp_cmd_t cmd;

    (void)state;

    assert_int_equal(ftp_parse_command(NULL, 5, &cmd, NULL, 0),
                     -DPI_EINVAL);
    assert_int_equal(ftp_parse_command("RETR x", 6, NULL, NULL, 0),
                     -DPI_EINVAL);
}

static void test_port(void **state)
{
    uint16_t port;

    (void)state;

    assert_int_equal(ftp_parse_port("PORT 10,0,0,1,20,5\r\n", 19, &port),
                     DPI_SUCCESS);
    assert_int_equal(port, 20 * 256 + 5);  /* 5125 */
}

static void test_pasv_reply(void **state)
{
    uint16_t port;

    (void)state;

    assert_int_equal(ftp_parse_pasv_reply(
                         "227 Entering Passive Mode (192,168,1,5,196,77)\r\n",
                         48, &port),
                     DPI_SUCCESS);
    assert_int_equal(port, 196 * 256 + 77);  /* 50253 */
}

static void test_pasv_reply_no_parens(void **state)
{
    uint16_t port;

    (void)state;

    /* Some servers omit the parentheses */
    assert_int_equal(ftp_parse_pasv_reply(
                         "227 Entering Passive Mode 192,168,1,5,100,1\r\n",
                         45, &port),
                     DPI_SUCCESS);
    assert_int_equal(port, 100 * 256 + 1);
}

static void test_port_malformed(void **state)
{
    uint16_t port;

    (void)state;

    /* Not a PORT line */
    assert_int_equal(ftp_parse_port("RETR x", 6, &port), -DPI_ENOENT);
    /* Wrong tuple arity */
    assert_int_equal(ftp_parse_port("PORT 10,0,0,1,20\r\n", 18, &port),
                     -DPI_EINVAL);
    /* Out-of-range octet */
    assert_int_equal(ftp_parse_port("PORT 10,0,0,1,999,5\r\n", 21, &port),
                     -DPI_EINVAL);
}

static void test_transfer_size(void **state)
{
    uint64_t size;
    const char *line =
        "150 Opening BINARY mode data connection for "
        "file.zip (12345 bytes)\r\n";

    (void)state;

    assert_int_equal(ftp_parse_transfer_size((const char *)line,
                                             (uint32_t)strlen(line), &size),
                     DPI_SUCCESS);
    assert_int_equal(size, 12345);
}

static void test_transfer_size_missing(void **state)
{
    uint64_t size;
    const char *no_hint = "150 Opening BINARY mode data connection\r\n";
    const char *not_150 = "226 Transfer complete\r\n";

    (void)state;

    /* No size hint */
    assert_int_equal(ftp_parse_transfer_size((const char *)no_hint,
                                             (uint32_t)strlen(no_hint),
                                             &size),
                     -DPI_ENOENT);
    /* Not a 150 reply */
    assert_int_equal(ftp_parse_transfer_size((const char *)not_150,
                                             (uint32_t)strlen(not_150),
                                             &size),
                     -DPI_ENOENT);
}

static void test_command_lowercase(void **state)
{
    ftp_cmd_t cmd;
    char filename[256];

    (void)state;

    assert_int_equal(ftp_parse_command("retr lower.zip\r\n", 16, &cmd,
                                       filename, sizeof(filename)),
                     DPI_SUCCESS);
    assert_int_equal(cmd, FTP_CMD_RETR);
    assert_string_equal(filename, "lower.zip");
}

static void test_command_no_argument(void **state)
{
    ftp_cmd_t cmd;
    char filename[256];

    (void)state;

    /* Command without an argument: parses, filename empty */
    assert_int_equal(ftp_parse_command("RETR\r\n", 6, &cmd,
                                       filename, sizeof(filename)),
                     DPI_SUCCESS);
    assert_int_equal(cmd, FTP_CMD_RETR);
    assert_int_equal(filename[0], '\0');

    assert_int_equal(ftp_parse_command("STOR \r\n", 7, &cmd,
                                       filename, sizeof(filename)),
                     DPI_SUCCESS);
    assert_int_equal(cmd, FTP_CMD_STOR);
    assert_int_equal(filename[0], '\0');
}

static void test_command_filename_out_capacity(void **state)
{
    ftp_cmd_t cmd;
    char filename[8];
    size_t i;

    (void)state;

    /* Filename longer than the output buffer: truncated, NUL-safe */
    assert_int_equal(ftp_parse_command("RETR ", 5, &cmd, filename,
                                       sizeof(filename)),
                     DPI_SUCCESS);
    for (i = 0; i < 64; i++) {
        assert_int_equal(ftp_parse_command(
                             "RETR aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                             "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n",
                             130, &cmd, filename, sizeof(filename)),
                         DPI_SUCCESS);
    }
    assert_int_equal(strlen(filename), sizeof(filename) - 1);
    assert_int_equal(filename[sizeof(filename) - 1], '\0');
}

static void test_command_filename_size_one(void **state)
{
    ftp_cmd_t cmd;
    char one[1];

    (void)state;

    assert_int_equal(ftp_parse_command("RETR file\r\n", 11, &cmd,
                                       one, sizeof(one)),
                     DPI_SUCCESS);
    assert_int_equal(one[0], '\0');
}

static void test_command_prefix_lookalikes(void **state)
{
    ftp_cmd_t cmd;
    char filename[256];

    (void)state;

    /* Bare "RETR" with no argument and no line ending: valid command */
    assert_int_equal(ftp_parse_command("RETR", 4, &cmd, filename,
                                       sizeof(filename)),
                     DPI_SUCCESS);
    assert_int_equal(cmd, FTP_CMD_RETR);
    assert_int_equal(filename[0], '\0');

    /* Same for STORX/RETRX (5th char is not a separator) */
    assert_int_equal(ftp_parse_command("RETRX file", 10, &cmd, NULL, 0),
                     -DPI_ENOENT);
    assert_int_equal(ftp_parse_command("STORE file", 10, &cmd, NULL, 0),
                     -DPI_ENOENT);
}

static void test_port_parenthesised(void **state)
{
    uint16_t port;

    (void)state;

    /* Rare but seen in the wild: PORT with a parenthesised tuple */
    assert_int_equal(ftp_parse_port("PORT (1,2,3,4,5,6)\r\n", 19, &port),
                     DPI_SUCCESS);
    assert_int_equal(port, 5 * 256 + 6);
}

static void test_tuple_trailing_junk(void **state)
{
    uint16_t port;

    (void)state;

    /* Trailing characters after the tuple do not affect the port */
    assert_int_equal(ftp_parse_pasv_reply(
                         "227 Entering Passive Mode (10,0,0,1,20,5)9\r\n",
                         43, &port),
                     DPI_SUCCESS);
    assert_int_equal(port, 20 * 256 + 5);
}

static void test_pasv_no_tuple(void **state)
{
    uint16_t port;

    (void)state;

    assert_int_equal(ftp_parse_pasv_reply("227 Entering Passive Mode\r\n",
                                          27, &port),
                     -DPI_EINVAL);
    assert_int_equal(ftp_parse_pasv_reply(NULL, 3, &port), -DPI_EINVAL);
}

static void test_reply_prefix_lookalikes(void **state)
{
    uint16_t port;
    uint64_t size;

    (void)state;

    /* 4-digit replies sharing a 3-digit prefix must not parse */
    assert_int_equal(ftp_parse_pasv_reply(
                         "2277 x (10,0,0,1,20,5)\r\n", 24, &port),
                     -DPI_ENOENT);
    assert_int_equal(ftp_parse_transfer_size(
                         "1500 (12345 bytes)\r\n", 20, &size),
                     -DPI_ENOENT);
    /* A legitimate 227 still parses */
    assert_int_equal(ftp_parse_pasv_reply(
                         "227 (10,0,0,1,20,5)\r\n", 21, &port),
                     DPI_SUCCESS);
}

static void test_transfer_size_zero(void **state)
{
    uint64_t size;
    const char *line = "150 Opening data connection (0 bytes)\r\n";

    (void)state;

    assert_int_equal(ftp_parse_transfer_size((const char *)line,
                                             (uint32_t)strlen(line), &size),
                     DPI_SUCCESS);
    assert_int_equal(size, 0);
}

static void test_transfer_size_multiple_parens(void **state)
{
    uint64_t size;
    const char *line = "150 OK (ignored) (5 bytes)\r\n";

    (void)state;

    /* The last '(' on the line wins */
    assert_int_equal(ftp_parse_transfer_size((const char *)line,
                                             (uint32_t)strlen(line), &size),
                     DPI_SUCCESS);
    assert_int_equal(size, 5);
}

static void test_transfer_size_large(void **state)
{
    uint64_t size;
    const char *line =
        "150 Opening data connection for big.bin "
        "(18446744073709551615 bytes)\r\n";

    (void)state;

    assert_int_equal(ftp_parse_transfer_size((const char *)line,
                                             (uint32_t)strlen(line), &size),
                     DPI_SUCCESS);
    assert_true(size > 1000000000ULL);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_command_retr),
        cmocka_unit_test(test_command_stor),
        cmocka_unit_test(test_command_filename_with_space),
        cmocka_unit_test(test_command_not_transfer),
        cmocka_unit_test(test_command_null_args),
        cmocka_unit_test(test_command_lowercase),
        cmocka_unit_test(test_command_no_argument),
        cmocka_unit_test(test_command_filename_out_capacity),
        cmocka_unit_test(test_command_filename_size_one),
        cmocka_unit_test(test_command_prefix_lookalikes),
        cmocka_unit_test(test_port),
        cmocka_unit_test(test_port_parenthesised),
        cmocka_unit_test(test_pasv_reply),
        cmocka_unit_test(test_pasv_reply_no_parens),
        cmocka_unit_test(test_pasv_no_tuple),
        cmocka_unit_test(test_tuple_trailing_junk),
        cmocka_unit_test(test_port_malformed),
        cmocka_unit_test(test_reply_prefix_lookalikes),
        cmocka_unit_test(test_transfer_size),
        cmocka_unit_test(test_transfer_size_zero),
        cmocka_unit_test(test_transfer_size_multiple_parens),
        cmocka_unit_test(test_transfer_size_large),
        cmocka_unit_test(test_transfer_size_missing),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
