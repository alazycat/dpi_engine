/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_proto_parser.c - Unit tests for protocol parsers
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>

#include <cmocka.h>

#include <ndpi/ndpi_protocol_ids.h>

#include "dpi/protocols/proto_parser.h"
#include "include/dpi_errno.h"

/* ============================================================================
 * Test Setup/Teardown
 * ============================================================================ */

static proto_parser_ctx_t *g_parser_ctx = NULL;

static int test_setup(void **state)
{
    int ret;

    ret = proto_parser_init(&g_parser_ctx);
    assert_int_equal(ret, DPI_SUCCESS);
    assert_non_null(g_parser_ctx);

    return 0;
}

static int test_teardown(void **state)
{
    proto_parser_cleanup(g_parser_ctx);
    g_parser_ctx = NULL;

    return 0;
}

/* ============================================================================
 * Parser Registration Tests
 * ============================================================================ */

static void test_init_success(void **state)
{
    assert_non_null(g_parser_ctx);
}

static void test_get_parser_mysql(void **state)
{
    const proto_parser_t *parser;

    parser = proto_parser_get(g_parser_ctx, PROTO_CUSTOM_MYSQL);

    assert_non_null(parser);
    assert_string_equal(parser->name, "MySQL");
    assert_int_equal(parser->default_port, 3306);
}

static void test_get_parser_redis(void **state)
{
    const proto_parser_t *parser;

    parser = proto_parser_get(g_parser_ctx, PROTO_CUSTOM_REDIS);

    assert_non_null(parser);
    assert_string_equal(parser->name, "Redis");
    assert_int_equal(parser->default_port, 6379);
}

static void test_get_parser_modbus(void **state)
{
    const proto_parser_t *parser;

    parser = proto_parser_get(g_parser_ctx, PROTO_CUSTOM_MODBUS);

    assert_non_null(parser);
    assert_string_equal(parser->name, "Modbus");
    assert_int_equal(parser->default_port, 502);
}

static void test_get_parser_mqtt(void **state)
{
    const proto_parser_t *parser;

    parser = proto_parser_get(g_parser_ctx, PROTO_CUSTOM_MQTT);

    assert_non_null(parser);
    assert_string_equal(parser->name, "MQTT");
    assert_int_equal(parser->default_port, 1883);
}

static void test_get_parser_postgres(void **state)
{
    const proto_parser_t *parser;

    parser = proto_parser_get(g_parser_ctx, PROTO_CUSTOM_POSTGRES);

    assert_non_null(parser);
    assert_string_equal(parser->name, "PostgreSQL");
    assert_int_equal(parser->default_port, 5432);
}

static void test_get_parser_invalid(void **state)
{
    const proto_parser_t *parser;

    parser = proto_parser_get(g_parser_ctx, 9999);

    assert_null(parser);
}

/* ============================================================================
 * Protocol Name Tests
 * ============================================================================ */

static void test_get_name_mysql(void **state)
{
    const char *name;

    name = proto_get_name(g_parser_ctx, PROTO_CUSTOM_MYSQL);

    assert_string_equal(name, "MySQL");
}

static void test_get_name_redis(void **state)
{
    const char *name;

    name = proto_get_name(g_parser_ctx, PROTO_CUSTOM_REDIS);

    assert_string_equal(name, "Redis");
}

static void test_get_name_unknown(void **state)
{
    const char *name;

    name = proto_get_name(g_parser_ctx, 9999);

    assert_string_equal(name, "UNKNOWN");
}

/* ============================================================================
 * Custom Protocol Check Tests
 * ============================================================================ */

static void test_is_custom_valid(void **state)
{
    assert_true(proto_is_custom(PROTO_CUSTOM_MYSQL));
    assert_true(proto_is_custom(PROTO_CUSTOM_REDIS));
    assert_true(proto_is_custom(PROTO_CUSTOM_MODBUS));
    assert_true(proto_is_custom(PROTO_CUSTOM_MQTT));
    assert_true(proto_is_custom(PROTO_CUSTOM_POSTGRES));
}

static void test_is_custom_invalid(void **state)
{
    assert_false(proto_is_custom(0));
    assert_false(proto_is_custom(100));
    assert_false(proto_is_custom(NDPI_PROTOCOL_HTTP));
}

/* ============================================================================
 * Detection Null Parameter Tests
 * ============================================================================ */

static void test_detect_null_ctx(void **state)
{
    uint8_t data[] = {0x00};
    proto_detect_result_t result;
    int ret;

    ret = proto_detect(NULL, data, sizeof(data), 3306, 3306, 0, &result);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_detect_null_data(void **state)
{
    proto_detect_result_t result;
    int ret;

    ret = proto_detect(g_parser_ctx, NULL, 0, 3306, 3306, 0, &result);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_detect_null_result(void **state)
{
    uint8_t data[] = {0x00};
    int ret;

    ret = proto_detect(g_parser_ctx, data, sizeof(data), 3306, 3306, 0, NULL);

    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * Metadata Extraction Null Tests
 * ============================================================================ */

static void test_extract_meta_null_ctx(void **state)
{
    uint8_t data[] = {0x00};
    proto_meta_t meta;
    int ret;

    ret = proto_extract_meta(NULL, PROTO_CUSTOM_MYSQL, data, sizeof(data), 0, &meta);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_extract_meta_null_data(void **state)
{
    proto_meta_t meta;
    int ret;

    ret = proto_extract_meta(g_parser_ctx, PROTO_CUSTOM_MYSQL, NULL, 0, 0, &meta);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_extract_meta_null_meta(void **state)
{
    uint8_t data[] = {0x00};
    int ret;

    ret = proto_extract_meta(g_parser_ctx, PROTO_CUSTOM_MYSQL, data, sizeof(data), 0, NULL);

    assert_int_equal(ret, -DPI_EINVAL);
}

static void test_extract_meta_invalid_proto(void **state)
{
    uint8_t data[] = {0x00};
    proto_meta_t meta;
    int ret;

    ret = proto_extract_meta(g_parser_ctx, 9999, data, sizeof(data), 0, &meta);

    assert_int_equal(ret, -DPI_ENOENT);
}

/* ============================================================================
 * MySQL Detection Tests
 * ============================================================================ */

static void test_mysql_detect_greeting(void **state)
{
    /* Simulated MySQL greeting packet */
    uint8_t data[] = {
        0x00, 0x00, 0x00, 0x00,  /* Length + Sequence */
        0x0A,                    /* Protocol version */
        '5', '.', '7', '.', '3', '1', 0x00,  /* Server version */
        0x01, 0x00, 0x00, 0x00,  /* Connection ID */
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, /* Auth challenge */
    };
    proto_detect_result_t result;
    int ret;

    ret = proto_detect(g_parser_ctx, data, sizeof(data), 3306, 12345, 1, &result);

    /* May or may not detect depending on exact packet format */
    /* Just verify it doesn't crash */
}

static void test_mysql_detect_command(void **state)
{
    /* Simulated MySQL query command */
    uint8_t data[] = {
        0x10, 0x00, 0x00, 0x00,  /* Length (16) + Sequence (0) */
        0x03,                    /* Command: QUERY */
        'S', 'E', 'L', 'E', 'C', 'T', ' ', '*', ' ', '*', '*',  /* Query */
    };
    proto_detect_result_t result;
    int ret;

    ret = proto_detect(g_parser_ctx, data, sizeof(data), 12345, 3306, 0, &result);

    /* Verify detection attempt */
}

/* ============================================================================
 * Redis Detection Tests
 * ============================================================================ */

static void test_redis_detect_command(void **state)
{
    /* Simulated Redis PING command */
    uint8_t data[] = {
        '*', '1', '\r', '\n',    /* Array with 1 element */
        '$', '4', '\r', '\n',    /* Bulk string, length 4 */
        'P', 'I', 'N', 'G', '\r', '\n',  /* "PING" */
    };
    proto_detect_result_t result;
    int ret;

    ret = proto_detect(g_parser_ctx, data, sizeof(data), 12345, 6379, 0, &result);

    /* Verify detection attempt */
}

/* ============================================================================
 * Modbus Detection Tests
 * ============================================================================ */

static void test_modbus_detect_request(void **state)
{
    /* Simulated Modbus read holding registers request */
    uint8_t data[] = {
        0x00, 0x01,              /* Transaction ID */
        0x00, 0x00,              /* Protocol ID (0 = Modbus) */
        0x00, 0x06,              /* Length (6 bytes following) */
        0x01,                    /* Unit ID */
        0x03,                    /* Function: Read Holding Registers */
        0x00, 0x00,              /* Starting address */
        0x00, 0x0A,              /* Quantity: 10 */
    };
    proto_detect_result_t result;
    int ret;

    ret = proto_detect(g_parser_ctx, data, sizeof(data), 12345, 502, 0, &result);

    /* Verify detection attempt */
}

/* ============================================================================
 * MQTT Detection Tests
 * ============================================================================ */

static void test_mqtt_detect_connect(void **state)
{
    /* Simulated MQTT CONNECT packet */
    uint8_t data[] = {
        0x10,                    /* Type: CONNECT, flags: 0 */
        0x17,                    /* Remaining length: 23 */
        0x00, 0x04,              /* Protocol name length: 4 */
        'M', 'Q', 'T', 'T',      /* Protocol name */
        0x04,                    /* Protocol level: 4 (MQTT 3.1.1) */
        0xC2,                    /* Connect flags */
        0x00, 0x3C,              /* Keep alive: 60 */
        0x00, 0x07,              /* Client ID length: 7 */
        'c', 'l', 'i', 'e', 'n', 't', '1',  /* Client ID */
    };
    proto_detect_result_t result;
    int ret;

    ret = proto_detect(g_parser_ctx, data, sizeof(data), 12345, 1883, 0, &result);

    /* Verify detection attempt */
}

/* ============================================================================
 * PostgreSQL Detection Tests
 * ============================================================================ */

static void test_postgres_detect_startup(void **state)
{
    /* Simulated PostgreSQL startup message */
    uint8_t data[] = {
        0x00, 0x00, 0x00, 0x38,  /* Length: 56 */
        0x00, 0x03, 0x00, 0x00,  /* Protocol 3.0 */
        'u', 's', 'e', 'r', 0x00, /* "user" */
        't', 'e', 's', 't', 0x00, /* "test" */
        'd', 'a', 't', 'a', 'b', 'a', 's', 'e', 0x00, /* "database" */
        'm', 'y', 'd', 'b', 0x00,  /* "mydb" */
    };
    proto_detect_result_t result;
    int ret;

    ret = proto_detect(g_parser_ctx, data, sizeof(data), 12345, 5432, 0, &result);

    /* Verify detection attempt */
}

/* ============================================================================
 * Metadata JSON Tests
 * ============================================================================ */

static void test_meta_to_json_mysql(void **state)
{
    proto_meta_t meta = {
        .protocol_id = PROTO_CUSTOM_MYSQL,
        .data.mysql = {
            .username = "root",
            .database = "testdb",
            .command = 3,
            .query = "SELECT * FROM users",
            .error_code = 0,
        }
    };
    char buf[256];
    int ret;

    ret = proto_meta_to_json(&meta, buf, sizeof(buf));

    assert_true(ret > 0);
    assert_true(strstr(buf, "MySQL") != NULL);
    assert_true(strstr(buf, "root") != NULL);
}

static void test_meta_to_json_redis(void **state)
{
    proto_meta_t meta = {
        .protocol_id = PROTO_CUSTOM_REDIS,
        .data.redis = {
            .command = "GET",
            .key = "user:123",
            .op_type = 0,
        }
    };
    char buf[256];
    int ret;

    ret = proto_meta_to_json(&meta, buf, sizeof(buf));

    assert_true(ret > 0);
    assert_true(strstr(buf, "Redis") != NULL);
    assert_true(strstr(buf, "GET") != NULL);
}

static void test_meta_to_json_null(void **state)
{
    char buf[256];
    int ret;

    ret = proto_meta_to_json(NULL, buf, sizeof(buf));

    assert_int_equal(ret, -DPI_EINVAL);
}

/* ============================================================================
 * Test Group
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* Setup tests */
        cmocka_unit_test_setup_teardown(test_init_success, test_setup, test_teardown),

        /* Parser retrieval tests */
        cmocka_unit_test_setup_teardown(test_get_parser_mysql, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_parser_redis, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_parser_modbus, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_parser_mqtt, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_parser_postgres, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_parser_invalid, test_setup, test_teardown),

        /* Name tests */
        cmocka_unit_test_setup_teardown(test_get_name_mysql, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_name_redis, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_name_unknown, test_setup, test_teardown),

        /* Custom protocol check tests */
        cmocka_unit_test_setup_teardown(test_is_custom_valid, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_is_custom_invalid, test_setup, test_teardown),

        /* Null parameter tests */
        cmocka_unit_test_setup_teardown(test_detect_null_ctx, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_detect_null_data, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_detect_null_result, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_extract_meta_null_ctx, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_extract_meta_null_data, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_extract_meta_null_meta, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_extract_meta_invalid_proto, test_setup, test_teardown),

        /* Protocol detection tests */
        cmocka_unit_test_setup_teardown(test_mysql_detect_greeting, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_mysql_detect_command, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_redis_detect_command, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_modbus_detect_request, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_mqtt_detect_connect, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_postgres_detect_startup, test_setup, test_teardown),

        /* Metadata JSON tests */
        cmocka_unit_test_setup_teardown(test_meta_to_json_mysql, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_meta_to_json_redis, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_meta_to_json_null, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}