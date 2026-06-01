/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_meta_mysql.c - MySQL Metadata Extraction Unit Tests
 */

#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "metadata/meta_mysql.h"
#include "common/utils.h"

/* ============================================================================
 * Test Helper Functions
 * ============================================================================ */

static void test_pass(const char *name)
{
    printf("[PASS] %s\n", name);
}

static void test_fail(const char *name, const char *reason)
{
    printf("[FAIL] %s: %s\n", name, reason);
}

/* ============================================================================
 * MySQL Greeting Packet Tests
 * ============================================================================ */

/**
 * Build a MySQL greeting packet for testing
 */
static void build_greeting_packet(uint8_t *buf, uint32_t *len,
                                   const char *version, uint32_t conn_id)
{
    uint8_t *p = buf;

    /* Packet length (3 bytes) - we'll fill this later */
    uint8_t *len_ptr = p;
    p += 3;

    /* Sequence ID = 0 */
    *p++ = 0x00;

    /* Protocol version = 10 */
    *p++ = 0x0A;

    /* Server version (null-terminated) */
    strcpy((char *)p, version);
    p += strlen(version) + 1;

    /* Connection ID (4 bytes) */
    *p++ = conn_id & 0xFF;
    *p++ = (conn_id >> 8) & 0xFF;
    *p++ = (conn_id >> 16) & 0xFF;
    *p++ = (conn_id >> 24) & 0xFF;

    /* Auth plugin data part 1 (8 bytes) */
    memset(p, 0x01, 8);
    p += 8;

    /* Filler */
    *p++ = 0x00;

    /* Capability flags lower (2 bytes) */
    uint16_t cap_lower = 0x0000;
    *p++ = cap_lower & 0xFF;
    *p++ = (cap_lower >> 8) & 0xFF;

    /* Charset */
    *p++ = 0x21;  /* utf8 */

    /* Status flags (2 bytes) */
    *p++ = 0x02;  /* AUTOCOMMIT */
    *p++ = 0x00;

    /* Capability flags upper (2 bytes) - enable PLUGIN_AUTH */
    uint16_t cap_upper = 0x0008;  /* MYSQL_CAP_PLUGIN_AUTH = 0x00080000 >> 16 */
    *p++ = cap_upper & 0xFF;
    *p++ = (cap_upper >> 8) & 0xFF;

    /* Auth plugin data length - total auth data length (8 + 13 = 21 for caching_sha2) */
    uint8_t auth_plugin_len = 21;
    *p++ = auth_plugin_len;

    /* Reserved (10 bytes) */
    memset(p, 0, 10);
    p += 10;

    /* Auth plugin data part 2 (auth_plugin_len - 8 = 13 bytes for caching_sha2) */
    memset(p, 0x02, auth_plugin_len - 8);
    p += auth_plugin_len - 8;

    /* Auth plugin name (null-terminated) */
    strcpy((char *)p, "caching_sha2_password");
    p += strlen("caching_sha2_password") + 1;

    /* Fill packet length */
    uint32_t pkt_len = p - buf - 4;
    len_ptr[0] = pkt_len & 0xFF;
    len_ptr[1] = (pkt_len >> 8) & 0xFF;
    len_ptr[2] = (pkt_len >> 16) & 0xFF;

    *len = p - buf;
}

static void test_greeting_parse(void)
{
    uint8_t buf[256];
    uint32_t len;
    struct dpi_meta_mysql mysql = {0};

    build_greeting_packet(buf, &len, "5.7.32-log", 12345);

    int ret = meta_mysql_parse_greeting(buf, len, &mysql);
    assert(ret == DPI_SUCCESS);

    assert(strcmp(mysql.server_version, "5.7.32-log") == 0);
    assert(mysql.connection_id == 12345);
    assert(mysql.auth_method == DPI_MYSQL_AUTH_CACHING_SHA2);
    assert(strcmp(mysql.auth_plugin, "caching_sha2_password") == 0);

    test_pass("greeting_parse");
}

static void test_greeting_mysql8(void)
{
    uint8_t buf[256];
    uint32_t len;
    struct dpi_meta_mysql mysql = {0};

    build_greeting_packet(buf, &len, "8.0.26", 99999);

    int ret = meta_mysql_parse_greeting(buf, len, &mysql);
    assert(ret == DPI_SUCCESS);

    assert(strcmp(mysql.server_version, "8.0.26") == 0);
    assert(mysql.connection_id == 99999);

    test_pass("greeting_mysql8");
}

/* ============================================================================
 * MySQL Command Packet Tests
 * ============================================================================ */

/**
 * Build a MySQL command packet
 */
static void build_command_packet(uint8_t *buf, uint32_t *len,
                                  uint8_t cmd, const char *payload)
{
    uint8_t *p = buf;
    uint32_t payload_len = payload ? strlen(payload) : 0;
    uint32_t pkt_len = 1 + payload_len;

    /* Packet length */
    *p++ = pkt_len & 0xFF;
    *p++ = (pkt_len >> 8) & 0xFF;
    *p++ = (pkt_len >> 16) & 0xFF;

    /* Sequence ID = 0 */
    *p++ = 0x00;

    /* Command type */
    *p++ = cmd;

    /* Payload */
    if (payload && payload_len > 0) {
        memcpy(p, payload, payload_len);
        p += payload_len;
    }

    *len = p - buf;
}

static void test_command_query(void)
{
    uint8_t buf[1024];
    uint32_t len;
    struct dpi_meta_mysql mysql = {0};

    build_command_packet(buf, &len, 0x03, "SELECT * FROM users WHERE id = 1");

    int ret = meta_mysql_parse_command(buf, len, &mysql);
    assert(ret == DPI_SUCCESS);

    assert(mysql.command == DPI_MYSQL_CMD_QUERY);
    assert(strncmp(mysql.query, "SELECT * FROM users WHERE id = 1", 100) == 0);
    assert(strcmp(mysql.table, "users") == 0);
    assert(mysql.sensitive_op == 0);  /* Not sensitive */

    test_pass("command_query");
}

static void test_command_drop_table(void)
{
    uint8_t buf[1024];
    uint32_t len;
    struct dpi_meta_mysql mysql = {0};

    build_command_packet(buf, &len, 0x03, "DROP TABLE accounts");

    int ret = meta_mysql_parse_command(buf, len, &mysql);
    assert(ret == DPI_SUCCESS);

    assert(mysql.command == DPI_MYSQL_CMD_QUERY);
    assert(strncmp(mysql.query, "DROP TABLE accounts", 100) == 0);
    assert(strcmp(mysql.table, "accounts") == 0);
    assert(mysql.sensitive_op == 1);  /* Sensitive! */

    test_pass("command_drop_table");
}

static void test_command_delete(void)
{
    uint8_t buf[1024];
    uint32_t len;
    struct dpi_meta_mysql mysql = {0};

    build_command_packet(buf, &len, 0x03, "DELETE FROM orders WHERE status = 'pending'");

    int ret = meta_mysql_parse_command(buf, len, &mysql);
    assert(ret == DPI_SUCCESS);

    assert(mysql.command == DPI_MYSQL_CMD_QUERY);
    assert(mysql.sensitive_op == 1);  /* DELETE is sensitive */

    test_pass("command_delete");
}

static void test_command_init_db(void)
{
    uint8_t buf[256];
    uint32_t len;
    struct dpi_meta_mysql mysql = {0};

    build_command_packet(buf, &len, 0x02, "testdb");

    int ret = meta_mysql_parse_command(buf, len, &mysql);
    assert(ret == DPI_SUCCESS);

    assert(mysql.command == DPI_MYSQL_CMD_INIT_DB);
    assert(strcmp(mysql.database, "testdb") == 0);

    test_pass("command_init_db");
}

static void test_command_ping(void)
{
    uint8_t buf[64];
    uint32_t len;
    struct dpi_meta_mysql mysql = {0};

    build_command_packet(buf, &len, 0x0E, NULL);

    int ret = meta_mysql_parse_command(buf, len, &mysql);
    assert(ret == DPI_SUCCESS);

    assert(mysql.command == DPI_MYSQL_CMD_PING);

    test_pass("command_ping");
}

/* ============================================================================
 * MySQL Response Packet Tests
 * ============================================================================ */

static void build_response_ok(uint8_t *buf, uint32_t *len)
{
    uint8_t *p = buf;

    /* Packet length */
    *p++ = 0x07;
    *p++ = 0x00;
    *p++ = 0x00;

    /* Sequence ID */
    *p++ = 0x01;

    /* OK header */
    *p++ = 0x00;

    /* Affected rows */
    *p++ = 0x00;

    /* Last insert ID */
    *p++ = 0x00;

    /* Status flags */
    *p++ = 0x02;
    *p++ = 0x00;

    /* Warnings */
    *p++ = 0x00;
    *p++ = 0x00;

    *len = p - buf;
}

static void build_response_error(uint8_t *buf, uint32_t *len, uint16_t error_code)
{
    uint8_t *p = buf;

    /* Packet length */
    uint32_t pkt_len = 1 + 2 + 1 + 5 + strlen("Unknown error");
    *p++ = pkt_len & 0xFF;
    *p++ = (pkt_len >> 8) & 0xFF;
    *p++ = (pkt_len >> 16) & 0xFF;

    /* Sequence ID */
    *p++ = 0x01;

    /* Error header */
    *p++ = 0xFF;

    /* Error code */
    *p++ = error_code & 0xFF;
    *p++ = (error_code >> 8) & 0xFF;

    /* SQL state marker */
    *p++ = '#';

    /* SQL state */
    memcpy(p, "HY000", 5);
    p += 5;

    /* Error message */
    strcpy((char *)p, "Unknown error");
    p += strlen("Unknown error");

    *len = p - buf;
}

static void test_response_ok(void)
{
    uint8_t buf[64];
    uint32_t len;
    struct dpi_meta_mysql mysql = {0};

    build_response_ok(buf, &len);

    int ret = meta_mysql_parse_response(buf, len, &mysql);
    assert(ret == DPI_SUCCESS);

    assert(mysql.auth_success == 1);

    test_pass("response_ok");
}

static void test_response_error(void)
{
    uint8_t buf[64];
    uint32_t len;
    struct dpi_meta_mysql mysql = {0};

    build_response_error(buf, &len, 1045);  /* Access denied */

    int ret = meta_mysql_parse_response(buf, len, &mysql);
    assert(ret == DPI_SUCCESS);

    assert(mysql.auth_success == 0);
    assert(mysql.error_code == 1045);

    test_pass("response_error");
}

/* ============================================================================
 * Sensitive Query Detection Tests
 * ============================================================================ */

static void test_sensitive_drop(void)
{
    assert(meta_mysql_is_sensitive_query("DROP TABLE users") == true);
    assert(meta_mysql_is_sensitive_query("  DROP DATABASE test") == true);
    test_pass("sensitive_drop");
}

static void test_sensitive_delete(void)
{
    assert(meta_mysql_is_sensitive_query("DELETE FROM accounts") == true);
    assert(meta_mysql_is_sensitive_query("  delete from orders where id=1") == true);
    test_pass("sensitive_delete");
}

static void test_sensitive_truncate(void)
{
    assert(meta_mysql_is_sensitive_query("TRUNCATE TABLE logs") == true);
    test_pass("sensitive_truncate");
}

static void test_sensitive_grant(void)
{
    assert(meta_mysql_is_sensitive_query("GRANT ALL ON *.* TO admin") == true);
    assert(meta_mysql_is_sensitive_query("REVOKE SELECT ON db.* FROM user") == true);
    test_pass("sensitive_grant");
}

static void test_sensitive_not(void)
{
    assert(meta_mysql_is_sensitive_query("SELECT * FROM users") == false);
    assert(meta_mysql_is_sensitive_query("INSERT INTO logs VALUES (1, 'test')") == false);
    assert(meta_mysql_is_sensitive_query("UPDATE users SET name='test' WHERE id=1") == false);
    test_pass("sensitive_not");
}

/* ============================================================================
 * Table Extraction Tests
 * ============================================================================ */

static void test_extract_table_select(void)
{
    char table[128];
    int ret = meta_mysql_extract_table("SELECT * FROM users WHERE id = 1", table, sizeof(table));
    assert(ret == DPI_SUCCESS);
    assert(strcmp(table, "users") == 0);
    test_pass("extract_table_select");
}

static void test_extract_table_insert(void)
{
    char table[128];
    int ret = meta_mysql_extract_table("INSERT INTO orders VALUES (1, 2, 3)", table, sizeof(table));
    assert(ret == DPI_SUCCESS);
    assert(strcmp(table, "orders") == 0);
    test_pass("extract_table_insert");
}

static void test_extract_table_update(void)
{
    char table[128];
    int ret = meta_mysql_extract_table("UPDATE accounts SET balance=100 WHERE id=1", table, sizeof(table));
    assert(ret == DPI_SUCCESS);
    assert(strcmp(table, "accounts") == 0);
    test_pass("extract_table_update");
}

static void test_extract_table_delete(void)
{
    char table[128];
    int ret = meta_mysql_extract_table("DELETE FROM sessions WHERE expired=1", table, sizeof(table));
    assert(ret == DPI_SUCCESS);
    assert(strcmp(table, "sessions") == 0);
    test_pass("extract_table_delete");
}

static void test_extract_table_drop(void)
{
    char table[128];
    int ret = meta_mysql_extract_table("DROP TABLE temp_data", table, sizeof(table));
    assert(ret == DPI_SUCCESS);
    assert(strcmp(table, "temp_data") == 0);
    test_pass("extract_table_drop");
}

/* ============================================================================
 * Command Name Tests
 * ============================================================================ */

static void test_cmd_names(void)
{
    assert(strcmp(meta_mysql_cmd_name(DPI_MYSQL_CMD_QUERY), "QUERY") == 0);
    assert(strcmp(meta_mysql_cmd_name(DPI_MYSQL_CMD_INIT_DB), "INIT_DB") == 0);
    assert(strcmp(meta_mysql_cmd_name(DPI_MYSQL_CMD_PING), "PING") == 0);
    assert(strcmp(meta_mysql_cmd_name(DPI_MYSQL_CMD_QUIT), "QUIT") == 0);
    assert(strcmp(meta_mysql_cmd_name(0xFF), "UNKNOWN") == 0);
    test_pass("cmd_names");
}

/* ============================================================================
 * Auth Method Tests
 * ============================================================================ */

static void test_auth_method_strings(void)
{
    assert(strcmp(meta_mysql_auth_method_str(DPI_MYSQL_AUTH_NATIVE),
                   "mysql_native_password") == 0);
    assert(strcmp(meta_mysql_auth_method_str(DPI_MYSQL_AUTH_CACHING_SHA2),
                   "caching_sha2_password") == 0);
    assert(strcmp(meta_mysql_auth_method_str(DPI_MYSQL_AUTH_SHA256),
                   "sha256_password") == 0);
    test_pass("auth_method_strings");
}

/* ============================================================================
 * JSON Output Tests
 * ============================================================================ */

static void test_json_output(void)
{
    struct dpi_meta_mysql mysql = {
        .hdr = { .type = DPI_META_MYSQL, .timestamp = 1717234567, .flow_id = 12345 },
        .username = "root",
        .database = "mysql",
        .server_version = "5.7.32-log",
        .connection_id = 12345,
        .command = DPI_MYSQL_CMD_QUERY,
        .query = "SELECT * FROM users",
        .table = "users",
        .error_code = 0,
        .auth_success = 1,
        .ssl_enabled = 1,
        .sensitive_op = 0,
    };

    char buf[2048];
    int n = meta_mysql_to_json(&mysql, buf, sizeof(buf));
    assert(n > 0);

    /* Check key fields are present */
    assert(strstr(buf, "\"type\":\"mysql\"") != NULL);
    assert(strstr(buf, "\"username\":\"root\"") != NULL);
    assert(strstr(buf, "\"database\":\"mysql\"") != NULL);
    assert(strstr(buf, "\"connection_id\":12345") != NULL);

    test_pass("json_output");
}

/* ============================================================================
 * Log Output Tests
 * ============================================================================ */

static void test_log_output(void)
{
    struct dpi_meta_mysql mysql = {
        .hdr = { .type = DPI_META_MYSQL, .timestamp = 1717234567, .flow_id = 12345 },
        .username = "admin",
        .database = "production",
        .connection_id = 999,
        .command = DPI_MYSQL_CMD_QUERY,
        .query = "DROP TABLE temp",
        .sensitive_op = 1,
    };

    char buf[1024];
    int n = meta_mysql_to_log(&mysql, buf, sizeof(buf));
    assert(n > 0);

    /* Check key fields */
    assert(strstr(buf, "user=admin") != NULL);
    assert(strstr(buf, "db=production") != NULL);
    assert(strstr(buf, "conn=999") != NULL);
    assert(strstr(buf, "sensitive=1") != NULL);

    test_pass("log_output");
}

/* ============================================================================
 * Main Test Runner
 * ============================================================================ */

int main(void)
{
    printf("\n=== MySQL Metadata Extraction Tests ===\n\n");

    /* Greeting tests */
    test_greeting_parse();
    test_greeting_mysql8();

    /* Command tests */
    test_command_query();
    test_command_drop_table();
    test_command_delete();
    test_command_init_db();
    test_command_ping();

    /* Response tests */
    test_response_ok();
    test_response_error();

    /* Sensitive detection tests */
    test_sensitive_drop();
    test_sensitive_delete();
    test_sensitive_truncate();
    test_sensitive_grant();
    test_sensitive_not();

    /* Table extraction tests */
    test_extract_table_select();
    test_extract_table_insert();
    test_extract_table_update();
    test_extract_table_delete();
    test_extract_table_drop();

    /* Utility function tests */
    test_cmd_names();
    test_auth_method_strings();

    /* Output tests */
    test_json_output();
    test_log_output();

    printf("\n=== All tests passed ===\n\n");
    return 0;
}