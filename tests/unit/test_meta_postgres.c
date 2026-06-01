/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_meta_postgres.c - PostgreSQL Metadata Extraction Unit Tests
 */

#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "metadata/meta_postgres.h"
#include "common/utils.h"

/* ============================================================================
 * Test Helper Functions
 * ============================================================================ */

static void test_pass(const char *name)
{
    printf("[PASS] %s\n", name);
}

/* ============================================================================
 * Startup Message Tests
 * ============================================================================ */

/**
 * Build PostgreSQL startup message for testing
 */
static void build_startup_message(uint8_t *buf, uint32_t *len,
                                   const char *user, const char *database,
                                   const char *app_name)
{
    uint8_t *p = buf;

    /* We'll fill length later */
    uint8_t *len_ptr = p;
    p += 4;

    /* Protocol version 3.0 = 196608 (0x00030000) */
    *p++ = 0x00;
    *p++ = 0x03;
    *p++ = 0x00;
    *p++ = 0x00;

    /* Parameters: "name\0value\0" format */
    if (user) {
        strcpy((char *)p, "user");
        p += strlen("user") + 1;
        strcpy((char *)p, user);
        p += strlen(user) + 1;
    }

    if (database) {
        strcpy((char *)p, "database");
        p += strlen("database") + 1;
        strcpy((char *)p, database);
        p += strlen(database) + 1;
    }

    if (app_name) {
        strcpy((char *)p, "application_name");
        p += strlen("application_name") + 1;
        strcpy((char *)p, app_name);
        p += strlen(app_name) + 1;
    }

    /* Final null byte */
    *p++ = 0x00;

    /* Fill length (includes itself) */
    uint32_t length = p - buf;
    len_ptr[0] = (length >> 24) & 0xFF;
    len_ptr[1] = (length >> 16) & 0xFF;
    len_ptr[2] = (length >> 8) & 0xFF;
    len_ptr[3] = length & 0xFF;

    *len = length;
}

static void test_startup_parse(void)
{
    uint8_t buf[256];
    uint32_t len;
    struct dpi_meta_postgres pg = {0};

    build_startup_message(buf, &len, "postgres", "testdb", "myapp");

    int ret = meta_postgres_parse_startup(buf, len, &pg);
    assert(ret == DPI_SUCCESS);

    assert(strcmp(pg.username, "postgres") == 0);
    assert(strcmp(pg.database, "testdb") == 0);
    assert(strcmp(pg.application_name, "myapp") == 0);

    test_pass("startup_parse");
}

static void test_startup_minimal(void)
{
    uint8_t buf[128];
    uint32_t len;
    struct dpi_meta_postgres pg = {0};

    build_startup_message(buf, &len, "admin", NULL, NULL);

    int ret = meta_postgres_parse_startup(buf, len, &pg);
    assert(ret == DPI_SUCCESS);

    assert(strcmp(pg.username, "admin") == 0);
    assert(pg.database[0] == '\0');  /* No database specified */

    test_pass("startup_minimal");
}

/* ============================================================================
 * Authentication Message Tests
 * ============================================================================ */

static void build_auth_ok(uint8_t *buf, uint32_t *len)
{
    buf[0] = 'R';  /* AuthenticationOk */
    uint32_t length = 8;
    buf[1] = (length >> 24) & 0xFF;
    buf[2] = (length >> 16) & 0xFF;
    buf[3] = (length >> 8) & 0xFF;
    buf[4] = length & 0xFF;
    /* Auth type = 0 (OK) */
    buf[5] = 0;
    buf[6] = 0;
    buf[7] = 0;
    buf[8] = 0;
    *len = 9;
}

static void build_auth_md5(uint8_t *buf, uint32_t *len)
{
    buf[0] = 'R';  /* AuthenticationMD5Password */
    uint32_t length = 12;
    buf[1] = (length >> 24) & 0xFF;
    buf[2] = (length >> 16) & 0xFF;
    buf[3] = (length >> 8) & 0xFF;
    buf[4] = length & 0xFF;
    /* Auth type = 5 (MD5) */
    buf[5] = 0;
    buf[6] = 0;
    buf[7] = 0;
    buf[8] = 5;
    /* Salt (4 bytes) */
    buf[9] = 0x01;
    buf[10] = 0x02;
    buf[11] = 0x03;
    buf[12] = 0x04;
    *len = 13;
}

static void build_auth_sasl(uint8_t *buf, uint32_t *len)
{
    buf[0] = 'R';  /* AuthenticationSASL */
    uint32_t length = 23;  /* 4 + 4 + "SCRAM-SHA-256\0" */
    buf[1] = (length >> 24) & 0xFF;
    buf[2] = (length >> 16) & 0xFF;
    buf[3] = (length >> 8) & 0xFF;
    buf[4] = length & 0xFF;
    /* Auth type = 10 (SASL) */
    buf[5] = 0;
    buf[6] = 0;
    buf[7] = 0;
    buf[8] = 10;
    /* SASL mechanism */
    strcpy((char *)(buf + 9), "SCRAM-SHA-256");
    *len = 9 + strlen("SCRAM-SHA-256") + 1;
}

static void test_auth_ok(void)
{
    uint8_t buf[32];
    uint32_t len;
    struct dpi_meta_postgres pg = {0};

    build_auth_ok(buf, &len);

    int ret = meta_postgres_parse_auth(buf, len, &pg);
    assert(ret == DPI_SUCCESS);

    assert(pg.auth_method == DPI_PGSQL_AUTH_OK);
    assert(pg.auth_success == 1);

    test_pass("auth_ok");
}

static void test_auth_md5(void)
{
    uint8_t buf[32];
    uint32_t len;
    struct dpi_meta_postgres pg = {0};

    build_auth_md5(buf, &len);

    int ret = meta_postgres_parse_auth(buf, len, &pg);
    assert(ret == DPI_SUCCESS);

    assert(pg.auth_method == DPI_PGSQL_AUTH_MD5);
    assert(pg.auth_success == 0);  /* Not yet authenticated */

    test_pass("auth_md5");
}

static void test_auth_sasl(void)
{
    uint8_t buf[64];
    uint32_t len;
    struct dpi_meta_postgres pg = {0};

    build_auth_sasl(buf, &len);

    int ret = meta_postgres_parse_auth(buf, len, &pg);
    assert(ret == DPI_SUCCESS);

    assert(pg.auth_method == DPI_PGSQL_AUTH_SASL);
    assert(pg.auth_success == 0);

    test_pass("auth_sasl");
}

/* ============================================================================
 * Query Message Tests
 * ============================================================================ */

static void build_query_message(uint8_t *buf, uint32_t *len, const char *query)
{
    uint32_t query_len = strlen(query);
    uint32_t length = 4 + query_len + 1;  /* length field + query + null */

    buf[0] = 'Q';
    buf[1] = (length >> 24) & 0xFF;
    buf[2] = (length >> 16) & 0xFF;
    buf[3] = (length >> 8) & 0xFF;
    buf[4] = length & 0xFF;

    strcpy((char *)(buf + 5), query);
    buf[5 + query_len] = '\0';

    *len = 5 + query_len + 1;
}

static void test_query_simple(void)
{
    uint8_t buf[256];
    uint32_t len;
    struct dpi_meta_postgres pg = {0};

    build_query_message(buf, &len, "SELECT * FROM users WHERE id = 1");

    int ret = meta_postgres_parse_query(buf, len, &pg);
    assert(ret == DPI_SUCCESS);

    assert(pg.msg_type == 'Q');
    assert(strncmp(pg.query, "SELECT * FROM users WHERE id = 1", 100) == 0);
    assert(strcmp(pg.table, "users") == 0);
    assert(pg.sensitive_op == 0);

    test_pass("query_simple");
}

static void test_query_drop(void)
{
    uint8_t buf[256];
    uint32_t len;
    struct dpi_meta_postgres pg = {0};

    build_query_message(buf, &len, "DROP TABLE accounts");

    int ret = meta_postgres_parse_query(buf, len, &pg);
    assert(ret == DPI_SUCCESS);

    assert(pg.sensitive_op == 1);  /* DROP is sensitive */
    assert(strcmp(pg.table, "accounts") == 0);

    test_pass("query_drop");
}

static void test_query_delete(void)
{
    uint8_t buf[256];
    uint32_t len;
    struct dpi_meta_postgres pg = {0};

    build_query_message(buf, &len, "DELETE FROM sessions WHERE expired = true");

    int ret = meta_postgres_parse_query(buf, len, &pg);
    assert(ret == DPI_SUCCESS);

    assert(pg.sensitive_op == 1);  /* DELETE is sensitive */
    assert(strcmp(pg.table, "sessions") == 0);

    test_pass("query_delete");
}

static void test_query_copy(void)
{
    uint8_t buf[256];
    uint32_t len;
    struct dpi_meta_postgres pg = {0};

    build_query_message(buf, &len, "COPY users TO '/tmp/users.csv'");

    int ret = meta_postgres_parse_query(buf, len, &pg);
    assert(ret == DPI_SUCCESS);

    assert(pg.sensitive_op == 1);  /* COPY TO is sensitive */

    test_pass("query_copy");
}

/* ============================================================================
 * Parameter Status Tests
 * ============================================================================ */

static void build_parameter_message(uint8_t *buf, uint32_t *len,
                                     const char *name, const char *value)
{
    uint32_t name_len = strlen(name);
    uint32_t value_len = strlen(value);
    uint32_t length = 4 + name_len + 1 + value_len + 1;

    buf[0] = 'S';
    buf[1] = (length >> 24) & 0xFF;
    buf[2] = (length >> 16) & 0xFF;
    buf[3] = (length >> 8) & 0xFF;
    buf[4] = length & 0xFF;

    strcpy((char *)(buf + 5), name);
    strcpy((char *)(buf + 5 + name_len + 1), value);

    *len = 5 + name_len + 1 + value_len + 1;
}

static void test_parameter_version(void)
{
    uint8_t buf[64];
    uint32_t len;
    struct dpi_meta_postgres pg = {0};

    build_parameter_message(buf, &len, "server_version", "14.2");

    int ret = meta_postgres_parse_parameter(buf, len, &pg);
    assert(ret == DPI_SUCCESS);

    assert(strcmp(pg.server_version, "14.2") == 0);

    test_pass("parameter_version");
}

static void test_parameter_encoding(void)
{
    uint8_t buf[64];
    uint32_t len;
    struct dpi_meta_postgres pg = {0};

    build_parameter_message(buf, &len, "client_encoding", "UTF8");

    int ret = meta_postgres_parse_parameter(buf, len, &pg);
    assert(ret == DPI_SUCCESS);

    assert(strcmp(pg.client_encoding, "UTF8") == 0);

    test_pass("parameter_encoding");
}

/* ============================================================================
 * Backend Key Data Tests
 * ============================================================================ */

static void build_backend_key_message(uint8_t *buf, uint32_t *len,
                                       uint32_t pid, uint32_t key)
{
    buf[0] = 'K';
    buf[1] = 0x00;
    buf[2] = 0x00;
    buf[3] = 0x00;
    buf[4] = 0x0C;  /* Length = 12 */

    buf[5] = (pid >> 24) & 0xFF;
    buf[6] = (pid >> 16) & 0xFF;
    buf[7] = (pid >> 8) & 0xFF;
    buf[8] = pid & 0xFF;

    buf[9] = (key >> 24) & 0xFF;
    buf[10] = (key >> 16) & 0xFF;
    buf[11] = (key >> 8) & 0xFF;
    buf[12] = key & 0xFF;

    *len = 13;
}

static void test_backend_key(void)
{
    uint8_t buf[32];
    uint32_t len;
    struct dpi_meta_postgres pg = {0};

    build_backend_key_message(buf, &len, 12345, 98765);

    int ret = meta_postgres_parse_backend_key(buf, len, &pg);
    assert(ret == DPI_SUCCESS);

    assert(pg.backend_pid == 12345);
    assert(pg.backend_key == 98765);

    test_pass("backend_key");
}

/* ============================================================================
 * Error Response Tests
 * ============================================================================ */

static void build_error_message(uint8_t *buf, uint32_t *len,
                                 const char *message)
{
    uint8_t *p = buf;

    *p++ = 'E';  /* ErrorResponse */

    /* Length placeholder */
    uint8_t *len_ptr = p;
    p += 4;

    /* Error fields: type + value + null */
    *p++ = 'M';  /* Message field */
    strcpy((char *)p, message);
    p += strlen(message) + 1;

    *p++ = 'C';  /* Code field */
    strcpy((char *)p, "42P01");  /* undefined_table */
    p += strlen("42P01") + 1;

    *p++ = '\0';  /* Terminator */

    /* Fill length */
    uint32_t length = p - buf - 1;  /* Excludes type byte */
    len_ptr[0] = (length >> 24) & 0xFF;
    len_ptr[1] = (length >> 16) & 0xFF;
    len_ptr[2] = (length >> 8) & 0xFF;
    len_ptr[3] = length & 0xFF;

    *len = p - buf;
}

static void test_error_response(void)
{
    uint8_t buf[128];
    uint32_t len;
    struct dpi_meta_postgres pg = {0};

    build_error_message(buf, &len, "relation \"users\" does not exist");

    int ret = meta_postgres_parse_error(buf, len, &pg);
    assert(ret == DPI_SUCCESS);

    assert(pg.msg_type == 'E');
    assert(pg.auth_success == 0);
    assert(strstr(pg.error_message, "relation") != NULL);

    test_pass("error_response");
}

/* ============================================================================
 * Sensitive Query Detection Tests
 * ============================================================================ */

static void test_sensitive_drop(void)
{
    assert(meta_postgres_is_sensitive_query("DROP TABLE users") == true);
    assert(meta_postgres_is_sensitive_query("  DROP SCHEMA public") == true);
    test_pass("sensitive_drop");
}

static void test_sensitive_delete(void)
{
    assert(meta_postgres_is_sensitive_query("DELETE FROM accounts") == true);
    test_pass("sensitive_delete");
}

static void test_sensitive_truncate(void)
{
    assert(meta_postgres_is_sensitive_query("TRUNCATE TABLE logs") == true);
    test_pass("sensitive_truncate");
}

static void test_sensitive_grant(void)
{
    assert(meta_postgres_is_sensitive_query("GRANT ALL ON TABLE users TO admin") == true);
    assert(meta_postgres_is_sensitive_query("REVOKE SELECT ON accounts FROM user") == true);
    test_pass("sensitive_grant");
}

static void test_sensitive_copy(void)
{
    assert(meta_postgres_is_sensitive_query("COPY users TO '/tmp/users.csv'") == true);
    assert(meta_postgres_is_sensitive_query("COPY (SELECT * FROM users) TO stdout") == true);
    test_pass("sensitive_copy");
}

static void test_sensitive_not(void)
{
    assert(meta_postgres_is_sensitive_query("SELECT * FROM users") == false);
    assert(meta_postgres_is_sensitive_query("INSERT INTO logs VALUES (1, 'test')") == false);
    assert(meta_postgres_is_sensitive_query("UPDATE users SET name='test' WHERE id=1") == false);
    test_pass("sensitive_not");
}

/* ============================================================================
 * Table Extraction Tests
 * ============================================================================ */

static void test_extract_table_select(void)
{
    char table[128];
    int ret = meta_postgres_extract_table("SELECT * FROM users WHERE id = 1", table, sizeof(table));
    assert(ret == DPI_SUCCESS);
    assert(strcmp(table, "users") == 0);
    test_pass("extract_table_select");
}

static void test_extract_table_insert(void)
{
    char table[128];
    int ret = meta_postgres_extract_table("INSERT INTO orders VALUES (1, 2, 3)", table, sizeof(table));
    assert(ret == DPI_SUCCESS);
    assert(strcmp(table, "orders") == 0);
    test_pass("extract_table_insert");
}

static void test_extract_table_update(void)
{
    char table[128];
    int ret = meta_postgres_extract_table("UPDATE accounts SET balance=100 WHERE id=1", table, sizeof(table));
    assert(ret == DPI_SUCCESS);
    assert(strcmp(table, "accounts") == 0);
    test_pass("extract_table_update");
}

static void test_extract_table_delete(void)
{
    char table[128];
    int ret = meta_postgres_extract_table("DELETE FROM sessions WHERE expired=true", table, sizeof(table));
    assert(ret == DPI_SUCCESS);
    assert(strcmp(table, "sessions") == 0);
    test_pass("extract_table_delete");
}

static void test_extract_table_schema(void)
{
    char table[128];
    int ret = meta_postgres_extract_table("SELECT * FROM public.users", table, sizeof(table));
    assert(ret == DPI_SUCCESS);
    assert(strcmp(table, "users") == 0);  /* Schema stripped */
    test_pass("extract_table_schema");
}

/* ============================================================================
 * Message Type Name Tests
 * ============================================================================ */

static void test_msg_type_names(void)
{
    assert(strcmp(meta_postgres_msg_type_name('Q'), "QUERY") == 0);
    assert(strcmp(meta_postgres_msg_type_name('R'), "AUTH") == 0);
    assert(strcmp(meta_postgres_msg_type_name('S'), "PARAMETER") == 0);
    assert(strcmp(meta_postgres_msg_type_name('K'), "BACKEND_KEY") == 0);
    assert(strcmp(meta_postgres_msg_type_name('E'), "ERROR") == 0);
    test_pass("msg_type_names");
}

/* ============================================================================
 * Auth Method String Tests
 * ============================================================================ */

static void test_auth_method_strings(void)
{
    assert(strcmp(meta_postgres_auth_method_str(DPI_PGSQL_AUTH_OK), "OK") == 0);
    assert(strcmp(meta_postgres_auth_method_str(DPI_PGSQL_AUTH_MD5), "MD5") == 0);
    assert(strcmp(meta_postgres_auth_method_str(DPI_PGSQL_AUTH_SASL), "SASL") == 0);
    assert(strcmp(meta_postgres_auth_method_str(DPI_PGSQL_AUTH_CLEARTEXT), "CLEARTEXT") == 0);
    test_pass("auth_method_strings");
}

/* ============================================================================
 * JSON Output Tests
 * ============================================================================ */

static void test_json_output(void)
{
    struct dpi_meta_postgres pg = {
        .hdr = { .type = DPI_META_POSTGRES, .timestamp = 1717234567, .flow_id = 12345 },
        .username = "postgres",
        .database = "testdb",
        .server_version = "14.2",
        .backend_pid = 12345,
        .backend_key = 98765,
        .msg_type = 'Q',
        .query = "SELECT * FROM users",
        .table = "users",
        .auth_method = DPI_PGSQL_AUTH_MD5,
        .auth_success = 1,
        .ssl_used = 0,
        .sensitive_op = 0,
    };

    char buf[2048];
    int n = meta_postgres_to_json(&pg, buf, sizeof(buf));
    assert(n > 0);

    assert(strstr(buf, "\"type\":\"postgresql\"") != NULL);
    assert(strstr(buf, "\"username\":\"postgres\"") != NULL);
    assert(strstr(buf, "\"database\":\"testdb\"") != NULL);
    assert(strstr(buf, "\"backend_pid\":12345") != NULL);

    test_pass("json_output");
}

/* ============================================================================
 * Log Output Tests
 * ============================================================================ */

static void test_log_output(void)
{
    struct dpi_meta_postgres pg = {
        .hdr = { .type = DPI_META_POSTGRES, .timestamp = 1717234567, .flow_id = 12345 },
        .username = "admin",
        .database = "production",
        .backend_pid = 999,
        .msg_type = 'Q',
        .query = "DROP TABLE temp",
        .sensitive_op = 1,
    };

    char buf[1024];
    int n = meta_postgres_to_log(&pg, buf, sizeof(buf));
    assert(n > 0);

    assert(strstr(buf, "user=admin") != NULL);
    assert(strstr(buf, "db=production") != NULL);
    assert(strstr(buf, "pid=999") != NULL);
    assert(strstr(buf, "sensitive=1") != NULL);

    test_pass("log_output");
}

/* ============================================================================
 * SSL Request Test
 * ============================================================================ */

static void test_ssl_request(void)
{
    uint8_t buf[8];
    uint32_t len = 8;

    /* SSL request: length=8, code=80877103 (0x04d2162f) */
    buf[0] = 0x00;
    buf[1] = 0x00;
    buf[2] = 0x00;
    buf[3] = 0x08;
    buf[4] = 0x04;
    buf[5] = 0xd2;
    buf[6] = 0x16;
    buf[7] = 0x2f;

    struct dpi_meta_postgres pg = {0};

    int ret = meta_postgres_process_packet(buf, len, true, &pg);
    assert(ret == DPI_SUCCESS);
    assert(pg.ssl_used == 1);

    test_pass("ssl_request");
}

/* ============================================================================
 * Main Test Runner
 * ============================================================================ */

int main(void)
{
    printf("\n=== PostgreSQL Metadata Extraction Tests ===\n\n");

    /* Startup tests */
    test_startup_parse();
    test_startup_minimal();

    /* Authentication tests */
    test_auth_ok();
    test_auth_md5();
    test_auth_sasl();

    /* Query tests */
    test_query_simple();
    test_query_drop();
    test_query_delete();
    test_query_copy();

    /* Parameter tests */
    test_parameter_version();
    test_parameter_encoding();

    /* Backend key tests */
    test_backend_key();

    /* Error tests */
    test_error_response();

    /* SSL request test */
    test_ssl_request();

    /* Sensitive detection tests */
    test_sensitive_drop();
    test_sensitive_delete();
    test_sensitive_truncate();
    test_sensitive_grant();
    test_sensitive_copy();
    test_sensitive_not();

    /* Table extraction tests */
    test_extract_table_select();
    test_extract_table_insert();
    test_extract_table_update();
    test_extract_table_delete();
    test_extract_table_schema();

    /* Utility function tests */
    test_msg_type_names();
    test_auth_method_strings();

    /* Output tests */
    test_json_output();
    test_log_output();

    printf("\n=== All tests passed ===\n\n");
    return 0;
}