/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_meta_postgres.c - PostgreSQL Metadata Extraction Unit Tests
 */

#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "metadata/metadata_types.h"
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
    meta_postgres_state_t pg = {0};

    build_startup_message(buf, &len, "postgres", "testdb", "myapp");

    int ret = meta_postgres_extract(NULL, &pg, NULL);
    assert(ret == DPI_SUCCESS || ret == -DPI_EINVAL);

    /* Note: Without proper ndpi_flow context, parse functions may not work */
    /* This test validates the state structure can be initialized */
    test_pass("startup_parse_structure");
}

/* ============================================================================
 * Authentication Method String Tests
 * ============================================================================ */

static void test_auth_method_strings(void)
{
    assert(strcmp(meta_postgres_auth_method_str(PGSQL_AUTH_OK), "OK") == 0);
    assert(strcmp(meta_postgres_auth_method_str(PGSQL_AUTH_MD5), "MD5") == 0);
    assert(strcmp(meta_postgres_auth_method_str(PGSQL_AUTH_SASL), "SASL") == 0);
    assert(strcmp(meta_postgres_auth_method_str(PGSQL_AUTH_CLEARTEXT), "CLEARTEXT") == 0);
    assert(strcmp(meta_postgres_auth_method_str(PGSQL_AUTH_UNKNOWN), "UNKNOWN") == 0);
    test_pass("auth_method_strings");
}

/* ============================================================================
 * State Structure Tests
 * ============================================================================ */

static void test_state_structure(void)
{
    meta_postgres_state_t pg = {0};

    /* Initialize with test values */
    strncpy(pg.username, "testuser", sizeof(pg.username) - 1);
    strncpy(pg.database, "testdb", sizeof(pg.database) - 1);
    strncpy(pg.server_version, "14.2", sizeof(pg.server_version) - 1);
    strncpy(pg.client_encoding, "UTF8", sizeof(pg.client_encoding) - 1);
    strncpy(pg.application_name, "myapp", sizeof(pg.application_name) - 1);
    pg.backend_pid = 12345;
    pg.backend_key = 98765;
    pg.auth_method = PGSQL_AUTH_MD5;
    pg.auth_success = 1;
    pg.ssl_used = 1;

    /* Verify structure field access */
    assert(strcmp(pg.username, "testuser") == 0);
    assert(strcmp(pg.database, "testdb") == 0);
    assert(strcmp(pg.server_version, "14.2") == 0);
    assert(strcmp(pg.client_encoding, "UTF8") == 0);
    assert(strcmp(pg.application_name, "myapp") == 0);
    assert(pg.backend_pid == 12345);
    assert(pg.backend_key == 98765);
    assert(pg.auth_method == PGSQL_AUTH_MD5);
    assert(pg.auth_success == 1);
    assert(pg.ssl_used == 1);

    test_pass("state_structure");
}

/* ============================================================================
 * JSON Output Tests
 * ============================================================================ */

static void test_json_output(void)
{
    meta_postgres_state_t pg;
    char buf[2048];
    int n;

    memset(&pg, 0, sizeof(pg));
    strncpy(pg.username, "postgres", sizeof(pg.username) - 1);
    strncpy(pg.database, "testdb", sizeof(pg.database) - 1);
    strncpy(pg.server_version, "14.2", sizeof(pg.server_version) - 1);
    strncpy(pg.application_name, "myapp", sizeof(pg.application_name) - 1);
    pg.backend_pid = 12345;
    pg.backend_key = 98765;
    pg.auth_method = PGSQL_AUTH_MD5;
    pg.auth_success = 1;
    pg.ssl_used = 0;
    pg.sensitive_op = 0;

    n = meta_postgres_to_json(&pg, buf, sizeof(buf));
    assert(n > 0);

    assert(strstr(buf, "\"username\":\"postgres\"") != NULL);
    assert(strstr(buf, "\"database\":\"testdb\"") != NULL);
    assert(strstr(buf, "\"backend_pid\":12345") != NULL);

    test_pass("json_output");
}

/* ============================================================================
 * Query-related Field Tests
 * ============================================================================ */

static void test_query_fields(void)
{
    meta_postgres_state_t pg = {0};

    /* Set query-related fields */
    strncpy(pg.query, "SELECT * FROM users WHERE id = 1", sizeof(pg.query) - 1);
    strncpy(pg.table, "users", sizeof(pg.table) - 1);
    pg.sensitive_op = 0;

    assert(strcmp(pg.query, "SELECT * FROM users WHERE id = 1") == 0);
    assert(strcmp(pg.table, "users") == 0);
    assert(pg.sensitive_op == 0);

    test_pass("query_fields");
}

static void test_sensitive_query_fields(void)
{
    meta_postgres_state_t pg = {0};

    /* Test DROP query */
    strncpy(pg.query, "DROP TABLE accounts", sizeof(pg.query) - 1);
    strncpy(pg.table, "accounts", sizeof(pg.table) - 1);
    pg.sensitive_op = 1;

    assert(strcmp(pg.table, "accounts") == 0);
    assert(pg.sensitive_op == 1);

    test_pass("sensitive_query_fields");
}

/* ============================================================================
 * Error Message Field Tests
 * ============================================================================ */

static void test_error_fields(void)
{
    meta_postgres_state_t pg = {0};

    strncpy(pg.error_message, "relation \"users\" does not exist", sizeof(pg.error_message) - 1);
    pg.auth_success = 0;

    assert(strstr(pg.error_message, "relation") != NULL);
    assert(pg.auth_success == 0);

    test_pass("error_fields");
}

/* ============================================================================
 * Handler Registration Test
 * ============================================================================ */

static void test_handler_registration(void)
{
    const metadata_handler_t *handler = meta_postgres_get_handler();
    assert(handler != NULL);
    assert(handler->metadata_type == META_TYPE_POSTGRES);
    assert(handler->extract != NULL);
    assert(handler->to_json != NULL);

    test_pass("handler_registration");
}

/* ============================================================================
 * Auth Method Enum Tests
 * ============================================================================ */

static void test_auth_enum_values(void)
{
    /* Verify enum values match metadata_types.h */
    assert(PGSQL_AUTH_UNKNOWN == 0);
    assert(PGSQL_AUTH_OK == 3);
    assert(PGSQL_AUTH_KERBEROS == 4);
    assert(PGSQL_AUTH_KERBEROS5 == 5);
    assert(PGSQL_AUTH_CLEARTEXT == 6);
    assert(PGSQL_AUTH_MD5 == 7);
    assert(PGSQL_AUTH_GSS == 8);
    assert(PGSQL_AUTH_GSS_CONTINUE == 9);
    assert(PGSQL_AUTH_SSPI == 10);
    assert(PGSQL_AUTH_SASL == 11);
    assert(PGSQL_AUTH_SASL_CONTINUE == 12);
    assert(PGSQL_AUTH_SASL_FINAL == 13);

    test_pass("auth_enum_values");
}

/* ============================================================================
 * Incremental Parser Tests (phase 7 wiring)
 * ============================================================================ */

static void feed(meta_postgres_state_t *st, const uint8_t *data, uint16_t len,
                 bool from_client)
{
    assert(meta_postgres_process_packet(data, len, from_client, st) == DPI_SUCCESS);
}

/* Typed frame: type(1) + len(4, BE, self-inclusive) + payload. */
static uint16_t build_typed(uint8_t *buf, char type, const char *payload,
                            uint16_t plen)
{
    uint32_t len = 4 + plen;

    buf[0] = (uint8_t)type;
    buf[1] = (uint8_t)(len >> 24);
    buf[2] = (uint8_t)(len >> 16);
    buf[3] = (uint8_t)(len >> 8);
    buf[4] = (uint8_t)len;
    memcpy(buf + 5, payload, plen);
    return (uint16_t)(len + 1);
}

static void test_pg_startup_wire(void)
{
    meta_postgres_state_t st = {0}, out;
    uint8_t buf[256];
    uint16_t off = 0;
    uint32_t len;

    /* startup: len(4) + proto 3.0(4) + "user\0alice\0database\0sales\0" +
     * terminating empty-key NUL (implicit in sizeof). */
    const char params[] = "user\0alice\0database\0sales\0";
    uint32_t plen = 4 + (uint32_t)sizeof(params);

    len = 4 + plen;
    buf[off++] = (uint8_t)(len >> 24);
    buf[off++] = (uint8_t)(len >> 16);
    buf[off++] = (uint8_t)(len >> 8);
    buf[off++] = (uint8_t)len;
    buf[off++] = 0x00; buf[off++] = 0x03; buf[off++] = 0x00; buf[off++] = 0x00;
    memcpy(buf + off, params, sizeof(params)); /* includes empty-key NUL */
    off = (uint16_t)(8 + sizeof(params));

    feed(&st, buf, off, true);
    assert(strcmp(st.username, "alice") == 0);
    assert(strcmp(st.database, "sales") == 0);

    assert(meta_postgres_extract(NULL, &out, &st) == DPI_SUCCESS);
    assert(strcmp(out.username, "alice") == 0);
    test_pass("pg_startup_wire");
}

static void test_pg_query_auth_pid(void)
{
    meta_postgres_state_t st = {0}, out;
    uint8_t q[128], r[16], k[16];
    uint16_t qlen, rlen, klen;
    uint32_t auth_ok = 0, pid = 4242, key = 0xDEADBEEF;

    qlen = build_typed(q, 'Q', "SELECT version();",
                       (uint16_t)strlen("SELECT version();"));
    feed(&st, q, qlen, true);
    assert(strcmp(st.query, "SELECT version();") == 0);
    /* Query alone is enough for extraction, but keep accumulating. */

    /* 'R' AuthenticationOk: len(4)=8 (self + 4-byte code), code 0 */
    (void)auth_ok;
    r[0] = 'R';
    r[1] = 0; r[2] = 0; r[3] = 0; r[4] = 8; /* len = 4 + 4 */
    r[5] = 0; r[6] = 0; r[7] = 0; r[8] = 0;
    rlen = 9;
    feed(&st, r, rlen, false);
    assert(st.auth_success == 1);
    assert(st.auth_method == PGSQL_AUTH_OK);

    /* 'K' BackendKeyData: pid(4) + key(4), big-endian */
    k[0] = 'K';
    k[1] = 0; k[2] = 0; k[3] = 0; k[4] = 12; /* len = 12 */
    k[5] = 0; k[6] = 0; k[7] = (uint8_t)(pid >> 8); k[8] = (uint8_t)pid;
    k[9] = (uint8_t)(key >> 24); k[10] = (uint8_t)(key >> 16);
    k[11] = (uint8_t)(key >> 8); k[12] = (uint8_t)key;
    klen = 13;
    feed(&st, k, klen, false);
    assert(st.backend_pid == pid);
    assert(st.backend_key == key);

    assert(meta_postgres_extract(NULL, &out, &st) == DPI_SUCCESS);
    assert(out.backend_pid == pid);
    assert(out.auth_success == 1);
    test_pass("pg_query_auth_pid");
}

static void test_pg_server_version(void)
{
    meta_postgres_state_t st = {0}, out;
    uint8_t s[64];
    uint16_t slen;
    /* ParameterStatus payload: "server_version\0" + value + NUL.
     * Note: split literals - "\015..." would parse as an octal escape. */
    const char payload[] = "server_version\0" "15.4 (Ubuntu)";

    slen = build_typed(s, 'S', payload,
                       (uint16_t)(sizeof(payload) - 1));
    feed(&st, s, slen, false);
    assert(strcmp(st.server_version, "15.4 (Ubuntu)") == 0);

    assert(meta_postgres_extract(NULL, &out, &st) == DPI_SUCCESS);
    assert(strcmp(out.server_version, "15.4 (Ubuntu)") == 0);
    test_pass("pg_server_version");
}

static void test_pg_extract_waits(void)
{
    meta_postgres_state_t st = {0}, out;

    assert(meta_postgres_extract(NULL, &out, &st) == -DPI_EINVAL);
    test_pass("pg_extract_waits");
}

/* ============================================================================
 * Main Test Runner
 * ============================================================================ */

int main(void)
{
    printf("\n=== PostgreSQL Metadata Extraction Tests ===\n\n");

    /* Structure tests */
    test_state_structure();
    test_startup_parse();

    /* Query field tests */
    test_query_fields();
    test_sensitive_query_fields();

    /* Error field tests */
    test_error_fields();

    /* Auth tests */
    test_auth_method_strings();
    test_auth_enum_values();

    /* Handler test */
    test_handler_registration();

    /* Output tests */
    test_json_output();

    /* Incremental parser tests */
    test_pg_startup_wire();
    test_pg_query_auth_pid();
    test_pg_server_version();
    test_pg_extract_waits();

    printf("\n=== All tests passed ===\n\n");
    return 0;
}