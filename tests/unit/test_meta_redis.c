/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_meta_redis.c - Redis Metadata Extraction Unit Tests
 */

#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "metadata/meta_redis.h"
#include "common/utils.h"

/* ============================================================================
 * Test Helper Functions
 * ============================================================================ */

static void test_pass(const char *name)
{
    printf("[PASS] %s\n", name);
}

/* ============================================================================
 * RESP Command Building Functions
 * ============================================================================ */

/**
 * Build a RESP array command
 * Format: *<count>\r\n$<len>\r\n<cmd>\r\n...
 */
static uint32_t build_resp_command(uint8_t *buf, size_t buf_size, const char *cmd, const char **args, int argc)
{
    uint32_t pos = 0;

    /* Array header: *N\r\n */
    int count = 1 + argc;
    pos = snprintf((char *)buf, buf_size, "*%d\r\n", count);
    if (pos >= buf_size) return 0;

    /* Command: $len\r\ncmd\r\n */
    int cmd_len = strlen(cmd);
    int wrote = snprintf((char *)(buf + pos), buf_size - pos, "$%d\r\n%s\r\n", cmd_len, cmd);
    if (pos + wrote >= buf_size) return 0;
    pos += wrote;

    /* Arguments */
    for (int i = 0; i < argc && pos < buf_size; i++) {
        int arg_len = strlen(args[i]);
        wrote = snprintf((char *)(buf + pos), buf_size - pos, "$%d\r\n%s\r\n", arg_len, args[i]);
        if (pos + wrote >= buf_size) return 0;
        pos += wrote;
    }

    return pos;
}

/* ============================================================================
 * Command Parsing Tests
 * ============================================================================ */

static void test_command_get(void)
{
    uint8_t buf[256];
    uint32_t len;
    meta_redis_state_t redis = {0};

    const char *args[] = {"mykey"};
    len = build_resp_command(buf, sizeof(buf), "GET", args, 1);

    int ret = meta_redis_parse_command(buf, len, &redis);
    assert(ret == DPI_SUCCESS);

    assert(strcmp(redis.command, "GET") == 0);
    assert(strcmp(redis.key, "mykey") == 0);
    assert(redis.op_type == REDIS_OP_READ);
    assert(redis.is_dangerous == 0);
    assert(redis.key_count == 2);

    test_pass("command_get");
}

static void test_command_set(void)
{
    uint8_t buf[256];
    uint32_t len;
    meta_redis_state_t redis = {0};

    const char *args[] = {"mykey", "myvalue"};
    len = build_resp_command(buf, sizeof(buf), "SET", args, 2);

    int ret = meta_redis_parse_command(buf, len, &redis);
    assert(ret == DPI_SUCCESS);

    assert(strcmp(redis.command, "SET") == 0);
    assert(strcmp(redis.key, "mykey") == 0);
    assert(redis.op_type == REDIS_OP_WRITE);
    assert(redis.is_dangerous == 0);
    assert(redis.key_count == 3);

    test_pass("command_set");
}

static void test_command_del(void)
{
    uint8_t buf[256];
    uint32_t len;
    meta_redis_state_t redis = {0};

    const char *args[] = {"key1", "key2", "key3"};
    len = build_resp_command(buf, sizeof(buf), "DEL", args, 3);

    int ret = meta_redis_parse_command(buf, len, &redis);
    assert(ret == DPI_SUCCESS);

    assert(strcmp(redis.command, "DEL") == 0);
    assert(strcmp(redis.key, "key1") == 0);
    assert(redis.op_type == REDIS_OP_DELETE);
    assert(redis.is_dangerous == 0);
    assert(redis.key_count == 4);

    test_pass("command_del");
}

static void test_command_keys(void)
{
    uint8_t buf[256];
    uint32_t len;
    meta_redis_state_t redis = {0};

    const char *args[] = {"user:*"};
    len = build_resp_command(buf, sizeof(buf), "KEYS", args, 1);

    int ret = meta_redis_parse_command(buf, len, &redis);
    assert(ret == DPI_SUCCESS);

    assert(strcmp(redis.command, "KEYS") == 0);
    assert(strcmp(redis.pattern, "user:*") == 0);
    assert(redis.op_type == REDIS_OP_ADMIN);
    assert(redis.is_dangerous == 1);  /* KEYS is dangerous! */

    test_pass("command_keys");
}

static void test_command_flushall(void)
{
    uint8_t buf[128];
    uint32_t len;
    meta_redis_state_t redis = {0};

    len = build_resp_command(buf, sizeof(buf), "FLUSHALL", NULL, 0);

    int ret = meta_redis_parse_command(buf, len, &redis);
    assert(ret == DPI_SUCCESS);

    assert(strcmp(redis.command, "FLUSHALL") == 0);
    assert(redis.is_dangerous == 1);  /* FLUSHALL is dangerous! */
    assert(redis.op_type == REDIS_OP_ADMIN);

    test_pass("command_flushall");
}

static void test_command_flushdb(void)
{
    uint8_t buf[128];
    uint32_t len;
    meta_redis_state_t redis = {0};

    len = build_resp_command(buf, sizeof(buf), "FLUSHDB", NULL, 0);

    int ret = meta_redis_parse_command(buf, len, &redis);
    assert(ret == DPI_SUCCESS);

    assert(strcmp(redis.command, "FLUSHDB") == 0);
    assert(redis.is_dangerous == 1);
    assert(redis.op_type == REDIS_OP_ADMIN);

    test_pass("command_flushdb");
}

static void test_command_config(void)
{
    uint8_t buf[128];
    uint32_t len;
    meta_redis_state_t redis = {0};

    const char *args[] = {"SET", "maxmemory", "1gb"};
    len = build_resp_command(buf, sizeof(buf), "CONFIG", args, 3);

    int ret = meta_redis_parse_command(buf, len, &redis);
    assert(ret == DPI_SUCCESS);

    assert(strcmp(redis.command, "CONFIG") == 0);
    assert(redis.is_dangerous == 1);  /* CONFIG is dangerous */
    assert(redis.op_type == REDIS_OP_ADMIN);

    test_pass("command_config");
}

static void test_command_select(void)
{
    uint8_t buf[128];
    uint32_t len;
    meta_redis_state_t redis = {0};

    const char *args[] = {"5"};
    len = build_resp_command(buf, sizeof(buf), "SELECT", args, 1);

    int ret = meta_redis_parse_command(buf, len, &redis);
    assert(ret == DPI_SUCCESS);

    assert(strcmp(redis.command, "SELECT") == 0);
    assert(redis.db_index == 5);
    assert(redis.op_type == REDIS_OP_ADMIN);

    test_pass("command_select");
}

static void test_command_hset(void)
{
    uint8_t buf[256];
    uint32_t len;
    meta_redis_state_t redis = {0};

    const char *args[] = {"myhash", "field1", "value1"};
    len = build_resp_command(buf, sizeof(buf), "HSET", args, 3);

    int ret = meta_redis_parse_command(buf, len, &redis);
    assert(ret == DPI_SUCCESS);

    assert(strcmp(redis.command, "HSET") == 0);
    assert(strcmp(redis.key, "myhash") == 0);
    assert(redis.op_type == REDIS_OP_WRITE);

    test_pass("command_hset");
}

static void test_command_lpush(void)
{
    uint8_t buf[256];
    uint32_t len;
    meta_redis_state_t redis = {0};

    const char *args[] = {"mylist", "value1", "value2"};
    len = build_resp_command(buf, sizeof(buf), "LPUSH", args, 3);

    int ret = meta_redis_parse_command(buf, len, &redis);
    assert(ret == DPI_SUCCESS);

    assert(strcmp(redis.command, "LPUSH") == 0);
    assert(strcmp(redis.key, "mylist") == 0);
    assert(redis.op_type == REDIS_OP_WRITE);

    test_pass("command_lpush");
}

static void test_command_sadd(void)
{
    uint8_t buf[256];
    uint32_t len;
    meta_redis_state_t redis = {0};

    const char *args[] = {"myset", "member1"};
    len = build_resp_command(buf, sizeof(buf), "SADD", args, 1);

    int ret = meta_redis_parse_command(buf, len, &redis);
    assert(ret == DPI_SUCCESS);

    assert(strcmp(redis.command, "SADD") == 0);
    assert(strcmp(redis.key, "myset") == 0);
    assert(redis.op_type == REDIS_OP_WRITE);

    test_pass("command_sadd");
}

static void test_command_zadd(void)
{
    uint8_t buf[256];
    uint32_t len;
    meta_redis_state_t redis = {0};

    const char *args[] = {"myzset", "1", "one"};
    len = build_resp_command(buf, sizeof(buf), "ZADD", args, 3);

    int ret = meta_redis_parse_command(buf, len, &redis);
    assert(ret == DPI_SUCCESS);

    assert(strcmp(redis.command, "ZADD") == 0);
    assert(strcmp(redis.key, "myzset") == 0);
    assert(redis.op_type == REDIS_OP_WRITE);

    test_pass("command_zadd");
}

static void test_command_multi(void)
{
    uint8_t buf[64];
    uint32_t len;
    meta_redis_state_t redis = {0};

    len = build_resp_command(buf, sizeof(buf), "MULTI", NULL, 0);

    int ret = meta_redis_parse_command(buf, len, &redis);
    assert(ret == DPI_SUCCESS);

    assert(strcmp(redis.command, "MULTI") == 0);
    assert(redis.op_type == REDIS_OP_TRANS);
    assert(redis.is_dangerous == 1);  /* MULTI is considered dangerous */

    test_pass("command_multi");
}

static void test_command_ping(void)
{
    uint8_t buf[64];
    uint32_t len;
    meta_redis_state_t redis = {0};

    len = build_resp_command(buf, sizeof(buf), "PING", NULL, 0);

    int ret = meta_redis_parse_command(buf, len, &redis);
    assert(ret == DPI_SUCCESS);

    assert(strcmp(redis.command, "PING") == 0);
    assert(redis.op_type == REDIS_OP_READ);
    assert(redis.is_dangerous == 0);

    test_pass("command_ping");
}

static void test_command_info(void)
{
    uint8_t buf[64];
    uint32_t len;
    meta_redis_state_t redis = {0};

    len = build_resp_command(buf, sizeof(buf), "INFO", NULL, 0);

    int ret = meta_redis_parse_command(buf, len, &redis);
    assert(ret == DPI_SUCCESS);

    assert(strcmp(redis.command, "INFO") == 0);
    assert(redis.op_type == REDIS_OP_ADMIN);
    assert(redis.is_dangerous == 1);  /* INFO is dangerous */

    test_pass("command_info");
}

/* ============================================================================
 * Response Parsing Tests
 * ============================================================================ */

static void test_response_ok(void)
{
    uint8_t buf[16];
    uint32_t len = 5;
    meta_redis_state_t redis = {0};

    memcpy(buf, "+OK\r\n", 5);

    int ret = meta_redis_parse_response(buf, len, &redis);
    assert(ret == DPI_SUCCESS);
    assert(redis.auth_success == 1);

    test_pass("response_ok");
}

static void test_response_error(void)
{
    uint8_t buf[128];
    uint32_t len;
    meta_redis_state_t redis = {0};

    len = sprintf((char *)buf, "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n");

    int ret = meta_redis_parse_response(buf, len, &redis);
    assert(ret == DPI_SUCCESS);

    assert(redis.auth_success == 0);
    assert(strstr(redis.error_message, "WRONGTYPE") != NULL);

    test_pass("response_error");
}

static void test_response_err_prefix(void)
{
    uint8_t buf[64];
    uint32_t len;
    meta_redis_state_t redis = {0};

    len = sprintf((char *)buf, "-ERR unknown command 'foobar'\r\n");

    int ret = meta_redis_parse_response(buf, len, &redis);
    assert(ret == DPI_SUCCESS);

    assert(redis.auth_success == 0);
    assert(strstr(redis.error_message, "unknown command") != NULL);

    test_pass("response_err_prefix");
}

/* ============================================================================
 * Dangerous Command Detection Tests
 * ============================================================================ */

static void test_dangerous_flushall(void)
{
    assert(meta_redis_is_dangerous_command("FLUSHALL") == true);
    test_pass("dangerous_flushall");
}

static void test_dangerous_flushdb(void)
{
    assert(meta_redis_is_dangerous_command("FLUSHDB") == true);
    test_pass("dangerous_flushdb");
}

static void test_dangerous_shutdown(void)
{
    assert(meta_redis_is_dangerous_command("SHUTDOWN") == true);
    test_pass("dangerous_shutdown");
}

static void test_dangerous_keys(void)
{
    assert(meta_redis_is_dangerous_command("KEYS") == true);
    test_pass("dangerous_keys");
}

static void test_dangerous_config(void)
{
    assert(meta_redis_is_dangerous_command("CONFIG") == true);
    test_pass("dangerous_config");
}

static void test_dangerous_eval(void)
{
    assert(meta_redis_is_dangerous_command("EVAL") == true);
    assert(meta_redis_is_dangerous_command("SCRIPT") == true);
    test_pass("dangerous_eval");
}

static void test_dangerous_not(void)
{
    assert(meta_redis_is_dangerous_command("GET") == false);
    assert(meta_redis_is_dangerous_command("SET") == false);
    assert(meta_redis_is_dangerous_command("DEL") == false);
    assert(meta_redis_is_dangerous_command("PING") == false);
    test_pass("dangerous_not");
}

/* ============================================================================
 * Operation Type Tests
 * ============================================================================ */

static void test_op_type_read(void)
{
    assert(meta_redis_get_op_type("GET") == REDIS_OP_READ);
    assert(meta_redis_get_op_type("MGET") == REDIS_OP_READ);
    assert(meta_redis_get_op_type("HGET") == REDIS_OP_READ);
    assert(meta_redis_get_op_type("HGETALL") == REDIS_OP_READ);
    assert(meta_redis_get_op_type("LRANGE") == REDIS_OP_READ);
    assert(meta_redis_get_op_type("PING") == REDIS_OP_READ);
    test_pass("op_type_read");
}

static void test_op_type_write(void)
{
    assert(meta_redis_get_op_type("SET") == REDIS_OP_WRITE);
    assert(meta_redis_get_op_type("MSET") == REDIS_OP_WRITE);
    assert(meta_redis_get_op_type("HSET") == REDIS_OP_WRITE);
    assert(meta_redis_get_op_type("LPUSH") == REDIS_OP_WRITE);
    assert(meta_redis_get_op_type("RPUSH") == REDIS_OP_WRITE);
    assert(meta_redis_get_op_type("SADD") == REDIS_OP_WRITE);
    assert(meta_redis_get_op_type("ZADD") == REDIS_OP_WRITE);
    assert(meta_redis_get_op_type("INCR") == REDIS_OP_WRITE);
    test_pass("op_type_write");
}

static void test_op_type_delete(void)
{
    assert(meta_redis_get_op_type("DEL") == REDIS_OP_DELETE);
    assert(meta_redis_get_op_type("UNLINK") == REDIS_OP_DELETE);
    assert(meta_redis_get_op_type("HDEL") == REDIS_OP_DELETE);
    assert(meta_redis_get_op_type("SREM") == REDIS_OP_DELETE);
    assert(meta_redis_get_op_type("ZREM") == REDIS_OP_DELETE);
    test_pass("op_type_delete");
}

static void test_op_type_admin(void)
{
    assert(meta_redis_get_op_type("FLUSHALL") == REDIS_OP_ADMIN);
    assert(meta_redis_get_op_type("FLUSHDB") == REDIS_OP_ADMIN);
    assert(meta_redis_get_op_type("SHUTDOWN") == REDIS_OP_ADMIN);
    assert(meta_redis_get_op_type("CONFIG") == REDIS_OP_ADMIN);
    assert(meta_redis_get_op_type("KEYS") == REDIS_OP_ADMIN);
    assert(meta_redis_get_op_type("INFO") == REDIS_OP_ADMIN);
    assert(meta_redis_get_op_type("SELECT") == REDIS_OP_ADMIN);
    test_pass("op_type_admin");
}

static void test_op_type_trans(void)
{
    assert(meta_redis_get_op_type("MULTI") == REDIS_OP_TRANS);
    assert(meta_redis_get_op_type("EXEC") == REDIS_OP_TRANS);
    assert(meta_redis_get_op_type("WATCH") == REDIS_OP_TRANS);
    test_pass("op_type_trans");
}

/* ============================================================================
 * Operation Type String Tests
 * ============================================================================ */

static void test_op_type_strings(void)
{
    assert(strcmp(meta_redis_op_type_str(REDIS_OP_READ), "READ") == 0);
    assert(strcmp(meta_redis_op_type_str(REDIS_OP_WRITE), "WRITE") == 0);
    assert(strcmp(meta_redis_op_type_str(REDIS_OP_DELETE), "DELETE") == 0);
    assert(strcmp(meta_redis_op_type_str(REDIS_OP_ADMIN), "ADMIN") == 0);
    assert(strcmp(meta_redis_op_type_str(REDIS_OP_TRANS), "TRANS") == 0);
    test_pass("op_type_strings");
}

/* ============================================================================
 * JSON Output Tests
 * ============================================================================ */

static void test_json_output(void)
{
    meta_redis_state_t redis = {0};

    strncpy(redis.command, "SET", sizeof(redis.command) - 1);
    strncpy(redis.key, "session:abc", sizeof(redis.key) - 1);
    redis.db_index = 5;
    redis.op_type = REDIS_OP_WRITE;
    redis.is_dangerous = 0;

    char buf[512];
    int n = meta_redis_to_json(&redis, buf, sizeof(buf));
    assert(n > 0);

    assert(strstr(buf, "SET") != NULL);
    assert(strstr(buf, "session:abc") != NULL);

    test_pass("json_output");
}

static void test_json_dangerous(void)
{
    meta_redis_state_t redis = {0};

    strncpy(redis.command, "KEYS", sizeof(redis.command) - 1);
    strncpy(redis.pattern, "user:*", sizeof(redis.pattern) - 1);
    redis.op_type = REDIS_OP_ADMIN;
    redis.is_dangerous = 1;

    char buf[512];
    int n = meta_redis_to_json(&redis, buf, sizeof(buf));
    assert(n > 0);

    assert(strstr(buf, "KEYS") != NULL);

    test_pass("json_dangerous");
}

/* ============================================================================
 * Incremental RESP Parser Tests (phase 7 wiring)
 * ============================================================================ */

static const char resp_get[] = "*2\r\n$3\r\nGET\r\n$4\r\nkey1\r\n";
static const char resp_ok[] = "+OK\r\n";
static const char resp_err[] = "-ERR unknown command\r\n";

static void test_process_command(void)
{
    meta_redis_state_t st = {0}, out;

    assert(meta_redis_process_packet((const uint8_t *)resp_get,
                                     sizeof(resp_get) - 1, true, &st) == DPI_SUCCESS);
    assert(strcmp(st.command, "GET") == 0);
    assert(strcmp(st.key, "key1") == 0);
    assert(st.op_type == REDIS_OP_READ);
    assert(st.is_dangerous == 0);

    assert(meta_redis_extract(NULL, &out, &st) == DPI_SUCCESS);
    assert(strcmp(out.command, "GET") == 0);
    test_pass("process_command");
}

static void test_process_response(void)
{
    meta_redis_state_t st = {0}, out;

    assert(meta_redis_process_packet((const uint8_t *)resp_ok,
                                     sizeof(resp_ok) - 1, false, &st) == DPI_SUCCESS);
    assert(st.auth_success == 1);

    assert(meta_redis_process_packet((const uint8_t *)resp_err,
                                     sizeof(resp_err) - 1, false, &st) == DPI_SUCCESS);
    assert(strcmp(st.error_message, "ERR unknown command") == 0);
    assert(st.auth_success == 0);

    assert(meta_redis_extract(NULL, &out, &st) == DPI_SUCCESS);
    assert(strcmp(out.error_message, "ERR unknown command") == 0);
    test_pass("process_response");
}

/* A later packet must merge into, not clear, the accumulated state
 * (the underlying parsers memset their local output). */
static void test_process_merges_not_clears(void)
{
    meta_redis_state_t st = {0}, out;

    assert(meta_redis_process_packet((const uint8_t *)resp_get,
                                     sizeof(resp_get) - 1, true, &st) == DPI_SUCCESS);
    assert(meta_redis_process_packet((const uint8_t *)resp_ok,
                                     sizeof(resp_ok) - 1, false, &st) == DPI_SUCCESS);

    assert(strcmp(st.command, "GET") == 0);
    assert(st.auth_success == 1);

    assert(meta_redis_extract(NULL, &out, &st) == DPI_SUCCESS);
    assert(strcmp(out.command, "GET") == 0);
    assert(out.auth_success == 1);
    test_pass("process_merges_not_clears");
}

static void test_process_empty_waits(void)
{
    meta_redis_state_t st = {0}, out;

    assert(meta_redis_extract(NULL, &out, &st) == -DPI_EINVAL);
    test_pass("process_empty_waits");
}

/* ============================================================================
 * Main Test Runner
 * ============================================================================ */

int main(void)
{
    printf("\n=== Redis Metadata Extraction Tests ===\n\n");

    /* Command parsing tests */
    test_command_get();
    test_command_set();
    test_command_del();
    test_command_keys();
    test_command_flushall();
    test_command_flushdb();
    test_command_config();
    test_command_select();
    test_command_hset();
    test_command_lpush();
    test_command_sadd();
    test_command_zadd();
    test_command_multi();
    test_command_ping();
    test_command_info();

    /* Response parsing tests */
    test_response_ok();
    test_response_error();
    test_response_err_prefix();

    /* Incremental parser tests */
    test_process_command();
    test_process_response();
    test_process_merges_not_clears();
    test_process_empty_waits();

    /* Dangerous command detection tests */
    test_dangerous_flushall();
    test_dangerous_flushdb();
    test_dangerous_shutdown();
    test_dangerous_keys();
    test_dangerous_config();
    test_dangerous_eval();
    test_dangerous_not();

    /* Operation type tests */
    test_op_type_read();
    test_op_type_write();
    test_op_type_delete();
    test_op_type_admin();
    test_op_type_trans();
    test_op_type_strings();

    /* Output tests */
    test_json_output();
    test_json_dangerous();

    printf("\n=== All tests passed ===\n\n");
    return 0;
}