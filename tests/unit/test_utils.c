/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_utils.c - Unit tests for utility functions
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

#include "common/utils.h"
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
 * dpi_strlcpy Tests
 * ============================================================================ */

static void test_strlcpy_normal(void **state)
{
    char dest[16];
    const char *src = "hello";
    char *ret;

    ret = dpi_strlcpy(dest, src, sizeof(dest));

    assert_non_null(ret);
    assert_string_equal(dest, "hello");
}

static void test_strlcpy_truncate(void **state)
{
    char dest[8];
    const char *src = "hello world";
    char *ret;

    ret = dpi_strlcpy(dest, src, sizeof(dest));

    assert_non_null(ret);
    assert_string_equal(dest, "hello w");  /* Truncated with null */
    assert_int_equal(dest[7], '\0');
}

static void test_strlcpy_null_dest(void **state)
{
    char *ret;

    ret = dpi_strlcpy(NULL, "test", 10);

    assert_null(ret);
}

static void test_strlcpy_null_src(void **state)
{
    char dest[16] = "original";

    dpi_strlcpy(dest, NULL, sizeof(dest));

    assert_string_equal(dest, "original");
}

static void test_strlcpy_zero_size(void **state)
{
    char dest[16] = "original";

    dpi_strlcpy(dest, "test", 0);

    assert_string_equal(dest, "original");
}

static void test_strlcpy_empty_string(void **state)
{
    char dest[16] = "original";

    dpi_strlcpy(dest, "", sizeof(dest));

    assert_string_equal(dest, "");
}

/* ============================================================================
 * dpi_ip_to_str Tests
 * ============================================================================ */

static void test_ip_to_str_normal(void **state)
{
    char buf[32];
    uint32_t ip;

    /* 192.168.1.1 in network byte order (as used in IP headers) */
    ip = htonl((192 << 24) | (168 << 16) | (1 << 8) | 1);

    dpi_ip_to_str(ip, buf, sizeof(buf));

    assert_string_equal(buf, "192.168.1.1");
}

static void test_ip_to_str_null_buf(void **state)
{
    uint32_t ip = htonl(0x7f000001);

    /* Should not crash */
    dpi_ip_to_str(ip, NULL, 0);
}

static void test_ip_to_str_small_buffer(void **state)
{
    char buf[4];
    uint32_t ip = htonl(0x7f000001);

    dpi_ip_to_str(ip, buf, sizeof(buf));

    /* Should truncate safely */
    assert_int_equal(buf[3], '\0');
}

/* ============================================================================
 * dpi_time_format Tests
 * ============================================================================ */

static void test_time_format_normal(void **state)
{
    char buf[64];
    time_t ts = 0;  /* Unix epoch */

    dpi_time_format(ts, buf, sizeof(buf));

    /* Should contain 1970 */
    assert_non_null(strstr(buf, "1970"));
}

static void test_time_format_null_buf(void **state)
{
    /* Should not crash */
    dpi_time_format(0, NULL, 0);
}

/* ============================================================================
 * dpi_flow_key_hash Tests
 * ============================================================================ */

static void test_flow_key_hash_consistency(void **state)
{
    struct flow_key key;

    memset(&key, 0, sizeof(key));
    dpi_ip_addr_set_v4(&key.src_ip, htonl(0x0a000001));
    dpi_ip_addr_set_v4(&key.dst_ip, htonl(0x0a000002));
    key.src_port = htons(12345);
    key.dst_port = htons(80);
    key.protocol = IPPROTO_TCP;
    key.vlan_id = 0;

    uint32_t hash1 = dpi_flow_key_hash(&key);
    uint32_t hash2 = dpi_flow_key_hash(&key);

    assert_int_equal(hash1, hash2);
}

static void test_flow_key_hash_different_keys(void **state)
{
    struct flow_key key1, key2;

    memset(&key1, 0, sizeof(key1));
    dpi_ip_addr_set_v4(&key1.src_ip, htonl(0x0a000001));
    dpi_ip_addr_set_v4(&key1.dst_ip, htonl(0x0a000002));
    key1.src_port = htons(12345);
    key1.dst_port = htons(80);
    key1.protocol = IPPROTO_TCP;
    key1.vlan_id = 0;

    memset(&key2, 0, sizeof(key2));
    dpi_ip_addr_set_v4(&key2.src_ip, htonl(0x0a000001));
    dpi_ip_addr_set_v4(&key2.dst_ip, htonl(0x0a000002));
    key2.src_port = htons(12346);  /* Different port */
    key2.dst_port = htons(80);
    key2.protocol = IPPROTO_TCP;
    key2.vlan_id = 0;

    uint32_t hash1 = dpi_flow_key_hash(&key1);
    uint32_t hash2 = dpi_flow_key_hash(&key2);

    /* Different keys should (likely) produce different hashes */
    assert_int_not_equal(hash1, hash2);
}

static void test_flow_key_hash_null(void **state)
{
    uint32_t hash = dpi_flow_key_hash(NULL);

    assert_int_equal(hash, 0);
}

/* ============================================================================
 * dpi_strerror Tests
 * ============================================================================ */

static void test_strerror_known_error(void **state)
{
    const char *msg;

    msg = dpi_strerror(DPI_SUCCESS);
    assert_non_null(msg);
    assert_string_equal(msg, "Success");

    msg = dpi_strerror(-DPI_EINVAL);
    assert_non_null(msg);
    assert_string_equal(msg, "Invalid argument");

    msg = dpi_strerror(-DPI_ENOMEM);
    assert_non_null(msg);
    assert_string_equal(msg, "Out of memory");
}

static void test_strerror_unknown_error(void **state)
{
    const char *msg;

    msg = dpi_strerror(-9999);
    assert_non_null(msg);
    assert_string_equal(msg, "Unknown error");
}


/* ============================================================================
 * Digest Tests (RFC 1321 / FIPS 180-2 vectors)
 *
 * These were missing while both implementations were wrong: the MD5
 * output loop interleaved the state words and SHA-256 mixed byte and bit
 * length accounting, so every restored-file digest in the pipeline was
 * garbage for non-empty input.
 * ============================================================================ */

static void assert_digest(const char *input, size_t len, const char *want_md5,
                          const char *want_sha256)
{
    struct dpi_md5_ctx md5;
    struct dpi_sha256_ctx sha;
    uint8_t md5_digest[DPI_MD5_DIGEST_SIZE];
    uint8_t sha_digest[DPI_SHA256_DIGEST_SIZE];
    char hex[DPI_SHA256_DIGEST_SIZE * 2 + 1];

    dpi_md5_init(&md5);
    dpi_md5_update(&md5, input, len);
    dpi_md5_final(&md5, md5_digest);
    assert_string_equal(dpi_digest_to_hex(md5_digest, sizeof(md5_digest), hex),
                        want_md5);

    dpi_sha256_init(&sha);
    dpi_sha256_update(&sha, input, len);
    dpi_sha256_final(&sha, sha_digest);
    assert_string_equal(dpi_digest_to_hex(sha_digest, sizeof(sha_digest), hex),
                        want_sha256);
}

static void test_digest_empty(void **state)
{
    (void)state;

    assert_digest("", 0, "d41d8cd98f00b204e9800998ecf8427e",
                  "e3b0c44298fc1c149afbf4c8996fb924"
                  "27ae41e4649b934ca495991b7852b855");
}

static void test_digest_abc(void **state)
{
    (void)state;

    assert_digest("abc", 3, "900150983cd24fb0d6963f7d28e17f72",
                  "ba7816bf8f01cfea414140de5dae2223"
                  "b00361a396177a9cb410ff61f20015ad");
}

static void test_digest_rfc1321_vector(void **state)
{
    static const char input[] = "1234567890123456789012345678901234567890"
                                "1234567890123456789012345678901234567890";
    (void)state;

    assert_digest(input, strlen(input),
                  "57edf4a22be3c955ac49da2e2107b67a",
                  "f371bc4a311f2b009eef952dd83ca80e"
                  "2b60026c8e935592d0f9c308453c813e");
}

static void test_digest_streaming_matches_one_shot(void **state)
{
    static const char input[] = "The quick brown fox jumps over the lazy dog";
    struct dpi_md5_ctx md5;
    uint8_t whole[DPI_MD5_DIGEST_SIZE];
    uint8_t chunked[DPI_MD5_DIGEST_SIZE];
    size_t i;

    (void)state;

    dpi_md5(input, strlen(input), whole);

    /* One byte at a time exercises the update() buffer boundaries */
    dpi_md5_init(&md5);
    for (i = 0; i < strlen(input); i++) {
        dpi_md5_update(&md5, input + i, 1);
    }
    dpi_md5_final(&md5, chunked);

    assert_memory_equal(whole, chunked, sizeof(whole));
}

/* ============================================================================
 * Main
 * ============================================================================ */

int main(void)
{
    const struct CMUnitTest tests[] = {
        /* dpi_strlcpy tests */
        /* digest vectors */
        cmocka_unit_test(test_digest_empty),
        cmocka_unit_test(test_digest_abc),
        cmocka_unit_test(test_digest_rfc1321_vector),
        cmocka_unit_test(test_digest_streaming_matches_one_shot),
        cmocka_unit_test_setup_teardown(test_strlcpy_normal, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_strlcpy_truncate, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_strlcpy_null_dest, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_strlcpy_null_src, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_strlcpy_zero_size, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_strlcpy_empty_string, test_setup, test_teardown),

        /* dpi_ip_to_str tests */
        cmocka_unit_test_setup_teardown(test_ip_to_str_normal, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ip_to_str_null_buf, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ip_to_str_small_buffer, test_setup, test_teardown),

        /* dpi_time_format tests */
        cmocka_unit_test_setup_teardown(test_time_format_normal, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_time_format_null_buf, test_setup, test_teardown),

        /* dpi_flow_key_hash tests */
        cmocka_unit_test_setup_teardown(test_flow_key_hash_consistency, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_flow_key_hash_different_keys, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_flow_key_hash_null, test_setup, test_teardown),

        /* dpi_strerror tests */
        cmocka_unit_test_setup_teardown(test_strerror_known_error, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_strerror_unknown_error, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
