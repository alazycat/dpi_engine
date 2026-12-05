/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_ids_dns.c - DNS question parsing for the dns.query buffer
 *
 * Rules match the decoded name, so the tests build real wire-format
 * messages: header + length-prefixed labels + QTYPE/QCLASS. Malformed
 * messages (compression pointer in the question, truncated labels, no
 * question) must be refused rather than decoded into garbage.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

#include <cmocka.h>

#include "rules/ids_dns.h"
#include "dpi_errno.h"

/** Build one query message for @p name into @p out; returns its length */
static size_t build_query(uint8_t *out, const char *name, uint16_t qtype)
{
    size_t pos = 12;
    const char *label = name;

    memset(out, 0, 12);
    out[4] = 0;                     /* QDCOUNT = 1 (high) */
    out[5] = 1;

    while (*label != '\0') {
        const char *dot = strchr(label, '.');
        size_t len = (dot != NULL) ? (size_t)(dot - label) : strlen(label);

        out[pos++] = (uint8_t)len;
        memcpy(out + pos, label, len);
        pos += len;
        if (dot == NULL) {
            break;
        }
        label = dot + 1;
    }
    out[pos++] = 0;                 /* root label */
    out[pos++] = (uint8_t)(qtype >> 8);
    out[pos++] = (uint8_t)(qtype & 0xFF);
    out[pos++] = 0;                 /* QCLASS = IN */
    out[pos++] = 1;
    return pos;
}

static void test_query_decoded(void **state)
{
    uint8_t buf[512];
    uint8_t name[IDS_DNS_NAME_MAX];
    struct ids_dns_msg msg;
    size_t len = build_query(buf, "evil.example.com", 1);

    (void)state;

    assert_int_equal(ids_dns_parse(buf, len, &msg, name, sizeof(name)),
                     DPI_SUCCESS);
    assert_string_equal((const char *)msg.query, "evil.example.com");
    assert_int_equal(msg.query_len, strlen("evil.example.com"));
    assert_int_equal(msg.qtype, 1);
    assert_int_equal(msg.qclass, 1);
    assert_false(msg.is_response);
}

static void test_single_label_and_root(void **state)
{
    uint8_t buf[512];
    uint8_t name[IDS_DNS_NAME_MAX];
    struct ids_dns_msg msg;
    size_t len = build_query(buf, "localhost", 28);

    (void)state;

    assert_int_equal(ids_dns_parse(buf, len, &msg, name, sizeof(name)),
                     DPI_SUCCESS);
    assert_string_equal((const char *)msg.query, "localhost");
    assert_int_equal(msg.qtype, 28);
}

static void test_rejects_malformed(void **state)
{
    uint8_t buf[512];
    uint8_t name[IDS_DNS_NAME_MAX];
    struct ids_dns_msg msg;
    size_t len = build_query(buf, "a.example", 1);

    (void)state;

    assert_int_equal(ids_dns_parse(NULL, len, &msg, name, sizeof(name)),
                     -DPI_EINVAL);
    assert_int_equal(ids_dns_parse(buf, len, NULL, name, sizeof(name)),
                     -DPI_EINVAL);
    assert_int_equal(ids_dns_parse(buf, len, &msg, NULL, 0), -DPI_EINVAL);
    assert_int_equal(ids_dns_parse(buf, IDS_DNS_HDR_LEN - 1, &msg, name,
                                   sizeof(name)), -DPI_EINVAL);

    /* QDCOUNT = 0: no question to expose */
    buf[5] = 0;
    assert_int_equal(ids_dns_parse(buf, len, &msg, name, sizeof(name)),
                     -DPI_EINVAL);

    /* Compression pointer inside the question name */
    len = build_query(buf, "a.example", 1);
    buf[12] = 0xC0;
    buf[13] = 0x0C;
    assert_int_equal(ids_dns_parse(buf, len, &msg, name, sizeof(name)),
                     -DPI_EINVAL);

    /* Label runs past the message */
    len = build_query(buf, "a.example", 1);
    buf[12] = 60;
    assert_int_equal(ids_dns_parse(buf, len, &msg, name, sizeof(name)),
                     -DPI_EINVAL);

    /* Truncated right after the name (no QTYPE/QCLASS) */
    len = build_query(buf, "a.example", 1);
    assert_int_equal(ids_dns_parse(buf, len - 3, &msg, name, sizeof(name)),
                     -DPI_EINVAL);

    /* Name buffer too small */
    len = build_query(buf, "a.very.long.example.name", 1);
    assert_int_equal(ids_dns_parse(buf, len, &msg, name, 8), -DPI_EINVAL);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_query_decoded),
        cmocka_unit_test(test_single_label_and_root),
        cmocka_unit_test(test_rejects_malformed),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
