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

#include "rules/ids_app.h"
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

/* The provider is the engine's only view of this parser: whatever the
 * parser returns has to arrive as the dns.query buffer, and nothing else. */
struct captured_set {
    struct ids_buffer_set set;
    uint8_t query[IDS_DNS_NAME_MAX];
    int count;
};

static int capture_emit(void *user, const struct ids_buffer_set *set)
{
    struct captured_set *cap = user;

    cap->set = *set;
    cap->count++;
    if (set->buf[IDS_BUF_DNS_QUERY] != NULL) {
        size_t len = set->len[IDS_BUF_DNS_QUERY];

        if (len >= sizeof(cap->query)) {
            len = sizeof(cap->query) - 1;
        }
        memcpy(cap->query, set->buf[IDS_BUF_DNS_QUERY], len);
        cap->query[len] = '\0';
    }
    return 0;
}

static void test_provider_emits_query(void **state)
{
    uint8_t buf[512];
    struct captured_set cap;
    size_t len = build_query(buf, "evil.example.com", 1);

    (void)state;

    memset(&cap, 0, sizeof(cap));
    assert_int_equal(ids_dns_provider.slot_size, 0);
    assert_int_equal(ids_dns_provider.owns_mask, 1u << IDS_BUF_DNS_QUERY);
    /* Stateless: the engine passes slot == NULL */
    assert_int_equal(ids_dns_provider.feed(NULL, true, buf, len, len,
                                           capture_emit, &cap), 0);
    assert_int_equal(cap.count, 1);
    assert_int_equal(cap.set.mask, 1u << IDS_BUF_DNS_QUERY);
    assert_string_equal((const char *)cap.query, "evil.example.com");

    /* Not a DNS question: nothing emitted, and no error raised */
    memset(&cap, 0, sizeof(cap));
    assert_int_equal(ids_dns_provider.feed(NULL, true, buf, 4, 4,
                                           capture_emit, &cap), 0);
    assert_int_equal(cap.count, 0);
}

/* Registry: closed table, lookup by app protocol */
static void test_registry(void **state)
{
    const struct ids_app_provider *p;

    (void)state;

    p = ids_app_provider_for(IDS_RULE_APP_DNS);
    assert_non_null(p);
    assert_string_equal(p->name, "dns");
    assert_int_equal(ids_app_provider_count(), 3);   /* http, tls, dns */
    /* Protocols without a provider resolve to NULL, not to DNS */
    assert_null(ids_app_provider_for(IDS_RULE_APP_SMTP));
    assert_null(ids_app_provider_for(IDS_RULE_APP_ANY));
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_query_decoded),
        cmocka_unit_test(test_single_label_and_root),
        cmocka_unit_test(test_rejects_malformed),
        cmocka_unit_test(test_provider_emits_query),
        cmocka_unit_test(test_registry),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
