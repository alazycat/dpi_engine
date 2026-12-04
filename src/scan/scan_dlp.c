/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_dlp.c - L3 Sensitive Data Detection Stage
 *
 * Design: docs/FILE_SCAN_L3_DLP_DESIGN.md
 *
 * Hand-written matchers instead of POSIX regex (design §2 D1): the
 * shapes are bounded (18-digit ID, 16-19 digit card, "AKIA" + 16), so a
 * scan is shorter, faster and has no backtracking risk. Anything that
 * can be validated is validated (design §2 D2), and matched values never
 * reach the event (design §2 D5).
 */

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "scan_dlp.h"
#include "common/log.h"
#include "common/utils.h"
#include "dpi_errno.h"
#include "filexfer/file_magic.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define DLP_READ_BUF        (64 * 1024)
#define DLP_TEXT_SAMPLE     (4 * 1024)
#define DLP_TEXT_RATIO      95          /* percent printable to accept */
#define DLP_CLOCK_STEP      (1024 * 1024)
#define DLP_REASON_LEN      SCAN_REASON_LEN
#define DLP_KEYWORD_REASON  40          /* room for "dlp:kw:" + term */

/* Rule identifiers, index-aligned with stats.rule_hits */
enum dlp_rule {
    DLP_RULE_EMAIL = 0,
    DLP_RULE_CN_ID,
    DLP_RULE_PHONE_CN,
    DLP_RULE_CARD,
    DLP_RULE_AWS_KEY,
    DLP_RULE_GCP_KEY,
    DLP_RULE_JWT,
    DLP_RULE_PRIVATE_KEY,
    DLP_RULE_PASSWORD,
    DLP_RULE_KEYWORD,
};

static const struct dlp_rule_def {
    const char *id;        /**< Config / stats name */
    const char *reason;    /**< Reason written to the event */
} s_rules[SCAN_DLP_RULE_COUNT] = {
    { "email",       "dlp:email" },
    { "cn_id",       "dlp:cn_id" },
    { "phone_cn",    "dlp:phone_cn" },
    { "card",        "dlp:card" },
    { "aws_key",     "dlp:aws_key" },
    { "gcp_key",     "dlp:gcp_key" },
    { "jwt",         "dlp:jwt" },
    { "private_key", "dlp:private_key" },
    { "password",    "dlp:password" },
    { "keyword",     "dlp:keyword" },
};

/* ============================================================================
 * State
 * ============================================================================ */

struct dlp_state {
    bool configured;
    uint32_t enabled_mask;
    char keywords[SCAN_DLP_KEYWORD_MAX][SCAN_DLP_KEYWORD_LEN];
    uint8_t keyword_shift[SCAN_DLP_KEYWORD_MAX][256]; /**< BMH tables */
    uint32_t keyword_count;
    uint32_t max_bytes;
    uint32_t max_hits;
    bool flag_suspicious;
    uint32_t scan_timeout_ms;
};

static struct dlp_state s_state;
static struct scan_dlp_stats s_stats;

/* ============================================================================
 * Small Helpers
 * ============================================================================ */

static uint64_t now_us(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)(ts.tv_nsec / 1000);
}

static int ascii_lower(int c)
{
    return (c >= 'A' && c <= 'Z') ? (c - 'A' + 'a') : c;
}

static bool is_digit(uint8_t c)
{
    return c >= '0' && c <= '9';
}

static bool is_alnum_upper(uint8_t c)
{
    return (c >= 'A' && c <= 'Z') || is_digit(c);
}

static bool is_base64url(uint8_t c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || is_digit(c) ||
           c == '-' || c == '_';
}

static bool is_alpha(uint8_t c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static bool is_email_local(uint8_t c)
{
    return is_alpha(c) || is_digit(c) || c == '.' || c == '_' || c == '%' ||
           c == '+' || c == '-';
}

static bool is_email_domain(uint8_t c)
{
    return is_alpha(c) || is_digit(c) || c == '.' || c == '-';
}

static bool is_space(uint8_t c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/* Non-zero when the match is not glued to a character of the same class */
static bool boundary_ok(const uint8_t *buf, size_t len, size_t start,
                        size_t end)
{
    bool left_ok = (start == 0) || !is_digit(buf[start - 1]);
    bool right_ok = (end >= len) || !is_digit(buf[end]);

    return left_ok && right_ok;
}

/* Case-insensitive search (ASCII) via Boyer-Moore-Horspool: the shift
 * table turns the naive O(len * nlen) inner loop into an expected
 * O(len / nlen) comparisons per pattern (smell report W1). Tables are
 * uint8_t, valid because every pattern here is shorter than 64 bytes
 * (SCAN_DLP_KEYWORD_LEN); the clamp keeps the table well-defined if
 * that ever changes. */
static void bmh_make_table(const uint8_t *needle, size_t nlen,
                           uint8_t table[256])
{
    size_t j;

    memset(table, (uint8_t)(nlen > 255 ? 255 : nlen), 256);
    for (j = 0; j + 1 < nlen; j++) {
        table[ascii_lower(needle[j])] = (uint8_t)(nlen - 1 - j);
    }
}

/** Search with a pre-built shift table (callers scanning repeatedly) */
static const uint8_t *bmh_find_ci(const uint8_t *buf, size_t len,
                                  const uint8_t *needle, size_t nlen,
                                  const uint8_t *table)
{
    size_t pos;

    if (nlen == 0 || len < nlen) {
        return NULL;
    }

    pos = nlen - 1;
    while (pos < len) {
        size_t start = pos - nlen + 1;
        size_t j = nlen - 1;

        while (ascii_lower(buf[start + j]) == ascii_lower(needle[j])) {
            if (j == 0) {
                return buf + start;
            }
            j--;
        }
        pos += table[ascii_lower(buf[pos])];
    }
    return NULL;
}

/* One-shot convenience: builds the shift table on the stack */
static const uint8_t *find_ci(const uint8_t *buf, size_t len,
                              const uint8_t *needle, size_t nlen)
{
    uint8_t table[256];

    bmh_make_table(needle, nlen, table);
    return bmh_find_ci(buf, len, needle, nlen, table);
}

static bool contains(const uint8_t *buf, size_t len, const char *needle)
{
    return find_ci(buf, len, (const uint8_t *)needle, strlen(needle)) != NULL;
}

/* ============================================================================
 * Validators (design §2 D2)
 * ============================================================================ */

/** GB 11643 mod 11-2 check digit (last char may be X) */
static bool cn_id_checksum_ok(const uint8_t *s)
{
    static const int weights[17] = { 7, 9, 10, 5, 8, 4, 2, 1, 6,
                                     3, 7, 9, 10, 5, 8, 4, 2 };
    static const char check[] = "10X98765432";
    int sum = 0;
    int i;
    char expect;

    for (i = 0; i < 17; i++) {
        sum += (s[i] - '0') * weights[i];
    }
    expect = check[sum % 11];

    if (expect == 'X') {
        return s[17] == 'X' || s[17] == 'x';
    }
    return s[17] == (uint8_t)expect;
}

/** Calendar-valid birth date inside a CN ID (positions 6..13) */
static bool cn_id_date_ok(const uint8_t *s)
{
    int year = (s[6] - '0') * 1000 + (s[7] - '0') * 100 + (s[8] - '0') * 10 +
               (s[9] - '0');
    int month = (s[10] - '0') * 10 + (s[11] - '0');
    int day = (s[12] - '0') * 10 + (s[13] - '0');

    if (year < 1900 || year > 2099 || month < 1 || month > 12 ||
        day < 1 || day > 31) {
        return false;
    }
    return true;
}

/** Luhn check for payment card numbers */
static bool luhn_ok(const uint8_t *digits, size_t len)
{
    int sum = 0;
    bool dbl = false;
    size_t i = len;

    while (i > 0) {
        int d = digits[--i] - '0';

        if (dbl) {
            d *= 2;
            if (d > 9) {
                d -= 9;
            }
        }
        sum += d;
        dbl = !dbl;
    }

    return (sum % 10) == 0;
}

/* ============================================================================
 * Rule Scanners
 * ============================================================================ */

static size_t scan_email(const uint8_t *buf, size_t len, uint32_t limit)
{
    size_t hits = 0;
    size_t i = 0;

    while (i < len && hits < limit) {
        size_t at = i;
        size_t lstart, dend, dot;
        size_t tld;

        while (at < len && buf[at] != '@') {
            at++;
        }
        if (at >= len) {
            break;
        }

        lstart = at;
        while (lstart > 0 && is_email_local(buf[lstart - 1])) {
            lstart--;
        }
        dend = at + 1;
        while (dend < len && is_email_domain(buf[dend])) {
            dend++;
        }

        dot = dend;
        while (dot > at + 1 && buf[dot - 1] != '.') {
            dot--;
        }
        tld = (dot > at + 1 && dot < dend) ? dend - dot : 0;

        if (lstart < at && tld >= 2) {
            size_t k;
            bool tld_alpha = true;

            for (k = dot; k < dend; k++) {
                if (!is_alpha(buf[k])) {
                    tld_alpha = false;
                    break;
                }
            }
            if (tld_alpha) {
                hits++;
            }
        }
        i = (dend > at) ? dend : at + 1;
    }

    return hits;
}

static size_t scan_cn_id(const uint8_t *buf, size_t len, uint32_t limit)
{
    size_t hits = 0;
    size_t i = 0;

    while (i + 18 <= len && hits < limit) {
        size_t j = i;

        while (j < 18 && (is_digit(buf[i + j]) ||
                          (j == 17 && (buf[i + j] == 'X' || buf[i + j] == 'x')))) {
            j++;
        }
        if (j == 18 && boundary_ok(buf, len, i, i + 18) &&
            cn_id_date_ok(buf + i) && cn_id_checksum_ok(buf + i)) {
            hits++;
            i += 18;
            continue;
        }
        i++;
    }

    return hits;
}

static size_t scan_phone_cn(const uint8_t *buf, size_t len, uint32_t limit)
{
    size_t hits = 0;
    size_t i = 0;

    while (i + 11 <= len && hits < limit) {
        size_t j = 0;

        while (j < 11 && is_digit(buf[i + j])) {
            j++;
        }
        if (j == 11 && buf[i] == '1' && buf[i + 1] >= '3' && buf[i + 1] <= '9' &&
            boundary_ok(buf, len, i, i + 11)) {
            hits++;
            i += 11;
            continue;
        }
        i++;
    }

    return hits;
}

static size_t scan_card(const uint8_t *buf, size_t len, uint32_t limit)
{
    size_t hits = 0;
    size_t i = 0;

    while (i + 16 <= len && hits < limit) {
        size_t j = 0;

        while (i + j < len && j <= 19 && is_digit(buf[i + j])) {
            j++;
        }
        if (j >= 16 && j <= 19 && boundary_ok(buf, len, i, i + j) &&
            luhn_ok(buf + i, j)) {
            hits++;
            i += j;
            continue;
        }
        i++;
    }

    return hits;
}

static size_t scan_aws_key(const uint8_t *buf, size_t len, uint32_t limit)
{
    static const char *const prefixes[] = { "AKIA", "ASIA" };
    size_t hits = 0;
    size_t p;

    for (p = 0; p < sizeof(prefixes) / sizeof(prefixes[0]); p++) {
        size_t i = 0;

        while (i + 20 <= len && hits < limit) {
            if (memcmp(buf + i, prefixes[p], 4) == 0) {
                size_t k;
                bool ok = true;

                for (k = 4; k < 20; k++) {
                    if (!is_alnum_upper(buf[i + k])) {
                        ok = false;
                        break;
                    }
                }
                if (ok) {
                    hits++;
                    i += 20;
                    continue;
                }
            }
            i++;
        }
    }

    return hits;
}

static size_t scan_gcp_key(const uint8_t *buf, size_t len, uint32_t limit)
{
    (void)limit;

    if (contains(buf, len, "service_account") &&
        contains(buf, len, "\"private_key\"")) {
        return 1;
    }
    return 0;
}

static size_t scan_jwt(const uint8_t *buf, size_t len, uint32_t limit)
{
    size_t hits = 0;
    size_t i = 0;

    while (i + 16 < len && hits < limit) {
        size_t seg1, seg2, seg3;

        if (memcmp(buf + i, "eyJ", 3) != 0) {
            i++;
            continue;
        }

        seg1 = i + 3;
        while (seg1 < len && is_base64url(buf[seg1])) {
            seg1++;
        }
        if (seg1 >= len || buf[seg1] != '.' || seg1 - i < 12) {
            i++;
            continue;
        }

        seg2 = seg1 + 1;
        while (seg2 < len && is_base64url(buf[seg2])) {
            seg2++;
        }
        if (seg2 >= len || buf[seg2] != '.' || seg2 - seg1 < 8) {
            i++;
            continue;
        }

        seg3 = seg2 + 1;
        while (seg3 < len && is_base64url(buf[seg3])) {
            seg3++;
        }
        if (seg3 - seg2 < 8) {
            i++;
            continue;
        }

        hits++;
        i = seg3;
    }

    return hits;
}

static size_t scan_private_key(const uint8_t *buf, size_t len, uint32_t limit)
{
    static const char *const heads[] = {
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "-----BEGIN PGP PRIVATE KEY BLOCK-----",
        "-----BEGIN ENCRYPTED PRIVATE KEY-----",
    };
    size_t hits = 0;
    size_t p;

    for (p = 0; p < sizeof(heads) / sizeof(heads[0]); p++) {
        uint8_t table[256];
        size_t nlen = strlen(heads[p]);
        size_t i = 0;

        bmh_make_table((const uint8_t *)heads[p], nlen, table);
        while (i < len && hits < limit) {
            const uint8_t *found = bmh_find_ci(buf + i, len - i,
                                               (const uint8_t *)heads[p],
                                               nlen, table);
            if (found == NULL) {
                break;
            }
            hits++;
            i = (size_t)(found - buf) + nlen;
        }
    }

    return hits;
}

static size_t scan_password(const uint8_t *buf, size_t len, uint32_t limit)
{
    static const char *const keys[] = { "password", "passwd", "pwd" };
    size_t hits = 0;
    size_t p;

    for (p = 0; p < sizeof(keys) / sizeof(keys[0]); p++) {
        uint8_t table[256];
        size_t nlen = strlen(keys[p]);
        size_t i = 0;

        bmh_make_table((const uint8_t *)keys[p], nlen, table);
        while (i < len && hits < limit) {
            const uint8_t *found = bmh_find_ci(buf + i, len - i,
                                               (const uint8_t *)keys[p],
                                               nlen, table);
            size_t at;
            size_t vstart;
            size_t vlen;

            if (found == NULL) {
                break;
            }
            at = (size_t)(found - buf) + nlen;
            i = at;

            while (at < len && (buf[at] == ' ' || buf[at] == '\t' ||
                                buf[at] == '"' || buf[at] == '\'')) {
                at++;
            }
            if (at >= len || (buf[at] != '=' && buf[at] != ':')) {
                continue;
            }
            at++;
            while (at < len && (buf[at] == ' ' || buf[at] == '\t' ||
                                buf[at] == '"' || buf[at] == '\'')) {
                at++;
            }

            vstart = at;
            while (at < len && !is_space(buf[at]) && buf[at] != '"' &&
                   buf[at] != '\'' && buf[at] != ',' && buf[at] != ';' &&
                   buf[at] != '\n') {
                at++;
            }
            vlen = at - vstart;

            if (vlen >= 6) {
                hits++;
                i = at;
            }
        }
    }

    return hits;
}

static size_t scan_keywords(const uint8_t *buf, size_t len, uint32_t limit,
                            struct scan_file_result *result)
{
    size_t hits = 0;
    uint32_t k;

    for (k = 0; k < s_state.keyword_count && hits < limit; k++) {
        size_t nlen = strlen(s_state.keywords[k]);
        const uint8_t *table = s_state.keyword_shift[k];
        size_t i = 0;
        size_t rule_hits = 0;

        while (i < len) {
            const uint8_t *found = bmh_find_ci(buf + i, len - i,
                                               (const uint8_t *)s_state.keywords[k],
                                               nlen, table);
            if (found == NULL) {
                break;
            }
            rule_hits++;
            i = (size_t)(found - buf) + nlen;
        }

        if (rule_hits > 0) {
            char reason[DLP_REASON_LEN];
            char term[DLP_KEYWORD_REASON];

            hits += rule_hits;
            s_stats.rule_hits[DLP_RULE_KEYWORD] += rule_hits;

            dpi_strlcpy(term, s_state.keywords[k], sizeof(term));
            snprintf(reason, sizeof(reason), "dlp:kw:%s", term);
            scan_result_add_reason(result, reason);
            (void)limit;
        }
    }

    return hits;
}

/* ============================================================================
 * Content Gate
 * ============================================================================ */

/** Binary by magic category: never run the text scanners (design §2 D3) */
static bool magic_is_binary(const struct scan_file_result *result)
{
    const file_type_info_t *info;

    if (result->magic_type_id <= 0) {
        return false;
    }
    info = file_magic_get_info((file_type_id_t)result->magic_type_id);
    if (info == NULL) {
        return false;
    }

    switch (info->category) {
    case FILE_CAT_ARCHIVE:
    case FILE_CAT_IMAGE:
    case FILE_CAT_VIDEO:
    case FILE_CAT_AUDIO:
    case FILE_CAT_EXECUTABLE:
        return true;
    default:
        return false;
    }
}

/**
 * Printable-ratio gate. Counts ASCII printable plus tab/CR/LF and bytes
 * >= 0x80 (assumed UTF-8 continuation), and rejects buffers holding NUL
 * inside the sample.
 */
static bool looks_text(const uint8_t *buf, size_t len)
{
    size_t sample = (len < DLP_TEXT_SAMPLE) ? len : DLP_TEXT_SAMPLE;
    size_t printable = 0;
    size_t i;

    if (sample == 0) {
        return false;
    }

    for (i = 0; i < sample; i++) {
        uint8_t c = buf[i];

        if (c == 0) {
            return false;
        }
        if ((c >= 0x20 && c <= 0x7e) || c == '\t' || c == '\r' || c == '\n' ||
            c >= 0x80) {
            printable++;
        }
    }

    return printable * 100 >= sample * DLP_TEXT_RATIO;
}

/* ============================================================================
 * Interface Implementation
 * ============================================================================ */

static uint32_t parse_rule_list(const char *rules)
{
    uint32_t mask = 0;
    char buf[SCAN_DLP_RULESET_LEN];
    char *token;

    if (rules == NULL || rules[0] == '\0') {
        return (1u << SCAN_DLP_RULE_COUNT) - 1u;
    }

    dpi_strlcpy(buf, rules, sizeof(buf));
    for (token = strtok(buf, ", "); token != NULL; token = strtok(NULL, ", ")) {
        uint32_t i;
        bool known = false;

        for (i = 0; i < SCAN_DLP_RULE_COUNT; i++) {
            if (strcmp(token, s_rules[i].id) == 0) {
                mask |= 1u << i;
                known = true;
                break;
            }
        }
        if (!known) {
            LOG_WARN("DLP: unknown rule '%s' ignored", token);
        }
    }

    return mask;
}

static void load_keywords(const char *path)
{
    FILE *fp;
    char line[SCAN_DLP_KEYWORD_LEN * 2];

    s_state.keyword_count = 0;
    if (path == NULL || path[0] == '\0') {
        return;
    }

    fp = fopen(path, "r");
    if (fp == NULL) {
        LOG_WARN("DLP: cannot open keyword list %s: %s", path, strerror(errno));
        return;
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        char *p = line;
        size_t len;

        while (*p == ' ' || *p == '\t') {
            p++;
        }
        len = strlen(p);
        while (len > 0 && (p[len - 1] == '\n' || p[len - 1] == '\r' ||
                           p[len - 1] == ' ' || p[len - 1] == '\t')) {
            p[--len] = '\0';
        }
        if (len == 0 || p[0] == '#') {
            continue;
        }
        if (s_state.keyword_count >= SCAN_DLP_KEYWORD_MAX) {
            LOG_WARN("DLP: keyword list %s exceeds %u entries, truncating", path,
                     SCAN_DLP_KEYWORD_MAX);
            break;
        }

        dpi_strlcpy(s_state.keywords[s_state.keyword_count], p,
                    SCAN_DLP_KEYWORD_LEN);
        bmh_make_table((const uint8_t *)p, len,
                       s_state.keyword_shift[s_state.keyword_count]);
        s_state.keyword_count++;
    }

    fclose(fp);
    LOG_INFO("DLP: loaded %u keywords from %s", s_state.keyword_count, path);
}

int scan_dlp_init(const struct scan_dlp_config *cfg)
{
    if (cfg == NULL) {
        return -DPI_EINVAL;
    }

    memset(&s_state, 0, sizeof(s_state));
    memset(&s_stats, 0, sizeof(s_stats));

    s_state.enabled_mask = parse_rule_list(cfg->rules);
    s_state.max_bytes = (cfg->max_bytes > 0) ? cfg->max_bytes
                                            : SCAN_DLP_BYTES_DEFAULT;
    s_state.max_hits = (cfg->max_hits > 0) ? cfg->max_hits
                                          : SCAN_DLP_HITS_DEFAULT;
    s_state.flag_suspicious = cfg->flag_suspicious;
    s_state.scan_timeout_ms = cfg->scan_timeout_ms;

    load_keywords(cfg->keywords_path);
    if (s_state.keyword_count == 0) {
        s_state.enabled_mask &= ~(1u << DLP_RULE_KEYWORD);
    } else if (s_state.enabled_mask & (1u << DLP_RULE_KEYWORD)) {
        LOG_INFO("DLP: keyword rule enabled (%u terms)", s_state.keyword_count);
    }

    s_stats.rules_enabled = (uint32_t)__builtin_popcount(s_state.enabled_mask);
    s_stats.keywords_loaded = s_state.keyword_count;

    if (s_state.enabled_mask == 0) {
        LOG_WARN("DLP: no rules enabled, stage stays idle");
    }

    s_state.configured = true;

    LOG_INFO("DLP: L3 stage configured (rules=%u, max_bytes=%u, max_hits=%u)",
             s_stats.rules_enabled, s_state.max_bytes, s_state.max_hits);

    return DPI_SUCCESS;
}

void scan_dlp_cleanup(void)
{
    memset(&s_state, 0, sizeof(s_state));
}

int scan_dlp_run(const struct scan_file_ctx *ctx,
                 struct scan_file_result *result)
{
    uint8_t *buf;
    uint64_t deadline_us = 0;
    size_t total = 0;
    size_t hit_budget;
    uint32_t rule;
    int fd;

    if (ctx == NULL || result == NULL) {
        return -DPI_EINVAL;
    }
    if (!s_state.configured || s_state.enabled_mask == 0) {
        return DPI_SUCCESS;
    }
    if (magic_is_binary(result)) {
        s_stats.binary_skipped++;
        return DPI_SUCCESS;
    }

    buf = malloc(s_state.max_bytes);
    if (buf == NULL) {
        s_stats.errors++;
        return DPI_SUCCESS;
    }

    fd = open(ctx->path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        free(buf);
        s_stats.errors++;
        return DPI_SUCCESS;
    }

    if (s_state.scan_timeout_ms > 0) {
        deadline_us = now_us() + (uint64_t)s_state.scan_timeout_ms * 1000ull;
    }

    while (total < s_state.max_bytes) {
        size_t want = s_state.max_bytes - total;
        ssize_t n;

        if (want > DLP_READ_BUF) {
            want = DLP_READ_BUF;
        }
        n = read(fd, buf + total, want);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            s_stats.errors++;
            break;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;

        if (deadline_us != 0 && total >= DLP_CLOCK_STEP &&
            (total % DLP_CLOCK_STEP) < (size_t)n && now_us() > deadline_us) {
            s_stats.timeouts++;
            break;
        }
    }
    close(fd);

    if (total == s_state.max_bytes) {
        s_stats.truncated++;
    }
    s_stats.files_scanned++;
    s_stats.bytes_scanned += total;

    if (total == 0 || !looks_text(buf, total)) {
        s_stats.binary_skipped++;
        free(buf);
        return DPI_SUCCESS;
    }

    hit_budget = s_state.max_hits;
    for (rule = 0; rule < SCAN_DLP_RULE_COUNT; rule++) {
        size_t hits = 0;

        if (!(s_state.enabled_mask & (1u << rule))) {
            continue;
        }

        switch (rule) {
        case DLP_RULE_EMAIL:
            hits = scan_email(buf, total, (uint32_t)hit_budget);
            break;
        case DLP_RULE_CN_ID:
            hits = scan_cn_id(buf, total, (uint32_t)hit_budget);
            break;
        case DLP_RULE_PHONE_CN:
            hits = scan_phone_cn(buf, total, (uint32_t)hit_budget);
            break;
        case DLP_RULE_CARD:
            hits = scan_card(buf, total, (uint32_t)hit_budget);
            break;
        case DLP_RULE_AWS_KEY:
            hits = scan_aws_key(buf, total, (uint32_t)hit_budget);
            break;
        case DLP_RULE_GCP_KEY:
            hits = scan_gcp_key(buf, total, (uint32_t)hit_budget);
            break;
        case DLP_RULE_JWT:
            hits = scan_jwt(buf, total, (uint32_t)hit_budget);
            break;
        case DLP_RULE_PRIVATE_KEY:
            hits = scan_private_key(buf, total, (uint32_t)hit_budget);
            break;
        case DLP_RULE_PASSWORD:
            hits = scan_password(buf, total, (uint32_t)hit_budget);
            break;
        case DLP_RULE_KEYWORD:
            /* Keywords add their own reasons and count their own hits */
            hits = scan_keywords(buf, total, (uint32_t)hit_budget, result);
            break;
        default:
            break;
        }

        if (rule == DLP_RULE_KEYWORD) {
            if (hits > 0) {
                result->dlp_hits += (uint32_t)hits;
                hit_budget = (hit_budget > hits) ? hit_budget - hits : 0;
            }
            continue;
        }

        if (hits > 0) {
            scan_result_add_reason(result, s_rules[rule].reason);
            s_stats.rule_hits[rule] += hits;
            result->dlp_hits += (uint32_t)hits;
            s_stats.hits_total += hits;
            hit_budget = (hit_budget > hits) ? hit_budget - hits : 0;
        }
        if (hit_budget == 0) {
            break;
        }
    }

    if (result->dlp_hits > 0) {
        s_stats.files_with_hits++;
        if (s_state.flag_suspicious &&
            result->verdict < SCAN_VERDICT_SUSPICIOUS) {
            result->verdict = SCAN_VERDICT_SUSPICIOUS;
        }
    }

    free(buf);
    return DPI_SUCCESS;
}

void scan_dlp_get_stats(struct scan_dlp_stats *out)
{
    if (out == NULL) {
        return;
    }
    *out = s_stats;
}
