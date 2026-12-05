/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_dlp.c - L3 Sensitive Data Detection Stage
 *
 * Design: docs/FILE_SCAN_L3_DLP_DESIGN.md
 *
 * Two matcher families instead of regexes (design §2 D1):
 *
 * - Shape scanners (email, CN ID, CN mobile, bank card, JWT) are
 *   hand-written single-pass state machines, because the shapes are
 *   bounded and a regex engine would only add backtracking risk.
 * - Literal patterns (operator keywords, PEM headers, password keys,
 *   cloud key prefixes) all go into ONE Aho-Corasick automaton
 *   (scan_ac.h), so the cost is one pass over the buffer no matter how
 *   many patterns are configured. Measured before/after: 1000 keywords
 *   on a 4 MiB file went from 1172 ms to a single-digit millisecond
 *   range (tests/perf/test_perf_dlp.c).
 *
 * Anything that can be validated is validated (design §2 D2), and
 * matched values never reach the event (design §2 D5).
 */

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "scan_ac.h"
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
#define DLP_REASON_LEN      SCAN_REASON_LEN
#define DLP_KEYWORD_REASON  40          /* room for "dlp:kw:" + term */
#define DLP_LIT_MAX         (SCAN_DLP_KEYWORD_MAX + 16)
#define DLP_SHAPE_POLL_STEP (64 * 1024) /* shape pass deadline granularity */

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

/** Which rule owns a literal pattern, and its index inside that rule's set */
struct dlp_lit_slot {
    uint8_t rule;       /**< enum dlp_rule */
    uint16_t sub;       /**< index inside the rule's own pattern table */
    uint16_t plen;      /**< pattern length (needed by the validators) */
};

/** Per-file accumulator filled by the single literal pass */
struct dlp_lit_hits {
    const uint8_t *buf;
    size_t len;
    uint32_t keyword[SCAN_DLP_KEYWORD_MAX];
    uint32_t private_key;
    uint32_t password;
    uint32_t aws;
    size_t aws_until;       /**< end of the last accepted AWS key */
    bool gcp_marker[2];     /**< service_account, "private_key" */
    uint32_t total;         /**< matches so far (against max_hits) */
    uint32_t budget;
    uint64_t deadline_us;   /**< 0 = no wall-clock budget */
    bool timed_out;
};

struct dlp_state {
    bool configured;
    uint32_t enabled_mask;
    char keywords[SCAN_DLP_KEYWORD_MAX][SCAN_DLP_KEYWORD_LEN];
    uint32_t keyword_count;
    struct scan_ac *ac;                 /**< all literal patterns, one pass */
    struct dlp_lit_slot lit[DLP_LIT_MAX];
    uint32_t lit_count;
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

/* ============================================================================
 * Literal Matchers (one Aho-Corasick pass, see scan_ac.h)
 * ============================================================================ */

/* Built-in literal pattern sets. Groups are appended to the pattern array
 * in this order and tracked by s_state.lit[]; keep them contiguous. */
static const char *const s_private_key_heads[] = {
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----",
};
#define PRIVATE_KEY_HEAD_COUNT \
    (sizeof(s_private_key_heads) / sizeof(s_private_key_heads[0]))

static const char *const s_password_keys[] = { "password", "passwd", "pwd" };
#define PASSWORD_KEY_COUNT (sizeof(s_password_keys) / sizeof(s_password_keys[0]))

static const char *const s_aws_prefixes[] = { "AKIA", "ASIA" };
#define AWS_PREFIX_COUNT (sizeof(s_aws_prefixes) / sizeof(s_aws_prefixes[0]))

static const char *const s_gcp_markers[] = {
    "service_account",
    "\"private_key\"",
};
#define GCP_MARKER_COUNT (sizeof(s_gcp_markers) / sizeof(s_gcp_markers[0]))

/**
 * "password" followed by a separator and a value of at least 6 chars.
 * Mirrors the pre-automaton scanner: a bare mention of the word is not a
 * finding, a plausible assignment is.
 */
static bool password_value_at(const uint8_t *buf, size_t len, size_t at)
{
    size_t vstart;

    while (at < len && (buf[at] == ' ' || buf[at] == '\t' || buf[at] == '"' ||
                        buf[at] == '\'')) {
        at++;
    }
    if (at >= len || (buf[at] != '=' && buf[at] != ':')) {
        return false;
    }
    at++;
    while (at < len && (buf[at] == ' ' || buf[at] == '\t' || buf[at] == '"' ||
                        buf[at] == '\'')) {
        at++;
    }

    vstart = at;
    while (at < len && !is_space(buf[at]) && buf[at] != '"' &&
           buf[at] != '\'' && buf[at] != ',' && buf[at] != ';' &&
           buf[at] != '\n') {
        at++;
    }

    return (at - vstart) >= 6;
}

/** AWS access key body: exactly 16 uppercase alphanumerics after the prefix */
static bool aws_body_ok(const uint8_t *buf, size_t len, size_t at)
{
    size_t k;

    if (at + 16 > len) {
        return false;
    }
    for (k = 0; k < 16; k++) {
        if (!is_alnum_upper(buf[at + k])) {
            return false;
        }
    }
    return true;
}

/** Match callback: dispatch one automaton hit to its owning rule */
static bool dlp_lit_match(void *user, uint32_t pattern, size_t end)
{
    struct dlp_lit_hits *h = user;
    const struct dlp_lit_slot *slot;

    if (pattern >= s_state.lit_count) {
        return true;
    }
    slot = &s_state.lit[pattern];

    switch (slot->rule) {
    case DLP_RULE_KEYWORD:
        h->keyword[slot->sub]++;
        break;
    case DLP_RULE_PRIVATE_KEY:
        h->private_key++;
        break;
    case DLP_RULE_PASSWORD:
        if (!password_value_at(h->buf, h->len, end)) {
            return true;
        }
        h->password++;
        break;
    case DLP_RULE_AWS_KEY: {
        size_t start = end - slot->plen;

        /* The old scanner consumed the 20 bytes of an accepted key, so a
         * key overlapping one already counted must not count twice. */
        if (start < h->aws_until) {
            return true;
        }
        if (!aws_body_ok(h->buf, h->len, end)) {
            return true;
        }
        h->aws++;
        h->aws_until = end + 16;
        break;
    }
    case DLP_RULE_GCP_KEY:
        h->gcp_marker[slot->sub] = true;
        break;
    default:
        return true;
    }

    h->total++;
    return h->total < h->budget;
}

/** Deadline hook: called by the automaton every SCAN_AC_POLL_STEP bytes */
static bool dlp_lit_poll(void *user)
{
    struct dlp_lit_hits *h = user;

    if (h->deadline_us == 0) {
        return true;
    }
    if (now_us() <= h->deadline_us) {
        return true;
    }
    h->timed_out = true;
    return false;
}

/** One pass over every literal pattern configured for this process */
static void dlp_literal_pass(const uint8_t *buf, size_t len,
                             uint64_t deadline_us, struct dlp_lit_hits *h)
{
    struct scan_ac_hooks hooks;
    bool aborted = false;

    memset(h, 0, sizeof(*h));
    h->buf = buf;
    h->len = len;
    h->budget = s_state.max_hits;
    h->deadline_us = deadline_us;

    if (s_state.ac == NULL) {
        return;
    }

    hooks.on_match = dlp_lit_match;
    hooks.on_poll = dlp_lit_poll;
    hooks.user = h;

    (void)scan_ac_scan(s_state.ac, buf, len, &hooks, &aborted);

    if (h->timed_out) {
        s_stats.timeouts++;
    }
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

/* ============================================================================
 * Shape Scanners (email + the three numeric rules, one pass)
 * ============================================================================
 *
 * All four rules key off exactly two shapes: an '@' (email) or a maximal
 * digit run (CN ID, CN mobile, bank card). Scanning them separately costs
 * one full pass per rule and, worse, the numeric scanners re-tested a
 * 16-20 byte lookahead at *every* byte position. One pass that finds the
 * runs and then classifies each run by length does the same work in
 * O(bytes) with no per-position lookahead.
 *
 * Run-length equivalence with the old per-position scanners: a maximal
 * digit run of length L only satisfies boundary_ok() at offsets that keep
 * it inside the run, which is impossible unless L is exactly the length
 * the rule wants. So "L match" is exactly what "every start position must
 * be tried" collapsed to.
 */

/* Hot-loop byte classes for the shape pass: one 256-byte table lookup
 * instead of comparing against '@' plus two bounds tests for digits. */
enum shape_class {
    SHAPE_OTHER = 0,
    SHAPE_DIGIT = 1,
    SHAPE_AT = 2,
};

static uint8_t s_shape_class[256];

static void shape_class_init(void)
{
    int c;

    memset(s_shape_class, SHAPE_OTHER, sizeof(s_shape_class));
    for (c = '0'; c <= '9'; c++) {
        s_shape_class[c] = SHAPE_DIGIT;
    }
    s_shape_class['@'] = SHAPE_AT;
}

struct dlp_shape_hits {
    uint32_t email;
    uint32_t cn_id;
    uint32_t phone_cn;
    uint32_t card;
    bool timed_out;
};

/** Validate one maximal digit run against every enabled numeric rule */
static void shape_digit_run(const uint8_t *buf, size_t len, size_t start,
                            size_t end, uint32_t limit,
                            struct dlp_shape_hits *h)
{
    size_t run = end - start;

    if ((s_state.enabled_mask & (1u << DLP_RULE_CN_ID)) &&
        h->cn_id < limit) {
        size_t id_end = end;
        bool id_shape = (run == 18);

        /* GB 11643 check digit may be 'X'/'x', i.e. 17 digits + letter */
        if (run == 17 && end < len && (buf[end] == 'X' || buf[end] == 'x')) {
            id_end = end + 1;
            id_shape = true;
        }
        if (id_shape && boundary_ok(buf, len, start, id_end) &&
            cn_id_date_ok(buf + start) && cn_id_checksum_ok(buf + start)) {
            h->cn_id++;
        }
    }

    if ((s_state.enabled_mask & (1u << DLP_RULE_PHONE_CN)) &&
        h->phone_cn < limit && run == 11 && buf[start] == '1' &&
        buf[start + 1] >= '3' && buf[start + 1] <= '9' &&
        boundary_ok(buf, len, start, end)) {
        h->phone_cn++;
    }

    if ((s_state.enabled_mask & (1u << DLP_RULE_CARD)) && h->card < limit &&
        run >= 16 && run <= 19 && boundary_ok(buf, len, start, end) &&
        luhn_ok(buf + start, run)) {
        h->card++;
    }
}

/**
 * Validate the e-mail whose '@' sits at @p at.
 *
 * The local part extends left, the domain extends right; both scans are
 * disjoint across '@' positions (the next '@' can only sit behind the end
 * of the previous domain run), so the total work stays linear even though
 * the pass resumes right after the '@' instead of skipping the domain.
 * Resuming there matters: a phone number or card inside a domain is still
 * reported, exactly as the separate scanners did.
 */
static bool shape_email_at(const uint8_t *buf, size_t len, size_t at)
{
    size_t lstart = at;
    size_t dend = at + 1;
    size_t dot;
    size_t tld;
    size_t k;

    while (lstart > 0 && is_email_local(buf[lstart - 1])) {
        lstart--;
    }
    while (dend < len && is_email_domain(buf[dend])) {
        dend++;
    }

    dot = dend;
    while (dot > at + 1 && buf[dot - 1] != '.') {
        dot--;
    }
    tld = (dot > at + 1 && dot < dend) ? dend - dot : 0;

    if (lstart >= at || tld < 2) {
        return false;
    }
    for (k = dot; k < dend; k++) {
        if (!is_alpha(buf[k])) {
            return false;
        }
    }
    return true;
}

/**
 * One pass over the buffer for the four shape rules.
 *
 * The byte loop is specialised on which half is enabled: with only the
 * e-mail rule on, memchr() finds the '@' positions at vector speed and
 * digit runs are never walked; with only numeric rules on, the '@' test
 * disappears. Both halves on (the common case) walks runs and '@' together.
 */
static void dlp_shape_pass(const uint8_t *buf, size_t len,
                           uint64_t deadline_us, struct dlp_shape_hits *h)
{
    const uint32_t limit = s_state.max_hits;
    const uint32_t mask = s_state.enabled_mask;
    const bool want_email = (mask & (1u << DLP_RULE_EMAIL)) != 0;
    const bool want_digits = (mask & ((1u << DLP_RULE_CN_ID) |
                                      (1u << DLP_RULE_PHONE_CN) |
                                      (1u << DLP_RULE_CARD))) != 0;
    size_t next_check = DLP_SHAPE_POLL_STEP;
    size_t i = 0;

    memset(h, 0, sizeof(*h));

    /* No shape rule enabled: do not walk the buffer at all (jwt-only,
     * keyword-only and literal-only configurations land here) */
    if (!want_email && !want_digits) {
        return;
    }

    if (want_email && !want_digits) {
        /* E-mail only: let memchr() find the '@' positions */
        const uint8_t *p = buf;
        const uint8_t *end = buf + len;

        while (p < end && h->email < limit) {
            size_t at;

            p = memchr(p, '@', (size_t)(end - p));
            if (p == NULL) {
                break;
            }
            at = (size_t)(p - buf);
            if (shape_email_at(buf, len, at)) {
                h->email++;
            }
            p++;

            if (deadline_us != 0 && at >= next_check) {
                if (now_us() > deadline_us) {
                    h->timed_out = true;
                    return;
                }
                next_check = at + DLP_SHAPE_POLL_STEP;
            }
        }
        return;
    }

    while (i < len) {
        uint8_t cls = s_shape_class[buf[i]];

        if (cls == SHAPE_DIGIT) {
            size_t start = i++;

            /* The byte at @c start is known to be a digit, so the walk
             * starts at the next one (one table load per byte, not two) */
            while (i < len && s_shape_class[buf[i]] == SHAPE_DIGIT) {
                i++;
            }
            if (want_digits) {
                shape_digit_run(buf, len, start, i, limit, h);
            }
            if (deadline_us != 0 && i >= next_check) {
                if (now_us() > deadline_us) {
                    h->timed_out = true;
                    return;
                }
                next_check = i + DLP_SHAPE_POLL_STEP;
            }
            continue;
        }

        if (cls == SHAPE_AT && want_email) {
            if (h->email < limit && shape_email_at(buf, len, i)) {
                h->email++;
            }
        }
        i++;
    }
}

/**
 * JWT: three base64url segments whose header starts with "eyJ".
 *
 * A candidate start i must satisfy i < len - 16 (the old loop compared
 * three bytes per position up to there) and needs buf[i+2] == 'J'.
 * Prefiltering on 'J' instead of 'e' or "ey" is what makes this cheap:
 * prose is ~12% 'e' (so memchr('e') finds a candidate every few bytes and
 * costs the same as the byte loop) but uppercase 'J' is rare enough that
 * memchr() usually walks the buffer once with a single comparison, and
 * the two remaining bytes are then plain compares instead of a libc
 * memcmp per position.
 */
static size_t scan_jwt(const uint8_t *buf, size_t len, uint32_t limit)
{
    size_t hits = 0;
    size_t i = 0;
    size_t end;

    if (len <= 16) {
        return 0;
    }
    end = len - 16;

    while (i < end && hits < limit) {
        size_t seg1, seg2, seg3;
        const uint8_t *j_at = memchr(buf + i + 2, 'J', (end + 2) - (i + 2));
        size_t start;

        if (j_at == NULL) {
            break;
        }
        start = (size_t)(j_at - buf) - 2;
        if (buf[start] != 'e' || buf[start + 1] != 'y') {
            /* Next candidate is one byte on; its 'J' is the next byte we
             * have not looked at yet, so nothing is skipped. */
            i = start + 1;
            continue;
        }
        i = start;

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
        s_state.keyword_count++;
    }

    fclose(fp);
    LOG_INFO("DLP: loaded %u keywords from %s", s_state.keyword_count, path);
}

/**
 * Build the single literal automaton over every enabled literal rule.
 *
 * Patterns are appended group by group and the slot table records which
 * rule owns each index; the groups are few and small, so the extra table
 * is cheaper than six separate automata (and one pass instead of six).
 */
static int build_literals(void)
{
    const char *patterns[DLP_LIT_MAX];
    uint32_t n = 0;
    uint32_t i;

    scan_ac_free(s_state.ac);
    s_state.ac = NULL;
    s_state.lit_count = 0;

    for (i = 0; i < s_state.keyword_count; i++) {
        if (!(s_state.enabled_mask & (1u << DLP_RULE_KEYWORD))) {
            break;
        }
        patterns[n] = s_state.keywords[i];
        s_state.lit[n].rule = DLP_RULE_KEYWORD;
        s_state.lit[n].sub = (uint16_t)i;
        s_state.lit[n].plen = (uint16_t)strlen(s_state.keywords[i]);
        n++;
    }

#define ADD_GROUP(mask_bit, table, count, rule_id)                            \
    do {                                                                      \
        if (s_state.enabled_mask & (1u << (mask_bit))) {                       \
            for (i = 0; i < (uint32_t)(count); i++) {                          \
                patterns[n] = (table)[i];                                     \
                s_state.lit[n].rule = (rule_id);                               \
                s_state.lit[n].sub = (uint16_t)i;                              \
                s_state.lit[n].plen = (uint16_t)strlen((table)[i]);             \
                n++;                                                          \
            }                                                                  \
        }                                                                     \
    } while (0)

    ADD_GROUP(DLP_RULE_PRIVATE_KEY, s_private_key_heads,
              PRIVATE_KEY_HEAD_COUNT, DLP_RULE_PRIVATE_KEY);
    ADD_GROUP(DLP_RULE_PASSWORD, s_password_keys, PASSWORD_KEY_COUNT,
              DLP_RULE_PASSWORD);
    ADD_GROUP(DLP_RULE_AWS_KEY, s_aws_prefixes, AWS_PREFIX_COUNT,
              DLP_RULE_AWS_KEY);
    ADD_GROUP(DLP_RULE_GCP_KEY, s_gcp_markers, GCP_MARKER_COUNT,
              DLP_RULE_GCP_KEY);
#undef ADD_GROUP

    if (n == 0) {
        return DPI_SUCCESS;
    }
    if (n > DLP_LIT_MAX) {
        return -DPI_EINVAL;
    }

    s_state.ac = scan_ac_build(patterns, n);
    if (s_state.ac == NULL) {
        return -DPI_ENOMEM;
    }
    s_state.lit_count = n;

    return DPI_SUCCESS;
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

    shape_class_init();
    load_keywords(cfg->keywords_path);
    if (s_state.keyword_count == 0) {
        s_state.enabled_mask &= ~(1u << DLP_RULE_KEYWORD);
    } else if (s_state.enabled_mask & (1u << DLP_RULE_KEYWORD)) {
        LOG_INFO("DLP: keyword rule enabled (%u terms)", s_state.keyword_count);
    }

    if (build_literals() != DPI_SUCCESS) {
        /* Detection degrades, it does not fail: the shape scanners are
         * unaffected and the stage contract allows a partial verdict. */
        LOG_ERROR("DLP: literal automaton build failed, literal rules off");
        s_state.enabled_mask &= ~((1u << DLP_RULE_KEYWORD) |
                                  (1u << DLP_RULE_PRIVATE_KEY) |
                                  (1u << DLP_RULE_PASSWORD) |
                                  (1u << DLP_RULE_AWS_KEY) |
                                  (1u << DLP_RULE_GCP_KEY));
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
    scan_ac_free(s_state.ac);
    memset(&s_state, 0, sizeof(s_state));
}

int scan_dlp_run(const struct scan_file_ctx *ctx,
                 struct scan_file_result *result)
{
    struct dlp_lit_hits lit;
    struct dlp_shape_hits shape;
    uint8_t *buf;
    uint64_t deadline_us = 0;
    size_t total = 0;
    size_t hit_budget;
    bool timed_out = false;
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

        if (deadline_us != 0 && now_us() > deadline_us) {
            s_stats.timeouts++;
            timed_out = true;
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

    /* Two passes for seven rules: literal patterns through the automaton,
     * the four shape rules (email + three numeric) through one run
     * classifier. Each pass owns its deadline check and hit budget. */
    dlp_literal_pass(buf, total, deadline_us, &lit);
    dlp_shape_pass(buf, total, deadline_us, &shape);
    if (lit.timed_out || shape.timed_out) {
        timed_out = true;
    }

    hit_budget = s_state.max_hits;
    for (rule = 0; rule < SCAN_DLP_RULE_COUNT && !timed_out; rule++) {
        size_t hits = 0;

        if (!(s_state.enabled_mask & (1u << rule))) {
            continue;
        }

        if (deadline_us != 0 && now_us() > deadline_us) {
            s_stats.timeouts++;
            break;
        }

        switch (rule) {
        case DLP_RULE_JWT:
            hits = scan_jwt(buf, total, (uint32_t)hit_budget);
            break;

        /* Shape rules were resolved by the digit-run/e-mail pass above */
        case DLP_RULE_EMAIL:
            hits = shape.email;
            break;
        case DLP_RULE_CN_ID:
            hits = shape.cn_id;
            break;
        case DLP_RULE_PHONE_CN:
            hits = shape.phone_cn;
            break;
        case DLP_RULE_CARD:
            hits = shape.card;
            break;

        /* Literal rules were resolved by the automaton pass above */
        case DLP_RULE_AWS_KEY:
            hits = lit.aws;
            break;
        case DLP_RULE_GCP_KEY:
            hits = (lit.gcp_marker[0] && lit.gcp_marker[1]) ? 1 : 0;
            break;
        case DLP_RULE_PRIVATE_KEY:
            hits = lit.private_key;
            break;
        case DLP_RULE_PASSWORD:
            hits = lit.password;
            break;

        case DLP_RULE_KEYWORD: {
            /* One reason per matching keyword, in list order */
            size_t kw_total = 0;
            uint32_t k;

            for (k = 0; k < s_state.keyword_count; k++) {
                char reason[DLP_REASON_LEN];
                char term[DLP_KEYWORD_REASON];

                if (lit.keyword[k] == 0) {
                    continue;
                }
                kw_total += lit.keyword[k];
                dpi_strlcpy(term, s_state.keywords[k], sizeof(term));
                snprintf(reason, sizeof(reason), "dlp:kw:%s", term);
                scan_result_add_reason(result, reason);
            }

            if (kw_total > 0) {
                s_stats.rule_hits[DLP_RULE_KEYWORD] += kw_total;
                result->dlp_hits += (uint32_t)kw_total;
                hit_budget = (hit_budget > kw_total) ? hit_budget - kw_total
                                                     : 0;
            }
            continue;
        }
        default:
            break;
        }

        /* The passes count up to the full per-rule limit; the shared
         * budget is what caps the total, so clamp here (same numbers as
         * when each scanner was called with the remaining budget). */
        if (hits > hit_budget) {
            hits = hit_budget;
        }
        if (hits > 0) {
            scan_result_add_reason(result, s_rules[rule].reason);
            s_stats.rule_hits[rule] += hits;
            result->dlp_hits += (uint32_t)hits;
            s_stats.hits_total += hits;
            hit_budget -= hits;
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
