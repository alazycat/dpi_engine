/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ids_rule.h - Snort/Suricata Rule Subset (parse + match)
 *
 * Design: docs/IDS_RULES.md
 *
 * What this is: a compatibility layer for the *rule format*, not an IDS.
 * It parses a well-defined subset of Snort 2 / Suricata rules, builds a
 * multi-pattern prefilter over their content anchors (the shared
 * Aho-Corasick engine), verifies candidates against the rest of the rule,
 * and reports matches with sid/rev/msg.
 *
 * What it is not: no stream reassembly (a content pattern split across TCP
 * segments is not found), no protocol parsers (http_uri/tls_sni buffers are
 * not implemented), no PCRE. Those show up in ids_load_stats as skipped
 * options/rules so the coverage of a ruleset is measurable instead of
 * assumed. docs/IDS_RULES.md lists the supported subset and the semantics
 * deviations.
 *
 * Layering: this module is pure text/bytes (no logging, no I/O beyond
 * reading the rule file) and depends only on common/dpi_ac, so it can be
 * tested and fuzzed standalone.
 */

#ifndef IDS_RULE_H
#define IDS_RULE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dpi_errno.h"
#include "ids_vars.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Limits
 * ============================================================================ */

/**
 * Rules per rule set.
 *
 * ET Open's "emerging-all" is ~51.8k rules and ~50.6k of them load, so the
 * old 8,192 stopped the engine well short of the file it was given - with
 * `capped` reported only in the load stats, which nobody was watching. The
 * limit is now high enough to hold a full feed; the rule array is a single
 * realloc'd block, so the ceiling exists only to catch runaway files.
 */
#define IDS_MAX_RULES           262144
#define IDS_RULE_LINE_MAX       4096    /**< One rule line, after \
                                         *   backslash continuation */
#define IDS_MAX_CONTENTS        32      /**< content options per rule (ET: 25) */
#define IDS_MAX_PORTS           96      /**< Port ranges per side ($HTTP_PORTS has 87) */
#define IDS_MAX_ADDRS           24      /**< CIDR prefixes per side after
                                         *   variable expansion: ET writes
                                         *   [$HOME_NET,$HTTP_SERVERS] and a
                                         *   list var expands to several */
#define IDS_MSG_LEN             96
#define IDS_MAX_ALERTS          16      /**< Matches reported per packet */

/**
 * App-layer protocol a rule was written for.
 *
 * A rule with anything but IDS_RULE_APP_ANY is only evaluated when the flow
 * was detected as that protocol (pkt->app_proto), which is what makes
 * `alert tls ...` mean "on TLS traffic" instead of "on any TCP stream".
 * Values are shared with the engine's enum ids_app_proto.
 */
#define IDS_RULE_APP_ANY        0
#define IDS_RULE_APP_HTTP       1
#define IDS_RULE_APP_TLS        2
#define IDS_RULE_APP_DNS        3
#define IDS_RULE_APP_SMTP       4
#define IDS_RULE_APP_FTP        5
#define IDS_RULE_APP_SMB        6
#define IDS_RULE_APP_SSH        7
#define IDS_RULE_APP_DCERPC     8

/** What a rule says to do with the packet */
enum ids_action {
    IDS_ACTION_ALERT = 0,   /**< Report it (detection only) */
    IDS_ACTION_PASS,        /**< Allow and stop caring about the flow */
    IDS_ACTION_REJECT,      /**< Block it and say so (TCP reset) */
    IDS_ACTION_DROP,        /**< Block it silently */
};

/** What the engine decides for one payload (ordered by severity) */
enum ids_verdict {
    IDS_VERDICT_NONE = 0,   /**< Nothing matched: forward */
    IDS_VERDICT_PASS,       /**< A pass rule matched: forward, stop alerting */
    IDS_VERDICT_REJECT,     /**< Do not forward, and reset the connection */
    IDS_VERDICT_DROP,       /**< Do not forward, silently (beats reject) */
};

/* Rule severity (Snort classtype priority order) */
#define IDS_SEV_HIGH            1
#define IDS_SEV_MEDIUM          2
#define IDS_SEV_LOW             3
#define IDS_SEV_INFO            4

/* ============================================================================
 * Rule Representation
 * ============================================================================ */

/**
 * Which buffer a content is matched against.
 *
 * Snort/Suricata select a buffer with a sticky option (http_uri; ...) and
 * every following content applies to it. Only the buffers the engine can
 * actually build are listed: bodies (`file_data`, `http_client_body`) stay
 * unsupported and still skip the rule.
 */
enum ids_buffer {
    IDS_BUF_RAW = 0,        /**< Packet payload / stream bytes */
    IDS_BUF_HTTP_URI,       /**< Request URI (http_uri) */
    IDS_BUF_HTTP_HOST,      /**< Host header value (http_host) */
    IDS_BUF_HTTP_UA,        /**< User-Agent value (http_user_agent) */
    IDS_BUF_HTTP_METHOD,    /**< Request method (http_method) */
    IDS_BUF_HTTP_HEADER,    /**< Whole header block (http_header) */
    IDS_BUF_HTTP_STAT_CODE, /**< Response status digits (http_stat_code) */
    IDS_BUF_HTTP_COOKIE,    /**< Cookie header value (http_cookie) */
    IDS_BUF_HTTP_CONTENT_TYPE, /**< Content-Type value */
    IDS_BUF_HTTP_REQUEST_LINE, /**< Start line without CRLF */
    IDS_BUF_HTTP_HEADER_NAMES, /**< Header names, each followed by CRLF */
    IDS_BUF_HTTP_ACCEPT,    /**< Accept header value */
    IDS_BUF_HTTP_ACCEPT_LANG, /**< Accept-Language value */
    IDS_BUF_HTTP_ACCEPT_ENC, /**< Accept-Encoding value */
    IDS_BUF_HTTP_REFERER,   /**< Referer value */
    IDS_BUF_HTTP_CONNECTION, /**< Connection value */
    IDS_BUF_HTTP_CONTENT_LEN, /**< Content-Length value (text) */
    IDS_BUF_HTTP_REQUEST_BODY,  /**< Decoded request body */
    IDS_BUF_HTTP_RESPONSE_BODY, /**< Decoded response body */
    IDS_BUF_FILE_DATA,      /**< file.data alias of the message body */
    IDS_BUF_DNS_QUERY,      /**< DNS QNAME, dots as separators (dns.query) */
    IDS_BUF_TLS_SNI,        /**< ClientHello server name (tls_sni) */
    IDS_BUF_TLS_CERT_SUBJECT, /**< Leaf certificate subject */
    IDS_BUF_TLS_CERT_ISSUER,  /**< Leaf certificate issuer */
    IDS_BUF_TLS_CERTS,      /**< Head of the leaf certificate (DER) */
    IDS_BUF_COUNT,
};

/** byte_test comparison operators */
enum ids_byte_test_op {
    IDS_BT_EQ = 0,
    IDS_BT_LT,
    IDS_BT_GT,
    IDS_BT_LE,
    IDS_BT_GE,
    IDS_BT_AND,
    IDS_BT_XOR,
    IDS_BT_NE,
};

#define IDS_MAX_BYTE_TEST       4   /**< per rule */
#define IDS_BYTE_TEST_STR_MAX   4   /**< comparison value, string form */

/** One `byte_test` option */
struct ids_byte_test {
    uint8_t bytes;              /**< 1..4 bytes read at the offset */
    uint8_t op;                 /**< enum ids_byte_test_op */
    bool negate;                /**< `!` before the operator */
    bool relative;              /**< offset from the last content match */
    bool little;                /**< little endian (default: big) */
    bool is_string;             /**< value is a literal, not a number */
    int32_t offset;
    uint32_t value;             /**< numeric comparison value */
    uint8_t str[IDS_BYTE_TEST_STR_MAX];
    uint8_t str_len;
};

/**
 * One `byte_jump` option: read a value and move the cursor past it.
 *
 * Position matters - a jump changes where the next `distance`-relative
 * content starts - so `after` records how many contents had been parsed
 * when the jump appeared.
 */
struct ids_byte_jump {
    uint8_t bytes;              /**< 1..4 bytes holding the jump length */
    bool relative;              /**< read the value relative to the cursor */
    bool little;                /**< little endian (default: big) */
    bool align;                 /**< round the value up to 4 bytes */
    bool from_beginning;        /**< value counts from the buffer start */
    uint8_t multiplier;
    int32_t offset;
    uint8_t after;              /**< contents parsed when the jump appeared */
};

#define IDS_MAX_BYTE_JUMP       4

/** One `content` option with its sticky modifiers */
struct ids_content {
    uint8_t *bytes;         /**< Owned by the rule set */
    uint16_t len;
    bool negated;           /**< "content:!"... */
    bool nocase;
    bool startswith;
    bool endswith;
    bool dotprefix;         /**< Match only at a label boundary (dotprefix) */
    int32_t offset;         /**< -1 = unset (absolute window start) */
    int32_t depth;          /**< -1 = unset (window length from offset) */
    int32_t distance;       /**< -1 = unset (relative to the last match) */
    int32_t within;         /**< -1 = unset (window length from distance) */
    uint8_t buffer;         /**< enum ids_buffer this content applies to */
};

/** Inclusive port range; lo == 0 && hi == 0xFFFF means "any" */
struct ids_port_range {
    uint16_t lo;
    uint16_t hi;
    bool negated;           /**< Written as "[!80,...]": match everything else */
};

/** IPv4 CIDR prefix */
struct ids_addr {
    uint32_t net;           /**< Host byte order */
    uint8_t bits;           /**< Prefix length */
    bool negated;           /**< Written as "[!10.0.0.0/8,...]" */
};

/** Alert-rate policy of one rule (Snort/Suricata `threshold`) */
enum ids_thr_type {
    IDS_THR_LIMIT = 0,      /**< At most `count` alerts per window */
    IDS_THR_THRESHOLD,      /**< One alert every `count` events */
    IDS_THR_BOTH,           /**< First event only, then quiet */
};

/** What the counter is keyed on */
enum ids_thr_track {
    IDS_THR_BY_SRC = 0,
    IDS_THR_BY_DST,
    IDS_THR_BY_BOTH,
    IDS_THR_BY_RULE,        /**< One counter for the whole rule */
};

struct ids_threshold {
    uint8_t type;               /**< enum ids_thr_type */
    uint8_t track;              /**< enum ids_thr_track */
    uint32_t count;
    uint32_t seconds;
};

struct ids_match_hit {
    uint32_t sid;
    uint32_t rev;
    uint8_t severity;
    uint8_t action;         /**< enum ids_action */
    const char *msg;        /**< Points into the rule set (stable) */
    /** Alert-rate policy, NULL when the rule has none (the common case) */
    const struct ids_threshold *threshold;
};

/** Distinct skip reasons kept per rule set (then folded into "other") */
#define IDS_REJECT_MAX          64
#define IDS_REJECT_NAME_LEN     24

/** One "why was this rule skipped" bucket */
struct ids_reject_reason {
    char name[IDS_REJECT_NAME_LEN]; /**< Option name, or "syntax" */
    uint32_t count;
};

/** Counters for a rule set (how much of a file was actually usable) */
struct ids_load_stats {
    uint32_t rules_loaded;
    uint32_t rules_skipped;         /**< Unsupported option / bad syntax */
    uint32_t options_ignored;       /**< Options accepted but not enforced */
    uint32_t comments;
    uint32_t errors;
    /** Which options caused the skips, most useful first (see
     *  ids_load_stats_sort). This is what makes a ruleset's coverage
     *  measurable instead of "some rules did not load". */
    struct ids_reject_reason rejected[IDS_REJECT_MAX];
    uint32_t rejected_count;
    bool capped;                    /**< Rule cap hit (IDS_MAX_RULES) */
};

/**
 * @brief Sort the skip reasons by descending count (for reports)
 */
void ids_load_stats_sort(struct ids_load_stats *stats);

struct ids_ruleset;

/* ============================================================================
 * Loading
 * ============================================================================ */

/**
 * @brief Create an empty rule set
 *
 * Rules are added with ids_ruleset_add(), then ids_ruleset_build() makes it
 * matchable (that is where the prefilter is built).
 */
struct ids_ruleset *ids_ruleset_create(void);

/**
 * @brief Attach a variable table (borrowed, must outlive the rule set)
 *
 * Call before adding rules: the header parser expands $NAME through this
 * table. Without it, rules that use variables are skipped and the coverage
 * report says so.
 */
void ids_ruleset_set_vars(struct ids_ruleset *rs, const struct ids_vars *vars);

/**
 * @brief Add one rule line
 *
 * Accepts a complete Snort/Suricata rule (comments and blank lines are
 * skipped and counted). A rule that uses an option we cannot honour is
 * rejected as a whole - a partially applied rule would match things it
 * should not.
 *
 * @return DPI_SUCCESS (added or skipped, see @p stats), -DPI_ENOMEM,
 *         -DPI_EINVAL for no rule set / no text
 */
int ids_ruleset_add(struct ids_ruleset *rs, const char *line,
                    struct ids_load_stats *stats);

/**
 * @brief Load a rule file and build the rule set
 *
 * Lines ending in '\\' are joined (Suricata style). Reading stops after
 * IDS_MAX_RULES rules.
 *
 * @return Rule set (release with ids_ruleset_free), or NULL when the file
 *         cannot be read or nothing usable was loaded
 */
struct ids_ruleset *ids_ruleset_load(const char *path,
                                     struct ids_load_stats *stats);

/**
 * @brief Load a rule file with variables available for header expansion
 *
 * @param vars Variable table (NULL = none); the rule set keeps a borrowed
 *             pointer, so it must outlive the rule set
 */
struct ids_ruleset *ids_ruleset_load_vars(const char *path,
                                          const struct ids_vars *vars,
                                          struct ids_load_stats *stats);

/**
 * @brief Parse a rule file for coverage statistics only
 *
 * Same parser and the same counters as ids_ruleset_load(), but nothing is
 * retained and the match prefilter is not built - so a production ruleset
 * (tens of thousands of rules, far more than one engine instance would
 * hold) can be measured without the automaton memory.
 *
 * @return DPI_SUCCESS, or -DPI_ENOENT / -DPI_EIO when unreadable
 */
int ids_ruleset_check(const char *path, struct ids_load_stats *stats);

/** @brief Coverage check with variables (see ids_ruleset_load_vars) */
int ids_ruleset_check_vars(const char *path, const struct ids_vars *vars,
                           struct ids_load_stats *stats);

/** @brief Build the match prefilter (called by ids_ruleset_load) */
int ids_ruleset_build(struct ids_ruleset *rs);

/** @brief Release a rule set (NULL is a no-op) */
void ids_ruleset_free(struct ids_ruleset *rs);

/** @brief Number of matchable rules */
uint32_t ids_ruleset_count(const struct ids_ruleset *rs);

/**
 * @brief Mask of IDS_BUF_* the loaded rules can match on
 *
 * Lets the engine allocate app-layer state only for the providers the
 * ruleset actually needs: no `tls.*` option means no TLS parser slots.
 */
uint32_t ids_ruleset_used_buffers(const struct ids_ruleset *rs);

/**
 * @brief Longest content anchor in the rule set
 *
 * A streamed matcher must re-offer at least this many already-seen bytes
 * with every contiguous run, otherwise a pattern straddling the boundary
 * cannot be found. Measured cost: using a fixed large overlap instead of
 * this number more than doubles per-packet work.
 */
uint32_t ids_ruleset_max_anchor_len(const struct ids_ruleset *rs);

/* ============================================================================
 * Matching
 * ============================================================================ */

/**
 * Buffer set for one match pass.
 *
 * Indexed by IDS_BUF_*: `mask` says which buffers this pass offers, so a
 * rule anchored on an absent buffer is skipped instead of being matched
 * against the wrong bytes. IDS_BUF_RAW is never set here - the raw bytes
 * always come from the packet itself (ids_packet.payload/len).
 *
 * App-layer providers (ids_app.h) fill it; the matcher reads it through
 * ids_buffer_at().
 */
struct ids_buffer_set {
    const uint8_t *buf[IDS_BUF_COUNT];
    size_t len[IDS_BUF_COUNT];
    uint32_t mask;
};

/**
 * @brief Read one buffer offered by this pass
 *
 * @return NULL (and *len = 0) when the pass does not offer it; callers must
 *         treat that as "cannot evaluate", never as "empty buffer"
 */
static inline const uint8_t *ids_buffer_at(const struct ids_buffer_set *set,
                                           uint8_t which, size_t *len)
{
    if (set == NULL || which == IDS_BUF_RAW || which >= IDS_BUF_COUNT ||
        (set->mask & (1u << which)) == 0) {
        if (len != NULL) {
            *len = 0;
        }
        return NULL;
    }
    if (len != NULL) {
        *len = set->len[which];
    }
    return set->buf[which];
}

/**
 * A content chain interrupted by a segment boundary.
 *
 * The stream re-offers only `overlap` bytes, so a chain whose next content is
 * further away than that cannot be found again from the bytes alone: the
 * anchor's absolute position and the window's absolute end are remembered
 * instead. One entry per rule, per flow, per direction.
 */
struct ids_chain_pending {
    uint32_t rule_idx;
    uint8_t content_idx;    /**< next positive content to look for */
    uint8_t buffer;         /**< buffer the chain lives in */
    uint64_t cursor_abs;    /**< absolute offset to resume the search from */
    uint64_t end_abs;       /**< absolute window end, 0 = unbounded */
};

/** Pending chains tracked per flow and direction */
#define IDS_CHAIN_PENDING       16

/** Packet/flow facts a rule is evaluated against */
struct ids_packet {
    const uint8_t *payload;
    size_t len;
    /**
     * Absolute offset of payload[0] inside the reassembled stream
     * (0 for a plain packet). Rule offsets/depth are stream-relative and
     * `startswith` only matches at stream offset 0, so a windowed stream
     * matcher keeps the same semantics as a whole-buffer one.
     */
    size_t stream_offset;
    uint8_t ip_proto;           /**< 6 = TCP, 17 = UDP, 0 = unknown */
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t src_ip;            /**< Host byte order; 0 = unknown */
    uint32_t dst_ip;
    bool to_server;             /**< Direction, when known */
    bool direction_known;       /**< false: flow rules are not evaluated */
    /** App-layer buffers offered by this pass; NULL = raw payload only */
    const struct ids_buffer_set *buffers;
    /** Detected app-layer protocol (IDS_RULE_APP_*), 0 = unknown */
    uint8_t app_proto;
    /** Continuation table for chains spanning segments (NULL outside streams) */
    struct ids_chain_pending *pending;
    uint32_t *pending_count;
    uint32_t pending_cap;
    /** Per-direction stream totals so far (stream_size); false = unknown */
    bool stream_sizes_known;
    uint64_t stream_client_bytes;
    uint64_t stream_server_bytes;
    /**
     * Per-worker PCRE2 match scratch (ids_pcre_scratch_new()). Required only
     * when the rule set contains `pcre` rules; NULL makes those rules
     * allocate a temporary scratch per call.
     */
    void *regex_scratch;
};

/**
 * @brief Evaluate the rule set against one payload
 *
 * Anchored contents are found by one automaton pass; each candidate is then
 * verified against the whole rule (modifiers, other contents, dsize, flow,
 * ports, addresses). At most @p max matches are reported.
 *
 * A rule is only evaluated when the buffer it names is available in
 * pkt->buffers (raw payload is always available), so one call can cover
 * "scan the stream for raw rules" and another "scan this HTTP message for
 * buffer-specific rules" without double-reporting.
 *
 * @return Number of matches (0..max), negative dpi_errno on bad arguments
 */
int ids_ruleset_match(const struct ids_ruleset *rs, const struct ids_packet *pkt,
                      struct ids_match_hit *out, size_t max);

#ifdef __cplusplus
}
#endif

#endif /* IDS_RULE_H */
