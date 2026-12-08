/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ids_rule_match.c - IDS rule matching (smell report W1 split)
 *
 * Split from ids_rule.c (which keeps rule parsing and ruleset loading):
 * buffer selection, per-rule verification (isdataat/byte_test/
 * byte_jump/stream_size), anchor callbacks and the ids_ruleset_match()
 * top loop. Self-contained on purpose: everything here is static except
 * the public entry point, and it calls nothing from the parse side.
 */

#include "ids_rule.h"
#include "ids_rule_priv.h"
#include "ids_pcre.h"

#include <ctype.h>
#include <string.h>

static bool stream_size_ok(const struct ids_rule *rule,
                           const struct ids_packet *pkt)
{
    uint64_t v;

    if (!rule->has_stream_size) {
        return true;
    }
    if (!pkt->stream_sizes_known) {
        return false;           /* no reassembled flow: not evaluable */
    }
    if (rule->stream_size_dir == 0) {
        v = pkt->stream_client_bytes;
    } else if (rule->stream_size_dir == 1) {
        v = pkt->stream_server_bytes;
    } else {
        v = (pkt->stream_client_bytes > pkt->stream_server_bytes)
                ? pkt->stream_client_bytes
                : pkt->stream_server_bytes;
    }
    switch (rule->stream_size_op) {
    case IDS_BT_EQ: return v == rule->stream_size_value;
    case IDS_BT_NE: return v != rule->stream_size_value;
    case IDS_BT_LT: return v < rule->stream_size_value;
    case IDS_BT_GT: return v > rule->stream_size_value;
    case IDS_BT_LE: return v <= rule->stream_size_value;
    case IDS_BT_GE: return v >= rule->stream_size_value;
    default:        return false;
    }
}

/**
 * Parse `isdataat:<N>[,relative][,rawbytes]` (optionally `!<N>`).
 *
 * "At least N bytes remain": from the end of the last content match with
 * `relative` (the common form), or from the start of the buffer otherwise.
 * `rawbytes` means "relative to the raw packet", which this engine does not
 * have inside an app-layer pass, so the rule is rejected instead of being
 * evaluated against the wrong bytes.
 */
static bool addr_in_list(uint32_t ip, const struct ids_addr *list, uint8_t count)
{
    uint8_t i;
    bool has_positive = false;
    bool positive_hit = false;

    for (i = 0; i < count; i++) {
        uint32_t mask = (list[i].bits == 0) ? 0
                                            : (0xFFFFFFFFu << (32 - list[i].bits));
        bool inside = ((ip & mask) == list[i].net);

        if (list[i].negated) {
            if (inside) {
                return false;
            }
        } else {
            has_positive = true;
            if (inside) {
                positive_hit = true;
            }
        }
    }
    return has_positive ? positive_hit : true;
}

/**
 * Port list match with per-entry negation: a value inside a negated entry
 * fails, otherwise any positive entry (or no positive entry at all) matches.
 */
static bool port_in_list(uint16_t port, const struct ids_port_range *list,
                         uint8_t count)
{
    uint8_t i;
    bool has_positive = false;
    bool positive_hit = false;

    for (i = 0; i < count; i++) {
        bool inside = (port >= list[i].lo && port <= list[i].hi);

        if (list[i].negated) {
            if (inside) {
                return false;
            }
        } else {
            has_positive = true;
            if (inside) {
                positive_hit = true;
            }
        }
    }
    return has_positive ? positive_hit : true;
}

/** Header/flow/dsize checks that do not depend on the payload */
static bool header_matches(const struct ids_rule *rule,
                           const struct ids_packet *pkt,
                           bool reversed)
{
    uint16_t sport = reversed ? pkt->dst_port : pkt->src_port;
    uint16_t dport = reversed ? pkt->src_port : pkt->dst_port;
    uint32_t sip = reversed ? pkt->dst_ip : pkt->src_ip;
    uint32_t dip = reversed ? pkt->src_ip : pkt->dst_ip;

    if (rule->ip_proto != 0 && pkt->ip_proto != 0 &&
        rule->ip_proto != pkt->ip_proto) {
        return false;
    }
    if (rule->has_dsize &&
        ((uint32_t)pkt->len < rule->dsize_min ||
         (uint32_t)pkt->len > rule->dsize_max)) {
        return false;
    }
    if (rule->has_flow && pkt->direction_known) {
        if (rule->flow_to_server && !rule->flow_from_server &&
            !pkt->to_server) {
            return false;
        }
        if (rule->flow_from_server && !rule->flow_to_server &&
            pkt->to_server) {
            return false;
        }
    }

    if (!rule->sport_any) {
        bool hit = port_in_list(sport, rule->sport, rule->sport_count);

        if (hit == rule->sport_negated) {
            return false;
        }
    }
    if (!rule->dport_any) {
        bool hit = port_in_list(dport, rule->dport, rule->dport_count);

        if (hit == rule->dport_negated) {
            return false;
        }
    }
    /* Addresses are only checked when the caller knows them */
    if (pkt->src_ip != 0 && pkt->dst_ip != 0) {
        if (!rule->src_any) {
            bool hit = addr_in_list(sip, rule->src, rule->src_count);

            if (hit == rule->src_negated) {
                return false;
            }
        }
        if (!rule->dst_any) {
            bool hit = addr_in_list(dip, rule->dst, rule->dst_count);

            if (hit == rule->dst_negated) {
                return false;
            }
        }
    }
    return true;
}

/** Bytes of one buffer, or NULL when this pass does not carry it */
/**
 * Resolve the buffer a content is anchored on.
 *
 * Raw and app buffers are mutually exclusive by construction, which is what
 * keeps the two passes from double-reporting:
 *  - a raw pass has no buffer set, so only raw- and header-anchored rules run;
 *  - an app-layer pass has a set, and raw is therefore not offered at all,
 *    even if the caller left payload/len populated.
 * App buffers never fall back to raw: a rule only ever sees the bytes it
 * named.
 */
static const uint8_t *buffer_bytes(const struct ids_packet *pkt, uint8_t which,
                                   size_t *len)
{
    if (which == IDS_BUF_RAW) {
        if (pkt->buffers != NULL) {
            /* App-layer pass: the raw rules belong to the raw pass */
            if (len != NULL) {
                *len = 0;
            }
            return NULL;
        }
        if (len != NULL) {
            *len = pkt->len;
        }
        return pkt->payload;
    }
    return ids_buffer_at(pkt->buffers, which, len);
}

/**
 * isdataat: are there at least N bytes left?
 *
 * "Left" means from the end of the last content match when the option says
 * `relative`, otherwise from the start of the buffer. The negated form
 * matches when fewer remain, which is how rules say "content is at the end".
 */
static bool isdataat_ok(const struct ids_rule *rule, size_t buf_len,
                        size_t prev_end)
{
    size_t available;
    bool ok;

    if (!rule->has_isdataat) {
        return true;
    }
    if (rule->isdataat_relative) {
        if (prev_end > buf_len) {
            return false;
        }
        available = buf_len - prev_end;
    } else {
        available = buf_len;
    }
    ok = available >= (size_t)rule->isdataat_at;
    return rule->isdataat_negated ? !ok : ok;
}

/** Read `bt->bytes` bytes at @p pos, honouring endianness */
static uint32_t byte_test_read(const struct ids_byte_test *bt,
                               const uint8_t *buf, size_t pos)
{
    uint32_t v = 0;
    uint8_t i;

    if (bt->little) {
        for (i = 0; i < bt->bytes; i++) {
            v |= (uint32_t)buf[pos + i] << (8 * i);
        }
    } else {
        for (i = 0; i < bt->bytes; i++) {
            v = (v << 8) | buf[pos + i];
        }
    }
    return v;
}

/** byte_test: read bytes at (relative) offset and compare */
static bool byte_test_ok(const struct ids_byte_test *bt, const uint8_t *buf,
                         size_t buf_len, size_t prev_end)
{
    int64_t base = bt->relative ? (int64_t)prev_end : 0;
    int64_t pos = base + bt->offset;
    uint32_t v;
    bool ok;

    if (pos < 0 || (uint64_t)pos + bt->bytes > (uint64_t)buf_len) {
        return false;               /* cannot read: cannot match */
    }
    if (bt->is_string) {
        ok = memcmp(buf + pos, bt->str, bt->bytes) == 0;
        return bt->negate ? !ok : ok;
    }

    v = byte_test_read(bt, buf, (size_t)pos);
    switch (bt->op) {
    case IDS_BT_EQ:  ok = (v == bt->value); break;
    case IDS_BT_LT:  ok = (v < bt->value); break;
    case IDS_BT_GT:  ok = (v > bt->value); break;
    case IDS_BT_LE:  ok = (v <= bt->value); break;
    case IDS_BT_GE:  ok = (v >= bt->value); break;
    case IDS_BT_AND: ok = ((v & bt->value) == bt->value); break;
    case IDS_BT_XOR: ok = ((v ^ bt->value) != 0); break;
    default:         return false;
    }
    return bt->negate ? !ok : ok;
}

/**
 * byte_jump: read a value and move the cursor.
 *
 * The cursor ends at the end of the bytes that held the value plus that
 * value, which is where a following `distance:0` content starts. `align`
 * rounds the value up to a 4-byte boundary, `multiplier` scales it, and
 * `from_beginning` makes it absolute instead of a skip.
 */
static bool apply_jump(const struct ids_byte_jump *j, const uint8_t *buf,
                       size_t buf_len, size_t *cursor)
{
    int64_t base = j->relative ? (int64_t)*cursor : 0;
    int64_t pos = base + j->offset;
    uint32_t v;
    int64_t next;

    if (pos < 0 || (uint64_t)pos + j->bytes > (uint64_t)buf_len) {
        return false;
    }
    {
        struct ids_byte_test read = { 0 };

        read.bytes = j->bytes;
        read.little = j->little;
        v = byte_test_read(&read, buf, (size_t)pos);
    }
    if (j->align) {
        v = (v + 3u) & ~3u;
    }
    v *= j->multiplier;
    next = j->from_beginning ? (int64_t)v
                             : pos + j->bytes + (int64_t)v;
    if (next < 0 || (uint64_t)next > (uint64_t)buf_len) {
        return false;
    }
    *cursor = (size_t)next;
    return true;
}

/** Case-independent byte compare honouring the nocase flag */
static bool bytes_equal(const uint8_t *a, const uint8_t *b, size_t len,
                        bool nocase)
{
    size_t i;

    for (i = 0; i < len; i++) {
        uint8_t x = a[i];
        uint8_t y = b[i];

        if (nocase) {
            x = (uint8_t)tolower(x);
            y = (uint8_t)tolower(y);
        }
        if (x != y) {
            return false;
        }
    }
    return true;
}

/** Find @p needle in [buf, buf+len) inside an absolute window */
static long find_in_buf(const uint8_t *buf, size_t len,
                        const struct ids_content *c, size_t start, size_t end)
{
    size_t i;

    if (buf == NULL || end > len || start > end || end - start < c->len) {
        return -1;
    }
    for (i = start; i + c->len <= end; i++) {
        if (!bytes_equal(buf + i, c->bytes, c->len, c->nocase)) {
            continue;
        }
        if (c->dotprefix) {
            /* Label boundary: "evil.com" must not match inside
             * "notevil.com", only after a dot (or at the buffer start when
             * the pattern itself starts with the dot). */
            if (i > 0 && buf[i - 1] != '.') {
                continue;
            }
        }
        return (long)i;
    }
    return -1;
}

/** Evaluate one rule fully; @p anchor_end is where the anchor content ended */
/** Remember where a chain stopped, so a later segment can continue it */
static void chain_remember(const struct ids_packet *pkt, uint32_t rule_idx,
                           uint8_t next_idx, uint8_t buffer, size_t cursor,
                           size_t window_end, bool window_open)
{
    uint32_t i;
    struct ids_chain_pending *e = NULL;

    if (pkt->pending == NULL || pkt->pending_count == NULL) {
        return;
    }
    for (i = 0; i < *pkt->pending_count && i < pkt->pending_cap; i++) {
        if (pkt->pending[i].rule_idx == rule_idx) {
            e = &pkt->pending[i];
            break;
        }
    }
    if (e == NULL) {
        if (*pkt->pending_count >= pkt->pending_cap) {
            return;             /* table full: this chain is not tracked */
        }
        e = &pkt->pending[(*pkt->pending_count)++];
        e->rule_idx = rule_idx;
    }
    e->content_idx = next_idx;
    e->buffer = buffer;
    e->cursor_abs = (uint64_t)cursor + pkt->stream_offset;
    e->end_abs = window_open ? (uint64_t)window_end + pkt->stream_offset : 0;
}

static bool rule_matches(const struct ids_rule *rule,
                         const struct ids_packet *pkt, bool reversed,
                         size_t anchor_end, uint32_t rule_idx,
                         uint8_t resume_idx, size_t resume_end)
{
    const uint8_t *buf;
    size_t buf_len;
    size_t prev_end;
    uint8_t idx;

    if (rule->app_proto != IDS_RULE_APP_ANY &&
        pkt->app_proto != rule->app_proto) {
        return false;               /* flow was not detected as that app */
    }
    if (!stream_size_ok(rule, pkt)) {
        return false;           /* flow-level condition, like dsize */
    }
    if (rule->has_bsize) {
        size_t bsize;
        const uint8_t *bytes;

        if (rule->anchor >= rule->content_count) {
            return false;           /* bsize needs a buffer to measure */
        }
        bytes = buffer_bytes(pkt, rule->content[rule->anchor].buffer, &bsize);
        if (bytes == NULL) {
            return false;
        }
        if (bsize < rule->bsize_min || bsize > rule->bsize_max) {
            return false;
        }
    }
    if (rule->has_urilen) {
        size_t uri_len;

        if (ids_buffer_at(pkt->buffers, IDS_BUF_HTTP_URI, &uri_len) == NULL) {
            return false;           /* cannot evaluate without the URI */
        }
        if (uri_len < rule->urilen_min || uri_len > rule->urilen_max) {
            return false;
        }
    }
    if (!header_matches(rule, pkt, reversed)) {
        return false;
    }

    /* A rule is verified against exactly one buffer: the one its anchor
     * content names. The caller only offers buffers it could build. */
    if (rule->anchor < rule->content_count) {
        buf = buffer_bytes(pkt, rule->content[rule->anchor].buffer, &buf_len);
    } else {
        buf = pkt->payload;
        buf_len = pkt->len;
    }
    if (buf == NULL) {
        return false;
    }

    /* Negated contents must not appear anywhere in their buffer */
    for (idx = 0; idx < rule->content_count; idx++) {
        const struct ids_content *c = &rule->content[idx];
        size_t other_len;
        const uint8_t *other;

        if (!c->negated) {
            continue;
        }
        other = buffer_bytes(pkt, c->buffer, &other_len);
        if (other == NULL) {
            return false;               /* cannot prove absence */
        }
        if (find_in_buf(other, other_len, c, 0, other_len) >= 0) {
            return false;
        }
    }

    /* Rules with no positive content (header/dsize only, or pcre-only) have
     * nothing to be relative to. */
    if (rule->anchor >= rule->content_count) {
        prev_end = 0;
        goto evaluate_conditions;
    }

    prev_end = anchor_end;

    if (resume_idx > rule->anchor) {
        idx = resume_idx;       /* continuing an interrupted chain */
        goto resume_chain;
    }

    /* Anchor modifiers: absolute window and edge constraints.
     * offsets are buffer-relative, translated via stream_offset (0 for a
     * whole payload). */
    {
        const struct ids_content *c = &rule->content[rule->anchor];
        size_t base = pkt->stream_offset;
        size_t start = (c->offset > 0) ? (size_t)c->offset : 0;
        size_t end = (c->depth >= 0) ? start + (size_t)c->depth
                                     : base + buf_len;
        size_t anchor_abs = base + prev_end;

        /* A window reaching past this buffer is open-ended *here*: clamping is
         * the difference between "no match" and "not all the data has arrived
         * yet", and in a stream slice the latter is the normal case. */
        if (end > base + buf_len) {
            end = base + buf_len;
        }

        if (anchor_abs > end || anchor_abs < start || prev_end < c->len) {
            return false;
        }
        {
            size_t match_abs = anchor_abs - c->len;

            if (match_abs < start) {
                return false;
            }
            if (c->startswith && match_abs != 0) {
                return false;
            }
            if (c->endswith && anchor_abs != base + buf_len) {
                return false;
            }
            if (c->dotprefix) {
                size_t rel = match_abs - base;

                if (rel > 0 && buf[rel - 1] != '.') {
                    return false;
                }
            }
        }
    }

    /* Contents after the anchor: sequential, honouring distance/within.
     * byte_jump moves the cursor between them, which is why the walk is
     * indexed and jumps are applied before each content. */
    idx = (uint8_t)(rule->anchor + 1);
resume_chain:
    for (; idx <= rule->content_count; idx++) {
        const struct ids_content *c;

        if (rule->byte_jump_count > 0) {
            uint8_t k;

            for (k = 0; k < rule->byte_jump_count; k++) {
                /* `after` counts the contents parsed before the jump, so a
                 * jump between content i and i+1 has after == i+1 and is
                 * applied right before content i+1 is searched */
                if (rule->byte_jump[k].after != (uint8_t)idx) {
                    continue;
                }
                if (!apply_jump(&rule->byte_jump[k], buf, buf_len, &prev_end)) {
                    return false;
                }
            }
        }
        if (idx >= rule->content_count) {
            break;
        }
        c = &rule->content[idx];
        size_t start;
        size_t end;
        long pos;

        if (c->negated) {
            continue;
        }
        if (c->buffer != rule->content[rule->anchor].buffer) {
            /* Chains may only span one buffer; anything else would need
             * per-buffer streams of their own. */
            return false;
        }
        start = prev_end + ((c->distance > 0) ? (size_t)c->distance : 0);
        if (idx == resume_idx && resume_end != 0) {
            /* Resumed chain: the window's end was fixed when the anchor
             * matched, so use its absolute position, not the slid cursor. */
            end = resume_end;
            if (end > buf_len) {
                end = buf_len;
            }
            if (end < start) {
                return false;   /* the window closed while we waited */
            }
        } else {
            end = (c->within >= 0) ? prev_end + (size_t)c->within : buf_len;
        }
        if (c->depth >= 0 && c->offset >= 0) {
            end = ((size_t)c->offset + (size_t)c->depth < end)
                      ? (size_t)c->offset + (size_t)c->depth
                      : end;
        }
        if (end > buf_len) {
            end = buf_len;      /* open-ended window: clamp, never reject */
        }
        pos = find_in_buf(buf, buf_len, c, start, end);
        if (pos < 0) {
            /* Not here (yet): remember the cursor and the window end so the
             * next segment can continue instead of starting over. */
            chain_remember(pkt, rule_idx, idx, c->buffer, start,
                           (c->within >= 0) ? prev_end + (size_t)c->within : 0,
                           c->within >= 0);
            return false;
        }
        prev_end = (size_t)pos + c->len;
    }

evaluate_conditions:
    /* isdataat/byte_test read relative to the end of the last content match,
     * so they are evaluated after the chain, like pcre. */
    if (!isdataat_ok(rule, buf_len, prev_end)) {
        return false;
    }
    for (idx = 0; idx < rule->byte_test_count; idx++) {
        if (!byte_test_ok(&rule->byte_test[idx], buf, buf_len, prev_end)) {
            return false;
        }
    }

    /* The regex applies to the buffer selected when it was written. With
     * /R it starts where the last content match ended. */
    if (rule->pcre != NULL) {
        size_t regex_len;
        const uint8_t *regex_buf = buffer_bytes(pkt, rule->pcre_buffer,
                                                &regex_len);

        if (regex_buf == NULL) {
            return false;
        }
        if (rule->pcre_relative) {
            /* Slicing is what makes ^ match at the remainder start, and it
             * is what Suricata's /R means ("match after the last content") */
            if (prev_end > regex_len ||
                !ids_pcre_match(rule->pcre, regex_buf + prev_end,
                                regex_len - prev_end, pkt->regex_scratch)) {
                return false;
            }
        } else if (!ids_pcre_match(rule->pcre, regex_buf, regex_len,
                                   pkt->regex_scratch)) {
            return false;
        }
    }
    return true;
}

/** Context for one automaton pass: verify every candidate in place */
struct match_ctx {
    const struct ids_ruleset *rs;
    const struct ids_packet *pkt;
    const uint32_t *rule_of;        /**< automaton index -> rule index */
    uint8_t buffer;                 /**< buffer this automaton scans */
    struct ids_match_hit *out;
    uint32_t *found_rule;           /**< rule index of each reported match */
    size_t max;
    size_t found;
};

/** Try both orientations (only "<>" allows the reversed one) */
static bool verify_rule_idx(const struct ids_rule *rule, uint32_t rule_idx,
                           const struct ids_packet *pkt,
                        size_t anchor_end)
{
    if (rule_matches(rule, pkt, false, anchor_end, rule_idx, 0, 0)) {
        return true;
    }
    if (rule->dir == IDS_DIR_BIDIR) {
        return rule_matches(rule, pkt, true, anchor_end, rule_idx, 0, 0);
    }
    return false;
}

static void report(struct match_ctx *m, uint32_t rule_idx,
                   const struct ids_rule *rule)
{
    size_t i;

    /* Dedupe: a rule with a repeating anchor hits once per occurrence, and
     * we only want one alert per rule per payload. The found list is short
     * (IDS_MAX_ALERTS), so a linear scan beats a bitmap. */
    for (i = 0; i < m->found; i++) {
        if (m->found_rule[i] == rule_idx) {
            return;
        }
    }
    if (m->found >= m->max) {
        return;
    }
    m->found_rule[m->found] = rule_idx;
    m->out[m->found].sid = rule->sid;
    m->out[m->found].rev = rule->rev;
    m->out[m->found].severity = rule->severity;
    m->out[m->found].action = rule->action;
    m->out[m->found].msg = rule->msg;
    m->out[m->found].threshold =
        rule->has_threshold ? &rule->threshold : NULL;
    m->found++;
}

/** Automaton callback: a content anchor ended at @p end */
static bool on_anchor(void *user, uint32_t pattern, size_t end)
{
    struct match_ctx *m = user;
    uint32_t rule_idx;

    rule_idx = m->rule_of[pattern];
    if (rule_idx >= m->rs->rule_count) {
        return true;
    }
    if (m->rs->rules[rule_idx].anchor < m->rs->rules[rule_idx].content_count &&
        m->rs->rules[rule_idx].content[m->rs->rules[rule_idx].anchor].buffer !=
            m->buffer) {
        return true;
    }
    if (verify_rule_idx(&m->rs->rules[rule_idx], rule_idx, m->pkt, end)) {
        report(m, rule_idx, &m->rs->rules[rule_idx]);
    }
    return m->found < m->max;
}

int ids_ruleset_match(const struct ids_ruleset *rs, const struct ids_packet *pkt,
                      struct ids_match_hit *out, size_t max)
{
    struct ids_match_hit hits[IDS_MAX_ALERTS];
    uint32_t found_rule[IDS_MAX_ALERTS];
    struct match_ctx m;
    bool aborted = false;
    struct dpi_ac_hooks hooks;
    uint32_t i;
    unsigned b;
    size_t limit = (max < IDS_MAX_ALERTS) ? max : IDS_MAX_ALERTS;

    if (rs == NULL || pkt == NULL || out == NULL || max == 0) {
        return -DPI_EINVAL;
    }
    if (!rs->built) {
        return 0;
    }
    if (pkt->buffers == NULL && (pkt->payload == NULL || pkt->len == 0)) {
        return 0;
    }

    memset(&m, 0, sizeof(m));
    m.rs = rs;
    m.pkt = pkt;
    m.out = hits;
    m.found_rule = found_rule;
    m.max = limit;

    /* Chains interrupted by an earlier segment boundary are continued first:
     * their anchor matched back then, and only the rest is outstanding. */
    if (pkt->pending != NULL && pkt->pending_count != NULL) {
        uint32_t keep = 0;
        uint32_t i;

        for (i = 0; i < *pkt->pending_count && i < pkt->pending_cap; i++) {
            struct ids_chain_pending e = pkt->pending[i];
            const struct ids_rule *rule;
            const uint8_t *bytes;
            size_t bytes_len;
            int64_t off;
            size_t end = 0;

            if (e.rule_idx >= rs->rule_count) {
                continue;               /* stale entry */
            }
            rule = &rs->rules[e.rule_idx];
            if (rule->anchor >= rule->content_count ||
                e.content_idx >= rule->content_count) {
                continue;
            }
            bytes = buffer_bytes(pkt, e.buffer, &bytes_len);
            if (bytes == NULL || bytes_len == 0) {
                pkt->pending[keep++] = e;   /* this pass does not carry it */
                continue;
            }
            off = (int64_t)e.cursor_abs - (int64_t)pkt->stream_offset;
            if (off < 0) {
                off = 0;                    /* cursor is behind this slice */
            }
            if (e.end_abs != 0) {
                if (e.end_abs <= pkt->stream_offset) {
                    continue;               /* window closed: drop */
                }
                end = (size_t)(e.end_abs - pkt->stream_offset);
            }
            if ((size_t)off >= bytes_len) {
                pkt->pending[keep++] = e;   /* need more data */
                continue;
            }
            if (rule_matches(rule, pkt, false, (size_t)off, e.rule_idx,
                             e.content_idx, end)) {
                report(&m, e.rule_idx, rule);
                continue;                   /* finished: drop the entry */
            }
            /* Still unfinished. rule_matches() rewrote the entry in place if
             * it made progress; otherwise keep waiting with the old one. */
            {
                uint32_t j;

                for (j = 0; j < *pkt->pending_count && j < pkt->pending_cap;
                     j++) {
                    if (pkt->pending[j].rule_idx == e.rule_idx) {
                        if (pkt->pending[j].cursor_abs != e.cursor_abs ||
                            pkt->pending[j].end_abs != e.end_abs) {
                            e = pkt->pending[j];
                        }
                        break;
                    }
                }
            }
            pkt->pending[keep++] = e;
        }
        *pkt->pending_count = keep;
    }

    /* Rules without a usable anchor (header/dsize only, or only negated
     * contents) are evaluated directly; there are few of them. */
    for (i = 0; i < rs->rule_count && m.found < m.max; i++) {
        const struct ids_rule *rule = &rs->rules[i];

        if (rule->anchor < rule->content_count) {
            continue;                   /* covered by the passes below */
        }
        if (verify_rule_idx(rule, i, pkt, pkt->len)) {
            report(&m, i, rule);
        }
    }

    hooks.on_match = on_anchor;
    hooks.on_poll = NULL;
    hooks.user = &m;

    for (b = 0; b < IDS_BUF_COUNT && m.found < m.max; b++) {
        const uint8_t *bytes;
        size_t bytes_len;
        unsigned mode;

        bytes = buffer_bytes(pkt, (uint8_t)b, &bytes_len);
        if (bytes == NULL || bytes_len == 0) {
            continue;                   /* this pass does not carry it */
        }
        m.buffer = (uint8_t)b;
        for (mode = 0; mode < 2 && m.found < m.max; mode++) {
            if (rs->ac[b][mode] == NULL) {
                continue;
            }
            m.rule_of = rs->rule_of[b][mode];
            (void)dpi_ac_scan(rs->ac[b][mode], bytes, bytes_len, &hooks,
                               &aborted);
        }
    }

    for (i = 0; i < m.found; i++) {
        out[i] = hits[i];
    }
    return (int)m.found;
}
