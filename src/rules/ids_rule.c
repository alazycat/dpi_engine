/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ids_rule.c - Snort/Suricata Rule Subset (parse + match)
 *
 * Parsing strategy: the header is tokenised (action protocol addresses
 * ports direction addresses ports), the option block is split on ';'
 * outside of quoted strings, and each option is applied to the rule or
 * rejects it. Sticky modifiers (nocase/offset/depth/distance/within/
 * startswith/endswith) bind to the content that precedes them, exactly as
 * Snort defines them; a modifier with no content before it rejects the
 * rule rather than being silently dropped.
 *
 * Matching strategy: one Aho-Corasick automaton over the "anchor" content
 * of every rule (the first non-negated content) and a second one for
 * case-insensitive anchors, so a packet costs two passes plus one
 * verification per surviving candidate - the same shape Snort/Suricata
 * use. A candidate is only reported when *all* the rule's constraints
 * hold: header (proto/ports/addresses/direction), flow, dsize, the
 * anchor's modifiers, every other content (in order, with distance/within)
 * and every negated content (which must not appear at all).
 */

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ids_rule.h"
#include "common/dpi_ac.h"
#include "ids_pcre.h"

/* ============================================================================
 * Constants
 * ============================================================================ */


#include "ids_rule_priv.h"

/* ============================================================================
 * Small Text Helpers
 * ============================================================================ */

static int hex_val(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/**
 * Decode a Snort content string: "abc" or "ab|0D 0A|cd" (hex escapes).
 * @return Decoded length, or -1 on a malformed escape / overflow
 */
static int content_decode(const char *in, size_t in_len, uint8_t *out,
                          size_t out_size)
{
    size_t i;
    size_t o = 0;

    for (i = 0; i < in_len; i++) {
        if (in[i] == '|') {
            /* hex run: pairs of hex digits separated by spaces */
            i++;
            while (i < in_len && in[i] != '|') {
                int hi;
                int lo;

                if (in[i] == ' ') {
                    i++;
                    continue;
                }
                if (i + 1 >= in_len) {
                    return -1;
                }
                hi = hex_val((unsigned char)in[i]);
                lo = hex_val((unsigned char)in[i + 1]);
                if (hi < 0 || lo < 0 || o >= out_size) {
                    return -1;
                }
                out[o++] = (uint8_t)((hi << 4) | lo);
                i += 2;
            }
            if (i >= in_len) {
                return -1;              /* unterminated hex run */
            }
            continue;
        }
        if (o >= out_size) {
            return -1;
        }
        out[o++] = (uint8_t)in[i];
    }
    return (int)o;
}

/** Skip spaces/tabs */
static const char *skip_ws(const char *p)
{
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    return p;
}

/** Copy a token up to whitespace, bounded; returns the SOURCE length so
 *  callers can detect truncation (silently cutting an address list would
 *  change what the rule matches) */
static size_t token_copy(const char *src, char *dst, size_t size)
{
    size_t full = 0;

    while (src[full] != '\0' && src[full] != ' ' && src[full] != '\t') {
        full++;
    }
    if (size == 0) {
        return full;
    }
    if (full >= size) {
        memcpy(dst, src, size - 1);
        dst[size - 1] = '\0';
        return full;
    }
    memcpy(dst, src, full);
    dst[full] = '\0';
    return full;
}

/* ============================================================================
 * Header Parsing
 * ============================================================================ */

/** Parse "80", "1000:2000", ":1024", "1024:" or a comma separated list */
/**
 * Trim the brackets a nested list leaves behind.
 *
 * A variable may expand to a list (`var HOME_NET [a,b]`), so
 * `[$HOME_NET,$OTHER]` becomes `[[a,b],[c]]`. The outer pair is removed by
 * the list parser; this flattens the members.
 */
static char *unbracket(char *tok)
{
    while (*tok == '[' || *tok == ' ' || *tok == '\t') {
        tok++;
    }
    {
        size_t n = strlen(tok);

        while (n > 0 && (tok[n - 1] == ']' || tok[n - 1] == ' ' ||
                         tok[n - 1] == '\t')) {
            tok[--n] = '\0';
        }
    }
    return tok;
}

static bool parse_port_list(const char *text, struct ids_port_range *out,
                            uint8_t *count, bool *any, bool *negated)
{
    char buf[512];
    char *tok;
    char *save = NULL;

    if (token_copy(text, buf, sizeof(buf)) == 0 ||
        token_copy(text, buf, sizeof(buf)) >= sizeof(buf)) {
        return false;
    }
    if (buf[0] == '!') {
        *negated = true;
        memmove(buf, buf + 1, strlen(buf));
    }
    /* Port lists may be bracketed: [21,22,80] */
    {
        size_t blen = strlen(buf);

        if (blen >= 2 && buf[0] == '[' && buf[blen - 1] == ']') {
            buf[blen - 1] = '\0';
            memmove(buf, buf + 1, blen - 1);
        }
    }
    if (strcmp(buf, "any") == 0) {
        *any = true;
        return true;
    }

    for (tok = strtok_r(buf, ",", &save); tok != NULL;
         tok = strtok_r(NULL, ",", &save)) {
        unsigned long lo = 0;
        unsigned long hi = 0;
        char *colon;
        bool entry_negated = false;

        tok = unbracket(tok);
        /* Suricata allows "[!80,443]": that entry is excluded, the list is
         * still an OR of the remaining ones. */
        if (tok[0] == '!') {
            entry_negated = true;
            tok++;
        }
        if (*count >= IDS_MAX_PORTS) {
            return false;               /* reported as "ports" by the caller */
        }
        colon = strchr(tok, ':');
        if (colon != NULL) {
            *colon = '\0';
            lo = (tok[0] == '\0') ? 0 : strtoul(tok, NULL, 10);
            hi = (colon[1] == '\0') ? 65535 : strtoul(colon + 1, NULL, 10);
        } else {
            lo = hi = strtoul(tok, NULL, 10);
        }
        if (lo > 65535 || hi > 65535 || lo > hi) {
            return false;
        }
        out[*count].lo = (uint16_t)lo;
        out[*count].hi = (uint16_t)hi;
        out[*count].negated = entry_negated;
        (*count)++;
    }
    return *count > 0;
}

/** Parse "any", "!192.168.0.0/16", "10.0.0.1", "[1.2.3.0/24,4.5.6.7]" */
static bool parse_addr_list(const char *text, struct ids_addr *out,
                            uint8_t *count, bool *any, bool *negated)
{
    char buf[1024 - 128];
    char *body;
    char *tok;
    char *save = NULL;
    size_t len;
    bool bracket;

    if (token_copy(text, buf, sizeof(buf)) == 0 ||
        token_copy(text, buf, sizeof(buf)) >= sizeof(buf)) {
        return false;
    }
    body = buf;
    if (body[0] == '!') {
        *negated = true;
        body++;
    }
    bracket = (body[0] == '[');
    if (bracket) {
        len = strlen(body);
        if (len < 3 || body[len - 1] != ']') {
            return false;
        }
        body[len - 1] = '\0';
        body++;
    }
    if (strcmp(body, "any") == 0) {
        *any = true;
        return true;
    }

    for (tok = strtok_r(body, ",", &save); tok != NULL;
         tok = strtok_r(NULL, ",", &save)) {
        struct in_addr_parse {
            unsigned a;
            unsigned b;
            unsigned c;
            unsigned d;
            unsigned bits;
        } ip;
        char *slash;
        bool entry_negated = false;

        tok = unbracket(tok);
        /* "[!10.0.0.0/8,192.168.0.0/16]": that entry is excluded, the list
         * stays an OR over the rest. */
        if (tok[0] == '!') {
            entry_negated = true;
            tok++;
        }
        slash = strchr(tok, '/');
        if (*count >= IDS_MAX_ADDRS) {
            return false;
        }
        ip.bits = 32;
        if (slash != NULL) {
            *slash = '\0';
            ip.bits = (unsigned)strtoul(slash + 1, NULL, 10);
            if (ip.bits > 32) {
                return false;
            }
        }
        if (sscanf(tok, "%u.%u.%u.%u", &ip.a, &ip.b, &ip.c, &ip.d) != 4 ||
            ip.a > 255 || ip.b > 255 || ip.c > 255 || ip.d > 255) {
            return false;               /* IPv6 and variables not supported */
        }
        out[*count].net = ((uint32_t)ip.a << 24) | ((uint32_t)ip.b << 16) |
                          ((uint32_t)ip.c << 8) | ip.d;
        out[*count].bits = (uint8_t)ip.bits;
        out[*count].negated = entry_negated;
        /* Normalise the network part so the mask compare is a plain == */
        if (ip.bits == 0) {
            out[*count].net = 0;
        } else {
            out[*count].net &= 0xFFFFFFFFu << (32 - ip.bits);
        }
        (*count)++;
    }
    return *count > 0;
}

/** App-layer protocol keywords Suricata accepts in the header. We cannot
 * evaluate them (no transaction engine), so the rule is rejected with a
 * reason that says so instead of a generic "syntax" error - the coverage
 * report is only useful if it names the real blocker. */
static bool is_app_proto(const char *proto)
{
    static const char *const names[] = {
        "http", "http2", "http3", "websocket", "dns", "doh2", "tls", "ssl",
        "ftp", "ftp-data", "smtp", "imap", "pop3", "ssh", "smb", "dcerpc",
        "nfs", "nfs-tcp", "ntp", "dhcp", "tftp", "snmp", "ikev2", "krb5",
        "sip", "rdp", "mqtt", "modbus", "dnp3", "enip", "quic", "telnet",
        "pgsql", "mysql", "redis",
    };
    size_t i;

    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        if (strcmp(proto, names[i]) == 0) {
            return true;
        }
    }
    return false;
}

/**
 * Expand one header token that may contain $NAME references (possibly
 * several, e.g. "$HOME_NET" or "!$EXTERNAL_NET").
 *
 * @return true when every reference resolved
 */
static bool expand_token(const struct ids_vars *vars, const char *token,
                         char *out, size_t out_size)
{
    size_t used = 0;
    const char *p = token;

    while (*p != '\0') {
        if (*p != '$') {
            if (used + 1 >= out_size) {
                return false;
            }
            out[used++] = *p++;
            continue;
        }
        {
            const char *end = p;
            char name[IDS_VARS_NAME_LEN];
            char value[IDS_VARS_VAL_LEN];
            size_t n;
            size_t vlen;

            while (*end != '\0' && *end != ',' && *end != ']' &&
                   *end != '[' && *end != ' ' && *end != '\t') {
                end++;
            }
            n = (size_t)(end - p - 1);
            if (n == 0 || n >= sizeof(name)) {
                return false;
            }
            memcpy(name, p + 1, n);
            name[n] = '\0';
            if (ids_vars_expand(vars, p, value, sizeof(value)) != DPI_SUCCESS) {
                return false;
            }
            vlen = strlen(value);
            if (used + vlen >= out_size) {
                return false;
            }
            memcpy(out + used, value, vlen);
            used += vlen;
            p = end;
        }
    }
    out[used] = '\0';
    return true;
}

/** App-layer protocol name -> IDS_RULE_APP_* (0 = not an app keyword) */
static uint8_t app_proto_of(const char *name)
{
    static const struct {
        const char *name;
        uint8_t id;
    } table[] = {
        { "http", IDS_RULE_APP_HTTP },
        { "http1", IDS_RULE_APP_HTTP },
        { "tls", IDS_RULE_APP_TLS },
        { "ssl", IDS_RULE_APP_TLS },
        { "dns", IDS_RULE_APP_DNS },
        { "smtp", IDS_RULE_APP_SMTP },
        { "ftp", IDS_RULE_APP_FTP },
        { "smb", IDS_RULE_APP_SMB },
        { "ssh", IDS_RULE_APP_SSH },
        { "dcerpc", IDS_RULE_APP_DCERPC },
    };
    size_t i;

    for (i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        if (strcmp(name, table[i].name) == 0) {
            return table[i].id;
        }
    }
    return IDS_RULE_APP_ANY;
}

/** L4 protocol an app-layer rule implies (0 = any) */
static uint8_t app_l4_proto(uint8_t app)
{
    switch (app) {
    case IDS_RULE_APP_DNS:
        return 17;              /* UDP DNS; DNS/TCP is handled by the stream */
    case IDS_RULE_APP_HTTP:
    case IDS_RULE_APP_TLS:
    case IDS_RULE_APP_SMTP:
    case IDS_RULE_APP_FTP:
    case IDS_RULE_APP_SMB:
    case IDS_RULE_APP_SSH:
    case IDS_RULE_APP_DCERPC:
        return 6;
    default:
        return 0;
    }
}

/** Parse the rule header into @p rule; @p rest points at the options */
static bool parse_header(const char *text, struct ids_rule *rule,
                         const char **rest, const char **reject,
                         const struct ids_vars *vars)
{
    *reject = "syntax";
    char action[16];
    char proto[16];
    char src_addr[1024];
    char src_port[512];
    char dir[8];
    char dst_addr[1024];
    char dst_port[512];
    const char *p = text;
    size_t n;

    n = token_copy(p, action, sizeof(action));
    if (n == 0) {
        return false;
    }
    p = skip_ws(p + n);
    n = token_copy(p, proto, sizeof(proto));
    if (n == 0) {
        return false;
    }
    p = skip_ws(p + n);
    n = token_copy(p, src_addr, sizeof(src_addr));
    if (n == 0) {
        return false;
    }
    p = skip_ws(p + n);
    n = token_copy(p, src_port, sizeof(src_port));
    if (n == 0) {
        return false;
    }
    p = skip_ws(p + n);
    n = token_copy(p, dir, sizeof(dir));
    if (n == 0) {
        return false;
    }
    p = skip_ws(p + n);
    n = token_copy(p, dst_addr, sizeof(dst_addr));
    if (n == 0) {
        return false;
    }
    p = skip_ws(p + n);
    n = token_copy(p, dst_port, sizeof(dst_port));
    if (n == 0) {
        return false;
    }
    p = skip_ws(p + n);

    /* Only "alert" (and "drop", which we treat as alert: the engine does
     * not block) are meaningful without a policy engine. */
    if (strcmp(action, "alert") != 0 && strcmp(action, "drop") != 0 &&
        strcmp(action, "reject") != 0 && strcmp(action, "pass") != 0) {
        return false;
    }
    if (strcmp(action, "drop") == 0) {
        rule->action = IDS_ACTION_DROP;
    } else if (strcmp(action, "reject") == 0) {
        /* Blocks like drop; the forwarding layer may also send a reset */
        rule->action = IDS_ACTION_REJECT;
    } else if (strcmp(action, "pass") == 0) {
        rule->action = IDS_ACTION_PASS;
    } else {
        rule->action = IDS_ACTION_ALERT;
    }
    /* Suricata accepts "<proto>-pkt" / "<proto>-stream" (packet vs stream
     * inspection); we only see packets, so both map to the L4 protocol. */
    {
        char base[16];
        size_t plen = strlen(proto);

        snprintf(base, sizeof(base), "%s", proto);
        plen = strlen(base);
        if ((plen >= 4 && strcmp(base + plen - 4, "-pkt") == 0) ||
            (plen >= 7 && strcmp(base + plen - 7, "-stream") == 0)) {
            base[strcspn(base, "-")] = '\0';
            snprintf(proto, sizeof(proto), "%s", base);
        }
    }

    if (strcmp(proto, "tcp") == 0) {
        rule->ip_proto = 6;
    } else if (strcmp(proto, "udp") == 0) {
        rule->ip_proto = 17;
    } else if (strcmp(proto, "icmp") == 0) {
        rule->ip_proto = 1;
    } else if (strcmp(proto, "ip") == 0 || strcmp(proto, "any") == 0) {
        rule->ip_proto = 0;
    } else if (strcmp(proto, "http") == 0 || strcmp(proto, "http1") == 0) {
        /* Rules written for HTTP are only evaluated when the HTTP buffers
         * are available (a message pass), never against raw bytes - that is
         * what makes `alert http` mean the same as in Suricata without a
         * full app-layer engine. */
        rule->app_proto = IDS_RULE_APP_HTTP;
        rule->ip_proto = 6;
    } else if (app_proto_of(proto) != IDS_RULE_APP_ANY) {
        /* Supported app-layer protocol: the rule is constrained to flows
         * detected as that protocol (see rule_matches). */
        rule->app_proto = app_proto_of(proto);
        rule->ip_proto = app_l4_proto(rule->app_proto);
    } else if (is_app_proto(proto)) {
        /* Not supported yet: name it so the coverage report is honest */
        *reject = "app-proto";
        return false;
    } else {
        return false;
    }

    if (strcmp(dir, "->") == 0) {
        rule->dir = IDS_DIR_TO_SERVER;
    } else if (strcmp(dir, "<>") == 0) {
        rule->dir = IDS_DIR_BIDIR;
    } else {
        return false;
    }

    /* Variable references: expand textually, then parse the expansion
     * exactly like a literal (that is how "[10.0.0.0/8, !10.1.0.0/16]"
     * keeps its meaning). An undefined name is a configuration error and
     * the rule is skipped - silently treating it as "any" would make the
     * rule match traffic it was never meant to. */
    if (strchr(src_addr, '$') != NULL || strchr(dst_addr, '$') != NULL ||
        strchr(src_port, '$') != NULL || strchr(dst_port, '$') != NULL) {
        static char exp_src_addr[1024];
        static char exp_dst_addr[1024];
        static char exp_src_port[512];
        static char exp_dst_port[512];

        if (vars == NULL) {
            *reject = "variable";
            return false;
        }
        if (expand_token(vars, src_addr, exp_src_addr, sizeof(exp_src_addr)) &&
            expand_token(vars, dst_addr, exp_dst_addr, sizeof(exp_dst_addr)) &&
            expand_token(vars, src_port, exp_src_port, sizeof(exp_src_port)) &&
            expand_token(vars, dst_port, exp_dst_port, sizeof(exp_dst_port))) {
            if (strlen(exp_src_addr) >= sizeof(src_addr) ||
                strlen(exp_dst_addr) >= sizeof(dst_addr) ||
                strlen(exp_src_port) >= sizeof(src_port) ||
                strlen(exp_dst_port) >= sizeof(dst_port)) {
                *reject = "variable";
                return false;
            }
            snprintf(src_addr, sizeof(src_addr), "%s", exp_src_addr);
            snprintf(dst_addr, sizeof(dst_addr), "%s", exp_dst_addr);
            snprintf(src_port, sizeof(src_port), "%s", exp_src_port);
            snprintf(dst_port, sizeof(dst_port), "%s", exp_dst_port);
        } else {
            *reject = "variable";
            return false;
        }
    }

    /* A plain "$VAR" that is not a variable (e.g. a mis-typed name) */
    if (strchr(src_addr, '$') != NULL || strchr(dst_addr, '$') != NULL) {
        *reject = "variable";
        return false;
    }

    /* Parse into stack scratch first: the rule stores only what it uses, so
     * a rule with one port costs 6 bytes instead of 96 ranges. */
    {
        struct ids_addr src_tmp[IDS_MAX_ADDRS];
        struct ids_addr dst_tmp[IDS_MAX_ADDRS];
        struct ids_port_range sport_tmp[IDS_MAX_PORTS];
        struct ids_port_range dport_tmp[IDS_MAX_PORTS];
        uint8_t src_count = 0;
        uint8_t dst_count = 0;
        uint8_t sport_count = 0;
        uint8_t dport_count = 0;

        if (!parse_addr_list(src_addr, src_tmp, &src_count, &rule->src_any,
                             &rule->src_negated) ||
            !parse_addr_list(dst_addr, dst_tmp, &dst_count, &rule->dst_any,
                             &rule->dst_negated)) {
            return false;
        }
        if (!parse_port_list(src_port, sport_tmp, &sport_count,
                             &rule->sport_any, &rule->sport_negated) ||
            !parse_port_list(dst_port, dport_tmp, &dport_count,
                             &rule->dport_any, &rule->dport_negated)) {
            *reject = "ports";
            return false;
        }
        if (src_count > 0) {
            rule->src = malloc((size_t)src_count * sizeof(*rule->src));
            if (rule->src == NULL) {
                return false;
            }
            memcpy(rule->src, src_tmp, (size_t)src_count * sizeof(*rule->src));
            rule->src_count = src_count;
        }
        if (dst_count > 0) {
            rule->dst = malloc((size_t)dst_count * sizeof(*rule->dst));
            if (rule->dst == NULL) {
                return false;
            }
            memcpy(rule->dst, dst_tmp, (size_t)dst_count * sizeof(*rule->dst));
            rule->dst_count = dst_count;
        }
        if (sport_count > 0) {
            rule->sport = malloc((size_t)sport_count * sizeof(*rule->sport));
            if (rule->sport == NULL) {
                return false;
            }
            memcpy(rule->sport, sport_tmp,
                   (size_t)sport_count * sizeof(*rule->sport));
            rule->sport_count = sport_count;
        }
        if (dport_count > 0) {
            rule->dport = malloc((size_t)dport_count * sizeof(*rule->dport));
            if (rule->dport == NULL) {
                return false;
            }
            memcpy(rule->dport, dport_tmp,
                   (size_t)dport_count * sizeof(*rule->dport));
            rule->dport_count = dport_count;
        }
    }

    *rest = p;
    *reject = NULL;
    return true;
}

/* ============================================================================
 * Option Parsing
 * ============================================================================ */

static struct ids_content *last_content(struct ids_rule *rule)
{
    if (rule->content_count == 0) {
        return NULL;
    }
    return &rule->content[rule->content_count - 1];
}

static bool parse_u32(const char *s, uint32_t *out)
{
    char *end = NULL;
    unsigned long v;

    if (s == NULL || *s == '\0') {
        return false;
    }
    v = strtoul(s, &end, 10);
    if (end == NULL || *end != '\0' || v > 0xFFFFFFFFul) {
        return false;
    }
    *out = (uint32_t)v;
    return true;
}

static uint8_t classtype_severity(const char *name)
{
    static const struct {
        const char *name;
        uint8_t severity;
    } table[] = {
        { "attempted-admin", IDS_SEV_HIGH },
        { "attempted-user", IDS_SEV_HIGH },
        { "trojan-activity", IDS_SEV_HIGH },
        { "malware-cnc", IDS_SEV_HIGH },
        { "shellcode-detect", IDS_SEV_HIGH },
        { "web-application-attack", IDS_SEV_HIGH },
        { "policy-violation", IDS_SEV_MEDIUM },
        { "attempted-recon", IDS_SEV_MEDIUM },
        { "network-scan", IDS_SEV_MEDIUM },
        { "protocol-command-decode", IDS_SEV_MEDIUM },
        { "misc-attack", IDS_SEV_MEDIUM },
        { "not-suspicious", IDS_SEV_LOW },
        { "unknown", IDS_SEV_LOW },
        { "bad-unknown", IDS_SEV_LOW },
        { "default-login-attempt", IDS_SEV_MEDIUM },
    };
    size_t i;

    for (i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        if (strncmp(name, table[i].name, strlen(table[i].name)) == 0) {
            return table[i].severity;
        }
    }
    return IDS_SEV_INFO;
}

/** Options whose semantics we cannot honour: the rule is skipped whole */
static bool option_unsupported(const char *key)
{
    static const char *const names[] = {
        "uricontent", "http_raw_body", "http_stat_msg",
        "fileext", "filename", "filemagic", "filesize",
        "base64", "base64_data",
        "base64_decode", "tls_sni", "tls_cert_subject", "tls_cert_issuer",
        "tls_cert_serial", "tls_cert_fingerprint", "tls_version",
        "tls_store", "ja3_hash", "ja3_string", "ja4_hash", "dns_query",
        "ssh_proto", "ssh_banner", "ip_proto", "sameip",
        "byte_extract", "pkt_data",
        "replace", "resp_", "tag",
    };
    size_t i;

    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        size_t n = strlen(names[i]);

        if (strncmp(key, names[i], n) == 0) {
            return true;
        }
    }
    return false;
}

/** Options recognised but not enforced (counted, rule still usable) */
static bool option_ignorable(const char *key)
{
    static const char *const names[] = {
        "reference", "metadata", "target", "service", "app-layer-protocol",
        "fast_pattern", "noalert", "gid", "classtype_type", "rev",
        "sid", "msg", "priority", "flowbits", "xbits", "hostbits",
    };
    size_t i;

    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        if (strcmp(key, names[i]) == 0) {
            return true;
        }
    }
    return false;
}

static bool parse_dsize(const char *val, struct ids_rule *rule)
{
    const char *op = strstr(val, "<>");
    char *end = NULL;
    unsigned long v;

    rule->has_dsize = true;
    if (op != NULL) {
        v = strtoul(val, &end, 10);
        rule->dsize_min = (uint32_t)v;
        v = strtoul(op + 2, NULL, 10);
        rule->dsize_max = (uint32_t)v;
        return rule->dsize_min <= rule->dsize_max;
    }
    if (val[0] == '>') {
        rule->dsize_min = (uint32_t)strtoul(val + 1, NULL, 10) + 1;
        rule->dsize_max = 0xFFFFFFFFu;
        return true;
    }
    if (val[0] == '<') {
        unsigned long m = strtoul(val + 1, NULL, 10);

        if (m == 0) {
            return false;
        }
        rule->dsize_min = 0;
        rule->dsize_max = (uint32_t)(m - 1);
        return true;
    }
    v = strtoul(val, &end, 10);
    rule->dsize_min = rule->dsize_max = (uint32_t)v;
    return true;
}

/**
 * Parse `pcre:"/regex/flags"`.
 *
 * Suricata requires slash delimiters, so the pattern is what sits between
 * the first and last slash and the trailing letters are flags. Unsupported
 * flags reject the rule: silently ignoring "R" (relative) or "P" would
 * change what the rule matches.
 */
static int parse_pcre(struct ids_rule *rule, const char *val, size_t val_len)
{
    const char *start;
    const char *last_slash;
    size_t pat_len;
    size_t i;
    uint32_t flags = 0;
    size_t erroffset = 0;

    if (!ids_pcre_available()) {
        return -1;                  /* counted as "pcre" by the caller */
    }
    while (val_len > 0 && (val[0] == ' ' || val[0] == '"')) {
        val++;
        val_len--;
    }
    while (val_len > 0 && (val[val_len - 1] == ' ' || val[val_len - 1] == '"')) {
        val_len--;
    }
    if (val_len < 2 || val[0] != '/') {
        return -1;
    }
    last_slash = NULL;
    for (i = val_len; i > 0; i--) {
        if (val[i - 1] == '/') {
            last_slash = val + i - 1;
            break;
        }
    }
    if (last_slash == NULL || last_slash == val) {
        return -1;
    }
    start = val + 1;
    pat_len = (size_t)(last_slash - start);
    if (pat_len == 0) {
        return -1;
    }

    for (i = 0; last_slash + 1 + i < val + val_len; i++) {
        switch (last_slash[1 + i]) {
        case 'i': flags |= IDS_PCRE_CASELESS; break;
        case 's': flags |= IDS_PCRE_DOTALL; break;
        case 'm': flags |= IDS_PCRE_MULTILINE; break;
        case 'x': flags |= IDS_PCRE_EXTENDED; break;
        case 'U': flags |= IDS_PCRE_UNGREEDY; break;
        case 'R':
            /* "relative to the previous content match": evaluated as a
             * start offset by the matcher, not a compile option */
            rule->pcre_relative = true;
            break;
        default:
            return -1;              /* P, O, ... change semantics */
        }
    }

    rule->pcre = ids_pcre_compile(start, pat_len, flags, &erroffset);
    if (rule->pcre == NULL) {
        return -1;
    }
    rule->pcre_buffer = rule->sticky;
    return 1;
}

/** stream_size: compare the bytes seen in a direction so far */
static int parse_isdataat(struct ids_rule *rule, const char *val, size_t len)
{
    char buf[64];
    char *save = NULL;
    char *tok;
    size_t n = 0;

    while (len > 0 && (val[0] == ' ' || val[0] == '\t')) {
        val++;
        len--;
    }
    while (len > 0 && (val[len - 1] == ' ' || val[len - 1] == '\t' ||
                       val[len - 1] == '"')) {
        len--;
    }
    if (len == 0 || len >= sizeof(buf)) {
        return -1;
    }
    memcpy(buf, val, len);
    buf[len] = '\0';

    tok = strtok_r(buf, ",", &save);
    if (tok == NULL) {
        return -1;
    }
    while (*tok == ' ') {
        tok++;
    }
    if (*tok == '!') {
        rule->isdataat_negated = true;
        tok++;
    }
    {
        uint32_t at;

        if (!parse_u32(tok, &at)) {
            return -1;
        }
        rule->isdataat_at = at;
    }
    while ((tok = strtok_r(NULL, ",", &save)) != NULL) {
        while (*tok == ' ') {
            tok++;
        }
        if (strcmp(tok, "relative") == 0) {
            rule->isdataat_relative = true;
        } else if (strcmp(tok, "rawbytes") == 0) {
            return -1;              /* not evaluable in an app-layer pass */
        } else if (*tok != '\0') {
            return -1;
        }
        n++;
    }
    (void)n;
    rule->has_isdataat = true;
    return 1;
}

/**
 * Parse `byte_test:<bytes>,<op>,<value>,<offset>[,relative][,big|little]
 * [,string|hex][,dec|oct][,dce]`.
 *
 * Flags decide how the value is read, and Suricata lets them appear after
 * it, so the fields are tokenised first and interpreted second. Supported:
 * 1-4 bytes, the numeric operators (optional `!` prefix means "not"),
 * decimal or hex values, big/little endian, negative offsets and the string
 * form of `=`/`!`. Anything else rejects the rule instead of being silently
 * approximated.
 */
static int parse_byte_test(struct ids_rule *rule, const char *val, size_t len)
{
    char buf[128];
    char *save = NULL;
    char *tok;
    char *fields[12];
    int nfields = 0;
    struct ids_byte_test *bt;
    uint32_t bytes;
    bool hex_value = false;
    bool string_value = false;
    int i;

    while (len > 0 && (val[0] == ' ' || val[0] == '\t')) {
        val++;
        len--;
    }
    while (len > 0 && (val[len - 1] == ' ' || val[len - 1] == '\t' ||
                       val[len - 1] == '"')) {
        len--;
    }
    if (len == 0 || len >= sizeof(buf)) {
        return -1;
    }
    if (rule->byte_test_count >= IDS_MAX_BYTE_TEST) {
        return -1;
    }
    memcpy(buf, val, len);
    buf[len] = '\0';

    for (tok = strtok_r(buf, ",", &save); tok != NULL;
         tok = strtok_r(NULL, ",", &save)) {
        while (*tok == ' ') {
            tok++;
        }
        if (nfields >= (int)(sizeof(fields) / sizeof(fields[0]))) {
            return -1;
        }
        fields[nfields++] = tok;
    }
    if (nfields < 4) {
        return -1;              /* bytes, op, value, offset are required */
    }

    bt = &rule->byte_test[rule->byte_test_count];
    memset(bt, 0, sizeof(*bt));
    bt->op = IDS_BT_EQ;

    /* Flags first: they change how the value field is parsed */
    for (i = 4; i < nfields; i++) {
        const char *f = fields[i];

        if (strcmp(f, "relative") == 0) {
            bt->relative = true;
        } else if (strcmp(f, "little") == 0) {
            bt->little = true;
        } else if (strcmp(f, "big") == 0) {
            bt->little = false;
        } else if (strcmp(f, "string") == 0) {
            string_value = true;
        } else if (strcmp(f, "hex") == 0) {
            hex_value = true;
        } else if (strcmp(f, "dec") == 0) {
            hex_value = false;
        } else {
            return -1;          /* oct, dce, unknown: skip the rule */
        }
    }

    if (!parse_u32(fields[0], &bytes) || bytes < 1 || bytes > 4) {
        return -1;
    }
    bt->bytes = (uint8_t)bytes;

    {
        const char *op = fields[1];

        if (*op == '!') {
            bt->negate = true;
            op++;
        }
        if (strcmp(op, "=") == 0) {
            bt->op = IDS_BT_EQ;
        } else if (strcmp(op, "!") == 0) {
            bt->negate = true;
            bt->op = IDS_BT_EQ;
        } else if (strcmp(op, "<") == 0) {
            bt->op = IDS_BT_LT;
        } else if (strcmp(op, ">") == 0) {
            bt->op = IDS_BT_GT;
        } else if (strcmp(op, "<=") == 0) {
            bt->op = IDS_BT_LE;
        } else if (strcmp(op, ">=") == 0) {
            bt->op = IDS_BT_GE;
        } else if (strcmp(op, "&") == 0) {
            bt->op = IDS_BT_AND;
        } else if (strcmp(op, "^") == 0) {
            bt->op = IDS_BT_XOR;
        } else {
            return -1;
        }
    }

    if (string_value) {
        size_t n = strlen(fields[2]);

        if (n != bt->bytes || n > sizeof(bt->str)) {
            return -1;
        }
        memcpy(bt->str, fields[2], n);
        bt->str_len = (uint8_t)n;
        bt->is_string = true;
    } else if (hex_value) {
        char *endp = NULL;
        unsigned long v = strtoul(fields[2], &endp, 16);

        if (endp == fields[2] || *endp != '\0') {
            return -1;
        }
        bt->value = (uint32_t)v;
    } else if (fields[2][0] == '0' &&
               (fields[2][1] == 'x' || fields[2][1] == 'X')) {
        bt->value = (uint32_t)strtoul(fields[2] + 2, NULL, 16);
    } else {
        char *endp = NULL;
        unsigned long v = strtoul(fields[2], &endp, 10);

        if (endp == fields[2] || *endp != '\0') {
            return -1;
        }
        bt->value = (uint32_t)v;
    }

    bt->offset = (int32_t)strtol(fields[3], NULL, 10);
    rule->byte_test_count++;
    return 1;
}

/** Parse an unsigned value in base 10 or 16 ("0x..") */
static bool parse_value(const char *s, uint32_t *out)
{
    unsigned long v;

    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        v = strtoul(s + 2, NULL, 16);
    } else {
        v = strtoul(s, NULL, 10);
    }
    *out = (uint32_t)v;
    return true;
}

/**
 * Parse `stream_size:<client|server|both>,<op>,<bytes>`.
 *
 * A flow statistic, not a pattern: the engine passes the totals seen in
 * each direction and this compares them. Rules that use it only fire on
 * reassembled TCP flows, where those totals exist.
 */
static int parse_stream_size(struct ids_rule *rule, const char *val,
                             size_t len)
{
    char buf[64];
    char *save = NULL;
    char *tok;
    uint32_t v;
    int field = 0;

    while (len > 0 && (val[0] == ' ' || val[0] == '\t')) {
        val++;
        len--;
    }
    while (len > 0 && (val[len - 1] == ' ' || val[len - 1] == '\t' ||
                       val[len - 1] == '"')) {
        len--;
    }
    if (len == 0 || len >= sizeof(buf)) {
        return -1;
    }
    memcpy(buf, val, len);
    buf[len] = '\0';

    while ((tok = strtok_r(field == 0 ? buf : NULL, ",", &save)) != NULL) {
        while (*tok == ' ') {
            tok++;
        }
        switch (field) {
        case 0:
            if (strcmp(tok, "client") == 0) {
                rule->stream_size_dir = 0;
            } else if (strcmp(tok, "server") == 0) {
                rule->stream_size_dir = 1;
            } else if (strcmp(tok, "both") == 0) {
                rule->stream_size_dir = 2;
            } else {
                return -1;
            }
            break;
        case 1:
            if (strcmp(tok, "=") == 0) {
                rule->stream_size_op = IDS_BT_EQ;
            } else if (strcmp(tok, "<") == 0) {
                rule->stream_size_op = IDS_BT_LT;
            } else if (strcmp(tok, ">") == 0) {
                rule->stream_size_op = IDS_BT_GT;
            } else if (strcmp(tok, "<=") == 0) {
                rule->stream_size_op = IDS_BT_LE;
            } else if (strcmp(tok, ">=") == 0) {
                rule->stream_size_op = IDS_BT_GE;
            } else if (strcmp(tok, "!=") == 0) {
                rule->stream_size_op = IDS_BT_NE;
            } else {
                return -1;
            }
            break;
        case 2:
            if (!parse_u32(tok, &v) && !parse_value(tok, &v)) {
                return -1;
            }
            rule->stream_size_value = v;
            break;
        default:
            return -1;
        }
        field++;
    }
    if (field != 3) {
        return -1;
    }
    rule->has_stream_size = true;
    return 1;
}

/**
 * Parse `byte_jump:<bytes>,<offset>[,relative][,big|little][,align]
 * [,multiplier N][,from_beginning]`.
 *
 * The value read is the distance to skip: the cursor ends at the end of the
 * read data plus that value, and later `distance:0` contents start there.
 * `from_end`, `string`, `oct` and `dce` are not implemented and reject the
 * rule.
 */
static int parse_byte_jump(struct ids_rule *rule, const char *val, size_t len)
{
    char buf[128];
    char *save = NULL;
    char *tok;
    char *fields[10];
    int nfields = 0;
    struct ids_byte_jump *j;
    uint32_t bytes;
    int i;

    while (len > 0 && (val[0] == ' ' || val[0] == '\t')) {
        val++;
        len--;
    }
    while (len > 0 && (val[len - 1] == ' ' || val[len - 1] == '\t' ||
                       val[len - 1] == '"')) {
        len--;
    }
    if (len == 0 || len >= sizeof(buf) ||
        rule->byte_jump_count >= IDS_MAX_BYTE_JUMP) {
        return -1;
    }
    memcpy(buf, val, len);
    buf[len] = '\0';

    for (tok = strtok_r(buf, ",", &save); tok != NULL;
         tok = strtok_r(NULL, ",", &save)) {
        while (*tok == ' ') {
            tok++;
        }
        if (nfields >= (int)(sizeof(fields) / sizeof(fields[0]))) {
            return -1;
        }
        fields[nfields++] = tok;
    }
    if (nfields < 2) {
        return -1;              /* bytes and offset are required */
    }

    j = &rule->byte_jump[rule->byte_jump_count];
    memset(j, 0, sizeof(*j));
    j->multiplier = 1;

    if (!parse_u32(fields[0], &bytes) || bytes < 1 || bytes > 4) {
        return -1;
    }
    j->bytes = (uint8_t)bytes;
    j->offset = (int32_t)strtol(fields[1], NULL, 10);

    for (i = 2; i < nfields; i++) {
        const char *f = fields[i];

        if (strcmp(f, "relative") == 0) {
            j->relative = true;
        } else if (strcmp(f, "big") == 0) {
            j->little = false;
        } else if (strcmp(f, "little") == 0) {
            j->little = true;
        } else if (strcmp(f, "align") == 0) {
            j->align = true;
        } else if (strcmp(f, "from_beginning") == 0) {
            j->from_beginning = true;
        } else if (strncmp(f, "multiplier", 10) == 0) {
            const char *num = f + 10;
            long m;

            while (*num == ' ') {
                num++;
            }
            m = strtol(num, NULL, 10);
            if (m < 1 || m > 255) {
                return -1;
            }
            j->multiplier = (uint8_t)m;
        } else {
            return -1;          /* from_end, string, oct, dce, ... */
        }
    }
    /* Position in the option order: which content this jump follows */
    j->after = rule->content_count;
    rule->byte_jump_count++;
    return 1;
}

/**
 * Parse `threshold: type <limit|threshold|both>, track <by_src|by_dst|
 * by_both|by_rule>, count N[, seconds S]` (and the `detection_filter` alias,
 * which uses the same words with `track` defaulting to by_src).
 *
 * The counting itself is the engine's job: it sees alerts across flows,
 * while the matcher only sees one message.
 */
static int parse_threshold(struct ids_rule *rule, const char *val, size_t len,
                           bool is_filter)
{
    char buf[160];
    char *save = NULL;
    char *tok;

    while (len > 0 && (val[0] == ' ' || val[0] == '\t')) {
        val++;
        len--;
    }
    while (len > 0 && (val[len - 1] == ' ' || val[len - 1] == '\t' ||
                       val[len - 1] == '"')) {
        len--;
    }
    if (len == 0 || len >= sizeof(buf)) {
        return -1;
    }
    memcpy(buf, val, len);
    buf[len] = '\0';

    memset(&rule->threshold, 0, sizeof(rule->threshold));
    rule->threshold.type = IDS_THR_LIMIT;
    rule->threshold.track = is_filter ? IDS_THR_BY_SRC : IDS_THR_BY_SRC;
    rule->threshold.seconds = 60;

    /* Fields come as "type limit" / "count 10" - the key and value alternate
     * with a space, but some rules write "count 10,seconds 60". */
    for (tok = strtok_r(buf, ",", &save); tok != NULL;
         tok = strtok_r(NULL, ",", &save)) {
        char key[32];
        char value[32];
        int n = 0;

        while (*tok == ' ') {
            tok++;
        }
        if (sscanf(tok, "%31s %31s", key, value) != 2) {
            return -1;
        }
        if (strcmp(key, "type") == 0) {
            if (strcmp(value, "limit") == 0) {
                rule->threshold.type = IDS_THR_LIMIT;
            } else if (strcmp(value, "threshold") == 0) {
                rule->threshold.type = IDS_THR_THRESHOLD;
            } else if (strcmp(value, "both") == 0) {
                rule->threshold.type = IDS_THR_BOTH;
            } else {
                return -1;
            }
        } else if (strcmp(key, "track") == 0) {
            if (strcmp(value, "by_src") == 0) {
                rule->threshold.track = IDS_THR_BY_SRC;
            } else if (strcmp(value, "by_dst") == 0) {
                rule->threshold.track = IDS_THR_BY_DST;
            } else if (strcmp(value, "by_both") == 0) {
                rule->threshold.track = IDS_THR_BY_BOTH;
            } else if (strcmp(value, "by_rule") == 0) {
                rule->threshold.track = IDS_THR_BY_RULE;
            } else {
                return -1;
            }
        } else if (strcmp(key, "count") == 0) {
            uint32_t v;

            if (!parse_u32(value, &v) || v == 0) {
                return -1;
            }
            rule->threshold.count = v;
        } else if (strcmp(key, "seconds") == 0) {
            uint32_t v;

            if (!parse_u32(value, &v) || v == 0) {
                return -1;
            }
            rule->threshold.seconds = v;
        } else {
            return -1;          /* unknown key: do not guess */
        }
        n++;
    }
    if (rule->threshold.count == 0) {
        return -1;
    }
    rule->has_threshold = true;
    return 1;
}

static bool parse_bsize(const char *val, struct ids_rule *rule)
{
    const char *op = strstr(val, "<>");

    rule->has_bsize = true;
    if (op != NULL) {
        rule->bsize_min = (uint32_t)strtoul(val, NULL, 10);
        rule->bsize_max = (uint32_t)strtoul(op + 2, NULL, 10);
        return rule->bsize_min <= rule->bsize_max;
    }
    if (val[0] == '>') {
        rule->bsize_min = (uint32_t)strtoul(val + 1, NULL, 10) + 1;
        rule->bsize_max = 0xFFFFFFFFu;
        return true;
    }
    if (val[0] == '<') {
        unsigned long m = strtoul(val + 1, NULL, 10);

        if (m == 0) {
            return false;
        }
        rule->bsize_min = 0;
        rule->bsize_max = (uint32_t)(m - 1);
        return true;
    }
    rule->bsize_min = rule->bsize_max = (uint32_t)strtoul(val, NULL, 10);
    return true;
}

static bool parse_urilen(const char *val, struct ids_rule *rule)
{
    const char *op = strstr(val, "<>");

    rule->has_urilen = true;
    if (op != NULL) {
        rule->urilen_min = (uint32_t)strtoul(val, NULL, 10);
        rule->urilen_max = (uint32_t)strtoul(op + 2, NULL, 10);
        return rule->urilen_min <= rule->urilen_max;
    }
    if (val[0] == '>') {
        rule->urilen_min = (uint32_t)strtoul(val + 1, NULL, 10) + 1;
        rule->urilen_max = 0xFFFFFFFFu;
        return true;
    }
    if (val[0] == '<') {
        unsigned long m = strtoul(val + 1, NULL, 10);

        if (m == 0) {
            return false;
        }
        rule->urilen_min = 0;
        rule->urilen_max = (uint32_t)(m - 1);
        return true;
    }
    rule->urilen_min = rule->urilen_max = (uint32_t)strtoul(val, NULL, 10);
    return true;
}

static bool parse_flow(const char *val, struct ids_rule *rule)
{
    char buf[128];
    char *tok;
    char *save = NULL;

    if (token_copy(val, buf, sizeof(buf)) == 0) {
        return false;
    }
    rule->has_flow = true;
    for (tok = strtok_r(buf, ",", &save); tok != NULL;
         tok = strtok_r(NULL, ",", &save)) {
        if (strcmp(tok, "to_server") == 0 || strcmp(tok, "from_client") == 0) {
            rule->flow_to_server = true;
        } else if (strcmp(tok, "from_server") == 0 ||
                   strcmp(tok, "to_client") == 0) {
            rule->flow_from_server = true;
        } else if (strncmp(tok, "established", 11) == 0) {
            /* Accepted but not enforced: the engine sees packets, not TCP
             * state machines (documented in docs/IDS_RULES.md). */
        } else if (strncmp(tok, "not_established", 15) == 0) {
            /* ditto */
        } else if (strcmp(tok, "stateless") == 0) {
            /* ditto */
        } else {
            return false;
        }
    }
    return true;
}

/**
 * Apply one "key:value" option.
 * @return 1 = applied, 0 = ignored (counted), -1 = rule must be skipped
 */
static int apply_option(struct ids_rule *rule, const char *key,
                        const char *val, size_t val_len)
{
    char decoded[IDS_RULE_LINE_MAX];
    struct ids_content *c;

    if (strcmp(key, "msg") == 0) {
        size_t n = 0;
        size_t i;

        /* Strip surrounding quotes, keep it printable */
        for (i = 0; i < val_len && n + 1 < sizeof(rule->msg); i++) {
            char ch = val[i];

            if (ch == '"' || ch == '\'') {
                continue;
            }
            rule->msg[n++] = (ch >= 0x20 && ch <= 0x7E) ? ch : ' ';
        }
        rule->msg[n] = '\0';
        return 1;
    }
    if (strcmp(key, "sid") == 0) {
        return parse_u32(val, &rule->sid) ? 1 : -1;
    }
    if (strcmp(key, "rev") == 0) {
        return parse_u32(val, &rule->rev) ? 1 : -1;
    }
    if (strcmp(key, "priority") == 0) {
        uint32_t v;

        if (!parse_u32(val, &v) || v < 1 || v > 255) {
            return -1;
        }
        rule->severity = (uint8_t)v;
        return 1;
    }
    if (strcmp(key, "classtype") == 0) {
        char name[64];

        if (token_copy(val, name, sizeof(name)) == 0) {
            return -1;
        }
        if (rule->severity == IDS_SEV_INFO) {
            rule->severity = classtype_severity(name);
        }
        return 1;
    }
    if (strcmp(key, "content") == 0) {
        int decoded_len;
        uint16_t len = (uint16_t)val_len;
        bool negated = false;

        if (rule->content_count >= IDS_MAX_CONTENTS) {
            return -1;
        }
        if (rule->content_count == rule->content_cap) {
            uint32_t cap = rule->content_cap ? rule->content_cap * 2u : 2u;
            struct ids_content *grown;

            if (cap > IDS_MAX_CONTENTS) {
                cap = IDS_MAX_CONTENTS;
            }
            grown = realloc(rule->content, cap * sizeof(*grown));
            if (grown == NULL) {
                return -1;
            }
            memset(grown + rule->content_cap, 0,
                   (cap - rule->content_cap) * sizeof(*grown));
            rule->content = grown;
            rule->content_cap = (uint8_t)cap;
        }
        while (len > 0 && (val[0] == ' ' || val[0] == '\t')) {
            val++;
            len--;
        }
        if (len > 0 && val[0] == '!') {
            negated = true;
            val++;
            len--;
        }
        while (len > 0 && (val[0] == ' ' || val[0] == '\t')) {
            val++;
            len--;
        }
        /* Quotes delimit the pattern: whitespace *inside* them belongs to
         * it (content:"USER " must keep the trailing space), so trim
         * trailing whitespace only in the unquoted form. */
        if (len >= 2 && val[0] == '"' && val[len - 1] == '"') {
            val++;
            len -= 2;
        } else {
            while (len > 0 && (val[len - 1] == ' ' || val[len - 1] == '\t')) {
                len--;
            }
        }
        if (len == 0) {
            return -1;
        }
        decoded_len = content_decode(val, len, (uint8_t *)decoded,
                                     sizeof(decoded));
        if (decoded_len <= 0) {
            return -1;
        }
        c = &rule->content[rule->content_count];
        memset(c, 0, sizeof(*c));
        c->bytes = malloc((size_t)decoded_len);
        if (c->bytes == NULL) {
            return -1;
        }
        memcpy(c->bytes, decoded, (size_t)decoded_len);
        c->len = (uint16_t)decoded_len;
        c->negated = negated;
        c->offset = -1;
        c->depth = -1;
        c->distance = -1;
        c->within = -1;
        c->buffer = rule->sticky;
        c->dotprefix = rule->pending_dotprefix;
        rule->pending_dotprefix = false;
        /* The anchor is the *first* positive content, so the chain runs in
         * option order from there - which is what byte_jump needs (a jump
         * moves the cursor for the contents written after it). */
        if (!negated && rule->anchor == 0xFF) {
            rule->anchor = rule->content_count;
        }
        rule->content_count++;
        return 1;
    }
    if (strcmp(key, "dotprefix") == 0) {
        /* Suricata prepends '.' to the buffer; requiring "preceded by a dot
         * (or starting with one)" is the same thing for our buffers, which
         * carry no artificial leading dot. ET writes it both before and
         * after the content, so both positions are accepted. */
        c = last_content(rule);
        if (c != NULL) {
            c->dotprefix = true;
        } else {
            rule->pending_dotprefix = true;
        }
        return 1;
    }
    if (strcmp(key, "nocase") == 0 || strcmp(key, "startswith") == 0 ||
        strcmp(key, "endswith") == 0) {
        c = last_content(rule);

        if (c == NULL) {
            return -1;                  /* modifier before any content */
        }
        if (key[0] == 'n') {
            c->nocase = true;
        } else if (key[0] == 's') {
            c->startswith = true;
        } else {
            c->endswith = true;
        }
        return 1;
    }
    if (strcmp(key, "offset") == 0 || strcmp(key, "depth") == 0 ||
        strcmp(key, "distance") == 0 || strcmp(key, "within") == 0) {
        uint32_t v;

        c = last_content(rule);
        if (c == NULL) {
            return -1;
        }
        if (!parse_u32(val, &v)) {
            return -1;
        }
        if (key[0] == 'o') {
            c->offset = (int32_t)v;
        } else if (key[0] == 'd' && key[1] == 'e') {
            c->depth = (int32_t)v;
        } else if (key[0] == 'd') {
            c->distance = (int32_t)v;
        } else {
            c->within = (int32_t)v;
        }
        return 1;
    }
    /* Sticky buffers, in both spellings: Snort's legacy underscore form and
     * Suricata 6's dotted form (ET Open, the ruleset we measure against,
     * uses the dotted one for ~17k rules). */
    if (strcmp(key, "http_uri") == 0 || strcmp(key, "http_raw_uri") == 0 ||
        strcmp(key, "http.uri") == 0 || strcmp(key, "http.uri.raw") == 0) {
        rule->sticky = IDS_BUF_HTTP_URI;
        return 1;
    }
    if (strcmp(key, "http_host") == 0 || strcmp(key, "http.host") == 0 ||
        strcmp(key, "http.host.raw") == 0) {
        rule->sticky = IDS_BUF_HTTP_HOST;
        return 1;
    }
    if (strcmp(key, "http_user_agent") == 0 ||
        strcmp(key, "http.user_agent") == 0) {
        rule->sticky = IDS_BUF_HTTP_UA;
        return 1;
    }
    if (strcmp(key, "http_method") == 0 || strcmp(key, "http.method") == 0) {
        rule->sticky = IDS_BUF_HTTP_METHOD;
        return 1;
    }
    if (strcmp(key, "http_header") == 0 ||
        strcmp(key, "http_raw_header") == 0 ||
        strcmp(key, "http.header") == 0 ||
        strcmp(key, "http.header.raw") == 0) {
        rule->sticky = IDS_BUF_HTTP_HEADER;
        return 1;
    }
    if (strcmp(key, "http_stat_code") == 0 ||
        strcmp(key, "http.stat_code") == 0) {
        rule->sticky = IDS_BUF_HTTP_STAT_CODE;
        return 1;
    }
    if (strcmp(key, "http_cookie") == 0 || strcmp(key, "http.cookie") == 0) {
        rule->sticky = IDS_BUF_HTTP_COOKIE;
        return 1;
    }
    if (strcmp(key, "pcre") == 0) {
        return parse_pcre(rule, val, val_len);
    }
    if (strcmp(key, "tls_sni") == 0 || strcmp(key, "tls.sni") == 0) {
        rule->sticky = IDS_BUF_TLS_SNI;
        return 1;
    }
    if (strcmp(key, "tls_cert_subject") == 0 ||
        strcmp(key, "tls.cert_subject") == 0) {
        rule->sticky = IDS_BUF_TLS_CERT_SUBJECT;
        return 1;
    }
    if (strcmp(key, "tls_certs") == 0 || strcmp(key, "tls.certs") == 0) {
        rule->sticky = IDS_BUF_TLS_CERTS;
        return 1;
    }
    if (strcmp(key, "tls_cert_issuer") == 0 ||
        strcmp(key, "tls.cert_issuer") == 0) {
        rule->sticky = IDS_BUF_TLS_CERT_ISSUER;
        return 1;
    }
    if (strcmp(key, "dns_query") == 0 || strcmp(key, "dns.query") == 0) {
        rule->sticky = IDS_BUF_DNS_QUERY;
        return 1;
    }
    if (strcmp(key, "http_content_type") == 0 ||
        strcmp(key, "http.content_type") == 0) {
        rule->sticky = IDS_BUF_HTTP_CONTENT_TYPE;
        return 1;
    }
    if (strcmp(key, "http.start") == 0 || strcmp(key, "http_start") == 0) {
        /* Suricata's http.start is the request/response line we already keep */
        rule->sticky = IDS_BUF_HTTP_REQUEST_LINE;
        return 1;
    }
    if (strcmp(key, "http_request_line") == 0 ||
        strcmp(key, "http.request_line") == 0) {
        rule->sticky = IDS_BUF_HTTP_REQUEST_LINE;
        return 1;
    }
    if (strcmp(key, "http_header_names") == 0 ||
        strcmp(key, "http.header_names") == 0) {
        rule->sticky = IDS_BUF_HTTP_HEADER_NAMES;
        return 1;
    }
    if (strcmp(key, "threshold") == 0) {
        return parse_threshold(rule, val, val_len, false);
    }
    if (strcmp(key, "detection_filter") == 0) {
        return parse_threshold(rule, val, val_len, true);
    }
    if (strcmp(key, "byte_jump") == 0) {
        return parse_byte_jump(rule, val, val_len);
    }
    if (strcmp(key, "stream_size") == 0) {
        return parse_stream_size(rule, val, val_len);
    }
    if (strcmp(key, "isdataat") == 0) {
        return parse_isdataat(rule, val, val_len);
    }
    if (strcmp(key, "byte_test") == 0) {
        return parse_byte_test(rule, val, val_len);
    }
    if (strcmp(key, "http_accept") == 0 || strcmp(key, "http.accept") == 0) {
        rule->sticky = IDS_BUF_HTTP_ACCEPT;
        return 1;
    }
    if (strcmp(key, "http_accept_enc") == 0 ||
        strcmp(key, "http.accept_enc") == 0 ||
        strcmp(key, "http_accept_encoding") == 0) {
        rule->sticky = IDS_BUF_HTTP_ACCEPT_ENC;
        return 1;
    }
    if (strcmp(key, "http_accept_lang") == 0 ||
        strcmp(key, "http.accept_lang") == 0) {
        rule->sticky = IDS_BUF_HTTP_ACCEPT_LANG;
        return 1;
    }
    if (strcmp(key, "http_referer") == 0 || strcmp(key, "http.referer") == 0) {
        rule->sticky = IDS_BUF_HTTP_REFERER;
        return 1;
    }
    if (strcmp(key, "http_connection") == 0 ||
        strcmp(key, "http.connection") == 0) {
        rule->sticky = IDS_BUF_HTTP_CONNECTION;
        return 1;
    }
    if (strcmp(key, "http_content_len") == 0 ||
        strcmp(key, "http.content_len") == 0) {
        rule->sticky = IDS_BUF_HTTP_CONTENT_LEN;
        return 1;
    }
    if (strcmp(key, "http_request_body") == 0 ||
        strcmp(key, "http.request_body") == 0 ||
        strcmp(key, "http_client_body") == 0 ||
        strcmp(key, "http.client_body") == 0) {
        rule->sticky = IDS_BUF_HTTP_REQUEST_BODY;
        return 1;
    }
    if (strcmp(key, "http_response_body") == 0 ||
        strcmp(key, "http.response_body") == 0 ||
        strcmp(key, "http_server_body") == 0 ||
        strcmp(key, "http.server_body") == 0) {
        rule->sticky = IDS_BUF_HTTP_RESPONSE_BODY;
        return 1;
    }
    if (strcmp(key, "file_data") == 0 || strcmp(key, "file.data") == 0) {
        rule->sticky = IDS_BUF_FILE_DATA;
        return 1;
    }
    if (strcmp(key, "bsize") == 0) {
        /* Same operator set as dsize, applied to the anchor buffer */
        return parse_bsize(val, rule) ? 1 : -1;
    }
    if (strcmp(key, "urilen") == 0) {
        /* Same operator set as dsize, applied to the URI buffer */
        return parse_urilen(val, rule) ? 1 : -1;
    }
    if (strcmp(key, "dsize") == 0) {
        return parse_dsize(val, rule) ? 1 : -1;
    }
    if (strcmp(key, "flow") == 0) {
        return parse_flow(val, rule) ? 1 : -1;
    }
    if (option_unsupported(key)) {
        return -1;
    }
    if (option_ignorable(key)) {
        return 0;
    }
    /* Unknown option: skipping the rule is safer than matching a rule that
     * says something we did not understand. */
    return -1;
}

/** Record why a rule was skipped (bounded table + "other") */
static void reject_reason(struct ids_load_stats *stats, const char *reason)
{
    uint32_t i;

    if (stats == NULL) {
        return;
    }
    for (i = 0; i < stats->rejected_count; i++) {
        if (strncmp(stats->rejected[i].name, reason,
                    IDS_REJECT_NAME_LEN - 1) == 0) {
            stats->rejected[i].count++;
            return;
        }
    }
    if (stats->rejected_count < IDS_REJECT_MAX) {
        struct ids_reject_reason *slot = &stats->rejected[stats->rejected_count];

        snprintf(slot->name, sizeof(slot->name), "%s", reason);
        slot->count = 1;
        stats->rejected_count++;
        return;
    }
    /* Table full: keep counting under "other" (or create it) */
    for (i = 0; i < stats->rejected_count; i++) {
        if (strcmp(stats->rejected[i].name, "other") == 0) {
            stats->rejected[i].count++;
            return;
        }
    }
    snprintf(stats->rejected[IDS_REJECT_MAX - 1].name,
             sizeof(stats->rejected[0].name), "%s", "other");
    stats->rejected[IDS_REJECT_MAX - 1].count = 1;
}

void ids_load_stats_sort(struct ids_load_stats *stats)
{
    uint32_t i;
    uint32_t j;

    if (stats == NULL) {
        return;
    }
    /* Bounded table: insertion sort is enough and keeps it dependency-free */
    for (i = 1; i < stats->rejected_count; i++) {
        struct ids_reject_reason key = stats->rejected[i];

        j = i;
        while (j > 0 && stats->rejected[j - 1].count < key.count) {
            stats->rejected[j] = stats->rejected[j - 1];
            j--;
        }
        stats->rejected[j] = key;
    }
}

/** Split the option block on ';' outside quotes and apply every option */
static bool parse_options(const char *opts, struct ids_rule *rule,
                          struct ids_load_stats *stats)
{
    const char *p = opts;
    char key[64];
    char val[IDS_RULE_LINE_MAX];

    /* Skip the opening '(' and the trailing ')' */
    p = skip_ws(p);
    if (*p != '(') {
        return false;
    }
    p++;

    while (*p != '\0') {
        const char *start;
        const char *end;
        const char *colon;
        size_t klen;
        size_t vlen = 0;
        bool in_quote = false;
        int rc;

        p = skip_ws(p);
        if (*p == ')' || *p == '\0') {
            return true;
        }

        /* An option runs to the next unquoted ';' (or the closing ')') */
        start = p;
        end = p;
        while (*end != '\0') {
            if (*end == '"') {
                in_quote = !in_quote;
            } else if ((*end == ';' || *end == ')') && !in_quote) {
                break;
            }
            end++;
        }
        if (end == start) {
            return false;
        }

        /* "key:value" or a bare flag ("nocase", "fast_pattern", ...).
         * Snort/Suricata modifiers have no value, so treating a missing
         * colon as an error would reject most real rules. */
        colon = memchr(start, ':', (size_t)(end - start));
        if (colon != NULL) {
            klen = (size_t)(colon - start);
            vlen = (size_t)(end - colon - 1);
            if (vlen >= sizeof(val)) {
                return false;
            }
            memcpy(val, colon + 1, vlen);
            val[vlen] = '\0';
            p = colon + 1;
        } else {
            klen = (size_t)(end - start);
            val[0] = '\0';
        }
        while (klen > 0 && (start[klen - 1] == ' ' || start[klen - 1] == '\t')) {
            klen--;
        }
        if (klen == 0 || klen >= sizeof(key)) {
            return false;
        }
        memcpy(key, start, klen);
        key[klen] = '\0';

        /* Values may be written with a space after the colon
         * ("flow: established" appears in most of ET Open) */
        while (vlen > 0 && (val[0] == ' ' || val[0] == '\t')) {
            memmove(val, val + 1, vlen);
            vlen--;
        }
        while (vlen > 0 && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t')) {
            val[--vlen] = '\0';
        }

        rc = apply_option(rule, key, val, vlen);
        if (rc < 0) {
            reject_reason(stats, key);
            return false;
        }
        if (rc == 0 && stats != NULL) {
            stats->options_ignored++;
        }
        p = (*end == ';') ? end + 1 : end;
    }
    return true;
}

/* ============================================================================
 * Rule Set: loading
 * ============================================================================ */

struct ids_ruleset *ids_ruleset_create(void)
{
    return calloc(1, sizeof(struct ids_ruleset));
}

static void rule_free(struct ids_rule *rule)
{
    uint8_t i;

    for (i = 0; i < rule->content_count; i++) {
        free(rule->content[i].bytes);
    }
    free(rule->content);
    rule->content = NULL;
    free(rule->src);
    free(rule->dst);
    free(rule->sport);
    free(rule->dport);
    rule->src = NULL;
    rule->dst = NULL;
    rule->sport = NULL;
    rule->dport = NULL;
    ids_pcre_free(rule->pcre);
    rule->pcre = NULL;
    memset(rule, 0, sizeof(*rule));
}

void ids_ruleset_free(struct ids_ruleset *rs)
{
    uint32_t i;

    if (rs == NULL) {
        return;
    }
    for (i = 0; i < rs->rule_count; i++) {
        rule_free(&rs->rules[i]);
    }
    free(rs->rules);
    free(rs->anchor_pool);
    {
        unsigned b;
        unsigned c;

        for (b = 0; b < IDS_BUF_COUNT; b++) {
            for (c = 0; c < 2; c++) {
                free(rs->rule_of[b][c]);
                dpi_ac_free(rs->ac[b][c]);
            }
        }
    }
    free(rs);
}

/**
 * Parse one rule line into @p rule.
 *
 * @return true when the rule is usable (caller owns its contents and must
 *         rule_free() it), false when it was skipped - the reason has then
 *         been recorded in @p stats.
 */
static bool parse_rule(struct ids_rule *rule, const char *line,
                       const struct ids_vars *rs_vars,
                       struct ids_load_stats *stats)
{
    const char *rest;
    const char *reject = "syntax";
    bool ok;

    while (*line == ' ' || *line == '\t') {
        line++;
    }
    if (*line == '\0' || *line == '\n' || *line == '#') {
        if (stats != NULL) {
            stats->comments++;
        }
        return false;
    }

    memset(rule, 0, sizeof(*rule));
    rule->anchor = 0xFF;
    rule->severity = IDS_SEV_INFO;

    ok = parse_header(line, rule, &rest, &reject, rs_vars);
    if (!ok) {
        reject_reason(stats, reject != NULL ? reject : "syntax");
    } else {
        /* parse_options() records the offending option itself */
        ok = parse_options(rest, rule, stats);
    }
    if (ok && rule->sid == 0) {
        reject_reason(stats, "sid");
        ok = false;
    }
    if (!ok) {
        rule_free(rule);
        if (stats != NULL) {
            stats->rules_skipped++;
        }
        return false;
    }
    if (stats != NULL) {
        stats->rules_loaded++;
    }
    return true;
}

void ids_ruleset_set_vars(struct ids_ruleset *rs, const struct ids_vars *vars)
{
    if (rs != NULL && !rs->built) {
        rs->vars = vars;
    }
}

int ids_ruleset_add(struct ids_ruleset *rs, const char *line,
                    struct ids_load_stats *stats)
{
    struct ids_rule rule;

    if (rs == NULL || line == NULL) {
        return -DPI_EINVAL;
    }
    if (rs->built) {
        return -DPI_EINVAL;             /* no adding after the build */
    }
    if (rs->rule_count >= IDS_MAX_RULES) {
        if (stats != NULL) {
            stats->capped = true;
        }
        return -DPI_ENOMEM;
    }
    if (!parse_rule(&rule, line, rs->vars, stats)) {
        return DPI_SUCCESS;
    }

    if (rs->rule_count == rs->rule_cap) {
        uint32_t cap = rs->rule_cap ? rs->rule_cap * 2 : 64;
        struct ids_rule *grown;

        if (cap > IDS_MAX_RULES) {
            cap = IDS_MAX_RULES;
        }
        grown = realloc(rs->rules, (size_t)cap * sizeof(*grown));
        if (grown == NULL) {
            rule_free(&rule);
            return -DPI_ENOMEM;
        }
        rs->rules = grown;
        rs->rule_cap = cap;
    }
    rs->rules[rs->rule_count++] = rule;
    return DPI_SUCCESS;
}

int ids_ruleset_build(struct ids_ruleset *rs)
{
    const uint8_t **pat[IDS_BUF_COUNT][2];
    size_t *plen[IDS_BUF_COUNT][2];
    uint32_t count[IDS_BUF_COUNT][2];
    uint32_t i;
    unsigned b;
    unsigned c;
    int ret = DPI_SUCCESS;

    if (rs == NULL || rs->built) {
        return -DPI_EINVAL;
    }
    if (rs->rule_count == 0) {
        rs->built = true;
        return DPI_SUCCESS;
    }

    memset(pat, 0, sizeof(pat));
    memset(count, 0, sizeof(count));

    for (b = 0; b < IDS_BUF_COUNT; b++) {
        for (c = 0; c < 2; c++) {
            pat[b][c] = calloc(rs->rule_count, sizeof(*pat[b][c]));
            plen[b][c] = calloc(rs->rule_count, sizeof(*plen[b][c]));
            rs->rule_of[b][c] = calloc(rs->rule_count,
                                       sizeof(*rs->rule_of[b][c]));
            if (pat[b][c] == NULL || plen[b][c] == NULL ||
                rs->rule_of[b][c] == NULL) {
                ret = -DPI_ENOMEM;
                goto out;
            }
        }
    }

    /* Group the anchors by (buffer, case mode). Rules without a positive
     * content are evaluated without a prefilter. */
    for (i = 0; i < rs->rule_count; i++) {
        struct ids_rule *rule = &rs->rules[i];
        const struct ids_content *ac;
        char *copy;
        unsigned mode;

        if (rule->anchor >= rule->content_count) {
            continue;
        }
        ac = &rule->content[rule->anchor];
        if (ac->buffer >= IDS_BUF_COUNT) {
            continue;
        }
        mode = ac->nocase ? 1u : 0u;
        copy = malloc((size_t)ac->len + 1);
        if (copy == NULL) {
            ret = DPI_ENOMEM;
            goto out;
        }
        memcpy(copy, ac->bytes, ac->len);
        copy[ac->len] = '\0';   /* not a string terminator: a guard byte */
        {
            uint32_t slot = count[ac->buffer][mode];

            pat[ac->buffer][mode][slot] = (const uint8_t *)copy;
            plen[ac->buffer][mode][slot] = ac->len;
            rs->rule_of[ac->buffer][mode][slot] = i;
            count[ac->buffer][mode]++;
        }
    }

    for (b = 0; b < IDS_BUF_COUNT; b++) {
        for (c = 0; c < 2; c++) {
            rs->ac_count[b][c] = count[b][c];
            if (count[b][c] == 0) {
                continue;
            }
            rs->ac[b][c] = dpi_ac_build_bin(pat[b][c], plen[b][c],
                                             count[b][c], c == 1);
            if (rs->ac[b][c] == NULL) {
                ret = DPI_ENOMEM;
                goto out;
            }
        }
    }
    rs->built = true;

out:
    for (b = 0; b < IDS_BUF_COUNT; b++) {
        for (c = 0; c < 2; c++) {
            if (pat[b][c] != NULL) {
                for (i = 0; i < count[b][c]; i++) {
                    free((void *)pat[b][c][i]);
                }
            }
            free(pat[b][c]);
            free(plen[b][c]);
        }
    }
    if (ret != DPI_SUCCESS) {
        for (b = 0; b < IDS_BUF_COUNT; b++) {
            for (c = 0; c < 2; c++) {
                free(rs->rule_of[b][c]);
                rs->rule_of[b][c] = NULL;
            }
        }
    }
    return ret;
}

static int check_file(const char *path, const struct ids_vars *vars,
                      struct ids_load_stats *stats)
{
    FILE *fp;
    char line[IDS_RULE_LINE_MAX];
    char joined[IDS_RULE_LINE_MAX * 2];

    if (path == NULL || path[0] == '\0') {
        return -DPI_EINVAL;
    }
    fp = fopen(path, "r");
    if (fp == NULL) {
        return -DPI_ENOENT;
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        struct ids_rule rule;
        size_t len = strlen(line);

        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        if (len > 0 && line[len - 1] == '\\') {
            size_t extra;

            line[len - 1] = ' ';
            memcpy(joined, line, len);
            if (fgets(joined + len, (int)(sizeof(joined) - len), fp) == NULL) {
                break;
            }
            extra = strlen(joined + len);
            while (extra > 0 && (joined[len + extra - 1] == '\n' ||
                                 joined[len + extra - 1] == '\r')) {
                joined[len + --extra] = '\0';
            }
            if (parse_rule(&rule, joined, vars, stats)) {
                rule_free(&rule);
            }
            continue;
        }
        if (parse_rule(&rule, line, vars, stats)) {
            rule_free(&rule);
        }
    }
    fclose(fp);
    return DPI_SUCCESS;
}

int ids_ruleset_check(const char *path, struct ids_load_stats *stats)
{
    return check_file(path, NULL, stats);
}

int ids_ruleset_check_vars(const char *path, const struct ids_vars *vars,
                           struct ids_load_stats *stats)
{
    return check_file(path, vars, stats);
}

static struct ids_ruleset *load_file(const char *path,
                                     const struct ids_vars *vars,
                                     struct ids_load_stats *stats)
{
    struct ids_ruleset *rs;
    FILE *fp;
    char line[IDS_RULE_LINE_MAX];
    char joined[IDS_RULE_LINE_MAX * 2];

    if (path == NULL || path[0] == '\0') {
        return NULL;
    }
    fp = fopen(path, "r");
    if (fp == NULL) {
        return NULL;
    }
    rs = ids_ruleset_create();
    if (rs == NULL) {
        fclose(fp);
        return NULL;
    }
    rs->vars = vars;

    while (fgets(line, sizeof(line), fp) != NULL) {
        size_t len = strlen(line);

        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        /* Suricata allows a rule to be split with a trailing backslash */
        if (len > 0 && line[len - 1] == '\\') {
            line[len - 1] = ' ';
            if (fgets(joined + len, (int)(sizeof(joined) - len), fp) == NULL) {
                break;
            }
            {
                size_t extra = strlen(joined + len);

                while (extra > 0 &&
                       (joined[len + extra - 1] == '\n' ||
                        joined[len + extra - 1] == '\r')) {
                    joined[--(extra) + len] = '\0';
                }
            }
            memmove(joined, line, len);
            (void)ids_ruleset_add(rs, joined, stats);
            continue;
        }
        (void)ids_ruleset_add(rs, line, stats);
    }
    fclose(fp);

    if (rs->rule_count == 0) {
        ids_ruleset_free(rs);
        return NULL;
    }
    if (ids_ruleset_build(rs) != DPI_SUCCESS) {
        ids_ruleset_free(rs);
        return NULL;
    }
    return rs;
}

struct ids_ruleset *ids_ruleset_load(const char *path,
                                     struct ids_load_stats *stats)
{
    return load_file(path, NULL, stats);
}

struct ids_ruleset *ids_ruleset_load_vars(const char *path,
                                          const struct ids_vars *vars,
                                          struct ids_load_stats *stats)
{
    return load_file(path, vars, stats);
}

uint32_t ids_ruleset_used_buffers(const struct ids_ruleset *rs)
{
    uint32_t mask = 0;
    uint32_t i;
    uint32_t j;

    if (rs == NULL) {
        return 0;
    }
    for (i = 0; i < rs->rule_count; i++) {
        const struct ids_rule *rule = &rs->rules[i];

        for (j = 0; j < rule->content_count; j++) {
            uint8_t b = rule->content[j].buffer;

            if (b < IDS_BUF_COUNT) {
                mask |= 1u << b;
            }
        }
        if (rule->pcre != NULL && rule->pcre_buffer < IDS_BUF_COUNT) {
            mask |= 1u << rule->pcre_buffer;
        }
        /* urilen reads the URI without any content being anchored on it,
         * so the buffer is needed even when no content names it. */
        if (rule->has_urilen) {
            mask |= 1u << IDS_BUF_HTTP_URI;
        }
    }
    return mask;
}

uint32_t ids_ruleset_count(const struct ids_ruleset *rs)
{
    return (rs == NULL) ? 0 : rs->rule_count;
}

uint32_t ids_ruleset_max_anchor_len(const struct ids_ruleset *rs)
{
    uint32_t longest = 0;
    uint32_t i;

    if (rs == NULL) {
        return 0;
    }
    for (i = 0; i < rs->rule_count; i++) {
        const struct ids_rule *rule = &rs->rules[i];
        uint32_t len;

        if (rule->anchor >= rule->content_count) {
            continue;
        }
        len = rule->content[rule->anchor].len;
        if (len > longest) {
            longest = len;
        }
    }
    return longest;
}

/* ============================================================================
 * Matching
 * ============================================================================ */

/** Address list match with per-entry negation (see port_in_list) */
