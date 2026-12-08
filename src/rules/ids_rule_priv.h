/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ids_rule_priv.h - private definitions shared by the ids_rule split
 *
 * ids_rule.h keeps struct ids_rule / struct ids_ruleset opaque so rule
 * consumers cannot reach into them; the parse+loader side (ids_rule.c)
 * and the matcher (ids_rule_match.c) share the real definitions here
 * (smell report W1 split, 2026-12-08).
 */

#ifndef IDS_RULE_PRIV_H
#define IDS_RULE_PRIV_H

#include "ids_rule.h"

#include "common/dpi_ac.h"

enum ids_dir {
    IDS_DIR_ANY = 0,        /**< -> or <> both allow either orientation */
    IDS_DIR_TO_SERVER,
    IDS_DIR_FROM_SERVER,
    IDS_DIR_BIDIR,          /**< <> */
};

struct ids_rule {
    uint32_t sid;
    uint32_t rev;
    char msg[IDS_MSG_LEN];
    uint8_t severity;
    uint8_t action;                 /**< enum ids_action */
    uint8_t app_proto;              /**< IDS_RULE_APP_* */
    uint8_t ip_proto;               /**< 6/17/1, 0 = any */
    uint8_t dir;
    bool has_flow;
    bool flow_to_server;
    bool flow_from_server;
    /* addresses */
    bool src_any;
    bool src_negated;
    /* Addresses and ports are allocated per rule: ET's median rule names
     * one or two, and a fixed worst-case array (96 port ranges, 24 prefixes
     * per side) cost ~1.5 KiB in every one of 50k rules. */
    struct ids_addr *src;
    uint8_t src_count;
    bool dst_any;
    bool dst_negated;
    struct ids_addr *dst;
    uint8_t dst_count;
    /* ports */
    bool sport_any;
    bool sport_negated;
    struct ids_port_range *sport;
    uint8_t sport_count;
    bool dport_any;
    bool dport_negated;
    struct ids_port_range *dport;
    uint8_t dport_count;
    /* dsize */
    bool has_dsize;
    uint32_t dsize_min;
    uint32_t dsize_max;
    /* bsize: length of the buffer the rule's content is anchored on */
    bool has_bsize;
    uint32_t bsize_min;
    uint32_t bsize_max;
    /* urilen: length of the request URI buffer */
    bool has_urilen;
    uint32_t urilen_min;
    uint32_t urilen_max;
    /* threshold/detection_filter: alert-rate policy */
    bool has_threshold;
    struct ids_threshold threshold;
    /* stream_size: bytes seen in one direction of the stream so far */
    bool has_stream_size;
    uint8_t stream_size_dir;        /**< 0 = client, 1 = server, 2 = both */
    uint8_t stream_size_op;
    uint32_t stream_size_value;
    /* byte_jump: move the cursor (ordered with the contents) */
    uint8_t byte_jump_count;
    struct ids_byte_jump byte_jump[IDS_MAX_BYTE_JUMP];
    /* isdataat: how many bytes must remain (relative to the last content) */
    bool has_isdataat;
    bool isdataat_negated;
    bool isdataat_relative;
    uint32_t isdataat_at;
    /* byte_test: read bytes at an offset and compare */
    uint8_t byte_test_count;
    struct ids_byte_test byte_test[IDS_MAX_BYTE_TEST];
    /* sticky buffer selected by http_* options (applies to contents) */
    uint8_t sticky;
    /* dotprefix written before its content (applies to the next one) */
    bool pending_dotprefix;
    /* pcre option (optional PCRE2; NULL when unsupported) */
    void *pcre;
    uint8_t pcre_buffer;            /**< enum ids_buffer the regex applies to */
    bool pcre_relative;             /**< /R: relative to the last content */
    /* contents */
    uint8_t content_count;
    uint8_t anchor;                 /**< index of the anchored content */
    /* Contents are allocated per rule: rules carry 1 content or 25, and a
     * fixed array in every rule would pay for the worst case 40k times. */
    struct ids_content *content;
    uint8_t content_cap;
};

struct ids_ruleset {
    struct ids_rule *rules;
    uint32_t rule_count;
    uint32_t rule_cap;
    /* Anchor byte pool: contents are copied once, rules point into it */
    uint8_t *anchor_pool;
    size_t anchor_pool_len;
    size_t anchor_pool_cap;
    /* One automaton pair per buffer: a rule anchored in http_uri cannot be
     * found by scanning the raw stream, so each buffer gets its own. */
    struct dpi_ac *ac[IDS_BUF_COUNT][2];   /* [buffer][0=cs, 1=nocase] */
    uint32_t *rule_of[IDS_BUF_COUNT][2];    /* automaton index -> rule */
    uint32_t ac_count[IDS_BUF_COUNT][2];
    const struct ids_vars *vars;    /**< Borrowed; NULL = no variables */
    bool built;
};

#endif /* IDS_RULE_PRIV_H */
