/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpi_flow.c - Sharded Flow Table Implementation
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <netinet/in.h>

#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_tcp.h>
#include <rte_udp.h>
#include <rte_malloc.h>
#include <rte_lcore.h>

#include "dpi_flow.h"
#include "dpi_flow_shard.h"
#include "dpi_engine.h"
#include "dpdk/dpdk_mbuf.h"
#include "dpdk/dpdk_reasm.h"
#include "common/log.h"
#include "common/utils.h"
#include "metadata/metadata_handler.h"
#include "metadata/metadata_output.h"
#include "rules/ids_engine.h"

/* ============================================================================
 * Flow Table Creation and Destruction
 * ============================================================================ */

flow_table_t *flow_table_create(const flow_table_config_t *config,
                                 dpi_engine_ctx_t *dpi_ctx)
{
    struct sharded_flow_table *table;
    uint32_t i;

    if (config == NULL) {
        return NULL;
    }

    /* dpi_ctx may be NULL: the table still tracks flows and timeouts,
     * only protocol detection is unavailable (dpi_process_packet is
     * skipped for such tables). */

    if (config->num_shards == 0) {
        LOG_ERROR("Invalid num_shards: 0");
        return NULL;
    }

    table = rte_zmalloc("flow_table",
                        sizeof(struct sharded_flow_table),
                        RTE_CACHE_LINE_SIZE);
    if (table == NULL) {
        LOG_ERROR("Failed to allocate flow table");
        return NULL;
    }

    /* Allocate shard array */
    table->shards = rte_zmalloc("flow_shards",
                                 config->num_shards * sizeof(struct flow_table_shard),
                                 RTE_CACHE_LINE_SIZE);
    if (table->shards == NULL) {
        LOG_ERROR("Failed to allocate shard array");
        rte_free(table);
        return NULL;
    }

    table->num_shards = config->num_shards;
    table->max_flows_per_shard = config->max_flows_per_shard;
    table->dpi_ctx = dpi_ctx;
    table->timeout_tcp = config->timeout_tcp ? config->timeout_tcp : 3600;
    table->timeout_udp = config->timeout_udp ? config->timeout_udp : 120;
    table->timeout_icmp = config->timeout_icmp ? config->timeout_icmp : 60;

    /* Create each shard */
    for (i = 0; i < config->num_shards; i++) {
        struct flow_table_shard *shard = flow_shard_create(
            config->max_flows_per_shard,
            config->hash_size_per_shard,
            (uint8_t)i,
            config->socket_id,
            dpi_ctx);

        if (shard == NULL) {
            LOG_ERROR("Failed to create shard %u", i);
            /* Cleanup created shards */
            while (i > 0) {
                flow_shard_destroy(&table->shards[--i]);
            }
            rte_free(table->shards);
            rte_free(table);
            return NULL;
        }

        /* Set timeout configuration */
        shard->timeout_tcp = table->timeout_tcp;
        shard->timeout_udp = table->timeout_udp;
        shard->timeout_icmp = table->timeout_icmp;

        /* Copy shard data to array */
        memcpy(&table->shards[i], shard, sizeof(struct flow_table_shard));
        rte_free(shard);  /* Free temporary allocation */
    }

    LOG_INFO("Created sharded flow table: %u shards, %u flows/shard",
             config->num_shards, config->max_flows_per_shard);

    return table;
}

void flow_table_destroy(flow_table_t *table)
{
    uint32_t i;

    if (table == NULL) {
        return;
    }

    for (i = 0; i < table->num_shards; i++) {
        flow_shard_destroy(&table->shards[i]);
    }

    rte_free(table->shards);
    rte_free(table);
}

void flow_table_clear(flow_table_t *table)
{
    uint32_t i;

    if (table == NULL) {
        return;
    }

    for (i = 0; i < table->num_shards; i++) {
        flow_shard_clear(&table->shards[i]);
    }
}

/* ============================================================================
 * Shard Access
 * ============================================================================ */

struct flow_table_shard *flow_table_get_local_shard(flow_table_t *table)
{
    uint32_t lcore_id;

    if (table == NULL) {
        return NULL;
    }

    lcore_id = rte_lcore_id();
    if (lcore_id >= table->num_shards) {
        LOG_WARN("lcore_id %u >= num_shards %u", lcore_id, table->num_shards);
        return NULL;
    }

    return &table->shards[lcore_id];
}

struct flow_table_shard *flow_table_get_shard(flow_table_t *table, uint32_t shard_id)
{
    if (table == NULL || shard_id >= table->num_shards) {
        return NULL;
    }

    return &table->shards[shard_id];
}

/* ============================================================================
 * Flow Operations
 * ============================================================================ */

struct dpi_flow_entry *flow_table_find_or_create(flow_table_t *table,
                                                   const struct flow_key *key,
                                                   uint32_t rss_hash,
                                                   bool create,
                                                   bool *is_new)
{
    struct flow_table_shard *shard;

    shard = flow_table_get_local_shard(table);
    if (shard == NULL) {
        return NULL;
    }

    /* Use computed hash if RSS not available */
    if (rss_hash == 0) {
        rss_hash = flow_key_hash(key);
    }

    return flow_shard_find_or_create(shard, key, rss_hash, create, is_new);
}

struct dpi_flow_entry *flow_table_find(flow_table_t *table,
                                        const struct flow_key *key,
                                        uint32_t rss_hash)
{
    return flow_table_find_or_create(table, key, rss_hash, false, NULL);
}

int flow_table_delete(flow_table_t *table,
                      const struct flow_key *key,
                      uint32_t rss_hash)
{
    struct flow_table_shard *shard;

    shard = flow_table_get_local_shard(table);
    if (shard == NULL) {
        return -DPI_EINVAL;
    }

    if (rss_hash == 0) {
        rss_hash = flow_key_hash(key);
    }

    return flow_shard_delete(shard, key, rss_hash);
}

/* ============================================================================
 * Packet Processing
 * ============================================================================ */

/* Attach the metadata handler registered for a detected protocol and
 * allocate its incremental state. Phase-6 fix: the state was previously
 * never allocated (metadata_state_alloc(NULL) always returns NULL), so
 * incremental protocols (SMTP/FTP/SSH) never accumulated data. */
static void flow_entry_attach_metadata(struct dpi_flow_entry *entry,
                                       uint16_t protocol_id)
{
    entry->meta_handler = metadata_handler_find(protocol_id);
    if (entry->meta_handler != NULL &&
        entry->meta_handler->state_size > 0 &&
        entry->meta_state == NULL) {
        entry->meta_state = metadata_state_alloc(entry->meta_handler);
    }
}

/* Redis heuristic: nDPI 5.0 has no Redis dissector, so RESP traffic on
 * the well-known port is identified here and mapped to PROTO_CUSTOM_REDIS.
 * RESP messages start with one of the type bytes *, $, +, -, : */
static bool redis_heuristic_match(uint16_t src_port, uint16_t dst_port,
                                  const uint8_t *payload, uint16_t payload_len)
{
    uint16_t redis_port = htons(6379);

    if (payload == NULL || payload_len == 0) {
        return false;
    }
    if (src_port != redis_port && dst_port != redis_port) {
        return false;
    }

    switch (payload[0]) {
        case '*':
        case '$':
        case '+':
        case '-':
        case ':':
            return true;
        default:
            return false;
    }
}

/* IPv4 address in host byte order; 0 for "unknown" (IPv6 is not covered
 * by the current rule set, which only parses IPv4 CIDRs). */
static uint32_t flow_key_v4(const struct dpi_ip_addr *addr)
{
    uint32_t v4;

    if (addr->family != DPI_IP_FAMILY_IPV4) {
        return 0;
    }
    memcpy(&v4, &addr->v4, sizeof(v4));
    return ntohl(v4);
}

/* IDS rules inspect the same L4 payload the metadata stage sees: the flow
 * key and direction are already known here, so the rules' header (proto,
 * ports, addresses, flow:to_server) can be evaluated for real. */
/* IPS enforcement: configured once at startup. While false the engine's
 * verdicts are informational and the flow block is never set, which is what
 * keeps the default build a sensor. */
static bool s_ips_enforce;
static uint64_t s_flows_blocked;

void dpi_flow_set_enforcement(bool enabled)
{
    s_ips_enforce = enabled;
}

bool dpi_flow_enforcement_enabled(void)
{
    return s_ips_enforce;
}

uint64_t dpi_flow_blocked_count(void)
{
    return s_flows_blocked;
}

static void flow_entry_inspect_ids(struct dpi_flow_entry *entry,
                                    const uint8_t *payload,
                                    uint32_t payload_len,
                                    uint32_t worker_id,
                                    const struct flow_key *key,
                                    bool is_from_client,
                                    uint32_t tcp_seq, bool has_seq,
                                    dpi_engine_ctx_t *dpi_ctx)
{
    char app_name[64];
    enum ids_app_proto app_proto;

    if (!ids_engine_enabled() || payload == NULL || payload_len == 0) {
        return;
    }
    /* A blocked flow stays blocked: matching its later packets gains
     * nothing, and a packet that does not match must not unblock it. */
    if (s_ips_enforce && entry->ips_blocked != 0) {
        return;
    }
    app_name[0] = '\0';
    app_proto = IDS_APP_UNKNOWN;
    if (dpi_ctx != NULL && entry->protocol_detected) {
        const char *name = dpi_get_protocol_name(dpi_ctx, entry->protocol_id);

        if (name != NULL) {
            dpi_strlcpy(app_name, name, sizeof(app_name));
        }
        switch (entry->protocol_id) {
        case NDPI_PROTOCOL_HTTP:
            app_proto = IDS_APP_HTTP;
            break;
        case NDPI_PROTOCOL_TLS:
            app_proto = IDS_APP_TLS;
            break;
        case NDPI_PROTOCOL_DNS:
            app_proto = IDS_APP_DNS;
            break;
        case NDPI_PROTOCOL_MAIL_SMTP:
        case NDPI_PROTOCOL_MAIL_SMTPS:
            app_proto = IDS_APP_SMTP;
            break;
        case NDPI_PROTOCOL_FTP_CONTROL:
            app_proto = IDS_APP_FTP;
            break;
        case NDPI_PROTOCOL_SSH:
            app_proto = IDS_APP_SSH;
            break;
        case NDPI_PROTOCOL_SMBV23:
            app_proto = IDS_APP_SMB;
            break;
        case NDPI_PROTOCOL_DCERPC:
            app_proto = IDS_APP_DCERPC;
            break;
        default:
            break;
        }
    }
    /* The rule header is evaluated in the packet's own orientation, while
     * the stream slot uses the canonical key so both directions share it. */
    {
        uint32_t src_ip;
        uint32_t dst_ip;
        uint16_t src_port;
        uint16_t dst_port;

        if (is_from_client) {
            src_ip = flow_key_v4(&key->src_ip);
            dst_ip = flow_key_v4(&key->dst_ip);
            src_port = ntohs(key->src_port);
            dst_port = ntohs(key->dst_port);
        } else {
            src_ip = flow_key_v4(&key->dst_ip);
            dst_ip = flow_key_v4(&key->src_ip);
            src_port = ntohs(key->dst_port);
            dst_port = ntohs(key->src_port);
        }
        {
            enum ids_verdict verdict = IDS_VERDICT_NONE;

            (void)ids_engine_inspect_v(worker_id, entry->flow_id, key, tcp_seq,
                                       has_seq, src_ip, dst_ip, src_port,
                                       dst_port, key->protocol, is_from_client,
                                       app_name, app_proto, payload,
                                       payload_len, &verdict);
            /* Only an enforcing sensor remembers the block; otherwise the
             * verdict stays informational and the flow keeps being seen. */
            if (s_ips_enforce &&
                (verdict == IDS_VERDICT_DROP || verdict == IDS_VERDICT_REJECT)) {
                entry->ips_blocked = (uint8_t)verdict;
                s_flows_blocked++;
            }
        }
    }
}

/* Phase-1 minimal metadata wiring: incremental handler state is fed per
 * packet, final metadata is extracted once and logged. Structured output
 * channels come in phase 3. */
static void flow_entry_extract_metadata_buf(struct dpi_flow_entry *entry,
                                            const uint8_t *payload,
                                            uint32_t payload_len,
                                            uint32_t worker_id,
                                            const struct flow_key *key,
                                            bool is_from_client)
{
    metadata_result_t meta;
    /* TLS events carry SNI + fingerprint + leaf + a 3-certificate chain;
     * JSON escaping can double the string fields, so this has to hold the
     * worst case without truncating (to_json returns ENOMEM if it cannot). */
    char json[4096];
    char key_str[160];
    int ret;

    if (payload == NULL || payload_len == 0) {
        return;
    }

    /* Feed incremental parsers */
    if (entry->meta_handler->process_packet != NULL && entry->meta_state != NULL) {
        entry->meta_handler->process_packet(payload,
                                             (uint16_t)payload_len,
                                             is_from_client,
                                             entry->meta_state);
    }

    if (entry->meta_handler->extract == NULL) {
        return;
    }

    /* Batch protocols read from nDPI flow state; incremental ones use
     * the accumulated handler state. Retry on later packets until the
     * data is complete. */
    ret = entry->meta_handler->extract(entry->ndpi_flow, &meta,
                                        entry->meta_state);
    if (ret != DPI_SUCCESS) {
        return;
    }

    entry->meta_complete = 1;

    flow_key_to_string(key, key_str, sizeof(key_str));

    if (entry->meta_handler->to_json != NULL &&
        entry->meta_handler->to_json(&meta, json, sizeof(json)) > 0) {
        /* Structured output channel (phase 3): one JSONL file per worker,
         * disabled unless metadata.output_dir is configured */
        metadata_output_write(worker_id, json);

        LOG_INFO("Metadata: flow_id=%lu proto=%u flow=[%s] type=%s: %s",
                 (unsigned long)entry->flow_id, entry->protocol_id,
                 key_str, metadata_type_name(meta.type), json);
    } else {
        LOG_INFO("Metadata: flow_id=%lu proto=%u flow=[%s] type=%s extracted",
                 (unsigned long)entry->flow_id, entry->protocol_id,
                 key_str, metadata_type_name(meta.type));
    }
}

static void flow_entry_extract_metadata(struct dpi_flow_entry *entry,
                                         struct rte_mbuf *mbuf,
                                         uint32_t worker_id,
                                         const struct flow_key *key,
                                         bool is_from_client)
{
    struct dpi_pkt_info info;

    if (dpi_mbuf_parse(mbuf, &info) != DPI_SUCCESS || info.payload_len == 0) {
        return;
    }

    flow_entry_extract_metadata_buf(entry, info.payload, info.payload_len,
                                    worker_id, key, is_from_client);
}

/* Locate the L4 payload of an assembled datagram. UDP/TCP header lengths
 * come from the reassembled bytes; other protocols expose the whole
 * post-L3 part (metadata handlers and file detection are UDP/TCP only). */
static void flow_assembled_l4_payload(const struct dpdk_reasm_result *rr,
                                      const uint8_t *datagram,
                                      const uint8_t **payload,
                                      uint32_t *payload_len)
{
    uint32_t hdr_len = 0;
    uint32_t total = rr->total_len;
    uint32_t l3 = rr->l3_len;

    if (rr->ip_proto == IPPROTO_UDP) {
        hdr_len = 8;
    } else if (rr->ip_proto == IPPROTO_TCP && total >= l3 + 20) {
        uint32_t h = (uint32_t)(datagram[l3 + 12] >> 4) * 4;

        hdr_len = (h >= 20 && h <= 60) ? h : 20;
    }

    if (l3 + hdr_len > total) {
        hdr_len = (total > l3) ? total - l3 : 0;
    }

    *payload = datagram + l3 + hdr_len;
    *payload_len = total - l3 - hdr_len;
}

int flow_table_process_packet(flow_table_t *table,
                               uint32_t shard_id,
                               struct rte_mbuf *mbuf,
                               struct dpi_flow_entry **flow)
{
    return flow_table_process_packet_ex(table, shard_id, mbuf, NULL,
                                        NULL, 0, flow, NULL, NULL);
}

int flow_table_process_packet_ex(flow_table_t *table,
                                 uint32_t shard_id,
                                 struct rte_mbuf *mbuf,
                                 struct dpdk_reasm_table *reasm,
                                 uint8_t *scratch_buf, uint32_t scratch_cap,
                                 struct dpi_flow_entry **flow,
                                 const uint8_t **assembled_payload,
                                 uint32_t *assembled_len)
{
    struct flow_key key;
    struct flow_table_shard *shard;
    struct dpi_flow_entry *entry;
    dpi_proto_result_t result;
    uint32_t rss_hash;
    bool is_new;
    int ret;

    if (table == NULL || mbuf == NULL || flow == NULL) {
        return -DPI_EINVAL;
    }

    /* Shard is selected by worker ID (RX queue owner), not by lcore ID:
     * lcores can be numbered above num_shards, which made the previous
     * rte_lcore_id() indexing drop every packet. */
    shard = flow_table_get_shard(table, shard_id);
    if (shard == NULL) {
        return -DPI_EINVAL;
    }

    /* Fragment bypass: fragments are absorbed by the per-worker
     * reassembly table and never open (fake) flows. With reasm == NULL
     * the legacy path below is taken unchanged. */
    if (reasm != NULL) {
        struct dpi_pkt_info info;
        struct dpdk_reasm_result rr;
        bool is_from_initiator;
        const uint8_t *l4_payload;
        uint32_t l4_len;

        ret = dpi_mbuf_parse(mbuf, &info);
        if (ret != DPI_SUCCESS) {
            return ret;
        }

        if (info.is_fragment) {
            ret = dpdk_reasm_submit(reasm, &info, mbuf, scratch_buf,
                                    scratch_cap, &rr);
            if (ret == DPDK_REASM_PENDING || ret == DPDK_REASM_REJECTED) {
                return -DPI_E_DPI_FRAGMENT;
            }
            if (ret < 0) {
                return ret;  /* scratch too small or bad arguments */
            }

            /* COMPLETED: flow key from the first fragment's cached
             * headers (real ports), normalized like the legacy path so
             * the reverse direction hits the same entry, then the normal
             * detection pipeline on the whole assembled datagram. */
            memset(&key, 0, sizeof(key));
            key.src_ip = rr.src_ip;
            key.dst_ip = rr.dst_ip;
            key.src_port = rr.src_port;
            key.dst_port = rr.dst_port;
            key.protocol = rr.ip_proto;
            key.vlan_id = rr.vlan_id;
            dpi_flow_key_normalize(&key);

            entry = flow_shard_find_or_create(shard, &key, 0, true, &is_new);
            if (entry == NULL) {
                return -DPI_ENOMEM;
            }

            if (is_new) {
                /* Real source of the first packet (not the normalized key) */
                memcpy(&entry->init_src_ip, &rr.src_ip,
                       sizeof(struct dpi_ip_addr));
                entry->init_src_port = rr.src_port;
            }

            is_from_initiator =
                (dpi_ip_addr_cmp(&rr.src_ip, &entry->init_src_ip) == 0) &&
                (rr.src_port == entry->init_src_port);

            /* Assemble the L4 payload first: the Redis heuristic runs
             * before nDPI detection (a RESP frame on 6379 is stronger
             * evidence than an nDPI port guess). */
            flow_assembled_l4_payload(&rr, scratch_buf, &l4_payload, &l4_len);

            if (!entry->protocol_detected) {
                if (redis_heuristic_match(rr.src_port, rr.dst_port,
                                          l4_payload, (uint16_t)l4_len)) {
                    entry->protocol_id = PROTO_CUSTOM_REDIS;
                    entry->protocol_detected = 1;
                    entry->detection_confidence = 0; /* heuristic */

                    flow_entry_attach_metadata(entry, entry->protocol_id);
                } else if (table->dpi_ctx != NULL) {
                    ret = dpi_process_assembled(table->dpi_ctx,
                                                entry->ndpi_flow, &rr,
                                                scratch_buf, rr.total_len,
                                                &result);
                    if (ret == DPI_SUCCESS && result.detected) {
                        entry->protocol_id = result.protocol_id;
                        entry->protocol_detected = 1;
                        entry->detection_confidence = result.confidence;

                        flow_entry_attach_metadata(entry, entry->protocol_id);
                    }
                }
            }

            if (entry->protocol_detected && entry->meta_handler != NULL &&
                !entry->meta_complete) {
                flow_entry_extract_metadata_buf(entry, l4_payload, l4_len,
                                                shard_id, &key,
                                                is_from_initiator);
            }

            if (entry->protocol_detected) {
                /* An IP-reassembled datagram has no TCP sequence at hand:
                 * match it as a single payload (the stream slot would treat
                 * seq 0 as a retransmission). */
                flow_entry_inspect_ids(entry, l4_payload, l4_len, shard_id,
                                       &key, is_from_initiator, 0, false,
                                       table->dpi_ctx);
            }

            /* One assembled datagram counts as one packet carrying the
             * full datagram length (no L2 overhead; design 4.4) */
            if (is_from_initiator) {
                entry->packets_in++;
                entry->bytes_in += rr.total_len;
            } else {
                entry->packets_out++;
                entry->bytes_out += rr.total_len;
            }

            entry->last_seen = time(NULL);

            if (assembled_payload != NULL) {
                *assembled_payload = l4_payload;
            }
            if (assembled_len != NULL) {
                *assembled_len = l4_len;
            }

            *flow = entry;
            return DPI_SUCCESS;
        }
        /* atomic packet: falls through to the legacy path */
    }

    /* Parse once: the normalized flow key plus the packet's real source.
     * The key is direction-normalized, so the real source for direction
     * detection must come from the parse result, not from the key. */
    struct dpi_pkt_info pinfo;

    ret = dpi_mbuf_parse(mbuf, &pinfo);
    if (ret != DPI_SUCCESS) {
        return ret;
    }
    key = pinfo.key;

    /* Get RSS hash from mbuf (hardware computed) */
    rss_hash = flow_key_get_rss_hash(mbuf);

    /* Find or create flow */
    entry = flow_shard_find_or_create(shard, &key, rss_hash, true, &is_new);
    if (entry == NULL) {
        return -DPI_ENOMEM;
    }

    /* For new flows, save the initial packet's real source for direction
     * detection (NOT the normalized key source) */
    if (is_new) {
        memcpy(&entry->init_src_ip, &pinfo.src_ip, sizeof(struct dpi_ip_addr));
        entry->init_src_port = pinfo.src_port;
    }

    /* Process with DPI engine if not yet detected. The Redis heuristic
     * runs first: RESP on the well-known port is a stronger signal than
     * an nDPI port guess, which may map 6379 to an unrelated protocol. */
    if (!entry->protocol_detected) {
        if (redis_heuristic_match(pinfo.src_port, pinfo.dst_port,
                                  pinfo.payload, pinfo.payload_len)) {
            entry->protocol_id = PROTO_CUSTOM_REDIS;
            entry->protocol_detected = 1;
            entry->detection_confidence = 0; /* heuristic */

            flow_entry_attach_metadata(entry, entry->protocol_id);
        } else if (table->dpi_ctx != NULL) {
            ret = dpi_process_packet(table->dpi_ctx, entry->ndpi_flow, mbuf, &result);
            if (ret == DPI_SUCCESS && result.detected) {
                entry->protocol_id = result.protocol_id;
                entry->protocol_detected = 1;
                entry->detection_confidence = result.confidence;

                flow_entry_attach_metadata(entry, entry->protocol_id);
            }
        }
    }

    /* Determine direction */
    bool is_from_initiator = (dpi_ip_addr_cmp(&pinfo.src_ip, &entry->init_src_ip) == 0) &&
                              (pinfo.src_port == entry->init_src_port);

    /* Metadata extraction (minimal wiring) */
    if (entry->protocol_detected && entry->meta_handler != NULL &&
        !entry->meta_complete) {
        flow_entry_extract_metadata(entry, mbuf, shard_id, &key,
                                     is_from_initiator);
    }

    if (entry->protocol_detected) {
        struct dpi_pkt_info info;

        if (dpi_mbuf_parse(mbuf, &info) == DPI_SUCCESS &&
            info.payload != NULL && info.payload_len > 0) {
            flow_entry_inspect_ids(entry, info.payload, info.payload_len,
                                   shard_id, &key, is_from_initiator,
                                   info.tcp_seq, info.ip_proto == 6,
                                   table->dpi_ctx);
        }
    }

    /* Update statistics */
    if (is_from_initiator) {
        entry->packets_in++;
        entry->bytes_in += mbuf->pkt_len;
    } else {
        entry->packets_out++;
        entry->bytes_out += mbuf->pkt_len;
    }

    entry->last_seen = time(NULL);

    *flow = entry;

    return DPI_SUCCESS;
}

/* ============================================================================
 * Timeout Management
 * ============================================================================ */

uint32_t flow_table_check_timeouts(flow_table_t *table,
                                    uint32_t shard_id, time_t now,
                                    flow_shard_timeout_cb_t cb, void *user_data)
{
    struct flow_table_shard *shard;

    shard = flow_table_get_shard(table, shard_id);
    if (shard == NULL) {
        return 0;
    }

    return flow_shard_check_timeouts(shard, now, cb, user_data);
}

void flow_set_timeout(struct dpi_flow_entry *flow, uint32_t timeout_seconds)
{
    if (flow != NULL) {
        flow->timeout_at = time(NULL) + timeout_seconds;
    }
}

bool flow_is_expired(const struct dpi_flow_entry *flow, time_t now)
{
    if (flow == NULL) {
        return true;
    }

    return flow->timeout_at <= now;
}

/* ============================================================================
 * Statistics (Aggregated)
 * ============================================================================ */

int flow_table_get_stats(flow_table_t *table, flow_table_stats_t *stats)
{
    uint32_t i;
    struct shard_stats shard_stat;

    if (table == NULL || stats == NULL) {
        return -DPI_EINVAL;
    }

    memset(stats, 0, sizeof(*stats));

    for (i = 0; i < table->num_shards; i++) {
        flow_shard_get_stats(&table->shards[i], &shard_stat);

        stats->active_flows += table->shards[i].entry_count;
        stats->flows_created += shard_stat.flows_created;
        stats->flows_destroyed += shard_stat.flows_destroyed;
        stats->flows_timed_out += shard_stat.flows_timed_out;
        stats->lookup_hits += shard_stat.lookup_hits;
        stats->lookup_misses += shard_stat.lookup_misses;
    }

    stats->max_flows = table->max_flows_per_shard * table->num_shards;

    return DPI_SUCCESS;
}

uint32_t flow_table_count(flow_table_t *table)
{
    uint32_t i;
    uint32_t count = 0;

    if (table == NULL) {
        return 0;
    }

    for (i = 0; i < table->num_shards; i++) {
        count += table->shards[i].entry_count;
    }

    return count;
}

bool flow_table_is_empty(flow_table_t *table)
{
    return flow_table_count(table) == 0;
}

bool flow_table_is_full(flow_table_t *table)
{
    uint32_t i;

    if (table == NULL) {
        return true;
    }

    for (i = 0; i < table->num_shards; i++) {
        if (table->shards[i].entry_count < table->shards[i].max_entries) {
            return false;
        }
    }

    return true;
}

/* ============================================================================
 * Flow Iteration
 * ============================================================================ */

uint32_t flow_table_foreach(flow_table_t *table,
                             flow_iterator_cb callback, void *arg)
{
    uint32_t i, j;
    struct flow_table_shard *shard;
    struct dpi_flow_entry *entry;
    uint32_t count = 0;

    if (table == NULL || callback == NULL) {
        return 0;
    }

    for (i = 0; i < table->num_shards; i++) {
        shard = &table->shards[i];

        for (j = 0; j < shard->max_entries; j++) {
            entry = &shard->entries[j];

            if (entry->hash_position >= 0) {
                callback(entry, arg);
                count++;
            }
        }
    }

    return count;
}

/* ============================================================================
 * Flow Key Utilities
 * ============================================================================ */

int flow_key_from_packet(struct rte_mbuf *mbuf, struct flow_key *key)
{
    struct dpi_pkt_info info;
    int ret;

    if (mbuf == NULL || key == NULL) {
        return -DPI_EINVAL;
    }

    /* Reuse the shared parser: bounded header access, VLAN handling and
     * IPv6 support come for free, and the extracted key is identical to
     * what dpi_mbuf_parse fills (network-order ports, unified addresses). */
    ret = dpi_mbuf_parse(mbuf, &info);
    if (ret != DPI_SUCCESS) {
        return ret;
    }

    /* Non-IP packets (ARP, unknown) do not create flows */
    if (info.l3_proto == 0) {
        return -DPI_ENOTSUP;
    }

    *key = info.key;

    return DPI_SUCCESS;
}

uint32_t flow_key_get_rss_hash(struct rte_mbuf *mbuf)
{
    if (mbuf == NULL) {
        return 0;
    }

    /* mbuf.ol_flags has RSS flag if hash is valid */
    if (mbuf->ol_flags & RTE_MBUF_F_RX_RSS_HASH) {
        return mbuf->hash.rss;
    }

    /* Fallback: compute hash from flow key */
    struct flow_key key;
    if (flow_key_from_packet(mbuf, &key) == DPI_SUCCESS) {
        return flow_key_hash(&key);
    }

    return 0;
}

char *flow_key_to_string(const struct flow_key *key, char *buf, size_t size)
{
    char src_ip[INET6_ADDRSTRLEN], dst_ip[INET6_ADDRSTRLEN];

    if (key == NULL || buf == NULL || size == 0) {
        return NULL;
    }

    dpi_ip_addr_str(&key->src_ip, src_ip, sizeof(src_ip));
    dpi_ip_addr_str(&key->dst_ip, dst_ip, sizeof(dst_ip));

    snprintf(buf, size, "%s:%u -> %s:%u (proto=%u, vlan=%u)",
             src_ip, rte_be_to_cpu_16(key->src_port),
             dst_ip, rte_be_to_cpu_16(key->dst_port),
             key->protocol, key->vlan_id);

    return buf;
}

uint32_t flow_key_hash(const struct flow_key *key)
{
    return dpi_flow_key_hash(key);
}
