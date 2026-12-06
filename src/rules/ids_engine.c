/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ids_engine.c - IDS Rule Runtime (rules + alert channel)
 *
 * Alert policy: one alert per (flow, rule) per worker slot, remembered in
 * a small ring. Snort/Suricata would apply threshold/detection_filter;
 * we do not implement those (they are counted as ignored options), so a
 * single flow that keeps matching a rule must not flood the channel - the
 * ring is the cheap approximation and the counter says how many were held
 * back.
 *
 * The alert JSON is intentionally close to the other channels (ts, event,
 * flow identity, app) plus the rule identity (sid/rev/msg/severity), so a
 * collector can join alerts with metadata and audit records by flow_id.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "ids_engine.h"
#include "ids_rule.h"
#include "ids_vars.h"
#include "ids_stream.h"
#include "ids_app.h"
#include "ids_pcre.h"
#include "common/log.h"
#include "common/utils.h"
#include "dpi_errno.h"

/* The engine's enum and the rule-side macros are two spellings of the same
 * numbers: ids_app_provider_for() is keyed by the macro values, and the
 * matcher compares rule->app_proto against them. Keep them pinned. */
_Static_assert(IDS_APP_UNKNOWN == IDS_RULE_APP_ANY,
               "app protocol values drift");
_Static_assert(IDS_APP_HTTP == IDS_RULE_APP_HTTP, "app protocol values drift");
_Static_assert(IDS_APP_TLS == IDS_RULE_APP_TLS, "app protocol values drift");
_Static_assert(IDS_APP_DNS == IDS_RULE_APP_DNS, "app protocol values drift");
_Static_assert(IDS_APP_SMTP == IDS_RULE_APP_SMTP, "app protocol values drift");
_Static_assert(IDS_APP_FTP == IDS_RULE_APP_FTP, "app protocol values drift");
_Static_assert(IDS_APP_SMB == IDS_RULE_APP_SMB, "app protocol values drift");
_Static_assert(IDS_APP_SSH == IDS_RULE_APP_SSH, "app protocol values drift");
_Static_assert(IDS_APP_DCERPC == IDS_RULE_APP_DCERPC,
               "app protocol values drift");

/* ============================================================================
 * State
 * ============================================================================ */

struct ids_dedup_slot {
    uint64_t flow_id;
    uint32_t sid;
    bool used;
};

/**
 * One immutable "generation" of runtime state: the rule set and everything
 * sized from it (provider pools, the stream table).
 *
 * A reload builds a complete new generation and swaps this single pointer, so
 * a worker can never observe new rules with old pools. The old generation is
 * freed only after every worker has acknowledged the new epoch - the match
 * path itself stays free of atomics.
 */
struct ids_engine_gen {
    struct ids_ruleset *rules;
    struct ids_stream_table *stream;
    struct ids_app_pool *pools;
    uint32_t pool_count;
    /* Chains interrupted by a segment boundary, per slot x direction */
    struct ids_chain_pending *pending;
    uint32_t *pending_count;
    /* Per slot x direction: the facts of the last message seen */
    struct ids_flow_facts *facts;
    /* Datagram flows have no stream slot: one record per worker, filled by
     * the emit and read by the raw pass of the very same packet. */
    struct ids_flow_facts *datagram_facts;
    /* Verdict of the last payload each worker inspected, so the forwarding
     * loop can ask without threading an out-parameter through the pipeline */
    uint8_t *last_verdict;
    uint32_t slots;
    uint64_t epoch;
};

static struct ids_engine_gen *g_gen;
static struct ids_vars *g_vars;
/**
 * Slot state for stateless-by-design providers, one block per provider:
 * slots x 2 directions x provider->slot_size. Only providers whose buffers
 * the loaded ruleset uses get a block, so a ruleset without `tls.*` options
 * allocates nothing for TLS.
 */
struct ids_app_pool {
    const struct ids_app_provider *prov;
    void *mem;
    size_t slot_size;
    uint32_t slots;
};

/* PCRE2 match data cannot be shared between threads: one per worker */
static void **g_pcre_scratch;
static struct output_sink *g_sink;
static struct ids_engine_stats g_stats;
static uint32_t g_workers;
static struct ids_dedup_slot *g_dedup;      /**< workers x slots */

/**
 * What an alert can say about the flow beyond the five-tuple.
 *
 * Copied out of the app-layer buffers when a message is parsed, because a rule
 * that fires on the *raw* bytes (most of them) has no buffers in hand at alert
 * time - and the provider's own buffers may be gone by then. Bounded on
 * purpose: an alert is a record, not a packet capture.
 */
#define IDS_FACT_METHOD         16
#define IDS_FACT_URI            128
#define IDS_FACT_HOST           64
#define IDS_FACT_UA             64
#define IDS_FACT_STATUS         8

struct ids_flow_facts {
    bool valid;
    bool has_http;
    bool has_dns;
    bool has_tls;
    /* HTTP */
    char method[IDS_FACT_METHOD];
    char uri[IDS_FACT_URI];
    char host[IDS_FACT_HOST];
    char user_agent[IDS_FACT_UA];
    char status[IDS_FACT_STATUS];
    char content_type[IDS_FACT_UA];
    /* DNS */
    char dns_query[IDS_FACT_URI];
    /* TLS */
    char tls_sni[IDS_FACT_URI];
    char tls_subject[IDS_FACT_URI];
};

/* What a reload needs to rebuild an identical-but-new generation */
static char g_rules_path[512];
static struct ids_stream_config g_stream_cfg;
static bool g_stream_enabled;
static uint64_t g_epoch_next = 1;
/** Per-worker epoch they are currently running; 0 = never synced */
static uint64_t *g_worker_epoch;
/** Retired generation waiting for the workers to move on */
static struct ids_engine_gen *g_retired;

/**
 * threshold/detection_filter counters.
 *
 * One entry per (rule, track key) with a window start and a count. The table
 * is a fixed array with a rolling insert: rules that carry a threshold are a
 * minority, and a missing entry only means the window restarts.
 */
#define IDS_THRESHOLD_SLOTS 2048

struct ids_thr_slot {
    uint64_t key;               /**< sid ^ track key; 0 = free */
    uint64_t window_start_ms;
    uint32_t count;
    bool used;
};

static struct ids_thr_slot g_thresholds[IDS_THRESHOLD_SLOTS];
static uint32_t g_thr_next;
static uint32_t g_dedup_next;

/* ============================================================================
 * Helpers
 * ============================================================================ */

/** Test-and-set on the (flow, sid) ring; true when this is the first time */
static bool dedup_first(uint32_t worker, uint64_t flow_id, uint32_t sid)
{
    struct ids_dedup_slot *slots;
    uint32_t i;
    uint32_t start;

    if (g_dedup == NULL) {
        return true;
    }
    slots = &g_dedup[(size_t)worker * IDS_ENGINE_DEDUP_SLOTS];
    start = g_dedup_next % IDS_ENGINE_DEDUP_SLOTS;

    for (i = 0; i < IDS_ENGINE_DEDUP_SLOTS; i++) {
        struct ids_dedup_slot *slot = &slots[(start + i) % IDS_ENGINE_DEDUP_SLOTS];

        if (slot->used && slot->flow_id == flow_id && slot->sid == sid) {
            return false;
        }
    }
    slots[start].used = true;
    slots[start].flow_id = flow_id;
    slots[start].sid = sid;
    g_dedup_next++;
    return true;
}

static void ip_to_str(uint32_t ip, char *buf, size_t size)
{
    if (ip == 0) {
        dpi_strlcpy(buf, "0.0.0.0", size);
        return;
    }
    dpi_ip_to_str(ip, buf, size);
}

static void alert_json(char *buf, size_t size, uint64_t flow_id,
                       uint32_t src_ip, uint32_t dst_ip, uint16_t src_port,
                       uint16_t dst_port, uint8_t ip_proto, bool to_server,
                       const char *app_name, const struct ids_match_hit *hit,
                       const struct ids_flow_facts *facts, size_t pkt_size,
                       size_t stream_offset)
{
    struct timespec ts;
    struct tm tm;
    char src[64];
    char dst[64];
    char app[64];
    char msg[IDS_MSG_LEN * 2];
    char ctx[768];
    int n;
    size_t used = 0;

    clock_gettime(CLOCK_REALTIME, &ts);
    if (gmtime_r(&ts.tv_sec, &tm) == NULL) {
        memset(&tm, 0, sizeof(tm));
    }
    ip_to_str(src_ip, src, sizeof(src));
    ip_to_str(dst_ip, dst, sizeof(dst));
    dpi_json_escape(app_name != NULL ? app_name : "", app, sizeof(app));
    dpi_json_escape(hit->msg, msg, sizeof(msg));

    /* Context is appended only when it exists: a plain TCP rule must not
     * carry empty HTTP fields that a collector would have to filter. */
    ctx[0] = '\0';
    used = 0;
    if (facts != NULL && facts->valid) {
        if (facts->has_http) {
            char f_method[IDS_FACT_METHOD * 2] = "";
            char f_uri[IDS_FACT_URI * 2] = "";
            char f_host[IDS_FACT_HOST * 2] = "";
            char f_ua[IDS_FACT_UA * 2] = "";
            char f_ct[IDS_FACT_UA * 2] = "";
            int w;

            dpi_json_escape(facts->method, f_method, sizeof(f_method));
            dpi_json_escape(facts->uri, f_uri, sizeof(f_uri));
            dpi_json_escape(facts->host, f_host, sizeof(f_host));
            dpi_json_escape(facts->user_agent, f_ua, sizeof(f_ua));
            dpi_json_escape(facts->content_type, f_ct, sizeof(f_ct));
            w = snprintf(ctx + used, sizeof(ctx) - used,
                         ",\"http\":{\"method\":\"%s\",\"uri\":\"%s\","
                         "\"host\":\"%s\",\"user_agent\":\"%s\","
                         "\"status\":%u,\"content_type\":\"%s\"}",
                         f_method, f_uri, f_host, f_ua,
                         (unsigned)strtoul(facts->status, NULL, 10), f_ct);
            if (w < 0 || used + (size_t)w >= sizeof(ctx)) {
                ctx[0] = '\0';
                used = 0;
                goto context_done;
            }
            used += (size_t)w;
        }
        if (facts->has_dns) {
            char f_q[IDS_FACT_URI * 2] = "";
            int w;

            dpi_json_escape(facts->dns_query, f_q, sizeof(f_q));
            w = snprintf(ctx + used, sizeof(ctx) - used,
                         ",\"dns\":{\"query\":\"%s\"}", f_q);
            if (w < 0 || used + (size_t)w >= sizeof(ctx)) {
                ctx[0] = '\0';
                used = 0;
                goto context_done;
            }
            used += (size_t)w;
        }
        if (facts->has_tls) {
            char f_sni[IDS_FACT_URI * 2] = "";
            char f_subj[IDS_FACT_URI * 2] = "";
            int w;

            dpi_json_escape(facts->tls_sni, f_sni, sizeof(f_sni));
            dpi_json_escape(facts->tls_subject, f_subj, sizeof(f_subj));
            w = snprintf(ctx + used, sizeof(ctx) - used,
                         ",\"tls\":{\"sni\":\"%s\",\"cert_subject\":\"%s\"}",
                         f_sni, f_subj);
            if (w < 0 || used + (size_t)w >= sizeof(ctx)) {
                ctx[0] = '\0';
                used = 0;
                goto context_done;
            }
            used += (size_t)w;
        }
    }
context_done:

    n = snprintf(buf, size,
                 "{\"ts\":\"%04d-%02d-%02dT%02d:%02d:%02d.%03ldZ\","
                 "\"event\":\"ids_alert\",\"flow_id\":%llu,"
                 "\"sid\":%u,\"rev\":%u,\"msg\":\"%s\",\"severity\":%u,"
                 "\"proto\":%u,\"src\":\"%s\",\"src_port\":%u,"
                 "\"dst\":\"%s\",\"dst_port\":%u,\"dir\":\"%s\","
                 "\"app\":\"%s\",\"pkt_size\":%zu,\"stream_offset\":%zu%s}",
                 tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour,
                 tm.tm_min, tm.tm_sec, ts.tv_nsec / 1000000,
                 (unsigned long long)flow_id, hit->sid, hit->rev, msg,
                 hit->severity, (unsigned)ip_proto, src, (unsigned)src_port,
                 dst, (unsigned)dst_port, to_server ? "c2s" : "s2c", app,
                 pkt_size, stream_offset, ctx);
    if (n < 0 || (size_t)n >= size) {
        buf[0] = '\0';
    }
}

/* ============================================================================
 * Lifecycle
 * ============================================================================ */

/**
 * Stream slot created or recycled: drop provider state for that slot.
 *
 * Without this a flow that reuses an evicted slot inherits whatever the
 * previous flow had half-parsed (a ClientHello, an HTTP request line),
 * which silently attaches one flow's bytes to another's alert.
 */
static void slot_reused(void *user, uint32_t slot)
{
    const struct ids_engine_gen *gen = user;
    uint32_t i;

    if (gen == NULL) {
        return;
    }
    if (gen->facts != NULL && slot < gen->slots) {
        memset(&gen->facts[(size_t)slot * 2u], 0, 2u * sizeof(*gen->facts));
    }
    /* Chains that belonged to the previous flow must not continue into the
     * next one */
    if (gen->pending != NULL && gen->pending_count != NULL &&
        slot < gen->slots) {
        size_t slot_dir = (size_t)slot * 2u;

        memset(&gen->pending[slot_dir * IDS_CHAIN_PENDING], 0,
               2u * IDS_CHAIN_PENDING * sizeof(*gen->pending));
        gen->pending_count[slot_dir] = 0;
        gen->pending_count[slot_dir + 1u] = 0;
    }
    for (i = 0; i < gen->pool_count; i++) {
        struct ids_app_pool *pool = &gen->pools[i];
        uint32_t d;

        if (pool->prov->reset == NULL) {
            continue;
        }
        for (d = 0; d < 2; d++) {
            pool->prov->reset((uint8_t *)pool->mem +
                              ((size_t)slot * 2 + d) * pool->slot_size);
        }
    }
}

static bool engine_open_sink(const struct ids_engine_config *cfg)
{
    struct output_sink_config sink_cfg;

    if (cfg->backend == OUTPUT_BACKEND_NONE) {
        return true;                    /* match and count, no channel */
    }
    memset(&sink_cfg, 0, sizeof(sink_cfg));
    sink_cfg.backend = cfg->backend;
    sink_cfg.channel = "ids";
    sink_cfg.file_prefix = (cfg->file_prefix != NULL && cfg->file_prefix[0] != '\0')
                               ? cfg->file_prefix
                               : "ids_alerts";
    sink_cfg.dir = cfg->dir;
    sink_cfg.rotate_bytes = cfg->rotate_bytes;
    sink_cfg.compress = cfg->compress;
    sink_cfg.compress_min_age_s = cfg->compress_min_age_s;
    sink_cfg.syslog.target = cfg->syslog_target;
    sink_cfg.syslog.tag = cfg->syslog_tag;
    sink_cfg.syslog.facility = cfg->syslog_facility;
    sink_cfg.num_workers = cfg->num_workers;

    g_sink = output_sink_create(&sink_cfg);
    return g_sink != NULL;
}

/**
 * Build one generation: load the rules, then size the stream table and the
 * provider pools from them. Everything it allocates is owned by the returned
 * generation, so a reload can construct a whole new one before swapping.
 *
 * @param out_stats load counters (may be NULL)
 * @return the generation, or NULL on failure
 */
static struct ids_engine_gen *build_generation(struct ids_load_stats *out_stats)
{
    struct ids_load_stats load_stats;
    struct ids_engine_gen *gen;

    memset(&load_stats, 0, sizeof(load_stats));
    gen = calloc(1, sizeof(*gen));
    if (gen == NULL) {
        return NULL;
    }
    gen->rules = ids_ruleset_load_vars(g_rules_path, g_vars, &load_stats);
    if (out_stats != NULL) {
        *out_stats = load_stats;
    }
    if (gen->rules == NULL || ids_ruleset_count(gen->rules) == 0) {
        LOG_ERROR("IDS rules: nothing usable in %s (%u skipped)", g_rules_path,
                  load_stats.rules_skipped);
        ids_ruleset_free(gen->rules);
        free(gen);
        return NULL;
    }

    /* Datagrams never have a stream slot, so their record is per worker and
     * exists whether or not reassembly is on. */
    gen->datagram_facts = calloc(g_workers > 0 ? g_workers : 1,
                                 sizeof(*gen->datagram_facts));
    gen->last_verdict = calloc(g_workers > 0 ? g_workers : 1,
                               sizeof(*gen->last_verdict));

    if (g_stream_enabled) {
        struct ids_stream_config stream_cfg = g_stream_cfg;
        uint32_t anchor_len;

        /* Only the longest anchor has to be re-offered: anything shorter
         * than that cannot span the boundary. */
        anchor_len = ids_ruleset_max_anchor_len(gen->rules);
        stream_cfg.overlap = (anchor_len > 32) ? anchor_len : 32;
        gen->stream = ids_stream_create(&stream_cfg);
        if (gen->stream == NULL) {
            LOG_WARN("IDS rules: cannot create the stream table, matching "
                     "packet-by-packet only");
        }
    }

    if (gen->stream != NULL) {
        uint32_t used = ids_ruleset_used_buffers(gen->rules);
        uint32_t n = ids_app_provider_count();
        uint32_t i;
        uint64_t pool_bytes = 0;

        gen->pools = calloc(n > 0 ? n : 1, sizeof(*gen->pools));
        for (i = 0; gen->pools != NULL && i < n; i++) {
            const struct ids_app_provider *prov = ids_app_provider_at(i);
            struct ids_app_pool *pool;
            size_t slot_size;

            if (prov == NULL || prov->slot_size == 0 ||
                (prov->owns_mask & used) == 0) {
                continue;           /* not needed by this ruleset */
            }
            slot_size = (prov->slot_size_for != NULL)
                            ? prov->slot_size_for(prov->owns_mask & used)
                            : prov->slot_size;
            if (slot_size == 0) {
                continue;
            }
            pool = &gen->pools[gen->pool_count];
            pool->slot_size = slot_size;
            pool->slots = ids_stream_slot_count(gen->stream);
            pool->mem = calloc((size_t)pool->slots * 2, slot_size);
            if (pool->mem == NULL) {
                LOG_WARN("IDS rules: no memory for %s slot state, its buffers "
                         "are disabled", prov->name);
                memset(pool, 0, sizeof(*pool));
                continue;
            }
            pool->prov = prov;
            gen->pool_count++;
            if (prov->slot_init != NULL) {
                uint32_t d;

                for (d = 0; d < pool->slots * 2u; d++) {
                    prov->slot_init((uint8_t *)pool->mem + (size_t)d * slot_size,
                                    slot_size);
                }
            }
            pool_bytes += (uint64_t)pool->slots * 2u * (uint64_t)slot_size;
            LOG_INFO("IDS rules: %s slot state %u slots x 2 x %zu B",
                     prov->name, pool->slots, slot_size);
        }
        if (n > 0) {
            LOG_INFO("IDS rules: app-layer slot state %.1f MiB (%u provider(s) "
                     "in use)", (double)pool_bytes / (1024.0 * 1024.0),
                     gen->pool_count);
        }
        /* A recycled slot must not hand its parser state to the next flow */
        gen->slots = ids_stream_slot_count(gen->stream);
        gen->facts = calloc((size_t)gen->slots * 2u, sizeof(*gen->facts));
        gen->pending = calloc((size_t)gen->slots * 2u * IDS_CHAIN_PENDING,
                              sizeof(*gen->pending));
        gen->pending_count = calloc((size_t)gen->slots * 2u,
                                    sizeof(*gen->pending_count));
        if (gen->pending == NULL || gen->pending_count == NULL) {
            LOG_WARN("IDS rules: no memory for chain continuations, chains "
                     "wider than the re-offer window will miss");
            free(gen->pending);
            free(gen->pending_count);
            gen->pending = NULL;
            gen->pending_count = NULL;
        }
        ids_stream_set_slot_listener(gen->stream, slot_reused, gen);
        LOG_INFO("IDS rules: stream reassembly on (%u slots x %u KiB per "
                 "direction ~= %u MiB)", ids_stream_slot_count(gen->stream),
                 (g_stream_cfg.window > 0 ? g_stream_cfg.window
                                          : IDS_STREAM_WINDOW_DEFAULT) / 1024,
                 (unsigned)((ids_stream_slot_count(gen->stream) * 2ULL *
                             (uint64_t)(g_stream_cfg.window > 0
                                            ? g_stream_cfg.window
                                            : IDS_STREAM_WINDOW_DEFAULT)) /
                            (1024ULL * 1024ULL)));
    }
    return gen;
}

/** Release one generation (its rules, stream table and provider pools) */
static void free_generation(struct ids_engine_gen *gen)
{
    uint32_t i;

    if (gen == NULL) {
        return;
    }
    ids_ruleset_free(gen->rules);
    ids_stream_destroy(gen->stream);
    free(gen->pending);
    free(gen->pending_count);
    free(gen->facts);
    free(gen->datagram_facts);
    free(gen->last_verdict);
    if (gen->pools != NULL) {
        for (i = 0; i < gen->pool_count; i++) {
            free(gen->pools[i].mem);
        }
        free(gen->pools);
    }
    free(gen);
}

/* ============================================================================
 * Lifecycle
 * ============================================================================ */

int ids_engine_init(const struct ids_engine_config *cfg)
{
    struct ids_load_stats load_stats;
    struct ids_engine_gen *gen;

    ids_engine_cleanup();

    if (cfg == NULL || cfg->rules_file == NULL || cfg->rules_file[0] == '\0') {
        return DPI_SUCCESS;             /* disabled by configuration */
    }
    if (cfg->num_workers == 0) {
        return -DPI_EINVAL;
    }

    if (cfg->vars_file != NULL && cfg->vars_file[0] != '\0') {
        uint32_t ignored = 0;

        g_vars = ids_vars_create();
        if (g_vars == NULL) {
            return -DPI_ENOMEM;
        }
        if (ids_vars_load_snort(g_vars, cfg->vars_file, &ignored) !=
            DPI_SUCCESS) {
            LOG_WARN("IDS rules: cannot use variables from %s, continuing "
                     "without them", cfg->vars_file);
            ids_vars_free(g_vars);
            g_vars = NULL;
        }
    }

    /* Remember what a reload has to reproduce */
    snprintf(g_rules_path, sizeof(g_rules_path), "%s", cfg->rules_file);
    g_stream_enabled = cfg->stream_enabled;
    memset(&g_stream_cfg, 0, sizeof(g_stream_cfg));
    g_stream_cfg.slots = cfg->stream_slots;
    g_stream_cfg.window = (cfg->stream_window_kb > 0)
                              ? cfg->stream_window_kb * 1024
                              : 0;

    g_workers = cfg->num_workers;

    memset(&load_stats, 0, sizeof(load_stats));
    gen = build_generation(&load_stats);
    if (gen == NULL) {
        return -DPI_EINVAL;
    }
    gen->epoch = g_epoch_next++;
    g_gen = gen;

    g_worker_epoch = calloc(g_workers, sizeof(*g_worker_epoch));
    if (ids_pcre_available()) {
        uint32_t i;

        g_pcre_scratch = calloc(g_workers, sizeof(*g_pcre_scratch));
        if (g_pcre_scratch != NULL) {
            for (i = 0; i < g_workers; i++) {
                g_pcre_scratch[i] = ids_pcre_scratch_new();
            }
        } else {
            LOG_WARN("IDS rules: no memory for regex scratch, pcre rules "
                     "will allocate per match");
        }
    }
    g_dedup = calloc((size_t)g_workers * IDS_ENGINE_DEDUP_SLOTS,
                     sizeof(*g_dedup));
    if (g_dedup == NULL) {
        ids_engine_cleanup();
        return -DPI_ENOMEM;
    }
    if (!engine_open_sink(cfg)) {
        LOG_ERROR("IDS rules: cannot open the alert channel, alerts dropped");
        /* Matching still works; alerts are counted as dropped by the sink
         * being absent. Refusing to start would break detection. */
    }

    g_stats.rules_loaded = load_stats.rules_loaded;
    g_stats.rules_capped = load_stats.capped;
    g_stats.app_pool_bytes = 0;
    if (load_stats.capped) {
        /* A partial rule set is a detection gap, not a detail: say so loudly
         * instead of reporting a healthy count of the rules that did fit. */
        LOG_ERROR("IDS rules: rule limit reached (%u loaded) - the rest of "
                  "the file was dropped; raise IDS_MAX_RULES or split the "
                  "feed", load_stats.rules_loaded);
    }
    g_stats.rules_skipped = load_stats.rules_skipped;
    g_stats.options_ignored = load_stats.options_ignored;

    LOG_INFO("IDS rules: %u loaded, %u skipped, %u option(s) ignored, "
             "%u variable(s), channel=%s%s%s",
             load_stats.rules_loaded, load_stats.rules_skipped,
             load_stats.options_ignored, g_vars != NULL ? g_vars->count : 0,
             output_sink_backend_name(cfg->backend),
             g_sink != NULL ? " -> " : "",
             (g_sink != NULL && cfg->dir != NULL) ? cfg->dir : "");
    return DPI_SUCCESS;
}

void ids_engine_cleanup(void)
{
    free_generation(g_gen);
    g_gen = NULL;
    free_generation(g_retired);
    g_retired = NULL;
    ids_vars_free(g_vars);
    g_vars = NULL;
    free(g_worker_epoch);
    g_worker_epoch = NULL;
    g_rules_path[0] = '\0';
    g_stream_enabled = false;
    memset(&g_stream_cfg, 0, sizeof(g_stream_cfg));
    output_sink_destroy(g_sink);
    g_sink = NULL;
    if (g_pcre_scratch != NULL) {
        uint32_t i;

        for (i = 0; i < g_workers; i++) {
            ids_pcre_scratch_free(g_pcre_scratch[i]);
        }
        free(g_pcre_scratch);
        g_pcre_scratch = NULL;
    }
    memset(g_thresholds, 0, sizeof(g_thresholds));
    g_thr_next = 0;
    free(g_dedup);
    g_dedup = NULL;
    g_workers = 0;
    g_dedup_next = 0;
    memset(&g_stats, 0, sizeof(g_stats));
}

/**
 * Free the retired generation once every worker has moved to the current one.
 *
 * A worker acknowledges an epoch at the top of ids_engine_inspect(), i.e. after
 * its previous call returned - so when the last worker acknowledges, nobody can
 * still be inside a match against the old rule set. That is what makes an
 * atomic swap plus a deferred free enough, with no locks or atomics on the
 * per-packet path.
 */
static void reap_retired(void)
{
    uint32_t i;

    if (g_retired == NULL || g_gen == NULL || g_worker_epoch == NULL) {
        return;
    }
    for (i = 0; i < g_workers; i++) {
        if (g_worker_epoch[i] != g_gen->epoch) {
            return;                 /* someone is still on the old set */
        }
    }
    free_generation(g_retired);
    g_retired = NULL;
}

int ids_engine_reload(void)
{
    struct ids_load_stats load_stats;
    struct ids_engine_gen *gen;

    if (g_gen == NULL || g_rules_path[0] == '\0') {
        return -DPI_EINVAL;         /* engine disabled: nothing to reload */
    }

    /* Build the new generation while the workers keep matching the old one:
     * this is the slow part (file I/O, automata) and it touches no shared
     * state. */
    memset(&load_stats, 0, sizeof(load_stats));
    gen = build_generation(&load_stats);
    if (gen == NULL) {
        LOG_ERROR("IDS rules: reload failed, keeping the current rule set");
        return -DPI_EINVAL;
    }
    gen->epoch = g_epoch_next++;

    /* Single pointer store: workers see either the old or the new generation,
     * never a mix of new rules with old pools. */
    if (g_retired != NULL) {
        /* A previous reload is still being drained; try once more now that
         * some time has passed, and keep the newer one as the retiree. */
        reap_retired();
        if (g_retired != NULL) {
            LOG_WARN("IDS rules: previous rule set still in use, dropping the "
                     "older one now");
            free_generation(g_retired);
            g_retired = NULL;
        }
    }
    g_retired = g_gen;
    g_gen = gen;

    g_stats.rules_loaded = load_stats.rules_loaded;
    g_stats.rules_skipped = load_stats.rules_skipped;
    g_stats.options_ignored = load_stats.options_ignored;
    g_stats.rules_capped = load_stats.capped;
    if (load_stats.capped) {
        LOG_ERROR("IDS rules: rule limit reached (%u loaded) - the rest of "
                  "the file was dropped", load_stats.rules_loaded);
    }
    LOG_INFO("IDS rules: reloaded %u rule(s) (%u skipped), %u variable(s)",
             load_stats.rules_loaded, load_stats.rules_skipped,
             g_vars != NULL ? g_vars->count : 0);
    return DPI_SUCCESS;
}

enum ids_verdict ids_engine_last_verdict(uint32_t worker)
{
    if (g_gen == NULL || g_gen->last_verdict == NULL || worker >= g_workers) {
        return IDS_VERDICT_NONE;
    }
    return (enum ids_verdict)g_gen->last_verdict[worker];
}

bool ids_engine_enabled(void)
{
    return g_gen != NULL && g_gen->rules != NULL;
}

/* Everything a match needs, captured once per payload */
struct match_job {
    uint32_t worker;
    uint64_t flow_id;
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t ip_proto;
    bool to_server;
    const char *app_name;
    enum ids_app_proto app_proto;
    uint32_t stream_slot;   /**< Stream slot the providers are keyed by */
    /* Per-direction stream totals (stream_size). The stream table updates
     * this by reference while it feeds, so an emit callback sees totals
     * that include the bytes it is matching. */
    bool sizes_known;
    struct ids_stream_view sizes;
    /* Strongest action any matching rule asked for (enum ids_verdict) */
    uint8_t verdict;
    int alerts;             /**< Alerts emitted for this payload */
};

/** Run the rule set over one buffer and emit at most one alert per rule */
/** Copy a buffer field into a fixed string (truncated, always terminated) */
static void fact_copy(char *dst, size_t cap, const struct ids_buffer_set *set,
                      uint8_t which)
{
    const uint8_t *bytes;
    size_t len;

    dst[0] = '\0';
    if (set == NULL || cap == 0) {
        return;
    }
    bytes = ids_buffer_at(set, which, &len);
    if (bytes == NULL || len == 0) {
        return;
    }
    if (len >= cap) {
        len = cap - 1;
    }
    memcpy(dst, bytes, len);
    dst[len] = '\0';
}

/** Refresh the flow facts from a message's buffers (app-layer pass) */
static void facts_update(struct ids_flow_facts *facts,
                         const struct ids_buffer_set *set)
{
    if (facts == NULL || set == NULL) {
        return;
    }
    fact_copy(facts->method, sizeof(facts->method), set, IDS_BUF_HTTP_METHOD);
    fact_copy(facts->uri, sizeof(facts->uri), set, IDS_BUF_HTTP_URI);
    fact_copy(facts->host, sizeof(facts->host), set, IDS_BUF_HTTP_HOST);
    fact_copy(facts->user_agent, sizeof(facts->user_agent), set,
              IDS_BUF_HTTP_UA);
    fact_copy(facts->status, sizeof(facts->status), set,
              IDS_BUF_HTTP_STAT_CODE);
    fact_copy(facts->content_type, sizeof(facts->content_type), set,
              IDS_BUF_HTTP_CONTENT_TYPE);
    facts->has_http = facts->method[0] != '\0' || facts->uri[0] != '\0' ||
                      facts->host[0] != '\0';

    fact_copy(facts->dns_query, sizeof(facts->dns_query), set,
              IDS_BUF_DNS_QUERY);
    facts->has_dns = facts->dns_query[0] != '\0';

    fact_copy(facts->tls_sni, sizeof(facts->tls_sni), set, IDS_BUF_TLS_SNI);
    fact_copy(facts->tls_subject, sizeof(facts->tls_subject), set,
              IDS_BUF_TLS_CERT_SUBJECT);
    facts->has_tls = facts->tls_sni[0] != '\0' ||
                     facts->tls_subject[0] != '\0';

    facts->valid = facts->has_http || facts->has_dns || facts->has_tls;
}

static uint64_t now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

/** Key the counter the way the rule asked (by_src/by_dst/by_both/by_rule) */
static uint64_t thr_key(const struct ids_threshold *thr,
                        const struct match_job *job)
{
    uint64_t k = (uint64_t)job->src_ip << 32 | job->dst_ip;

    switch (thr->track) {
    case IDS_THR_BY_SRC:
        k = job->src_ip;
        break;
    case IDS_THR_BY_DST:
        k = job->dst_ip;
        break;
    case IDS_THR_BY_BOTH:
        k = ((uint64_t)job->src_ip << 32) | job->dst_ip;
        break;
    default:
        k = 0;
        break;
    }
    return k;
}

/**
 * Should this alert be emitted, given the rule's threshold policy?
 *
 * - limit:     at most `count` alerts per window
 * - threshold: one alert every `count` events
 * - both:      only the first event of a window
 */
static bool threshold_allows(const struct ids_threshold *thr,
                             const struct match_job *job, uint32_t sid)
{
    uint64_t now = now_ms();
    uint64_t key = ((uint64_t)sid << 20) ^ thr_key(thr, job);
    uint32_t i;
    struct ids_thr_slot *slot = NULL;

    if (key == 0) {
        key = 1;                /* 0 means "free entry" */
    }
    for (i = 0; i < IDS_THRESHOLD_SLOTS; i++) {
        struct ids_thr_slot *s = &g_thresholds[i];

        if (s->used && s->key == key) {
            slot = s;
            break;
        }
    }
    if (slot == NULL) {
        slot = &g_thresholds[g_thr_next % IDS_THRESHOLD_SLOTS];
        g_thr_next++;
        slot->used = true;
        slot->key = key;
        slot->count = 0;
        slot->window_start_ms = now;
    } else if (now - slot->window_start_ms >=
               (uint64_t)thr->seconds * 1000ull) {
        slot->window_start_ms = now;
        slot->count = 0;
    }

    slot->count++;
    switch (thr->type) {
    case IDS_THR_LIMIT:
        return slot->count <= thr->count;
    case IDS_THR_THRESHOLD:
        return (slot->count % thr->count) == 0;
    case IDS_THR_BOTH:
    default:
        return slot->count == 1;
    }
}

static int run_match_buffers(struct match_job *job, const uint8_t *payload,
                             size_t len, size_t stream_offset,
                             const struct ids_buffer_set *buffers)
{
    struct ids_match_hit hits[IDS_MAX_ALERTS];
    struct ids_packet pkt;
    struct ids_flow_facts local_facts;
    const struct ids_flow_facts *facts_used = NULL;
    int matched;
    int i;
    int emitted = 0;

    memset(&pkt, 0, sizeof(pkt));
    pkt.payload = payload;
    pkt.len = len;
    pkt.stream_offset = stream_offset;
    pkt.ip_proto = job->ip_proto;
    pkt.src_port = job->src_port;
    pkt.dst_port = job->dst_port;
    pkt.src_ip = job->src_ip;
    pkt.dst_ip = job->dst_ip;
    pkt.direction_known = true;
    pkt.to_server = job->to_server;
    pkt.buffers = buffers;
    pkt.app_proto = (uint8_t)job->app_proto;
    if (buffers == NULL && g_gen != NULL && g_gen->pending != NULL &&
        job->stream_slot != UINT32_MAX && job->stream_slot < g_gen->slots) {
        size_t slot_dir = (size_t)job->stream_slot * 2u +
                          (job->to_server ? 0u : 1u);

        pkt.pending = &g_gen->pending[slot_dir * IDS_CHAIN_PENDING];
        pkt.pending_cap = IDS_CHAIN_PENDING;
        pkt.pending_count = &g_gen->pending_count[slot_dir];
    }
    pkt.stream_sizes_known = job->sizes_known;
    pkt.stream_client_bytes = job->sizes.client_bytes;
    pkt.stream_server_bytes = job->sizes.server_bytes;
    if (g_pcre_scratch != NULL && job->worker < g_workers) {
        pkt.regex_scratch = g_pcre_scratch[job->worker];
    }

    matched = ids_ruleset_match(g_gen->rules, &pkt, hits, IDS_MAX_ALERTS);
    if (matched <= 0) {
        return 0;
    }

    /* App-layer pass: the buffers in hand are the freshest context. Raw pass:
     * fall back to the facts captured when the message was parsed. */
    {
        const struct ids_flow_facts *facts = NULL;

        if (buffers != NULL) {
            memset(&local_facts, 0, sizeof(local_facts));
            facts_update(&local_facts, buffers);
            if (local_facts.valid) {
                facts = &local_facts;
            }
        }
        if (facts == NULL && g_gen != NULL) {
            const struct ids_flow_facts *stored = NULL;

            if (g_gen->facts != NULL && job->stream_slot != UINT32_MAX &&
                job->stream_slot < g_gen->slots) {
                size_t slot_dir = (size_t)job->stream_slot * 2u +
                                  (job->to_server ? 0u : 1u);

                stored = &g_gen->facts[slot_dir];
            } else if (g_gen->datagram_facts != NULL &&
                       job->worker < g_workers) {
                stored = &g_gen->datagram_facts[job->worker];
            }
            if (stored != NULL && stored->valid) {
                facts = stored;
            }
        }
        facts_used = facts;
    }
    for (i = 0; i < matched; i++) {
        char line[512];

        /* The verdict is the strongest action, whatever the alert policy
         * does with the report itself: a drop rule must not be silenced by
         * dedup or threshold. */
        {
            uint8_t want;

            switch (hits[i].action) {
            case IDS_ACTION_DROP:
                want = IDS_VERDICT_DROP;
                break;
            case IDS_ACTION_REJECT:
                want = IDS_VERDICT_REJECT;
                break;
            case IDS_ACTION_PASS:
                want = IDS_VERDICT_PASS;
                break;
            default:
                want = IDS_VERDICT_NONE;
                break;
            }

            if (want > job->verdict) {
                job->verdict = want;
            }
        }
        if (!dedup_first(job->worker, job->flow_id, hits[i].sid)) {
            g_stats.alerts_suppressed++;
            continue;
        }
            if (hits[i].threshold != NULL &&
            !threshold_allows(hits[i].threshold, job, hits[i].sid)) {
            g_stats.alerts_thresholded++;
            continue;
        }
        if (g_sink == NULL) {
            g_stats.alerts++;
            emitted++;
            continue;
        }
        alert_json(line, sizeof(line), job->flow_id, job->src_ip,
                   job->dst_ip, job->src_port, job->dst_port, job->ip_proto,
                   job->to_server, job->app_name, &hits[i], facts_used, len,
                   stream_offset);
        if (line[0] == '\0') {
            continue;
        }
        (void)output_sink_write(g_sink, job->worker, line, strlen(line));
        g_stats.alerts++;
        emitted++;
    }
    return emitted;
}

/**
 * Emit callback: the provider offered this message's buffers, so match them
 * without raw (the caller's raw pass covers the same bytes exactly once).
 */
static int emit_match(void *user, const struct ids_buffer_set *set)
{
    struct match_job *job = user;

    g_stats.app_sets++;
    /* Keep what the alert will want later: the rule that fires may well be
     * a raw-content one, evaluated in a pass that has no buffers. */
    if (g_gen != NULL && job->worker < g_workers) {
        if (g_gen->facts != NULL && job->stream_slot != UINT32_MAX &&
            job->stream_slot < g_gen->slots) {
            size_t slot_dir = (size_t)job->stream_slot * 2u +
                              (job->to_server ? 0u : 1u);

            facts_update(&g_gen->facts[slot_dir], set);
        } else if (g_gen->datagram_facts != NULL) {
            /* No slot: the raw pass of this same packet runs right after, on
             * this worker, so a single record is enough. */
            memset(&g_gen->datagram_facts[job->worker], 0,
                   sizeof(*g_gen->datagram_facts));
            facts_update(&g_gen->datagram_facts[job->worker], set);
        }
    }
    job->alerts += run_match_buffers(job, NULL, 0, 0, set);
    return 0;
}

/** Match the raw bytes of one slice; returns alerts */
static int run_match(struct match_job *job, const uint8_t *payload,
                     size_t len, size_t stream_offset)
{
    return run_match_buffers(job, payload, len, stream_offset, NULL);
}

/**
 * Stream callback: contiguous stream bytes, with their absolute offset.
 *
 * Orientation is decided once here (packet identity belongs to the emitter,
 * not to the provider), and one raw pass follows the provider passes over
 * exactly the same bytes.
 */
static int stream_emit(void *user, bool from_client, const uint8_t *buf,
                       size_t len, size_t stream_offset, size_t new_len)
{
    struct match_job *job = user;
    struct match_job oriented = *job;
    const struct ids_engine_gen *gen = g_gen;
    uint32_t i;
    int alerts;

    g_stats.stream_emits++;
    oriented.alerts = 0;
    if (!from_client) {
        oriented.src_ip = job->dst_ip;
        oriented.dst_ip = job->src_ip;
        oriented.src_port = job->dst_port;
        oriented.dst_port = job->src_port;
        oriented.to_server = false;
    }

    /* Stateful providers: this flow's slot, this direction */
    for (i = 0; i < gen->pool_count; i++) {
        struct ids_app_pool *pool = &gen->pools[i];
        void *slot;

        if (pool->prov->proto != job->app_proto || pool->prov->feed == NULL ||
            job->stream_slot >= pool->slots) {
            continue;
        }
        slot = (uint8_t *)pool->mem +
               ((size_t)job->stream_slot * 2 + (from_client ? 0 : 1)) *
                   pool->slot_size;
        {
            int r = pool->prov->feed(slot, from_client, buf, len, new_len,
                                     emit_match, &oriented);

            if (r < 0) {
                break;
            }
            if (r == IDS_APP_TRUNCATED) {
                g_stats.app_truncated++;
            }
        }
    }

    /* The slot is only known after the feed, so refresh it here: the raw
     * pass keys its chain-continuation table on it. */
    oriented.stream_slot = job->stream_slot;
    alerts = run_match(&oriented, buf, len, stream_offset);
    job->alerts += oriented.alerts + alerts;
    if (oriented.verdict > job->verdict) {
        job->verdict = oriented.verdict;
    }
    return alerts;
}

int ids_engine_inspect(uint32_t worker, uint64_t flow_id,
                       const struct flow_key *key, uint32_t tcp_seq,
                       bool has_seq, uint32_t src_ip, uint32_t dst_ip,
                       uint16_t src_port, uint16_t dst_port, uint8_t ip_proto,
                       bool to_server, const char *app_name,
                       enum ids_app_proto app_proto, const uint8_t *payload,
                       size_t len)
{
    return ids_engine_inspect_v(worker, flow_id, key, tcp_seq, has_seq, src_ip,
                                dst_ip, src_port, dst_port, ip_proto,
                                to_server, app_name, app_proto, payload, len,
                                NULL);
}

int ids_engine_inspect_v(uint32_t worker, uint64_t flow_id,
                         const struct flow_key *key, uint32_t tcp_seq,
                         bool has_seq, uint32_t src_ip, uint32_t dst_ip,
                         uint16_t src_port, uint16_t dst_port,
                         uint8_t ip_proto, bool to_server,
                         const char *app_name, enum ids_app_proto app_proto,
                         const uint8_t *payload, size_t len,
                         enum ids_verdict *verdict)
{
    struct match_job job;
    const struct ids_engine_gen *gen = g_gen;

    if (verdict != NULL) {
        *verdict = IDS_VERDICT_NONE;    /* fail-open by default */
    }
    if (g_gen != NULL && g_gen->last_verdict != NULL && worker < g_workers) {
        /* Cleared before the pass: a packet with no payload, or one that
         * does not reach the matcher, must not inherit the previous verdict */
        g_gen->last_verdict[worker] = IDS_VERDICT_NONE;
    }
    if (gen == NULL || gen->rules == NULL || payload == NULL || len == 0) {
        return 0;
    }
    if (worker >= g_workers) {
        return 0;
    }
    if (len > IDS_ENGINE_MAX_PAYLOAD) {
        len = IDS_ENGINE_MAX_PAYLOAD;
    }

    memset(&job, 0, sizeof(job));
    job.worker = worker;
    job.flow_id = flow_id;
    job.src_ip = src_ip;
    job.dst_ip = dst_ip;
    job.src_port = src_port;
    job.dst_port = dst_port;
    job.ip_proto = ip_proto;
    job.to_server = to_server;
    job.app_name = app_name;
    job.app_proto = app_proto;
    job.stream_slot = UINT32_MAX;

    /* Acknowledge the current generation. Doing it here rather than in a
     * worker loop means every caller (workers, replay, tests) is covered, and
     * the retired rule set is only freed once nobody can be inside a match
     * against it. */
    if (g_worker_epoch != NULL && worker < g_workers &&
        g_worker_epoch[worker] != gen->epoch) {
        g_worker_epoch[worker] = gen->epoch;
        reap_retired();
    }

    g_stats.payloads_inspected++;

    if (gen->stream != NULL && ip_proto == 6 && has_seq && key != NULL) {
        job.sizes_known = true;
        /* TCP: match across segment boundaries via the reassembly table.
         * The feed return is the number of stream bytes, the alert count
         * is collected in the job by the callback. */
        (void)ids_stream_feed(gen->stream, key, to_server, tcp_seq, payload,
                              len, stream_emit, &job, &job.stream_slot,
                              &job.sizes);
        if (verdict != NULL) {
            *verdict = (enum ids_verdict)job.verdict;
        }
        if (g_gen != NULL && g_gen->last_verdict != NULL &&
            worker < g_workers) {
            g_gen->last_verdict[worker] = job.verdict;
        }
        return job.alerts;
    }

    /* Datagram (or non-reassembled) path: a stateless provider parses this
     * message in place; stateful ones need a stream slot and are skipped. */
    {
        const struct ids_app_provider *prov =
            ids_app_provider_for((uint8_t)app_proto);

        if (prov != NULL && prov->slot_size == 0 && prov->feed != NULL) {
            (void)prov->feed(NULL, to_server, payload, len, len,
                             emit_match, &job);
        }
    }

    /* Exactly one raw pass over the bytes, whatever produced buffers above */
    job.alerts += run_match(&job, payload, len, 0);
    if (verdict != NULL) {
        *verdict = (enum ids_verdict)job.verdict;
    }
    if (g_gen != NULL && g_gen->last_verdict != NULL && worker < g_workers) {
        g_gen->last_verdict[worker] = job.verdict;
    }
    return job.alerts;
}


void ids_engine_get_stats(struct ids_engine_stats *out)
{
    struct ids_stream_stats st;
    uint32_t i;

    if (out == NULL) {
        return;
    }
    *out = g_stats;
    if (g_gen != NULL) {
        out->app_pool_bytes = 0;
        for (i = 0; i < g_gen->pool_count; i++) {
            out->app_pool_bytes += (uint64_t)g_gen->pools[i].slots * 2u *
                                   (uint64_t)g_gen->pools[i].slot_size;
        }
    }
    ids_stream_get_stats(g_gen != NULL ? g_gen->stream : NULL, &st);
    out->stream_emits = st.emitted;
    out->stream_gaps = st.gap_skips;
    out->stream_retransmits = st.retransmits;
    out->stream_evictions = st.evictions;
    out->stream_no_slot = st.no_slot;
}
