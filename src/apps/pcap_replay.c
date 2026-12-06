/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * pcap_replay.c - Offline pcap Replay Through the Real Pipeline
 *
 * Feeds a capture file through the same per-packet path as the RX workers
 * (src/dpi/dpi_packet.c), so integration tests and performance baselines
 * do not need a NIC, a capture device or a peer.
 *
 * EAL still has to come up (the pipeline works on rte_mbuf), but headless
 * arguments are supplied by default:
 *   pcap_replay --no-huge -m 256 --no-pci -l 0 -- --pcap file.pcap
 *
 * No port is configured, so nothing touches the network.
 */

#include <getopt.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>

#include "ips/ips_policy.h"

/* IPS dry run: exercise the enforcement path (verdicts, policy, flow
 * blocking) without forwarding anything. Needs no second port, so it is what
 * the integration tests can actually drive. */
static bool g_ips_dry;
static struct ips_policy g_ips_policy;
static uint64_t ips_dropped;
static uint64_t ips_forwarded;

/* SIGHUP asks for a rule reload; the replay loop is the quiesce point */
static volatile sig_atomic_t g_reload_request;

static void replay_signal_handler(int signum)
{
    if (signum == SIGHUP) {
        g_reload_request = 1;
    }
}

#include <time.h>
#include <unistd.h>

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_lcore.h>
#include <rte_mbuf.h>

#include "dpi_const.h"
#include "dpi_errno.h"
#include "common/config.h"
#include "common/log.h"
#include "common/utils.h"
#include "dpi/dpi_engine.h"
#include "dpi/dpi_flow.h"
#include "dpi/dpi_flow_shard.h"
#include "dpi/dpi_packet.h"
#include "dpdk/dpdk_port.h"
#include "dpdk/dpdk_reasm.h"
#include "filexfer/file_detector.h"
#include "metadata/metadata_handler.h"
#include "metadata/metadata_output.h"
#include "audit/audit_output.h"
#include "rules/ids_engine.h"
#include "ips/ips_policy.h"
#include "common/output_sink.h"
#include "pcap/pcap_reader.h"

/* ============================================================================
 * Configuration
 * ============================================================================ */

#define REPLAY_MBUF_POOL     8192
#define REPLAY_MBUF_CACHE    256
#define REPLAY_MBUF_SIZE     2048
#define REPLAY_FLOWS         65536

static dpi_engine_ctx_t *g_dpi_ctx;

/* Audit callback: one record per flow when the table is flushed */
static void replay_audit_flow(struct dpi_flow_entry *flow, void *user)
{
    struct audit_flow_record rec;

    (void)user;

    if (!audit_output_enabled()) {
        return;
    }

    memset(&rec, 0, sizeof(rec));
    rec.flow_id = flow->flow_id;
    memcpy(&rec.key, &flow->key, sizeof(rec.key));
    rec.protocol_id = flow->protocol_id;
    rec.protocol_name = (g_dpi_ctx != NULL && flow->protocol_detected)
                            ? dpi_get_protocol_name(g_dpi_ctx, flow->protocol_id)
                            : NULL;
    rec.tcp_state = flow->tcp_state;
    rec.file_detected = flow->file_detected;
    rec.first_seen = flow->create_time;
    rec.last_seen = flow->last_seen;
    rec.bytes_client = flow->bytes_in;
    rec.bytes_server = flow->bytes_out;
    rec.packets_client = flow->packets_in;
    rec.packets_server = flow->packets_out;

    (void)audit_output_flow(0, &rec);
}

static struct {
    char pcap_file[512];
    char config_file[256];
    uint32_t loops;
    uint64_t limit;      /* 0 = every packet */
    uint32_t pps;        /* 0 = as fast as possible */
    char log_level[16];
    bool file_detection;
    bool metadata;
    bool quiet;
} g_opt = {
    .pcap_file = "",
    .config_file = "config/dpi_engine.conf",
    .loops = 1,
    .limit = 0,
    .pps = 0,
    .log_level = "warn",
    .file_detection = true,
    .metadata = true,
    .quiet = false,
};

/* ============================================================================
 * Statistics
 * ============================================================================ */

#define REPLAY_PROTO_MAX 16

struct replay_stats {
    uint64_t packets;
    uint64_t bytes;
    uint64_t fragments;
    uint64_t dropped_short;
    uint64_t flows_seen;
    struct {
        uint16_t protocol_id;
        uint64_t count;
    } protos[REPLAY_PROTO_MAX];
    uint32_t proto_slots;
};

static void stats_record(struct replay_stats *s,
                         const struct dpi_packet_result *res, uint32_t caplen)
{
    uint32_t i;

    s->packets++;
    s->bytes += caplen;

    if (res->fragment_absorbed) {
        s->fragments++;
        return;
    }
    if (!res->protocol_detected) {
        return;
    }

    for (i = 0; i < s->proto_slots; i++) {
        if (s->protos[i].protocol_id == res->protocol_id) {
            s->protos[i].count++;
            return;
        }
    }
    if (s->proto_slots < REPLAY_PROTO_MAX) {
        s->protos[s->proto_slots].protocol_id = res->protocol_id;
        s->protos[s->proto_slots].count = 1;
        s->proto_slots++;
    }
}

/* ------------------------------------------------------------------ helpers */

static uint64_t now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000);
}

static void usage(const char *prog)
{
    printf("Usage: %s [EAL options] -- [options]\n", prog);
    printf("\nOffline pcap replay through the DPI pipeline (no NIC needed).\n");
    printf("\nOptions:\n");
    printf("  -p, --pcap <file>      Capture file to replay (required)\n");
    printf("  -c, --config <file>    Configuration file (default: %s)\n",
           g_opt.config_file);
    printf("  -l, --loop <N>         Replay the file N times (default: 1)\n");
    printf("  -n, --limit <N>        Stop after N packets (0 = all)\n");
    printf("      --log-level <lvl>  debug/info/warn/error (default: warn)\n");
    printf("      --no-file-detection  Disable file transfer detection\n");
    printf("      --no-metadata        Disable metadata extraction\n");
    printf("  -q, --quiet            Only print the final summary\n");
    printf("\nEAL defaults when none are given:\n");
    printf("  --no-huge -m 256 --no-pci -l 0\n");
}

static int parse_args(int argc, char **argv)
{
    static const struct option opts[] = {
        { "pcap", required_argument, NULL, 'p' },
        { "config", required_argument, NULL, 'c' },
        { "loop", required_argument, NULL, 'l' },
        { "limit", required_argument, NULL, 'n' },
        { "log-level", required_argument, NULL, 'L' },
        { "no-file-detection", no_argument, NULL, 'F' },
        { "no-metadata", no_argument, NULL, 'M' },
        { "pps", required_argument, NULL, 'P' },
        { "quiet", no_argument, NULL, 'q' },
        { "help", no_argument, NULL, 'h' },
        { NULL, 0, NULL, 0 },
    };
    int c;

    /* optind = 0 (not 1): parse_args() runs on a sliced argv, and glibc
     * needs a full reset to re-scan a different array */
    optind = 0;
    while ((c = getopt_long(argc, argv, "p:c:l:n:P:qh", opts, NULL)) != -1) {
        switch (c) {
        case 'p':
            dpi_strlcpy(g_opt.pcap_file, optarg, sizeof(g_opt.pcap_file));
            break;
        case 'c':
            dpi_strlcpy(g_opt.config_file, optarg, sizeof(g_opt.config_file));
            break;
        case 'l':
            g_opt.loops = (uint32_t)strtoul(optarg, NULL, 10);
            if (g_opt.loops == 0) {
                g_opt.loops = 1;
            }
            break;
        case 'n':
            g_opt.limit = strtoull(optarg, NULL, 10);
            break;
        case 'P':
            g_opt.pps = (uint32_t)strtoul(optarg, NULL, 10);
            break;
        case 'L':
            dpi_strlcpy(g_opt.log_level, optarg, sizeof(g_opt.log_level));
            break;
        case 'F':
            g_opt.file_detection = false;
            break;
        case 'M':
            g_opt.metadata = false;
            break;
        case 'q':
            g_opt.quiet = true;
            break;
        default:
            usage(argv[0]);
            return -DPI_EINVAL;
        }
    }

    if (g_opt.pcap_file[0] == '\0') {
        usage(argv[0]);
        return -DPI_EINVAL;
    }

    return DPI_SUCCESS;
}

/**
 * @brief Bring EAL up with headless defaults when the caller passed none
 *
 * Arguments before "--" belong to EAL; everything after it is ours. With
 * no "--", the caller passed no EAL options and the defaults are used.
 */
static int eal_init_headless(int argc, char **argv)
{
    static char *eal_argv[32];
    static char no_huge[] = "--no-huge";
    static char mem[] = "-m";
    static char mem_val[] = "256";
    static char no_pci[] = "--no-pci";
    static char lcores[] = "-l";
    static char lcores_val[] = "0";
    static char prefix[] = "--file-prefix=pcap_replay";
    int eal_argc = 1;
    int i;

    if (argc > 0 && argv[0] != NULL) {
        eal_argv[0] = argv[0];
    } else {
        eal_argv[0] = (char *)"pcap_replay";
    }

    if (argc > 1) {
        for (i = 1; i < argc && eal_argc < (int)(sizeof(eal_argv) /
                                                 sizeof(eal_argv[0])); i++) {
            eal_argv[eal_argc++] = argv[i];
        }
    } else {
        eal_argv[eal_argc++] = no_huge;
        eal_argv[eal_argc++] = mem;
        eal_argv[eal_argc++] = mem_val;
        eal_argv[eal_argc++] = no_pci;
        eal_argv[eal_argc++] = lcores;
        eal_argv[eal_argc++] = lcores_val;
        eal_argv[eal_argc++] = prefix;
    }

    return rte_eal_init(eal_argc, eal_argv);
}

/* --------------------------------------------------------------------- main */

int main(int argc, char **argv)
{
    struct rte_mempool *mbuf_pool = NULL;
    struct file_detector_ctx *file_detector = NULL;
    struct file_detector_config fd_cfg;
    struct dpdk_reasm_table *reasm = NULL;
    struct sharded_flow_table *flow_table = NULL;
    struct dpi_packet_ctx pkt_ctx;
    struct replay_stats stats;
    dpi_engine_config_t dpi_cfg;
    dpi_engine_ctx_t *dpi_ctx = NULL;
    flow_table_config_t flow_cfg;
    log_config_t log_cfg;
    uint8_t *assemble_buf = NULL;
    uint64_t started_ms;
    uint64_t elapsed_ms;
    uint32_t loop;
    int ret;

    /* Split the command line: argv[1..split) is EAL's, the rest is ours.
     * Without a "--" the caller passed no EAL options, so EAL gets the
     * headless defaults and every argument is an application option. */
    {
        static char *app_argv[64];
        int split = argc;
        int app_argc;
        int i;

        for (i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--") == 0) {
                split = i;
                break;
            }
        }

        if (eal_init_headless((split < argc) ? split : 1, argv) < 0) {
            fprintf(stderr, "failed to init DPDK EAL (headless replay needs "
                            "--no-huge; see --help)\n");
            return 1;
        }

        /* getopt expects the program name at index 0, but after a "--" the
         * first application option sits where argv[0] used to be */
        app_argv[0] = (argc > 0) ? argv[0] : (char *)"pcap_replay";
        app_argc = 1;
        for (i = (split < argc) ? split + 1 : 1;
             i < argc && app_argc < (int)(sizeof(app_argv) /
                                          sizeof(app_argv[0]));
             i++) {
            app_argv[app_argc++] = argv[i];
        }

        if (parse_args(app_argc, app_argv) != DPI_SUCCESS) {
            usage(app_argv[0]);
            return 1;
        }
    }

    memset(&log_cfg, 0, sizeof(log_cfg));
    log_cfg.level = log_string_to_level(g_opt.log_level);
    log_cfg.output = g_opt.quiet ? 0 : LOG_OUTPUT_CONSOLE;
    if (!g_opt.quiet) {
        log_init(&log_cfg);
    }

    if (config_init() != DPI_SUCCESS) {
        fprintf(stderr, "failed to init config system\n");
        return 1;
    }
    if (config_load(g_opt.config_file) != DPI_SUCCESS) {
        LOG_WARN("Cannot load %s, using defaults", g_opt.config_file);
    }

    memset(&dpi_cfg, 0, sizeof(dpi_cfg));
    dpi_cfg.detection_tick_resolution = 1000;
    ret = dpi_engine_init(&dpi_cfg, &dpi_ctx);
    if (ret != DPI_SUCCESS) {
        fprintf(stderr, "failed to init DPI engine: %s\n", dpi_strerror(ret));
        return 1;
    }

    if (g_opt.metadata) {
        uint32_t pool_size = config_get_uint("metadata", "state_pool_size",
                                             1000);

        /* Replay is single-threaded: allocated states come from a small
         * pool and are returned as flows expire */
        ret = metadata_handlers_init(pool_size, -1);
        if (ret != DPI_SUCCESS) {
            LOG_WARN("Metadata handlers unavailable: %s", dpi_strerror(ret));
            g_opt.metadata = false;
        } else {
            const char *out_dir = config_get_string("metadata", "output_dir",
                                                    "");

            if (metadata_output_init(out_dir, 1, 0) != DPI_SUCCESS) {
                LOG_WARN("Metadata output disabled");
            }
        }
    }

    g_dpi_ctx = dpi_ctx;
    {
        struct audit_config audit_cfg;

        memset(&audit_cfg, 0, sizeof(audit_cfg));
        audit_cfg.backend = config_get_string("audit", "backend", "");
        audit_cfg.dir = config_get_string("audit", "output_dir", "");
        audit_cfg.rotate_mb = config_get_uint("audit", "rotate_mb", 0);
        audit_cfg.compress = config_get_bool("audit", "compress", false);
        audit_cfg.compress_min_age_s =
            config_get_uint("audit", "compress_min_age_s", 300);
        audit_cfg.syslog_target = config_get_string("audit", "syslog_target", "");
        audit_cfg.syslog_tag = config_get_string("audit", "syslog_tag", "");
        audit_cfg.syslog_facility =
            (int)config_get_uint("audit", "syslog_facility", 16);
        audit_cfg.num_workers = 1;

        if (config_get_bool("audit", "enabled", true) &&
            ((audit_cfg.dir != NULL && audit_cfg.dir[0] != '\0') ||
             (audit_cfg.syslog_target != NULL &&
              audit_cfg.syslog_target[0] != '\0'))) {
            if (audit_output_init(&audit_cfg) != DPI_SUCCESS) {
                LOG_WARN("Flow audit disabled");
            }
        }
    }

    {
        struct ids_engine_config ids_cfg;

        memset(&ids_cfg, 0, sizeof(ids_cfg));
        ids_cfg.rules_file = config_get_string("ids", "rules_file", "");
        ids_cfg.vars_file = config_get_string("ids", "vars_file", "");
        ids_cfg.stream_enabled = config_get_bool("ids", "stream_reassembly",
                                                 true);
        ids_cfg.stream_slots = config_get_uint("ids", "stream_slots", 4096);
        ids_cfg.stream_window_kb =
            config_get_uint("ids", "stream_window_kb", 4);
        ids_cfg.backend = output_sink_backend_parse(
            config_get_string("ids", "backend", "file"));
        ids_cfg.file_prefix = config_get_string("ids", "file_prefix",
                                                "ids_alerts");
        ids_cfg.dir = config_get_string("ids", "output_dir", "");
        ids_cfg.rotate_bytes =
            (uint64_t)config_get_uint("ids", "rotate_mb", 100) * 1024ULL *
            1024ULL;
        ids_cfg.compress = config_get_bool("ids", "compress", false);
        ids_cfg.compress_min_age_s =
            config_get_uint("ids", "compress_min_age_s", 300);
        ids_cfg.syslog_target = config_get_string("ids", "syslog_target", "");
        ids_cfg.syslog_tag = config_get_string("ids", "syslog_tag", "");
        ids_cfg.syslog_facility =
            (int)config_get_uint("ids", "syslog_facility", 16);
        ids_cfg.num_workers = 1;

        if (config_get_bool("ids", "enabled", true) &&
            ids_cfg.rules_file != NULL && ids_cfg.rules_file[0] != '\0') {
            if (ids_engine_init(&ids_cfg) != DPI_SUCCESS) {
                LOG_WARN("IDS rules disabled");
            } else {
                signal(SIGHUP, replay_signal_handler);
                /* IPS enforcement path, dry: memory-and-CPU only, which is
                 * what lets the tests cover sticky flow blocking */
                if (config_get_bool("ips", "enabled", false)) {
                    bool flow_block = config_get_bool("ips", "flow_block",
                                                      true);

                    ips_policy_init(&g_ips_policy, true,
                                    config_get_uint("ips", "tx_fail_limit",
                                                    IPS_TX_FAIL_LIMIT_DEFAULT));
                    dpi_flow_set_enforcement(flow_block);
                    g_ips_dry = true;
                    printf("[replay] ips: dry run, flow_block=%s\n",
                           flow_block ? "on" : "off");
                }
            }
        }
    }

    memset(&flow_cfg, 0, sizeof(flow_cfg));
    flow_cfg.max_flows_per_shard = REPLAY_FLOWS;
    flow_cfg.hash_size_per_shard = REPLAY_FLOWS * 2;
    flow_cfg.num_shards = 1;
    flow_cfg.timeout_tcp = DPI_DEFAULT_FLOW_TIMEOUT;
    flow_cfg.timeout_udp = DPI_UDP_FLOW_TIMEOUT;
    flow_cfg.timeout_icmp = DPI_ICMP_FLOW_TIMEOUT;
    flow_cfg.socket_id = -1;

    flow_table = flow_table_create(&flow_cfg, dpi_ctx);
    if (flow_table == NULL) {
        fprintf(stderr, "failed to create flow table\n");
        return 1;
    }

    mbuf_pool = rte_pktmbuf_pool_create("pcap_replay_pool", REPLAY_MBUF_POOL,
                                        REPLAY_MBUF_CACHE, 0, REPLAY_MBUF_SIZE,
                                        rte_socket_id());
    if (mbuf_pool == NULL) {
        fprintf(stderr, "failed to create mbuf pool: %s\n",
                rte_strerror(rte_errno));
        return 1;
    }

    if (config_get_bool("reasm", "enabled", true)) {
        struct dpdk_reasm_config rcfg = {
            .max_pending = config_get_uint("reasm", "max_pending", 256),
            .byte_budget = config_get_uint("reasm", "byte_budget_mb", 2) *
                           1024 * 1024,
            .max_fragments = config_get_uint("reasm", "max_fragments", 64),
            .timeout_seconds = config_get_uint("reasm", "timeout_seconds", 30),
        };

        reasm = dpdk_reasm_create(&rcfg, -1);
        if (reasm == NULL) {
            LOG_WARN("Fragment reassembly disabled (table allocation failed)");
        } else {
            assemble_buf = calloc(1, DPDK_REASM_OUT_BUF_SIZE);
            if (assemble_buf == NULL) {
                dpdk_reasm_destroy(reasm);
                reasm = NULL;
            }
        }
    }

    if (g_opt.file_detection) {
        memset(&fd_cfg, 0, sizeof(fd_cfg));
        fd_cfg.max_concurrent = DPI_FILE_MAX_CONCURRENT;
        fd_cfg.chunk_size = 32 * 1024;
        fd_cfg.timeout = DPI_FILE_TRANSFER_TIMEOUT;
        fd_cfg.enabled = true;

        /* No IPC context: detection runs, restore messages are skipped */
        if (file_detector_init(&fd_cfg, NULL, &file_detector) != DPI_SUCCESS) {
            LOG_WARN("File detection disabled");
            file_detector = NULL;
        }
    }

    memset(&pkt_ctx, 0, sizeof(pkt_ctx));
    pkt_ctx.flow_table = flow_table;
    pkt_ctx.file_detector = file_detector;
    pkt_ctx.reasm = reasm;
    pkt_ctx.assemble_buf = assemble_buf;
    pkt_ctx.assemble_buf_size = DPDK_REASM_OUT_BUF_SIZE;
    pkt_ctx.worker_id = 0;

    memset(&stats, 0, sizeof(stats));
    started_ms = now_ms();

    for (loop = 0; loop < g_opt.loops; loop++) {
        struct pcap_reader *reader = NULL;
        struct pcap_packet pkt;
        struct dpi_packet_result res;
        bool stop = false;

        ret = pcap_reader_open(g_opt.pcap_file, &reader);
        if (ret != DPI_SUCCESS) {
            fprintf(stderr, "cannot open %s: %s\n", g_opt.pcap_file,
                    dpi_strerror(ret));
            return 1;
        }

        if (loop == 0 && !g_opt.quiet) {
            printf("[replay] %s: linktype=%u\n", g_opt.pcap_file,
                   pcap_reader_linktype(reader));
        }

        while (!stop) {
            struct rte_mbuf *mbuf;

            /* SIGHUP during a replay: same reload path as the live engine */
            if (g_reload_request) {
                g_reload_request = 0;
                if (ids_engine_enabled()) {
                    if (ids_engine_reload() == DPI_SUCCESS) {
                        LOG_INFO("IDS rules reloaded");
                    } else {
                        LOG_WARN("IDS reload failed, keeping previous rules");
                    }
                }
            }
            /* Optional pacing: replay at a realistic rate instead of as fast
             * as the CPU allows (also gives tests a window to signal us). */
            if (g_opt.pps > 0) {
                static uint64_t start_us;
                static uint64_t sent;
                struct timespec ts;
                uint64_t now_us;
                uint64_t due_us;

                clock_gettime(CLOCK_MONOTONIC, &ts);
                now_us = (uint64_t)ts.tv_sec * 1000000ull +
                         (uint64_t)ts.tv_nsec / 1000ull;
                if (start_us == 0) {
                    start_us = now_us;
                }
                due_us = start_us + sent * 1000000ull / g_opt.pps;
                if (due_us > now_us) {
                    usleep((useconds_t)(due_us - now_us));
                }
                sent++;
            }
            ret = pcap_reader_next(reader, &pkt);
            if (ret == -DPI_ENOENT) {
                break; /* EOF */
            }
            if (ret != DPI_SUCCESS) {
                fprintf(stderr, "capture read error: %s\n",
                        dpi_strerror(ret));
                pcap_reader_close(reader);
                return 1;
            }
            if (pkt.caplen == 0) {
                stats.dropped_short++;
                continue;
            }
            if (pkt.caplen > REPLAY_MBUF_SIZE) {
                stats.dropped_short++;
                continue;
            }

            mbuf = rte_pktmbuf_alloc(mbuf_pool);
            if (mbuf == NULL) {
                fprintf(stderr, "mbuf pool exhausted\n");
                pcap_reader_close(reader);
                return 1;
            }

            if (rte_pktmbuf_append(mbuf, pkt.caplen) == NULL) {
                rte_pktmbuf_free(mbuf);
                stats.dropped_short++;
                continue;
            }
            memcpy(rte_pktmbuf_mtod(mbuf, void *), pkt.data, pkt.caplen);

            (void)dpi_packet_process(&pkt_ctx, mbuf, &res);
            if (g_ips_dry) {
                enum ids_verdict v = (enum ids_verdict)res.ips_verdict;

                bool block = (v == IDS_VERDICT_DROP ||
                              v == IDS_VERDICT_REJECT);

                switch (ips_policy_decide(&g_ips_policy, block)) {
                case IPS_ACTION_DROP:
                    ips_dropped++;
                    break;
                default:
                    ips_forwarded++;
                    break;
                }
            }
            stats_record(&stats, &res, pkt.caplen);
            rte_pktmbuf_free(mbuf);

            if (g_opt.limit != 0 && stats.packets >= g_opt.limit) {
                stop = true;
            }
        }

        pcap_reader_close(reader);
    }

    /* Expire every flow so per-flow metadata has a chance to flush and
     * file transfers get closed */
    (void)flow_table_check_timeouts(flow_table, 0, time(NULL) + 3600,
                                    replay_audit_flow, NULL);
    metadata_output_flush(0);
    if (audit_output_enabled()) {
        struct audit_stats as;

        audit_output_flush();
        audit_output_get_stats(&as);
        printf("[replay] audit: %llu flow record(s) written\n",
               (unsigned long long)as.flows_written);
        audit_output_cleanup();
    }

    if (ids_engine_enabled()) {
        struct ids_engine_stats is;

        ids_engine_get_stats(&is);
        if (g_ips_dry) {
            printf("[replay] ips: would drop %llu, forward %llu, "
                   "blocked flows %llu\n",
                   (unsigned long long)ips_dropped,
                   (unsigned long long)ips_forwarded,
                   (unsigned long long)dpi_flow_blocked_count());
            dpi_flow_set_enforcement(false);
        }
        printf("[replay] ids: %llu alert(s) from %u rule(s) "
               "(%u skipped, %llu suppressed)\n",
               (unsigned long long)is.alerts, is.rules_loaded,
               is.rules_skipped, (unsigned long long)is.alerts_suppressed);
        ids_engine_cleanup();
    }

    elapsed_ms = now_ms() - started_ms;

    printf("[replay] packets=%llu bytes=%llu fragments=%llu short=%llu "
           "flows_active=%u elapsed_ms=%llu pps=%llu\n",
           (unsigned long long)stats.packets,
           (unsigned long long)stats.bytes,
           (unsigned long long)stats.fragments,
           (unsigned long long)stats.dropped_short,
           flow_table_count(flow_table),
           (unsigned long long)elapsed_ms,
           (unsigned long long)((elapsed_ms > 0)
                                    ? (stats.packets * 1000ull) / elapsed_ms
                                    : stats.packets));

    if (file_detector != NULL) {
        uint64_t started = 0, completed = 0, failed = 0, fbytes = 0;

        file_detector_get_stats(file_detector, &started, &completed, &failed,
                                &fbytes);
        printf("[replay] files: started=%llu completed=%llu failed=%llu "
               "bytes=%llu\n", (unsigned long long)started,
               (unsigned long long)completed, (unsigned long long)failed,
               (unsigned long long)fbytes);
    }

    if (stats.proto_slots > 0) {
        uint32_t i;

        printf("[replay] protocols:");
        for (i = 0; i < stats.proto_slots; i++) {
            printf(" %s=%llu",
                   dpi_get_protocol_name(dpi_ctx, stats.protos[i].protocol_id),
                   (unsigned long long)stats.protos[i].count);
        }
        printf("\n");
    }

    /* Cleanup (reverse order) */
    if (file_detector != NULL) {
        file_detector_cleanup(file_detector);
    }
    if (assemble_buf != NULL) {
        free(assemble_buf);
    }
    if (reasm != NULL) {
        dpdk_reasm_destroy(reasm);
    }
    flow_table_destroy(flow_table);
    rte_mempool_free(mbuf_pool);
    if (g_opt.metadata) {
        metadata_output_cleanup();
        metadata_handlers_cleanup();
    }
    dpi_engine_cleanup(dpi_ctx);
    config_cleanup();
    if (!g_opt.quiet) {
        log_cleanup();
    }
    rte_eal_cleanup();

    return 0;
}
