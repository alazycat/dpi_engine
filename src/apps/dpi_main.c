/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpi_main.c - DPI Main Process Entry Point (Multi-Core)
 *
 * Architecture:
 *   - Primary process creates sharded flow table and multi-ring IPC
 *   - Worker cores process packets from dedicated RX queues
 *   - RSS hardware distributes flows to specific cores (lock-free)
 *   - File restore runs on dedicated core, polls all IPC rings
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <getopt.h>

#include <rte_eal.h>
#include <rte_lcore.h>

#include <ndpi/ndpi_protocol_ids.h>

#include "dpi_const.h"
#include "dpi_errno.h"
#include "common/log.h"
#include "common/config.h"
#include "common/utils.h"
#include "dpdk/dpdk_port.h"
#include "dpdk/dpdk_mbuf.h"
#include "dpdk/dpdk_reasm.h"
#include "dpi/dpi_engine.h"
#include "dpi/dpi_flow.h"
#include "dpi/dpi_flow_shard.h"
#include "dpi/dpi_packet.h"
#include "ips/ips_policy.h"
#include "ips/ips_reset.h"
#include "filexfer/file_detector.h"
#include "ipc/ipc_ring.h"
#include "ipc/ipc_msg.h"
#include "metadata/metadata_handler.h"
#include "metadata/metadata_output.h"
#include "common/output_sink.h"
#include "rules/ids_engine.h"
#include "audit/audit_output.h"

/* Global state */
static volatile int g_running = 1;
/* SIGHUP asks for a rule reload; the main lcore does the work between
 * sleeps, where no worker is inside a decision about which set to use. */
static volatile sig_atomic_t g_reload_request;

/* Configuration defaults */
#define DEFAULT_NUM_WORKERS     4
#define DEFAULT_FLOWS_PER_CORE  250000
#define DEFAULT_HASH_SIZE       (DEFAULT_FLOWS_PER_CORE * 2)

/* Application configuration */
static struct {
    char config_file[256];
    char log_path[256];
    log_level_t log_level;
    uint32_t num_workers;
} g_app_config = {
    .config_file = "config/dpi_engine.conf",
    .log_path = "",
    .log_level = LOG_LEVEL_INFO,
    .num_workers = DEFAULT_NUM_WORKERS,
};

/* Inline mode state. `[ips] enabled = false` (the default) keeps both NULL,
 * which is what makes this binary a sensor unless somebody says otherwise. */
static struct ips_policy g_ips_policy;
static bool g_ips_active;
static struct dpdk_port_ctx *g_egress_ctx;

/* Worker thread context */
struct worker_context {
    uint32_t worker_id;
    struct dpdk_port_ctx *port_ctx;
    struct sharded_flow_table *flow_table;
    struct ipc_multi_ctx *ipc_ctx;
    struct file_detector_ctx *file_detector;
    struct dpdk_reasm_table *reasm;   /**< NULL = reassembly disabled */
    uint8_t *assemble_buf;            /**< Assembled-datagram scratch */
    struct dpi_packet_ctx pkt;        /**< Shared per-packet pipeline */
    dpi_engine_ctx_t *dpi_ctx;        /**< For protocol name resolution */
    /* Inline mode (IPS): egress port and the drop policy. Both NULL/false in
     * the default bypass mode, which is what keeps this a sensor. */
    struct dpdk_port_ctx *egress_ctx;
    struct ips_policy *policy;
    bool send_resets;                 /**< answer reject rules with a reset */
};

/* Flow timeout callback: abort in-progress transfers and notify the
 * file restore process so partial files can be finalized. The entry
 * is still valid when this runs. */
/* Emit one audit line for a flow that is about to be destroyed */
static void worker_audit_flow(struct worker_context *wctx,
                              struct dpi_flow_entry *flow)
{
    struct audit_flow_record rec;

    if (!audit_output_enabled()) {
        return;
    }

    memset(&rec, 0, sizeof(rec));
    rec.flow_id = flow->flow_id;
    memcpy(&rec.key, &flow->key, sizeof(rec.key));
    rec.protocol_id = flow->protocol_id;
    rec.protocol_name = (wctx->dpi_ctx != NULL && flow->protocol_detected)
                            ? dpi_get_protocol_name(wctx->dpi_ctx,
                                                    flow->protocol_id)
                            : NULL;
    rec.tcp_state = flow->tcp_state;
    rec.file_detected = flow->file_detected;
    rec.first_seen = flow->create_time;
    rec.last_seen = flow->last_seen;
    rec.bytes_client = flow->bytes_in;
    rec.bytes_server = flow->bytes_out;
    rec.packets_client = flow->packets_in;
    rec.packets_server = flow->packets_out;

    if (audit_output_flow(wctx->worker_id, &rec) != DPI_SUCCESS) {
        LOG_DEBUG("Audit: record dropped for flow %lu",
                  (unsigned long)flow->flow_id);
    }
}

/* Shutdown flush: audit only, no IPC side effects */
static void worker_flush_audit(struct dpi_flow_entry *flow, void *user_data)
{
    worker_audit_flow((struct worker_context *)user_data, flow);
}

static void worker_on_flow_timeout(struct dpi_flow_entry *flow, void *user_data)
{
    struct worker_context *wctx = (struct worker_context *)user_data;
    struct ipc_ctx *ring;
    struct ipc_msg_flow_expire msg;

    /* The audit trail is independent of the restore pipeline: it is written
     * even when IPC is unavailable */
    worker_audit_flow(wctx, flow);

    if (wctx->file_detector != NULL) {
        file_detector_flow_end(wctx->file_detector, wctx->worker_id, flow);
    }

    if (wctx->ipc_ctx != NULL) {
        ring = ipc_multi_ring_get(wctx->ipc_ctx, wctx->worker_id);
        if (ring != NULL) {
            ipc_msg_flow_expire_init(&msg, flow->flow_id, flow->flow_id,
                                      &flow->key, 0);
            if (ipc_ring_send(ring, &msg.hdr, 100) != DPI_SUCCESS) {
                LOG_WARN("Failed to send flow expire: flow_id=%lu",
                         (unsigned long)flow->flow_id);
            }
        }
    }
}

/* Signal handler */
static void signal_handler(int signum)
{
    if (signum == SIGHUP) {
        g_reload_request = 1;
        return;
    }
    if (signum == SIGINT || signum == SIGTERM) {
        LOG_INFO("Received signal %d, shutting down...", signum);
        g_running = 0;
    }
}

/* Print usage */
static void print_usage(const char *prog)
{
    printf("Usage: %s [DPDK EAL options] -- [options]\n", prog);
    printf("\nDPI Engine - High Performance Deep Packet Inspection\n");
    printf("\nOptions:\n");
    printf("  -c, --config <file>     Configuration file (default: %s)\n",
           g_app_config.config_file);
    printf("  -l, --log-level <lvl>   Log level: debug/info/warn/error\n");
    printf("  -o, --log-path <dir>    Log directory path\n");
    printf("  -n, --num-workers <N>   Number of worker cores (default: %u)\n",
           g_app_config.num_workers);
    printf("  -v, --version           Show version\n");
    printf("  -h, --help              Show this help\n");
}

/* Parse command line arguments */
static int parse_args(int argc, char **argv)
{
    static struct option long_options[] = {
        {"config",      required_argument, 0, 'c'},
        {"log-level",   required_argument, 0, 'l'},
        {"log-path",    required_argument, 0, 'o'},
        {"num-workers", required_argument, 0, 'n'},
        {"version",     no_argument,       0, 'v'},
        {"help",        no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };
    int opt;

    while ((opt = getopt_long(argc, argv, "c:l:o:n:vh", long_options, NULL)) != -1) {
        switch (opt) {
        case 'c':
            dpi_strlcpy(g_app_config.config_file, optarg,
                        sizeof(g_app_config.config_file));
            break;
        case 'l':
            g_app_config.log_level = log_string_to_level(optarg);
            break;
        case 'o':
            dpi_strlcpy(g_app_config.log_path, optarg,
                        sizeof(g_app_config.log_path));
            break;
        case 'n':
            g_app_config.num_workers = atoi(optarg);
            if (g_app_config.num_workers < 1 ||
                g_app_config.num_workers > IPC_MAX_WORKERS) {
                fprintf(stderr, "Invalid num-workers: %s (1-%u)\n",
                        optarg, IPC_MAX_WORKERS);
                return -DPI_EINVAL;
            }
            break;
        case 'v':
            printf("DPI Engine version %s\n", DPI_VERSION_STRING);
            exit(0);
        case 'h':
            print_usage(argv[0]);
            exit(0);
        default:
            print_usage(argv[0]);
            return -DPI_EINVAL;
        }
    }

    return DPI_SUCCESS;
}

/* Worker thread main loop */
/**
 * Answer a rejected flow with a TCP reset.
 *
 * Built from the offending packet's own headers (swapped), so no flow state is
 * needed. Allocation comes from the egress port's pool; any failure is counted
 * and ignored - failing to notify must never disturb the block itself.
 */
static void worker_send_reset(struct worker_context *ctx,
                              struct rte_mbuf *mbuf)
{
    struct dpi_pkt_info info;
    struct ips_reset_params rp;
    struct rte_mempool *pool;
    struct rte_mbuf *rst;
    uint8_t *frame;
    size_t len;
    const struct rte_ether_hdr *eth;

    if (ctx == NULL || ctx->policy == NULL || ctx->egress_ctx == NULL ||
        mbuf == NULL) {
        return;
    }
    if (dpi_mbuf_parse(mbuf, &info) != DPI_SUCCESS ||
        info.ip_proto != 6 || info.l3_proto != 4) {
        return;                     /* only IPv4/TCP is answerable for now */
    }
    pool = dpdk_port_mbuf_pool(ctx->egress_ctx);
    if (pool == NULL) {
        return;
    }
    rst = rte_pktmbuf_alloc(pool);
    if (rst == NULL) {
        return;
    }
    eth = info.eth_hdr;

    memset(&rp, 0, sizeof(rp));
    /* Answer the sender: every field is the offending packet's, swapped */
    rp.eth_src = eth->dst_addr.addr_bytes;
    rp.eth_dst = eth->src_addr.addr_bytes;
    rp.src_ip = info.dst_ip.v4;
    rp.dst_ip = info.src_ip.v4;
    rp.src_port = info.dst_port;
    rp.dst_port = info.src_port;
    rp.seq = info.tcp_seq + info.payload_len;
    rp.ack = info.tcp_seq;
    rp.ack_valid = true;
    rp.ttl = info.ip_ttl;

    frame = rte_pktmbuf_mtod(rst, uint8_t *);
    len = ips_reset_build_tcp(&rp, frame,
                              rte_pktmbuf_tailroom(rst));
    if (len == 0) {
        rte_pktmbuf_free(rst);
        return;
    }
    rte_pktmbuf_append(rst, (uint16_t)len);
    if (dpdk_tx_burst(ctx->egress_ctx, ctx->worker_id, &rst, 1) != 1) {
        rte_pktmbuf_free(rst);      /* the driver did not take it */
    }
}

static int worker_loop(void *arg)
{
    struct worker_context *ctx = (struct worker_context *)arg;
    struct rte_mbuf *mbufs[DPI_DEFAULT_BURST_SIZE];
    struct rte_mbuf *tx_buf[DPI_DEFAULT_BURST_SIZE];
    uint16_t tx_n;
    uint16_t nb_rx;
    uint16_t i;
    uint64_t last_cleanup = 0;
    uint64_t now;
    uint64_t packets_processed = 0;
    uint64_t last_stats_time = 0;

    LOG_INFO("Worker %u started on lcore %u",
             ctx->worker_id, rte_lcore_id());

    while (g_running) {
        tx_n = 0;
        /* Receive packets from dedicated RX queue */
        nb_rx = dpdk_rx_burst(ctx->port_ctx, ctx->worker_id,
                              mbufs, DPI_DEFAULT_BURST_SIZE);
        if (nb_rx == 0) {
            usleep(1000);
            continue;
        }

        /* Process each packet through the shared pipeline (also used by
         * the offline pcap replay, so both stay identical) */
        for (i = 0; i < nb_rx; i++) {
            enum ips_action action = IPS_ACTION_FORWARD;
            struct dpi_packet_result res;

            memset(&res, 0, sizeof(res));
            if (dpi_packet_process(&ctx->pkt, mbufs[i], &res) == DPI_SUCCESS) {
                packets_processed++;
            }
            if (ctx->policy != NULL) {
                enum ids_verdict v = (enum ids_verdict)res.ips_verdict;
                bool block = (v == IDS_VERDICT_DROP ||
                              v == IDS_VERDICT_REJECT);

                if (v == IDS_VERDICT_REJECT && ctx->send_resets &&
                    ips_policy_send_reset(ctx->policy, true)) {
                    worker_send_reset(ctx, mbufs[i]);
                }
                action = ips_policy_decide(ctx->policy, block);
            }
            if (action == IPS_ACTION_DROP) {
                rte_pktmbuf_free(mbufs[i]);     /* blocked, never queued */
                continue;
            }
            if (ctx->egress_ctx != NULL) {
                tx_buf[tx_n++] = mbufs[i];      /* freed by the TX path */
            } else {
                rte_pktmbuf_free(mbufs[i]);
            }
        }

        if (ctx->egress_ctx != NULL && tx_n > 0) {
            uint16_t sent = dpdk_tx_burst(ctx->egress_ctx, ctx->worker_id,
                                          (struct rte_mbuf **)tx_buf, tx_n);
            uint16_t j;
            /* Fail-open accounting: whatever the driver refused is freed and
             * counted; the policy stops dropping if this keeps happening. */
            for (j = sent; j < tx_n; j++) {
                rte_pktmbuf_free(tx_buf[j]);
            }
            if (ctx->policy != NULL) {
                ips_policy_tx_result(ctx->policy, tx_n, sent);
            }
        }

        /* Periodic cleanup */
        now = dpi_mono_ms();
        if (now - last_cleanup > DPI_CLEANUP_INTERVAL * 1000) {
            uint32_t timed_out = flow_table_check_timeouts(ctx->flow_table,
                                                            ctx->worker_id,
                                                            time(NULL),
                                                            worker_on_flow_timeout,
                                                            ctx);
            if (timed_out > 0) {
                LOG_DEBUG("Worker %u: timed out %u flows",
                          ctx->worker_id, timed_out);
            }

            /* Expire incomplete reassembly tasks (per-worker table) */
            if (ctx->reasm != NULL) {
                dpdk_reasm_check_timeouts(ctx->reasm, time(NULL));
            }

            last_cleanup = now;
        }

        /* Periodic statistics */
        if (now - last_stats_time > DPI_STATS_INTERVAL * 1000) {
            uint32_t rx_pps = packets_processed / DPI_STATS_INTERVAL;
            LOG_INFO("Worker %u: %u pps, %u active flows",
                     ctx->worker_id, rx_pps,
                     flow_table_count(ctx->flow_table));
            packets_processed = 0;
            last_stats_time = now;

            /* Periodically drain the worker's metadata JSONL channel */
            metadata_output_flush(ctx->worker_id);
        }
    }

    LOG_INFO("Worker %u stopped", ctx->worker_id);

    return 0;
}

/* File restore messages are consumed exclusively by the secondary
 * process (file_restore_main) which attaches to the same rings; the
 * primary must not dequeue them. */

int main(int argc, char **argv)
{
    int ret;
    uint32_t i;
    uint32_t lcore_id;
    dpdk_port_config_t port_config = {0};
    dpdk_port_ctx_t *port_ctx = NULL;
    dpi_engine_config_t dpi_config = {0};
    dpi_engine_ctx_t *dpi_ctx = NULL;
    flow_table_config_t flow_config = {0};
    flow_table_t *flow_table = NULL;
    ipc_ring_config_t ipc_config = {0};
    ipc_multi_ctx_t *ipc_ctx = NULL;
    struct file_detector_ctx *file_detector = NULL;
    struct file_detector_config fd_config = {0};
    log_config_t log_config = {0};
    struct worker_context *worker_ctxs = NULL;

    /* Setup signal handlers */
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    signal(SIGHUP, signal_handler);

    /* Initialize DPDK EAL */
    ret = dpdk_eal_init(&argc, &argv);
    if (ret != DPI_SUCCESS) {
        fprintf(stderr, "Failed to initialize DPDK: %s\n", dpi_strerror(ret));
        return 1;
    }

    /* Parse application arguments */
    ret = parse_args(argc, argv);
    if (ret != DPI_SUCCESS) {
        dpdk_eal_cleanup();
        return 1;
    }

    /* Initialize logging */
    log_config.level = g_app_config.log_level;
    log_config.output = LOG_OUTPUT_CONSOLE;
    if (g_app_config.log_path[0] != '\0') {
        log_config.output |= LOG_OUTPUT_FILE;
        dpi_strlcpy(log_config.log_path, g_app_config.log_path,
                    sizeof(log_config.log_path));
    }

    ret = log_init(&log_config);
    if (ret != DPI_SUCCESS) {
        fprintf(stderr, "Failed to initialize logging\n");
        dpdk_eal_cleanup();
        return 1;
    }

    LOG_INFO("DPI Engine v%s starting...", DPI_VERSION_STRING);
    LOG_INFO("Configuration: %u worker cores", g_app_config.num_workers);

    /* Load configuration */
    ret = config_init();
    if (ret != DPI_SUCCESS) {
        LOG_ERROR("Failed to initialize config system");
        log_cleanup();
        dpdk_eal_cleanup();
        return 1;
    }

    ret = config_load(g_app_config.config_file);
    if (ret != DPI_SUCCESS) {
        LOG_WARN("Failed to load config file, using defaults");
    }

    /* Override config from command line */
    g_app_config.num_workers = config_get_uint("dpi", "num_workers",
                                                g_app_config.num_workers);

    /* Initialize DPI engine */
    dpi_config.detection_tick_resolution = 1000;
    ret = dpi_engine_init(&dpi_config, &dpi_ctx);
    if (ret != DPI_SUCCESS) {
        LOG_ERROR("Failed to initialize DPI engine: %s", dpi_strerror(ret));
        config_cleanup();
        log_cleanup();
        dpdk_eal_cleanup();
        return 1;
    }

    /* Initialize metadata handlers BEFORE the flow table: shards
     * pre-allocate per-flow metadata state based on registered handlers */
    {
        uint32_t state_pool_size = config_get_uint("metadata", "state_pool_size", 50000);
        ret = metadata_handlers_init(state_pool_size, -1);
        if (ret != DPI_SUCCESS) {
            LOG_WARN("Failed to initialize metadata handlers: %s", dpi_strerror(ret));
        }
    }

    /* Structured metadata output (optional): one JSONL file per worker */
    {
        const char *meta_out_dir = config_get_string("metadata", "output_dir", "");
        const char *meta_backend = config_get_string("metadata",
                                                     "output_backend", "");
        uint64_t rotate_bytes =
            (uint64_t)config_get_uint("metadata", "output_rotate_mb", 0) *
            1024ULL * 1024ULL;
        enum output_backend backend = output_sink_backend_parse(meta_backend);

        /* Backend and compression are read at init: configure first */
        metadata_output_set_compress(
            config_get_bool("metadata", "output_compress", false));
        metadata_output_set_backend(
            backend, config_get_string("metadata", "syslog_target", ""),
            config_get_string("metadata", "syslog_tag", ""),
            (int)config_get_uint("metadata", "syslog_facility", 16));

        if ((meta_out_dir == NULL || meta_out_dir[0] == '\0') &&
            backend != OUTPUT_BACKEND_SYSLOG) {
            /* Not configured: stay disabled */
        } else {
            ret = metadata_output_init(meta_out_dir, g_app_config.num_workers,
                                       rotate_bytes);
            if (ret != DPI_SUCCESS) {
                LOG_WARN("Metadata output disabled: cannot open %s",
                         (meta_out_dir != NULL && meta_out_dir[0] != '\0')
                             ? meta_out_dir
                             : "syslog");
            }
        }
    }

    /* IDS rules (Snort/Suricata subset) applied to each inspected payload */
    {
        struct ids_engine_config ids_cfg;
        const char *backend_name = config_get_string("ids", "backend", "file");

        memset(&ids_cfg, 0, sizeof(ids_cfg));
        ids_cfg.rules_file = config_get_string("ids", "rules_file", "");
        ids_cfg.vars_file = config_get_string("ids", "vars_file", "");
        ids_cfg.stream_enabled = config_get_bool("ids", "stream_reassembly",
                                                 true);
        ids_cfg.stream_slots = config_get_uint("ids", "stream_slots", 4096);
        ids_cfg.stream_window_kb =
            config_get_uint("ids", "stream_window_kb", 4);
        ids_cfg.backend = output_sink_backend_parse(backend_name);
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
        ids_cfg.num_workers = g_app_config.num_workers;

        if (config_get_bool("ids", "enabled", true) &&
            ids_cfg.rules_file != NULL && ids_cfg.rules_file[0] != '\0') {
            ret = ids_engine_init(&ids_cfg);
            if (ret != DPI_SUCCESS) {
                LOG_WARN("IDS rules disabled: %s", dpi_strerror(ret));
            }
        }
    }

    /* Flow audit trail (independent of the detection outputs) */
    {
        struct audit_config audit_cfg;

        memset(&audit_cfg, 0, sizeof(audit_cfg));
        audit_cfg.backend = config_get_string("audit", "backend", "");
        audit_cfg.dir = config_get_string("audit", "output_dir", "");
        audit_cfg.syslog_target = config_get_string("audit", "syslog_target", "");
        audit_cfg.syslog_tag = config_get_string("audit", "syslog_tag", "");
        audit_cfg.syslog_facility = (int)config_get_uint("audit",
                                                         "syslog_facility", 16);
        audit_cfg.rotate_mb = config_get_uint("audit", "rotate_mb", 100);
        audit_cfg.compress = config_get_bool("audit", "compress", false);
        audit_cfg.compress_min_age_s =
            config_get_uint("audit", "compress_min_age_s", 300);
        audit_cfg.num_workers = g_app_config.num_workers;

        if (config_get_bool("audit", "enabled", true) &&
            ((audit_cfg.dir != NULL && audit_cfg.dir[0] != '\0') ||
             (audit_cfg.syslog_target != NULL &&
              audit_cfg.syslog_target[0] != '\0'))) {
            ret = audit_output_init(&audit_cfg);
            if (ret != DPI_SUCCESS) {
                LOG_WARN("Flow audit disabled: %s", dpi_strerror(ret));
            }
        }
    }

    /* Initialize sharded flow table */
    flow_config.max_flows_per_shard = config_get_uint("dpi", "max_flows_per_core",
                                                       DEFAULT_FLOWS_PER_CORE);
    flow_config.hash_size_per_shard = flow_config.max_flows_per_shard * 2;
    flow_config.num_shards = g_app_config.num_workers;
    flow_config.timeout_tcp = config_get_uint("dpi", "flow_timeout",
                                               DPI_DEFAULT_FLOW_TIMEOUT);
    flow_config.timeout_udp = DPI_UDP_FLOW_TIMEOUT;
    flow_config.timeout_icmp = DPI_ICMP_FLOW_TIMEOUT;
    flow_config.socket_id = -1;

    flow_table = flow_table_create(&flow_config, dpi_ctx);
    if (flow_table == NULL) {
        LOG_ERROR("Failed to create flow table");
        dpi_engine_cleanup(dpi_ctx);
        config_cleanup();
        log_cleanup();
        dpdk_eal_cleanup();
        return 1;
    }

    LOG_INFO("Flow table created: %u shards, %u flows/shard",
             flow_config.num_shards, flow_config.max_flows_per_shard);

    /* Initialize multi-ring IPC */
    if (config_get_bool("file_restore", "enabled", true)) {
        ipc_config.num_workers = g_app_config.num_workers;
        ipc_config.ring_size = config_get_uint("ipc", "ring_size", DPI_IPC_RING_SIZE);
        ipc_config.socket_id = -1;

        ret = ipc_multi_ring_init_primary(&ipc_config, &ipc_ctx);
        if (ret != DPI_SUCCESS) {
            LOG_WARN("Failed to initialize multi-ring IPC: %s", dpi_strerror(ret));
        } else {
            fd_config.max_concurrent = DPI_FILE_MAX_CONCURRENT;
            fd_config.chunk_size = 32 * 1024;
            fd_config.timeout = DPI_FILE_TRANSFER_TIMEOUT;
            fd_config.enabled = true;

            ret = file_detector_init(&fd_config, ipc_ctx, &file_detector);
            if (ret != DPI_SUCCESS) {
                LOG_WARN("Failed to initialize file detector: %s", dpi_strerror(ret));
            }
        }

        LOG_INFO("IPC initialized: %u worker rings", ipc_config.num_workers);
    }

    /* Initialize DPDK port with multiple RX queues */
    port_config.port_id = config_get_uint("dpdk", "port_id", 0);
    port_config.nb_rx_queues = g_app_config.num_workers;
    port_config.nb_tx_queues = config_get_uint("dpdk", "nb_tx_queues", 1);
    port_config.rx_desc = config_get_uint("dpdk", "rx_desc", DPI_DEFAULT_RX_DESC);
    port_config.tx_desc = config_get_uint("dpdk", "tx_desc", DPI_DEFAULT_TX_DESC);
    port_config.mbuf_pool_size = config_get_uint("dpdk", "mbuf_pool_size",
                                                  DPI_DEFAULT_MEMPOOL_SIZE);
    port_config.mbuf_cache_size = config_get_uint("dpdk", "mbuf_cache_size",
                                                    DPI_DEFAULT_CACHE_SIZE);
    port_config.mbuf_data_size = config_get_uint("dpdk", "mbuf_data_size",
                                                   DPI_DEFAULT_MBUF_SIZE);
    port_config.socket_id = -1;
    port_config.promiscuous = true;
    port_config.rss_enable = true;

    ret = dpdk_port_init(&port_config, &port_ctx);
    if (ret != DPI_SUCCESS) {
        LOG_ERROR("Failed to initialize port: %s", dpi_strerror(ret));
        if (ipc_ctx) ipc_multi_ring_cleanup(ipc_ctx);
        flow_table_destroy(flow_table);
        dpi_engine_cleanup(dpi_ctx);
        config_cleanup();
        log_cleanup();
        dpdk_eal_cleanup();
        return 1;
    }

    /* Start port */
    ret = dpdk_port_start(port_ctx);
    if (ret != DPI_SUCCESS) {
        LOG_ERROR("Failed to start port: %s", dpi_strerror(ret));
        dpdk_port_close(port_ctx);
        if (ipc_ctx) ipc_multi_ring_cleanup(ipc_ctx);
        flow_table_destroy(flow_table);
        dpi_engine_cleanup(dpi_ctx);
        config_cleanup();
        log_cleanup();
        dpdk_eal_cleanup();
        return 1;
    }

    /* Inline mode: a second port to forward to. Enabled only when the
     * operator asked for it and both ports are configured; any failure here
     * leaves the process a sensor rather than an inline hop that cannot
     * forward. */
    {
        bool want_ips = config_get_bool("ips", "enabled", false);
        uint32_t ingress = config_get_uint("ips", "ingress_port",
                                           config_get_uint("dpdk", "port_id", 0));
        uint32_t egress = config_get_uint("ips", "egress_port", UINT32_MAX);

        g_ips_active = false;
        if (want_ips && egress == UINT32_MAX) {
            LOG_ERROR("IPS enabled but [ips] egress_port is not set: staying "
                      "in bypass mode");
        } else if (want_ips && egress == ingress) {
            LOG_ERROR("IPS needs two ports (ingress %u == egress %u): staying "
                      "in bypass mode", ingress, egress);
        } else if (want_ips) {
            struct dpdk_port_config ecfg;

            memset(&ecfg, 0, sizeof(ecfg));
            ecfg.port_id = (uint16_t)egress;
            ecfg.nb_rx_queues = 0;              /* transmit only */
            ecfg.nb_tx_queues = g_app_config.num_workers;
            ecfg.rx_desc = port_config.rx_desc;
            ecfg.tx_desc = port_config.tx_desc;
            ecfg.mbuf_pool_size = port_config.mbuf_pool_size;
            ecfg.mbuf_cache_size = port_config.mbuf_cache_size;
            ecfg.mbuf_data_size = port_config.mbuf_data_size;
            ecfg.socket_id = -1;
            ecfg.promiscuous = false;
            ecfg.rss_enable = false;

            if (dpdk_port_init(&ecfg, &g_egress_ctx) != DPI_SUCCESS ||
                dpdk_port_start(g_egress_ctx) != DPI_SUCCESS) {
                LOG_ERROR("IPS egress port %u unusable: staying in bypass mode",
                          egress);
                if (g_egress_ctx != NULL) {
                    dpdk_port_close(g_egress_ctx);
                    g_egress_ctx = NULL;
                }
            } else {
                uint32_t limit = config_get_uint("ips", "tx_fail_limit",
                                                 IPS_TX_FAIL_LIMIT_DEFAULT);

                ips_policy_init(&g_ips_policy, true, limit);
                g_ips_active = true;
                /* Remember blocked flows so their later packets are dropped
                 * without being inspected again. */
                dpi_flow_set_enforcement(
                    config_get_bool("ips", "flow_block", true));
                LOG_INFO("IPS inline: %u -> %u, drop enabled, fail-open after "
                         "%u failed bursts", ingress, egress,
                         g_ips_policy.tx_fail_limit);
            }
        } else {
            LOG_INFO("IPS disabled: forwarding decisions are logged, packets "
                     "are not modified");
        }
    }

    /* Configure RSS RETA to distribute flows across queues */
    ret = dpdk_port_setup_rss_reta(port_ctx, g_app_config.num_workers);
    if (ret != DPI_SUCCESS) {
        LOG_WARN("Failed to setup RSS RETA: %s", dpi_strerror(ret));
        /* Continue anyway - RSS may still work with default config */
    }

    /* Print port info */
    dpdk_port_print_info(port_ctx);

    /* Allocate worker contexts */
    worker_ctxs = calloc(g_app_config.num_workers, sizeof(struct worker_context));
    if (worker_ctxs == NULL) {
        LOG_ERROR("Failed to allocate worker contexts");
        dpdk_port_stop(port_ctx);
        dpdk_port_close(port_ctx);
        if (ipc_ctx) ipc_multi_ring_cleanup(ipc_ctx);
        flow_table_destroy(flow_table);
        dpi_engine_cleanup(dpi_ctx);
        config_cleanup();
        log_cleanup();
        dpdk_eal_cleanup();
        return 1;
    }

    /* Initialize worker contexts */
    for (i = 0; i < g_app_config.num_workers; i++) {
        worker_ctxs[i].worker_id = i;
        worker_ctxs[i].port_ctx = port_ctx;
        worker_ctxs[i].flow_table = flow_table;
        worker_ctxs[i].ipc_ctx = ipc_ctx;
        worker_ctxs[i].file_detector = file_detector;
        worker_ctxs[i].dpi_ctx = dpi_ctx;
        worker_ctxs[i].egress_ctx = g_ips_active ? g_egress_ctx : NULL;
        worker_ctxs[i].policy = g_ips_active ? &g_ips_policy : NULL;
        worker_ctxs[i].send_resets = g_ips_active &&
                                     config_get_bool("ips", "reset_on_reject",
                                                     false);

        /* Per-worker fragment reassembly (phase 4); creation failures
         * degrade to the disabled path with the legacy behavior */
        if (config_get_bool("reasm", "enabled", true)) {
            struct dpdk_reasm_config rcfg = {
                .max_pending = config_get_uint("reasm", "max_pending", 256),
                .byte_budget = config_get_uint("reasm", "byte_budget_mb", 2)
                               * 1024 * 1024,
                .max_fragments = config_get_uint("reasm", "max_fragments", 64),
                .timeout_seconds = config_get_uint("reasm", "timeout_seconds", 30),
            };

            worker_ctxs[i].reasm = dpdk_reasm_create(&rcfg, -1);
            if (worker_ctxs[i].reasm == NULL) {
                LOG_WARN("Worker %u: reassembly table creation failed, "
                         "reassembly disabled", i);
            } else {
                worker_ctxs[i].assemble_buf = calloc(1, DPDK_REASM_OUT_BUF_SIZE);
                if (worker_ctxs[i].assemble_buf == NULL) {
                    LOG_WARN("Worker %u: assemble buffer allocation failed, "
                             "reassembly disabled", i);
                    dpdk_reasm_destroy(worker_ctxs[i].reasm);
                    worker_ctxs[i].reasm = NULL;
                }
            }
        }

        /* The shared pipeline context follows whatever reassembly ended up
         * being configured */
        worker_ctxs[i].pkt.reasm = worker_ctxs[i].reasm;
        worker_ctxs[i].pkt.assemble_buf = worker_ctxs[i].assemble_buf;
        worker_ctxs[i].pkt.assemble_buf_size = DPDK_REASM_OUT_BUF_SIZE;
    }

    /* Verify enough worker lcores are available for all RX queues */
    {
        uint32_t worker_lcores = 0;

        RTE_LCORE_FOREACH_WORKER(lcore_id) {
            worker_lcores++;
        }

        if (worker_lcores < g_app_config.num_workers) {
            LOG_ERROR("Not enough worker lcores: %u available, %u required "
                      "for RX queues (check EAL -l argument)",
                      worker_lcores, g_app_config.num_workers);
            free(worker_ctxs);
            dpdk_port_stop(port_ctx);
            dpdk_port_close(port_ctx);
            if (ipc_ctx) ipc_multi_ring_cleanup(ipc_ctx);
            flow_table_destroy(flow_table);
            dpi_engine_cleanup(dpi_ctx);
            config_cleanup();
            log_cleanup();
            dpdk_eal_cleanup();
            return 1;
        }

        LOG_INFO("Launching %u workers on %u available lcores",
                 g_app_config.num_workers, worker_lcores);
    }

    /* Launch worker threads on available lcores */
    i = 0;
    RTE_LCORE_FOREACH_WORKER(lcore_id) {
        if (i >= g_app_config.num_workers) {
            break;
        }
        rte_eal_remote_launch(worker_loop, &worker_ctxs[i], lcore_id);
        i++;
    }

    /* Workers drain their RX queues; file restore messages are left for
     * the secondary process. The main lcore waits for signals and is the
     * only place that reloads rules: ids_engine_reload() swaps a whole
     * generation and retires the old one until every worker has moved on, so
     * it needs no lock and touches no worker state. */
    while (g_running) {
        sleep(1);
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
    }

    /* Wait for all workers to complete */
    rte_eal_mp_wait_lcore();

    /* Cleanup */
    LOG_INFO("Shutting down...");
    if (g_egress_ctx != NULL) {
        dpdk_port_stop(g_egress_ctx);
        dpdk_port_close(g_egress_ctx);
        g_egress_ctx = NULL;
    }
    if (g_ips_active) {
        LOG_INFO("IPS: blocked flows %llu",
                 (unsigned long long)dpi_flow_blocked_count());
        LOG_INFO("IPS: forwarded %llu, dropped %llu, TX unsent %llu",
                 (unsigned long long)g_ips_policy.forwarded,
                 (unsigned long long)g_ips_policy.dropped,
                 (unsigned long long)g_ips_policy.tx_unsent);
    }

    /* Flush the audit trail: flows still alive never hit the timeout path,
     * so they are expired here (audit-only callback, no IPC side effects) */
    if (audit_output_enabled()) {
        for (i = 0; i < g_app_config.num_workers; i++) {
            (void)flow_table_check_timeouts(flow_table, i,
                                            (time_t)0x7fffffff,
                                            worker_flush_audit,
                                            &worker_ctxs[i]);
        }
        audit_output_flush();
        audit_output_cleanup();
    }
    ids_engine_cleanup();

    for (i = 0; i < g_app_config.num_workers; i++) {
        if (worker_ctxs[i].reasm != NULL) {
            dpdk_reasm_destroy(worker_ctxs[i].reasm);
        }
        free(worker_ctxs[i].assemble_buf);
    }
    free(worker_ctxs);
    if (file_detector) file_detector_cleanup(file_detector);
    dpdk_port_stop(port_ctx);
    dpdk_port_close(port_ctx);
    if (ipc_ctx) ipc_multi_ring_cleanup(ipc_ctx);
    flow_table_destroy(flow_table);
    metadata_output_cleanup();
    metadata_handlers_cleanup();
    dpi_engine_cleanup(dpi_ctx);
    config_cleanup();
    log_cleanup();
    dpdk_eal_cleanup();

    LOG_INFO("DPI Engine stopped");

    return 0;
}
