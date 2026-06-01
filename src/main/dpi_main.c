/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpi_main.c - DPI Main Process Entry Point
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <getopt.h>

#include <rte_eal.h>

#include <ndpi/ndpi_protocol_ids.h>

#include "dpi_types.h"
#include "dpi_const.h"
#include "dpi_errno.h"
#include "../common/log.h"
#include "../common/config.h"
#include "../common/utils.h"
#include "../dpdk/dpdk_port.h"
#include "../dpdk/dpdk_ring.h"
#include "../dpdk/dpdk_mbuf.h"
#include "../dpi/dpi_engine.h"
#include "../dpi/dpi_flow.h"
#include "../dpi/file_detector.h"
#include "../ipc/ipc_ring.h"
#include "../metadata/metadata_extract.h"
#include "../metadata/meta_smtp.h"
#include "../metadata/meta_ftp.h"
#include "../metadata/meta_ssh.h"

/* Global state */
static volatile int g_running = 1;

/* Configuration */
static struct {
    char config_file[256];
    char log_path[256];
    log_level_t log_level;
} g_app_config = {
    .config_file = "config/dpi_engine.conf",
    .log_path = "",
    .log_level = LOG_LEVEL_INFO,
};

/* Signal handler */
static void signal_handler(int signum)
{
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
    printf("  -c, --config <file>   Configuration file (default: %s)\n",
           g_app_config.config_file);
    printf("  -l, --log-level <lvl> Log level: debug/info/warn/error\n");
    printf("  -o, --log-path <dir>  Log directory path\n");
    printf("  -v, --version         Show version\n");
    printf("  -h, --help            Show this help\n");
}

/* Parse command line arguments */
static int parse_args(int argc, char **argv)
{
    static struct option long_options[] = {
        {"config",    required_argument, 0, 'c'},
        {"log-level", required_argument, 0, 'l'},
        {"log-path",  required_argument, 0, 'o'},
        {"version",   no_argument,       0, 'v'},
        {"help",      no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };
    int opt;

    while ((opt = getopt_long(argc, argv, "c:l:o:vh", long_options, NULL)) != -1) {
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

/* Main packet processing loop */
static void packet_processing_loop(struct dpdk_port_ctx *port_ctx,
                                    dpi_engine_ctx_t *dpi_ctx,
                                    flow_table_t *flow_table,
                                    file_detector_ctx_t *file_detector)
{
    struct rte_mbuf *mbufs[DPI_DEFAULT_BURST_SIZE];
    uint16_t nb_rx;
    uint16_t i;
    struct dpi_flow_entry *flow;
    int ret;
    uint64_t last_cleanup = 0;
    uint64_t now;
    uint64_t packets_processed = 0;
    uint64_t last_stats_time = 0;
    struct ipc_msg_header ipc_response;

    LOG_INFO("Starting packet processing loop on port %u", port_ctx->port_id);

    while (g_running) {
        /* Receive packets */
        nb_rx = dpdk_rx_burst(port_ctx, 0, mbufs, DPI_DEFAULT_BURST_SIZE);
        if (nb_rx == 0) {
            /* Small delay if no packets */
            usleep(1000);
            continue;
        }

        /* Process each packet */
        for (i = 0; i < nb_rx; i++) {
            ret = flow_table_process_packet(flow_table, mbufs[i], &flow);

            if (ret == DPI_SUCCESS) {
                packets_processed++;

                /* Check if protocol was detected */
                if (flow->protocol_detected) {
                    /* Extract metadata if needed */
                    if (metadata_has_extractable(flow->protocol_id)) {
                        struct dpi_pkt_info pkt_info;
                        ret = dpi_mbuf_parse(mbufs[i], &pkt_info);

                        if (ret == DPI_SUCCESS && pkt_info.payload_len > 0) {
                            /* Determine packet direction:
                             * Compare with initial packet's source to determine
                             * if this packet is from the client (initiator) */
                            bool is_from_client = (dpi_ip_addr_cmp(&pkt_info.src_ip, &flow->init_src_ip) == 0) &&
                                                   (pkt_info.src_port == flow->init_src_port);

                            /* Process SMTP metadata */
                            if (flow->protocol_id == NDPI_PROTOCOL_MAIL_SMTP) {
                                if (flow->meta_type == 0) {
                                    /* Initialize SMTP metadata on first packet */
                                    memset(&flow->meta.smtp, 0, sizeof(flow->meta.smtp));
                                    flow->meta_type = 1; /* SMTP */
                                }
                                meta_smtp_process_packet(pkt_info.payload, pkt_info.payload_len,
                                                          is_from_client, &flow->meta.smtp);
                            }
                            /* Process FTP metadata */
                            else if (flow->protocol_id == NDPI_PROTOCOL_FTP_CONTROL) {
                                if (flow->meta_type == 0) {
                                    /* Initialize FTP metadata on first packet */
                                    memset(&flow->meta.ftp, 0, sizeof(flow->meta.ftp));
                                    flow->meta_type = 2; /* FTP */
                                }
                                meta_ftp_process_packet(pkt_info.payload, pkt_info.payload_len,
                                                         is_from_client, &flow->meta.ftp);
                            }
                            /* Process SSH metadata */
                            else if (flow->protocol_id == NDPI_PROTOCOL_SSH) {
                                if (flow->meta_type == 0) {
                                    /* Initialize SSH metadata on first packet */
                                    memset(&flow->meta.ssh, 0, sizeof(flow->meta.ssh));
                                    flow->meta_type = 3; /* SSH */
                                }
                                meta_ssh_process_packet(pkt_info.payload, pkt_info.payload_len,
                                                         is_from_client, &flow->meta.ssh);
                            }

                            /* Check for file transfer if detector is enabled */
                            if (file_detector != NULL) {
                                file_detector_check(file_detector, flow,
                                                     pkt_info.payload,
                                                     pkt_info.payload_len);
                            }
                        }
                    }
                }
            }

            /* Free mbuf */
            rte_pktmbuf_free(mbufs[i]);
        }

        /* Periodic cleanup */
        now = dpi_mono_ms();
        if (now - last_cleanup > DPI_CLEANUP_INTERVAL * 1000) {
            uint32_t timed_out = flow_table_check_timeouts(flow_table, time(NULL));
            if (timed_out > 0) {
                LOG_DEBUG("Timed out %u flows", timed_out);
            }
            last_cleanup = now;
        }

        /* Periodic statistics */
        if (now - last_stats_time > DPI_STATS_INTERVAL * 1000) {
            uint32_t rx_pps = packets_processed / DPI_STATS_INTERVAL;
            uint32_t active_files = file_detector ? file_detector_active_count(file_detector) : 0;
            LOG_INFO("Processed %lu packets (%u pps), %u active flows, %u file transfers",
                     packets_processed, rx_pps,
                     flow_table_count(flow_table), active_files);

            /* Reset counter */
            packets_processed = 0;
            last_stats_time = now;
        }
    }

    LOG_INFO("Packet processing loop stopped");
}

int main(int argc, char **argv)
{
    int ret;
    dpdk_port_config_t port_config = {0};
    dpdk_port_ctx_t *port_ctx = NULL;
    dpi_engine_config_t dpi_config = {0};
    dpi_engine_ctx_t *dpi_ctx = NULL;
    flow_table_config_t flow_config = {0};
    flow_table_t *flow_table = NULL;
    ipc_ctx_t *ipc_ctx = NULL;
    file_detector_ctx_t *file_detector = NULL;
    file_detector_config_t fd_config = {0};
    log_config_t log_config = {0};

    /* Setup signal handlers */
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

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

    /* Initialize flow table */
    flow_config.max_flows = config_get_uint("dpi", "max_flows", DPI_DEFAULT_MAX_FLOWS);
    flow_config.hash_size = config_get_uint("dpi", "flow_table_size", DPI_DEFAULT_FLOW_TABLE_SIZE);
    flow_config.timeout_tcp = config_get_uint("dpi", "flow_timeout", DPI_DEFAULT_FLOW_TIMEOUT);
    flow_config.timeout_udp = DPI_UDP_FLOW_TIMEOUT;
    flow_config.timeout_icmp = DPI_ICMP_FLOW_TIMEOUT;

    flow_table = flow_table_create(&flow_config, dpi_ctx);
    if (flow_table == NULL) {
        LOG_ERROR("Failed to create flow table");
        dpi_engine_cleanup(dpi_ctx);
        config_cleanup();
        log_cleanup();
        dpdk_eal_cleanup();
        return 1;
    }

    /* Initialize IPC (primary) - check if file restore is enabled */
    if (config_get_bool("file_restore", "enabled", true)) {
        ipc_ring_config_t ipc_config = {
            .request_ring_name = "dpi_file_request",
            .response_ring_name = "dpi_file_response",
            .request_ring_size = DPI_IPC_RING_SIZE,
            .response_ring_size = DPI_IPC_RING_SIZE,
            .socket_id = -1,
        };

        ret = ipc_ring_init_primary(&ipc_config, &ipc_ctx);
        if (ret != DPI_SUCCESS) {
            LOG_WARN("Failed to initialize IPC: %s", dpi_strerror(ret));
            /* Continue without IPC */
        } else {
            /* Initialize file detector */
            fd_config.max_concurrent = DPI_FILE_MAX_CONCURRENT;
            fd_config.chunk_size = 32 * 1024;  /* 32KB chunks */
            fd_config.timeout = DPI_FILE_TRANSFER_TIMEOUT;
            fd_config.enabled = true;

            ret = file_detector_init(&fd_config, ipc_ctx, &file_detector);
            if (ret != DPI_SUCCESS) {
                LOG_WARN("Failed to initialize file detector: %s", dpi_strerror(ret));
                /* Continue without file detection */
            }
        }
    }

    /* Initialize DPDK port */
    port_config.port_id = config_get_uint("dpdk", "port_id", 0);
    port_config.nb_rx_queues = config_get_uint("dpdk", "nb_rx_queues", 1);
    port_config.nb_tx_queues = config_get_uint("dpdk", "nb_tx_queues", 1);
    port_config.rx_desc = config_get_uint("dpdk", "rx_desc", DPI_DEFAULT_RX_DESC);
    port_config.tx_desc = config_get_uint("dpdk", "tx_desc", DPI_DEFAULT_TX_DESC);
    port_config.mbuf_pool_size = config_get_uint("dpdk", "mbuf_pool_size", DPI_DEFAULT_MEMPOOL_SIZE);
    port_config.mbuf_cache_size = config_get_uint("dpdk", "mbuf_cache_size", DPI_DEFAULT_CACHE_SIZE);
    port_config.mbuf_data_size = config_get_uint("dpdk", "mbuf_data_size", DPI_DEFAULT_MBUF_SIZE);
    port_config.socket_id = -1;
    port_config.promiscuous = true;
    port_config.rss_enable = true;

    ret = dpdk_port_init(&port_config, &port_ctx);
    if (ret != DPI_SUCCESS) {
        LOG_ERROR("Failed to initialize port: %s", dpi_strerror(ret));
        if (ipc_ctx) ipc_ring_cleanup(ipc_ctx);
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
        if (ipc_ctx) ipc_ring_cleanup(ipc_ctx);
        flow_table_destroy(flow_table);
        dpi_engine_cleanup(dpi_ctx);
        config_cleanup();
        log_cleanup();
        dpdk_eal_cleanup();
        return 1;
    }

    /* Print port info */
    dpdk_port_print_info(port_ctx);

    /* Main loop */
    packet_processing_loop(port_ctx, dpi_ctx, flow_table, file_detector);

    /* Cleanup */
    LOG_INFO("Shutting down...");

    if (file_detector) file_detector_cleanup(file_detector);
    dpdk_port_stop(port_ctx);
    dpdk_port_close(port_ctx);
    if (ipc_ctx) ipc_ring_cleanup(ipc_ctx);
    flow_table_destroy(flow_table);
    dpi_engine_cleanup(dpi_ctx);
    config_cleanup();
    log_cleanup();
    dpdk_eal_cleanup();

    LOG_INFO("DPI Engine stopped");

    return 0;
}