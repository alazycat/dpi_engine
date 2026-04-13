/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * file_restore_main.c - File Restore Process Entry Point (Secondary)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <getopt.h>

#include <rte_eal.h>

#include "dpi_types.h"
#include "dpi_const.h"
#include "dpi_errno.h"
#include "../common/log.h"
#include "../common/config.h"
#include "../common/utils.h"
#include "../dpdk/dpdk_port.h"
#include "../ipc/ipc_ring.h"
#include "../ipc/ipc_msg.h"
#include "../file_restore/fr_main.h"

/* Global state */
static volatile int g_running = 1;

/* Configuration */
static struct {
    char config_file[256];
    char output_dir[256];
    char log_path[256];
    log_level_t log_level;
} g_app_config = {
    .config_file = "config/dpi_engine.conf",
    .output_dir = DPI_FILE_OUTPUT_DIR,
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
    printf("\nFile Restore Process - Secondary Process\n");
    printf("\nOptions:\n");
    printf("  -c, --config <file>   Configuration file\n");
    printf("  -o, --output <dir>    Output directory for restored files\n");
    printf("  -l, --log-level <lvl> Log level: debug/info/warn/error\n");
    printf("  -v, --version         Show version\n");
    printf("  -h, --help            Show this help\n");
    printf("\nNote: This process must run after the primary DPI process.\n");
    printf("      Use --proc-type=secondary and --file-prefix=dpi_engine\n");
}

/* Parse command line arguments */
static int parse_args(int argc, char **argv)
{
    static struct option long_options[] = {
        {"config",    required_argument, 0, 'c'},
        {"output",    required_argument, 0, 'o'},
        {"log-level", required_argument, 0, 'l'},
        {"version",   no_argument,       0, 'v'},
        {"help",      no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };
    int opt;

    while ((opt = getopt_long(argc, argv, "c:o:l:vh", long_options, NULL)) != -1) {
        switch (opt) {
        case 'c':
            dpi_strlcpy(g_app_config.config_file, optarg,
                        sizeof(g_app_config.config_file));
            break;
        case 'o':
            dpi_strlcpy(g_app_config.output_dir, optarg,
                        sizeof(g_app_config.output_dir));
            break;
        case 'l':
            g_app_config.log_level = log_string_to_level(optarg);
            break;
        case 'v':
            printf("File Restore Process version %s\n", DPI_VERSION_STRING);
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

int main(int argc, char **argv)
{
    int ret;
    fr_process_ctx_t ctx = {0};
    ipc_ctx_t *ipc_ctx = NULL;
    log_config_t log_config = {0};

    /* Setup signal handlers */
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    /* Initialize DPDK EAL (secondary process) */
    ret = dpdk_eal_init(&argc, &argv);
    if (ret != DPI_SUCCESS) {
        fprintf(stderr, "Failed to initialize DPDK: %s\n", dpi_strerror(ret));
        fprintf(stderr, "Make sure primary process is running\n");
        return 1;
    }

    /* Verify we are secondary process */
    if (dpdk_is_primary()) {
        fprintf(stderr, "Error: This must run as secondary process\n");
        fprintf(stderr, "Use --proc-type=secondary --file-prefix=dpi_engine\n");
        dpdk_eal_cleanup();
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

    LOG_INFO("File Restore Process v%s starting...", DPI_VERSION_STRING);

    /* Initialize IPC (secondary) */
    ipc_ring_config_t ipc_config = {
        .request_ring_name = "dpi_file_request",
        .response_ring_name = "dpi_file_response",
        .socket_id = -1,
    };

    ret = ipc_ring_init_secondary(&ipc_config, &ipc_ctx);
    if (ret != DPI_SUCCESS) {
        LOG_ERROR("Failed to connect to IPC rings: %s", dpi_strerror(ret));
        LOG_ERROR("Make sure primary DPI process is running");
        log_cleanup();
        dpdk_eal_cleanup();
        return 1;
    }

    /* Initialize file restore context */
    ctx.ipc = ipc_ctx;
    dpi_strlcpy(ctx.output_dir, g_app_config.output_dir, sizeof(ctx.output_dir));
    ctx.max_files = DPI_FILE_MAX_CONCURRENT;

    ret = fr_process_init(&ctx);
    if (ret != DPI_SUCCESS) {
        LOG_ERROR("Failed to initialize file restore: %s", dpi_strerror(ret));
        ipc_ring_cleanup(ipc_ctx);
        log_cleanup();
        dpdk_eal_cleanup();
        return 1;
    }

    LOG_INFO("File restore initialized, output_dir=%s", ctx.output_dir);

    /* Main loop */
    LOG_INFO("Starting file restore main loop");

    while (g_running) {
        /* Process one step (blocking with 100ms timeout) */
        fr_process_step(&ctx, 100);
    }

    /* Cleanup */
    LOG_INFO("Shutting down...");

    fr_process_cleanup(&ctx);
    ipc_ring_cleanup(ipc_ctx);
    log_cleanup();
    dpdk_eal_cleanup();

    LOG_INFO("File Restore Process stopped");

    return 0;
}