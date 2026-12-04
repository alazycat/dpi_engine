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
#include <time.h>
#include <sys/stat.h>
#include <errno.h>

#include <rte_eal.h>
#include <rte_common.h>

#include "dpi_const.h"
#include "dpi_errno.h"
#include "common/log.h"
#include "common/config.h"
#include "common/utils.h"
#include "dpdk/dpdk_port.h"
#include "ipc/ipc_ring.h"
#include "ipc/ipc_msg.h"
#include "file_restore/fr_main.h"

/* ============================================================================
 * Global State
 * ============================================================================ */

/** Quit flag for signal handling */
static volatile sig_atomic_t g_quit = 0;

/** Stats output flag (SIGUSR1) */
static volatile sig_atomic_t g_stats_request = 0;

/** Process start time */
static time_t g_start_time;

/** Maximum concurrent files being processed */
#define DEFAULT_NUM_WORKERS 4

/* ============================================================================
 * Application Configuration
 * ============================================================================ */

static struct {
    char config_file[256];
    char output_dir[256];
    char structured_output_dir[256];
    uint32_t structured_rotate_mb;
    uint32_t structured_compress_min_age_s;
    bool structured_compress;
    char log_path[256];
    log_level_t log_level;
    uint32_t connect_timeout;
    uint32_t stats_interval;
    uint32_t num_workers;
    bool verbose;
    bool quiet;
} g_app_config = {
    .config_file = "config/dpi_engine.conf",
    .output_dir = DPI_FILE_OUTPUT_DIR,
    .structured_output_dir = "",
    .structured_rotate_mb = 0,
    .structured_compress = false,
    .structured_compress_min_age_s = 300,
    .log_path = "",
    .log_level = LOG_LEVEL_INFO,
    .connect_timeout = 10,
    .stats_interval = 60,
    .num_workers = DEFAULT_NUM_WORKERS,
    .verbose = false,
    .quiet = false,
};

/* ============================================================================
 * Signal Handlers
 * ============================================================================ */

static void signal_handler_quit(int signum)
{
    if (signum == SIGINT || signum == SIGTERM) {
        LOG_INFO("Received signal %d, shutting down...", signum);
        g_quit = 1;
    }
}

static void signal_handler_stats(int signum)
{
    (void)signum;
    g_stats_request = 1;
}

/* ============================================================================
 * Usage and Argument Parsing
 * ============================================================================ */

static void print_usage(const char *prog)
{
    printf("Usage: %s [DPDK EAL options] -- [options]\n", prog);
    printf("\nFile Restore Process - Secondary Process for DPI Engine\n");
    printf("\nDPDK EAL options (handled by start script):\n");
    printf("  --proc-type=secondary    Must be specified\n");
    printf("  --file-prefix=<name>     Must match primary process\n");
    printf("\nApplication options:\n");
    printf("  -c, --config <file>      Configuration file (default: %s)\n",
           g_app_config.config_file);
    printf("  -o, --output <dir>       Output directory (default: %s)\n",
           g_app_config.output_dir);
    printf("  -l, --log-path <path>    Log file path\n");
    printf("  -t, --timeout <sec>      Ring connection timeout (default: %u)\n",
           g_app_config.connect_timeout);
    printf("  -n, --num-workers <N>    Worker rings to consume (must match\n"
           "                           primary, default: %u)\n",
           g_app_config.num_workers);
    printf("  -v, --verbose            Enable debug logging\n");
    printf("  -q, --quiet              Only show errors\n");
    printf("  --version                Show version\n");
    printf("  -h, --help               Show this help\n");
    printf("\nExit codes:\n");
    printf("  0  Success\n");
    printf("  1  Configuration error\n");
    printf("  2  DPDK EAL initialization failed\n");
    printf("  3  IPC ring connection timeout\n");
    printf("  4  Output directory error\n");
}

static int parse_args(int argc, char **argv)
{
    static struct option long_options[] = {
        {"config",    required_argument, 0, 'c'},
        {"output",    required_argument, 0, 'o'},
        {"log-path",  required_argument, 0, 'l'},
        {"timeout",   required_argument, 0, 't'},
        {"num-workers", required_argument, 0, 'n'},
        {"verbose",   no_argument,       0, 'v'},
        {"quiet",     no_argument,       0, 'q'},
        {"version",   no_argument,       0,  1 },
        {"help",      no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };
    int opt;
    int option_index = 0;

    while ((opt = getopt_long(argc, argv, "c:o:l:t:n:vqh",
                              long_options, &option_index)) != -1) {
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
            dpi_strlcpy(g_app_config.log_path, optarg,
                        sizeof(g_app_config.log_path));
            break;
        case 't':
            g_app_config.connect_timeout = (uint32_t)atoi(optarg);
            if (g_app_config.connect_timeout < 1 ||
                g_app_config.connect_timeout > 60) {
                fprintf(stderr, "Invalid timeout: %s (1-60 seconds)\n", optarg);
                return -DPI_EINVAL;
            }
            break;
        case 'n':
            g_app_config.num_workers = (uint32_t)atoi(optarg);
            if (g_app_config.num_workers < 1 ||
                g_app_config.num_workers > IPC_MAX_WORKERS) {
                fprintf(stderr, "Invalid num-workers: %s (1-%u)\n",
                        optarg, IPC_MAX_WORKERS);
                return -DPI_EINVAL;
            }
            break;
        case 'v':
            g_app_config.verbose = true;
            g_app_config.log_level = LOG_LEVEL_DEBUG;
            break;
        case 'q':
            g_app_config.quiet = true;
            g_app_config.log_level = LOG_LEVEL_ERROR;
            break;
        case 1:
            printf("DPI Engine File Restore v%s\n", DPI_VERSION_STRING);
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

/* ============================================================================
 * Configuration Loading
 * ============================================================================ */

static int load_config(void)
{
    int ret;
    const char *str_val;
    uint32_t uint_val;

    ret = config_load(g_app_config.config_file);
    if (ret != DPI_SUCCESS) {
        LOG_WARN("Failed to load config file %s, using defaults",
                 g_app_config.config_file);
        return DPI_SUCCESS;  /* Continue with defaults */
    }

    /* Load file_restore section */
    if (config_has_section("file_restore")) {
        /* Output directory - config value used if command line not set */
        if (strcmp(g_app_config.output_dir, DPI_FILE_OUTPUT_DIR) == 0) {
            str_val = config_get_string("file_restore", "output_dir", NULL);
            if (str_val != NULL) {
                dpi_strlcpy(g_app_config.output_dir, str_val,
                            sizeof(g_app_config.output_dir));
            }
        }

        /* Log file path */
        str_val = config_get_string("file_restore", "log_file", NULL);
        if (str_val != NULL && g_app_config.log_path[0] == '\0') {
            dpi_strlcpy(g_app_config.log_path, str_val,
                        sizeof(g_app_config.log_path));
        }

        /* Structured completion output directory (empty = disabled) */
        g_app_config.structured_rotate_mb = config_get_uint(
            "file_restore", "structured_output_rotate_mb",
            g_app_config.structured_rotate_mb);
        g_app_config.structured_compress = config_get_bool(
            "file_restore", "structured_output_compress", false);
        g_app_config.structured_compress_min_age_s = config_get_uint(
            "file_restore", "structured_output_compress_min_age_s",
            g_app_config.structured_compress_min_age_s);

        str_val = config_get_string("file_restore", "structured_output_dir",
                                    NULL);
        if (str_val != NULL) {
            dpi_strlcpy(g_app_config.structured_output_dir, str_val,
                        sizeof(g_app_config.structured_output_dir));
        }

        /* Log level (if not set via command line) */
        if (!g_app_config.verbose && !g_app_config.quiet) {
            str_val = config_get_string("file_restore", "log_level", "INFO");
            g_app_config.log_level = log_string_to_level(str_val);
        }

        /* Connect timeout */
        uint_val = config_get_uint("file_restore", "connect_timeout",
                                    g_app_config.connect_timeout);
        if (uint_val >= 1 && uint_val <= 60) {
            g_app_config.connect_timeout = uint_val;
        }

        /* Worker ring count (must match primary's worker count) */
        uint_val = config_get_uint("file_restore", "num_workers",
                                    g_app_config.num_workers);
        if (uint_val >= 1 && uint_val <= IPC_MAX_WORKERS) {
            g_app_config.num_workers = uint_val;
        }

        /* Stats interval */
        uint_val = config_get_uint("file_restore", "stats_interval",
                                    g_app_config.stats_interval);
        if (uint_val <= 3600) {  /* Max 1 hour */
            g_app_config.stats_interval = uint_val;
        }
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Output Directory Setup
 * ============================================================================ */

static int setup_output_dir(void)
{
    struct stat st;

    /* Check if directory exists */
    if (stat(g_app_config.output_dir, &st) == 0) {
        if (!S_ISDIR(st.st_mode)) {
            LOG_ERROR("Output path is not a directory: %s",
                      g_app_config.output_dir);
            return -DPI_EINVAL;
        }
        /* Check write permission */
        if (access(g_app_config.output_dir, W_OK) != 0) {
            LOG_ERROR("No write permission for output directory: %s",
                      g_app_config.output_dir);
            return -DPI_EACCES;
        }
        LOG_DEBUG("Output directory exists: %s", g_app_config.output_dir);
        return DPI_SUCCESS;
    }

    /* Create directory */
    LOG_INFO("Creating output directory: %s", g_app_config.output_dir);
    if (mkdir(g_app_config.output_dir, 0755) != 0) {
        LOG_ERROR("Failed to create output directory: %s (%s)",
                  g_app_config.output_dir, strerror(errno));
        return -DPI_EINVAL;
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * IPC Ring Connection with Timeout
 * ============================================================================ */

static int connect_ipc_with_timeout(ipc_multi_ctx_t **ipc_ctx)
{
    ipc_ring_config_t ipc_config = {
        .num_workers = g_app_config.num_workers,
        .ring_size = DPI_IPC_RING_SIZE,
        .socket_id = -1,
    };
    int ret;
    uint32_t retry_count = 0;
    uint32_t max_retries = g_app_config.connect_timeout;

    LOG_INFO("Connecting to %u worker IPC rings (timeout: %us)...",
             g_app_config.num_workers, g_app_config.connect_timeout);

    while (retry_count < max_retries) {
        ret = ipc_multi_ring_init_secondary(&ipc_config, ipc_ctx);
        if (ret == DPI_SUCCESS) {
            LOG_INFO("IPC connected successfully");
            return DPI_SUCCESS;
        }

        retry_count++;
        LOG_DEBUG("IPC connection attempt %u/%u failed: %s",
                  retry_count, max_retries, dpi_strerror(ret));

        /* Wait 1 second before retry */
        sleep(1);
    }

    LOG_ERROR("IPC connection timeout after %u seconds", max_retries);
    LOG_ERROR("Make sure primary DPI process is running with --file-prefix option");
    return -DPI_E_IPC_TIMEOUT;
}

/* ============================================================================
 * Statistics Output
 * ============================================================================ */

static void output_stats(fr_process_ctx_t *ctx)
{
    uint32_t active_files;
    uint64_t files_completed, files_failed, bytes_written;
    time_t elapsed;
    char elapsed_str[64];

    fr_process_get_stats(ctx, &active_files, &files_completed,
                          &files_failed, &bytes_written);

    elapsed = time(NULL) - g_start_time;
    snprintf(elapsed_str, sizeof(elapsed_str), "%lu seconds", (unsigned long)elapsed);

    LOG_INFO("=== File Restore Statistics ===");
    LOG_INFO("  Runtime:          %s", elapsed_str);
    LOG_INFO("  Active files:     %u", active_files);
    LOG_INFO("  Files completed:  %lu", files_completed);
    LOG_INFO("  Files failed:     %lu", files_failed);
    LOG_INFO("  Bytes written:    %lu (%.2f MB)",
             bytes_written, (double)bytes_written / (1024.0 * 1024.0));
    LOG_INFO("===============================");
}

/* ============================================================================
 * Main Entry Point
 * ============================================================================ */

int main(int argc, char **argv)
{
    int ret;
    ipc_multi_ctx_t *ipc_ctx = NULL;
    fr_process_ctx_t fr_ctx;
    log_config_t log_config;
    time_t last_stats_time;

    /* Record start time */
    g_start_time = time(NULL);
    last_stats_time = g_start_time;

    /* Setup quit signal handlers */
    signal(SIGINT, signal_handler_quit);
    signal(SIGTERM, signal_handler_quit);
    signal(SIGUSR1, signal_handler_stats);

    /* Initialize DPDK EAL as secondary */
    ret = rte_eal_init(argc, argv);
    if (ret < 0) {
        fprintf(stderr, "Failed to initialize DPDK EAL: %s\n",
                rte_strerror(rte_errno));
        fprintf(stderr, "Make sure to use --proc-type=secondary\n");
        return 2;
    }

    /* Verify we are secondary process */
    if (rte_eal_process_type() == RTE_PROC_PRIMARY) {
        fprintf(stderr, "Error: This process must run as secondary\n");
        fprintf(stderr, "Use --proc-type=secondary --file-prefix=<name>\n");
        rte_eal_cleanup();
        return 2;
    }

    /* Parse application arguments (skip EAL-consumed ones; optind must
     * be reset because rte_eal_init leaves it pointing past its args) */
    argc -= ret;
    argv += ret;
    optind = 0;
    ret = parse_args(argc, argv);
    if (ret != DPI_SUCCESS) {
        rte_eal_cleanup();
        return 1;
    }

    /* Initialize configuration system */
    ret = config_init();
    if (ret != DPI_SUCCESS) {
        fprintf(stderr, "Failed to initialize config system\n");
        rte_eal_cleanup();
        return 1;
    }

    /* Load configuration */
    ret = load_config();
    if (ret != DPI_SUCCESS) {
        config_cleanup();
        rte_eal_cleanup();
        return 1;
    }

    /* Initialize logging */
    memset(&log_config, 0, sizeof(log_config));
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
        config_cleanup();
        rte_eal_cleanup();
        return 1;
    }

    LOG_INFO("DPI Engine File Restore v%s starting...", DPI_VERSION_STRING);
    LOG_INFO("Output directory: %s", g_app_config.output_dir);

    /* Setup output directory */
    ret = setup_output_dir();
    if (ret != DPI_SUCCESS) {
        log_cleanup();
        config_cleanup();
        rte_eal_cleanup();
        return 4;
    }

    /* Connect to IPC rings with timeout */
    ret = connect_ipc_with_timeout(&ipc_ctx);
    if (ret != DPI_SUCCESS) {
        log_cleanup();
        config_cleanup();
        rte_eal_cleanup();
        return 3;
    }

    /* Initialize file restore context */
    memset(&fr_ctx, 0, sizeof(fr_ctx));
    fr_ctx.ipc = ipc_ctx;
    dpi_strlcpy(fr_ctx.output_dir, g_app_config.output_dir,
                sizeof(fr_ctx.output_dir));
    dpi_strlcpy(fr_ctx.structured_output_dir, g_app_config.structured_output_dir,
                sizeof(fr_ctx.structured_output_dir));
    fr_ctx.structured_rotate_bytes =
        (uint64_t)g_app_config.structured_rotate_mb * 1024ULL * 1024ULL;
    fr_ctx.structured_compress = g_app_config.structured_compress;
    fr_ctx.structured_compress_min_age_s =
        g_app_config.structured_compress_min_age_s;
    fr_ctx.max_files = DPI_FILE_MAX_CONCURRENT;

    ret = fr_process_init(&fr_ctx);
    if (ret != DPI_SUCCESS) {
        LOG_ERROR("Failed to initialize file restore: %s", dpi_strerror(ret));
        ipc_multi_ring_cleanup(ipc_ctx);
        log_cleanup();
        config_cleanup();
        rte_eal_cleanup();
        return 1;
    }

    LOG_INFO("File restore process ready, entering main loop");

    /* Main loop */
    while (!g_quit) {
        /* Process one step (100ms timeout) */
        ret = fr_process_step(&fr_ctx, 100);

        /* Timeout is expected when no messages */
        if (ret != DPI_SUCCESS && ret != -DPI_E_IPC_TIMEOUT) {
            LOG_WARN("Process step error: %s", dpi_strerror(ret));
        }

        /* Handle stats request (SIGUSR1) */
        if (g_stats_request) {
            g_stats_request = 0;
            output_stats(&fr_ctx);
        }

        /* Periodic stats output */
        if (g_app_config.stats_interval > 0) {
            time_t now = time(NULL);
            if (now - last_stats_time >= (time_t)g_app_config.stats_interval) {
                output_stats(&fr_ctx);
                last_stats_time = now;
            }
        }
    }

    /* Cleanup */
    LOG_INFO("Shutting down file restore process...");

    output_stats(&fr_ctx);
    fr_process_cleanup(&fr_ctx);
    ipc_multi_ring_cleanup(ipc_ctx);
    config_cleanup();
    log_cleanup();
    rte_eal_cleanup();

    LOG_INFO("File restore process stopped");

    return 0;
}
