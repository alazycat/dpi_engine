/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * file_scan_main.c - Post-Restore File Scan Process Entry Point
 *
 * Standalone (non-DPDK) consumer of the restore completion JSONL:
 * tails <input_dir>/file_restore_*.jsonl, validates event paths against
 * the restore output directory, runs L0 detection stages and writes
 * result events (design: docs/FILE_SCAN_PIPELINE_DESIGN.md).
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

#include "dpi_const.h"
#include "dpi_errno.h"
#include "common/log.h"
#include "common/config.h"
#include "common/utils.h"
#include "scan/scan.h"
#include "scan/scan_tail.h"
#include "scan/scan_queue.h"
#include "scan/scan_repute.h"
#include "scan/scan_l0.h"
#include "scan/scan_dlp.h"
#include "scan/scan_sandbox.h"
#include "scan/scan_unpack.h"
#include "scan/scan_yara.h"
#include "scan/scan_ids.h"
#include "scan/scan_output.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define FS_PATH_MAX          4096
#define FS_DEFAULT_POLL_MS   500
#define FS_DEFAULT_ROTATE_MB 100
#define FS_DEFAULT_TI_ENTRIES 100000
#define FS_DEFAULT_YARA_RULES 1000
#define FS_DEFAULT_ENTROPY_HIGH 7.5
#define FS_DEFAULT_MAGIC_KB  64
#define FS_DEFAULT_TIMEOUT_MS 10000
#define FS_DEFAULT_QUEUE_DEPTH 4096
#define FS_DEFAULT_STATS_SEC 60

/* ============================================================================
 * Global State
 * ============================================================================ */

static volatile sig_atomic_t g_quit = 0;
static volatile sig_atomic_t g_stats_request = 0;
static volatile sig_atomic_t g_reload_request = 0;
static time_t g_start_time;

static scan_tail_t *g_tail;

/* Bounded FIFO of pending file contexts (scan storm backpressure) */
static scan_queue_t *g_queue;

/* Process counters (design §9) */
static struct scan_stats {
    uint64_t files_scanned;
    uint64_t verdict_clean;
    uint64_t verdict_suspicious;
    uint64_t verdict_malicious;
    uint64_t events_failed_skipped;
    uint64_t scan_errors;
    uint64_t scan_timeouts;
} g_stats;

/* ============================================================================
 * Application Configuration
 * ============================================================================ */

static struct {
    char config_file[256];
    char input_dir[256];
    char output_dir[256];
    char state_file[256];
    char restore_dir[256];      /* trust prefix for event path validation */
    char ti_blacklist[256];
    char ti_whitelist[256];
    char ids_rules_file[256];
    char ids_vars_file[256];
    char yara_rules_dir[256];
    char unpack_temp_dir[256];
    char dlp_rules[128];
    char dlp_keywords[256];
    char sandbox_url[256];
    char sandbox_api_key[128];
    char log_path[256];
    log_level_t log_level;
    bool enabled;
    uint32_t output_rotate_mb;
    bool output_compress;
    uint32_t input_poll_ms;
    uint32_t max_ti_entries;
    uint32_t yara_max_rules;
    uint32_t unpack_max_depth;
    uint32_t unpack_max_entries;
    uint32_t unpack_max_entry_bytes;
    uint32_t unpack_max_ratio;
    uint32_t dlp_max_bytes;
    uint32_t dlp_max_hits;
    uint32_t sandbox_queue_depth;
    uint32_t sandbox_timeout_ms;
    uint32_t sandbox_verdict_timeout_ms;
    uint32_t sandbox_poll_ms;
    uint32_t sandbox_retries;
    uint32_t sandbox_cache_entries;
    uint32_t sandbox_cache_ttl_s;
    uint32_t magic_sample_kb;
    uint32_t scan_timeout_ms;
    uint32_t max_queue_depth;
    uint32_t stats_interval;
    uint64_t unpack_max_bytes;
    double entropy_high;
    bool unpack_enabled;
    bool unpack_flag_encrypted;
    bool dlp_enabled;
    bool dlp_flag;
    bool sandbox_upload_files;
    bool verbose;
    bool quiet;
} g_app_config = {
    .config_file = "config/dpi_engine.conf",
    .input_dir = "",
    .output_dir = "",
    .state_file = "",
    .restore_dir = "",
    .ti_blacklist = "",
    .ti_whitelist = "",
    .ids_rules_file = "",
    .ids_vars_file = "",
    .yara_rules_dir = "",
    .unpack_temp_dir = "",
    .dlp_rules = "",
    .dlp_keywords = "",
    .sandbox_url = "",
    .sandbox_api_key = "",
    .log_path = "",
    .log_level = LOG_LEVEL_INFO,
    .enabled = true,
    .output_rotate_mb = FS_DEFAULT_ROTATE_MB,
    .output_compress = false,
    .input_poll_ms = FS_DEFAULT_POLL_MS,
    .max_ti_entries = FS_DEFAULT_TI_ENTRIES,
    .yara_max_rules = FS_DEFAULT_YARA_RULES,
    .unpack_max_depth = 3,
    .unpack_max_entries = 256,
    .unpack_max_entry_bytes = 16 * 1024 * 1024,
    .unpack_max_ratio = 200,
    .unpack_max_bytes = 64ull * 1024 * 1024,
    .dlp_max_bytes = 4 * 1024 * 1024,
    .dlp_max_hits = 64,
    .dlp_enabled = true,
    .dlp_flag = true,
    .sandbox_upload_files = true,
    .sandbox_queue_depth = 256,
    .sandbox_timeout_ms = 5000,
    .sandbox_verdict_timeout_ms = 60000,
    .sandbox_poll_ms = 2000,
    .sandbox_retries = 2,
    .sandbox_cache_entries = 4096,
    .sandbox_cache_ttl_s = 3600,
    .unpack_enabled = true,
    .unpack_flag_encrypted = true,
    .magic_sample_kb = FS_DEFAULT_MAGIC_KB,
    .scan_timeout_ms = FS_DEFAULT_TIMEOUT_MS,
    .max_queue_depth = FS_DEFAULT_QUEUE_DEPTH,
    .stats_interval = FS_DEFAULT_STATS_SEC,
    .entropy_high = FS_DEFAULT_ENTROPY_HIGH,
    .verbose = false,
    .quiet = false,
};

/* ============================================================================
 * Signal Handlers
 * ============================================================================ */

static void signal_handler_quit(int signum)
{
    (void)signum;
    g_quit = 1;
}

static void signal_handler_stats(int signum)
{
    (void)signum;
    g_stats_request = 1;
}

static void signal_handler_reload(int signum)
{
    (void)signum;
    g_reload_request = 1;
}

/* ============================================================================
 * Usage and Argument Parsing
 * ============================================================================ */

static void print_usage(const char *prog)
{
    printf("Usage: %s [options]\n", prog);
    printf("\nFile Scan Process - Post-Restore Detection (no DPDK)\n");
    printf("\nApplication options:\n");
    printf("  -c, --config <file>      Configuration file (default: %s)\n",
           g_app_config.config_file);
    printf("  -i, --input-dir <dir>    Restore JSONL directory to tail\n");
    printf("  -o, --output-dir <dir>   Result output directory\n");
    printf("  -l, --log-path <path>    Log file path\n");
    printf("  -v, --verbose            Enable debug logging\n");
    printf("  -q, --quiet              Only show errors\n");
    printf("  --version                Show version\n");
    printf("  -h, --help               Show this help\n");
    printf("\nExit codes:\n");
    printf("  0  Success (also: disabled by config)\n");
    printf("  1  Configuration error\n");
    printf("  4  Output directory error\n");
}

static int parse_args(int argc, char **argv)
{
    static struct option long_options[] = {
        {"config",     required_argument, 0, 'c'},
        {"input-dir",  required_argument, 0, 'i'},
        {"output-dir", required_argument, 0, 'o'},
        {"log-path",   required_argument, 0, 'l'},
        {"verbose",    no_argument,       0, 'v'},
        {"quiet",      no_argument,       0, 'q'},
        {"version",    no_argument,       0,  1 },
        {"help",       no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };
    int opt;
    int option_index = 0;

    while ((opt = getopt_long(argc, argv, "c:i:o:l:vqh",
                              long_options, &option_index)) != -1) {
        switch (opt) {
        case 'c':
            dpi_strlcpy(g_app_config.config_file, optarg,
                        sizeof(g_app_config.config_file));
            break;
        case 'i':
            dpi_strlcpy(g_app_config.input_dir, optarg,
                        sizeof(g_app_config.input_dir));
            break;
        case 'o':
            dpi_strlcpy(g_app_config.output_dir, optarg,
                        sizeof(g_app_config.output_dir));
            break;
        case 'l':
            dpi_strlcpy(g_app_config.log_path, optarg,
                        sizeof(g_app_config.log_path));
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
            printf("DPI Engine File Scan v%s\n", DPI_VERSION_STRING);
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

/* Regular entries are applied table-driven: one row per knob. Entries with
 * special semantics stay in load_config(): the cross-section restore_dir
 * trust prefix, the CLI-priority strings, the log_level verbose/quiet
 * coupling and the MB->bytes conversion of unpack_max_bytes. */
#define FS_CFG_SECTION "file_scan"

enum cfg_entry_type {
    CFG_ENTRY_U32,      /**< applied when within [min, max] (closed) */
    CFG_ENTRY_BOOL,     /**< config_get_bool with current value as default */
    CFG_ENTRY_STR,      /**< copied into the target buffer when configured */
    CFG_ENTRY_FLOAT,    /**< applied when strictly inside (min, max) */
};

struct cfg_entry {
    const char *key;
    enum cfg_entry_type type;
    void *target;
    size_t str_size;    /**< CFG_ENTRY_STR only */
    uint32_t u32_min;   /**< CFG_ENTRY_U32 only */
    uint32_t u32_max;
    double f_min;       /**< CFG_ENTRY_FLOAT only */
    double f_max;
};

#define FS_CFG_U32(key, target, lo, hi) \
    { key, CFG_ENTRY_U32, &(target), 0, (lo), (hi), 0.0, 0.0 }
#define FS_CFG_BOOL(key, target) \
    { key, CFG_ENTRY_BOOL, &(target), 0, 0, 0, 0.0, 0.0 }
#define FS_CFG_STR(key, target) \
    { key, CFG_ENTRY_STR, (target), sizeof(target), 0, 0, 0.0, 0.0 }
#define FS_CFG_FLOAT(key, target, lo, hi) \
    { key, CFG_ENTRY_FLOAT, &(target), 0, 0, 0, (lo), (hi) }

static const struct cfg_entry g_cfg_table[] = {
    /* core pipeline */
    FS_CFG_U32("output_rotate_mb", g_app_config.output_rotate_mb, 0, 65536),
    FS_CFG_U32("input_poll_ms", g_app_config.input_poll_ms, 10, 60000),
    FS_CFG_U32("max_queue_depth", g_app_config.max_queue_depth, 16, 65536),
    FS_CFG_U32("stats_interval", g_app_config.stats_interval, 0, 3600),
    FS_CFG_U32("scan_timeout_ms", g_app_config.scan_timeout_ms, 100, 3600000),
    FS_CFG_U32("magic_sample_kb", g_app_config.magic_sample_kb, 1, 4096),
    FS_CFG_BOOL("enabled", g_app_config.enabled),
    FS_CFG_BOOL("output_compress", g_app_config.output_compress),
    /* reputation / YARA */
    FS_CFG_U32("max_ti_entries", g_app_config.max_ti_entries, 1, 10000000),
    FS_CFG_U32("yara_max_rules", g_app_config.yara_max_rules, 1, 1000000),
    FS_CFG_STR("state_file", g_app_config.state_file),
    FS_CFG_STR("ti_blacklist", g_app_config.ti_blacklist),
    FS_CFG_STR("ti_whitelist", g_app_config.ti_whitelist),
    FS_CFG_STR("yara_rules_dir", g_app_config.yara_rules_dir),
    FS_CFG_STR("ids_rules_file", g_app_config.ids_rules_file),
    FS_CFG_STR("ids_vars_file", g_app_config.ids_vars_file),
    /* L2 unpacking (design docs/FILE_SCAN_L2_UNPACK_DESIGN.md) */
    FS_CFG_BOOL("unpack_enabled", g_app_config.unpack_enabled),
    FS_CFG_BOOL("unpack_flag_encrypted", g_app_config.unpack_flag_encrypted),
    FS_CFG_STR("unpack_temp_dir", g_app_config.unpack_temp_dir),
    FS_CFG_U32("unpack_max_depth", g_app_config.unpack_max_depth, 1,
               SCAN_DEPTH_MAX),
    FS_CFG_U32("unpack_max_entries", g_app_config.unpack_max_entries, 1, 65535),
    FS_CFG_U32("unpack_max_entry_bytes", g_app_config.unpack_max_entry_bytes,
               1024, 1073741824),
    FS_CFG_U32("unpack_max_ratio", g_app_config.unpack_max_ratio, 2, 100000),
    /* L3 sensitive data detection (design docs/FILE_SCAN_L3_DLP_DESIGN.md) */
    FS_CFG_BOOL("dlp_enabled", g_app_config.dlp_enabled),
    FS_CFG_BOOL("dlp_flag", g_app_config.dlp_flag),
    FS_CFG_STR("dlp_rules", g_app_config.dlp_rules),
    FS_CFG_STR("dlp_keywords", g_app_config.dlp_keywords),
    FS_CFG_U32("dlp_max_bytes", g_app_config.dlp_max_bytes, 4096, 268435456),
    FS_CFG_U32("dlp_max_hits", g_app_config.dlp_max_hits, 1, 100000),
    /* L4 external sandbox (design docs/FILE_SCAN_L4_SANDBOX_DESIGN.md) */
    FS_CFG_STR("sandbox_url", g_app_config.sandbox_url),
    FS_CFG_STR("sandbox_api_key", g_app_config.sandbox_api_key),
    FS_CFG_BOOL("sandbox_upload_files", g_app_config.sandbox_upload_files),
    FS_CFG_U32("sandbox_queue_depth", g_app_config.sandbox_queue_depth, 1,
               16384),
    FS_CFG_U32("sandbox_timeout_ms", g_app_config.sandbox_timeout_ms, 100,
               300000),
    FS_CFG_U32("sandbox_verdict_timeout_ms",
               g_app_config.sandbox_verdict_timeout_ms, 1000, 3600000),
    FS_CFG_U32("sandbox_poll_ms", g_app_config.sandbox_poll_ms, 100, 600000),
    FS_CFG_U32("sandbox_retries", g_app_config.sandbox_retries, 0, 10),
    FS_CFG_U32("sandbox_cache_entries", g_app_config.sandbox_cache_entries, 16,
               1048576),
    FS_CFG_U32("sandbox_cache_ttl_s", g_app_config.sandbox_cache_ttl_s, 1,
               604800),
    FS_CFG_FLOAT("entropy_high", g_app_config.entropy_high, 0.0, 8.0),
};

static void cfg_table_apply(void)
{
    size_t i;

    for (i = 0; i < sizeof(g_cfg_table) / sizeof(g_cfg_table[0]); i++) {
        const struct cfg_entry *e = &g_cfg_table[i];

        switch (e->type) {
        case CFG_ENTRY_U32: {
            uint32_t v = config_get_uint(FS_CFG_SECTION, e->key,
                                         *(uint32_t *)e->target);

            if (v >= e->u32_min && v <= e->u32_max) {
                *(uint32_t *)e->target = v;
            }
            break;
        }
        case CFG_ENTRY_BOOL:
            *(bool *)e->target = config_get_bool(FS_CFG_SECTION, e->key,
                                                 *(bool *)e->target);
            break;
        case CFG_ENTRY_STR: {
            const char *s = config_get_string(FS_CFG_SECTION, e->key, NULL);

            if (s != NULL) {
                dpi_strlcpy((char *)e->target, s, e->str_size);
            }
            break;
        }
        case CFG_ENTRY_FLOAT: {
            float f = config_get_float(FS_CFG_SECTION, e->key,
                                       (float)*(double *)e->target);

            if (f > (float)e->f_min && f < (float)e->f_max) {
                *(double *)e->target = (double)f;
            }
            break;
        }
        }
    }
}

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

    /* Trust prefix: the restore process output directory ([file_restore]
     * section of the same file; default constant when unconfigured) */
    str_val = config_get_string("file_restore", "output_dir", NULL);
    if (str_val != NULL) {
        dpi_strlcpy(g_app_config.restore_dir, str_val,
                    sizeof(g_app_config.restore_dir));
    } else {
        dpi_strlcpy(g_app_config.restore_dir, DPI_FILE_OUTPUT_DIR,
                    sizeof(g_app_config.restore_dir));
    }

    if (config_has_section(FS_CFG_SECTION)) {
        /* Command line overrides take precedence (non-empty defaults) */
        str_val = config_get_string(FS_CFG_SECTION, "input_dir", NULL);
        if (str_val != NULL && g_app_config.input_dir[0] == '\0') {
            dpi_strlcpy(g_app_config.input_dir, str_val,
                        sizeof(g_app_config.input_dir));
        }
        str_val = config_get_string(FS_CFG_SECTION, "output_dir", NULL);
        if (str_val != NULL && g_app_config.output_dir[0] == '\0') {
            dpi_strlcpy(g_app_config.output_dir, str_val,
                        sizeof(g_app_config.output_dir));
        }
        str_val = config_get_string(FS_CFG_SECTION, "log_file", NULL);
        if (str_val != NULL && g_app_config.log_path[0] == '\0') {
            dpi_strlcpy(g_app_config.log_path, str_val,
                        sizeof(g_app_config.log_path));
        }

        if (!g_app_config.verbose && !g_app_config.quiet) {
            str_val = config_get_string(FS_CFG_SECTION, "log_level", "INFO");
            g_app_config.log_level = log_string_to_level(str_val);
        }

        /* All regular entries in one table pass */
        cfg_table_apply();

        /* MB -> bytes conversion (table stores the raw MB knob) */
        uint_val = config_get_uint(FS_CFG_SECTION, "unpack_max_bytes",
                                   (uint32_t)(g_app_config.unpack_max_bytes /
                                              (1024 * 1024)));
        if (uint_val >= 1 && uint_val <= 4096) {
            g_app_config.unpack_max_bytes = (uint64_t)uint_val * 1024 * 1024;
        }
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Directory Setup
 * ============================================================================ */

static int setup_output_dir(void)
{
    struct stat st;

    if (stat(g_app_config.output_dir, &st) == 0) {
        if (!S_ISDIR(st.st_mode)) {
            LOG_ERROR("Output path is not a directory: %s",
                      g_app_config.output_dir);
            return -DPI_EINVAL;
        }
        if (access(g_app_config.output_dir, W_OK) != 0) {
            LOG_ERROR("No write permission for output directory: %s",
                      g_app_config.output_dir);
            return -DPI_EACCES;
        }
        return DPI_SUCCESS;
    }

    LOG_INFO("Creating output directory: %s", g_app_config.output_dir);
    if (mkdir(g_app_config.output_dir, 0755) != 0) {
        LOG_ERROR("Failed to create output directory: %s (%s)",
                  g_app_config.output_dir, strerror(errno));
        return -DPI_EINVAL;
    }

    return DPI_SUCCESS;
}

/* ============================================================================
 * Restore JSONL Event Parsing
 * ============================================================================ */

/* Find "key":"<value>" and JSON-unescape into out (dpi_json_escape only
 * emits \" \\ \n \t \r \b \f; other escapes do not occur) */
static bool json_str(const char *line, const char *key,
                     char *out, size_t out_size)
{
    const char *p = strstr(line, key);
    const char *v;
    size_t i = 0;

    if (p == NULL) {
        return false;
    }
    v = p + strlen(key);

    while (*v != '"' && *v != '\0') {
        char c = *v;

        if (c == '\\' && v[1] != '\0') {
            v++;
            switch (*v) {
            case '"':  c = '"';  break;
            case '\\': c = '\\'; break;
            case 'n':  c = '\n'; break;
            case 't':  c = '\t'; break;
            case 'r':  c = '\r'; break;
            case 'b':  c = '\b'; break;
            case 'f':  c = '\f'; break;
            default:   c = *v;   break;
            }
        }
        if (i + 1 < out_size) {
            out[i++] = c;
        }
        v++;
    }
    out[i] = '\0';

    return *v == '"';
}

static bool json_num(const char *line, const char *key, uint64_t *out)
{
    const char *p = strstr(line, key);
    char *end;

    if (p == NULL) {
        return false;
    }
    *out = strtoull(p + strlen(key), &end, 10);

    return end != p + strlen(key);
}

/* The event path must resolve inside the restore output directory:
 * realpath on both sides defeats symlink escapes (design §3) */
static bool path_in_restore_dir(const char *path)
{
    char resolved[FS_PATH_MAX];
    char dir_real[FS_PATH_MAX];
    size_t n;

    if (g_app_config.restore_dir[0] == '\0') {
        return false;
    }
    if (realpath(g_app_config.restore_dir, dir_real) == NULL) {
        return false;
    }
    if (realpath(path, resolved) == NULL) {
        return false;
    }

    n = strlen(dir_real);
    if (strncmp(resolved, dir_real, n) != 0) {
        return false;
    }
    return resolved[n] == '/' || resolved[n] == '\0';
}

/* Dotted-quad IPv4 -> host byte order; 0 when absent/unparsable (the IDS
 * stage treats 0 as "unknown" and skips address constraints). */
static uint32_t ipv4_from_text(const char *text)
{
    unsigned a;
    unsigned b;
    unsigned c;
    unsigned d;

    if (text == NULL || text[0] == '\0') {
        return 0;
    }
    if (sscanf(text, "%u.%u.%u.%u", &a, &b, &c, &d) != 4 ||
        a > 255 || b > 255 || c > 255 || d > 255) {
        return 0;
    }
    return (a << 24) | (b << 16) | (c << 8) | d;
}

/* Tail callback: parse one restore JSONL line */
static int on_restore_line(void *user, const char *line, size_t len)
{
    struct scan_file_ctx item;
    uint64_t file_id, flow_id, size;
    char path[SCAN_PATH_LEN];
    char ct[SCAN_CONTENT_TYPE_LEN];
    char md5_hex[SCAN_MD5_HEX_LEN];
    char sha256_hex[SCAN_SHA256_HEX_LEN];
    char src[64];
    char dst[64];
    char dir[16];
    uint64_t src_port = 0;
    uint64_t dst_port = 0;
    uint64_t ip_proto = 0;
    uint64_t vlan = 0;

    (void)user;
    (void)len;

    /* Only terminal success events carry a scannable artifact; failed
     * events (timeout/flow_expire) hold incomplete files: skip (§1.3) */
    if (!strstr(line, "\"event\":\"complete\"")) {
        if (strstr(line, "\"event\":\"failed\"")) {
            g_stats.events_failed_skipped++;
        }
        return SCAN_TAIL_CB_CONSUME;
    }

    memset(&item, 0, sizeof(item));

    if (!json_num(line, "\"file_id\":", &file_id) ||
        !json_num(line, "\"flow_id\":", &flow_id) ||
        !json_str(line, "\"path\":\"", path, sizeof(path)) ||
        path[0] == '\0') {
        /* Unparsable line: counted by the tail as a parse error */
        return SCAN_TAIL_CB_SKIP;
    }

    /* Optional fields (complete events normally carry them all) */
    if (!json_num(line, "\"size\":", &size)) {
        size = 0;
    }
    if (!json_str(line, "\"content_type\":\"", ct, sizeof(ct))) {
        ct[0] = '\0';
    }
    if (!json_str(line, "\"md5\":\"", md5_hex, sizeof(md5_hex))) {
        md5_hex[0] = '\0';
    }
    if (!json_str(line, "\"sha256\":\"", sha256_hex, sizeof(sha256_hex))) {
        sha256_hex[0] = '\0';
    }
    /* Flow identity (older restore events do not carry it: that is fine,
     * the IDS stage then only evaluates rules without header constraints) */
    if (!json_str(line, "\"src\":\"", src, sizeof(src))) {
        src[0] = '\0';
    }
    if (!json_str(line, "\"dst\":\"", dst, sizeof(dst))) {
        dst[0] = '\0';
    }
    if (!json_str(line, "\"dir\":\"", dir, sizeof(dir))) {
        dir[0] = '\0';
    }
    (void)json_num(line, "\"src_port\":", &src_port);
    (void)json_num(line, "\"dst_port\":", &dst_port);
    (void)json_num(line, "\"proto\":", &ip_proto);
    (void)json_num(line, "\"vlan\":", &vlan);

    /* Defense in depth: the path must live under the restore dir */
    if (!path_in_restore_dir(path)) {
        LOG_WARN("Scan: path outside restore dir rejected: %s", path);
        g_stats.scan_errors++;
        return SCAN_TAIL_CB_CONSUME;
    }

    if (scan_queue_full(g_queue)) {
        /* Backpressure: the line stays on disk in the restore JSONL */
        return SCAN_TAIL_CB_BACKPRESSURE;
    }

    item.file_id = file_id;
    item.flow_id = flow_id;
    item.size = (uint32_t)size;
    dpi_strlcpy(item.path, path, sizeof(item.path));
    dpi_strlcpy(item.declared_type, ct, sizeof(item.declared_type));
    dpi_strlcpy(item.md5_hex, md5_hex, sizeof(item.md5_hex));
    dpi_strlcpy(item.sha256_hex, sha256_hex, sizeof(item.sha256_hex));
    item.src_ip = ipv4_from_text(src);
    item.dst_ip = ipv4_from_text(dst);
    item.src_port = (uint16_t)src_port;
    item.dst_port = (uint16_t)dst_port;
    item.ip_proto = (uint8_t)ip_proto;
    item.vlan_id = (uint8_t)vlan;
    item.direction = (strcmp(dir, "upload") == 0) ? 1 : 0;

    scan_queue_push(g_queue, &item);

    return SCAN_TAIL_CB_CONSUME;
}

/* ============================================================================
 * Scanning
 * ============================================================================ */

/* L2 sink: hand one extracted child back to the scan queue */
static int submit_child(const struct scan_file_ctx *child, void *user)
{
    (void)user;

    if (scan_queue_full(g_queue)) {
        /* Backpressure: the stage stops unpacking (design §8) */
        return -DPI_EAGAIN;
    }
    return scan_queue_push(g_queue, child) ? DPI_SUCCESS : -DPI_EAGAIN;
}

static uint64_t now_us(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)(ts.tv_nsec / 1000);
}

static const char *error_reason(int err)
{
    switch (err) {
    case -DPI_ENOENT: return "enoent";
    case -DPI_EACCES: return "eacces";
    case -DPI_EIO:    return "io";
    case -DPI_ENOMEM: return "enomem";
    default:          return "error";
    }
}

static void process_one(const struct scan_file_ctx *item)
{
    struct scan_file_result result;
    uint64_t t0 = now_us();
    int ret;

    memset(&result, 0, sizeof(result));
    g_stats.files_scanned++;

    /* Per-file wall-time budget: scan_l0 checks the clock between read
     * chunks and aborts with -DPI_ETIMEOUT (design §8). Results filled
     * so far (magic type) stay in the result for the timeout event.
     * The stage chain (registered: l0) short-circuits on errors. */
    ret = scan_stage_run_all(item, &result);
    result.scan_us = now_us() - t0;

    if (ret == -DPI_ETIMEOUT) {
        g_stats.scan_timeouts++;
        scan_output_timeout_event(item->file_id, "budget_exceeded", &result);
        return;
    }

    if (ret != DPI_SUCCESS) {
        g_stats.scan_errors++;
        scan_output_error_event(item->file_id, error_reason(ret),
                                result.scan_us);
        return;
    }

    switch (result.verdict) {
    case SCAN_VERDICT_MALICIOUS:
        g_stats.verdict_malicious++;
        LOG_WARN("Scan: file_id %lu MALICIOUS (ti=%s) %s",
                 (unsigned long)item->file_id, result.ti_label, item->path);
        break;
    case SCAN_VERDICT_SUSPICIOUS:
        g_stats.verdict_suspicious++;
        break;
    default:
        g_stats.verdict_clean++;
        break;
    }

    scan_output_scan_event(item, &result);
}

/* ============================================================================
 * Statistics Output
 * ============================================================================ */

static void output_stats(void)
{
    struct scan_tail_stats ts;
    struct scan_repute_stats rs;
    char out_path[SCAN_PATH_LEN * 2];
    time_t elapsed;

    if (g_tail != NULL) {
        scan_tail_get_stats(g_tail, &ts);
    } else {
        memset(&ts, 0, sizeof(ts));
    }
    scan_repute_get_stats(&rs);

    elapsed = time(NULL) - g_start_time;

    LOG_INFO("=== File Scan Statistics ===");
    LOG_INFO("  Runtime:            %lu seconds", (unsigned long)elapsed);
    LOG_INFO("  Tail lag bytes:     %lu", (unsigned long)ts.lag_bytes);
    LOG_INFO("  Queue depth:        %u/%u",
             scan_queue_count(g_queue), scan_queue_capacity(g_queue));
    LOG_INFO("  Files scanned:      %lu",
             (unsigned long)g_stats.files_scanned);
    LOG_INFO("  Verdict clean:      %lu",
             (unsigned long)g_stats.verdict_clean);
    LOG_INFO("  Verdict suspicious: %lu",
             (unsigned long)g_stats.verdict_suspicious);
    LOG_INFO("  Verdict malicious:  %lu",
             (unsigned long)g_stats.verdict_malicious);
    LOG_INFO("  Failed skipped:     %lu",
             (unsigned long)g_stats.events_failed_skipped);
    LOG_INFO("  Tail parse errors:  %lu", (unsigned long)ts.parse_errors);
    LOG_INFO("  Scan errors:        %lu", (unsigned long)g_stats.scan_errors);
    LOG_INFO("  Scan timeouts:      %lu", (unsigned long)g_stats.scan_timeouts);
    LOG_INFO("  TI md5 black/white: %u/%u", rs.black_md5, rs.white_md5);
    LOG_INFO("  TI sha256 b/w:      %u/%u",
             rs.black_sha256, rs.white_sha256);
    LOG_INFO("  YARA rules:         %u%s", scan_yara_rule_count(),
             scan_yara_available() ? "" : " (stage idle)");
    {
        struct scan_unpack_stats us;

        scan_unpack_get_stats(&us);
        LOG_INFO("  Archives unpacked:  %llu/%llu identified, %llu children",
                 (unsigned long long)us.archives_unpacked,
                 (unsigned long long)us.archives_identified,
                 (unsigned long long)us.children_queued);
        LOG_INFO("  Unpack drops/caps:  %llu dropped, %llu skipped, "
                 "%llu bombs, %llu encrypted, %llu truncated",
                 (unsigned long long)us.children_dropped,
                 (unsigned long long)us.entries_skipped,
                 (unsigned long long)us.bombs,
                 (unsigned long long)us.encrypted,
                 (unsigned long long)us.truncated);
    }
    /* Result channel health: degraded = write failures disabled it and
     * results are being dropped until restart (design §8) */
    {
        struct scan_sandbox_stats ss;

        scan_sandbox_get_stats(&ss);
        LOG_INFO("  Sandbox:            %llu submitted, %llu verdicts, "
                 "%llu inflight", (unsigned long long)ss.submitted,
                 (unsigned long long)ss.verdicts,
                 (unsigned long long)ss.inflight);
        LOG_INFO("  Sandbox outcomes:   %llu bad, %llu suspicious, %llu clean,"
                 " %llu dropped, %llu unreachable, %llu timeouts, %llu cache "
                 "hits",
                 (unsigned long long)ss.verdict_malicious,
                 (unsigned long long)ss.verdict_suspicious,
                 (unsigned long long)ss.verdict_clean,
                 (unsigned long long)ss.dropped,
                 (unsigned long long)ss.unreachable,
                 (unsigned long long)ss.timeouts,
                 (unsigned long long)ss.cache_hits);
    }
    {
        struct scan_dlp_stats ds;

        scan_dlp_get_stats(&ds);
        LOG_INFO("  DLP scans/hits:     %llu files, %llu hits in %llu files",
                 (unsigned long long)ds.files_scanned,
                 (unsigned long long)ds.hits_total,
                 (unsigned long long)ds.files_with_hits);
        LOG_INFO("  DLP rules/keywords: %u rules, %u keywords",
                 ds.rules_enabled, ds.keywords_loaded);
    }
    LOG_INFO("  Output channel:     %s",
             scan_output_enabled() ? "enabled" : "DEGRADED (disabled)");
    if (scan_output_get_path(out_path, sizeof(out_path))) {
        LOG_INFO("  Output file:        %s", out_path);
    }
    LOG_INFO("============================");
}

/* ============================================================================
 * Pipeline Lifecycle
 * ============================================================================ */

/* Bring up the whole scan pipeline: directories, TI lists, the L0-L4
 * stage chain, the result output channel, the queue and the JSONL tail.
 * Returns 0 on success or the process exit code; pipeline_stop() is
 * safe to call after any outcome (every cleanup is idempotent, so no
 * startup path needs a hand-rolled unwind chain). */
static int pipeline_start(void)
{
    struct scan_l0_config l0_cfg;
    char state_file[512];
    int ret;

    /* Output directory (result JSONL + default state file) */
    if (g_app_config.output_dir[0] == '\0') {
        fprintf(stderr, "Error: [file_scan] output_dir is not set\n");
        return 1;
    }
    ret = setup_output_dir();
    if (ret != DPI_SUCCESS) {
        return 4;
    }

    /* Input directory must exist: no JSONL source is a configuration
     * error, not an idle-run situation */
    {
        struct stat st;

        if (stat(g_app_config.input_dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
            LOG_ERROR("Input directory missing: %s", g_app_config.input_dir);
            return 1;
        }
    }

    /* State file: explicit config value or <output_dir>/scan_state.json */
    if (g_app_config.state_file[0] != '\0') {
        snprintf(state_file, sizeof(state_file), "%s",
                 g_app_config.state_file);
    } else {
        snprintf(state_file, sizeof(state_file), "%s/scan_state.json",
                 g_app_config.output_dir);
    }

    /* TI lists: empty config value = that list stays absent */
    ret = scan_repute_init(g_app_config.ti_blacklist[0] != '\0'
                               ? g_app_config.ti_blacklist : NULL,
                           g_app_config.ti_whitelist[0] != '\0'
                               ? g_app_config.ti_whitelist : NULL,
                           g_app_config.max_ti_entries);
    if (ret != DPI_SUCCESS) {
        LOG_ERROR("Failed to initialize TI lists: %s", dpi_strerror(ret));
        return 1;
    }

    memset(&l0_cfg, 0, sizeof(l0_cfg));
    l0_cfg.entropy_high = g_app_config.entropy_high;
    l0_cfg.magic_sample_kb = g_app_config.magic_sample_kb;
    l0_cfg.entropy_sample_mb = 1;
    l0_cfg.scan_timeout_ms = g_app_config.scan_timeout_ms;
    scan_l0_set_config(&l0_cfg);

    /* L0 always runs; L1 YARA joins only with a usable rule set */
    ret = scan_stage_register("l0", scan_l0_run);
    if (ret < 0) {
        LOG_ERROR("Failed to register L0 stage: %s", dpi_strerror(ret));
        return 1;
    }

    scan_yara_set_timeout(g_app_config.scan_timeout_ms);
    ret = scan_yara_init(g_app_config.yara_rules_dir[0] != '\0'
                             ? g_app_config.yara_rules_dir : NULL,
                         g_app_config.yara_max_rules);
    if (ret != DPI_SUCCESS) {
        LOG_WARN("YARA stage disabled: %s", dpi_strerror(ret));
    } else if (scan_yara_available()) {
        ret = scan_stage_register("l1", scan_yara_run);
        if (ret < 0) {
            LOG_ERROR("Failed to register L1 stage: %s", dpi_strerror(ret));
            return 1;
        }
        LOG_INFO("L1 YARA stage registered (%u rules)",
                 scan_yara_rule_count());
    }

    /* L1r: IDS rules over the restored (reassembled) file content. The
     * data-plane stage only sees single payloads; this is where a content
     * pattern split across segments is found. */
    if (g_app_config.ids_rules_file[0] != '\0') {
        struct scan_ids_config ids_cfg;

        memset(&ids_cfg, 0, sizeof(ids_cfg));
        ids_cfg.rules_file = g_app_config.ids_rules_file;
        ids_cfg.vars_file = g_app_config.ids_vars_file;
        ids_cfg.max_bytes = SCAN_IDS_BYTES_DEFAULT;
        ids_cfg.max_hits = 64;
        ids_cfg.flag_suspicious = true;
        ids_cfg.scan_timeout_ms = g_app_config.scan_timeout_ms;

        if (scan_ids_init(&ids_cfg) != DPI_SUCCESS) {
            LOG_WARN("IDS rule stage disabled (bad rule file)");
        } else {
            ret = scan_stage_register("l1r", scan_ids_run);
            if (ret < 0) {
                LOG_ERROR("Failed to register IDS stage: %s",
                          dpi_strerror(ret));
                return 1;
            }
            LOG_INFO("L1r IDS stage registered (%u rules)",
                     scan_ids_rule_count());
        }
    }

    /* L2 archive unpacking joins last: the cheapest checks already ran
     * (design §2 D5) */
    if (g_app_config.unpack_enabled) {
        struct scan_unpack_config unpack_cfg;
        char temp_dir[512];

        if (g_app_config.unpack_temp_dir[0] != '\0') {
            dpi_strlcpy(temp_dir, g_app_config.unpack_temp_dir,
                        sizeof(temp_dir));
        } else {
            snprintf(temp_dir, sizeof(temp_dir), "%s/l2_unpack",
                     g_app_config.output_dir);
        }

        memset(&unpack_cfg, 0, sizeof(unpack_cfg));
        unpack_cfg.temp_dir = temp_dir;
        unpack_cfg.max_depth = g_app_config.unpack_max_depth;
        unpack_cfg.max_entries = g_app_config.unpack_max_entries;
        unpack_cfg.max_bytes = g_app_config.unpack_max_bytes;
        unpack_cfg.max_entry_bytes = g_app_config.unpack_max_entry_bytes;
        unpack_cfg.max_ratio = g_app_config.unpack_max_ratio;
        unpack_cfg.flag_encrypted = g_app_config.unpack_flag_encrypted;
        unpack_cfg.scan_timeout_ms = g_app_config.scan_timeout_ms;

        ret = scan_unpack_init(&unpack_cfg);
        if (ret != DPI_SUCCESS) {
            LOG_WARN("L2 unpack stage disabled: %s", dpi_strerror(ret));
        } else {
            scan_unpack_set_submit(submit_child, NULL);
            ret = scan_stage_register("l2", scan_unpack_run);
            if (ret < 0) {
                LOG_ERROR("Failed to register L2 stage: %s",
                          dpi_strerror(ret));
                return 1;
            }
            LOG_INFO("L2 unpack stage registered (depth=%u)",
                     g_app_config.unpack_max_depth);
        }
    }

    /* L3 rides on the same chain, so archive members get scanned too */
    if (g_app_config.dlp_enabled) {
        struct scan_dlp_config dlp_cfg;

        memset(&dlp_cfg, 0, sizeof(dlp_cfg));
        dlp_cfg.rules = (g_app_config.dlp_rules[0] != '\0')
                            ? g_app_config.dlp_rules
                            : NULL;
        dlp_cfg.keywords_path = (g_app_config.dlp_keywords[0] != '\0')
                                    ? g_app_config.dlp_keywords
                                    : NULL;
        dlp_cfg.max_bytes = g_app_config.dlp_max_bytes;
        dlp_cfg.max_hits = g_app_config.dlp_max_hits;
        dlp_cfg.flag_suspicious = g_app_config.dlp_flag;
        dlp_cfg.scan_timeout_ms = g_app_config.scan_timeout_ms;

        ret = scan_dlp_init(&dlp_cfg);
        if (ret != DPI_SUCCESS) {
            LOG_WARN("L3 DLP stage disabled: %s", dpi_strerror(ret));
        } else {
            ret = scan_stage_register("l3", scan_dlp_run);
            if (ret < 0) {
                LOG_ERROR("Failed to register L3 stage: %s",
                          dpi_strerror(ret));
                return 1;
            }
            LOG_INFO("L3 DLP stage registered");
        }
    }

    /* L4 submits samples out of band; results arrive as event=verdict */
    if (g_app_config.sandbox_url[0] != '\0') {
        struct scan_sandbox_config sb_cfg;

        memset(&sb_cfg, 0, sizeof(sb_cfg));
        sb_cfg.base_url = g_app_config.sandbox_url;
        sb_cfg.api_key = (g_app_config.sandbox_api_key[0] != '\0')
                             ? g_app_config.sandbox_api_key
                             : NULL;
        sb_cfg.queue_depth = g_app_config.sandbox_queue_depth;
        sb_cfg.timeout_ms = g_app_config.sandbox_timeout_ms;
        sb_cfg.verdict_timeout_ms = g_app_config.sandbox_verdict_timeout_ms;
        sb_cfg.poll_ms = g_app_config.sandbox_poll_ms;
        sb_cfg.retries = g_app_config.sandbox_retries;
        sb_cfg.cache_entries = g_app_config.sandbox_cache_entries;
        sb_cfg.cache_ttl_s = g_app_config.sandbox_cache_ttl_s;
        sb_cfg.upload_files = g_app_config.sandbox_upload_files;

        ret = scan_sandbox_init(&sb_cfg);
        if (ret != DPI_SUCCESS) {
            LOG_WARN("L4 sandbox stage disabled: %s", dpi_strerror(ret));
        } else if (!scan_sandbox_enabled()) {
            LOG_INFO("L4 sandbox not configured");
        } else {
            ret = scan_stage_register("l4", scan_sandbox_run);
            if (ret < 0) {
                LOG_ERROR("Failed to register L4 stage: %s",
                          dpi_strerror(ret));
                return 1;
            }
            LOG_INFO("L4 sandbox stage registered");
        }
    }

    ret = scan_output_init(g_app_config.output_dir,
                           g_app_config.output_rotate_mb);
    if (ret != DPI_SUCCESS) {
        LOG_ERROR("Failed to initialize scan output: %s", dpi_strerror(ret));
        return 4;
    }
    if (g_app_config.output_compress) {
        scan_output_set_compress(true);
        LOG_INFO("Scan output: rotated files are gzip-compressed");
    }

    g_queue = scan_queue_create(g_app_config.max_queue_depth);
    if (g_queue == NULL) {
        LOG_ERROR("Failed to allocate scan queue (%u entries)",
                  g_app_config.max_queue_depth);
        return 1;
    }

    g_tail = scan_tail_create(g_app_config.input_dir, state_file,
                              on_restore_line, NULL);
    if (g_tail == NULL) {
        LOG_ERROR("Failed to create JSONL tail on %s",
                  g_app_config.input_dir);
        return 1;
    }

    LOG_INFO("File scan process ready (input=%s, output=%s)",
             g_app_config.input_dir, g_app_config.output_dir);
    LOG_INFO("Restore trust prefix: %s", g_app_config.restore_dir);

    return DPI_SUCCESS;
}

/* Tear down everything the pipeline holds. Safe from any state: each
 * module cleanup is idempotent, and the queue/tail handles are NULL
 * when startup failed before creating them. Unpack budgets are forced
 * out before the queue memory goes away (children still queued at
 * SIGQUIT never reach scan_unpack_release()). */
static void pipeline_stop(void)
{
    if (g_tail != NULL) {
        scan_tail_save_state(g_tail);
        scan_tail_destroy(g_tail);
        g_tail = NULL;
    }
    scan_unpack_cleanup();
    if (g_queue != NULL) {
        scan_queue_destroy(g_queue);
        g_queue = NULL;
    }
    scan_output_cleanup();
    scan_yara_cleanup();
    scan_ids_cleanup();
    scan_dlp_cleanup();
    scan_sandbox_cleanup();
    scan_repute_cleanup();
}

/* ============================================================================
 * Main Entry Point
 * ============================================================================ */

int main(int argc, char **argv)
{
    log_config_t log_config;
    struct scan_sandbox_result sb_result;
    time_t last_stats_time;
    int ret;

    g_start_time = time(NULL);
    last_stats_time = g_start_time;

    signal(SIGINT, signal_handler_quit);
    signal(SIGTERM, signal_handler_quit);
    signal(SIGQUIT, signal_handler_quit);
    signal(SIGUSR1, signal_handler_stats);
    signal(SIGHUP, signal_handler_reload);

    ret = parse_args(argc, argv);
    if (ret != DPI_SUCCESS) {
        return 1;
    }

    ret = config_init();
    if (ret != DPI_SUCCESS) {
        fprintf(stderr, "Failed to initialize config system\n");
        return 1;
    }

    ret = load_config();
    if (ret != DPI_SUCCESS) {
        config_cleanup();
        return 1;
    }

    /* Fail-fast: a disabled switch exits quietly; enabled without an
     * input source is a configuration error (design §2.1) */
    if (!g_app_config.enabled) {
        printf("File scan disabled by configuration\n");
        config_cleanup();
        return 0;
    }
    if (g_app_config.input_dir[0] == '\0') {
        fprintf(stderr,
                "Error: [file_scan] enabled but input_dir is not set; "
                "point it at [file_restore] structured_output_dir\n");
        config_cleanup();
        return 1;
    }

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
        return 1;
    }

    LOG_INFO("DPI Engine File Scan v%s starting...", DPI_VERSION_STRING);

    /* Bring up directories, TI lists, the stage chain, output, queue
     * and tail; pipeline_stop() unwinds any partial startup */
    ret = pipeline_start();
    if (ret != 0) {
        config_cleanup();
        return ret;
    }

    /* Main loop: poll tail -> scan queue -> idle sleep */
    while (!g_quit) {
        int consumed = 0;
        struct scan_file_ctx item_buf;
        struct timespec ts = {
            .tv_sec = g_app_config.input_poll_ms / 1000,
            .tv_nsec = (long)(g_app_config.input_poll_ms % 1000) * 1000000L,
        };

        /* Backpressure: with a full queue, do not read the tail. Events
         * remain on disk in the restore JSONL (nothing is lost) */
        if (!scan_queue_full(g_queue)) {
            consumed = scan_tail_poll(g_tail);
            if (consumed < 0) {
                LOG_WARN("Tail poll error: %s", dpi_strerror(consumed));
            }
        }

        while (!g_quit && scan_queue_pop(g_queue, &item_buf)) {
            process_one(&item_buf);
            /* Drop this context's unpack reference (design §4.3): the only
             * release point, so process_one()'s early returns stay clean */
            scan_unpack_release(&item_buf);
        }

        /* Delayed sandbox results are written here, from the main thread
         * only (design §2 D3) */
        while (scan_sandbox_poll(&sb_result)) {
            if (sb_result.kind == SANDBOX_RESULT_VERDICT) {
                scan_output_verdict_event(&sb_result);
            } else {
                scan_output_sandbox_error_event(&sb_result);
            }
        }

        /* Keep results observable during idle rounds */
        scan_output_flush();

        if (g_reload_request) {
            g_reload_request = 0;
            if (scan_repute_reload() == DPI_SUCCESS) {
                LOG_INFO("TI lists reloaded");
            } else {
                LOG_WARN("TI reload failed, keeping previous lists");
            }
            if (scan_yara_reload() == DPI_SUCCESS) {
                LOG_INFO("YARA rules reloaded (%u rules)",
                         scan_yara_rule_count());
            } else {
                LOG_WARN("YARA reload failed, keeping previous rules");
            }
            /* IDS rules are reloaded the same way; the stage swaps the rule
             * set between two files, so no in-flight scan is affected. */
            if (scan_ids_available()) {
                if (scan_ids_reload() == DPI_SUCCESS) {
                    LOG_INFO("IDS rules reloaded (%u rules)",
                             scan_ids_rule_count());
                } else {
                    LOG_WARN("IDS reload failed, keeping previous rules");
                }
            }
        }

        if (g_stats_request) {
            g_stats_request = 0;
            output_stats();
        }

        if (g_app_config.stats_interval > 0) {
            time_t now = time(NULL);

            if (now - last_stats_time >= (time_t)g_app_config.stats_interval) {
                output_stats();
                last_stats_time = now;
            }
        }

        /* Nothing new -> sleep until the next poll round */
        if (consumed <= 0 && !g_quit) {
            nanosleep(&ts, NULL);
        }
    }

    /* Shutdown */
    LOG_INFO("Shutting down file scan process...");
    output_stats();

    pipeline_stop();
    config_cleanup();
    log_cleanup();

    LOG_INFO("File scan process stopped");

    return 0;
}
