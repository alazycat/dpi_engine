/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * test_perf_dlp.c - L3 DLP matcher throughput benchmark
 *
 * Purpose (smell report W1): decide with numbers, not with a guess,
 * whether the per-rule matcher kernel in src/scan/scan_dlp.c still needs
 * a multi-pattern engine (Aho-Corasick) or whether the Boyer-Moore-
 * Horspool kernel plus the O(n) shape scanners are already inside the
 * stage budget.
 *
 * Method: one synthetic text file per size, warmed into the page cache,
 * then measure two paths over the same bytes:
 *
 *   read   : the same 64 KiB read(2) loop scan_dlp uses (the I/O floor)
 *   stage  : a full scan_dlp_run() (malloc + read + text gate + matchers)
 *
 * stage - read is the matcher + gate cost. The synthetic content
 * deliberately carries no secrets: the expensive case for a DLP stage is
 * the buffer that never hits, because then no rule short-circuits on the
 * hit budget.
 *
 * Usage:
 *   test_perf_dlp [-m 0.0625,1,4] [-n min_iters] [-t target_ms]
 *
 *   -m  sizes in MiB, comma separated (default: 1,4)
 *   -n  minimum iterations per case (default: 3)
 *   -t  target wall time per case in ms (default: 300)
 */

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "scan/scan_dlp.h"
#include "common/log.h"
#include "dpi_errno.h"

/* ============================================================================
 * Tunables
 * ============================================================================ */

#define DLP_READ_BUF     (64 * 1024)      /* must mirror scan_dlp.c */
#define MAX_ITERS        200
#define MAX_SIZES        6
#define MAX_TEXT         8u * 1024 * 1024

static uint64_t s_target_ns = 300ull * 1000000ull;
static unsigned s_min_iters = 3;

/* ============================================================================
 * Content Generation
 * ============================================================================ */

static const char *const s_words[] = {
    "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf",
    "hotel", "india", "juliet", "kilo", "lima", "mike", "november",
    "oscar", "papa", "quebec", "romeo", "sierra", "tango", "uniform",
    "victor", "whiskey", "xray", "yankee", "zulu", "invoice", "report",
    "quarterly", "customer", "address", "comment", "summary",
};

#define WORD_COUNT (sizeof(s_words) / sizeof(s_words[0]))

static uint64_t rng_next(uint64_t *s)
{
    uint64_t x = *s;

    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

/**
 * Fill @p len bytes with printable prose: mostly words (so the char-class
 * scanners run their normal per-byte path), a sprinkle of digits and the
 * separators that show up in restored documents, one JSON line every so
 * often. Every byte is in [0x20, 0x7e] or '\n' so looks_text() accepts it.
 *
 * @return 0 on success, -1 when the buffer would overflow
 */
static int fill_text(uint8_t *buf, size_t len, uint64_t seed)
{
    static const char json_fmt[] =
        "{\"id\": %u, \"name\": \"%s\", \"ts\": \"2026-12-04T%02u:%02u:%02uZ\", "
        "\"note\": \"%s %s\"}\n";
    size_t off = 0;
    unsigned line = 0;

    while (off < len) {
        char tmp[256];
        int n;

        if ((line++ % 9) == 0) {
            n = snprintf(tmp, sizeof(tmp), json_fmt,
                         (unsigned)(rng_next(&seed) % 1000000),
                         s_words[rng_next(&seed) % WORD_COUNT],
                         (unsigned)(rng_next(&seed) % 24),
                         (unsigned)(rng_next(&seed) % 60),
                         (unsigned)(rng_next(&seed) % 60),
                         s_words[rng_next(&seed) % WORD_COUNT],
                         s_words[rng_next(&seed) % WORD_COUNT]);
        } else {
            size_t col = 0;
            size_t cap = (size_t)(40 + rng_next(&seed) % 40);

            n = 0;
            while (col < cap && n < (int)sizeof(tmp) - 16) {
                int w = snprintf(tmp + n, sizeof(tmp) - (size_t)n, "%s ",
                                 s_words[rng_next(&seed) % WORD_COUNT]);

                n += w;
                col += (size_t)w;
            }
            if (n > 0) {
                tmp[n - 1] = '\n';    /* drop the trailing space */
            }
        }        if (n <= 0) {
            return -1;
        }
        if (off + (size_t)n > len) {
            buf[off] = '\n';
            off = len;
            break;
        }
        memcpy(buf + off, tmp, (size_t)n);
        off += (size_t)n;
    }

    return 0;
}

/* ============================================================================
 * Helpers
 * ============================================================================ */

static uint64_t now_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static int write_keyword_file(const char *path, uint32_t count)
{
    FILE *fp = fopen(path, "w");
    uint32_t i;

    if (fp == NULL) {
        return -1;
    }

    /* Terms that cannot occur in the generated prose: worst case is a full
     * scan with no match, which is what we want to measure. */
    for (i = 0; i < count; i++) {
        fprintf(fp, "zzkw%04u-needle-%s\n", i, s_words[i % WORD_COUNT]);
    }
    fclose(fp);
    return 0;
}

/**
 * One pass of the read loop scan_dlp_run uses: 64 KiB read(2) calls into
 * a pre-allocated buffer. Returns the elapsed nanoseconds, or 0 on error.
 */
static uint64_t read_pass(const char *path, uint8_t *buf, size_t size)
{
    uint64_t t0 = now_ns();
    size_t total = 0;
    int fd = open(path, O_RDONLY);

    if (fd < 0) {
        return 0;
    }

    while (total < size) {
        size_t want = size - total;
        ssize_t n;

        if (want > DLP_READ_BUF) {
            want = DLP_READ_BUF;
        }
        n = read(fd, buf + total, want);
        if (n <= 0) {
            break;
        }
        total += (size_t)n;
    }
    close(fd);

    return now_ns() - t0;
}

/**
 * Measure the I/O floor the same way bench_case measures the stage:
 * warmup pass, then iterate until the time target is met.
 */
static uint64_t bench_read(const char *path, uint8_t *buf, size_t size,
                           uint64_t *out_ns, uint64_t *out_min_ns,
                           uint64_t *out_iters)
{
    uint64_t total_ns = 0;
    uint64_t best_ns = 0;
    uint64_t iters = 0;

    (void)read_pass(path, buf, size);          /* warmup */

    while (iters < MAX_ITERS) {
        uint64_t one = read_pass(path, buf, size);

        if (one == 0) {
            break;
        }
        total_ns += one;
        if (best_ns == 0 || one < best_ns) {
            best_ns = one;
        }
        iters++;
        if (iters >= s_min_iters && total_ns >= s_target_ns) {
            break;
        }
    }

    if (iters == 0) {
        *out_ns = 0;
        *out_min_ns = 0;
        *out_iters = 0;
        return 0;
    }

    *out_ns = total_ns / iters;
    *out_min_ns = best_ns;
    *out_iters = iters;
    return *out_ns;
}

static void bench_case(const char *label, const char *rules,
                       const char *keywords_path, const char *path, size_t size,
                       uint64_t read_min_ns, uint64_t *out_stage_min_ns,
                       uint64_t *out_stage_mean_ns, uint64_t *out_iters)
{
    struct scan_dlp_config cfg;
    struct scan_file_result result;
    struct scan_file_ctx ctx;
    uint64_t total_ns = 0;
    uint64_t best_ns = 0;
    unsigned iters = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.rules = rules;
    cfg.keywords_path = keywords_path;
    cfg.max_bytes = (uint32_t)size;
    cfg.max_hits = SCAN_DLP_HITS_DEFAULT;
    cfg.flag_suspicious = true;
    cfg.scan_timeout_ms = 0;

    if (scan_dlp_init(&cfg) != DPI_SUCCESS) {
        fprintf(stderr, "  %-28s init failed\n", label);
        *out_stage_min_ns = 0;
        *out_stage_mean_ns = 0;
        *out_iters = 0;
        return;
    }

    memset(&ctx, 0, sizeof(ctx));
    ctx.file_id = 1;
    snprintf(ctx.path, sizeof(ctx.path), "%s", path);

    /* Warmup (page cache + uninit first-touch of the 4 MiB malloc) */
    memset(&result, 0, sizeof(result));
    (void)scan_dlp_run(&ctx, &result);

    while (iters < MAX_ITERS) {
        uint64_t t0;
        uint64_t one;

        memset(&result, 0, sizeof(result));
        t0 = now_ns();
        (void)scan_dlp_run(&ctx, &result);
        one = now_ns() - t0;
        total_ns += one;
        if (best_ns == 0 || one < best_ns) {
            best_ns = one;
        }
        iters++;

        if (iters >= s_min_iters && total_ns >= s_target_ns) {
            break;
        }
    }

    scan_dlp_cleanup();

    *out_stage_min_ns = best_ns;
    *out_stage_mean_ns = total_ns / iters;
    *out_iters = iters;

    {
        double mb = (double)size / (1024.0 * 1024.0);
        double stage_min_ms = (double)best_ns / 1e6;
        double stage_mean_ms = (double)(total_ns / iters) / 1e6;
        double read_ms = (double)read_min_ns / 1e6;
        double scan_ms = stage_min_ms - read_ms;
        double scan_mbs = (scan_ms > 0.0) ? mb / (scan_ms / 1000.0) : 0.0;

        printf("  %-30s %6u %9.3f %9.3f %9.3f %9.3f %9.1f\n",
               label, iters, read_ms, stage_min_ms, stage_mean_ms, scan_ms,
               scan_mbs);
    }
}

/* ============================================================================
 * Main
 * ============================================================================ */

struct dlp_case {
    const char *label;
    const char *rules;
    uint32_t keywords;
};

static const struct dlp_case s_cases[] = {
    { "rules=email",       "email",      0 },
    { "rules=cn_id",       "cn_id",      0 },
    { "rules=phone_cn",    "phone_cn",   0 },
    { "rules=card",        "card",       0 },
    { "rules=aws_key",     "aws_key",    0 },
    { "rules=gcp_key",     "gcp_key",    0 },
    { "rules=jwt",         "jwt",        0 },
    { "rules=private_key", "private_key",0 },
    { "rules=password",    "password",   0 },
    { "rules=all-builtin", "email,cn_id,phone_cn,card,aws_key,gcp_key,jwt,"
                           "private_key,password", 0 },
    { "keywords=1",        "keyword",    1 },
    { "keywords=10",       "keyword",    10 },
    { "keywords=100",      "keyword",    100 },
    { "keywords=1000",     "keyword",    1000 },
    { "all+rules+kw=1000", NULL,         1000 },
};

#define CASE_COUNT (sizeof(s_cases) / sizeof(s_cases[0]))

static void usage(const char *argv0)
{
    printf("usage: %s [-m sizes_mib] [-n min_iters] [-t target_ms]\n",
           argv0);
    printf("  sizes_mib  comma separated, e.g. 0.0625,1,4 (default 1,4)\n");
}

int main(int argc, char **argv)
{
    double sizes[MAX_SIZES] = { 1.0, 4.0 };
    unsigned size_count = 2;
    char work_dir[256];
    char text_path[320];
    char kw_path[320];
    uint8_t *text;
    unsigned s;
    int opt;

    (void)log_init_default();

    while ((opt = getopt(argc, argv, "m:n:t:h")) != -1) {
        switch (opt) {
        case 'm': {
            char *p = optarg;

            size_count = 0;
            while (p != NULL && *p != '\0' && size_count < MAX_SIZES) {
                double v = strtod(p, &p);

                if (v <= 0.0 || v * 1024.0 * 1024.0 > (double)MAX_TEXT) {
                    fprintf(stderr, "bad size: %s\n", optarg);
                    return 2;
                }
                sizes[size_count++] = v;
                if (*p == ',') {
                    p++;
                }
            }
            break;
        }
        case 'n':
            s_min_iters = (unsigned)strtoul(optarg, NULL, 10);
            if (s_min_iters == 0) {
                s_min_iters = 1;
            }
            break;
        case 't':
            s_target_ns = strtoull(optarg, NULL, 10) * 1000000ull;
            break;
        case 'h':
        default:
            usage(argv[0]);
            return (opt == 'h') ? 0 : 2;
        }
    }

    snprintf(work_dir, sizeof(work_dir), "/tmp/perf_dlp_%ld", (long)getpid());
    if (mkdir(work_dir, 0700) != 0 && errno != EEXIST) {
        fprintf(stderr, "cannot create %s: %s\n", work_dir, strerror(errno));
        return 1;
    }
    snprintf(text_path, sizeof(text_path), "%s/blob.txt", work_dir);

    text = malloc(MAX_TEXT);
    if (text == NULL) {
        fprintf(stderr, "cannot allocate %u bytes\n", MAX_TEXT);
        return 1;
    }

    printf("DPI Engine - L3 DLP matcher throughput\n");
    printf("(content: printable prose with no secrets -> no rule short-circuits)\n\n");

    for (s = 0; s < size_count; s++) {
        size_t size = (size_t)(sizes[s] * 1024.0 * 1024.0);
        uint32_t kw;
        FILE *fp;
        unsigned i;

        if (fill_text(text, size, 0x9e3779b97f4a7c15ull + s) != 0) {
            fprintf(stderr, "text generation failed for %zu bytes\n", size);
            continue;
        }
        fp = fopen(text_path, "wb");
        if (fp == NULL) {
            fprintf(stderr, "cannot write %s\n", text_path);
            continue;
        }
        if (fwrite(text, 1, size, fp) != size) {
            fprintf(stderr, "short write to %s\n", text_path);
            fclose(fp);
            continue;
        }
        fclose(fp);

        /* Keyword lists: one file per distinct count, built once per size */
        for (i = 0; i < CASE_COUNT; i++) {
            kw = s_cases[i].keywords;

            if (kw == 0) {
                continue;
            }
            snprintf(kw_path, sizeof(kw_path), "%s/kw_%u.txt", work_dir, kw);
            if (write_keyword_file(kw_path, kw) != 0) {
                fprintf(stderr, "cannot write %s\n", kw_path);
                return 1;
            }
        }

        /* Warm the page cache, then measure the I/O floor */
        {
            uint64_t read_ns = 0;
            uint64_t read_min_ns = 0;
            uint64_t read_iters = 0;

            (void)bench_read(text_path, text, size, &read_ns, &read_min_ns,
                             &read_iters);

            printf("--- %zu bytes (%.2f MiB) ---\n", size, sizes[s]);
            printf("  %-30s %6s %9s %9s %9s %9s %9s\n",
                   "case", "iters", "read_min", "stage_min", "stage_mean",
                   "scan_min", "scan/MBs");
            printf("  %-30s %6" PRIu64 " %9.3f %9s %9s %9s %9s\n",
                   "read-only (I/O floor)", read_iters,
                   (double)read_min_ns / 1e6, "-", "-", "-", "-");

            for (i = 0; i < CASE_COUNT; i++) {
                uint64_t stage_min_ns = 0;
                uint64_t stage_mean_ns = 0;
                uint64_t iters = 0;

                kw = s_cases[i].keywords;
                if (kw > 0) {
                    snprintf(kw_path, sizeof(kw_path), "%s/kw_%u.txt",
                             work_dir, kw);
                } else {
                    kw_path[0] = '\0';
                }
                bench_case(s_cases[i].label, s_cases[i].rules,
                           (kw > 0) ? kw_path : NULL, text_path, size,
                           read_min_ns, &stage_min_ns, &stage_mean_ns,
                           &iters);
            }
            printf("\n");
        }
    }

    free(text);
    {
        char cmd[400];

        snprintf(cmd, sizeof(cmd), "rm -rf '%s'", work_dir);
        if (system(cmd) != 0) {
            /* best effort */
        }
    }

    return 0;
}
