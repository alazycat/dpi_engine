/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * fuzz_driver.c - Standalone mutation-fuzz driver
 *
 * Compiled only for FUZZ_STANDALONE builds (the default in meson). The
 * driver keeps the mutator deliberately dull: coverage-guided fuzzing is
 * what libFuzzer is for, and the same target file feeds it when clang is
 * available. What this driver does provide is the part that matters for
 * a crash hunt on gcc: process isolation, a wall-clock watchdog, corpus
 * loading, and inputs saved on disk for replay.
 */

#include <dirent.h>
#include <errno.h>
#include <stdbool.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "fuzz_driver.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define CORPUS_MAX_FILES    64
#define BATCH_MAX           32      /* inputs per forked child */
#define CORPUS_MAX_BYTES    (256 * 1024)
#define MUTATE_MAX_BYTES    (256 * 1024 + 4096)
#define ARG_MAX_ITERATIONS  100000000ll

/* ============================================================================
 * Types
 * ============================================================================ */

struct corpus {
    uint8_t *data[CORPUS_MAX_FILES];
    size_t size[CORPUS_MAX_FILES];
    size_t count;
};

/**
 * Inputs shared with the child (MAP_SHARED). The child publishes which
 * slot it is executing so a crash/timeout can be attributed to the exact
 * input without a fork per input -- forking is what limits throughput
 * under ASan.
 */
struct shared_batch {
    volatile sig_atomic_t current;
    size_t count;
    size_t sizes[BATCH_MAX];
    uint8_t data[BATCH_MAX][MUTATE_MAX_BYTES];
};

struct fuzz_stats {
    long long iterations;
    long long crashes;
    long long timeouts;
    long long failures;      /**< fuzz_one() returned nonzero */
    long long exec_us;
};

/* ============================================================================
 * PRNG (xorshift64*, deterministic per -s seed)
 * ============================================================================ */

static uint64_t s_rng_state = 0x9e3779b97f4a7c15ull;

static uint64_t rng_next(void)
{
    uint64_t x = s_rng_state;

    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    s_rng_state = x;
    return x * 0x2545f4914f6cdd1dull;
}

static size_t rng_below(size_t limit)
{
    return (limit == 0) ? 0 : (size_t)(rng_next() % (uint64_t)limit);
}

/* ============================================================================
 * Corpus
 * ============================================================================ */

static bool corpus_add(struct corpus *c, const uint8_t *data, size_t size)
{
    uint8_t *copy;

    if (c->count >= CORPUS_MAX_FILES || size == 0 || size > CORPUS_MAX_BYTES) {
        return false;
    }

    copy = malloc(size);
    if (copy == NULL) {
        return false;
    }
    memcpy(copy, data, size);

    c->data[c->count] = copy;
    c->size[c->count] = size;
    c->count++;
    return true;
}

static void corpus_free(struct corpus *c)
{
    size_t i;

    for (i = 0; i < c->count; i++) {
        free(c->data[i]);
    }
    c->count = 0;
}

static void corpus_load_dir(struct corpus *c, const char *dir)
{
    DIR *dp;
    struct dirent *de;

    dp = opendir(dir);
    if (dp == NULL) {
        fprintf(stderr, "[fuzz] corpus dir %s: %s\n", dir, strerror(errno));
        return;
    }

    while ((de = readdir(dp)) != NULL) {
        char path[1024];
        struct stat st;
        uint8_t *buf;
        FILE *fp;
        size_t n;

        if (de->d_name[0] == '.') {
            continue;
        }
        if (snprintf(path, sizeof(path), "%s/%s", dir, de->d_name) >=
            (int)sizeof(path)) {
            continue;
        }
        if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
            continue;
        }

        buf = malloc((size_t)st.st_size);
        if (buf == NULL) {
            continue;
        }
        fp = fopen(path, "rb");
        if (fp == NULL) {
                    continue;
        }
        n = fread(buf, 1, (size_t)st.st_size, fp);
        fclose(fp);

        if (!corpus_add(c, buf, n)) {
                } else {
                }
    }

    closedir(dp);
}

static void corpus_load_builtin(struct corpus *c)
{
    const struct fuzz_seed *seeds = NULL;
    size_t count = 0;
    size_t i;

    fuzz_get_builtin_seeds(&seeds, &count);
    for (i = 0; i < count; i++) {
        corpus_add(c, seeds[i].data, seeds[i].size);
    }
}

/* ============================================================================
 * Mutation
 * ============================================================================ */

static size_t mutate(const struct corpus *c, uint8_t *out, size_t cap)
{
    size_t pick = rng_below(c->count);
    const uint8_t *base = c->data[pick];
    size_t len = c->size[pick];
    size_t rounds = 1 + rng_below(8);
    size_t r;

    if (len > cap) {
        len = cap;
    }
    memcpy(out, base, len);

    for (r = 0; r < rounds; r++) {
        size_t pos;

        switch (rng_below(7)) {
        case 0: /* bit flip */
            if (len == 0) {
                break;
            }
            pos = rng_below(len);
            out[pos] ^= (uint8_t)(1u << rng_below(8));
            break;
        case 1: /* byte rewrite */
            if (len == 0) {
                break;
            }
            out[rng_below(len)] = (uint8_t)rng_next();
            break;
        case 2: /* insert a run of bytes */
            if (len + 16 >= cap) {
                break;
            }
            pos = rng_below(len + 1);
            {
                size_t n = 1 + rng_below(16);
                size_t i;

                if (len + n > cap) {
                    n = cap - len;
                }
                memmove(out + pos + n, out + pos, len - pos);
                for (i = 0; i < n; i++) {
                    out[pos + i] = (uint8_t)rng_next();
                }
                len += n;
            }
            break;
        case 3: /* delete a range */
            if (len < 2) {
                break;
            }
            pos = rng_below(len);
            {
                size_t n = 1 + rng_below(len - pos);

                memmove(out + pos, out + pos + n, len - pos - n);
                len -= n;
            }
            break;
        case 4: /* splice with another seed */
            if (c->count < 2 || len == 0) {
                break;
            }
            {
                size_t other = rng_below(c->count);
                size_t take = 1 + rng_below(c->size[other]);
                size_t off = rng_below(c->size[other] - take + 1);
                size_t at = rng_below(len + 1);

                if (take > cap - len) {
                    take = cap - len;
                }
                memmove(out + at + take, out + at, len - at);
                memcpy(out + at, c->data[other] + off, take);
                len += take;
            }
            break;
        case 5: /* truncate */
            if (len > 1) {
                len = 1 + rng_below(len - 1);
            }
            break;
        default: /* zero a window */
            if (len == 0) {
                break;
            }
            pos = rng_below(len);
            {
                size_t n = 1 + rng_below(len - pos);

                memset(out + pos, 0, n);
            }
            break;
        }
    }

    return len;
}

/* ============================================================================
 * Execution
 * ============================================================================ */

static void arm_watchdog(int timeout_ms)
{
    struct itimerval it;

    memset(&it, 0, sizeof(it));
    it.it_value.tv_sec = timeout_ms / 1000;
    it.it_value.tv_usec = (timeout_ms % 1000) * 1000;
    setitimer(ITIMER_REAL, &it, NULL);
}

/**
 * Run the prepared slots of @p sh in one forked child.
 *
 * The child publishes the slot it is executing, so a signal can be
 * attributed to the exact input. exit() rather than _exit() keeps the
 * sanitizer leak check running once per batch.
 *
 * @return 0 clean, 1 crash/signal, 2 watchdog timeout, 3 nonzero return
 */
static int run_batch(struct shared_batch *sh, int timeout_ms, int *sig_out)
{
    pid_t pid;
    int status = 0;

    *sig_out = 0;
    sh->current = -1;

    pid = fork();
    if (pid < 0) {
        fprintf(stderr, "[fuzz] fork failed: %s\n", strerror(errno));
        exit(1);
    }

    if (pid == 0) {
        size_t i;

        for (i = 0; i < sh->count; i++) {
            int rc;

            sh->current = (sig_atomic_t)i;
            arm_watchdog(timeout_ms);
            rc = fuzz_one(sh->data[i], sh->sizes[i]);
            if (rc != 0) {
                fflush(NULL);
                exit(rc & 0x7f);
            }
        }
        fflush(NULL);
        exit(0);
    }

    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            fprintf(stderr, "[fuzz] waitpid failed: %s\n", strerror(errno));
            exit(1);
        }
    }

    if (WIFSIGNALED(status)) {
        *sig_out = WTERMSIG(status);
        /* SIGALRM is our own watchdog */
        return (*sig_out == SIGALRM) ? 2 : 1;
    }

    if (WEXITSTATUS(status) != 0) {
        return 3;
    }

    return 0;
}

static void write_crash(const char *dir, const char *target, long long seq,
                        int sig, const uint8_t *data, size_t size)
{
    char path[1024];
    FILE *fp;

    if (snprintf(path, sizeof(path), "%s/crash-%s-%lld-sig%d.bin", dir, target,
                 seq, sig) >= (int)sizeof(path)) {
        return;
    }

    fp = fopen(path, "wb");
    if (fp == NULL) {
        return;
    }
    fwrite(data, 1, size, fp);
    fclose(fp);

    fprintf(stderr, "[fuzz] saved %s (%zu bytes)\n", path, size);
}

static long long now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "usage: %s [-n iterations] [-t timeout_ms] [-s rng_seed]\n"
            "          [-c corpus_dir] [-o crash_dir] [-q]\n"
            "  -n  inputs to run (default 10000)\n"
            "  -t  per-input watchdog in ms (default 2000)\n"
            "  -c  seed corpus directory (default: built-in seeds)\n"
            "  -o  directory for crash inputs (default: .)\n",
            prog);
}

int main(int argc, char **argv)
{
    struct corpus corpus;
    struct fuzz_stats stats;
    const char *corpus_dir = NULL;
    const char *crash_dir = ".";
    const char *target = "fuzz";
    long long iterations = 10000;
    int timeout_ms = 2000;
    int batch = 16;
    bool verify_seeds = false;
    bool quiet = false;
    struct shared_batch *sh;
    long long started;
    int opt;

    if (argc > 0 && strrchr(argv[0], '/') != NULL) {
        target = strrchr(argv[0], '/') + 1;
    }

    while ((opt = getopt(argc, argv, "n:t:b:s:c:o:qVh")) != -1) {
        switch (opt) {
        case 'n':
            iterations = strtoll(optarg, NULL, 10);
            break;
        case 't':
            timeout_ms = (int)strtol(optarg, NULL, 10);
            break;
        case 's':
            s_rng_state = (uint64_t)strtoull(optarg, NULL, 0);
            break;
        case 'c':
            corpus_dir = optarg;
            break;
        case 'o':
            crash_dir = optarg;
            break;
        case 'b':
            batch = (int)strtol(optarg, NULL, 10);
            break;
        case 'q':
            quiet = true;
            break;
        case 'V':
            verify_seeds = true;
            break;
        default:
            usage(argv[0]);
            return 1;
        }
    }

    if (iterations <= 0 || iterations > ARG_MAX_ITERATIONS) {
        iterations = 10000;
    }
    if (timeout_ms <= 0) {
        timeout_ms = 2000;
    }
    if (batch < 1 || batch > BATCH_MAX) {
        batch = 16;
    }

    memset(&corpus, 0, sizeof(corpus));
    memset(&stats, 0, sizeof(stats));

    if (corpus_dir != NULL) {
        corpus_load_dir(&corpus, corpus_dir);
    }
    if (corpus.count == 0) {
        corpus_load_builtin(&corpus);
    }
    if (corpus.count == 0) {
        fprintf(stderr, "[fuzz] no usable seeds\n");
        return 1;
    }

    sh = mmap(NULL, sizeof(*sh), PROT_READ | PROT_WRITE,
              MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (sh == MAP_FAILED) {
        fprintf(stderr, "[fuzz] shared batch allocation failed");
        corpus_free(&corpus);
        return 1;
    }

    if (!quiet) {
        printf("[fuzz] target=%s seeds=%zu iterations=%lld timeout=%dms "
               "rng=0x%llx\n", target, corpus.count, iterations, timeout_ms,
               (unsigned long long)s_rng_state);
    }

    started = now_ms();

    if (verify_seeds) {
        size_t i;

        printf("[fuzz] verifying %zu seeds unmutated\n", corpus.count);
        for (i = 0; i < corpus.count; i++) {
            int sig = 0;
            int rc;

            memcpy(sh->data[0], corpus.data[i], corpus.size[i]);
            sh->sizes[0] = corpus.size[i];
            sh->count = 1;
            rc = run_batch(sh, timeout_ms, &sig);
            if (rc != 0) {
                fprintf(stderr, "[fuzz] seed %zu: rc=%d sig=%d\n", i, rc, sig);
                write_crash(crash_dir, target, (long long)i, sig, corpus.data[i],
                            corpus.size[i]);
                stats.crashes++;
            }
        }
        printf("[fuzz] seeds: %zu checked, %lld findings\n", corpus.count,
               stats.crashes);
        munmap(sh, sizeof(*sh));
        corpus_free(&corpus);
        return stats.crashes == 0 ? 0 : 1;
    }

    while (stats.iterations < iterations) {
        struct shared_batch *batch_slots = sh;
        size_t slots = 0;
        int sig = 0;
        int rc;
        size_t k;

        while (slots < (size_t)batch && stats.iterations + (long long)slots <
                                          iterations) {
            batch_slots->sizes[slots] =
                mutate(&corpus, batch_slots->data[slots], MUTATE_MAX_BYTES);
            slots++;
        }
        if (slots == 0) {
            break;
        }

        batch_slots->count = slots;
        rc = run_batch(batch_slots, timeout_ms, &sig);

        /* Attribute a finding to the slot the child was executing */
        if (rc != 0) {
            long long bad = (long long)batch_slots->current;

            if (bad < 0 || (size_t)bad >= slots) {
                bad = 0;
            }
            switch (rc) {
            case 2:
                stats.timeouts++;
                fprintf(stderr, "[fuzz] timeout after %dms (%zu bytes)\n",
                        timeout_ms, batch_slots->sizes[bad]);
                write_crash(crash_dir, target, stats.iterations, sig,
                            batch_slots->data[bad], batch_slots->sizes[bad]);
                break;
            case 3:
                stats.failures++;
                fprintf(stderr, "[fuzz] target returned nonzero (%zu bytes)\n",
                        batch_slots->sizes[bad]);
                write_crash(crash_dir, target, stats.iterations, 0,
                            batch_slots->data[bad], batch_slots->sizes[bad]);
                break;
            default:
                stats.crashes++;
                fprintf(stderr, "[fuzz] crash signal %d (%zu bytes)\n", sig,
                        batch_slots->sizes[bad]);
                write_crash(crash_dir, target, stats.iterations, sig,
                            batch_slots->data[bad], batch_slots->sizes[bad]);
                break;
            }

            /* A crash may leave an extraction tree behind: clear the
             * work areas before the next batch */
            {
                char cmd[512];

                if (snprintf(cmd, sizeof(cmd), "rm -rf /tmp/dpi_fuzz_*") <
                    (int)sizeof(cmd)) {
                    if (system(cmd) != 0) {
                        /* best effort */
                    }
                }
            }
        }

        stats.iterations += (long long)slots;

        if (!quiet && (stats.iterations % 2000) < (long long)slots) {
            long long elapsed = now_ms() - started;

            printf("[fuzz] %lld inputs, %lld crashes, %lld timeouts, "
                   "%lld failures, %.0f exec/s\n",
                   stats.iterations, stats.crashes, stats.timeouts,
                   stats.failures,
                   elapsed > 0 ? (double)stats.iterations * 1000.0 /
                                     (double)elapsed
                               : 0.0);
            fflush(stdout);
        }
        (void)k;
    }

    printf("[fuzz] done: %lld inputs, %lld crashes, %lld timeouts, "
           "%lld failures\n", stats.iterations, stats.crashes,
           stats.timeouts, stats.failures);

    munmap(sh, sizeof(*sh));
    corpus_free(&corpus);

    return (stats.crashes + stats.timeouts + stats.failures == 0) ? 0 : 1;
}
