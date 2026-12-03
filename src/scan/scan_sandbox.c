/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_sandbox.c - L4 External Sandbox Submission Stage
 *
 * Design: docs/FILE_SCAN_L4_SANDBOX_DESIGN.md
 *
 * Threading contract (design §2 D2/D3): the main thread only enqueues
 * jobs, polls finished results and owns all event output; the worker
 * thread only does HTTP and the shared queues/cache, always under the
 * mutex. Queues are bounded and drop instead of blocking, because a slow
 * or dead sandbox must never stall local detection.
 */

#include <ctype.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <curl/curl.h>

#include "scan_sandbox.h"
#include "common/log.h"
#include "common/utils.h"
#include "dpi_errno.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define SANDBOX_DEFAULT_DEPTH        256
#define SANDBOX_DEFAULT_TIMEOUT_MS   5000
#define SANDBOX_DEFAULT_VERDICT_MS   60000
#define SANDBOX_DEFAULT_POLL_MS      2000
#define SANDBOX_DEFAULT_RETRIES      2
#define SANDBOX_DEFAULT_CACHE        4096
#define SANDBOX_DEFAULT_TTL_S        3600
#define SANDBOX_RESP_MAX             4096
#define SANDBOX_URL_MAX              (SCAN_SANDBOX_URL_LEN + 128)

/* ============================================================================
 * Types
 * ============================================================================ */

struct sandbox_job {
    uint64_t file_id;
    uint32_t sub_id;
    char sha256[SCAN_SHA256_HEX_LEN];
    char path[SCAN_PATH_LEN];
    uint64_t size;
};

enum cache_state {
    CACHE_FREE = 0,
    CACHE_SUBMITTED,   /**< In flight or awaiting a verdict */
    CACHE_DONE,        /**< Verdict / failure recorded, still within TTL */
};

struct cache_entry {
    uint64_t hash;     /**< FNV-1a of the sha256 string (0 = empty slot map) */
    char sha256[SCAN_SHA256_HEX_LEN];
    time_t expires;
    uint8_t state;
    bool used;
};

struct sandbox_state {
    bool enabled;
    char base_url[SCAN_SANDBOX_URL_LEN];
    char api_key[SCAN_SANDBOX_KEY_LEN];
    uint32_t timeout_ms;
    uint32_t verdict_timeout_ms;
    uint32_t poll_ms;
    uint32_t retries;
    uint32_t cache_entries;
    uint32_t cache_ttl_s;
    bool upload_files;

    pthread_t worker;
    bool worker_started;
    pthread_mutex_t lock;
    pthread_cond_t cond;

    struct sandbox_job *jobs;
    uint32_t job_cap;
    uint32_t job_head;
    uint32_t job_count;

    struct scan_sandbox_result *results;
    uint32_t result_head;
    uint32_t result_count;

    struct cache_entry *cache;
    bool shutdown;
};

static struct sandbox_state s_state;
static struct scan_sandbox_stats s_stats;

/* ============================================================================
 * Small Helpers
 * ============================================================================ */

static uint64_t fnv1a(const char *s)
{
    uint64_t h = 1469598103934665603ull;

    while (*s != '\0') {
        h ^= (uint8_t)*s++;
        h *= 1099511628211ull;
    }
    return h == 0 ? 1 : h;
}

static int ascii_lower(int c)
{
    return (c >= 'A' && c <= 'Z') ? (c - 'A' + 'a') : c;
}

/**
 * Extract a JSON string value for @p key ("\"id\"" including quotes).
 * Deliberately minimal: the sandbox contract (design §3.2) only needs
 * flat string/number fields, and a full parser would be new surface area
 * for no gain. Handles backslash escapes and stops at the closing quote.
 */
static bool json_string(const char *json, const char *key, char *out,
                        size_t out_size)
{
    const char *p;

    if (json == NULL || key == NULL || out == NULL || out_size == 0) {
        return false;
    }

    p = strstr(json, key);
    if (p == NULL) {
        return false;
    }
    p += strlen(key);
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') {
        p++;
    }
    if (*p != ':') {
        return false;
    }
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') {
        p++;
    }

    if (*p == '"') {
        size_t n = 0;

        p++;
        while (*p != '\0' && *p != '"' && n + 1 < out_size) {
            if (*p == '\\' && p[1] != '\0') {
                p++;
            }
            out[n++] = *p++;
        }
        out[n] = '\0';
        return n > 0;
    }

    /* Bare number/identifier: read until a delimiter */
    {
        size_t n = 0;

        while (*p != '\0' && *p != ',' && *p != '}' && *p != ' ' &&
               *p != '\n' && n + 1 < out_size) {
            out[n++] = *p++;
        }
        out[n] = '\0';
        return n > 0;
    }
}

static scan_verdict_t verdict_from_label(const char *value)
{
    char buf[SCAN_REASON_LEN];
    size_t i;

    if (value == NULL) {
        return SCAN_VERDICT_CLEAN;
    }

    dpi_strlcpy(buf, value, sizeof(buf));
    for (i = 0; buf[i] != '\0'; i++) {
        buf[i] = (char)ascii_lower((unsigned char)buf[i]);
    }

    if (strcmp(buf, "malicious") == 0 || strcmp(buf, "bad") == 0) {
        return SCAN_VERDICT_MALICIOUS;
    }
    if (strcmp(buf, "suspicious") == 0 || strcmp(buf, "unknown") == 0) {
        return SCAN_VERDICT_SUSPICIOUS;
    }
    return SCAN_VERDICT_CLEAN;
}

/* ============================================================================
 * Dedupe Cache (design §2 D4)
 * ============================================================================ */

static size_t cache_slot(uint64_t hash, uint32_t cap)
{
    return (size_t)(hash & (uint64_t)(cap - 1));
}

static void cache_reset(void)
{
    if (s_state.cache != NULL) {
        memset(s_state.cache, 0,
               sizeof(*s_state.cache) * (size_t)s_state.cache_entries);
    }
}

/** Caller holds the lock */
static struct cache_entry *cache_lookup_locked(const char *sha256, time_t now)
{
    uint64_t hash;
    uint32_t i;

    if (s_state.cache == NULL || s_state.cache_entries == 0) {
        return NULL;
    }

    hash = fnv1a(sha256);
    for (i = 0; i < s_state.cache_entries; i++) {
        struct cache_entry *e =
            &s_state.cache[cache_slot(hash + i, s_state.cache_entries)];

        if (!e->used) {
            return NULL;
        }
        if (e->hash == hash && strcmp(e->sha256, sha256) == 0) {
            if (e->expires != 0 && e->expires <= now) {
                return NULL; /* expired: caller may re-insert */
            }
            return e;
        }
    }
    return NULL;
}

/** Caller holds the lock. Returns the slot to update, possibly evicting. */
static struct cache_entry *cache_slot_for_locked(const char *sha256)
{
    uint64_t hash;
    uint32_t i;

    if (s_state.cache == NULL || s_state.cache_entries == 0) {
        return NULL;
    }

    hash = fnv1a(sha256);
    for (i = 0; i < s_state.cache_entries; i++) {
        struct cache_entry *e =
            &s_state.cache[cache_slot(hash + i, s_state.cache_entries)];

        if (!e->used || (e->expires != 0 && e->expires <= time(NULL))) {
            return e;
        }
        if (e->hash == hash && strcmp(e->sha256, sha256) == 0) {
            return e;
        }
    }

    /* Table full of live entries: evict the probe start (bounded memory,
     * duplicates are only a cost concern, not a correctness one) */
    return &s_state.cache[cache_slot(hash, s_state.cache_entries)];
}

static void cache_count_locked(void)
{
    uint32_t i;
    uint32_t used = 0;

    for (i = 0; s_state.cache != NULL && i < s_state.cache_entries; i++) {
        if (s_state.cache[i].used &&
            (s_state.cache[i].expires == 0 ||
             s_state.cache[i].expires > time(NULL))) {
            used++;
        }
    }
    s_stats.cache_size = used;
}

/* ============================================================================
 * HTTP (design §3.2)
 * ============================================================================ */

struct http_buffer {
    char *data;
    size_t len;
    size_t cap;
};

static size_t curl_write_cb(char *ptr, size_t size, size_t nmemb, void *user)
{
    struct http_buffer *buf = user;
    size_t total = size * nmemb;

    if (buf->len + total + 1 > buf->cap) {
        total = (buf->cap > buf->len + 1) ? buf->cap - buf->len - 1 : 0;
    }
    if (total > 0) {
        memcpy(buf->data + buf->len, ptr, total);
        buf->len += total;
    }
    buf->data[buf->len] = '\0';
    return size * nmemb;
}

static CURL *curl_setup(struct http_buffer *resp, char *errbuf)
{
    CURL *curl = curl_easy_init();

    if (curl == NULL) {
        return NULL;
    }

    resp->data[0] = '\0';
    curl_easy_setopt(curl, CURLOPT_URL, s_state.base_url);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, resp);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, (long)s_state.timeout_ms);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, (long)s_state.timeout_ms);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "dpi-engine-scan/1.0");
    curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, errbuf);
    return curl;
}

/**
 * POST the sample (or its metadata) and return the correlation id.
 * @return DPI_SUCCESS, -DPI_EAGAIN (transient: retry), -DPI_EIO
 */
static int sandbox_submit(const struct sandbox_job *job, char *corr,
                          size_t corr_size)
{
    char url[SANDBOX_URL_MAX];
    char resp_data[SANDBOX_RESP_MAX];
    char errbuf[CURL_ERROR_SIZE];
    struct http_buffer resp = { resp_data, 0, sizeof(resp_data) };
    CURL *curl;
    curl_mime *mime = NULL;
    curl_mimepart *part;
    struct curl_slist *headers = NULL;
    CURLcode rc;
    long status = 0;
    int ret = -DPI_EIO;

    if (snprintf(url, sizeof(url), "%s/submit", s_state.base_url) >=
        (int)sizeof(url)) {
        return -DPI_EINVAL;
    }

    curl = curl_setup(&resp, errbuf);
    if (curl == NULL) {
        return -DPI_EIO;
    }
    curl_easy_setopt(curl, CURLOPT_URL, url);

    if (s_state.api_key[0] != '\0') {
        char header[SCAN_SANDBOX_KEY_LEN + 16];

        snprintf(header, sizeof(header), "X-Api-Key: %s", s_state.api_key);
        headers = curl_slist_append(headers, header);
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    }

    mime = curl_mime_init(curl);
    if (mime == NULL) {
        curl_easy_cleanup(curl);
        curl_slist_free_all(headers);
        return -DPI_EIO;
    }

    part = curl_mime_addpart(mime);
    curl_mime_name(part, "sha256");
    curl_mime_data(part, job->sha256, CURLFORM_COPYCONTENTS);
    part = curl_mime_addpart(mime);
    curl_mime_name(part, "size");
    {
        char size_str[32];

        snprintf(size_str, sizeof(size_str), "%llu",
                 (unsigned long long)job->size);
        curl_mime_data(part, size_str, CURLFORM_COPYCONTENTS);
    }

    if (s_state.upload_files && job->path[0] != '\0') {
        part = curl_mime_addpart(mime);
        curl_mime_name(part, "file");
        if (curl_mime_filedata(part, job->path) != CURLE_OK) {
            /* Sample vanished between scan and submit: fall back to
             * metadata-only so the hash lookup still happens */
            LOG_WARN("Sandbox: cannot attach %s, submitting hash only",
                     job->path);
        }
    }

    curl_easy_setopt(curl, CURLOPT_MIMEPOST, mime);

    rc = curl_easy_perform(curl);
    if (rc == CURLE_OK) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    }

    if (rc != CURLE_OK) {
        LOG_WARN("Sandbox: submit failed (%s): %s", curl_easy_strerror(rc),
                 errbuf[0] != '\0' ? errbuf : "-");
        ret = (rc == CURLE_OPERATION_TIMEDOUT) ? -DPI_EAGAIN : -DPI_EIO;
    } else if (status < 200 || status >= 300) {
        LOG_WARN("Sandbox: submit returned HTTP %ld", status);
        ret = (status >= 500) ? -DPI_EAGAIN : -DPI_EIO;
    } else if (!json_string(resp_data, "\"id\"", corr, corr_size) &&
               !json_string(resp_data, "\"correlation_id\"", corr, corr_size)) {
        LOG_WARN("Sandbox: submit response has no correlation id");
        ret = -DPI_EIO;
    } else {
        ret = DPI_SUCCESS;
    }

    curl_mime_free(mime);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    return ret;
}

/**
 * Poll one verdict.
 * @return DPI_SUCCESS (verdict in @p out), -DPI_EAGAIN (still running),
 *         -DPI_EIO (hard failure)
 */
static int sandbox_poll_once(const char *corr, scan_verdict_t *verdict,
                             char *label, size_t label_size)
{
    char url[SANDBOX_URL_MAX];
    char resp_data[SANDBOX_RESP_MAX];
    char errbuf[CURL_ERROR_SIZE];
    struct http_buffer resp = { resp_data, 0, sizeof(resp_data) };
    char value[SCAN_REASON_LEN];
    CURL *curl;
    CURLcode rc;
    long status = 0;
    int ret;

    if (snprintf(url, sizeof(url), "%s/result/%s", s_state.base_url, corr) >=
        (int)sizeof(url)) {
        return -DPI_EINVAL;
    }

    curl = curl_setup(&resp, errbuf);
    if (curl == NULL) {
        return -DPI_EIO;
    }
    curl_easy_setopt(curl, CURLOPT_URL, url);

    rc = curl_easy_perform(curl);
    if (rc == CURLE_OK) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    }

    if (rc != CURLE_OK) {
        ret = (rc == CURLE_OPERATION_TIMEDOUT) ? -DPI_EAGAIN : -DPI_EIO;
    } else if (status == 202 || status == 404) {
        ret = -DPI_EAGAIN;                    /* queued on the sandbox side */
    } else if (status < 200 || status >= 300) {
        ret = -DPI_EIO;
    } else if (!json_string(resp_data, "\"verdict\"", value, sizeof(value))) {
        ret = -DPI_EAGAIN;
    } else {
        *verdict = verdict_from_label(value);
        if (!json_string(resp_data, "\"label\"", label, label_size)) {
            label[0] = '\0';
        }
        ret = DPI_SUCCESS;
    }

    curl_easy_cleanup(curl);
    return ret;
}

/* ============================================================================
 * Queues
 * ============================================================================ */

/** Caller holds the lock */
static void result_push_locked(const struct scan_sandbox_result *result)
{
    uint32_t idx;

    if (s_state.result_count >= SCAN_SANDBOX_RESULT_DEPTH) {
        /* Local detection keeps priority over delayed verdicts (design §7) */
        s_stats.results_dropped++;
        return;
    }

    idx = (s_state.result_head + s_state.result_count) %
          SCAN_SANDBOX_RESULT_DEPTH;
    s_state.results[idx] = *result;
    s_state.result_count++;
}

/** Caller holds the lock */
static bool job_pop_locked(struct sandbox_job *out)
{
    if (s_state.job_count == 0) {
        return false;
    }

    *out = s_state.jobs[s_state.job_head];
    s_state.job_head = (s_state.job_head + 1) % s_state.job_cap;
    s_state.job_count--;
    return true;
}

/* ============================================================================
 * Worker
 * ============================================================================ */

static void *sandbox_worker(void *arg)
{
    (void)arg;

    for (;;) {
        struct sandbox_job job;
        struct scan_sandbox_result result;
        char corr[SCAN_SANDBOX_CORR_LEN];
        time_t deadline;
        bool have_job = false;
        uint32_t attempt;
        int ret = -DPI_EIO;

        pthread_mutex_lock(&s_state.lock);
        while (!s_state.shutdown && s_state.job_count == 0) {
            struct timespec ts;
            struct timespec now;

            clock_gettime(CLOCK_REALTIME, &now);
            ts = now;
            ts.tv_sec += 1;
            pthread_cond_timedwait(&s_state.cond, &s_state.lock, &ts);
        }
        if (s_state.shutdown && s_state.job_count == 0) {
            pthread_mutex_unlock(&s_state.lock);
            break;
        }
        have_job = job_pop_locked(&job);
        pthread_mutex_unlock(&s_state.lock);

        if (!have_job) {
            continue;
        }

        memset(&result, 0, sizeof(result));
        result.file_id = job.file_id;
        result.sub_id = job.sub_id;
        dpi_strlcpy(result.sha256, job.sha256, sizeof(result.sha256));

        /* Submit with retries */
        corr[0] = '\0';
        for (attempt = 0; attempt <= s_state.retries; attempt++) {
            ret = sandbox_submit(&job, corr, sizeof(corr));
            if (ret == DPI_SUCCESS) {
                break;
            }
            if (s_state.shutdown) {
                break;
            }
        }

        if (ret != DPI_SUCCESS) {
            result.kind = SANDBOX_RESULT_UNREACHABLE;
            pthread_mutex_lock(&s_state.lock);
            s_stats.unreachable++;
            result_push_locked(&result);
            pthread_mutex_unlock(&s_state.lock);
            continue;
        }

        dpi_strlcpy(result.correlation_id, corr, sizeof(result.correlation_id));

        /* Poll until the verdict arrives or the job budget runs out */
        deadline = time(NULL) + (time_t)(s_state.verdict_timeout_ms / 1000 + 1);
        for (;;) {
            scan_verdict_t verdict = SCAN_VERDICT_CLEAN;

            if (s_state.shutdown) {
                pthread_mutex_lock(&s_state.lock);
                s_stats.inflight_dropped++;
                pthread_mutex_unlock(&s_state.lock);
                return NULL;
            }

            ret = sandbox_poll_once(corr, &verdict, result.label,
                                    sizeof(result.label));
            if (ret == DPI_SUCCESS) {
                result.kind = SANDBOX_RESULT_VERDICT;
                result.verdict = verdict;
                break;
            }
            if (time(NULL) >= deadline) {
                result.kind = SANDBOX_RESULT_TIMEOUT;
                break;
            }
            usleep((useconds_t)s_state.poll_ms * 1000u);
        }

        pthread_mutex_lock(&s_state.lock);
        if (result.kind == SANDBOX_RESULT_VERDICT) {
            s_stats.verdicts++;
            switch (result.verdict) {
            case SCAN_VERDICT_MALICIOUS:
                s_stats.verdict_malicious++;
                break;
            case SCAN_VERDICT_SUSPICIOUS:
                s_stats.verdict_suspicious++;
                break;
            default:
                s_stats.verdict_clean++;
                break;
            }
        } else {
            s_stats.timeouts++;
        }
        result_push_locked(&result);
        pthread_mutex_unlock(&s_state.lock);
    }

    return NULL;
}

/* ============================================================================
 * Interface Implementation
 * ============================================================================ */

int scan_sandbox_init(const struct scan_sandbox_config *cfg)
{
    memset(&s_state, 0, sizeof(s_state));
    memset(&s_stats, 0, sizeof(s_stats));

    if (cfg == NULL || cfg->base_url == NULL || cfg->base_url[0] == '\0') {
        return DPI_SUCCESS; /* disabled by configuration */
    }

    if (strlen(cfg->base_url) >= sizeof(s_state.base_url)) {
        LOG_ERROR("Sandbox: base url too long");
        return -DPI_EINVAL;
    }

    dpi_strlcpy(s_state.base_url, cfg->base_url, sizeof(s_state.base_url));
    if (cfg->api_key != NULL) {
        dpi_strlcpy(s_state.api_key, cfg->api_key, sizeof(s_state.api_key));
    }

    s_state.timeout_ms = (cfg->timeout_ms > 0) ? cfg->timeout_ms
                                              : SANDBOX_DEFAULT_TIMEOUT_MS;
    s_state.verdict_timeout_ms = (cfg->verdict_timeout_ms > 0)
                                     ? cfg->verdict_timeout_ms
                                     : SANDBOX_DEFAULT_VERDICT_MS;
    s_state.poll_ms = (cfg->poll_ms > 0) ? cfg->poll_ms
                                        : SANDBOX_DEFAULT_POLL_MS;
    s_state.retries = (cfg->retries <= 10) ? cfg->retries
                                           : SANDBOX_DEFAULT_RETRIES;
    s_state.upload_files = cfg->upload_files;
    s_state.cache_ttl_s = (cfg->cache_ttl_s > 0) ? cfg->cache_ttl_s
                                                : SANDBOX_DEFAULT_TTL_S;
    s_state.job_cap = (cfg->queue_depth > 0) ? cfg->queue_depth
                                             : SANDBOX_DEFAULT_DEPTH;
    if (s_state.job_cap > 16384) {
        s_state.job_cap = 16384;
    }

    s_state.cache_entries = (cfg->cache_entries > 0) ? cfg->cache_entries
                                                     : SANDBOX_DEFAULT_CACHE;
    /* Power of two keeps the mask-based slot arithmetic simple */
    {
        uint32_t size = 16;

        while (size < s_state.cache_entries) {
            size <<= 1;
        }
        s_state.cache_entries = size;
    }

    s_state.jobs = calloc(s_state.job_cap, sizeof(*s_state.jobs));
    s_state.results = calloc(SCAN_SANDBOX_RESULT_DEPTH,
                             sizeof(*s_state.results));
    s_state.cache = calloc(s_state.cache_entries, sizeof(*s_state.cache));
    if (s_state.jobs == NULL || s_state.results == NULL ||
        s_state.cache == NULL) {
        LOG_ERROR("Sandbox: out of memory");
        free(s_state.jobs);
        free(s_state.results);
        free(s_state.cache);
        memset(&s_state, 0, sizeof(s_state));
        return -DPI_ENOMEM;
    }

    if (pthread_mutex_init(&s_state.lock, NULL) != 0) {
        free(s_state.jobs);
        free(s_state.results);
        free(s_state.cache);
        memset(&s_state, 0, sizeof(s_state));
        return -DPI_EINTERNAL;
    }
    pthread_cond_init(&s_state.cond, NULL);

    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
        LOG_ERROR("Sandbox: curl global init failed");
        pthread_cond_destroy(&s_state.cond);
        pthread_mutex_destroy(&s_state.lock);
        free(s_state.jobs);
        free(s_state.results);
        free(s_state.cache);
        memset(&s_state, 0, sizeof(s_state));
        return -DPI_EINTERNAL;
    }

    if (pthread_create(&s_state.worker, NULL, sandbox_worker, NULL) != 0) {
        LOG_ERROR("Sandbox: cannot start worker thread");
        curl_global_cleanup();
        pthread_cond_destroy(&s_state.cond);
        pthread_mutex_destroy(&s_state.lock);
        free(s_state.jobs);
        free(s_state.results);
        free(s_state.cache);
        memset(&s_state, 0, sizeof(s_state));
        return -DPI_EINTERNAL;
    }

    s_state.worker_started = true;
    s_state.enabled = true;

    LOG_INFO("Sandbox: L4 stage configured (url=%s, upload=%s, depth=%u)",
             s_state.base_url, s_state.upload_files ? "yes" : "no",
             s_state.job_cap);

    return DPI_SUCCESS;
}

void scan_sandbox_cleanup(void)
{
    if (!s_state.enabled) {
        return;
    }

    pthread_mutex_lock(&s_state.lock);
    s_state.shutdown = true;
    pthread_cond_signal(&s_state.cond);
    pthread_mutex_unlock(&s_state.lock);

    if (s_state.worker_started) {
        pthread_join(s_state.worker, NULL);
        s_state.worker_started = false;
    }

    curl_global_cleanup();
    pthread_cond_destroy(&s_state.cond);
    pthread_mutex_destroy(&s_state.lock);

    free(s_state.jobs);
    free(s_state.results);
    free(s_state.cache);
    memset(&s_state, 0, sizeof(s_state));
}

bool scan_sandbox_enabled(void)
{
    return s_state.enabled;
}

int scan_sandbox_run(const struct scan_file_ctx *ctx,
                     struct scan_file_result *result)
{
    struct cache_entry *entry;
    struct sandbox_job job;
    struct cache_entry *slot;
    time_t now = time(NULL);
    uint32_t idx;

    (void)result;

    if (ctx == NULL) {
        return -DPI_EINVAL;
    }
    if (!s_state.enabled) {
        return DPI_SUCCESS;
    }
    if (ctx->sha256_hex[0] == '\0') {
        s_stats.skipped_no_hash++;
        return DPI_SUCCESS;
    }

    memset(&job, 0, sizeof(job));
    job.file_id = ctx->file_id;
    job.sub_id = ctx->sub_id;
    job.size = ctx->size;
    dpi_strlcpy(job.sha256, ctx->sha256_hex, sizeof(job.sha256));
    dpi_strlcpy(job.path, ctx->path, sizeof(job.path));

    pthread_mutex_lock(&s_state.lock);
    entry = cache_lookup_locked(ctx->sha256_hex, now);
    if (entry != NULL) {
        s_stats.cache_hits++;
        pthread_mutex_unlock(&s_state.lock);
        return DPI_SUCCESS;
    }

    if (s_state.job_count >= s_state.job_cap) {
        s_stats.dropped++;
        pthread_mutex_unlock(&s_state.lock);
        return DPI_SUCCESS;
    }

    idx = (s_state.job_head + s_state.job_count) % s_state.job_cap;
    s_state.jobs[idx] = job;
    s_state.job_count++;

    slot = cache_slot_for_locked(ctx->sha256_hex);
    if (slot != NULL) {
        slot->hash = fnv1a(ctx->sha256_hex);
        dpi_strlcpy(slot->sha256, ctx->sha256_hex, sizeof(slot->sha256));
        slot->expires = now + (time_t)s_state.cache_ttl_s;
        slot->state = CACHE_SUBMITTED;
        slot->used = true;
    }
    s_stats.submitted++;
    cache_count_locked();
    pthread_mutex_unlock(&s_state.lock);

    pthread_cond_signal(&s_state.cond);
    return DPI_SUCCESS;
}

bool scan_sandbox_poll(struct scan_sandbox_result *out)
{
    bool ok = false;

    if (out == NULL || !s_state.enabled) {
        return false;
    }

    pthread_mutex_lock(&s_state.lock);
    if (s_state.result_count > 0) {
        *out = s_state.results[s_state.result_head];
        s_state.result_head = (s_state.result_head + 1) %
                              SCAN_SANDBOX_RESULT_DEPTH;
        s_state.result_count--;
        ok = true;
        s_stats.inflight = s_state.result_count;
    }
    pthread_mutex_unlock(&s_state.lock);

    return ok;
}

void scan_sandbox_get_stats(struct scan_sandbox_stats *out)
{
    if (out == NULL) {
        return;
    }
    if (!s_state.enabled) {
        memset(out, 0, sizeof(*out));
        return;
    }

    pthread_mutex_lock(&s_state.lock);
    *out = s_stats;
    out->inflight = s_state.result_count;
    cache_count_locked();
    out->cache_size = s_stats.cache_size;
    pthread_mutex_unlock(&s_state.lock);
}
