/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * output_sink.c - Pluggable Event Sink (JSONL file, syslog)
 *
 * Backend rules (see output_sink.h): never block, never allocate on the
 * write path, one slot per worker so no locking is needed.
 *
 * The file backend keeps the behaviour the channels had before: per-worker
 * file, 64 KiB stdio buffer, rotate *before* the event that would exceed
 * the threshold, rotated name "<base>.r<seq>.jsonl", gzip through the
 * shared background compressor. When the next file cannot be opened the
 * channel disables itself (and says so once) instead of retrying a broken
 * path per packet.
 *
 * The syslog backend speaks RFC 5424 (PRI, version, timestamp with
 * milliseconds, host, APP-NAME, PID, MSGID, structured data "-", MSG).
 * The JSON event is the MSG field. Datagram transports (unix, UDP) send
 * one event per datagram; TCP uses octet-counted framing ("<len> <msg>")
 * and reconnects on the next write after a failure.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "output_sink.h"
#include "common/file_compress.h"
#include "common/log.h"
#include "common/utils.h"

/* ============================================================================
 * Constants and State
 * ============================================================================ */

#define SINK_FILE_BUF       (64 * 1024)
#define SINK_BASE_LEN       384
#define SINK_TCP_RETRY_MAX  16          /* attempts before giving up */
#define SINK_DEFAULT_PORT   "514"

enum sink_transport {
    SINK_XPORT_UNIX = 0,
    SINK_XPORT_UDP,
    SINK_XPORT_TCP,
};

struct sink_worker {
    /* file backend */
    FILE *fp;
    char path[OUTPUT_SINK_PATH_LEN];
    char base[SINK_BASE_LEN];
    uint64_t bytes_written;
    uint32_t rotate_seq;
    bool warned;
    /* syslog backend */
    int fd;
    uint32_t tcp_failures;
};

struct output_sink {
    enum output_backend backend;
    struct sink_worker *workers;
    uint32_t worker_count;
    uint64_t rotate_bytes;
    bool compress;
    /* syslog */
    enum sink_transport xport;
    char target[OUTPUT_SINK_PATH_LEN];
    char app_name[48];
    char hostname[64];
    char msgid[32];
    int facility;
    uint16_t port;
    struct output_sink_stats stats;
};

/* ============================================================================
 * Small Helpers
 * ============================================================================ */

const char *output_sink_backend_name(enum output_backend backend)
{
    switch (backend) {
    case OUTPUT_BACKEND_FILE:
        return "file";
    case OUTPUT_BACKEND_SYSLOG:
        return "syslog";
    default:
        return "none";
    }
}

enum output_backend output_sink_backend_parse(const char *name)
{
    if (name == NULL || name[0] == '\0') {
        return OUTPUT_BACKEND_NONE;
    }
    if (strcasecmp(name, "file") == 0 || strcasecmp(name, "jsonl") == 0) {
        return OUTPUT_BACKEND_FILE;
    }
    if (strcasecmp(name, "syslog") == 0) {
        return OUTPUT_BACKEND_SYSLOG;
    }
    return OUTPUT_BACKEND_NONE;
}

/* ============================================================================
 * File Backend
 * ============================================================================ */

static void file_build_path(struct output_sink *sink, uint32_t idx)
{
    struct sink_worker *w = &sink->workers[idx];
    int n;

    if (w->rotate_seq == 0) {
        n = snprintf(w->path, sizeof(w->path), "%s.jsonl", w->base);
    } else {
        n = snprintf(w->path, sizeof(w->path), "%s.r%04u.jsonl", w->base,
                     w->rotate_seq);
    }
    if (n < 0 || (size_t)n >= sizeof(w->path)) {
        LOG_ERROR("output_sink: path too long, worker %u channel disabled",
                  idx);
        w->path[0] = '\0';
    }
}

static bool file_open(struct output_sink *sink, uint32_t idx)
{
    struct sink_worker *w = &sink->workers[idx];

    file_build_path(sink, idx);
    if (w->path[0] == '\0') {
        return false;
    }
    w->fp = fopen(w->path, "w");
    if (w->fp == NULL) {
        if (!w->warned) {
            LOG_WARN("output_sink: cannot open %s: %s", w->path,
                     strerror(errno));
            w->warned = true;
        }
        return false;
    }
    setvbuf(w->fp, NULL, _IOFBF, SINK_FILE_BUF);
    w->bytes_written = 0;
    return true;
}

static bool file_rotate(struct output_sink *sink, uint32_t idx)
{
    struct sink_worker *w = &sink->workers[idx];
    char prev[OUTPUT_SINK_PATH_LEN];

    dpi_strlcpy(prev, w->path, sizeof(prev));
    if (w->fp != NULL) {
        fflush(w->fp);
        fclose(w->fp);
        w->fp = NULL;
    }
    w->rotate_seq++;
    if (!file_open(sink, idx)) {
        return false;
    }
    LOG_INFO("output_sink: rotated %s", w->path);
    if (sink->compress) {
        (void)file_compress_async(prev);
    }
    return true;
}

static int file_write(struct output_sink *sink, uint32_t idx,
                      const char *line, size_t len)
{
    struct sink_worker *w = &sink->workers[idx];

    if (w->fp == NULL) {
        return -DPI_EIO;
    }
    if (sink->rotate_bytes > 0 && w->bytes_written > 0 &&
        w->bytes_written + len > sink->rotate_bytes) {
        if (!file_rotate(sink, idx)) {
            sink->stats.errors++;
            return -DPI_EIO;
        }
    }
    if (fwrite(line, 1, len, w->fp) != len) {
        if (!w->warned) {
            LOG_WARN("output_sink: write failed on %s, channel disabled",
                     w->path);
            w->warned = true;
        }
        fclose(w->fp);
        w->fp = NULL;
        return -DPI_EIO;
    }
    w->bytes_written += len;
    return DPI_SUCCESS;
}

/* ============================================================================
 * Syslog Backend
 * ============================================================================ */

/** Format an RFC 5424 event into @p out (no MSG terminator added) */
static int syslog_format(const struct output_sink *sink, const char *msg,
                         size_t msg_len, char *out, size_t out_size)
{
    struct timespec ts;
    struct tm tm;
    int pri = (sink->facility << 3) | 0x06;    /* severity: informational */
    int n;

    clock_gettime(CLOCK_REALTIME, &ts);
    if (gmtime_r(&ts.tv_sec, &tm) == NULL) {
        return -1;
    }
    n = snprintf(out, out_size,
                 "<%d>1 %04d-%02d-%02dT%02d:%02d:%02d.%03ldZ %s %s %ld %s - "
                 "%.*s",
                 pri, tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                 tm.tm_hour, tm.tm_min, tm.tm_sec, ts.tv_nsec / 1000000,
                 sink->hostname, sink->app_name, (long)getpid(),
                 sink->msgid, (int)msg_len, msg);
    if (n < 0 || (size_t)n >= out_size) {
        return -1;
    }
    return n;
}

/** Open (or reopen) the syslog socket for one worker */
static bool syslog_connect(struct output_sink *sink, uint32_t idx)
{
    struct sink_worker *w = &sink->workers[idx];

    if (w->fd >= 0) {
        close(w->fd);
        w->fd = -1;
    }

    if (sink->xport == SINK_XPORT_UNIX) {
        struct sockaddr_un addr;
        int fd;

        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        if (strlen(sink->target) >= sizeof(addr.sun_path)) {
            return false;
        }
        dpi_strlcpy(addr.sun_path, sink->target, sizeof(addr.sun_path));
        fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            return false;
        }
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            /* A missing /dev/log is normal on a minimal host: keep the
             * socket so writes can start working if it appears? No -
             * a connected unix socket does not retry, so fail here. */
            close(fd);
            return false;
        }
        w->fd = fd;
        return true;
    }

    {
        struct addrinfo hints;
        struct addrinfo *res = NULL;
        char port[8];
        int type = (sink->xport == SINK_XPORT_TCP) ? SOCK_STREAM
                                                   : SOCK_DGRAM;
        int fd;
        int ret;

        snprintf(port, sizeof(port), "%u", (unsigned)sink->port);
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = type;
        hints.ai_flags = AI_NUMERICSERV;
        ret = getaddrinfo(sink->target, port, &hints, &res);
        if (ret != 0 || res == NULL) {
            LOG_WARN("output_sink: cannot resolve %s: %s", sink->target,
                     gai_strerror(ret));
            return false;
        }
        fd = socket(res->ai_family, res->ai_socktype | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            freeaddrinfo(res);
            return false;
        }
        if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
            LOG_WARN("output_sink: cannot connect to %s: %s", sink->target,
                     strerror(errno));
            close(fd);
            freeaddrinfo(res);
            return false;
        }
        freeaddrinfo(res);
        if (type == SOCK_STREAM && fcntl(fd, F_SETFL, O_NONBLOCK) != 0) {
            close(fd);
            return false;
        }
        w->fd = fd;
        return true;
    }
}

static int syslog_write(struct output_sink *sink, uint32_t idx,
                        const char *line, size_t len)
{
    struct sink_worker *w = &sink->workers[idx];
    char msg[OUTPUT_SINK_MAX_LINE + 512];
    char frame[OUTPUT_SINK_MAX_LINE + 600];
    int n;

    n = syslog_format(sink, line, len, msg, sizeof(msg));
    if (n < 0) {
        return -DPI_EOVERFLOW;
    }

    if (sink->xport == SINK_XPORT_TCP) {
        /* Octet-counted framing so the collector can split messages */
        int fn = snprintf(frame, sizeof(frame), "%d %s", n, msg);

        if (fn < 0 || (size_t)fn >= sizeof(frame)) {
            return -DPI_EOVERFLOW;
        }
        n = fn;
    } else {
        memcpy(frame, msg, (size_t)n);
    }

    if (w->fd < 0) {
        /* (Re)connect: for TCP this is the recovery path after a failure.
         * A collector that is down is a dropped event, not a caller error:
         * the write path must stay non-blocking and non-fatal. */
        if (!syslog_connect(sink, idx)) {
            sink->stats.dropped++;
            return -DPI_EAGAIN;
        }
        if (sink->xport == SINK_XPORT_TCP) {
            sink->stats.reconnects++;
        }
    }

    {
        ssize_t sent = send(w->fd, frame, (size_t)n, MSG_NOSIGNAL);

        if (sent < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS) {
                sink->stats.dropped++;      /* never block a worker */
                return -DPI_EAGAIN;
            }
            /* Broken connection: drop, close, let the next write reconnect */
            sink->stats.dropped++;
            close(w->fd);
            w->fd = -1;
            if (sink->xport == SINK_XPORT_TCP) {
                w->tcp_failures++;
                if (w->tcp_failures <= SINK_TCP_RETRY_MAX) {
                    LOG_WARN("output_sink: syslog send failed (%s), will "
                             "reconnect", strerror(errno));
                }
            }
            return -DPI_EAGAIN;
        }
        if ((size_t)sent != (size_t)n) {
            /* Datagrams are atomic, so this can only happen on TCP */
            sink->stats.dropped++;
            close(w->fd);
            w->fd = -1;
            return -DPI_EAGAIN;
        }
    }
    return DPI_SUCCESS;
}

/* ============================================================================
 * Sink Lifecycle
 * ============================================================================ */

static bool syslog_parse_target(struct output_sink *sink, const char *target)
{
    if (target == NULL || target[0] == '\0' || strcmp(target, "unix") == 0) {
        sink->xport = SINK_XPORT_UNIX;
        dpi_strlcpy(sink->target, "/dev/log", sizeof(sink->target));
        return true;
    }
    if (strncmp(target, "unix:", 5) == 0) {
        sink->xport = SINK_XPORT_UNIX;
        dpi_strlcpy(sink->target, target + 5, sizeof(sink->target));
        return sink->target[0] != '\0';
    }
    {
        const char *rest = NULL;
        const char *colon;

        if (strncmp(target, "udp:", 4) == 0) {
            sink->xport = SINK_XPORT_UDP;
            rest = target + 4;
        } else if (strncmp(target, "tcp:", 4) == 0) {
            sink->xport = SINK_XPORT_TCP;
            rest = target + 4;
        } else {
            /* Bare "host[:port]" is UDP, the syslog default */
            sink->xport = SINK_XPORT_UDP;
            rest = target;
        }
        if (rest == NULL || rest[0] == '\0') {
            return false;
        }
        colon = strrchr(rest, ':');
        if (colon != NULL) {
            long port = strtol(colon + 1, NULL, 10);

            if (port <= 0 || port > 65535) {
                return false;
            }
            sink->port = (uint16_t)port;
            snprintf(sink->target, sizeof(sink->target), "%.*s",
                     (int)(colon - rest), rest);
        } else {
            sink->port = (uint16_t)atoi(SINK_DEFAULT_PORT);
            dpi_strlcpy(sink->target, rest, sizeof(sink->target));
        }
        return sink->target[0] != '\0';
    }
}

static bool file_setup(struct output_sink *sink,
                       const struct output_sink_config *cfg)
{
    char now_str[32];
    struct tm tmval;
    time_t now;
    uint32_t i;

    if (cfg->dir == NULL || cfg->dir[0] == '\0' ||
        cfg->file_prefix == NULL || cfg->file_prefix[0] == '\0') {
        return false;
    }

    if (cfg->compress) {
        (void)file_compress_async_init(64, cfg->compress_min_age_s);
    }

    now = time(NULL);
    localtime_r(&now, &tmval);
    strftime(now_str, sizeof(now_str), "%Y%m%d_%H%M%S", &tmval);

    for (i = 0; i < sink->worker_count; i++) {
        struct sink_worker *w = &sink->workers[i];
        int n;

        n = snprintf(w->base, sizeof(w->base), "%s/%s_w%u_%s", cfg->dir,
                     cfg->file_prefix, i, now_str);
        if (n < 0 || (size_t)n >= sizeof(w->base)) {
            LOG_ERROR("output_sink: path too long for worker %u", i);
            return false;
        }
        if (!file_open(sink, i)) {
            return false;
        }
    }
    return true;
}

static bool syslog_setup(struct output_sink *sink,
                         const struct output_sink_config *cfg)
{
    const char *tag = (cfg->syslog.tag != NULL && cfg->syslog.tag[0] != '\0')
                          ? cfg->syslog.tag
                          : "dpi_engine";
    uint32_t i;

    if (!syslog_parse_target(sink, cfg->syslog.target)) {
        LOG_ERROR("output_sink: invalid syslog target '%s'",
                  cfg->syslog.target != NULL ? cfg->syslog.target : "");
        return false;
    }
    sink->facility = (cfg->syslog.facility > 0) ? cfg->syslog.facility
                                                : 16 /* LOG_LOCAL0 */;

    if (gethostname(sink->hostname, sizeof(sink->hostname)) != 0) {
        dpi_strlcpy(sink->hostname, "-", sizeof(sink->hostname));
    }
    sink->hostname[sizeof(sink->hostname) - 1] = '\0';
    snprintf(sink->app_name, sizeof(sink->app_name), "%.20s-%.16s", tag,
             (cfg->channel != NULL) ? cfg->channel : "event");
    snprintf(sink->msgid, sizeof(sink->msgid), "%.*s",
             (int)(sizeof(sink->msgid) - 1),
             (cfg->channel != NULL) ? cfg->channel : "event");

    for (i = 0; i < sink->worker_count; i++) {
        /* A collector that is not there yet is not fatal: the first write
         * retries and counts drops until it comes up. */
        (void)syslog_connect(sink, i);
    }
    return true;
}

struct output_sink *output_sink_create(const struct output_sink_config *cfg)
{
    struct output_sink *sink;
    uint32_t i;

    if (cfg == NULL || cfg->backend == OUTPUT_BACKEND_NONE ||
        cfg->num_workers == 0) {
        return NULL;
    }

    sink = calloc(1, sizeof(*sink));
    if (sink == NULL) {
        return NULL;
    }
    sink->backend = cfg->backend;
    sink->worker_count = cfg->num_workers;
    sink->rotate_bytes = cfg->rotate_bytes;
    sink->compress = cfg->compress;
    sink->stats.workers = cfg->num_workers;

    sink->workers = calloc(cfg->num_workers, sizeof(*sink->workers));
    if (sink->workers == NULL) {
        free(sink);
        return NULL;
    }
    for (i = 0; i < cfg->num_workers; i++) {
        sink->workers[i].fd = -1;
    }

    switch (cfg->backend) {
    case OUTPUT_BACKEND_FILE:
        if (!file_setup(sink, cfg)) {
            output_sink_destroy(sink);
            return NULL;
        }
        break;
    case OUTPUT_BACKEND_SYSLOG:
        if (!syslog_setup(sink, cfg)) {
            output_sink_destroy(sink);
            return NULL;
        }
        break;
    default:
        output_sink_destroy(sink);
        return NULL;
    }

    LOG_INFO("output_sink: %s backend for channel '%s' (%u worker(s))%s%s",
             output_sink_backend_name(cfg->backend),
             cfg->channel != NULL ? cfg->channel : "?",
             cfg->num_workers,
             cfg->backend == OUTPUT_BACKEND_SYSLOG ? ", target " : "",
             cfg->backend == OUTPUT_BACKEND_SYSLOG ? sink->target : "");
    return sink;
}

void output_sink_destroy(struct output_sink *sink)
{
    uint32_t i;

    if (sink == NULL) {
        return;
    }
    for (i = 0; i < sink->worker_count; i++) {
        struct sink_worker *w = &sink->workers[i];

        if (w->fp != NULL) {
            fflush(w->fp);
            fclose(w->fp);
            w->fp = NULL;
        }
        if (w->fd >= 0) {
            close(w->fd);
            w->fd = -1;
        }
    }
    free(sink->workers);
    free(sink);
}

bool output_sink_enabled(const struct output_sink *sink)
{
    return sink != NULL;
}

bool output_sink_worker_path(const struct output_sink *sink, uint32_t worker,
                             char *buf, size_t size)
{
    if (sink == NULL || buf == NULL || size == 0 ||
        worker >= sink->worker_count || sink->backend != OUTPUT_BACKEND_FILE ||
        sink->workers[worker].path[0] == '\0') {
        return false;
    }
    dpi_strlcpy(buf, sink->workers[worker].path, size);
    return true;
}

void output_sink_flush_worker(struct output_sink *sink, uint32_t worker)
{
    if (sink == NULL || sink->backend != OUTPUT_BACKEND_FILE ||
        worker >= sink->worker_count) {
        return;
    }
    if (sink->workers[worker].fp != NULL) {
        fflush(sink->workers[worker].fp);
    }
}

void output_sink_flush(struct output_sink *sink)
{
    uint32_t i;

    if (sink == NULL) {
        return;
    }
    if (sink->backend != OUTPUT_BACKEND_FILE) {
        return;                 /* datagram/TCP writes are not buffered */
    }
    for (i = 0; i < sink->worker_count; i++) {
        if (sink->workers[i].fp != NULL) {
            fflush(sink->workers[i].fp);
        }
    }
}

int output_sink_write(struct output_sink *sink, uint32_t worker,
                      const char *line, size_t len)
{
    char buf[OUTPUT_SINK_MAX_LINE + 2];
    bool nl;
    int ret;

    if (sink == NULL) {
        return -DPI_ENOTSUP;
    }
    if (line == NULL || worker >= sink->worker_count) {
        return -DPI_EINVAL;
    }
    if (len == 0) {
        return DPI_SUCCESS;
    }
    if (len > OUTPUT_SINK_MAX_LINE) {
        sink->stats.dropped++;
        return -DPI_EOVERFLOW;
    }

    /* The file backend wants exactly one terminated line; syslog wants the
     * message without it. Normalise once here. */
    nl = (line[len - 1] == '\n');
    if (sink->backend == OUTPUT_BACKEND_FILE) {
        if (nl) {
            ret = file_write(sink, worker, line, len);
        } else {
            memcpy(buf, line, len);
            buf[len] = '\n';
            ret = file_write(sink, worker, buf, len + 1);
        }
    } else {
        size_t msg_len = nl ? len - 1 : len;

        ret = syslog_write(sink, worker, line, msg_len);
    }

    if (ret == -DPI_EAGAIN) {
        /* Delivered nowhere (backpressure or a dead collector). The drop is
         * already counted by the backend; the caller is not asked to care:
         * an audit/metadata event must never stall or fail the data plane. */
        return DPI_SUCCESS;
    }
    if (ret == DPI_SUCCESS) {
        sink->stats.events++;
        sink->stats.bytes += len;
    } else {
        sink->stats.errors++;
    }
    return ret;
}

void output_sink_get_stats(const struct output_sink *sink,
                           struct output_sink_stats *out)
{
    if (out == NULL) {
        return;
    }
    if (sink == NULL) {
        memset(out, 0, sizeof(*out));
        return;
    }
    *out = sink->stats;
}
