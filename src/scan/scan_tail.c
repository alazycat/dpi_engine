/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_tail.c - JSONL Tail State Machine for the File Scan Pipeline
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <dirent.h>

#include "scan_tail.h"
#include "common/log.h"
#include "dpi_errno.h"

/* ============================================================================
 * Constants
 * ============================================================================ */

#define SCAN_TAIL_DIR_LEN       512
#define SCAN_TAIL_NAME_LEN      128
#define SCAN_TAIL_READ_BUF      (64 * 1024)

/** Restore JSONL naming from fr_output_init(): file_restore_<ts>.jsonl */
#define SCAN_TAIL_PREFIX        "file_restore_"
#define SCAN_TAIL_SUFFIX        ".jsonl"

#define SCAN_TAIL_STATE_FMT \
    "{\"last_file\":\"%s\",\"last_offset\":%llu}\n"

/* ============================================================================
 * Internal State
 * ============================================================================ */

struct scan_tail {
    char input_dir[SCAN_TAIL_DIR_LEN];
    char state_path[SCAN_TAIL_DIR_LEN];  /* "" = checkpointing disabled */
    scan_tail_line_fn cb;
    void *user;

    char cur_name[SCAN_TAIL_NAME_LEN];   /* current file basename ("" = none) */
    int fd;                              /* current file fd (-1 = closed) */
    uint64_t offset;                     /* consumed up to (complete line end) */

    uint8_t *rbuf;

    /* Counters */
    uint64_t lines_total;
    uint64_t parse_errors;
    uint64_t files_switched;
    uint64_t lag_bytes;
    bool warned_no_dir;
};

/* ============================================================================
 * Internal Functions
 * ============================================================================ */

static bool is_restore_jsonl(const char *name)
{
    size_t len = strlen(name);

    if (len <= strlen(SCAN_TAIL_PREFIX) + strlen(SCAN_TAIL_SUFFIX)) {
        return false;
    }
    if (strncmp(name, SCAN_TAIL_PREFIX, strlen(SCAN_TAIL_PREFIX)) != 0) {
        return false;
    }
    return strcmp(name + len - strlen(SCAN_TAIL_SUFFIX),
                  SCAN_TAIL_SUFFIX) == 0;
}

/**
 * @brief Find the lexicographically newest restore JSONL in input_dir
 * @return DPI_SUCCESS, -DPI_ENOENT when none exists, negative on error
 */
static int find_newest(const char *input_dir, char *out, size_t out_size)
{
    DIR *dir;
    struct dirent *ent;
    int ret = -DPI_ENOENT;

    dir = opendir(input_dir);
    if (dir == NULL) {
        return (errno == ENOENT) ? -DPI_ENOENT : -DPI_EIO;
    }

    out[0] = '\0';
    while ((ent = readdir(dir)) != NULL) {
        if (!is_restore_jsonl(ent->d_name)) {
            continue;
        }
        /* Timestamped names sort lexicographically in chronological order */
        if (out[0] == '\0' || strcmp(ent->d_name, out) > 0) {
            int n = snprintf(out, out_size, "%s", ent->d_name);

            /* A name that does not fit would select the wrong file */
            if (n > 0 && (size_t)n < out_size) {
                ret = DPI_SUCCESS;
            } else {
                LOG_WARN("Scan tail: name too long, skipping: %s",
                         ent->d_name);
            }
        }
    }

    closedir(dir);
    return ret;
}

/**
 * @brief Load a checkpoint written by scan_tail_save_state()
 * @return true when a usable checkpoint was loaded (name valid and the
 *         file still exists), false otherwise (including no state file)
 */
static bool load_state(struct scan_tail *tail, char *name_buf,
                       size_t name_size, uint64_t *offset)
{
    char line[SCAN_TAIL_DIR_LEN + 64];
    const char *p;
    FILE *fp;
    char *end;

    name_buf[0] = '\0';
    *offset = 0;

    if (tail->state_path[0] == '\0') {
        return false;
    }

    fp = fopen(tail->state_path, "r");
    if (fp == NULL) {
        /* Missing checkpoint on first run is normal */
        if (errno != ENOENT) {
            LOG_WARN("Scan tail: cannot read state %s: %s",
                     tail->state_path, strerror(errno));
        }
        return false;
    }

    if (fgets(line, sizeof(line), fp) == NULL) {
        fclose(fp);
        LOG_WARN("Scan tail: empty state file %s", tail->state_path);
        return false;
    }
    fclose(fp);

    p = strstr(line, "\"last_file\":\"");
    if (p == NULL) {
        LOG_WARN("Scan tail: malformed state file %s", tail->state_path);
        return false;
    }
    p += strlen("\"last_file\":\"");
    end = strchr(p, '"');
    if (end == NULL ||
        (size_t)(end - p) >= name_size) {
        LOG_WARN("Scan tail: malformed state file %s", tail->state_path);
        return false;
    }
    memcpy(name_buf, p, (size_t)(end - p));
    name_buf[end - p] = '\0';

    p = strstr(line, "\"last_offset\":");
    if (p == NULL) {
        LOG_WARN("Scan tail: malformed state file %s", tail->state_path);
        return false;
    }
    *offset = strtoull(p + strlen("\"last_offset\":"), NULL, 10);

    if (!is_restore_jsonl(name_buf)) {
        LOG_WARN("Scan tail: state file name invalid: %s", name_buf);
        name_buf[0] = '\0';
        return false;
    }

    return true;
}

/**
 * @brief Find the lexicographically smallest restore JSONL strictly
 *        greater than cur (design §4.2: intermediate files are consumed
 *        in order, never skipped)
 * @return DPI_SUCCESS, -DPI_ENOENT when cur is already the newest
 */
static int find_next(const char *input_dir, const char *cur,
                     char *out, size_t out_size)
{
    DIR *dir;
    struct dirent *ent;
    int ret = -DPI_ENOENT;

    dir = opendir(input_dir);
    if (dir == NULL) {
        return (errno == ENOENT) ? -DPI_ENOENT : -DPI_EIO;
    }

    out[0] = '\0';
    while ((ent = readdir(dir)) != NULL) {
        if (!is_restore_jsonl(ent->d_name)) {
            continue;
        }
        if (strcmp(ent->d_name, cur) <= 0) {
            continue;
        }
        /* Timestamped names sort lexicographically in chronological order */
        if (out[0] == '\0' || strcmp(ent->d_name, out) < 0) {
            int n = snprintf(out, out_size, "%s", ent->d_name);

            /* A name that does not fit would select the wrong file */
            if (n > 0 && (size_t)n < out_size) {
                ret = DPI_SUCCESS;
            } else {
                LOG_WARN("Scan tail: name too long, skipping: %s",
                         ent->d_name);
            }
        }
    }

    closedir(dir);
    return ret;
}

static int open_current(struct scan_tail *tail)
{
    char path[SCAN_TAIL_DIR_LEN + SCAN_TAIL_NAME_LEN];
    int fd;

    snprintf(path, sizeof(path), "%s/%s", tail->input_dir, tail->cur_name);

    fd = open(path, O_RDONLY);
    if (fd < 0) {
        LOG_ERROR("Scan tail: cannot open %s: %s", path, strerror(errno));
        return (errno == ENOENT) ? -DPI_ENOENT : -DPI_EIO;
    }

    if (lseek(fd, (off_t)tail->offset, SEEK_SET) == (off_t)-1) {
        LOG_ERROR("Scan tail: lseek %s failed: %s", path, strerror(errno));
        close(fd);
        return -DPI_EIO;
    }

    tail->fd = fd;
    return DPI_SUCCESS;
}

/**
 * @brief Position the tail on a file: checkpoint first, else the newest
 */
static int ensure_open(struct scan_tail *tail)
{
    char name[SCAN_TAIL_NAME_LEN];
    uint64_t offset = 0;
    struct stat st;
    char path[SCAN_TAIL_DIR_LEN + SCAN_TAIL_NAME_LEN];
    int ret;

    if (tail->fd >= 0) {
        return DPI_SUCCESS;
    }

    if (tail->cur_name[0] == '\0') {
        /* Initial selection: checkpoint resume first, else newest file */
        if (load_state(tail, name, sizeof(name), &offset)) {
            snprintf(path, sizeof(path), "%s/%s", tail->input_dir, name);
            if (stat(path, &st) == 0 && S_ISREG(st.st_mode)) {
                snprintf(tail->cur_name, sizeof(tail->cur_name), "%s", name);
                tail->offset = offset;
            }
        }
        if (tail->cur_name[0] == '\0') {
            ret = find_newest(tail->input_dir, name, sizeof(name));
            if (ret == -DPI_ENOENT) {
                /* No JSONL yet: normal idle (restore side may not have
                 * produced anything); retry on the next poll */
                if (!tail->warned_no_dir) {
                    LOG_INFO("Scan tail: no restore JSONL in %s yet, idle",
                             tail->input_dir);
                    tail->warned_no_dir = true;
                }
                return DPI_SUCCESS;
            }
            if (ret != DPI_SUCCESS) {
                return ret;
            }
            snprintf(tail->cur_name, sizeof(tail->cur_name), "%s", name);
            tail->offset = 0;
            tail->warned_no_dir = false;
        }
    }

    ret = open_current(tail);
    if (ret == -DPI_ENOENT) {
        /* Selected file vanished (cleanup between stat and open):
         * forget it; the next poll re-selects via the normal path */
        tail->cur_name[0] = '\0';
        tail->offset = 0;
    }
    return ret;
}

static void close_current(struct scan_tail *tail)
{
    if (tail->fd >= 0) {
        close(tail->fd);
        tail->fd = -1;
    }
}

/**
 * @brief After EOF: detect truncation and rotation to a newer file
 * @param hit_eof true only when the read loop reached real EOF; rotation
 *        must not trigger after a backpressure stop (the current file may
 *        still hold unconsumed lines)
 * @return true when the tail repositioned (truncation realign or rotation)
 *         and the caller should reopen and keep reading in this round
 */
static bool post_eof_checks(struct scan_tail *tail, bool hit_eof)
{
    char newest[SCAN_TAIL_NAME_LEN];
    char path[SCAN_TAIL_DIR_LEN + SCAN_TAIL_NAME_LEN];
    struct stat st;
    int ret;

    if (tail->cur_name[0] == '\0') {
        return false;
    }

    snprintf(path, sizeof(path), "%s/%s", tail->input_dir, tail->cur_name);

    if (stat(path, &st) == 0 && (uint64_t)st.st_size < tail->offset) {
        /* File shrank on disk: realign from the start */
        LOG_WARN("Scan tail: %s truncated on disk, realigning from 0",
                 tail->cur_name);
        close_current(tail);
        tail->offset = 0;
        return true;
    }

    ret = find_next(tail->input_dir, tail->cur_name, newest, sizeof(newest));
    if (hit_eof && ret == DPI_SUCCESS) {
        /* A newer timestamped JSONL exists: walk to the next one.
         * Intermediate files are consumed in order (design §4.2), so a
         * tail that fell behind never silently drops a whole file */
        LOG_INFO("Scan tail: rotating %s -> %s", tail->cur_name, newest);
        close_current(tail);
        snprintf(tail->cur_name, sizeof(tail->cur_name), "%s", newest);
        tail->offset = 0;
        tail->files_switched++;
        tail->warned_no_dir = false;
        return true;
    }

    tail->lag_bytes =
        (stat(path, &st) == 0 && (uint64_t)st.st_size > tail->offset)
        ? (uint64_t)st.st_size - tail->offset : 0;

    return false;
}

/* ============================================================================
 * Interface Implementation
 * ============================================================================ */

scan_tail_t *scan_tail_create(const char *input_dir, const char *state_path,
                              scan_tail_line_fn cb, void *user)
{
    struct scan_tail *tail;

    if (input_dir == NULL || input_dir[0] == '\0' || cb == NULL) {
        return NULL;
    }

    tail = calloc(1, sizeof(*tail));
    if (tail == NULL) {
        return NULL;
    }

    snprintf(tail->input_dir, sizeof(tail->input_dir), "%s", input_dir);
    if (state_path != NULL) {
        snprintf(tail->state_path, sizeof(tail->state_path), "%s", state_path);
    }
    tail->cb = cb;
    tail->user = user;
    tail->fd = -1;

    tail->rbuf = malloc(SCAN_TAIL_READ_BUF);
    if (tail->rbuf == NULL) {
        free(tail);
        return NULL;
    }

    return tail;
}

void scan_tail_destroy(scan_tail_t *tail)
{
    if (tail == NULL) {
        return;
    }

    close_current(tail);
    free(tail->rbuf);
    free(tail);
}

int scan_tail_poll(scan_tail_t *tail)
{
    uint64_t consumed_start;
    ssize_t n;
    int round;

    if (tail == NULL) {
        return -DPI_EINVAL;
    }

    consumed_start = tail->lines_total;

    if (ensure_open(tail) != DPI_SUCCESS) {
        return -DPI_EIO;
    }

    if (tail->fd < 0) {
        /* Nothing to tail yet (idle); still refresh stats */
        scan_tail_save_state(tail);
        return 0;
    }

    /* Each round reads one file to EOF; a truncation realign or rotation
     * repositions and keeps reading within the same poll (bounded to
     * avoid spinning on a pathologically rewriting writer) */
    for (round = 0; round < 8; round++) {
        bool stop_reading = false;
        bool hit_eof = false;

        /* Re-align the fd position with the consumed offset: a previous
         * round may have read ahead to EOF while consumption stopped
         * earlier (backpressure or a trailing partial line) */
        if (lseek(tail->fd, (off_t)tail->offset, SEEK_SET) == (off_t)-1) {
            LOG_ERROR("Scan tail: lseek %s failed: %s",
                      tail->cur_name, strerror(errno));
            return -DPI_EIO;
        }

        while (!stop_reading) {
            n = read(tail->fd, tail->rbuf, SCAN_TAIL_READ_BUF);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                LOG_ERROR("Scan tail: read %s failed: %s",
                          tail->cur_name, strerror(errno));
                return -DPI_EIO;
            }
            if (n == 0) {
                hit_eof = true;
                break;
            }

            /* Consume complete lines only; a trailing partial line is
             * left for the next poll (offset is not advanced past it) */
            {
                size_t start = 0;
                size_t end = (size_t)n;

                while (start < end) {
                    uint8_t *nl = memchr(tail->rbuf + start, '\n',
                                         end - start);
                    if (nl == NULL) {
                        break;  /* partial tail: re-read next poll */
                    }

                    {
                        size_t len = (size_t)(nl - (tail->rbuf + start));
                        char saved = tail->rbuf[start + len];
                        int cb_ret;

                        tail->rbuf[start + len] = '\0';
                        cb_ret = tail->cb(tail->user,
                                          (const char *)(tail->rbuf + start),
                                          len);
                        tail->rbuf[start + len] = saved;

                        if (cb_ret == SCAN_TAIL_CB_SKIP) {
                            tail->parse_errors++;
                            tail->offset += len + 1;
                            start += len + 1;
                            continue;
                        }
                        if (cb_ret < 0) {
                            /* Backpressure (or abort): the line stays
                             * unconsumed and reappears next poll */
                            stop_reading = true;
                            break;
                        }

                        tail->lines_total++;
                        tail->offset += len + 1;
                        start += len + 1;
                    }
                }
            }
        }

        if (stop_reading) {
            break;  /* backpressure: resume next poll */
        }

        if (!post_eof_checks(tail, hit_eof)) {
            break;
        }
        if (open_current(tail) != DPI_SUCCESS) {
            break;  /* reopened file raced away: retry next poll */
        }
    }

    scan_tail_save_state(tail);

    return (int)(tail->lines_total - consumed_start);
}

int scan_tail_save_state(scan_tail_t *tail)
{
    char tmp_path[SCAN_TAIL_DIR_LEN * 2];
    FILE *fp;
    int ret;

    if (tail == NULL || tail->state_path[0] == '\0') {
        return DPI_SUCCESS;
    }

    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", tail->state_path);

    fp = fopen(tmp_path, "w");
    if (fp == NULL) {
        LOG_WARN("Scan tail: cannot write state %s: %s",
                 tmp_path, strerror(errno));
        return -DPI_EIO;
    }

    ret = fprintf(fp, SCAN_TAIL_STATE_FMT,
                  tail->cur_name, (unsigned long long)tail->offset);
    if (fclose(fp) != 0 || ret < 0) {
        LOG_WARN("Scan tail: state write failed: %s", strerror(errno));
        unlink(tmp_path);
        return -DPI_EIO;
    }

    if (rename(tmp_path, tail->state_path) != 0) {
        LOG_WARN("Scan tail: state rename failed: %s", strerror(errno));
        unlink(tmp_path);
        return -DPI_EIO;
    }

    return DPI_SUCCESS;
}

void scan_tail_get_stats(const scan_tail_t *tail, struct scan_tail_stats *out)
{
    if (tail == NULL || out == NULL) {
        return;
    }

    out->lines_total = tail->lines_total;
    out->parse_errors = tail->parse_errors;
    out->files_switched = tail->files_switched;
    out->lag_bytes = tail->lag_bytes;
}
