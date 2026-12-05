/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * fuzz_meta.c - Fuzz target for the per-protocol metadata parsers
 *
 * The metadata handlers normally allocate their per-flow state from a DPDK
 * mempool, which needs rte_eal_init(). metadata_handler_set_allocator()
 * lets this target use plain malloc/free instead, so all eleven parsers
 * (HTTP, TLS, DNS, SMTP, FTP, SSH, MySQL, PostgreSQL, Redis, Modbus,
 * MQTT) can be fuzzed without hugepages.
 *
 * Input layout: byte 0 picks the handler slice, the rest is the payload,
 * fed in chunks that alternate direction so both sides of each parser's
 * state machine see data.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fuzz_driver.h"
#include "metadata/metadata_handler.h"
#include "metadata/metadata_types.h"
#include "dpi_errno.h"

/* nDPI flow struct for extract(); the parsers only read a few fields and
 * tolerate a zeroed structure (that is exactly what is being checked). */
#include <ndpi_api.h>

#define META_MAX_CHUNK      512
#define META_JSON_BUF       2048
#define META_MAX_STATE      (64 * 1024)

static bool s_ready;
static struct ndpi_flow_struct *s_flow;

static void *fuzz_alloc(size_t size, void *user)
{
    (void)user;

    if (size == 0 || size > META_MAX_STATE) {
        return NULL;
    }
    return malloc(size);
}

static void fuzz_free(void *state, void *user)
{
    (void)user;
    free(state);
}

static bool init_once(void)
{
    if (metadata_handler_set_allocator(fuzz_alloc, fuzz_free, NULL) !=
        DPI_SUCCESS) {
        return false;
    }
    if (metadata_handlers_init(16, -1) != DPI_SUCCESS) {
        return false;
    }
    if (metadata_handler_count() == 0) {
        return false;
    }

    s_flow = calloc(1, sizeof(*s_flow));
    if (s_flow == NULL) {
        return false;
    }

    s_ready = true;
    return true;
}

struct exercise_stats {
    const char *name;
    size_t chunks;
    size_t json_len;
    int out_type;
    bool state_alloced;
    bool processed;
};

/** Feed the payload to one handler, then extract */
static void exercise_handler(const metadata_handler_t *handler,
                             const uint8_t *data, size_t len,
                             struct exercise_stats *stats)
{
    char json[META_JSON_BUF];
    metadata_result_t out;
    void *state = NULL;
    size_t off = 0;
    bool from_client = true;

    if (stats != NULL) {
        memset(stats, 0, sizeof(*stats));
        stats->out_type = -1;
    }
    if (handler == NULL) {
        return;
    }
    if (stats != NULL) {
        stats->name = handler->name;
    }

    if (handler->state_size > 0) {
        state = metadata_state_alloc(handler);
        if (state == NULL) {
            return;
        }
        if (stats != NULL) {
            stats->state_alloced = true;
        }
    }

    /* Chunk sizes come from the payload so frame splits are exercised at
     * arbitrary offsets, alternating client/server like a real flow.
     * Batch handlers (HTTP/DNS) have no process_packet: their extract
     * still runs below, against the zeroed nDPI flow. TLS does have one
     * (ClientHello reassembly + JA3), which is why the direction has to
     * alternate for its state to settle. */
    while (handler->process_packet != NULL && off < len) {
        size_t chunk = 1 + (size_t)(data[off] % META_MAX_CHUNK);

        if (chunk > len - off) {
            chunk = len - off;
        }
        (void)handler->process_packet(data + off, (uint16_t)chunk,
                                      from_client, state);
        from_client = !from_client;
        off += chunk;
        if (stats != NULL) {
            stats->chunks++;
            stats->processed = true;
        }
    }

    if (handler->extract != NULL) {
        memset(&out, 0, sizeof(out));
        (void)handler->extract(s_flow, &out, state);
        if (stats != NULL) {
            stats->out_type = (int)out.type;
        }
        if (handler->to_json != NULL) {
            int n = handler->to_json(&out, json, sizeof(json));

            if (stats != NULL && n > 0) {
                stats->json_len = (size_t)n;
            }
        }
    }

    if (state != NULL) {
        metadata_state_free(state);
    }
}

int fuzz_one(const uint8_t *data, size_t size)
{
    uint32_t count;
    size_t len;

    if (size < 2 || size > 1024 * 1024) {
        return 0;
    }
    if (!s_ready && !init_once()) {
        return 0;
    }

    count = metadata_handler_count();
    len = size - 1;

    /* One handler per input, rotated by byte 0, keeps iterations cheap;
     * every 8th input runs all handlers so cross-parser state reuse and
     * the allocator path are covered too */
    if ((data[0] & 7) == 0) {
        uint32_t i;

        for (i = 0; i < count; i++) {
            struct exercise_stats st;

            exercise_handler(metadata_handler_at(i), data + 1, len, &st);
            if (getenv("FUZZ_REPORT_STATS") != NULL) {
                fprintf(stderr,
                        "[fuzz] meta: %-10s chunks=%zu state=%d type=%d "
                        "json=%zu\n",
                        st.name != NULL ? st.name : "?", st.chunks,
                        (int)st.state_alloced, st.out_type, st.json_len);
            }
        }
    } else {
        struct exercise_stats st;
        uint32_t pick = (uint32_t)(data[0] % count);

        exercise_handler(metadata_handler_at(pick), data + 1, len, &st);
        if (getenv("FUZZ_REPORT_STATS") != NULL) {
            fprintf(stderr,
                    "[fuzz] meta: %-10s chunks=%zu state=%d type=%d json=%zu\n",
                    st.name != NULL ? st.name : "?", st.chunks,
                    (int)st.state_alloced, st.out_type, st.json_len);
        }
    }

    return 0;
}

/* ============================================================================
 * Built-in Seeds (one frame per protocol)
 * ============================================================================ */

static const uint8_t s_seed_http[] =
    "\x00GET /index.html?id=1 HTTP/1.1\r\nHost: example.test\r\n"
    "User-Agent: fuzz\r\n\r\n";
static const uint8_t s_seed_tls[] = {
    0x16, 0x03, 0x01, 0x00, 0x2e, 0x01, 0x00, 0x00, 0x2a, 0x03, 0x03,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
    0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
    0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x00,
};
static const uint8_t s_seed_dns[] = {
    0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm',
    0x00, 0x00, 0x01, 0x00, 0x01,
};
static const uint8_t s_seed_smtp[] =
    "EHLO fuzz\r\nAUTH LOGIN\r\nMAIL FROM:<a@b.c>\r\n"
    "RCPT TO:<d@e.f>\r\nDATA\r\nSubject: x\r\n\r\nbody\r\n.\r\n";
static const uint8_t s_seed_ftp[] =
    "USER anonymous\r\nPASS x@y.z\r\nPASV\r\n227 Entering Passive Mode "
    "(127,0,0,1,10,20)\r\nRETR report.pdf\r\n";
static const uint8_t s_seed_ssh[] =
    "SSH-2.0-OpenSSH_9.6\r\n";
static const uint8_t s_seed_mysql[] = {
    0x2a, 0x00, 0x00, 0x00, 0x0a, '5', '.', '7', '.', '4', '4', 0x00,
    0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
static const uint8_t s_seed_postgres[] = {
    0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f,
};
static const uint8_t s_seed_redis[] =
    "*3\r\n$3\r\nSET\r\n$3\r\nkey\r\n$5\r\nvalue\r\n";
static const uint8_t s_seed_modbus[] = {
    0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x01,
};
static const uint8_t s_seed_mqtt[] = {
    0x10, 0x10, 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0x02, 0x00, 0x3c,
    0x00, 0x06, 'f', 'u', 'z', 'z', 'e', 'r',
};

static struct fuzz_seed s_seeds[11];

#define ADD_SEED(idx, arr)                       \
    do {                                         \
        s_seeds[idx].data = arr;                 \
        s_seeds[idx].size = sizeof(arr) - 1;     \
    } while (0)

void fuzz_get_builtin_seeds(const struct fuzz_seed **seeds, size_t *count)
{
    memset(s_seeds, 0, sizeof(s_seeds));

    ADD_SEED(0, s_seed_http);
    ADD_SEED(1, s_seed_tls);
    ADD_SEED(2, s_seed_dns);
    ADD_SEED(3, s_seed_smtp);
    ADD_SEED(4, s_seed_ftp);
    ADD_SEED(5, s_seed_ssh);
    s_seeds[6].data = s_seed_mysql;
    s_seeds[6].size = sizeof(s_seed_mysql);
    s_seeds[7].data = s_seed_postgres;
    s_seeds[7].size = sizeof(s_seed_postgres);
    ADD_SEED(8, s_seed_redis);
    s_seeds[9].data = s_seed_modbus;
    s_seeds[9].size = sizeof(s_seed_modbus);
    s_seeds[10].data = s_seed_mqtt;
    s_seeds[10].size = sizeof(s_seed_mqtt);

    *seeds = s_seeds;
    *count = sizeof(s_seeds) / sizeof(s_seeds[0]);
}

#ifdef FUZZ_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    (void)fuzz_one(data, size);
    return 0;
}
#endif
