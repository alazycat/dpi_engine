/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * fuzz_http_parser.c - Fuzz target for the shared HTTP parsing layer
 *
 * Covers the code that already produced two real defects during the
 * FileScan work (chunked decoding: 7c0bb09 and 71e25d2), plus the
 * request/response header parsers and the multipart part finder that
 * feed upload detection.
 *
 * The input is split in two halves: the header/body bytes and a short
 * "knob" region that biases which parser runs and how the streaming
 * decoder is fed (whole vs. single-byte). That keeps every mutation
 * useful for all parsers instead of spending the budget on one.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fuzz_driver.h"
#include "parser/http_parser.h"
#include "dpi_errno.h"

#define MAX_SPLIT_BODY  (1024 * 1024)
#define DECODED_CAP     (64 * 1024)

/* Chunked emit sink: counts bytes, validates the size ceiling */
struct emit_ctx {
    uint64_t total;
};

static int emit_count(const uint8_t *data, uint32_t len, void *user)
{
    struct emit_ctx *ctx = user;

    (void)data;
    ctx->total += len;
    if (ctx->total > DECODED_CAP * 2) {
        return -DPI_EOVERFLOW; /* keeps a decompression bomb cheap */
    }
    return DPI_SUCCESS;
}

static uint8_t s_decoded[DECODED_CAP];

/* Feed the streaming decoder in the requested chunking pattern */
static void exercise_decoder(const uint8_t *data, size_t len, int mode,
                             uint64_t *total_out)
{
    http_chunked_decoder_t dec;
    struct emit_ctx ctx;
    size_t off = 0;

    http_chunked_decoder_init(&dec);
    memset(&ctx, 0, sizeof(ctx));

    while (off < len) {
        size_t step = (mode == 1) ? len - off : 1 + (size_t)(data[off] % 17);
        size_t take = (step > len - off) ? len - off : step;
        bool complete = false;

        (void)http_chunked_decoder_feed(&dec, data + off,
                                        (uint32_t)take, emit_count, &ctx,
                                        &complete);
        if (complete) {
            break;
        }
        off += take;
    }

    *total_out = ctx.total;
}

int fuzz_one(const uint8_t *data, size_t size)
{
    proto_http_response_t resp;
    proto_http_request_t req;
    proto_multipart_part_t part;
    uint32_t out_len = 0;
    uint32_t consumed = 0;
    uint32_t chunk_size = 0;
    uint32_t line_len = 0;
    char value[512];
    size_t body_len;
    uint64_t streamed = 0;
    int mode;

    if (size == 0 || size > MAX_SPLIT_BODY) {
        return 0;
    }

    /* Trailing bytes choose the exercise mode; the rest is the payload */
    mode = data[size - 1] % 6;
    body_len = (size > 8) ? size - 4 : size;

    memset(&resp, 0, sizeof(resp));
    memset(&req, 0, sizeof(req));
    memset(&part, 0, sizeof(part));

    (void)parse_http_response(data, (uint32_t)body_len, &resp);
    (void)parse_http_request(data, (uint32_t)body_len, &req);

    /* Header parameter extraction against the parser's own output and
     * against the raw bytes (both feed the Content-Disposition path) */
    if (resp.filename[0] != '\0') {
        (void)http_header_param(resp.filename, "filename", value,
                                sizeof(value));
    }
    (void)http_header_param((const char *)data, "boundary", value,
                            sizeof(value));

    /* Batch chunked decode with a bounded output buffer */
    (void)decode_http_chunked(data, (uint32_t)body_len, s_decoded,
                              sizeof(s_decoded), &out_len, &consumed);

    /* Chunk-size line parsing from arbitrary offsets */
    (void)http_parse_chunk_size(data, (uint32_t)body_len, &chunk_size,
                                &line_len);

    /* Streaming decoder: mode 1 feeds the whole buffer at once, other
     * modes feed variable slices so frame splits are exercised */
    exercise_decoder(data, body_len, mode, &streamed);

    /* Multipart: use the boundary the request parser extracted when it
     * has one, otherwise a fixed marker so the scan still runs */
    if (req.boundary[0] != '\0') {
        (void)find_multipart_file_part(data, (uint32_t)body_len, req.boundary,
                                       &part);
    } else {
        (void)find_multipart_file_part(data, (uint32_t)body_len, "--fuzz",
                                       &part);
    }

    /* Harness self-check: proves the parsers engaged instead of bailing
     * out on the first token (docs/FUZZING.md §3) */
    if (getenv("FUZZ_REPORT_STATS") != NULL) {
        fprintf(stderr,
                "[fuzz] http: status=%u body_off=%u req_off=%u chunked=%d "
                "multipart=%d part_file=%d batch_decoded=%u streamed=%llu\n",
                resp.status_code, resp.body_offset, req.body_offset,
                (int)req.chunked, (int)req.is_multipart,
                (int)part.has_filename, out_len,
                (unsigned long long)streamed);
    }

    return 0;
}

/* ============================================================================
 * Built-in Seeds
 * ============================================================================ */

static const uint8_t s_seed_response[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: application/octet-stream\r\n"
    "Content-Disposition: attachment; filename=\"report.pdf\"\r\n"
    "Content-Length: 12\r\n\r\n"
    "hello world\n";

static const uint8_t s_seed_chunked[] =
    "5\r\nhello\r\n"
    "6;ext=1\r\n world\r\n"
    "0\r\n"
    "Trailer: x\r\n\r\n";

static const uint8_t s_seed_request[] =
    "POST /upload HTTP/1.1\r\n"
    "Host: example.test\r\n"
    "Content-Type: multipart/form-data; boundary=----fuzz\r\n"
    "Transfer-Encoding: chunked\r\n\r\n"
    "------fuzz\r\n"
    "Content-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\n"
    "Content-Type: application/octet-stream\r\n\r\n"
    "ABCD\r\n"
    "------fuzz--\r\n";

static const uint8_t s_seed_truncated[] =
    "HTTP/1.1 200 OK\r\nContent-Type: multipart/form-data; "
    "boundary=abc\r\nContent-Disposition: attachment; filename=\"";

static const uint8_t s_seed_empty_chunk[] = "0" "\x0d\x0a\x0d\x0a";

static struct fuzz_seed s_seeds[5];

void fuzz_get_builtin_seeds(const struct fuzz_seed **seeds, size_t *count)
{
    s_seeds[0].data = s_seed_response;
    s_seeds[0].size = sizeof(s_seed_response) - 1;
    s_seeds[1].data = s_seed_chunked;
    s_seeds[1].size = sizeof(s_seed_chunked) - 1;
    s_seeds[2].data = s_seed_request;
    s_seeds[2].size = sizeof(s_seed_request) - 1;
    s_seeds[3].data = s_seed_truncated;
    s_seeds[3].size = sizeof(s_seed_truncated) - 1;
    s_seeds[4].data = s_seed_empty_chunk;
    s_seeds[4].size = sizeof(s_seed_empty_chunk) - 1;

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
