/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * fr_stream.h - TCP Stream Reassembly Header
 */

#ifndef FR_STREAM_H
#define FR_STREAM_H

#include <stdint.h>

#include "dpi_types.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* TCP stream state */
typedef struct tcp_stream tcp_stream_t;

/* Initialize stream reassembly */
int fr_stream_init(void);

/* Create new TCP stream */
tcp_stream_t *fr_stream_create(const struct flow_key *key);

/* Destroy TCP stream */
void fr_stream_destroy(tcp_stream_t *stream);

/* Process TCP segment */
int fr_stream_process(tcp_stream_t *stream, const uint8_t *data,
                       uint32_t len, uint32_t seq);

/* Get reassembled data */
int fr_stream_get_data(tcp_stream_t *stream, uint8_t **data, uint32_t *len);

#ifdef __cplusplus
}
#endif

#endif /* FR_STREAM_H */