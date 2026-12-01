/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * meta_ssh.h - SSH Metadata Extraction Interface
 */

#ifndef META_SSH_H
#define META_SSH_H

#include <stdint.h>
#include <stdbool.h>

#include <ndpi/ndpi_api.h>

#include "metadata_handler.h"
#include "metadata_state.h"
#include "dpi_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * SSH Metadata Handler
 * ============================================================================ */

/**
 * @brief Get SSH metadata handler
 * @return Pointer to SSH handler definition
 */
const metadata_handler_t *meta_ssh_get_handler(void);

/* ============================================================================
 * SSH-specific Functions
 * ============================================================================ */

int meta_ssh_process_packet(const uint8_t *payload, uint16_t payload_len,
                             bool is_from_client, void *state);

int meta_ssh_extract(struct ndpi_flow_struct *ndpi_flow, void *output, void *state);

int meta_ssh_to_json(const void *meta, char *buf, size_t size);

const char *meta_ssh_auth_method_str(ssh_auth_method_t method);

#ifdef __cplusplus
}
#endif

#endif /* META_SSH_H */
