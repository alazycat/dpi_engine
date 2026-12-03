/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ftp_file_handler.c - FTP File Transfer Handler Implementation
 *
 * FTP splits the control channel (commands/replies) from the data
 * channel (raw file bytes) onto separate TCP connections:
 *
 *  - ftp_control_file_handler observes the control connection
 *    (NDPI_PROTOCOL_FTP_CONTROL) and records the data-channel port,
 *    transfer filename and direction announced by PORT/PASV + RETR/STOR.
 *  - ftp_data_file_handler recognises the data connection
 *    (NDPI_PROTOCOL_FTP_DATA) via the port map and starts a transfer
 *    whose payload is the raw file content (no protocol framing).
 *
 * Completion uses the expected size from the 150 reply when available
 * (detector's expected-size branch); otherwise the flow-end handler
 * finalises the transfer.
 */

#include <string.h>
#include <stdio.h>
#include <time.h>

#include <ndpi/ndpi_api.h>

#include "file_protocol_handler.h"
#include "file_detector.h"
#include "../parser/ftp_parser.h"
#include "common/log.h"
#include "common/utils.h"

/* ============================================================================
 * Data-Channel Port Map
 * ============================================================================ */

/** Tracked pending transfers (port correlations) */
#define FTP_PORT_MAP_ENTRIES    32

/** Entry expiry (seconds) when no data connection shows up */
#define FTP_PORT_ENTRY_TTL      60

/**
 * @brief One pending FTP transfer correlated by data-channel port
 *
 * Each entry is owned by the control connection that announced the
 * port (its client address); all lookups are scoped to that owner, so
 * concurrent control connections cannot cross-bind each other's
 * announcements.
 */
struct ftp_port_entry {
    bool in_use;
    bool has_cmd;           /**< RETR/STOR bound (port announced only) */
    uint16_t port;          /**< Data-channel port (host order) */
    struct dpi_ip_addr owner; /**< Control-connection client address */
    char filename[DPI_MAX_FILENAME_LEN];
    file_direction_t direction;
    uint64_t expected_size;
    bool has_size;
    time_t created;
};

/* Control and data handlers share one process-global map. Worker
 * sharding keeps a given flow on one worker; entries carry the
 * owning control connection's client address and every lookup is
 * filtered by it. Residual ambiguity: two concurrent sessions from
 * the same client address reusing the same data port. */
static struct ftp_port_entry g_ftp_port_map[FTP_PORT_MAP_ENTRIES];
static uint32_t g_ftp_port_map_next;

/**
 * @brief Compare flow-key IP addresses (family + bytes)
 */
static bool ftp_ip_equal(const struct dpi_ip_addr *a,
                         const struct dpi_ip_addr *b)
{
    if (a->family != b->family) {
        return false;
    }
    if (a->family == DPI_IP_FAMILY_IPV4) {
        return a->v4 == b->v4;
    }
    return memcmp(a->v6, b->v6, sizeof(a->v6)) == 0;
}

/**
 * @brief Find a slot for a new announcement on this connection
 *
 * Re-announcing the same port on the same connection refreshes the
 * existing entry; otherwise a free slot, an expired entry, or (full
 * map) rotation in creation order is used.
 */
static struct ftp_port_entry *ftp_port_map_alloc(uint16_t port,
                                                 const struct dpi_ip_addr *owner,
                                                 time_t now)
{
    struct ftp_port_entry *free_slot = NULL;
    struct ftp_port_entry *expired = NULL;
    uint32_t i;

    for (i = 0; i < FTP_PORT_MAP_ENTRIES; i++) {
        struct ftp_port_entry *e = &g_ftp_port_map[i];
        if (e->in_use && e->port == port && ftp_ip_equal(&e->owner, owner)) {
            return e;
        }
        if (!e->in_use) {
            free_slot = e;
        } else if (expired == NULL && now - e->created > FTP_PORT_ENTRY_TTL) {
            expired = e;
        }
    }
    if (free_slot != NULL) {
        return free_slot;
    }
    if (expired != NULL) {
        return expired;
    }
    /* Reuse in creation order */
    free_slot = &g_ftp_port_map[g_ftp_port_map_next];
    g_ftp_port_map_next = (g_ftp_port_map_next + 1) % FTP_PORT_MAP_ENTRIES;
    return free_slot;
}

/**
 * @brief Record a data-channel port announcement (placeholder entry)
 */
static void ftp_port_map_announce(const struct dpi_flow_entry *flow,
                                  uint16_t port, time_t now)
{
    struct ftp_port_entry *e = ftp_port_map_alloc(port, &flow->key.src_ip,
                                                  now);

    memset(e, 0, sizeof(*e));
    e->in_use = true;
    e->port = port;
    e->owner = flow->key.src_ip;
    e->created = now;
}

/**
 * @brief Bind the latest unbound announcement of this connection to a
 *        transfer command
 *
 * A missing announcement (its packet was never observed) cannot be
 * correlated: the command stays unhandled, as before.
 */
static void ftp_port_map_bind(const struct dpi_flow_entry *flow,
                              bool is_retr, const char *filename, time_t now)
{
    struct ftp_port_entry *best = NULL;
    uint32_t i;

    for (i = 0; i < FTP_PORT_MAP_ENTRIES; i++) {
        struct ftp_port_entry *e = &g_ftp_port_map[i];
        if (e->in_use && !e->has_cmd &&
            ftp_ip_equal(&e->owner, &flow->key.src_ip) &&
            (best == NULL || e->created >= best->created)) {
            best = e;
        }
    }
    if (best == NULL) {
        return;
    }

    best->has_cmd = true;
    /* Refresh so the following 150 reply picks this entry as the
     * newest of this connection */
    best->created = now;
    dpi_strlcpy(best->filename, filename, sizeof(best->filename));
    best->direction = is_retr ? FILE_DIR_DOWNLOAD : FILE_DIR_UPLOAD;

    LOG_INFO("FTP transfer pending: %s %s (data port %u)",
             is_retr ? "RETR" : "STOR", filename, best->port);
}

/**
 * @brief Attach the 150 size hint to this connection's newest bound
 *        entry
 */
static void ftp_port_map_attach_size(const struct dpi_flow_entry *flow,
                                     uint64_t size)
{
    struct ftp_port_entry *best = NULL;
    uint32_t i;

    for (i = 0; i < FTP_PORT_MAP_ENTRIES; i++) {
        struct ftp_port_entry *e = &g_ftp_port_map[i];
        if (e->in_use && e->has_cmd &&
            ftp_ip_equal(&e->owner, &flow->key.src_ip) &&
            (best == NULL || e->created >= best->created)) {
            best = e;
        }
    }
    if (best != NULL) {
        best->expected_size = size;
        best->has_size = true;
    }
}

/**
 * @brief Look up a bound entry for this data connection
 *
 * The entry must carry a transfer command, its data port must be one
 * of the flow's ports, and the flow's source address must match the
 * owning control connection's client address.
 */
static struct ftp_port_entry *ftp_port_map_find(const struct dpi_flow_entry *flow,
                                                time_t now)
{
    uint16_t sport = ntohs(flow->key.src_port);
    uint16_t dport = ntohs(flow->key.dst_port);
    struct ftp_port_entry *best = NULL;
    uint32_t i;

    for (i = 0; i < FTP_PORT_MAP_ENTRIES; i++) {
        struct ftp_port_entry *e = &g_ftp_port_map[i];
        if (!e->in_use || !e->has_cmd) {
            continue;
        }
        if (e->port != sport && e->port != dport) {
            continue;
        }
        if (!ftp_ip_equal(&e->owner, &flow->key.src_ip)) {
            continue;
        }
        if (now - e->created > FTP_PORT_ENTRY_TTL) {
            e->in_use = false;
            continue;
        }
        if (best == NULL || e->created >= best->created) {
            best = e;
        }
    }
    return best;
}

/* ============================================================================
 * Control-Connection Handler (NDPI_PROTOCOL_FTP_CONTROL)
 * ============================================================================ */

/**
 * @brief Scan control-channel lines and update the port map
 *
 * Only complete lines within the packet are parsed; a command split
 * across TCP segments is picked up on the packet that carries its end.
 */
static void ftp_control_observe(const struct dpi_flow_entry *flow,
                                const uint8_t *payload, uint32_t payload_len)
{
    const char *p = (const char *)payload;
    const char *end = p + payload_len;
    time_t now = time(NULL);

    while (p < end) {
        const char *eol = memchr(p, '\n', (size_t)(end - p));
        const char *line_end;
        uint32_t line_len;
        char line[512];
        ftp_cmd_t cmd;
        char filename[DPI_MAX_FILENAME_LEN];
        uint16_t port;
        uint64_t size;

        if (eol == NULL) {
            /* Truncated final line: parse what is there (commands are
             * short; keepalive payloads mid-line stay unparsed) */
            eol = end;
        }
        line_end = (*eol == '\n') ? eol : end;
        line_len = (uint32_t)(line_end - p);
        if (line_len > 0 && p[line_len - 1] == '\r') {
            line_len--;
        }
        if (line_len == 0) {
            p = line_end + 1;
            continue;
        }
        if (line_len >= sizeof(line)) {
            line_len = sizeof(line) - 1;
        }
        memcpy(line, p, line_len);
        line[line_len] = '\0';

        /* Data-channel port announcement: placeholder entry owned by
         * this control connection */
        if (ftp_parse_port(line, line_len, &port) == DPI_SUCCESS ||
            ftp_parse_pasv_reply(line, line_len, &port) == DPI_SUCCESS) {
            ftp_port_map_announce(flow, port, now);
        }
        /* Transfer command: bind the announced port to filename/direction */
        else if (ftp_parse_command(line, line_len, &cmd, filename,
                                   sizeof(filename)) == DPI_SUCCESS &&
                 filename[0] != '\0') {
            ftp_port_map_bind(flow, cmd == FTP_CMD_RETR, filename, now);
        }
        /* Size hint from the 150 reply (this connection's newest bound
         * entry) */
        else if (ftp_parse_transfer_size(line, line_len, &size) == DPI_SUCCESS) {
            ftp_port_map_attach_size(flow, size);
        }

        p = (*line_end == '\n') ? line_end + 1 : end;
    }
}

/**
 * @brief The control connection itself never starts a transfer
 */
static bool ftp_control_is_start(const struct dpi_flow_entry *flow,
                                 const uint8_t *data, uint32_t len)
{
    (void)flow;
    (void)data;
    (void)len;
    return false;
}

const file_protocol_handler_t ftp_control_file_handler = {
    .protocol_id = NDPI_PROTOCOL_FTP_CONTROL,

    .observe_packet = ftp_control_observe,
    .is_file_response_start = ftp_control_is_start,

    .name = "ftp_control_file_handler",
};

/* ============================================================================
 * Data-Connection Handler (NDPI_PROTOCOL_FTP_DATA)
 * ============================================================================ */

/**
 * @brief A data connection starts a transfer when its port is pending
 */
static bool ftp_data_is_start(const struct dpi_flow_entry *flow,
                              const uint8_t *data, uint32_t len)
{
    (void)data;
    (void)len;

    return ftp_port_map_find(flow, time(NULL)) != NULL;
}

/**
 * @brief Fill transfer info from the pending port-map entry
 *
 * The payload of an FTP-DATA connection is the raw file content:
 * body_offset is 0 and there is no transfer encoding.
 */
static int ftp_data_parse(const struct dpi_flow_entry *flow,
                          const uint8_t *data, uint32_t len,
                          file_transfer_response_info_t *info)
{
    struct ftp_port_entry *e;

    (void)data;
    (void)len;

    if (info == NULL) {
        return -DPI_EINVAL;
    }
    memset(info, 0, sizeof(*info));

    e = ftp_port_map_find(flow, time(NULL));
    if (e == NULL) {
        return -DPI_ENOENT;
    }

    dpi_strlcpy(info->filename, e->filename, sizeof(info->filename));
    dpi_strlcpy(info->content_type, "application/octet-stream",
                sizeof(info->content_type));
    info->expected_size = e->expected_size;
    info->has_expected_size = e->has_size;
    info->is_chunked = false;
    info->body_offset = 0;
    info->direction = e->direction;

    /* Consume the entry: one data connection per announced transfer */
    e->in_use = false;

    return DPI_SUCCESS;
}

const file_protocol_handler_t ftp_data_file_handler = {
    .protocol_id = NDPI_PROTOCOL_FTP_DATA,

    .is_file_response_start = ftp_data_is_start,
    .parse_file_response = ftp_data_parse,

    .name = "ftp_data_file_handler",
};

/**
 * @brief Get FTP handler instances
 */
const file_protocol_handler_t *ftp_control_file_handler_get(void)
{
    return &ftp_control_file_handler;
}

const file_protocol_handler_t *ftp_data_file_handler_get(void)
{
    return &ftp_data_file_handler;
}
