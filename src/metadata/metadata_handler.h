/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * metadata_handler.h - Metadata Handler Interface
 */

#ifndef METADATA_HANDLER_H
#define METADATA_HANDLER_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include "metadata_types.h"

struct ndpi_flow_struct;

/* ============================================================================
 * Metadata Handler Interface
 * ============================================================================ */

/**
 * @brief Metadata raw extraction result (internal handler use)
 */
typedef struct metadata_raw_result {
    int type;                       /* Metadata type */
    void *data;                     /* Pointer to extracted data */
    size_t size;                    /* Size of extracted data */
} metadata_raw_result_t;

/**
 * @brief Metadata handler interface
 *
 * All metadata extraction protocols implement this interface.
 * Protocols can be either:
 * - Incremental: process_packet accumulates state, extract returns final result
 * - Batch: only extract is implemented, state_size = 0
 */
typedef struct metadata_handler {
    /* Basic information */
    uint16_t protocol_id;           /* nDPI protocol ID */
    meta_type_t metadata_type;      /* Metadata type enumeration */
    const char *name;               /* Protocol name (for logging) */
    size_t state_size;              /* State struct size (0 for batch extraction) */

    /* Callbacks */

    /**
     * @brief Process a single packet (incremental protocols)
     * @param payload Packet payload data
     * @param payload_len Payload length
     * @param is_from_client True if packet is from client
     * @param state Protocol-specific state (allocated by framework)
     * @return DPI_SUCCESS or negative error code
     */
    int (*process_packet)(const uint8_t *payload, uint16_t payload_len,
                          bool is_from_client, void *state);

    /**
     * @brief Extract final metadata
     * @param ndpi_flow nDPI flow structure
     * @param output Output buffer for metadata
     * @param state Protocol-specific state (may be NULL for batch protocols)
     * @return DPI_SUCCESS or negative error code
     */
    int (*extract)(struct ndpi_flow_struct *ndpi_flow, void *output, void *state);

    /**
     * @brief Format metadata as JSON (optional)
     * @param meta Metadata to format
     * @param buf Output buffer
     * @param size Buffer size
     * @return Number of characters written or negative error code
     */
    int (*to_json)(const void *meta, char *buf, size_t size);

} metadata_handler_t;

/* ============================================================================
 * Registration Functions
 * ============================================================================ */

/**
 * @brief Register a metadata handler
 * @param handler Handler to register (must remain valid)
 * @return DPI_SUCCESS or negative error code
 */
int metadata_handler_register(const metadata_handler_t *handler);

/**
 * @brief Find handler by protocol ID
 * @param protocol_id nDPI protocol ID
 * @return Handler or NULL if not found
 */
const metadata_handler_t *metadata_handler_find(uint16_t protocol_id);

/**
 * @brief Check if protocol has a registered handler
 * @param protocol_id nDPI protocol ID
 * @return true if handler exists
 */
bool metadata_handler_exists(uint16_t protocol_id);

/* ============================================================================
 * Initialization and Cleanup
 * ============================================================================ */

/**
 * @brief Per-flow state allocator
 *
 * The default allocator is a DPDK mempool, which requires rte_eal_init().
 * Tests and fuzz targets can inject a plain malloc/free pair instead, so
 * the parsers can be exercised without hugepages or EAL.
 *
 * The returned memory does not need to be zeroed: metadata_state_alloc()
 * zeroes handler->state_size bytes itself.
 */
typedef void *(*metadata_state_alloc_fn)(size_t size, void *user);
typedef void (*metadata_state_free_fn)(void *state, void *user);

/**
 * @brief Inject a state allocator
 *
 * Must be called before the first metadata_state_alloc(); a NULL pair
 * restores the default DPDK mempool allocator.
 *
 * @return DPI_SUCCESS, or -DPI_EBUSY when states are already in use
 *         (the mempool was created)
 */
int metadata_handler_set_allocator(metadata_state_alloc_fn alloc,
                                   metadata_state_free_fn release,
                                   void *user);

/**
 * @brief Number of registered handlers
 */
uint32_t metadata_handler_count(void);

/**
 * @brief Handler at a registration index (for enumeration)
 * @return Handler or NULL when @p index is out of range
 */
const metadata_handler_t *metadata_handler_at(uint32_t index);

/**
 * @brief Initialize handler registry and state pool
 * @param state_pool_size Maximum concurrent states
 * @param socket_id NUMA socket ID (-1 for any)
 * @return DPI_SUCCESS or negative error code
 */
int metadata_handlers_init(uint32_t state_pool_size, int socket_id);

/**
 * @brief Cleanup handler registry and state pool
 */
void metadata_handlers_cleanup(void);

/* ============================================================================
 * State Management
 * ============================================================================ */

/**
 * @brief Allocate state from pool
 * @param handler Handler that needs the state
 * @return Pointer to state or NULL on failure
 */
void *metadata_state_alloc(const metadata_handler_t *handler);

/**
 * @brief Free state to pool
 * @param state State to free
 */
void metadata_state_free(void *state);

/**
 * @brief Get maximum state size across all handlers
 * @return Maximum state size in bytes
 */
size_t metadata_state_max_size(void);

/* ============================================================================
 * Utility Functions
 * ============================================================================ */

/**
 * @brief Check if protocol has extractable metadata
 * @param protocol_id nDPI protocol ID
 * @return true if protocol has a registered handler
 */
bool metadata_has_extractable(uint16_t protocol_id);

/**
 * @brief Get metadata type for protocol
 * @param protocol_id nDPI protocol ID
 * @return Metadata type or META_TYPE_NONE if not found
 */
meta_type_t metadata_type_for_protocol(uint16_t protocol_id);

#endif /* METADATA_HANDLER_H */
