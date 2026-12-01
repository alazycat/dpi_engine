/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpi_types.h - DEPRECATED: Type Definitions (Split into Multiple Headers)
 *
 * This header is DEPRECATED. Include the specific headers you need:
 *   - dpi_ip_types.h    - IP address types
 *   - dpi_flow_types.h  - Flow key and protocol types
 *   - dpi_ipc_types.h   - IPC message types
 *   - dpi_file_types.h  - File transfer types
 *
 * This file will be removed in a future version.
 */

#ifndef DPI_TYPES_H
#define DPI_TYPES_H

#include "dpi_ip_types.h"
#include "dpi_flow_types.h"
#include "dpi_ipc_types.h"
#include "dpi_file_types.h"

/* Metadata types moved to metadata_state.h */
#include "../metadata/metadata_state.h"

#endif /* DPI_TYPES_H */
