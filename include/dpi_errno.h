/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * dpi_errno.h - Error Code Definitions
 */

#ifndef DPI_ERRNO_H
#define DPI_ERRNO_H

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Error Code Base Ranges
 * ============================================================================ */
#define DPI_ERR_BASE        (-1000)    /* Base error code */
#define DPI_ERR_COMMON_BASE (-1000)    /* Common errors */
#define DPI_ERR_DPDK_BASE   (-1100)    /* DPDK errors */
#define DPI_ERR_DPI_BASE    (-1200)    /* DPI engine errors */
#define DPI_ERR_META_BASE   (-1300)    /* Metadata errors */
#define DPI_ERR_IPC_BASE    (-1400)    /* IPC errors */
#define DPI_ERR_FILE_BASE   (-1500)    /* File restore errors */
#define DPI_ERR_CONFIG_BASE (-1600)    /* Configuration errors */

/* ============================================================================
 * Success Code
 * ============================================================================ */
#define DPI_SUCCESS         0          /* Operation successful */

/* ============================================================================
 * Common Errors (1000-1099)
 * ============================================================================ */
#define DPI_EINVAL          (DPI_ERR_COMMON_BASE - 0)    /* Invalid argument */
#define DPI_ENOMEM          (DPI_ERR_COMMON_BASE - 1)    /* Out of memory */
#define DPI_ENOENT          (DPI_ERR_COMMON_BASE - 2)    /* Entry not found */
#define DPI_EEXIST          (DPI_ERR_COMMON_BASE - 3)    /* Entry already exists */
#define DPI_EAGAIN          (DPI_ERR_COMMON_BASE - 4)    /* Try again */
#define DPI_EOVERFLOW       (DPI_ERR_COMMON_BASE - 5)    /* Buffer overflow */
#define DPI_EINTERNAL       (DPI_ERR_COMMON_BASE - 6)    /* Internal error */
#define DPI_ETIMEOUT        (DPI_ERR_COMMON_BASE - 7)    /* Timeout */
#define DPI_EBUSY           (DPI_ERR_COMMON_BASE - 8)    /* Resource busy */
#define DPI_ENOTSUP         (DPI_ERR_COMMON_BASE - 9)    /* Not supported */
#define DPI_EIO             (DPI_ERR_COMMON_BASE - 10)   /* I/O error */
#define DPI_EACCES          (DPI_ERR_COMMON_BASE - 11)   /* Permission denied */
#define DPI_ENOSPC          (DPI_ERR_COMMON_BASE - 12)   /* No space left */

/* ============================================================================
 * DPDK Errors (1100-1199)
 * ============================================================================ */
#define DPI_E_DPDK_INIT     (DPI_ERR_DPDK_BASE - 0)      /* DPDK init failed */
#define DPI_E_DPDK_PORT     (DPI_ERR_DPDK_BASE - 1)      /* Port error */
#define DPI_E_DPDK_QUEUE    (DPI_ERR_DPDK_BASE - 2)      /* Queue error */
#define DPI_E_DPDK_MEMPOOL  (DPI_ERR_DPDK_BASE - 3)      /* Mempool error */
#define DPI_E_DPDK_MBUF     (DPI_ERR_DPDK_BASE - 4)      /* mbuf error */
#define DPI_E_DPDK_RING     (DPI_ERR_DPDK_BASE - 5)      /* Ring error */
#define DPI_E_DPDK_START    (DPI_ERR_DPDK_BASE - 6)      /* Port start error */
#define DPI_E_DPDK_STOP     (DPI_ERR_DPDK_BASE - 7)      /* Port stop error */
#define DPI_E_DPDK_CONFIG   (DPI_ERR_DPDK_BASE - 8)      /* Config error */
#define DPI_E_DPDK_NO_PKT   (DPI_ERR_DPDK_BASE - 9)      /* No packet available */

/* ============================================================================
 * DPI Engine Errors (1200-1299)
 * ============================================================================ */
#define DPI_E_DPI_INIT      (DPI_ERR_DPI_BASE - 0)       /* nDPI init failed */
#define DPI_E_DPI_FLOW      (DPI_ERR_DPI_BASE - 1)       /* Flow error */
#define DPI_E_DPI_PROTO     (DPI_ERR_DPI_BASE - 2)       /* Protocol detection error */
#define DPI_E_DPI_TABLE     (DPI_ERR_DPI_BASE - 3)       /* Flow table error */
#define DPI_E_DPI_TIMEOUT   (DPI_ERR_DPI_BASE - 4)       /* Flow timeout */
#define DPI_E_DPI_DETECT    (DPI_ERR_DPI_BASE - 5)       /* Detection failed */
#define DPI_E_DPI_OVERFLOW  (DPI_ERR_DPI_BASE - 6)       /* Flow table full */
#define DPI_E_DPI_FRAGMENT  (DPI_ERR_DPI_BASE - 7)       /* Absorbed by reassembly */

/* ============================================================================
 * Metadata Errors (1300-1399)
 * ============================================================================ */
#define DPI_E_META_TYPE     (DPI_ERR_META_BASE - 0)      /* Unknown metadata type */
#define DPI_E_META_PARSE    (DPI_ERR_META_BASE - 1)      /* Parse error */
#define DPI_E_META_TRUNC    (DPI_ERR_META_BASE - 2)      /* Truncated data */
#define DPI_E_META_OUTPUT   (DPI_ERR_META_BASE - 3)      /* Output error */

/* ============================================================================
 * IPC Errors (1400-1499)
 * ============================================================================ */
#define DPI_E_IPC_INIT      (DPI_ERR_IPC_BASE - 0)       /* IPC init failed */
#define DPI_E_IPC_RING      (DPI_ERR_IPC_BASE - 1)       /* Ring error */
#define DPI_E_IPC_SEND      (DPI_ERR_IPC_BASE - 2)       /* Send error */
#define DPI_E_IPC_RECV      (DPI_ERR_IPC_BASE - 3)       /* Receive error */
#define DPI_E_IPC_MSG       (DPI_ERR_IPC_BASE - 4)       /* Invalid message */
#define DPI_E_IPC_FULL      (DPI_ERR_IPC_BASE - 5)       /* Ring full */
#define DPI_E_IPC_EMPTY     (DPI_ERR_IPC_BASE - 6)       /* Ring empty */
#define DPI_E_IPC_TIMEOUT   (DPI_ERR_IPC_BASE - 7)       /* IPC timeout */

/* ============================================================================
 * File Restore Errors (1500-1599)
 * ============================================================================ */
#define DPI_E_FILE_INIT     (DPI_ERR_FILE_BASE - 0)      /* File restore init failed */
#define DPI_E_FILE_OPEN     (DPI_ERR_FILE_BASE - 1)      /* File open error */
#define DPI_E_FILE_WRITE    (DPI_ERR_FILE_BASE - 2)      /* File write error */
#define DPI_E_FILE_REASM    (DPI_ERR_FILE_BASE - 3)      /* Reassembly error */
#define DPI_E_FILE_INVAL    (DPI_ERR_FILE_BASE - 4)      /* Invalid file */
#define DPI_E_FILE_FULL     (DPI_ERR_FILE_BASE - 5)      /* Disk full */
#define DPI_E_FILE_INTEGRITY (DPI_ERR_FILE_BASE - 6)     /* Integrity check failed */
#define DPI_E_FILE_TIMEOUT  (DPI_ERR_FILE_BASE - 7)      /* File transfer timeout */

/* ============================================================================
 * Configuration Errors (1600-1699)
 * ============================================================================ */
#define DPI_E_CONFIG_PARSE  (DPI_ERR_CONFIG_BASE - 0)    /* Config parse error */
#define DPI_E_CONFIG_FILE   (DPI_ERR_CONFIG_BASE - 1)    /* Config file error */
#define DPI_E_CONFIG_KEY    (DPI_ERR_CONFIG_BASE - 2)    /* Missing key */
#define DPI_E_CONFIG_VALUE  (DPI_ERR_CONFIG_BASE - 3)    /* Invalid value */
#define DPI_E_CONFIG_SECT   (DPI_ERR_CONFIG_BASE - 4)    /* Missing section */

/* ============================================================================
 * Error String Conversion
 * ============================================================================ */

/**
 * @brief Get error string from error code
 * @param err Error code
 * @return Human-readable error string
 */
const char *dpi_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif /* DPI_ERRNO_H */