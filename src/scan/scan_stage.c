/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * scan_stage.c - Detection Stage Registry
 *
 * Sequential chain of stage entry points (L0 today, L1-L4 reserved).
 * Single-threaded: registration happens at startup, run_all is called
 * from the scan loop.
 */

#include <stdio.h>
#include <string.h>

#include "scan.h"
#include "dpi_errno.h"

/* ============================================================================
 * Internal State
 * ============================================================================ */

struct scan_stage_entry {
    char name[SCAN_STAGE_NAME_LEN];
    scan_stage_fn fn;
};

static struct scan_stage_entry g_stages[SCAN_STAGE_MAX];
static int g_stage_count;

/* ============================================================================
 * Interface Implementation
 * ============================================================================ */

int scan_stage_register(const char *name, scan_stage_fn fn)
{
    struct scan_stage_entry *slot;

    if (name == NULL || name[0] == '\0' || fn == NULL) {
        return -DPI_EINVAL;
    }
    if (g_stage_count >= SCAN_STAGE_MAX) {
        return -DPI_ENOMEM;
    }

    slot = &g_stages[g_stage_count];
    snprintf(slot->name, sizeof(slot->name), "%s", name);
    slot->fn = fn;
    g_stage_count++;

    return g_stage_count;
}

int scan_stage_run_all(const struct scan_file_ctx *ctx,
                       struct scan_file_result *result)
{
    int i;

    if (ctx == NULL || result == NULL) {
        return -DPI_EINVAL;
    }

    for (i = 0; i < g_stage_count; i++) {
        int ret = g_stages[i].fn(ctx, result);

        if (ret != DPI_SUCCESS) {
            return ret;
        }
    }

    return DPI_SUCCESS;
}

int scan_stage_count(void)
{
    return g_stage_count;
}

void scan_stage_reset(void)
{
    memset(g_stages, 0, sizeof(g_stages));
    g_stage_count = 0;
}
