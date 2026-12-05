/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ids_pcre.c - PCRE2 Wrapper for the IDS `pcre` Option
 *
 * Compiled without HAVE_PCRE every entry point degenerates to "unavailable"
 * so the rule loader keeps its previous behaviour (skip + count) and the
 * build never depends on an optional library.
 */

#include <stdlib.h>
#include <string.h>

#include "ids_pcre.h"

#ifdef HAVE_PCRE

#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>

/* Ovector slots: enough for the whole match plus a few groups. Patterns
 * with more groups still work, they just report fewer. */
#define IDS_PCRE_OVECTOR 16

bool ids_pcre_available(void)
{
    return true;
}

void *ids_pcre_compile(const char *pattern, size_t len, uint32_t flags,
                       size_t *erroffset)
{
    uint32_t options = 0;
    int errcode = 0;
    PCRE2_SIZE errpos = 0;
    pcre2_code *re;

    if (pattern == NULL || len == 0) {
        return NULL;
    }
    if ((flags & IDS_PCRE_CASELESS) != 0) {
        options |= PCRE2_CASELESS;
    }
    if ((flags & IDS_PCRE_DOTALL) != 0) {
        options |= PCRE2_DOTALL;
    }
    if ((flags & IDS_PCRE_MULTILINE) != 0) {
        options |= PCRE2_MULTILINE;
    }
    if ((flags & IDS_PCRE_EXTENDED) != 0) {
        options |= PCRE2_EXTENDED;
    }
    if ((flags & IDS_PCRE_UNGREEDY) != 0) {
        options |= PCRE2_UNGREEDY;
    }

    re = pcre2_compile((PCRE2_SPTR)pattern, (PCRE2_SIZE)len, options, &errcode,
                       &errpos, NULL);
    if (re == NULL) {
        if (erroffset != NULL) {
            *erroffset = (size_t)errpos;
        }
        return NULL;
    }
    /* Matching is done with pcre2_match() on buffers that may contain NULs:
     * no PCRE2_NO_UTF_CHECK needed because we never promise valid UTF-8. */
    return re;
}

void ids_pcre_free(void *handle)
{
    if (handle != NULL) {
        pcre2_code_free((pcre2_code *)handle);
    }
}

void *ids_pcre_scratch_new(void)
{
    pcre2_match_data *md = pcre2_match_data_create(IDS_PCRE_OVECTOR, NULL);

    return md;
}

void ids_pcre_scratch_free(void *scratch)
{
    if (scratch != NULL) {
        pcre2_match_data_free((pcre2_match_data *)scratch);
    }
}

bool ids_pcre_match(const void *handle, const uint8_t *buf, size_t len,
                    void *scratch)
{
    pcre2_match_data *md = scratch;
    pcre2_match_data *tmp = NULL;
    int rc;

    if (handle == NULL || buf == NULL) {
        return false;
    }
    if (md == NULL) {
        tmp = pcre2_match_data_create(IDS_PCRE_OVECTOR, NULL);
        if (tmp == NULL) {
            return false;
        }
        md = tmp;
    }

    rc = pcre2_match((const pcre2_code *)handle, (PCRE2_SPTR)buf,
                     (PCRE2_SIZE)len, 0, 0, md, NULL);
    pcre2_match_data_free(tmp);

    /* >= 0 is a match (0 = output vector too small, still a match);
     * PCRE2_ERROR_NOMATCH and real errors are "no match". */
    return rc >= 0;
}

#else /* !HAVE_PCRE */

bool ids_pcre_available(void)
{
    return false;
}

void *ids_pcre_compile(const char *pattern, size_t len, uint32_t flags,
                       size_t *erroffset)
{
    (void)pattern;
    (void)len;
    (void)flags;
    (void)erroffset;
    return NULL;
}

void ids_pcre_free(void *handle)
{
    (void)handle;
}

void *ids_pcre_scratch_new(void)
{
    return NULL;
}

void ids_pcre_scratch_free(void *scratch)
{
    (void)scratch;
}

bool ids_pcre_match(const void *handle, const uint8_t *buf, size_t len,
                    void *scratch)
{
    (void)handle;
    (void)buf;
    (void)len;
    (void)scratch;
    return false;
}

#endif /* HAVE_PCRE */
