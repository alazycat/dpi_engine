/* SPDX-License-Identifier: LGPL-3.0
 * Copyright (C) 2026 DPI Engine Authors
 *
 * ids_rulecheck.c - Ruleset coverage report (no DPDK, no EAL)
 *
 * Answers the question that decides the order of IDS work: "how much of
 * this ruleset can the engine actually enforce?". It loads one or more
 * rule files exactly the way the runtime does and prints
 *
 *   - rules loaded / skipped, and options accepted but not enforced,
 *   - the options that caused the skips, by descending count,
 *   - with -v, the first few skipped rule lines (so the report can be
 *     acted on without guessing which rule hit which option).
 *
 * The numbers come from the same ids_load_stats the runtime logs, so the
 * report cannot drift from what the engine will really do.
 *
 * Usage: ids_rulecheck [-v] [-n max-examples] <rules-file> [more...]
 * Exit:  0 when at least one file could be read (it is a report),
 *        1 when no rule file could be read at all.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rules/ids_rule.h"
#include "rules/ids_vars.h"
#include "dpi_errno.h"

#define MAX_FILES    16
#define MAX_EXAMPLES 10

struct totals {
    struct ids_load_stats sum;
    uint32_t files;
    uint32_t files_unreadable;
};

static bool verbose;
static bool do_load;
static unsigned max_examples = MAX_EXAMPLES;
static struct ids_vars *g_vars;         /**< --vars / --yaml */

/** Merge one file's skip reasons into the running total */
static void merge_reasons(struct ids_load_stats *sum,
                          const struct ids_load_stats *one)
{
    uint32_t i;
    uint32_t j;

    for (i = 0; i < one->rejected_count; i++) {
        bool merged = false;

        for (j = 0; j < sum->rejected_count; j++) {
            if (strcmp(sum->rejected[j].name, one->rejected[i].name) == 0) {
                sum->rejected[j].count += one->rejected[i].count;
                merged = true;
                break;
            }
        }
        if (!merged && sum->rejected_count < IDS_REJECT_MAX) {
            sum->rejected[sum->rejected_count] = one->rejected[i];
            sum->rejected_count++;
        }
    }
}

/** Print one file's report and add it to @p t */
static void report_file(const char *path, struct totals *t)
{
    struct ids_load_stats st;
    uint32_t total;
    uint32_t i;

    memset(&st, 0, sizeof(st));
    /* Parse-only: a production ruleset is far bigger than one engine
     * instance holds, and the report is about the file, not the instance. */
    if (ids_ruleset_check_vars(path, g_vars, &st) != DPI_SUCCESS) {
        printf("  %s: unreadable or empty\n", path);
        t->files_unreadable++;
        return;
    }

    if (st.rules_loaded == 0 && st.rules_skipped == 0 && st.comments == 0) {
        printf("  %s: unreadable or empty\n", path);
        t->files_unreadable++;
        return;
    }

    ids_load_stats_sort(&st);
    total = st.rules_loaded + st.rules_skipped;
    printf("  %s\n", path);
    printf("    loaded %u / %u rules (%.1f%%)", st.rules_loaded, total,
           total ? 100.0 * (double)st.rules_loaded / (double)total : 0.0);
    if (st.rules_skipped > 0) {
        printf(", %u skipped, %u option(s) accepted-but-not-enforced",
               st.rules_skipped, st.options_ignored);
    }
    printf("\n");
    if (st.capped) {
        printf("      NOTE: engine per-instance cap is %u rules; a matching\n"
               "            instance would hold only the first %u\n",
               IDS_MAX_RULES, IDS_MAX_RULES);
    }
    for (i = 0; i < st.rejected_count; i++) {
        printf("      skipped by %-16s %6u\n", st.rejected[i].name,
               st.rejected[i].count);
    }

    t->sum.rules_loaded += st.rules_loaded;
    t->sum.rules_skipped += st.rules_skipped;
    t->sum.options_ignored += st.options_ignored;
    t->sum.comments += st.comments;
    merge_reasons(&t->sum, &st);
    t->files++;
}

/** -v: print the first N rule lines that fail to load */
static void print_examples(const char *path, const struct ids_vars *vars)
{
    FILE *fp = fopen(path, "r");
    char line[IDS_RULE_LINE_MAX];
    unsigned shown = 0;

    if (fp == NULL) {
        return;
    }
    while (shown < max_examples && fgets(line, sizeof(line), fp) != NULL) {
        struct ids_load_stats one;
        struct ids_ruleset *fake;
        size_t len;

        memset(&one, 0, sizeof(one));
        fake = ids_ruleset_create();
        if (fake == NULL) {
            break;
        }
        /* Same variables as the real load, or every rule looks broken */
        ids_ruleset_set_vars(fake, vars);
        ids_ruleset_set_vars(fake, vars);
        (void)ids_ruleset_add(fake, line, &one);
        ids_ruleset_free(fake);
        if (one.rules_skipped == 0 || one.rejected_count == 0) {
            continue;
        }
        len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        printf("      [%-16s] %.160s%s\n", one.rejected[0].name, line,
               len > 160 ? "..." : "");
        shown++;
    }
    fclose(fp);
}

int main(int argc, char **argv)
{
    struct totals t;
    const char *files[MAX_FILES];
    int file_count = 0;
    int i;

    memset(&t, 0, sizeof(t));

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-v") == 0) {
            verbose = true;
            continue;
        }
        if (strcmp(argv[i], "--load") == 0) {
            /* Same loader the engine uses: proves what would really be
             * installed, not just what parses */
            do_load = true;
            continue;
        }
        if (strcmp(argv[i], "--vars") == 0 && i + 1 < argc) {
            uint32_t ignored = 0;

            if (!g_vars) {
                g_vars = ids_vars_create();
            }
            if (!g_vars ||
                ids_vars_load_snort(g_vars, argv[++i], &ignored) !=
                    DPI_SUCCESS) {
                fprintf(stderr, "cannot load snort-style vars from %s\n",
                        argv[i]);
                return 1;
            }
            printf("vars: %u definition(s) from %s (%u line(s) ignored)\n",
                   g_vars->count, argv[i], ignored);
            continue;
        }
        if (strcmp(argv[i], "--yaml") == 0 && i + 1 < argc) {
            uint32_t ignored = 0;

            if (!g_vars) {
                g_vars = ids_vars_create();
            }
            if (!g_vars ||
                ids_vars_load_yaml(g_vars, argv[++i], &ignored) !=
                    DPI_SUCCESS) {
                fprintf(stderr, "cannot load address-groups/port-groups "
                                "from %s\n", argv[i]);
                return 1;
            }
            printf("vars: %u definition(s) from %s (%u line(s) ignored)\n",
                   g_vars->count, argv[i], ignored);
            continue;
        }
        if (strcmp(argv[i], "-n") == 0 && i + 1 < argc) {
            max_examples = (unsigned)strtoul(argv[++i], NULL, 10);
            continue;
        }
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("usage: %s [-v] [-n max-examples] [--vars FILE] "
                   "[--yaml FILE] <rules-file>...\n", argv[0]);
            printf("  report how much of a Snort/Suricata ruleset the engine "
                   "can enforce\n");
            printf("  --vars FILE  snort-style var/ipvar/portvar definitions\n");
            printf("  --yaml FILE  suricata.yaml (address-groups, "
                   "port-groups)\n");
            return 0;
        }
        if (argv[i][0] == '-') {
            fprintf(stderr, "unknown option: %s\n", argv[i]);
            return 1;
        }
        if (file_count >= MAX_FILES) {
            fprintf(stderr, "too many rule files (max %d)\n", MAX_FILES);
            return 1;
        }
        files[file_count++] = argv[i];
    }
    if (file_count == 0) {
        fprintf(stderr, "usage: %s [-v] [-n max-examples] <rules-file>...\n",
                argv[0]);
        return 1;
    }

    printf("IDS ruleset coverage\n");
    for (i = 0; i < file_count; i++) {
        report_file(files[i], &t);
        if (verbose) {
            print_examples(files[i], g_vars);
        }
    }

    if (do_load && file_count > 0) {
        struct ids_load_stats ls;
        struct ids_ruleset *rs;
        int rc = 0;

        memset(&ls, 0, sizeof(ls));
        rs = ids_ruleset_load_vars(files[0], g_vars, &ls);
        printf("engine load\n  %s\n    loaded %u, skipped %u%s\n", files[0],
               ls.rules_loaded, ls.rules_skipped,
               ls.capped ? ", CAPPED (rule limit hit)" : "");
        if (rs != NULL) {
            /* What the loader stored must be what it reported */
            if (ids_ruleset_count(rs) != ls.rules_loaded) {
                printf("    MISMATCH: reported %u, stored %u\n",
                       ls.rules_loaded, ids_ruleset_count(rs));
                rc = 1;
            }
            ids_ruleset_free(rs);
        } else if (ls.rules_loaded > 0) {
            printf("    MISMATCH: reported %u but nothing loaded\n",
                   ls.rules_loaded);
            rc = 1;
        }
        if (rc != 0) {
            return rc;
        }
    }

    if (t.files == 0) {
        fprintf(stderr, "no rule file could be read\n");
        return 1;
    }

    if (t.files > 1) {
        uint32_t total = t.sum.rules_loaded + t.sum.rules_skipped;
        uint32_t j;

        ids_load_stats_sort(&t.sum);
        printf("\nTotal (%u file(s))\n", t.files);
        printf("  loaded %u / %u rules (%.1f%%), %u skipped, "
               "%u option(s) accepted-but-not-enforced\n",
               t.sum.rules_loaded, total,
               total ? 100.0 * (double)t.sum.rules_loaded / (double)total : 0.0,
               t.sum.rules_skipped, t.sum.options_ignored);
        for (j = 0; j < t.sum.rejected_count; j++) {
            printf("    skipped by %-16s %6u\n", t.sum.rejected[j].name,
                   t.sum.rejected[j].count);
        }
    }
    if (t.files_unreadable > 0) {
        printf("\n%u file(s) unreadable\n", t.files_unreadable);
    }
    ids_vars_free(g_vars);
    return 0;
}
