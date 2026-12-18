/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: --screen-changed for check-windows-cross-syntax
 * (gate_windows_cross_syntax.c): the fast local screen of the TUs whose
 * .c files changed against a git base. The collector runs git through
 * wcs_run_capture (an argv array, never a shell string) and fails closed
 * on any git error or invalid base. The screen reuses wcs_screen_file per
 * TU, so the compiler and flags are exactly the full gate's; the full
 * check-windows-cross-syntax sweep stays the authoritative verdict.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "lintc_storage.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lintc.h"
#include "gate_windows_cross_syntax_priv.h"

/* Every changed path from both git queries, deduplicated, before the
 * member/classify pass splits it into the TU list and the header count. */
LINT_STORE(g_changed_raw, char[WCS_TUS][WCS_PATH])
#define g_changed_raw (*g_changed_raw_store())

static int changed_cmp(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

static void changed_dedup(char raw[][WCS_PATH], int *n)
{
    qsort(raw, (size_t)*n, WCS_PATH, changed_cmp);
    int u = 0;
    for (int i = 0; i < *n; i++) {
        if (u > 0 && strcmp(raw[u - 1], raw[i]) == 0) continue;
        if (u != i) memcpy(raw[u], raw[i], WCS_PATH);
        u++;
    }
    *n = u;
}

/* Appends every path row of one git output stream into raw. 0 ok; 2 on a
 * row that exceeds the path limit, on a table overflow, or a read error. */
static int changed_parse_file(const char *path, char raw[][WCS_PATH], int *n)
{
    FILE *f = fopen(path, "r");
    static char line[WCS_PATH];
    int rc = 0;
    if (!f) return 2;
    while (rc == 0 && fgets(line, sizeof line, f)) {
        size_t len = strlen(line);
        if (len == 0) continue;
        if (line[len - 1] != '\n' && !feof(f)) {
            fprintf(stderr, "%s: changed path row exceeds %d bytes\n",
                    k_wcs_gate, WCS_PATH);
            rc = 2;
            break;
        }
        if (line[len - 1] == '\n') line[--len] = '\0';
        if (len == 0) continue;
        if (*n >= WCS_TUS) {
            fprintf(stderr, "%s: changed path table exceeds %d\n", k_wcs_gate,
                    WCS_TUS);
            rc = 2;
            break;
        }
        memcpy(raw[*n], line, len + 1);
        (*n)++;
    }
    if (ferror(f)) rc = 2;
    fclose(f);
    return rc;
}

/* One changed path: .h/.def counts toward the header fanout note, a .c
 * that passes the scan-set membership check joins the screen list, and
 * everything else is ignored. 0 ok; 2 on screen-table overflow. */
static int changed_classify(const char *path, char t_list[][WCS_PATH],
                            int *n, int *nhdr)
{
    size_t len = strlen(path);
    if (len < 2) return 0;
    if (strcmp(path + len - 2, ".h") == 0) {
        (*nhdr)++;
        return 0;
    }
    if (len >= 4 && strcmp(path + len - 4, ".def") == 0) {
        (*nhdr)++;
        return 0;
    }
    if (strcmp(path + len - 2, ".c") != 0) return 0;
    if (!wcs_screen_source_valid(path)) return 0;
    if (*n >= WCS_TUS) {
        fprintf(stderr, "%s: changed TU table exceeds %d\n", k_wcs_gate,
                WCS_TUS);
        return 2;
    }
    memcpy(t_list[*n], path, len + 1);
    (*n)++;
    return 0;
}

/* Prints the failed git command and its captured stderr. */
static void changed_show_err(const char *err_path, char *const argv[])
{
    fprintf(stderr, "%s: --screen-changed: git failed:", k_wcs_gate);
    for (int i = 0; argv[i]; i++) fprintf(stderr, " %s", argv[i]);
    fprintf(stderr, "\n");
    FILE *f = fopen(err_path, "r");
    static char line[WCS_LINE];
    if (f) {
        while (fgets(line, sizeof line, f))
            fprintf(stderr, "  %s", line);
        fclose(f);
    }
}

/* One git query into out_path, stderr captured beside it. 0 ok; 2 on any
 * nonzero exit (invalid base, broken repository, missing git). */
static int changed_git(const char *out_path, char *const argv[])
{
    char err_path[WCS_PATH];
    if (ovf(snprintf(err_path, sizeof err_path, "%s/git.err", g_wcs_work),
            sizeof err_path))
        return 2;
    if (wcs_run_capture(out_path, err_path, argv) != 0) {
        changed_show_err(err_path, argv);
        return 2;
    }
    return 0;
}

/* Collects the changed set against base: tracked changes (committed,
 * staged and unstaged; deletions filtered out) through one
 * git diff --name-only --diff-filter=ACMRTUXB base query, untracked files
 * through git ls-files --others --exclude-standard, deduplicated. t_list
 * receives the .c paths that pass the scan-set membership check and
 * *nhdr the changed .h/.def count. 0 ok (possibly nothing to screen);
 * 2 fail closed on any git error, including an invalid base. */
int wcs_changed_collect(const char *base, char t_list[][WCS_PATH],
                        int *n_out, int *nhdr_out)
{
    char diff_path[WCS_PATH], untr_path[WCS_PATH];
    if (!base || !base[0] || base[0] == '-') {
        fprintf(stderr, "%s: invalid --screen-changed base '%s'\n",
                k_wcs_gate, base ? base : "");
        return 2;
    }
    if (ovf(snprintf(diff_path, sizeof diff_path, "%s/changed-diff.txt",
                     g_wcs_work), sizeof diff_path) ||
        ovf(snprintf(untr_path, sizeof untr_path,
                     "%s/changed-untracked.txt", g_wcs_work), sizeof untr_path))
        return 2;
    char *diff_argv[8] = { (char *)"git", (char *)"diff",
                           (char *)"--name-only", (char *)"--no-renames",
                           (char *)"--diff-filter=ACMRTUXB", (char *)base,
                           (char *)"--", NULL };
    char *untr_argv[5] = { (char *)"git", (char *)"ls-files",
                           (char *)"--others", (char *)"--exclude-standard",
                           NULL };
    if (changed_git(diff_path, diff_argv) != 0) return 2;
    if (changed_git(untr_path, untr_argv) != 0) return 2;
    int nraw = 0;
    if (changed_parse_file(diff_path, g_changed_raw, &nraw) != 0) return 2;
    if (changed_parse_file(untr_path, g_changed_raw, &nraw) != 0) return 2;
    changed_dedup(g_changed_raw, &nraw);
    int n = 0, nhdr = 0;
    for (int i = 0; i < nraw; i++)
        if (changed_classify(g_changed_raw[i], t_list, &n, &nhdr) != 0)
            return 2;
    *n_out = n;
    *nhdr_out = nhdr;
    return 0;
}

/* The header-fanout note: a changed .h/.def can break any dependent TU,
 * and this screen deliberately does not chase that fanout. Returns 1 when
 * the note was printed, 0 when there is no header change to report. */
int wcs_changed_header_note(FILE *out, int nhdr)
{
    if (nhdr <= 0) return 0;
    fprintf(out, "note: %d header/def file(s) changed; run full "
            "check-windows-cross-syntax to check all dependents\n", nhdr);
    return 1;
}

/* Screens every changed TU through wcs_screen_file, continuing past
 * failures so one trip reports every failing TU. Sets *nscreened and
 * *nfail when non-NULL. 0 all screened clean; 1 at least one failed;
 * 2 infrastructure error, which stops the loop fail closed. */
int wcs_screen_changed_tus(char t_list[][WCS_PATH], int n, int *nscreened,
                           int *nfail)
{
    int screened = 0, failed = 0, bad = 0;
    for (int i = 0; i < n; i++) {
        int rc = wcs_screen_file(t_list[i]);
        if (rc == 2) {
            bad = 1;
            break;
        }
        screened++;
        if (rc == 1) failed++;
    }
    if (nscreened) *nscreened = screened;
    if (nfail) *nfail = failed;
    return bad ? 2 : (failed > 0 ? 1 : 0);
}

/* The --screen-changed mode: collect, report the header fanout, then
 * screen every changed TU. The banner and the compiler availability
 * refusal are the shared begin flow's (gate_windows_cross_syntax.c). */
int wcs_screen_changed(const char *base)
{
    LINT_ARRAY(tus, char, WCS_TUS, [WCS_PATH]);
    int ntus = 0, nhdr = 0;
    int rc = wcs_changed_collect(base, tus, &ntus, &nhdr);
    if (rc != 0) return rc;
    (void)wcs_changed_header_note(stdout, nhdr);
    if (ntus == 0) {
        printf("check-windows-cross-syntax --screen-changed: 0 changed "
               "scanned TUs (nothing to screen)\n");
        return 0;
    }
    int screened = 0, failed = 0;
    rc = wcs_screen_changed_tus(tus, ntus, &screened, &failed);
    if (rc != 2)
        printf("check-windows-cross-syntax --screen-changed: %d changed "
               "scanned TU(s) screened, %d failed\n", screened, failed);
    return rc;
}
