/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: gate family — per-function cyclomatic complexity for the C23
 * lint runtime (check-cyclomatic-complexity). Counts decision points
 * (if/for/while/case keywords, && and || operators, ternary ?) inside each
 * C function definition after stripping comments and string/char literals,
 * and enforces cap 15 against the shrink-only exact-pin baseline at
 * tools/lint/cyclomatic_complexity_baseline.txt.
 *
 * Gate: check-cyclomatic-complexity
 * Metric: M = 1 + decision points per function definition. else, default
 * and goto do not add. A definition opens when { appears at file scope and
 * a completed declarator head precedes it. Grouped pointer declarators keep
 * the function name through return-function or array suffixes; callback
 * parameters cannot replace that name. Prototypes and initializers do not
 * open bodies. Preprocessor lines are lexed for comments
 * and literals but contribute neither decision points nor braces.
 * Operators: && and || each add one decision point, and only when the two
 * operator characters are ADJACENT in the source. The pairing is never
 * carried across any other character, so `f(&x); if (a & b)` and
 * `g(&p, &q)` add nothing; a lone & or | (address-of, bitwise), &= and |=,
 * and &&= / ||= add nothing either. Literals and comments are skipped
 * before operator scanning, so && inside a string or a comment is invisible.
 * Preprocessor conditionals: EVERY branch of a #if / #ifdef / #ifndef
 * region is read and every decision point in it is counted, so no branch of
 * real code is ever invisible to the cap. Only the STRUCTURE — brace and
 * paren/bracket depth, and the declarator head being assembled — is taken from the
 * FIRST branch: each later branch restarts from the depth the region opened
 * at, and the #endif resumes at the depth the first branch reached. Without
 * that, branches that open or close different numbers of braces would
 * desynchronise the depth and glue the whole rest of the file onto one
 * function. Conditions are never evaluated. A region whose branches do not
 * all end at the same brace, paren and bracket depth has no single structure to
 * resume from; rather than silently mis-attribute the code after the
 * #endif, the gate fails on that file and names the #if line. Nesting is a
 * stack, so an inner region resolves before its outer one.
 * Baseline semantics (only-gets-simpler ratchet): an over-cap function not
 * pinned fails; a pin whose function grew fails; a pin for a function that
 * no longer exists fails as stale; a pin whose function is now within the
 * cap fails as retired (delete the line, so it cannot regrow). A function
 * that shrank but is still over the cap passes with a note, and
 * --tighten-baseline lowers its pin in place. Exact pins pass.
 * Modes (ZCL_LINT_MODE, default RATCHET): WARN reports and exits 0;
 * RATCHET enforces the baseline; FAIL fails every over-cap function and
 * ignores the baseline.
 *
 * Function-like macros: a `#define NAME(...)` in a scanned file is measured as a
 * function named NAME over its whole spliced body, with the same decision
 * points and the same cap, so control flow moved into a macro cannot dodge
 * the gate. The closing while of a `do { ... } while (0)` wrapper is no
 * decision point. Object-like macros are not measured. Macro expansions and
 * control flow split across included files are not reconstructed.
 *
 * The selftest lives in gate_function_complexity_selftest.c.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "codeindex/cyclomatic.h"
#include "lintc.h"
#include "lintc_path.h"
#include "gate_function_complexity_priv.h"
#include "lint_narrow_hook.h"

enum { CYC_MAX = CI_CYC_MAX, CYC_TOP = 20 };
/* --report histogram: M = CYC_HIST_LO .. CYC_HIST_LO + CYC_HIST_N - 1. */
enum { CYC_HIST_LO = 11, CYC_HIST_N = 5 };

static const char k_cyc_base_rel[] =
    "tools/lint/cyclomatic_complexity_baseline.txt";
static const char k_cyc_ls[] = "git ls-files -z -- '*.c' '*.h' '*.inc' '*.def'";
/* TMPDIR fallback for the selftest: the one pinned bare-tmp site here. */
const char cyc_tmp_default[] = "/tmp";

/* ── shared scanner wrappers (cognition/modules/codeindex/src/cyclomatic.c) ── */

int cyc_scan_text(const char *text, const char *path,
                  int (*on_func)(const char *, const char *, int, int,
                                 void *),
                  void *ctx)
{
    char err[1024];
    err[0] = '\0';
    int rc = ci_cyclomatic_scan_text(text, path, on_func, ctx, err, sizeof err);
    if (rc != 0 && err[0] != '\0')
        return die("z23-lint: %s\n", err);
    return rc;
}

/* ── scope ───────────────────────────────────────────────────────────────
 * tracked .c, .h, .inc and .def from the repo root, minus third-party vendor/,
 * build/, test-tmp/, and paths with a .z23-prefixed component. The in-tree
 * vendor/tor_stub.c is included. With
 * ZCL_CYCLOMATIC_ROOT set (the selftest fixture rail), walk that root
 * instead and report paths relative to it. */

struct cyc_walk {
    const char *root;    /* NULL: paths are already repo-relative */
    size_t root_len;
    int (*on_func)(const char *, const char *, int, int, void *);
    void *ctx;
    int files;
};

static int cyc_excluded(const char *p)
{
    if (strcmp(p, "vendor/tor_stub.c") == 0)
        return 0;
    return strncmp(p, "vendor/", 7) == 0 || strncmp(p, "build/", 6) == 0
        || strncmp(p, "test-tmp/", 9) == 0
        || strncmp(p, ".z23", 4) == 0 || strstr(p, "/.z23") != NULL;
}

static int cyc_scan_open(const char *open_path, const char *rel,
                         struct cyc_walk *w)
{
    FILE *f = fopen(open_path, "r");
    if (!f)
        return die("z23-lint: cannot open %s\n", open_path);
    char err[1024];
    err[0] = '\0';
    struct ci_cyclomatic_scanner *sc =
        ci_cyclomatic_scanner_new(rel, w->on_func, w->ctx, err, sizeof err);
    if (!sc) {
        (void)fclose(f);
        return die("z23-lint: %s\n", err[0] ? err : open_path);
    }
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    int lineno = 1, rc = 0;
    while ((n = getline(&line, &cap, f)) >= 0) {
        rc = ci_cyclomatic_scanner_feed_line(sc, line, (size_t)n, lineno++);
        if (rc)
            break;
    }
    if (rc == 0)
        rc = fin(f, line, open_path, 0);
    else
        (void)fin(f, line, open_path, 0);
    if (rc == 0)
        rc = ci_cyclomatic_scanner_finish(sc);
    ci_cyclomatic_scanner_free(sc);
    if (rc != 0 && err[0] != '\0')
        return die("z23-lint: %s\n", err);
    return rc;
}

static int cyc_on_path(const char *path, void *ctx)
{
    struct cyc_walk *w = ctx;
    if (cyc_excluded(path))
        return 0;
    w->files++;
    return cyc_scan_open(path, path, w);
}

static int cyc_on_walk_file(const char *path, void *ctx)
{
    struct cyc_walk *w = ctx;
    const char *rel = path;
    if (strncmp(path, w->root, w->root_len) == 0 && path[w->root_len] == '/')
        rel = path + w->root_len + 1;
    if (cyc_excluded(rel))
        return 0;
    w->files++;
    return cyc_scan_open(path, rel, w);
}

/* ── the baseline ────────────────────────────────────────────────────────
 * Exact-pin compare is the shared shrink-only ratchet helper in lib.c
 * (lint_base_*; contract in lintc.h). Keys are `path:function`, with the
 * lexer's `function#N` suffix for repeat definitions. */

static struct lint_base g_cyc_pins;

static int cyc_key(char *key, size_t cap, const char *path, const char *name)
{
    return ovf(snprintf(key, cap, "%s:%s", path, name), cap);
}

const char k_cyc_base_hdr[] =
    "# check-cyclomatic-complexity baseline — every function over the"
    " cyclomatic cap of 15,\n"
    "# pinned at its current M as path:function:M (a repeated definition in"
    " one file keys as\n"
    "# function#2, function#3, ... in scan order). GENERATED — never"
    " hand-edit; regenerate with:\n"
    "#   build/bin/z23-lint check-cyclomatic-complexity --write-baseline\n"
    "# Only-gets-simpler ratchet: a pin may only fall. A grown function, a"
    " pin whose function\n"
    "# no longer exists, or a pin whose function is now within the cap"
    " fails the gate.\n"
    "# A shrunk function still over the cap passes; --tighten-baseline"
    " lowers its pin.\n";

static const char k_cyc_tighten_cmd[] =
    "`z23-lint check-cyclomatic-complexity --tighten-baseline`";

/* --tighten-baseline: after the scan, lower each pin whose function shrank
 * but is still over the cap, delete each retired or stale pin, and rewrite
 * the baseline in place with its generated header. Counts go to out. A
 * second run finds nothing to change, so the file is byte-identical. */
static int cyc_tighten(const char *base_path, FILE *out)
{
    int lowered, deleted, kept;
    if (lint_base_tighten(&g_cyc_pins, CYC_MAX, &lowered, &deleted, &kept))
        return 2;
    if (lint_base_write(&g_cyc_pins, base_path, k_cyc_base_hdr))
        return 2;
    return fprintf(out, "check_cyclomatic_complexity: tightened %s — "
                   "lowered=%d deleted=%d kept=%d\n",
                   base_path, lowered, deleted, kept) < 0
               ? die("z23-lint: write failed\n", "")
               : 0;
}

/* ── the run ───────────────────────────────────────────────────────────── */

struct cyc_acc {
    FILE *out;
    const char *mode;
    int funcs, viol;
    int gt10, gt15, gt20;
    int hist[CYC_HIST_N];      /* counts at M = CYC_HIST_LO + index */
    int out_hist[CYC_HIST_N];  /* the same, outside sealed/custody paths */
    struct cyc_top_ent {
        char path[RS_PATH];
        char name[CYC_NAME];
        int m;
    } top[CYC_TOP];
};

static int cyc_note(struct cyc_acc *a, const char *fmt, const char *path,
                    const char *name, int line, int m, int extra)
{
    a->viol++;
    return fprintf(a->out, fmt, path, line, name, m, extra) < 0
               ? die("z23-lint: write failed\n", "")
               : 0;
}

static void cyc_top_feed(struct cyc_acc *a, const char *path,
                         const char *name, int m)
{
    int i = CYC_TOP - 1;
    if (a->top[i].m >= m && a->top[i].path[0] != '\0')
        return;
    while (i > 0 && (a->top[i - 1].path[0] == '\0' || a->top[i - 1].m < m)) {
        a->top[i] = a->top[i - 1];
        i--;
    }
    snprintf(a->top[i].path, sizeof a->top[i].path, "%s", path);
    snprintf(a->top[i].name, sizeof a->top[i].name, "%s", name);
    a->top[i].m = m;
}

/* The sealed and custody rooms: core/, contexts/wallet/, engine/reducer/. */
static int cyc_sealed_path(const char *p)
{
    return strncmp(p, "core/", 5) == 0
        || strncmp(p, "contexts/wallet/", 16) == 0
        || strncmp(p, "engine/reducer/", 15) == 0;
}

static void cyc_hist_feed(struct cyc_acc *a, const char *path, int m)
{
    if (m < CYC_HIST_LO || m >= CYC_HIST_LO + CYC_HIST_N)
        return;
    a->hist[m - CYC_HIST_LO]++;
    if (!cyc_sealed_path(path))
        a->out_hist[m - CYC_HIST_LO]++;
}

static int cyc_on_func(const char *path, const char *name, int line, int m,
                       void *ctx)
{
    struct cyc_acc *a = ctx;
    a->funcs++;
    if (m > 10)
        a->gt10++;
    if (m > CYC_MAX)
        a->gt15++;
    if (m > 20)
        a->gt20++;
    cyc_top_feed(a, path, name, m);
    cyc_hist_feed(a, path, m);
    char key[LB_KEY];
    if (cyc_key(key, sizeof key, path, name))
        return 2;
    int pinned = lint_base_observe(&g_cyc_pins, key, m) >= 0;
    if (m <= CYC_MAX)
        return 0;
    if (strcmp(a->mode, "FAIL") == 0)
        return cyc_note(a, "%s:%d: %s M=%d exceeds cap %d (FAIL mode: "
                           "baseline ignored)\n",
                        path, name, line, m, CYC_MAX);
    if (!pinned)
        return cyc_note(a, "%s:%d: %s M=%d exceeds cap %d and is not pinned "
                           "in the baseline\n",
                        path, name, line, m, CYC_MAX);
    return 0;
}

/* Dump the captured violation lines from hits to err under a one-line
 * summary plus the re-pin hint. Returns 0 in WARN mode, 1 otherwise, or a
 * die() rc on a write/read failure. */
static int cyc_dump_viol(const struct cyc_acc *a, FILE *hits,
                         const char *mode, FILE *err)
{
    if (fprintf(err, "[check-cyclomatic-complexity] %s — %d complexity "
                "violation(s) at cap %d (mode: %s)\n",
                strcmp(mode, "WARN") == 0 ? "WARN" : "FAIL",
                a->viol, CYC_MAX, mode) < 0)
        return die("z23-lint: write failed\n", "");
    if (fseek(hits, 0, SEEK_SET) != 0)
        return die("z23-lint: fseek failed\n", "");
    char buf[4096];
    size_t n;
    int wrc = 0;
    while ((n = fread(buf, 1, sizeof buf, hits)) > 0)
        if (fwrite(buf, 1, n, err) != n) {
            wrc = die("z23-lint: write failed\n", "");
            break;
        }
    if (wrc == 0 && ferror(hits))
        wrc = die("z23-lint: read failed\n", "");
    if (wrc == 0
        && fputs("  Fix: split the function under the cap. To re-pin at "
                 "the CURRENT M, regenerate the baseline:\n"
                 "  build/bin/z23-lint check-cyclomatic-complexity "
                 "--write-baseline\n"
                 "  (tools/lint/cyclomatic_complexity_baseline.txt — "
                 "shrink-only ratchet: a pin may never rise, and a\n"
                 "  function that got simpler must be re-pinned lower.)\n",
                 err) < 0)
        wrc = die("z23-lint: write failed\n", "");
    if (wrc)
        return wrc;
    return strcmp(mode, "WARN") == 0 ? 0 : 1;
}

/* One histogram row: the lead text, then "M=11: n  M=12: n ..." over the
 * CYC_HIST_N counts, and a newline. Returns nonzero on a write failure. */
static int cyc_hist_line(FILE *out, const char *lead, const int *h)
{
    if (fputs(lead, out) == EOF)
        return 1;
    for (int i = 0; i < CYC_HIST_N; i++)
        if (fprintf(out, "%sM=%d: %d", i ? "  " : "", CYC_HIST_LO + i,
                    h[i]) < 0)
            return 1;
    return fputc('\n', out) == EOF;
}

/* --report: distribution summary, the M=11..15 histogram (all paths, then
 * outside the sealed/custody rooms), and the top-M table. */
static int cyc_report(const struct cyc_acc *a, int files, FILE *out)
{
    int rc2 = fprintf(out, "check_cyclomatic_complexity report: %d "
                      "functions in %d files\n  M>10: %d  M>15: %d  "
                      "M>20: %d\n",
                      a->funcs, files, a->gt10, a->gt15, a->gt20) < 0;
    rc2 = rc2 || cyc_hist_line(out, "  ", a->hist);
    rc2 = rc2 || cyc_hist_line(out, "  outside sealed/custody: ",
                               a->out_hist);
    rc2 = rc2 || fprintf(out, "  top %d by M:\n", CYC_TOP) < 0;
    for (int i = 0; !rc2 && i < CYC_TOP && a->top[i].path[0]; i++)
        rc2 = fprintf(out, "    M=%d %s:%s\n", a->top[i].m, a->top[i].path,
                      a->top[i].name) < 0;
    return rc2 ? die("z23-lint: write failed\n", "") : 0;
}

/* The ratchet verdict over a completed scan: with tighten, rewrite the
 * baseline first (lower the shrunk pins, delete the retired ones), then
 * compare every pin. Returns the violation count, or -1 on failure. */
static int cyc_ratchet(const char *base_path, int tighten, FILE *hits,
                       FILE *out)
{
    if (tighten && cyc_tighten(base_path, out))
        return -1;
    return lint_base_finish(&g_cyc_pins, hits, out, CYC_MAX,
                            k_cyc_tighten_cmd);
}

/* cyc_path_form/cyc_repo bodies live in the shared narrowing hooks
 * (lint_narrow_hook.h): the repo-root-tolerant path form and the resolver
 * that refuses only absolute changed paths when the root is missing. */

static int cyc_source(const char *path)
{
    size_t n = strlen(path);
    if (n >= 4 && (strcmp(path + n - 4, ".def") == 0 ||
                   strcmp(path + n - 4, ".inc") == 0))
        return 1;
    return n >= 2 && path[n - 2] == '.' &&
           (path[n - 1] == 'c' || path[n - 1] == 'h');
}

static int cyc_changed_has(const struct lint_changed *ch, const char *repo,
                           const char *path)
{
    for (int i = 0; i < ch->n; i++)
        if (strcmp(lint_narrow_repo_form_opt(ch->path[i], repo), path) == 0)
            return 1;
    return 0;
}

struct cyc_selected {
    const struct lint_changed *ch;
    const char *repo;
    struct cyc_walk *walk;
    char last[RS_PATH];
};

static int cyc_selected_index(const char *path, int stage, void *vctx)
{
    struct cyc_selected *sel = vctx;
    (void)stage;
    if (!cyc_source(path) || !cyc_changed_has(sel->ch, sel->repo, path) ||
        strcmp(sel->last, path) == 0)
        return 0;
    int rc = cyc_on_path(path, sel->walk);
    if (rc == 0 &&
        ovf(snprintf(sel->last, sizeof sel->last, "%s", path), sizeof sel->last))
        return 2;
    return rc;
}

static int cyc_selected_file(const char *root, const char *path,
                             struct cyc_walk *w)
{
    char full[4096];
    enum lint_path_kind kind;
    if (path[0] == '/' || cyc_excluded(path))
        return 0;
    if (ovf(snprintf(full, sizeof full, "%s/%s", root, path), sizeof full))
        return die("z23-lint: path too long: %s\n", path);
    if (lint_path_classify(full, &kind) != 0)
        return errno == ENOENT ? 0 : die("z23-lint: cannot stat %s\n", full);
    if (kind != LINT_PATH_REGULAR)
        return 0;
    w->files++;
    return cyc_scan_open(full, path, w);
}

static int cyc_scan_selected(const char *root, const struct lint_changed *ch,
                             const char *repo, struct cyc_walk *w)
{
    if (!root) {
        struct cyc_selected sel = { ch, repo, w, {0} };
        char bad[8] = {0};
        if (lint_git_index_foreach(cyc_selected_index, &sel, bad) != 0)
            return die("z23-lint: cannot read Git index for complexity scan\n", "");
        return 0;
    }
    int rc = 0;
    for (int i = 0; rc == 0 && i < ch->n; i++) {
        const char *path = lint_narrow_repo_form_opt(ch->path[i], repo);
        if (cyc_source(path))
            rc = cyc_selected_file(root, path, w);
    }
    return rc;
}

/* The pin rows carry their key first (struct lb_row), so the shared filter
 * compacts whole rows in place. The repo root routes through file scope
 * because the shared match callback only sees one path at a time. */
static const char *g_cyc_narrow_repo;

static int cyc_key_match(const char *key, const char *path)
{
    path = lint_narrow_repo_form_opt(path, g_cyc_narrow_repo);
    size_t n = strlen(path);
    return strncmp(key, path, n) == 0 && key[n] == ':';
}

static void cyc_base_narrow(const struct lint_changed *ch, const char *repo)
{
    g_cyc_narrow_repo = repo;
    g_cyc_pins.n = lint_narrow_filter_keys((const char *const *)ch->path, ch->n,
                                           (const char **)g_cyc_pins.row,
                                           g_cyc_pins.n,
                                           (int)sizeof g_cyc_pins.row[0],
                                           cyc_key_match);
    g_cyc_narrow_repo = NULL;
}

/* The narrowing-hook descriptor: the repo-root-tolerant form and the
 * resolver that refuses only absolute changed paths when the root is
 * missing; everything else is the shared lint_narrow_ok body. */
static const struct lint_narrow_gate k_cyc_narrow_gate = {
    "check-cyclomatic-complexity", NULL, lint_narrow_repo_form_opt, NULL,
    lint_narrow_repo_opt, NULL, 0
};

int cyc_narrow_ok(const struct lint_changed *ch, const char *baseline)
{
    return lint_narrow_ok(ch, baseline, &k_cyc_narrow_gate);
}

struct cyc_eval {
    const char *root, *base_path, *mode, *repo;
    const struct lint_changed *changed;
    struct cyc_acc acc;
    struct cyc_walk walk;
};

static int cyc_measure(struct cyc_eval *e, int report, int tighten, FILE *hits,
                       FILE *out)
{
    int rc;
    if (e->changed)
        rc = cyc_scan_selected(e->root, e->changed, e->repo, &e->walk);
    else if (e->root)
        rc = walk_src(e->root, 3, cyc_on_walk_file, &e->walk);
    else
        rc = each_zpath(k_cyc_ls, cyc_on_path, &e->walk);
    if (e->changed && rc == 0 && lint_examined_print(e->walk.files, 0) < 0)
        rc = 2;
    if (rc == 0 && strcmp(e->mode, "FAIL") != 0 && !report) {
        int cv = cyc_ratchet(e->base_path, tighten, hits, out);
        if (cv < 0)
            rc = 2;
        else
            e->acc.viol += cv;
    }
    return rc;
}

static int cyc_finish(struct cyc_eval *e, int report, FILE *hits, FILE *out,
                      FILE *err)
{
    if (report) {
        int rc = cyc_report(&e->acc, e->walk.files, out);
        fclose(hits);
        return rc;
    }
    if (e->acc.viol) {
        int rc = cyc_dump_viol(&e->acc, hits, e->mode, err);
        fclose(hits);
        return rc;
    }
    if (fprintf(out, "check_cyclomatic_complexity: OK — %d functions "
                "scanned in %d files, %d baseline pin(s) exact at cap "
                "%d (mode: %s)\n",
                e->acc.funcs, e->walk.files, g_cyc_pins.n, CYC_MAX, e->mode) < 0) {
        fclose(hits);
        return die("z23-lint: write failed\n", "");
    }
    fclose(hits);
    return 0;
}

int cyc_check_with_changed(const char *root, const char *base_path,
                           const char *mode, int report, int tighten, FILE *out,
                           FILE *err, const struct lint_changed *changed)
{
    if (changed && (report || tighten))
        return 2;
    char repo_buf[4096];
    const char *repo = NULL;
    if (changed && lint_narrow_repo_opt(changed, repo_buf, &repo) != 0)
        return 2;
    if (!report && lint_base_load(&g_cyc_pins, base_path, err))
        return 2;
    if (changed && !report)
        cyc_base_narrow(changed, repo);
    FILE *hits = lintc_tmpfile();
    if (!hits)
        return die("z23-lint: tmpfile failed\n", "");
    struct cyc_eval e = {
        .root = root, .base_path = base_path, .mode = mode, .repo = repo,
        .changed = changed, .acc = { .out = hits, .mode = mode }
    };
    e.walk = (struct cyc_walk) {
        root, root ? strlen(root) : 0, cyc_on_func, &e.acc, 0
    };
    int rc = cyc_measure(&e, report, tighten, hits, out);
    if (rc) {
        fclose(hits);
        return rc;
    }
    return cyc_finish(&e, report, hits, out, err);
}

int cyc_check(const char *root, const char *base_path, const char *mode,
              int report, int tighten, FILE *out, FILE *err)
{
    return cyc_check_with_changed(root, base_path, mode, report, tighten, out,
                                  err, NULL);
}

static int cyc_mode_valid(const char *m)
{
    return strcmp(m, "WARN") == 0 || strcmp(m, "RATCHET") == 0
        || strcmp(m, "FAIL") == 0;
}

/* --write-baseline: regenerate the baseline from the current scan. Exact
 * path:function:M pins for every over-cap function, sorted; deterministic
 * for a fixed tree. This is the ratchet-upkeep command named in the gate's
 * failure hint — it writes whatever the tree measures TODAY, so raising a
 * pin is possible; review the diff like any baseline change. */
static int cyc_collect_pin(const char *path, const char *name, int line,
                           int m, void *ctx)
{
    int *funcs = ctx;
    (void)line;
    (*funcs)++;
    if (m <= CYC_MAX)
        return 0;
    char key[LB_KEY];
    if (cyc_key(key, sizeof key, path, name))
        return 2;
    return lint_base_pin(&g_cyc_pins, key, m);
}

int cyc_write_baseline(const char *root, const char *base_path)
{
    g_cyc_pins.n = 0;
    int funcs = 0;
    struct cyc_walk w = {
        root, root ? strlen(root) : 0, cyc_collect_pin, &funcs, 0
    };
    int rc;
    if (root)
        rc = walk_src(root, 3, cyc_on_walk_file, &w);
    else
        rc = each_zpath(k_cyc_ls, cyc_on_path, &w);
    if (rc)
        return rc;
    if (lint_base_write(&g_cyc_pins, base_path, k_cyc_base_hdr))
        return 2;
    return printf("check_cyclomatic_complexity: wrote %d pin(s) to %s "
                  "(%d functions scanned in %d files)\n",
                  g_cyc_pins.n, base_path, funcs, w.files) < 0
               ? die("z23-lint: write failed\n", "")
               : 0;
}

/* At most one of --report, --write-baseline and --tighten-baseline. */
static int cyc_args(int argc, char **argv, int *report, int *write_base,
                    int *tighten)
{
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--report") == 0)
            *report = 1;
        else if (strcmp(argv[i], "--write-baseline") == 0)
            *write_base = 1;
        else if (strcmp(argv[i], "--tighten-baseline") == 0)
            *tighten = 1;
        else
            return 1;
    }
    return *report + *write_base + *tighten > 1;
}

static int cyc_cli_validate(int argc, char **argv, struct lint_changed *changed,
                            int *report, int *write_base, int *tighten,
                            const char **mode)
{
    if (cyc_args(argc, argv, report, write_base, tighten)) {
        lint_changed_free(changed);
        return die("usage: z23-lint check-cyclomatic-complexity "
                   "[--report | --write-baseline | --tighten-baseline]\n", "");
    }
    *mode = env_or("ZCL_LINT_MODE", "RATCHET");
    if (!cyc_mode_valid(*mode)) {
        lint_changed_free(changed);
        return die("z23-lint: ZCL_LINT_MODE must be WARN, RATCHET, or FAIL\n", "");
    }
    if (*tighten && strcmp(*mode, "RATCHET") != 0) {
        lint_changed_free(changed);
        return die("z23-lint: --tighten-baseline needs ZCL_LINT_MODE=RATCHET\n", "");
    }
    if (changed->active && (*report || *write_base || *tighten)) {
        fputs("check-cyclomatic-complexity: --changed-files cannot be used "
              "with --report or baseline updates\n", stderr);
        lint_changed_free(changed);
        return 2;
    }
    return 0;
}

int check_cyclomatic_complexity_run(int argc, char **argv)
{
    struct lint_changed changed;
    if (lint_changed_bind(&argc, &argv, &changed) != 0)
        return 2;
    int report = 0, write_base = 0, tighten = 0;
    const char *mode = NULL;
    if (cyc_cli_validate(argc, argv, &changed, &report, &write_base, &tighten,
                         &mode) != 0)
        return 2;
    const char *root = getenv("ZCL_CYCLOMATIC_ROOT");
    if (root && !root[0])
        root = NULL;
    const char *base = getenv("ZCL_CYCLOMATIC_BASELINE");
    char base_buf[4096];
    if (!base || !base[0]) {
        if (root) {
            if (ovf(snprintf(base_buf, sizeof base_buf, "%s/%s", root,
                             k_cyc_base_rel), sizeof base_buf)) {
                lint_changed_free(&changed);
                return 2;
            }
            base = base_buf;
        } else {
            base = k_cyc_base_rel;
        }
    }
    if (write_base) {
        lint_changed_free(&changed);
        return cyc_write_baseline(root, base);
    }
    const struct lint_changed *narrow = cyc_narrow_ok(&changed, base)
                                      ? &changed : NULL;
    int rc = cyc_check_with_changed(root, base, mode, report, tighten, stdout,
                                    stderr, narrow);
    lint_changed_free(&changed);
    return rc;
}
