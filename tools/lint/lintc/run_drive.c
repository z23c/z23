/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: the schedule of `z23-lint run`: the production long-pole list
 * and the dispatch that puts it first. Resolve every requested gate (a gate
 * with no command is a loud exit 2, never a silent skip), run the
 * serial-prologue gates one by one, the optional land batch, then the pool with the
 * long-pole gates first, then the serial-epilogue gates, and report. The
 * ordering changes no gate's command or verdict, only which one waits.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "run_priv.h"
#include "lintc_env.h"

static struct lr_run g_run;     /* ~1 MB of gate commands: not for the stack */

/* The production parallel long poles, longest measured first: the `lint timing`
 * tables of r1 land proofs 2dc78e1a93 and 8365dbd0d5 ranked them (excluding
 * serial prologue/epilogue gates in run_main.c). The pool starts its workers
 * in dispatch order, so a gate named here runs from t=0 for as long as
 * --jobs reaches its rank, and the wall is bounded by the longest gate
 * instead of by the latest long gate to be given a slot. Durations are per
 * host and per commit and are not written down: re-rank from a fresh table
 * (ZCL_LINT_VERBOSE=1) and move the pin in tests/harness/src/test_lint_run.c
 * with it. The serial lists stay with the entry file (run_main.c). */
const char lr_poles[] =
    " check-windows-cross-syntax check-clang-portability check-windows-acceptance"
    " check-object-reproducible check-z23-release-install check-vcs-no-sha1"
    " check-standalone-tools-link check-host-gc-selftest check-riscv64-universal"
    " check-doc-claims check-shell-host-assumptions check-no-adx-overclaim"
    " check-retrieval-historical-evidence check-dev-linker-threads"
    " check-vendor-provenance check-ship-remote-transaction"
    " check-zcode-package-standalone check-capability-closure"
    " check-tor-provenance check-zcc-cache check-windows-platform-seam ";

/* ── name lists ──────────────────────────────────────────────────────────
 * A list is space-separated gate names, read where it lies. No copy is
 * taken, so a list of any length orders to its last name. */

struct lr_names {
    const char *list;    /* the whole list, for a look-back */
    const char *rest;    /* not read yet */
    const char *name;    /* the name just read: not NUL-terminated */
    size_t len;
};

static bool lr_space(char c)
{
    return c == ' ' || c == '\t' || c == '\n';
}

static struct lr_names lr_names_start(const char *list)
{
    return (struct lr_names){ list, list ? list : "", NULL, 0 };
}

/* Advance IT to the next name of its list; false once the list is read. */
static bool lr_names_next(struct lr_names *it)
{
    while (lr_space(*it->rest))
        it->rest++;
    it->name = it->rest;
    while (*it->rest && !lr_space(*it->rest))
        it->rest++;
    it->len = (size_t)(it->rest - it->name);
    return it->len != 0;
}

/* True when IT's name is NAME. */
static bool lr_name_is(const struct lr_names *it, const char *name)
{
    return strlen(name) == it->len && memcmp(it->name, name, it->len) == 0;
}

/* True when LIST (NULL: no list) names NAME. */
static bool in_list(const char *list, const char *name)
{
    struct lr_names it = lr_names_start(list);
    if (!list)
        return false;
    while (lr_names_next(&it)) {
        if (lr_name_is(&it, name))
            return true;
    }
    return false;
}

static int resolve_all(struct lr_run *r, char *const *gates)
{
    const struct lr_opts *o = r->o;
    int missing = 0;
    for (int i = 0; i < r->n; i++) {
        struct lr_gate *g = &r->g[i];
        if (strlen(gates[i]) >= sizeof g->name) {
            (void)fprintf(o->err, "z23-lint run: FATAL \xe2\x80\x94 gate name '%s' is longer than "
                          "%d characters\n", gates[i], LR_NAME - 1);
            missing = 1;
            continue;
        }
        (void)snprintf(g->name, sizeof g->name, "%s", gates[i]);
        if (o->resolve(o->rctx, g->name, g->cmd, sizeof g->cmd) != 0) {
            (void)fprintf(o->err, "z23-lint run: FATAL \xe2\x80\x94 gate '%s' has no "
                          "invocation-table entry.\n  Add its exact recipe command as "
                          "a LINT_ROW in tools/lint/lintc/gate_commands.def\n", g->name);
            missing = 1;
        }
    }
    return missing;
}

/* True when IT's list names IT's current name once more, earlier in it. */
static bool named_before(const struct lr_names *it)
{
    struct lr_names seen = lr_names_start(it->list);
    while (lr_names_next(&seen) && seen.name < it->name) {
        if (seen.len == it->len && memcmp(seen.name, it->name, it->len) == 0)
            return true;
    }
    return false;
}

/* Every long-pole name must name exactly one gate that resolves, or the
 * ordering would silently order nothing, or the same gate twice. */
static int check_poles(const struct lr_opts *o)
{
    struct lr_names it = lr_names_start(o->poles);
    char name[LR_NAME], cmd[LR_CMD];
    while (lr_names_next(&it)) {
        if (it.len >= sizeof name) {
            (void)fprintf(o->err, "z23-lint run: FATAL \xe2\x80\x94 long-pole list names '%.*s', "
                          "which is longer than a gate name (%d)\n",
                          (int)(it.len < 64 ? it.len : 64), it.name, LR_NAME - 1);
            return 1;
        }
        memcpy(name, it.name, it.len);
        name[it.len] = '\0';
        if (named_before(&it)) {
            (void)fprintf(o->err, "z23-lint run: FATAL \xe2\x80\x94 long-pole list names '%s' twice\n",
                          name);
            return 1;
        }
        if (o->resolve(o->rctx, name, cmd, sizeof cmd) != 0) {
            (void)fprintf(o->err, "z23-lint run: FATAL \xe2\x80\x94 long-pole list names '%s', "
                          "which has no command\n", name);
            return 1;
        }
    }
    return 0;
}

/* Parallel gates in dispatch order, each one once: the gates a pole names
 * go first, in pole order; the rest follow in the order they were
 * requested. */
static int order_parallel(const struct lr_run *r, const int *par, int npar, int *out)
{
    struct lr_names it = lr_names_start(r->o->poles);
    bool pole[LR_MAX_GATES] = { false };
    int n = 0;
    while (lr_names_next(&it)) {
        for (int k = 0; k < npar; k++) {
            if (!pole[k] && lr_name_is(&it, r->g[par[k]].name)) {
                pole[k] = true;
                out[n++] = par[k];
            }
        }
    }
    for (int k = 0; k < npar; k++) {
        if (!pole[k])
            out[n++] = par[k];
    }
    return n;
}

struct lr_lanes {
    int pro[LR_MAX_GATES], npro;
    int fast[LR_MAX_GATES], nfast;
    int par[LR_MAX_GATES], npar;
    int epi[LR_MAX_GATES], nepi;
    int ord[LR_MAX_GATES];
};

bool lr_inventory_prerequisite(const char *tool, const char *bin_dir, char *const *gates, int n)
{
    char expected[LR_PATH]; int count = 0;
    if (!tool || !*tool || !bin_dir || !*bin_dir) return false;
    int len = snprintf(expected, sizeof expected, "%s/gen_capability_inventory", bin_dir);
    if (len < 0 || (size_t)len >= sizeof expected || strcmp(tool, expected)) return false;
    for (int i = 0; i < n; ++i)
        if (!strcmp(gates[i], "check-capability-inventory-generated")) ++count;
    return count == 1;
}

static void classify(const struct lr_run *r, struct lr_lanes *ln, int prerequisite)
{
    for (int i = 0; i < r->n; i++) {
        if (i == prerequisite) continue;
        const char *name = r->g[i].name;
        if (in_list(r->o->serial_pro, name))
            ln->pro[ln->npro++] = i;
        else if (in_list(r->o->serial_epi, name))
            ln->epi[ln->nepi++] = i;
        else if (in_list(r->o->fast_pro, name))
            ln->fast[ln->nfast++] = i;
        else
            ln->par[ln->npar++] = i;
    }
}

/* With Make's source list the two syntax sweeps read prepared inputs and
 * write private diagnostics. Run hooks first, then start the epoch probes
 * alongside those two sweeps only. Keep any other schedule serial as given. */
static int epoch_prefix(const struct lr_run *r, struct lr_lanes *ln)
{
    if (!r->o->overlap_epoch || r->o->jobs < 2 || ln->npar < 2 ||
        strcmp(r->g[ln->ord[0]].name, "check-windows-cross-syntax") ||
        strcmp(r->g[ln->ord[1]].name, "check-clang-portability"))
        return 0;
    int epoch = -1;
    for (int i = 0; i < ln->npro; i++) {
        const char *name = r->g[ln->pro[i]].name;
        if (!strcmp(name, "check-build-epoch-integrity") && epoch < 0)
            epoch = i;
        else if (strcmp(name, "check-git-hooks-installed"))
            return 0;
    }
    if (epoch < 0) return 0;
    memmove(ln->ord + 1, ln->ord, (size_t)ln->npar * sizeof ln->ord[0]);
    ln->ord[0] = ln->pro[epoch];
    ln->pro[epoch] = ln->pro[--ln->npro];
    return 3;
}

/* The vendor recipe ends with the same live archive check as the Tor pair.
 * Within one parallel batch let Tor own that check and its verdict. Leave
 * standalone, prerequisite, duplicate and nonmatching commands alone. */
static void share_tor_check(struct lr_run *r, const struct lr_lanes *ln)
{
    static const char pair[] = "./build/bin/z23-lint check-tor-provenance --selftest"
                               " && ./build/bin/z23-lint check-tor-provenance";
    static const char tail[] = " && ./build/bin/z23-lint check-tor-provenance";
    char *vendor = NULL;
    bool tor = false;
    for (int i = 0; i < ln->npar; ++i) {
        struct lr_gate *g = &r->g[ln->par[i]];
        if (!strcmp(g->name, "check-tor-provenance")) {
            if (tor || strcmp(g->cmd, pair)) return;
            tor = true;
        } else if (!strcmp(g->name, "check-vendor-provenance")) {
            if (vendor) return;
            vendor = g->cmd;
        }
    }
    if (!tor || !vendor) return;
    size_t n = strlen(vendor), len = sizeof tail - 1;
    if (n > len && !strcmp(vendor + n - len, tail))
        vendor[n - len] = '\0';
}

/* lr_pool reports driver errors separately from worker verdicts. Require
 * positive evidence of success from every worker before launching poles. */
static bool fast_passed(struct lr_run *r, const struct lr_lanes *ln)
{
    if (lr_pool(r, ln->fast, ln->nfast, r->o->jobs, 0) != 0)
        return false;
    for (int i = 0; i < ln->nfast; ++i) {
        const struct lr_gate *g = &r->g[ln->fast[i]];
        if (!g->have_rc || g->rc != 0)
            return false;
    }
    return true;
}

static int run_lanes(struct lr_run *r, struct lr_lanes *ln)
{
    int nord = order_parallel(r, ln->par, ln->npar, ln->ord);
    if (nord != ln->npar) {
        (void)fprintf(r->o->err, "z23-lint run: FATAL \xe2\x80\x94 long-pole ordering produced "
                      "%d gates from %d\n", nord, ln->npar);
        return 2;
    }
    int early = epoch_prefix(r, ln);
    if (early) nord++;
    if (lr_pool(r, ln->pro, ln->npro, 1, 0) != 0)
        return 1;
    if (ln->nfast && !fast_passed(r, ln)) {
        for (int i = 0; i < nord; ++i) r->g[ln->ord[i]].blocked = true;
        for (int i = 0; i < ln->nepi; ++i) r->g[ln->epi[i]].blocked = true;
        return 1;
    }
    if (lr_pool(r, ln->ord, nord, r->o->jobs, early) != 0
        || lr_pool(r, ln->epi, ln->nepi, 1, 0) != 0)
        return 1;
    return 0;
}

static int run_prerequisite(struct lr_run *r, const char *name, int *index)
{
    *index = -1;
    if (!name) return 0;
    for (int i = 0; i < r->n; ++i)
        if (!strcmp(r->g[i].name, name)) { *index = i; break; }
    if (*index < 0) return 2;
    int rc = lr_pool(r, index, 1, 1, 0);
    if (rc == 0 && r->g[*index].have_rc && r->g[*index].rc == 0) return 0;
    for (int i = 0; i < r->n; ++i) if (i != *index) r->g[i].blocked = true;
    return 1;
}

int lr_execute_with_prerequisite(const struct lr_opts *o, char *const *gates, int n,
                                 const char *prerequisite)
{
    struct lr_run *r = &g_run;
    static struct lr_lanes ln;
    long long start;
    int rc;
    if (n < 1 || n > LR_MAX_GATES)
        return 2;
    memset(r, 0, sizeof *r);
    memset(&ln, 0, sizeof ln);
    r->o = o;
    r->n = n;
    if (resolve_all(r, gates) != 0 || check_poles(o) != 0 || lr_make_dirs(r) != 0)
        return 2;
    (void)lct_env_set("ZCL_LINT_GATES_DIR_X", r->gates_dir, 1);
    start = lr_now_ms();
    int first;
    rc = run_prerequisite(r, prerequisite, &first);
    if (rc == 2) return 2;
    if (rc == 1) return lr_report(r, lr_now_ms() - start) | 1;
    classify(r, &ln, first);
    share_tor_check(r, &ln);
    rc = run_lanes(r, &ln);
    if (rc == 2)
        return 2;
    return lr_report(r, lr_now_ms() - start) | rc;
}

int lr_execute(const struct lr_opts *o, char *const *gates, int n)
{ return lr_execute_with_prerequisite(o, gates, n, NULL); }
