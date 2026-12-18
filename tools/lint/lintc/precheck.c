/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: `z23-lint precheck` — which lint gates does this tree newly break?
 * Each selected gate runs here (the cwd) and in --base=DIR, every run in a
 * forked child. The run here keeps its output in a temp file so the first
 * non-empty line (at most 200 bytes) can be reported; the base run's output
 * goes to /dev/null. One line per gate that passes in DIR and fails here:
 * `NEW <gate> rc=<n>`.
 *
 *   z23-lint precheck [--base=DIR] [--jobs=N] [--gates=a,b] [--skip=a,b] [--skip-if-no-base]
 *                     [--skip-heavy] [--json]
 *
 * A gate that passes in DIR and fails here, but whose output contains
 * "cannot execute a child", "missing executable" or "is not built" needs a
 * build this tree lacks: it is UNBUILT (line `UNBUILT <gate>`), not NEW, and
 * does not fail the run. --skip=a,b leaves those gates out (neither tree runs
 * them; they are not counted in the summary); a name outside the gate table is
 * a usage error. --skip-heavy also skips gates marked heavy in gates.def;
 * it combines with --skip. --json replaces the text with one object per gate
 *   {"gate","lane_rc","base_rc","verdict","first_line"}
 * (verdict NEW|PREEXISTING|FIXED|UNBUILT|SKIPPED|PASS; an rc of -1 means the
 * gate did not run) and a final {"summary":{"gates","new","unbuilt",
 * "skipped"}} object. The default text output is `NEW`/`UNBUILT` lines and
 * `precheck: N new failure(s) of M gates`.
 *
 * Without --base, the base is an immutable detached worktree at
 * merge-base(HEAD, origin/main) of the current tree, kept under
 * $ZCL_PRECHECK_CACHE (default $HOME/.cache/development-scratch/z23/precheck).
 * Automatic runs finish all base children under a per-SHA shared lock, then
 * release it before running any lane child. Gate results are cached by SHA and
 * lint image in base-native-<sha>-<binary>.txt. An explicit --base=DIR
 * uses the supplied tree without caching.
 *
 * At most N children run at once (default 8, accepted 1..32). A child killed
 * by a signal or unable to start fails the run. Exit 0 = no new failure,
 * 1 = new failure(s),
 * 2 = usage or setup error, 3 = the merge-base tree is unavailable (no
 * origin/main, cache or checkout failure). --skip-if-no-base turns 3 into a
 * printed `lint-fast: precheck skipped: <why>` line and exit 0.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "lintc.h"
#include "lintc_commands.h"
#include "precheck_base.h"
#include "precheck_run.h"

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum pc_verdict { PCV_PASS, PCV_NEW, PCV_PREEXISTING, PCV_FIXED, PCV_UNBUILT,
                  PCV_SKIPPED };

static const char *const k_pc_verdict[] = {
    "PASS", "NEW", "PREEXISTING", "FIXED", "UNBUILT", "SKIPPED"
};

static const char k_pc_usage[] =
    "z23-lint: usage: z23-lint precheck [--base=DIR] [--jobs=N] "
    "[--gates=a,b] [--skip=a,b] [--skip-heavy] [--skip-if-no-base] [--json] "
    "[--changed-files=PATH]\n";

static bool pc_parse_jobs(const char *s, int *out)
{
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < 1 || v > PC_MAX_JOBS)
        return false;
    *out = (int)v;
    return true;
}

/* Copies a non-empty comma list into dst (PC_LIST bytes). */
static bool pc_parse_list(char *dst, const char *src)
{
    if (src[0] == '\0' || strlen(src) >= PC_LIST)
        return false;
    (void)snprintf(dst, PC_LIST, "%s", src);
    return true;
}

static int pc_parse_arg(struct pc_opts *o, const char *arg)
{
    if (strncmp(arg, "--base=", 7) == 0 && arg[7] != '\0') {
        o->base = arg + 7;
        return 0;
    }
    if (strncmp(arg, "--jobs=", 7) == 0 && pc_parse_jobs(arg + 7, &o->jobs))
        return 0;
    if (strncmp(arg, "--gates=", 8) == 0 && pc_parse_list(o->list, arg + 8)) {
        o->have_list = true;
        return 0;
    }
    if (strncmp(arg, "--skip=", 7) == 0 && pc_parse_list(o->skip_list, arg + 7)) {
        o->have_skip = true;
        return 0;
    }
    if (strcmp(arg, "--skip-heavy") == 0) {
        o->skip_heavy = true;
        return 0;
    }
    if (strcmp(arg, "--skip-if-no-base") == 0) {
        o->soft = true;
        return 0;
    }
    if (strcmp(arg, "--json") == 0) {
        o->json = true;
        return 0;
    }
    if (strncmp(arg, "--changed-files=", 16) == 0 && arg[16] != '\0') {
        o->changed = arg + 16;
        return 0;
    }
    return 2;
}

static int pc_parse(struct pc_opts *o, int argc, char **argv)
{
    o->jobs = PC_DEFAULT_JOBS;
    for (int i = 0; i < argc; i++) {
        if (pc_parse_arg(o, argv[i]) != 0)
            return 2;
    }
    return 0;
}

static int pc_select_one(struct pc_opts *o, const struct lint_gate *tab,
                         size_t n, const char *name)
{
    for (size_t i = 0; i < n; i++) {
        if (strcmp(tab[i].name, name) != 0)
            continue;
        if (o->n_sel >= PC_MAX_GATES)
            return 2;
        o->sel[o->n_sel++] = i;
        return 0;
    }
    fprintf(stderr, "precheck: unknown gate %s\n", name);
    return 2;
}

/* The gates to run: the --gates subset in the order given, else the table. */
static int pc_select(struct pc_opts *o, const struct lint_gate *tab, size_t n)
{
    if (!o->have_list) {
        if (n > PC_MAX_GATES)
            return 2;
        for (size_t i = 0; i < n; i++)
            o->sel[o->n_sel++] = i;
        return 0;
    }
    char *save = NULL;
    for (char *tok = strtok_r(o->list, ",", &save); tok;
         tok = strtok_r(NULL, ",", &save)) {
        if (pc_select_one(o, tab, n, tok) != 0)
            return 2;
    }
    return o->n_sel > 0 ? 0 : 2;
}

/* Marks each --skip gate in o->skipped; a name outside the table is an error. */
static int pc_mark_skips(struct pc_opts *o, const struct lint_gate *tab,
                         size_t n)
{
    char *save = NULL;
    if (o->skip_heavy) {
        for (size_t k = 0; k < o->n_sel; k++)
            if (tab[o->sel[k]].precheck_class == LINT_PRECHECK_HEAVY)
                o->skipped[k] = true;
    }
    if (!o->have_skip)
        return 0;
    for (char *tok = strtok_r(o->skip_list, ",", &save); tok;
         tok = strtok_r(NULL, ",", &save)) {
        size_t i = 0;
        while (i < n && strcmp(tab[i].name, tok) != 0)
            i++;
        if (i == n) {
            fprintf(stderr, "precheck: unknown gate %s\n", tok);
            return 2;
        }
        for (size_t k = 0; k < o->n_sel; k++) {
            if (o->sel[k] == i)
                o->skipped[k] = true;
        }
    }
    return 0;
}

static enum pc_verdict pc_verdict(const struct pc_opts *o, const int *rc,
                                  const struct pc_cap *c, size_t k)
{
    int lane = rc[2 * k], base = rc[2 * k + 1];
    if (o->skipped[k])
        return PCV_SKIPPED;
    if (lane == 0)
        return base == 0 ? PCV_PASS : PCV_FIXED;
    if (base != 0)
        return PCV_PREEXISTING;
    return c->unbuilt[k] ? PCV_UNBUILT : PCV_NEW;
}

static void pc_json_str(const char *s)
{
    putchar('"');
    for (; *s; s++) {
        unsigned char ch = (unsigned char)*s;
        if (ch == '"' || ch == '\\')
            printf("\\%c", ch);
        else if (ch < 0x20 || ch >= 0x7f)
            printf("\\u%04x", (unsigned)ch);
        else
            putchar(ch);
    }
    putchar('"');
}

static void pc_json_gate(const char *name, const int *rc, size_t k,
                         enum pc_verdict v, const char *line)
{
    fputs("{\"gate\":", stdout);
    pc_json_str(name);
    printf(",\"lane_rc\":%d,\"base_rc\":%d,\"verdict\":\"%s\",\"first_line\":",
           rc[2 * k], rc[2 * k + 1], k_pc_verdict[v]);
    pc_json_str(line);
    puts("}");
}

static int pc_report(const struct lint_gate *tab, const struct pc_opts *o,
                     const int *rc, const struct pc_cap *c)
{
    size_t fails = 0, unbuilt = 0, skipped = 0;
    for (size_t k = 0; k < o->n_sel; k++) {
        const char *name = tab[o->sel[k]].name;
        enum pc_verdict v = pc_verdict(o, rc, c, k);
        fails += v == PCV_NEW;
        unbuilt += v == PCV_UNBUILT;
        skipped += v == PCV_SKIPPED;
        if (o->json)
            pc_json_gate(name, rc, k, v, c->line[k]);
        else if (v == PCV_NEW)
            printf("NEW %s rc=%d\n", name, rc[2 * k]);
        else if (v == PCV_UNBUILT)
            printf("UNBUILT %s\n", name);
    }
    if (o->json)
        printf("{\"summary\":{\"gates\":%zu,\"new\":%zu,\"unbuilt\":%zu,"
               "\"skipped\":%zu}}\n", o->n_sel - skipped, fails, unbuilt, skipped);
    else
        printf("precheck: %zu new failure(s) of %zu gates\n", fails,
               o->n_sel - skipped);
    return fails > 0 ? 1 : 0;
}

/* Auto base: open the shared tree and take the cached rc of each selected
 * gate (rc[2k+1] stays -1 for a gate to run). */
static int pc_auto_open(struct pc_opts *o, const struct lint_gate *tab,
                        struct precheck_base *pb, int *rc)
{
    char why[160];
    if (precheck_base_open(pb, why, sizeof why) != 0) {
        if (o->soft)
            printf("lint-fast: precheck skipped: %s\n", why);
        else
            fprintf(stderr, "precheck: base unavailable: %s\n", why);
        return o->soft ? 4 : 3;
    }
    o->base = pb->tree;
    for (size_t k = 0; k < o->n_sel; k++) {
        int cached = 0;
        if (!o->skipped[k] && precheck_base_lookup(pb, tab[o->sel[k]].name, &cached) == 0)
            rc[2 * k + 1] = cached;
    }
    return 0;
}

/* Cache the base rcs just measured; a signal or setup rc is not a result. */
static void pc_auto_save(const struct lint_gate *tab, const struct pc_opts *o,
                         const struct precheck_base *pb, const int *rc)
{
    const char *names[PC_MAX_GATES];
    int rcs[PC_MAX_GATES];
    size_t n = 0;
    for (size_t k = 0; k < o->n_sel; k++) {
        if (rc[2 * k + 1] < 0 || rc[2 * k + 1] >= PC_RC_SIGNAL)
            continue;
        names[n] = tab[o->sel[k]].name;
        rcs[n++] = rc[2 * k + 1];
    }
    if (precheck_base_store(pb, names, rcs, n) != 0)
        fputs("precheck: warning: could not cache the base results\n", stderr);
}

static bool pc_needs_diff(const struct lint_gate *tab, const struct pc_opts *o)
{
    for (size_t k = 0; k < o->n_sel; k++)
        if (!o->skipped[k] &&
            lint_fast_gate_narrow_names(tab[o->sel[k]].name, 1, ""))
            return true;
    return false;
}

static void pc_prepare_diff(const struct lint_gate *tab, struct pc_opts *o,
                            const struct precheck_base *pb, bool autob)
{
    if (!o->changed || !o->changed[0] || !pc_needs_diff(tab, o))
        return;
    char sha[80];
    const char *base = autob ? pb->sha : sha;
    if (!autob && !lint_fast_merge_base(sha, sizeof sha))
        return;
    o->diff_ok = lint_fast_diff_names(base, o->diff, sizeof o->diff);
}

static int pc_run_report(const struct lint_gate *tab, struct pc_opts *o)
{
    struct precheck_base pb;
    int rc[2 * PC_MAX_GATES];
    struct pc_cap cap;
    bool autob = o->base == NULL;
    memset(&cap, 0, sizeof cap);
    for (size_t i = 0; i < 2 * o->n_sel; i++)
        rc[i] = -1;
    int opened = autob ? pc_auto_open(o, tab, &pb, rc) : 0;
    if (opened != 0)
        return opened == 4 ? 0 : opened;
    int run = 0;
    if (autob) {
        run = precheck_run_gates(tab, o, rc, &cap, PC_BASE);
        precheck_base_close(&pb);
        if (run == 0)
            pc_auto_save(tab, o, &pb, rc);
    }
    if (run == 0) {
        pc_prepare_diff(tab, o, &pb, autob);
        run = precheck_run_gates(tab, o, rc, &cap, autob ? PC_LANE : PC_BOTH);
    }
    if (run != 0) {
        fputs("precheck: a gate child could not be started, completed or reaped\n",
              stderr);
        return 2;
    }
    return pc_report(tab, o, rc, &cap);
}

int lint_precheck_main(int argc, char **argv)
{
    struct pc_opts o;
    size_t n = 0;
    memset(&o, 0, sizeof o);
    const struct lint_gate *tab = lint_gate_table(&n);
    if (pc_parse(&o, argc, argv) != 0 || pc_select(&o, tab, n) != 0
        || pc_mark_skips(&o, tab, n) != 0) {
        fputs(k_pc_usage, stderr);
        return 2;
    }
    return pc_run_report(tab, &o);
}
