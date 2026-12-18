/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: gate family — check-kpi-floor. The scoreboard behind `z23 code kpi`
 * may only improve: every metric named in tools/lint/kpi_floor.txt must be at
 * or better than its committed floor in its declared direction. The metrics
 * come from cognition/modules/kpi, the same code the leaf runs, over the
 * checkout; no node, index or ledger is read and nothing is written.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <inttypes.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "kpi/kpi.h"
#include "lintc.h"
#include "lintc_stream.h"

enum { KFG_MISS_MAX = KPI_METRIC_MAX, KFG_DUP_CHANGED_MAX = 256,
       KFG_DUP_PATH_CAP = 256, KFG_DUP_PRINT_MAX = 8 };

static const char k_kfg_floor[] = "tools/lint/kpi_floor.txt";
static const char k_kfg_inv[] = "build/gen/CAPABILITY_INVENTORY.jsonl";

struct kfg_changed {
    char paths[KFG_DUP_CHANGED_MAX][KFG_DUP_PATH_CAP];
    size_t count;
    size_t added;
};

struct kfg_dup_row {
    char sa[128], fa[256], sb[128], fb[256], kind[64];
    long lines;
};

static int kfg_collect_changed_cb(const char *path, void *ctx)
{
    struct kfg_changed *ch = ctx;
    if (!path || !path[0] || ch->count >= KFG_DUP_CHANGED_MAX)
        return 0;
    for (size_t i = 0; i < ch->count; i++)
        if (strcmp(ch->paths[i], path) == 0)
            return 0;
    int n = snprintf(ch->paths[ch->count], KFG_DUP_PATH_CAP, "%s", path);
    if (n > 0 && n < KFG_DUP_PATH_CAP)
        ch->count++;
    return 0;
}

static bool kfg_json_str(const char *s, const char *key, char *out, size_t cap)
{
    if (out && cap > 0)
        out[0] = '\0';
    const char *p = strstr(s, key);
    if (!p)
        return false;
    p += strlen(key);
    const char *end = strchr(p, '"');
    if (!end || (size_t)(end - p) >= cap)
        return false;
    memcpy(out, p, (size_t)(end - p));
    out[end - p] = '\0';
    return true;
}

static bool kfg_parse_dup_line(const char *line, struct kfg_dup_row *row)
{
    memset(row, 0, sizeof(*row));
    if (strncmp(line, "{\"record\":\"duplicate\",", 22) != 0)
        return false;
    const char *pa = strstr(line, "\"a\":{");
    const char *pb = strstr(line, "\"b\":{");
    if (!pa || !pb)
        return false;
    bool ok = kfg_json_str(line, "\"kind\":\"", row->kind, sizeof row->kind);
    ok = ok && kfg_json_str(pa, "\"symbol\":\"", row->sa, sizeof row->sa);
    ok = ok && kfg_json_str(pa, "\"path\":\"", row->fa, sizeof row->fa);
    ok = ok && kfg_json_str(pb, "\"symbol\":\"", row->sb, sizeof row->sb);
    ok = ok && kfg_json_str(pb, "\"path\":\"", row->fb, sizeof row->fb);
    if (!ok)
        return false;
    const char *bl = strstr(line, "\"body_lines\":");
    row->lines = bl ? strtol(bl + 13, NULL, 10) : 0;
    return true;
}

static size_t kfg_first_match(const struct kfg_dup_row *r,
                              const struct kfg_changed *ch)
{
    for (size_t i = 0; i < ch->count; i++)
        if (!strcmp(ch->paths[i], r->fa) || !strcmp(ch->paths[i], r->fb))
            return i;
    return ch->count;
}

static void kfg_print_pair(FILE *out, const struct kfg_dup_row *r)
{
    fprintf(out, "check-kpi-floor:   dup: %s (%s) == %s (%s) [%s, %ldL]\n",
            r->sa, r->fa, r->sb, r->fb, r->kind, r->lines);
}

static void kfg_report_dup_culprits(const char *inv_path,
                                    const struct kfg_changed *ch, FILE *out)
{
    FILE *f = fopen(inv_path, "rb");
    if (!f)
        return;
    char *line = NULL;
    /* A modified file can contain many old duplicates. Reserve space for
     * matches on new paths even when they appear last in the inventory. */
    struct kfg_dup_row deferred[KFG_DUP_PRINT_MAX];
    size_t cap = 0, shown = 0, saved = 0;
    while (shown < KFG_DUP_PRINT_MAX && getline(&line, &cap, f) > 0) {
        struct kfg_dup_row r;
        if (!kfg_parse_dup_line(line, &r))
            continue;
        size_t match = kfg_first_match(&r, ch);
        if (match == ch->count) continue;
        if (ch->added && match >= ch->added) {
            if (saved < KFG_DUP_PRINT_MAX) deferred[saved++] = r;
            continue;
        }
        kfg_print_pair(out, &r);
        shown++;
    }
    for (size_t i = 0; i < saved && shown + i < KFG_DUP_PRINT_MAX; i++)
        kfg_print_pair(out, &deferred[i]);
    free(line);
    (void)fclose(f);
}

static void kfg_report_dup_for_repo(FILE *out)
{
    static struct kfg_changed ch;
    ch.count = 0;
    (void)each_zpath_st("git diff --diff-filter=A --name-only -z origin/main 2>/dev/null", 1,
                        kfg_collect_changed_cb, &ch);
    ch.added = ch.count;
    (void)each_zpath_st("git diff --name-only -z origin/main 2>/dev/null", 1,
                        kfg_collect_changed_cb, &ch);
    (void)each_zpath_st("git ls-files --others --exclude-standard -z 2>/dev/null",
                        1, kfg_collect_changed_cb, &ch);
    if (ch.count > 0)
        kfg_report_dup_culprits(k_kfg_inv, &ch, out);
}

/* One line per miss, then the rule. Returns how many metrics missed. */
static size_t kfg_report(const struct kpi_floor *fl,
                         const struct kpi_frame *cur, FILE *out)
{
    struct kpi_miss miss[KFG_MISS_MAX];
    size_t n = kpi_floor_check(fl, cur, miss, KFG_MISS_MAX);
    for (size_t i = 0; i < n && i < KFG_MISS_MAX; i++) {
        const struct kpi_miss *m = &miss[i];
        fprintf(out, "check-kpi-floor: FAIL %s: floor %" PRIu64 ", ",
                m->def->id, m->floor);
        if (m->kind == KPI_MISS_UNAVAILABLE) {
            fputs("current UNAVAILABLE", out);
            /* The inventory-backed metrics read an untracked build output. */
            if (strstr(m->def->source, "CAPABILITY_INVENTORY") &&
                access(k_kfg_inv, R_OK) != 0)
                fputs(" (the capability inventory is absent: run "
                      "`make docs-capability-inventory`)", out);
        }
        else
            fprintf(out, "current %" PRIu64 " (%s)", m->current,
                    kpi_direction_label(m->def->direction));
        fprintf(out, "; rows: %s\n", m->def->drill);
        if (m->kind != KPI_MISS_UNAVAILABLE &&
            strcmp(m->def->id, "duplicate_candidates") == 0)
            kfg_report_dup_for_repo(out);
    }
    if (n > 0)
        fprintf(out, "check-kpi-floor: scoreboard: z23 code kpi; inspect the "
                     "rows listed above to find and fix the regression. "
                     "Keep the required quality floor in %s unchanged.\n", k_kfg_floor);
    return n;
}

/* Whether `cur` is strictly better than `fl_value` in direction `d`. */
static bool kfg_better(enum kpi_direction d, uint64_t fl_value, uint64_t cur)
{
    return d == KPI_DIRECTION_HIGHER_IS_BETTER ? cur > fl_value
                                               : cur < fl_value;
}

/* Index of the floor row whose metric id opens `line`, or -1 for a blank,
 * comment or unknown line. */
static int kfg_row_index(const struct kpi_floor *fl, const char *line)
{
    size_t n = strcspn(line, " \t");
    for (uint32_t i = 0; n > 0 && i < fl->count; i++)
        if (strlen(fl->id[i]) == n && strncmp(fl->id[i], line, n) == 0)
            return (int)i;
    return -1;
}

/* Writes `line` with the value after its metric id replaced by `value`. The
 * spacing, any trailing comment and the newline are kept byte for byte. */
static bool kfg_put_row(FILE *out, const char *line, uint64_t value)
{
    const char *p = line + strcspn(line, " \t");
    while (*p == ' ' || *p == '\t')
        p++;
    const char *end = p + strspn(p, "0123456789");
    return fprintf(out, "%.*s%" PRIu64 "%s", (int)(p - line), line, value,
                   end) >= 0;
}

/* Copies the floor file through a sibling temp file: a row whose value differs
 * in `next` takes the new value and every other byte is copied as it is. The
 * temp file replaces `path` by rename only when the copy closed cleanly.
 * Returns 0 on success. */
static int kfg_copy_rows(const char *path, const struct kpi_floor *fl,
                         const struct kpi_floor *next)
{
    char tmp[4352], *line = NULL;
    size_t cap = 0;
    if (ovf(snprintf(tmp, sizeof tmp, "%s.tmp", path), sizeof tmp))
        return 2;
    FILE *in = fopen(path, "rb");
    FILE *out = in ? fopen(tmp, "wb") : NULL;
    if (!out) {
        if (in)
            (void)fclose(in);
        return 2;
    }
    int ok = 1;
    while (ok && getline(&line, &cap, in) >= 0) {
        int i = kfg_row_index(fl, line);
        if (i >= 0 && next->value[i] != fl->value[i])
            ok = kfg_put_row(out, line, next->value[i]);
        else
            ok = fputs(line, out) >= 0;
    }
    ok = ok && ferror(in) == 0;
    (void)fclose(in);
    free(line);
    if (fclose(out) != 0)
        ok = 0;
    if (ok && rename(tmp, path) == 0)
        return 0;
    (void)remove(tmp);
    return 2;
}

/* Copies `fl` into `next` with each floor moved to its current value where
 * that value is strictly better. Returns how many floors moved. */
static size_t kfg_improve(const struct kpi_floor *fl,
                          const struct kpi_frame *cur,
                          struct kpi_floor *next)
{
    size_t moved = 0;
    *next = *fl;
    for (uint32_t i = 0; i < fl->count; i++) {
        const struct kpi_metric_def *def = kpi_metric_def_by_id(fl->id[i]);
        const struct kpi_entry *e = kpi_frame_find(cur, fl->id[i]);
        if (!def || !e || e->state != KPI_STATE_PRESENT ||
            !kfg_better(def->direction, fl->value[i], e->value))
            continue;
        next->value[i] = e->value;
        moved++;
    }
    return moved;
}

/* One line per floor that moved: the metric, its old value, its new value. */
static void kfg_say_changes(const struct kpi_floor *fl,
                            const struct kpi_floor *next, FILE *out)
{
    for (uint32_t i = 0; i < fl->count; i++)
        if (next->value[i] != fl->value[i])
            fprintf(out, "check-kpi-floor: %s %" PRIu64 " -> %" PRIu64 "\n",
                    fl->id[i], fl->value[i], next->value[i]);
}

/* --tighten-baseline. Refuses, writing nothing, when any metric is worse than
 * its floor. Otherwise moves each strictly better floor to its current value
 * and rewrites only those rows. Returns 0, 1 on refusal or 2 on failure. */
static int kfg_tighten(const char *path, const struct kpi_floor *fl,
                       const struct kpi_frame *cur, FILE *out, FILE *err)
{
    if (kfg_report(fl, cur, err) > 0) {
        fprintf(err, "check-kpi-floor: refusing to tighten %s: a metric is "
                     "worse than its floor; nothing was written\n",
                k_kfg_floor);
        return 1;
    }
    struct kpi_floor next;
    size_t moved = kfg_improve(fl, cur, &next);
    if (moved == 0) {
        fprintf(out, "check-kpi-floor: nothing to tighten; all %u floors are "
                     "at their best\n", fl->count);
        return 0;
    }
    if (kfg_copy_rows(path, fl, &next) != 0) {
        fprintf(err, "check-kpi-floor: cannot rewrite %s\n", k_kfg_floor);
        return 2;
    }
    kfg_say_changes(fl, &next, out);
    fprintf(out, "check-kpi-floor: tightened %zu of %u floor(s) in %s\n",
            moved, fl->count, k_kfg_floor);
    return 0;
}

/* True when every miss is an unavailable metric and none regressed. The
 * caller has seen at least one miss; more misses than the buffer holds fail
 * closed as a regression. */
static bool kfg_only_unavailable(const struct kpi_floor *fl,
                                 const struct kpi_frame *cur)
{
    struct kpi_miss miss[KFG_MISS_MAX];
    size_t n = kpi_floor_check(fl, cur, miss, KFG_MISS_MAX);
    if (n > KFG_MISS_MAX)
        return false;
    for (size_t i = 0; i < n; i++)
        if (miss[i].kind != KPI_MISS_UNAVAILABLE)
            return false;
    return true;
}

int check_kpi_floor_run(int argc, char **argv)
{
    int tighten = argc == 1 && strcmp(argv[0], "--tighten-baseline") == 0;
    if (argc > 0 && !tighten)
        return die("check-kpi-floor: takes no arguments or "
                   "--tighten-baseline%s\n", "");
    char root[4096], path[4352];
    if (cic_repo_root(root, sizeof root))
        return 2;
    if (ovf(snprintf(path, sizeof path, "%s/%s", root, k_kfg_floor),
            sizeof path))
        return 2;

    struct kpi_floor fl;
    unsigned bad = 0;
    if (!kpi_floor_load(path, &fl, &bad)) {
        fprintf(stderr, "check-kpi-floor: cannot use %s (line %u)\n",
                k_kfg_floor, bad);
        return 2;
    }
    struct kpi_frame cur;
    kpi_collect_files(root, KPI_GROUP_ALL, &cur);
    if (tighten)
        return kfg_tighten(path, &fl, &cur, stdout, stderr);
    /* 1: a metric regressed. 2: only unavailable metrics (no input here, e.g.
     * the capability inventory is not generated); nothing regressed. */
    if (kfg_report(&fl, &cur, stderr) > 0)
        return kfg_only_unavailable(&fl, &cur) ? 2 : 1;
    printf("check-kpi-floor: clean — %u metrics at or better than their floor\n",
           fl.count);
    return 0;
}

/* ── selftest ─────────────────────────────────────────────────────────── */

static void kfg_frame(struct kpi_frame *f, const char *id, enum kpi_state s,
                      uint64_t v)
{
    memset(f, 0, sizeof *f);
    f->count = 1;
    snprintf(f->metric[0].id, sizeof f->metric[0].id, "%s", id);
    f->metric[0].state = s;
    f->metric[0].value = s == KPI_STATE_PRESENT ? v : 0;
}

static int kfg_case(const char *id, uint64_t floor, enum kpi_state s,
                    uint64_t cur, size_t want)
{
    struct kpi_floor fl;
    memset(&fl, 0, sizeof fl);
    fl.count = 1;
    snprintf(fl.id[0], sizeof fl.id[0], "%s", id);
    fl.value[0] = floor;
    struct kpi_frame f;
    kfg_frame(&f, id, s, cur);
    char *text = NULL;
    FILE *out = lintc_tmpfile();
    size_t got = out ? kfg_report(&fl, &f, out) : (size_t)-1;
    if (lintc_collect_report(out, &text, NULL))
        return 2;
    int ok = got == want && (want == 0 || (text && strstr(text, id) &&
                                           strstr(text, "rows: ")));
    if (!ok)
        fprintf(stderr, "check-kpi-floor selftest: %s floor %" PRIu64
                " current %" PRIu64 ": %zu misses, want %zu\n%s\n", id, floor,
                cur, got, want, text ? text : "");
    free(text);
    return ok ? 0 : 1;
}

/* ── tighten selftest: fixtures in a private directory ─────────────────── */

static const char k_kfg_fixture[] =
    "# header comment kept\n"
    "\n"
    "cmd.tested 700\n"
    "# between rows\n"
    "code.shell_scripts 491   # trailing note kept\n";

static const char k_kfg_lowered[] =
    "# header comment kept\n"
    "\n"
    "cmd.tested 710\n"
    "# between rows\n"
    "code.shell_scripts 396   # trailing note kept\n";

static const char k_kfg_reordered[] =
    "# top comment\n"
    "code.shell_scripts 491 # note\n"
    "# middle\n"
    "cmd.tested 700\n";

static const char k_kfg_reordered_out[] =
    "# top comment\n"
    "code.shell_scripts 396 # note\n"
    "# middle\n"
    "cmd.tested 710\n";

static int kfg_check(const char *tag, int ok)
{
    if (ok)
        return 0;
    fprintf(stderr, "check-kpi-floor selftest: %s\n", tag);
    return 1;
}

/* A current frame for cmd.tested (higher is better) and code.shell_scripts
 * (lower is better). */
static void kfg_pair(struct kpi_frame *f, uint64_t tested, uint64_t shell)
{
    memset(f, 0, sizeof *f);
    f->count = 2;
    snprintf(f->metric[0].id, sizeof f->metric[0].id, "%s", "cmd.tested");
    f->metric[0].value = tested;
    snprintf(f->metric[1].id, sizeof f->metric[1].id, "%s",
             "code.shell_scripts");
    f->metric[1].value = shell;
}

/* 1 when the file at `path` holds exactly `want`, byte for byte. */
static int kfg_file_is(const char *path, const char *want)
{
    char buf[1024];
    FILE *f = fopen(path, "rb");
    if (!f)
        return 0;
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    int whole = feof(f) != 0;
    (void)fclose(f);
    buf[n] = '\0';
    return whole && strcmp(buf, want) == 0;
}

static int kfg_exists(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return 0;
    (void)fclose(f);
    return 1;
}

static int kfg_sink_has(FILE *sink, const char *needle)
{
    char buf[2048];
    if (csr_slurp(sink, buf, sizeof buf) != 0)
        return 0;
    return strstr(buf, needle) != NULL;
}

static void kfg_close(FILE *f)
{
    if (f)
        (void)fclose(f);
}

/* Loads the floor file at `path` and tightens it against `cur`. -1 when the
 * fixture does not load. */
static int kfg_tighten_at(const char *path, const struct kpi_frame *cur,
                          FILE *out, FILE *err)
{
    struct kpi_floor fl;
    if (!kpi_floor_load(path, &fl, NULL))
        return -1;
    return kfg_tighten(path, &fl, cur, out, err);
}

/* (a) A better floor moves to its current value, lower or higher. */
static int kfg_case_better(const char *path)
{
    struct kpi_frame cur;
    kfg_pair(&cur, 710, 396);
    FILE *out = lintc_tmpfile(), *err = lintc_tmpfile();
    if (!out || !err || csr_write(path, k_kfg_fixture)) {
        kfg_close(out);
        kfg_close(err);
        return 1;
    }
    int bad = kfg_check("a better floor must tighten",
                        kfg_tighten_at(path, &cur, out, err) == 0);
    bad |= kfg_check("a better floor must move to its current value",
                     kfg_file_is(path, k_kfg_lowered));
    bad |= kfg_check("tighten must print each old -> new change",
                     kfg_sink_has(out, "check-kpi-floor: cmd.tested 700 -> 710")
                     && kfg_sink_has(out,
                         "check-kpi-floor: code.shell_scripts 491 -> 396"));
    kfg_close(out);
    kfg_close(err);
    return bad;
}

/* (b) One worse metric refuses; the file stays byte-identical, no temp file. */
static int kfg_case_worse(const char *path)
{
    struct kpi_frame cur;
    kfg_pair(&cur, 710, 500);
    char tmp[4352];
    FILE *out = lintc_tmpfile(), *err = lintc_tmpfile();
    if (!out || !err || csr_write(path, k_kfg_fixture)
        || ovf(snprintf(tmp, sizeof tmp, "%s.tmp", path), sizeof tmp)) {
        kfg_close(out);
        kfg_close(err);
        return 1;
    }
    int bad = kfg_check("a worse metric must refuse the tighten",
                        kfg_tighten_at(path, &cur, out, err) == 1);
    bad |= kfg_check("a refused tighten must leave the file byte-identical",
                     kfg_file_is(path, k_kfg_fixture));
    bad |= kfg_check("a refused tighten must write no temp file",
                     !kfg_exists(tmp));
    bad |= kfg_check("a refusal must name the worse metric",
                     kfg_sink_has(err, "FAIL code.shell_scripts"));
    kfg_close(out);
    kfg_close(err);
    return bad;
}

/* (c) Comments, blank lines, trailing notes and row order survive. */
static int kfg_case_order(const char *path)
{
    struct kpi_frame cur;
    kfg_pair(&cur, 710, 396);
    FILE *out = lintc_tmpfile(), *err = lintc_tmpfile();
    if (!out || !err || csr_write(path, k_kfg_reordered)) {
        kfg_close(out);
        kfg_close(err);
        return 1;
    }
    int bad = kfg_check("reordered floors must tighten",
                        kfg_tighten_at(path, &cur, out, err) == 0);
    bad |= kfg_check("comments and row order must survive the rewrite",
                     kfg_file_is(path, k_kfg_reordered_out));
    kfg_close(out);
    kfg_close(err);
    return bad;
}

/* (d) A second run over the tightened file is a no-op. */
static int kfg_case_twice(const char *path)
{
    struct kpi_frame cur;
    kfg_pair(&cur, 710, 396);
    FILE *out = lintc_tmpfile(), *err = lintc_tmpfile(), *again = lintc_tmpfile();
    if (!out || !err || !again || csr_write(path, k_kfg_fixture)) {
        kfg_close(out);
        kfg_close(err);
        kfg_close(again);
        return 1;
    }
    int bad = kfg_check("first tighten must succeed",
                        kfg_tighten_at(path, &cur, out, err) == 0);
    bad |= kfg_check("second tighten must succeed",
                     kfg_tighten_at(path, &cur, again, err) == 0);
    bad |= kfg_check("second tighten must leave the file byte-identical",
                     kfg_file_is(path, k_kfg_lowered));
    bad |= kfg_check("second tighten must report nothing to tighten",
                     kfg_sink_has(again, "nothing to tighten"));
    bad |= kfg_check("second tighten must print no change",
                     !kfg_sink_has(again, " -> "));
    kfg_close(out);
    kfg_close(err);
    kfg_close(again);
    return bad;
}

static int kfg_tighten_selftest(void)
{
    char dir[4096], path[4352];
    const char *root = env_or("TMPDIR", "test-tmp");
    if (ovf(snprintf(dir, sizeof dir, "%s/z23-kfg-XXXXXX", root), sizeof dir)
        || csr_mkdirs(root) || !mkdtemp(dir))
        return 1;
    int bad = 1;
    if (!ovf(snprintf(path, sizeof path, "%s/kpi_floor.txt", dir),
             sizeof path))
        bad = kfg_case_better(path) | kfg_case_worse(path)
            | kfg_case_order(path) | kfg_case_twice(path);
    rap_rm_rf(dir);
    return bad;
}

/* (e) Only unavailable misses are unproven; one regression beside them is
 * a violation. */
static int kfg_exit_case(void)
{
    struct kpi_floor fl;
    struct kpi_frame f;
    memset(&fl, 0, sizeof fl);
    memset(&f, 0, sizeof f);
    fl.count = 2;
    snprintf(fl.id[0], sizeof fl.id[0], "%s", "cmd.tested");
    fl.value[0] = 700;
    snprintf(fl.id[1], sizeof fl.id[1], "%s", "code.shell_scripts");
    fl.value[1] = 491;
    f.count = 2;
    snprintf(f.metric[0].id, sizeof f.metric[0].id, "%s", "cmd.tested");
    f.metric[0].state = KPI_STATE_UNAVAILABLE;
    snprintf(f.metric[1].id, sizeof f.metric[1].id, "%s",
             "code.shell_scripts");
    f.metric[1].state = KPI_STATE_PRESENT;
    f.metric[1].value = 396;
    int rc = kfg_check("only unavailable misses must be unproven",
                       kfg_only_unavailable(&fl, &f));
    f.metric[1].value = 500;
    rc |= kfg_check("a regression beside an unavailable metric must refuse",
                    !kfg_only_unavailable(&fl, &f));
    return rc;
}

static int kfg_dup_limit_selftest(const char *path)
{
    static struct kfg_changed ch;
    ch.count = 0;
    kfg_collect_changed_cb("new.c", &ch);
    ch.added = ch.count;
    kfg_collect_changed_cb("edited.c", &ch);
    FILE *inv = fopen(path, "wb");
    if (!inv) return 1;
    for (size_t i = 0; i <= KFG_DUP_PRINT_MAX; i++)
        fprintf(inv, "{\"record\":\"duplicate\",\"kind\":\"normalized_body_equal\","
                "\"a\":{\"symbol\":\"old%zu\",\"path\":\"edited.c\"},"
                "\"b\":{\"symbol\":\"other\",\"path\":\"%s\"},\"body_lines\":5}\n",
                i, i == KFG_DUP_PRINT_MAX ? "new.c" : "other.c");
    if (fclose(inv) != 0) return 1;
    FILE *out = lintc_tmpfile();
    if (!out) return 1;
    kfg_report_dup_culprits(path, &ch, out);
    char buf[2048];
    int bad = csr_slurp(out, buf, sizeof buf) != 0;
    if (!bad) {
        char *fresh = strstr(buf, "(new.c)"), *old = strstr(buf, "old0 ");
        bad = kfg_check("added path must precede older matches at the output limit",
                        fresh && old && fresh < old);
        size_t count = 0;
        for (char *p = buf; (p = strstr(p, "dup: ")); p += 5) count++;
        bad |= kfg_check("duplicate output remains bounded", count == KFG_DUP_PRINT_MAX);
    }
    kfg_close(out);
    return bad;
}

static int kfg_dup_culprit_selftest(void)
{
    char dir[4096], path[4352];
    const char *root = env_or("TMPDIR", "test-tmp");
    if (ovf(snprintf(dir, sizeof dir, "%s/z23-kfg-dup-XXXXXX", root), sizeof dir)
        || csr_mkdirs(root) || !mkdtemp(dir))
        return 1;
    int bad = 1;
    if (!ovf(snprintf(path, sizeof path, "%s/inv.jsonl", dir), sizeof path)) {
        static const char k_inv[] =
            "{\"record\":\"inventory\",\"duplicates\":2}\n"
            "{\"record\":\"duplicate\",\"kind\":\"alpha_shape_equal_UNPROVEN\","
            "\"a\":{\"symbol\":\"new_cmp\",\"path\":\"engine/a.c\"},"
            "\"b\":{\"symbol\":\"old_cmp\",\"path\":\"tools/b.c\"},"
            "\"body_tokens\":40,\"body_lines\":9}\n"
            "{\"record\":\"duplicate\",\"kind\":\"normalized_body_equal\","
            "\"a\":{\"symbol\":\"unrelated_a\",\"path\":\"core/x.c\"},"
            "\"b\":{\"symbol\":\"unrelated_b\",\"path\":\"core/y.c\"},"
            "\"body_tokens\":20,\"body_lines\":5}\n";
        FILE *out = lintc_tmpfile();
        if (out && !csr_write(path, k_inv)) {
            static struct kfg_changed ch;
            ch.count = 1;
            snprintf(ch.paths[0], KFG_DUP_PATH_CAP, "%s", "engine/a.c");
            kfg_report_dup_culprits(path, &ch, out);
            bad = kfg_check("dup culprit row for changed file must be printed",
                            kfg_sink_has(out, "dup: new_cmp (engine/a.c) == old_cmp (tools/b.c) [alpha_shape_equal_UNPROVEN, 9L]"));
            bad |= kfg_check("unrelated dup row must be omitted",
                             !kfg_sink_has(out, "unrelated_a"));
            bad |= kfg_dup_limit_selftest(path);
        }
        kfg_close(out);
    }
    rap_rm_rf(dir);
    return bad;
}

int check_kpi_floor_selftest(void)
{
    int rc = 0;
    rc |= kfg_exit_case();
    rc |= kfg_case("code.size_debt", 5, KPI_STATE_PRESENT, 5, 0);
    rc |= kfg_case("code.size_debt", 5, KPI_STATE_PRESENT, 4, 0);
    rc |= kfg_case("code.size_debt", 5, KPI_STATE_PRESENT, 6, 1);
    rc |= kfg_case("cmd.tested", 700, KPI_STATE_PRESENT, 700, 0);
    rc |= kfg_case("cmd.tested", 700, KPI_STATE_PRESENT, 701, 0);
    rc |= kfg_case("cmd.tested", 700, KPI_STATE_PRESENT, 699, 1);
    rc |= kfg_case("cmd.tested", 700, KPI_STATE_UNAVAILABLE, 0, 1);
    rc |= kfg_case("code.size_debt", 0, KPI_STATE_UNAVAILABLE, 0, 1);
    rc |= kfg_tighten_selftest();
    rc |= kfg_dup_culprit_selftest();
    if (rc == 0)
        fputs("check-kpi-floor selftest: PASS — a metric at its floor passes in "
              "both directions; one step worse, or unavailable, refuses and "
              "names the rows\n", stdout);
    return rc;
}
