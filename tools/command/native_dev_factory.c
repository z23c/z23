/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * dev.agent.factory (alias dev.factory): a read-only report of factory waste over a window of the last
 * `hours` (default 48, 1..720). It replaces a host-side script and reads four
 * sources, each overridable by an environment variable for tests:
 *
 *   jobs      ZCL_DEV_FACTORY_JOBS      devbuild job ledger (JSONL)
 *   land      ZCL_DEV_FACTORY_LAND_DIR  outcomes.jsonl and retained land logs
 *   attempts  ZCL_DEV_FACTORY_ATTEMPTS  proof attempt directories
 *   proc      ZCL_DEV_FACTORY_PROC      stands in for /proc (pressure/ files)
 *   verdicts  ZCL_DEV_FACTORY_VERDICTS  durable scheduler suite observations
 *
 * Output (zcl.dev_factory.v1): hours, window_s, jobs{...}, land_outcomes{...},
 * proof_attempts{...}, host{...}. Every source carries source = "ok" or
 * "absent". A malformed line is counted in skipped_lines; a line over
 * FAC_MAX_LINE bytes is counted in oversized_lines and never parsed; more
 * rows than the per-source cap makes that source report "refused_rows" with
 * no statistics, never a silently truncated sample. Percentiles are
 * nearest-rank. Nothing is written.
 *
 * Jobs also report first_job_per_cwd (the earliest ledger row of each cwd,
 * a cold-start proxy, against the rest), cold_build_seconds_estimate (a
 * proxy: first-job run time above the non-first median of its class) and
 * failed_runs_named / failed_runs_unnamed, where a failed run is named only
 * from retained suite observations bound to its unique scheduler unit.
 * These observations can be incomplete and do not establish what caused the
 * job's final exit. Legacy or ambiguous identities remain unnamed. Failed
 * groups also record successful t-fast-exact jobs as later-pass evidence;
 * diagnostic and substring-selected runs do not resolve a failure.
 * cold_t_fast_* counts t-fast and agent-verify runs with cpu_s above 600
 * (cold builds), their run_s total and how many ran without a -j token;
 * warm_t_fast_n counts the rest. */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "command/native_command.h"
#include "command/native_dev_factory_dispatch.h"
#include "command/native_fleet_objectives.h"
#include "dev/dev_proof.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "platform/time_compat.h"
#include "sha3/sha3.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#if !defined(_WIN32)
#include <fcntl.h>
#include <sys/statvfs.h>
#include <unistd.h>
#endif

#define FAC_DEFAULT_HOURS 48
#define FAC_MAX_HOURS 720
#define FAC_MAX_LINE (1u << 20)
#define FAC_MAX_JOBS 200000u
#define FAC_MAX_DETAILS 1024u
#define FAC_MAX_ATTEMPTS 20000u
#define FAC_MAX_GROUPS 64u
#define FAC_DETAIL_BYTES 255u
#define FAC_TOP 8u
#define FAC_LANES 3
#define FAC_PATH 4096u
#define FAC_PAIR 82u
#define FAC_MAX_CWDS 4096u
#define FAC_CWD_SLOTS 8192u
#define FAC_VERDICT_MAX (1u << 16)
#define FAC_NAME 64u
#define FAC_MAX_NAMES 64u
#define FAC_COLD_CPU_S 600.0 /* a test run above this cpu_s is a cold build */

enum fac_class {
    FAC_LAND, FAC_T_FAST, FAC_LINT, FAC_PREPARE, FAC_BUILD, FAC_OTHER,
    FAC_NCLASS
};

static const char *const fac_class_names[FAC_NCLASS] = {
    "land", "t_fast", "lint", "prepare", "build", "other",
};

/* One input source's bookkeeping. */
struct fac_src {
    bool absent;
    bool refused_rows;
    int64_t skipped;
    int64_t oversized;
};

typedef bool (*fac_line_fn)(const char *line, size_t len, void *ctx,
                            struct fac_src *src);

/* ── bounded line reader ─────────────────────────────────────────────────── */

/* Read the rest of an oversized line up to its newline. */
static void fac_drain_line(FILE *fp)
{
    int c;
    do {
        c = fgetc(fp);
    } while (c != EOF && c != '\n');
}

/* Walk `path` line by line. Oversized lines are counted and skipped. The
 * callback returns false to stop (row cap reached). False when the file
 * cannot be opened (src->absent set). */
static bool fac_each_line(const char *path, fac_line_fn fn, void *ctx,
                          struct fac_src *src)
{
    FILE *fp = fopen(path, "r");
    char *buf;
    if (!fp) {
        src->absent = true;
        return false;
    }
    buf = zcl_malloc(FAC_MAX_LINE + 2u, "dev_factory_line");
    if (!buf) {
        (void)fclose(fp);
        src->absent = true;
        return false;
    }
    while (fgets(buf, (int)(FAC_MAX_LINE + 2u), fp)) {
        size_t len = strlen(buf);
        if (len > 0 && buf[len - 1] == '\n')
            buf[--len] = '\0';
        else if (len > FAC_MAX_LINE) {
            src->oversized++;
            fac_drain_line(fp);
            continue;
        }
        if (len > FAC_MAX_LINE) {
            src->oversized++;
            continue;
        }
        if (len == 0)
            continue;
        if (!fn(buf, len, ctx, src))
            break;
    }
    free(buf);
    (void)fclose(fp);
    return true;
}

/* ── small helpers ───────────────────────────────────────────────────────── */

static bool fac_num(const struct json_value *v, double *out)
{
    if (v && v->type == JSON_INT) {
        *out = (double)json_get_int(v);
        return true;
    }
    if (v && v->type == JSON_REAL) {
        *out = json_get_real(v);
        return true;
    }
    return false;
}

static double fac_field(const struct json_value *row, const char *key)
{
    double d = 0;
    return fac_num(json_get(row, key), &d) ? d : 0;
}

static const char *fac_text(const struct json_value *row, const char *key)
{
    const struct json_value *v = json_get(row, key);
    const char *s = v && v->type == JSON_STR ? json_get_str(v) : NULL;
    return s ? s : "";
}

static int fac_cmp_double(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

/* Nearest-rank percentile of a sorted array. */
static double fac_pct(const double *sorted, size_t n, double p)
{
    size_t rank;
    if (n == 0)
        return 0;
    rank = (size_t)(p * (double)n);
    if ((double)rank < p * (double)n)
        rank++;
    if (rank < 1)
        rank = 1;
    return sorted[rank - 1];
}

/* Resolve one source path: the env override, else $HOME/<rel>. */
static bool fac_path(const char *over, const char *rel, char *out, size_t cap)
{
    const char *home;
    int n;
    if (over && over[0])
        n = snprintf(out, cap, "%s", over);
    else if ((home = getenv("HOME")) && home[0])
        n = snprintf(out, cap, "%s/%s", home, rel);
    else
        return false;
    return n > 0 && (size_t)n < cap;
}

static void fac_push_src(struct json_value *obj, const struct fac_src *s)
{
    const char *state = s->absent ? "absent"
                        : s->refused_rows ? "refused_rows" : "ok";
    (void)json_push_kv_str(obj, "source", state);
    (void)json_push_kv_int(obj, "skipped_lines", s->skipped);
    (void)json_push_kv_int(obj, "oversized_lines", s->oversized);
}

/* Attach `child` under `key` and release it. */
static void fac_attach(struct json_value *obj, const char *key,
                       struct json_value *child)
{
    (void)json_push_kv(obj, key, child);
    json_free(child);
}

static void fac_new_obj(struct json_value *v)
{
    json_init(v);
    json_set_object(v);
}

/* Days since 1970-01-01 of a proleptic Gregorian date. */
static int64_t fac_days_from_civil(int64_t y, int64_t m, int64_t d)
{
    int64_t era, yoe, doy, doe;
    y -= m <= 2;
    era = (y >= 0 ? y : y - 399) / 400;
    yoe = y - era * 400;
    doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

/* "YYYY-MM-DDTHH:MM:SS[...]" in UTC to epoch seconds; false when malformed. */
static bool fac_parse_iso(const char *s, int64_t *out)
{
    int y, mo, d, h, mi, se;
    if (!s || sscanf(s, "%4d-%2d-%2dT%2d:%2d:%2d", &y, &mo, &d, &h, &mi,
                     &se) != 6)
        return false;
    if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || se > 60)
        return false;
    *out = fac_days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + se;
    return true;
}

/* ── jobs ────────────────────────────────────────────────────────────────── */

struct fac_job {
    int cls;
    bool lander;
    bool lane_side;
    bool has_tree;
    bool first;    /* earliest ledger row of its cwd */
    bool parallel; /* cmd carries a -j token */
    int rc;
    int64_t seq, ledger_idx, slot; /* slot: first-seen table, -1 untracked */
    size_t cwd_off;                /* cwd starts at key + cwd_off */
    double queued, started, ended, wait_s, run_s, cpu_s;
    char *key; /* tree 0x1f cmd 0x1f cwd */
    char unit[129];
};

struct fac_unit_slot { const char *unit; size_t count; };

/* Earliest (queued, idx) ledger row seen for one cwd, over the whole ledger. */
struct fac_cwd {
    char *cwd;
    double queued;
    int64_t idx;
};

struct fac_jobs {
    struct fac_job *v;
    size_t n, cap;
    double window_start;
    struct fac_cwd *cwds; /* open addressing, FAC_CWD_SLOTS entries */
    size_t ncwds;
    int64_t rows;    /* valid ledger rows, every project */
    bool cwd_cap_hit; /* a cwd could not be tracked (table or path cap) */
    struct fac_unit_slot *units;
    size_t unit_cap;
    char verdict_root[FAC_PATH];
};

static bool fac_unit_valid(const char *s)
{
    if (!s || strlen(s) > 128 || strncmp(s, "devbuild-", 9)) return false;
    s += 9;
    if (*s < '0' || *s > '9') return false;
    while (*s >= '0' && *s <= '9') s++;
    if (*s++ != '-' || *s < '0' || *s > '9') return false;
    while (*s >= '0' && *s <= '9') s++;
    return strcmp(s, ".scope") == 0;
}

/* Saturating increment: a count never wraps. */
static void fac_inc(int64_t *v)
{
    if (*v < INT64_MAX)
        (*v)++;
}

static bool fac_span_has_token(const char *cmd, const char *limit,
                               const char *target)
{
    size_t n = strlen(target);
    while (cmd < limit) {
        while (cmd < limit && (*cmd == ' ' || *cmd == '\t')) cmd++;
        const char *end = cmd;
        while (end < limit && *end != ' ' && *end != '\t') end++;
        if ((size_t)(end - cmd) == n && memcmp(cmd, target, n) == 0)
            return true;
        cmd = end;
    }
    return false;
}

static bool fac_has_token(const char *cmd, const char *target)
{
    return fac_span_has_token(cmd, cmd + strlen(cmd), target);
}

static int fac_classify(const char *cmd)
{
    if (strstr(cmd, "dev land") || strstr(cmd, "dev proof"))
        return FAC_LAND;
    if (strstr(cmd, "t-fast") || fac_has_token(cmd, "agent-verify"))
        return FAC_T_FAST;
    if (strstr(cmd, "lint"))
        return FAC_LINT;
    if (strstr(cmd, "prepare"))
        return FAC_PREPARE;
    if (strncmp(cmd, "make", 4) == 0 || strstr(cmd, " make "))
        return FAC_BUILD;
    return FAC_OTHER;
}

static char *fac_make_key(const char *tree, const char *cmd, const char *cwd)
{
    size_t n = strlen(tree) + strlen(cmd) + strlen(cwd) + 3;
    char *k = zcl_malloc(n, "dev_factory_key");
    if (k)
        (void)snprintf(k, n, "%s\x1f%s\x1f%s", tree, cmd, cwd);
    return k;
}

static bool fac_job_grow(struct fac_jobs *j)
{
    struct fac_job *nv;
    size_t ncap;
    if (j->n < j->cap)
        return true;
    ncap = j->cap ? j->cap * 2 : 1024;
    nv = zcl_realloc(j->v, ncap * sizeof(*nv), "dev_factory_jobs");
    if (!nv)
        return false;
    j->v = nv;
    j->cap = ncap;
    return true;
}

static uint64_t fac_hash(const char *s)
{
    uint64_t h = 1469598103934665603ull;
    for (; *s; s++)
        h = (h ^ (unsigned char)*s) * 1099511628211ull;
    return h;
}

static struct fac_unit_slot *fac_unit_slot(struct fac_jobs *j, const char *unit)
{
    if (!j->units || !unit[0]) return NULL;
    size_t i = (size_t)fac_hash(unit) & (j->unit_cap - 1);
    while (j->units[i].unit && strcmp(j->units[i].unit, unit))
        i = (i + 1) & (j->unit_cap - 1);
    return &j->units[i];
}

/* Index only identities in the selected window; the second pass counts
 * matching rows across the whole captured ledger, including older rows. */
static void fac_unit_index(struct fac_jobs *j)
{
    size_t cap = 16;
    while (cap < j->n * 2 + 2) cap *= 2;
    j->units = zcl_calloc(cap, sizeof(*j->units), "dev_factory_units");
    if (!j->units) return;
    j->unit_cap = cap;
    for (size_t i = 0; i < j->n; ++i) {
        struct fac_unit_slot *slot = fac_unit_slot(j, j->v[i].unit);
        if (slot && !slot->unit) slot->unit = j->v[i].unit;
    }
}

/* Slot of `cwd` in the first-seen table, keeping the earliest (queued, idx)
 * row of each cwd. -1 when it cannot be tracked (empty, too long, table or
 * allocation full); nonempty paths that cannot be tracked set cwd_cap_hit. */
static int64_t fac_cwd_slot(struct fac_jobs *j, const char *cwd, double queued,
                            int64_t idx)
{
    size_t len = strlen(cwd), mask = FAC_CWD_SLOTS - 1, s;
    struct fac_cwd *e;
    if (len == 0)
        return -1;
    if (len >= FAC_PATH) {
        j->cwd_cap_hit = true;
        return -1;
    }
    s = (size_t)fac_hash(cwd) & mask;
    while (j->cwds[s].cwd && strcmp(j->cwds[s].cwd, cwd) != 0)
        s = (s + 1) & mask;
    e = &j->cwds[s];
    if (e->cwd) {
        if (queued < e->queued || (queued == e->queued && idx < e->idx)) {
            e->queued = queued;
            e->idx = idx;
        }
        return (int64_t)s;
    }
    if (j->ncwds < FAC_MAX_CWDS)
        e->cwd = zcl_malloc(len + 1, "dev_factory_cwd");
    if (!e->cwd) {
        j->cwd_cap_hit = true;
        return -1;
    }
    memcpy(e->cwd, cwd, len + 1);
    e->queued = queued;
    e->idx = idx;
    j->ncwds++;
    return (int64_t)s;
}

/* True when a whitespace-separated token of cmd is -j or -j<digits>. */
static bool fac_has_j(const char *cmd)
{
    const char *p = cmd;
    while (*p) {
        const char *t;
        while (*p == ' ' || *p == '\t')
            p++;
        t = p;
        while (*p && *p != ' ' && *p != '\t')
            p++;
        if (p - t >= 2 && t[0] == '-' && t[1] == 'j') {
            if (p - t == 2 || (t[2] >= '0' && t[2] <= '9'))
                return true;
        }
    }
    return false;
}

static void fac_job_fill(struct fac_job *jb, const struct json_value *row,
                         int64_t seq, const char *verdict_root)
{
    const char *cmd = fac_text(row, "cmd");
    const char *cwd = fac_text(row, "cwd");
    const char *tree = fac_text(row, "tree");
    memset(jb, 0, sizeof(*jb));
    jb->slot = -1;
    jb->parallel = fac_has_j(cmd);
    jb->cwd_off = strlen(tree) + strlen(cmd) + 2;
    jb->cls = fac_classify(cmd);
    jb->lander = strstr(cmd, "land drive") || strstr(cmd, "land step");
    jb->lane_side = jb->cls == FAC_LINT && !strstr(cwd, "/dev/land/wt");
    jb->has_tree = tree[0] != '\0';
    jb->rc = (int)fac_field(row, "rc");
    jb->seq = seq;
    jb->queued = fac_field(row, "queued");
    jb->started = fac_field(row, "started");
    jb->ended = fac_field(row, "ended");
    jb->wait_s = fac_field(row, "wait_s");
    jb->run_s = fac_field(row, "run_s");
    jb->cpu_s = fac_field(row, "cpu_s");
    jb->key = fac_make_key(tree, cmd, cwd);
    const char *unit = fac_text(row, "unit");
    if (fac_unit_valid(unit) && verdict_root[0] && !strcmp(fac_text(row, "verdict_root"), verdict_root))
        (void)snprintf(jb->unit, sizeof(jb->unit), "%s", unit);
}

static bool fac_job_line(const char *line, size_t len, void *ctx,
                         struct fac_src *src)
{
    struct fac_jobs *j = ctx;
    struct json_value row;
    double queued;
    int64_t idx, slot;
    json_init(&row);
    if (!json_read(&row, line, len) || row.type != JSON_OBJ ||
        !fac_num(json_get(&row, "queued"), &queued)) {
        src->skipped++;
        json_free(&row);
        return true;
    }
    idx = j->rows;
    fac_inc(&j->rows);
    if (strcmp(fac_text(&row, "project"), "z23") == 0 &&
        queued >= j->window_start) {
        slot = fac_cwd_slot(j, fac_text(&row, "cwd"), queued, idx);
        if (j->n >= FAC_MAX_JOBS) {
            src->refused_rows = true;
            json_free(&row);
            return false;
        }
        if (!fac_job_grow(j)) {
            src->absent = true;
            json_free(&row);
            return false;
        }
        fac_job_fill(&j->v[j->n], &row, (int64_t)j->n, j->verdict_root);
        j->v[j->n].ledger_idx = idx;
        j->v[j->n].slot = slot;
        j->n++;
    }
    json_free(&row);
    return true;
}

/* Second pass: only update cwds needed by the window, from all projects. */
static bool fac_job_history_line(const char *line, size_t len, void *ctx,
                                 struct fac_src *src)
{
    struct fac_jobs *j = ctx;
    struct json_value row;
    double queued;
    (void)src;
    json_init(&row);
    if (!json_read(&row, line, len) || row.type != JSON_OBJ) {
        json_free(&row);
        return true;
    }
    struct fac_unit_slot *unit = fac_unit_slot(j, fac_text(&row, "unit"));
    if (unit && unit->unit && unit->count < SIZE_MAX) unit->count++;
    if (!fac_num(json_get(&row, "queued"), &queued)) { json_free(&row); return true; }
    int64_t idx = j->rows;
    fac_inc(&j->rows);
    const char *cwd = fac_text(&row, "cwd");
    if (cwd[0] && strlen(cwd) < FAC_PATH) {
        size_t mask = FAC_CWD_SLOTS - 1;
        size_t s = (size_t)fac_hash(cwd) & mask;
        while (j->cwds[s].cwd && strcmp(j->cwds[s].cwd, cwd) != 0)
            s = (s + 1) & mask;
        struct fac_cwd *e = &j->cwds[s];
        if (e->cwd && (queued < e->queued ||
                       (queued == e->queued && idx < e->idx))) {
            e->queued = queued;
            e->idx = idx;
        }
    }
    json_free(&row);
    return true;
}

static bool fac_snapshot_line(char *line, size_t len, bool oversized,
                              fac_line_fn fn, void *ctx, struct fac_src *src)
{
    if (oversized) { fac_inc(&src->oversized); return true; }
    return len == 0 || fn(line, len, ctx, src);
}

/* Read exactly the captured byte extent; hash the bytes in each pass. */
static bool fac_snapshot_pass(FILE *fp, long extent, fac_line_fn fn, void *ctx,
                              struct fac_src *src, unsigned char digest[32])
{
    unsigned char chunk[16384];
    char *line = zcl_malloc(FAC_MAX_LINE + 1u, "dev_factory_line");
    if (!line) return false;
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    size_t used = 0;
    bool oversized = false, ok = true;
    long left = extent;
    while (ok && left > 0) {
        size_t want = left < (long)sizeof(chunk) ? (size_t)left : sizeof(chunk);
        size_t got = fread(chunk, 1, want, fp);
        if (got != want) { ok = false; break; }
        sha3_256_write(&hash, chunk, got);
        left -= (long)got;
        for (size_t i = 0; ok && i < got; i++) {
            if (chunk[i] == '\n') {
                line[used] = '\0';
                ok = fac_snapshot_line(line, used, oversized, fn, ctx, src);
                used = 0; oversized = false;
            } else if (used < FAC_MAX_LINE)
                line[used++] = (char)chunk[i];
            else
                oversized = true;
        }
    }
    if (ok && (used || oversized)) {
        line[used] = '\0';
        ok = fac_snapshot_line(line, used, oversized, fn, ctx, src);
    }
    sha3_256_finalize(&hash, digest);
    free(line);
    return ok;
}

/* One open inode and extent; mutation of its prefix fails closed. */
static bool fac_jobs_scan(const char *path, struct fac_jobs *j,
                          struct fac_src *src)
{
    FILE *fp = fopen(path, "rb");
    unsigned char first[32], second[32];
    struct fac_src history = {0};
    if (!fp) return false;
    bool ok = fseek(fp, 0, SEEK_END) == 0;
    long extent = ok ? ftell(fp) : -1;
    ok = extent >= 0 && fseek(fp, 0, SEEK_SET) == 0 &&
         fac_snapshot_pass(fp, extent, fac_job_line, j, src, first);
    if (ok) {
        fac_unit_index(j);
        j->rows = 0;
        ok = fseek(fp, 0, SEEK_SET) == 0 &&
             fac_snapshot_pass(fp, extent, fac_job_history_line, j, &history, second) &&
             memcmp(first, second, sizeof(first)) == 0;
    }
    if (fclose(fp) != 0) ok = false;
    return ok || src->refused_rows;
}

static void fac_jobs_free(struct fac_jobs *j)
{
    for (size_t i = 0; i < j->n; i++)
        free(j->v[i].key);
    free(j->v);
    free(j->units);
    if (j->cwds)
        for (size_t s = 0; s < FAC_CWD_SLOTS; s++)
            free(j->cwds[s].cwd);
    free(j->cwds);
}

/* Mark each window job that is the earliest ledger row of its cwd. */
static void fac_mark_first(struct fac_jobs *j)
{
    for (size_t i = 0; i < j->n; i++) {
        struct fac_job *jb = &j->v[i];
        const struct fac_cwd *e;
        if (jb->slot < 0)
            continue;
        e = &j->cwds[jb->slot];
        jb->first = e->queued == jb->queued && e->idx == jb->ledger_idx;
    }
}

static void fac_class_stats(const struct fac_jobs *j, int cls, double *w,
                            double *r, struct json_value *out)
{
    size_t n = 0;
    int64_t failed = 0;
    double run_sum = 0, cpu_sum = 0;
    for (size_t i = 0; i < j->n; i++) {
        const struct fac_job *jb = &j->v[i];
        if (jb->cls != cls)
            continue;
        w[n] = jb->wait_s;
        r[n] = jb->run_s;
        n++;
        failed += jb->rc != 0;
        run_sum += jb->run_s;
        cpu_sum += jb->cpu_s;
    }
    qsort(w, n, sizeof(*w), fac_cmp_double);
    qsort(r, n, sizeof(*r), fac_cmp_double);
    (void)json_push_kv_int(out, "n", (int64_t)n);
    (void)json_push_kv_real(out, "wait_p50_s", fac_pct(w, n, 0.50));
    (void)json_push_kv_real(out, "wait_p95_s", fac_pct(w, n, 0.95));
    (void)json_push_kv_real(out, "run_p50_s", fac_pct(r, n, 0.50));
    (void)json_push_kv_real(out, "run_sum_s", run_sum);
    (void)json_push_kv_real(out, "cpu_sum_s", cpu_sum);
    (void)json_push_kv_int(out, "failed", failed);
}

static bool fac_classes(const struct fac_jobs *j, struct json_value *out)
{
    double *w = zcl_malloc((j->n + 1) * sizeof(*w), "dev_factory_w");
    double *r = zcl_malloc((j->n + 1) * sizeof(*r), "dev_factory_r");
    bool ok = w && r;
    for (int c = 0; ok && c < FAC_NCLASS; c++) {
        struct json_value one;
        fac_new_obj(&one);
        fac_class_stats(j, c, w, r, &one);
        fac_attach(out, fac_class_names[c], &one);
    }
    free(w);
    free(r);
    return ok;
}

static int fac_cmp_job_queued(const void *a, const void *b)
{
    const struct fac_job *x = a, *y = b;
    if (x->queued != y->queued)
        return x->queued < y->queued ? -1 : 1;
    return (x->seq > y->seq) - (x->seq < y->seq);
}

/* Index of the slot holding `key`, or the empty slot where it belongs. */
static size_t fac_slot(const char *const *tab, size_t mask, const char *key)
{
    size_t i = (size_t)fac_hash(key) & mask;
    while (tab[i] && strcmp(tab[i], key) != 0)
        i = (i + 1) & mask;
    return i;
}

/* Non-land jobs repeating an earlier rc==0 job's (tree, cmd, cwd). */
static int64_t fac_duplicates(struct fac_jobs *j)
{
    size_t cap = 16, mask;
    const char **tab;
    int64_t dup = 0;
    while (cap < j->n * 2 + 2)
        cap *= 2;
    mask = cap - 1;
    tab = zcl_calloc(cap, sizeof(*tab), "dev_factory_dup");
    if (!tab)
        return -1;
    if (j->n > 1)
        qsort(j->v, j->n, sizeof(*j->v), fac_cmp_job_queued);
    for (size_t i = 0; i < j->n; i++) {
        const struct fac_job *jb = &j->v[i];
        size_t s;
        if (jb->cls == FAC_LAND || !jb->has_tree || !jb->key)
            continue;
        s = fac_slot(tab, mask, jb->key);
        dup += tab[s] != NULL;
        if (jb->rc == 0 && !tab[s])
            tab[s] = jb->key;
    }
    free(tab);
    return dup;
}

struct fac_iv {
    double s, e;
};

static int fac_cmp_iv(const void *a, const void *b)
{
    return fac_cmp_double(a, b);
}

/* [started, ended] clipped to the window; false when empty. */
static bool fac_clip(const struct fac_job *jb, double ws, double now,
                     struct fac_iv *iv)
{
    iv->s = jb->started > ws ? jb->started : ws;
    iv->e = jb->ended < now ? jb->ended : now;
    return jb->started > 0 && iv->e > iv->s;
}

/* Union length of the lander jobs' clipped intervals, and the sum of every
 * job's clipped run time. */
static bool fac_busy(const struct fac_jobs *j, double now, double *lander,
                     double *lanes)
{
    struct fac_iv *iv = zcl_malloc((j->n + 1) * sizeof(*iv), "dev_factory_iv");
    size_t n = 0;
    double cur_s = 0, cur_e = 0;
    if (!iv)
        return false;
    *lander = 0;
    *lanes = 0;
    for (size_t i = 0; i < j->n; i++) {
        struct fac_iv one;
        if (!fac_clip(&j->v[i], j->window_start, now, &one))
            continue;
        *lanes += one.e - one.s;
        if (j->v[i].lander)
            iv[n++] = one;
    }
    qsort(iv, n, sizeof(*iv), fac_cmp_iv);
    for (size_t i = 0; i < n; i++) {
        if (i == 0 || iv[i].s > cur_e) {
            *lander += cur_e - cur_s;
            cur_s = iv[i].s;
            cur_e = iv[i].e;
        } else if (iv[i].e > cur_e) {
            cur_e = iv[i].e;
        }
    }
    *lander += n ? cur_e - cur_s : 0;
    free(iv);
    return true;
}

static void fac_lane_lint(const struct fac_jobs *j, struct json_value *out)
{
    struct json_value ll;
    int64_t n = 0, failed = 0;
    for (size_t i = 0; i < j->n; i++) {
        n += j->v[i].lane_side;
        failed += j->v[i].lane_side && j->v[i].rc != 0;
    }
    fac_new_obj(&ll);
    (void)json_push_kv_int(&ll, "n", n);
    (void)json_push_kv_int(&ll, "failed", failed);
    fac_attach(out, "lane_lint", &ll);
}

/* Run times of the window jobs with first == want_first, in class cls (any
 * class when cls < 0), sorted into r. Returns the count and sets *sum. */
static size_t fac_collect_run(const struct fac_jobs *j, bool want_first,
                              int cls, double *r, double *sum)
{
    size_t n = 0;
    *sum = 0;
    for (size_t i = 0; i < j->n; i++) {
        const struct fac_job *jb = &j->v[i];
        if (jb->slot < 0 || jb->first != want_first ||
            (cls >= 0 && jb->cls != cls))
            continue;
        r[n++] = jb->run_s;
        *sum += jb->run_s;
    }
    qsort(r, n, sizeof(*r), fac_cmp_double);
    return n;
}

static void fac_run_emit(struct json_value *out, const char *key,
                         const double *r, size_t n, double sum)
{
    struct json_value one;
    fac_new_obj(&one);
    (void)json_push_kv_int(&one, "n", (int64_t)n);
    (void)json_push_kv_real(&one, "run_p50_s", fac_pct(r, n, 0.50));
    (void)json_push_kv_real(&one, "run_p95_s", fac_pct(r, n, 0.95));
    (void)json_push_kv_real(&one, "run_sum_s", sum);
    fac_attach(out, key, &one);
}

/* The first job per cwd against the rest, by run time. */
static void fac_first_report(const struct fac_jobs *j, double *r, int64_t unknown,
                             struct json_value *out)
{
    struct json_value fp;
    double sum = 0;
    size_t n;
    fac_new_obj(&fp);
    n = fac_collect_run(j, true, -1, r, &sum);
    fac_run_emit(&fp, "first", r, n, sum);
    n = fac_collect_run(j, false, -1, r, &sum);
    fac_run_emit(&fp, "non_first", r, n, sum);
    (void)json_push_kv_int(&fp, "tracked_cwds", (int64_t)j->ncwds);
    (void)json_push_kv_bool(&fp, "cwd_cap_hit", j->cwd_cap_hit);
    (void)json_push_kv_int(&fp, "unknown_jobs", unknown);
    fac_attach(out, "first_job_per_cwd", &fp);
}

/* Proxy for cold-build seconds: each first job's run time above the median
 * run time of the non-first jobs of its class. A first job whose class has
 * no non-first job has no baseline and adds nothing (counted in
 * *unbaselined). */
static double fac_cold_estimate(const struct fac_jobs *j, double *r,
                                int64_t *unbaselined)
{
    double total = 0;
    for (int c = 0; c < FAC_NCLASS; c++) {
        double sum = 0;
        size_t n = fac_collect_run(j, false, c, r, &sum);
        double base = fac_pct(r, n, 0.50);
        for (size_t i = 0; i < j->n; i++) {
            const struct fac_job *jb = &j->v[i];
            if (!jb->first || jb->cls != c)
                continue;
            if (n == 0)
                fac_inc(unbaselined);
            else if (jb->run_s > base)
                total += jb->run_s - base;
        }
    }
    return total;
}

static void fac_push_null(struct json_value *obj, const char *key);

static void fac_first_section(const struct fac_jobs *j, struct json_value *out)
{
    double *r = zcl_malloc((j->n + 1) * sizeof(*r), "dev_factory_first");
    double est;
    int64_t unbaselined = 0, unknown = 0;
    if (!r)
        return;
    for (size_t i = 0; i < j->n; i++)
        if (j->v[i].slot < 0) fac_inc(&unknown);
    fac_first_report(j, r, unknown, out);
    est = fac_cold_estimate(j, r, &unbaselined);
    if (unknown)
        fac_push_null(out, "cold_build_seconds_estimate");
    else
        (void)json_push_kv_real(out, "cold_build_seconds_estimate", est);
    (void)json_push_kv_str(out, "cold_build_basis",
                           unknown ? "incomplete_untracked_cwds" : "proxy");
    (void)json_push_kv_int(out, "cold_build_unbaselined_first_jobs",
                           unbaselined);
    free(r);
}

/* Cold test verification: a t-fast, t-fast-exact or agent-verify run whose
 * cpu_s exceeds FAC_COLD_CPU_S. Reports the count, their total run time, how
 * many ran without -j, and the warm runs at or below the threshold. */
static void fac_cold_section(const struct fac_jobs *j, struct json_value *out)
{
    int64_t cold = 0, serial = 0, warm = 0;
    double run_sum = 0;
    for (size_t i = 0; i < j->n; i++) {
        const struct fac_job *jb = &j->v[i];
        if (jb->cls != FAC_T_FAST)
            continue;
        if (jb->cpu_s > FAC_COLD_CPU_S) {
            fac_inc(&cold);
            run_sum += jb->run_s;
            if (!jb->parallel)
                fac_inc(&serial);
        } else {
            fac_inc(&warm);
        }
    }
    (void)json_push_kv_real(out, "cold_t_fast_cpu_threshold_s",
                            FAC_COLD_CPU_S);
    (void)json_push_kv_int(out, "cold_t_fast_n", cold);
    (void)json_push_kv_real(out, "cold_t_fast_run_s", run_sum);
    (void)json_push_kv_int(out, "cold_t_fast_without_j", serial);
    (void)json_push_kv_int(out, "warm_t_fast_n", warm);
}

/* ── failed runs named by a test verdict ─────────────────────────────────── */

struct fac_name {
    char key[FAC_NAME];
    char unit[129], suite[33];
    int64_t n;
    int64_t last_ended;
    int64_t last_passed;
};

struct fac_verdict {
    int64_t named, unnamed, overflow;
    int64_t named_by_class[FAC_NCLASS], unnamed_by_class[FAC_NCLASS];
    size_t nn;
    struct fac_name names[FAC_MAX_NAMES];
};

static int64_t fac_verdict_time(double ended)
{
    if (!(ended >= 0.0 && ended <= 9007199254740991.0))
        return 0;
    return (int64_t)ended;
}

static struct fac_name *fac_verdict_note(struct fac_verdict *v, const char *name,
                             double ended)
{
    int64_t ended_unix = fac_verdict_time(ended);
    for (size_t i = 0; i < v->nn; i++) {
        if (strcmp(v->names[i].key, name) == 0) {
            fac_inc(&v->names[i].n);
            if (ended_unix > v->names[i].last_ended) {
                v->names[i].last_ended = ended_unix;
                v->names[i].unit[0] = v->names[i].suite[0] = 0;
            }
            return &v->names[i];
        }
    }
    if (v->nn >= FAC_MAX_NAMES) {
        fac_inc(&v->overflow);
        return NULL;
    }
    (void)snprintf(v->names[v->nn].key, sizeof(v->names[v->nn].key), "%s",
                   name);
    v->names[v->nn].n = 1;
    v->names[v->nn].last_ended = ended_unix;
    return &v->names[v->nn++];
}

/* Equal normalized times choose the smallest (unit, suite), independent
 * of ledger and directory order. These identify a receipt, not source. */
static void fac_verdict_reference(struct fac_name *name, const char *unit,
                                  const char *suite)
{
    if (!name) return;
    int order = strcmp(unit, name->unit);
    if (name->unit[0] && (order > 0 ||
        (order == 0 && strcmp(suite, name->suite) >= 0))) return;
    (void)snprintf(name->unit, sizeof(name->unit), "%s", unit);
    (void)snprintf(name->suite, sizeof(name->suite), "%s", suite);
}

static bool fac_group_selector(const char *group, size_t n,
                               char selector[FAC_NAME])
{
    if (n == 0 || n >= FAC_NAME)
        return false;
    for (size_t i = 0; i < n; i++)
        if (!isalnum((unsigned char)group[i]) && group[i] != '_')
            return false;
    (void)snprintf(selector, FAC_NAME, "%.*s", (int)n, group);
    return true;
}

static bool fac_span_contains(const char *cmd, const char *limit,
                              const char *needle)
{
    size_t n = strlen(needle);
    for (; (size_t)(limit - cmd) >= n; cmd++)
        if (memcmp(cmd, needle, n) == 0)
            return true;
    return false;
}

static bool fac_job_command(const struct fac_job *jb, const char **cmd,
                            const char **limit)
{
    if (!jb->key)
        return false;
    const char *sep = strchr(jb->key, '\x1f');
    if (!sep)
        return false;
    *cmd = sep + 1;
    *limit = strchr(*cmd, '\x1f');
    if (!*limit)
        *limit = *cmd + strlen(*cmd);
    return true;
}

static bool fac_exact_pass(const struct fac_job *jb, char selector[FAC_NAME])
{
    const char *cmd, *limit;
    if (jb->rc != 0 || !fac_job_command(jb, &cmd, &limit))
        return false;
    if (fac_span_contains(cmd, limit, "--diagnostic-once") ||
        !fac_span_has_token(cmd, limit, "t-fast-exact"))
        return false;
    while (cmd < limit) {
        while (cmd < limit && (*cmd == ' ' || *cmd == '\t')) cmd++;
        const char *token = cmd;
        while (cmd < limit && *cmd != ' ' && *cmd != '\t') cmd++;
        size_t n = (size_t)(cmd - token);
        if (n > 5 && strncmp(token, "ONLY=", 5) == 0)
            return fac_group_selector(token + 5, n - 5, selector);
    }
    return false;
}

static bool fac_selector_match(const char *selector, const char *name)
{
    static const char *const prefixes[] = {"", "test_", "spec_"};
    char candidate[FAC_NAME];
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        int n = snprintf(candidate, sizeof(candidate), "%s%s", prefixes[i],
                         selector);
        if (n > 0 && (size_t)n < sizeof(candidate) &&
            strcmp(candidate, name) == 0)
            return true;
    }
    return false;
}

static void fac_pass_note(struct fac_verdict *v, const char *selector,
                          double ended)
{
    int64_t ended_unix = fac_verdict_time(ended);
    size_t found = 0, matches = 0;
    for (size_t i = 0; i < v->nn; i++)
        if (fac_selector_match(selector, v->names[i].key)) {
            found = i;
            matches++;
        }
    if (matches == 1 && ended_unix > v->names[found].last_passed)
        v->names[found].last_passed = ended_unix;
}

#if !defined(_WIN32)
static bool fac_private_stat(const struct stat *st, mode_t mode, bool directory)
{
    return (directory ? S_ISDIR(st->st_mode) : S_ISREG(st->st_mode)) &&
        st->st_uid == geteuid() && (st->st_mode & 0777) == mode;
}
#endif

/* Read one bounded regular receipt without following a final symlink. */
static bool fac_verdict_read(DIR *directory, const char *dir, const char *name, struct json_value *doc)
{
    char *buf;
    FILE *fp;
    size_t len = 0;
    bool ok = false;
#if defined(_WIN32)
    char path[FAC_PATH + 200];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
    if (n <= 0 || (size_t)n >= sizeof(path)) return false;
    (void)directory;
    fp = fopen(path, "r");
#else
    (void)dir;
    int fd = openat(dirfd(directory), name, O_RDONLY | O_NOFOLLOW);
    struct stat st;
    if (fd < 0) return false;
    if (fstat(fd, &st) != 0 || !fac_private_stat(&st, 0600, false)) { close(fd); return false; }
    fp = fdopen(fd, "r");
    if (!fp) close(fd);
#endif
    if (!fp)
        return false;
    buf = zcl_malloc(FAC_VERDICT_MAX + 1u, "dev_factory_verdict");
    if (buf) {
        len = fread(buf, 1, FAC_VERDICT_MAX + 1u, fp);
        if (len <= FAC_VERDICT_MAX && !ferror(fp) && feof(fp)) {
            json_init(doc);
            ok = json_read(doc, buf, len) && doc->type == JSON_OBJ;
            if (!ok)
                json_free(doc);
        }
        free(buf);
    }
    (void)fclose(fp);
    return ok;
}

/* Note each non-empty string of failed_groups; true when there was one. */
static bool fac_verdict_names(const struct json_value *doc,
                              struct fac_verdict *v)
{
    const struct json_value *arr = json_get(doc, "failed_groups");
    bool any = false;
    if (!arr || arr->type != JSON_ARR)
        return false;
    for (size_t i = 0; i < json_size(arr); i++) {
        const struct json_value *s = json_at(arr, i);
        const char *name = s && s->type == JSON_STR ? json_get_str(s) : NULL;
        if (name && name[0]) {
            fac_verdict_reference(fac_verdict_note(v, name, 0),
                                  fac_text(doc, "unit"), fac_text(doc, "suite"));
            any = true;
        }
    }
    return any;
}

/* Only a uniquely bound job can contribute observed suite failures. */
static bool fac_suite_name(const char *name)
{
    if (strlen(name) != 37 || strcmp(name + 32, ".json")) return false;
    for (size_t i = 0; i < 32; ++i)
        if (!((name[i] >= '0' && name[i] <= '9') ||
              (name[i] >= 'a' && name[i] <= 'f'))) return false;
    return true;
}

static bool fac_unit_counts_valid(const struct json_value *doc)
{
    const struct json_value *total = json_get(doc, "groups_total"), *ran = json_get(doc, "groups_ran");
    const struct json_value *cached = json_get(doc, "groups_cached"), *failed = json_get(doc, "groups_failed");
    if (!total || total->type != JSON_INT || !ran || ran->type != JSON_INT ||
        !cached || cached->type != JSON_INT || !failed || failed->type != JSON_INT) return false;
    int64_t t = json_get_int(total), r = json_get_int(ran), c = json_get_int(cached), f = json_get_int(failed);
    return t >= 0 && r >= 0 && c >= 0 && f >= 0 && f <= r && r <= t && c <= t - r;
}

static bool fac_unit_groups_valid(const struct json_value *doc)
{
    const struct json_value *groups = json_get(doc, "failed_groups");
    const struct json_value *failed = json_get(doc, "groups_failed");
    const struct json_value *truncated = json_get(doc, "failed_groups_truncated");
    if (!fac_unit_counts_valid(doc) || !groups || groups->type != JSON_ARR || !failed || failed->type != JSON_INT ||
        !truncated || truncated->type != JSON_BOOL) return false;
    if (json_get_int(failed) < 0 || (uint64_t)json_get_int(failed) < json_size(groups) ||
        json_get_bool(truncated) != ((uint64_t)json_get_int(failed) > json_size(groups))) return false;
    for (size_t i = 0; i < json_size(groups); ++i) {
        const struct json_value *g = json_at(groups, i);
        if (!g || g->type != JSON_STR || !json_get_str(g)[0]) return false;
    }
    return true;
}

static bool fac_unit_doc_valid(const struct json_value *doc, const char *unit, const char *name)
{
    const char *schema = fac_text(doc, "schema"), *actual = fac_text(doc, "unit"), *suite = fac_text(doc, "suite");
    return !strcmp(schema, "zcl.test_verdict.v1") && !strcmp(actual, unit) &&
        strlen(suite) == 32 && !strncmp(suite, name, 32) && fac_unit_groups_valid(doc);
}

static bool fac_unit_read_one(DIR *directory, const char *dir, const char *name, const char *unit,
                              struct fac_verdict *found, bool *any)
{
    struct json_value doc;
    if (!fac_verdict_read(directory, dir, name, &doc)) return false;
    bool ok = fac_unit_doc_valid(&doc, unit, name);
    if (ok && fac_verdict_names(&doc, found)) *any = true;
    json_free(&doc);
    return ok;
}

#if !defined(_WIN32)
static bool fac_private_root(const char *root)
{
    struct stat st; char canonical[FAC_PATH];
    return lstat(root, &st) == 0 && fac_private_stat(&st, 0700, true) &&
        realpath(root, canonical) && !strcmp(root, canonical);
}
#endif

static DIR *fac_unit_open(const struct fac_job *jb, const char *root, char *dir, size_t cap)
{
    int n = snprintf(dir, cap, "%s/%s", root, jb->unit);
    if (!root[0] || n <= 0 || (size_t)n >= cap) return NULL;
#if !defined(_WIN32)
    struct stat st;
    if (!fac_private_root(root)) return NULL;
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (fd < 0) return NULL;
    if (fstat(fd, &st) != 0 || !fac_private_stat(&st, 0700, true)) { close(fd); return NULL; }
    DIR *d = fdopendir(fd);
    if (!d) close(fd);
    return d;
#else
    return opendir(dir);
#endif
}

static bool fac_unit_verdicts(const struct fac_job *jb, const char *root, struct fac_verdict *found)
{
    char dir[FAC_PATH + 160];
    DIR *d = fac_unit_open(jb, root, dir, sizeof(dir));
    if (!d) return false;
    bool ok = true, any = false; size_t count = 0;
    struct dirent *ent;
    for (;;) {
        errno = 0; ent = readdir(d);
        if (!ent) { if (errno) ok = false; break; }
        if (ent->d_name[0] == '.') continue;
        if (++count > 64 || !fac_suite_name(ent->d_name)) { ok = false; break; }
        if (!fac_unit_read_one(d, dir, ent->d_name, jb->unit, found, &any)) { ok = false; break; }
    }
    if (closedir(d) != 0) ok = false;
    return ok && any;
}

static void fac_verdict_job(struct fac_jobs *jobs, const struct fac_job *jb, struct fac_verdict *v)
{
    bool named = false;
    if (jb->rc == 0)
        return;
    struct fac_unit_slot *slot = fac_unit_slot(jobs, jb->unit);
    struct fac_verdict *found = zcl_calloc(1, sizeof(*found), "dev_factory_unit_verdict");
    if (slot && slot->count == 1 && found && fac_unit_verdicts(jb, jobs->verdict_root, found)) {
        for (size_t i = 0; i < found->nn; ++i) {
            struct fac_name *name = fac_verdict_note(v, found->names[i].key, jb->ended);
            int64_t ended = fac_verdict_time(jb->ended);
            if (name && ended > 0 && ended == name->last_ended)
                fac_verdict_reference(name, jb->unit, found->names[i].suite);
        }
        if (found->overflow) fac_inc(&v->overflow);
        named = true;
    }
    free(found);
    if (named) {
        fac_inc(&v->named);
        fac_inc(&v->named_by_class[jb->cls]);
    } else {
        fac_inc(&v->unnamed);
        fac_inc(&v->unnamed_by_class[jb->cls]);
    }
}

static void fac_verdict_coverage(const struct fac_verdict *v,
                                  struct json_value *out)
{
    struct json_value classes;
    fac_new_obj(&classes);
    for (int c = 0; c < FAC_NCLASS; c++) {
        struct json_value one;
        fac_new_obj(&one);
        (void)json_push_kv_int(&one, "named", v->named_by_class[c]);
        (void)json_push_kv_int(&one, "unnamed", v->unnamed_by_class[c]);
        fac_attach(&classes, fac_class_names[c], &one);
    }
    fac_attach(out, "failed_runs_by_class", &classes);
    (void)json_push_kv_str(out, "failed_group_attribution_basis",
                           "observed_unit_bound_verdicts_incomplete");
}

static int fac_cmp_name(const void *a, const void *b)
{
    const struct fac_name *x = a, *y = b;
    if (x->n != y->n)
        return x->n > y->n ? -1 : 1;
    return strcmp(x->key, y->key);
}

static void fac_failed_section(struct fac_jobs *j, struct json_value *out)
{
    struct fac_verdict *v = zcl_calloc(1, sizeof(*v), "dev_factory_verdicts");
    struct json_value names;
    size_t shown;
    if (!v)
        return;
    for (size_t i = 0; i < j->n; i++)
        fac_verdict_job(j, &j->v[i], v);
    for (size_t i = 0; i < j->n; i++) {
        char name[FAC_NAME];
        if (fac_exact_pass(&j->v[i], name))
            fac_pass_note(v, name, j->v[i].ended);
    }
    (void)json_push_kv_int(out, "failed_runs_named", v->named);
    (void)json_push_kv_int(out, "failed_runs_unnamed", v->unnamed);
    fac_verdict_coverage(v, out);
    qsort(v->names, v->nn, sizeof(*v->names), fac_cmp_name);
    json_init(&names);
    json_set_array(&names);
    shown = v->nn < FAC_TOP ? v->nn : FAC_TOP;
    for (size_t i = 0; i < shown; i++) {
        struct json_value row;
        fac_new_obj(&row);
        (void)json_push_kv_str(&row, "group", v->names[i].key);
        (void)json_push_kv_int(&row, "n", v->names[i].n);
        (void)json_push_kv_int(&row, "last_ended_unix",
                               v->names[i].last_ended);
        /* Unknown recency has no claimed latest receipt. */
        if (v->names[i].unit[0]) {
            (void)json_push_kv_str(&row, "last_failure_unit", v->names[i].unit);
            (void)json_push_kv_str(&row, "last_failure_suite", v->names[i].suite);
        }
        (void)json_push_kv_int(&row, "last_passed_unix",
                               v->names[i].last_passed);
        (void)json_push_kv_bool(&row, "passed_after_failure",
                                v->names[i].last_ended > 0 &&
                                v->names[i].last_passed > v->names[i].last_ended);
        (void)json_push_back(&names, &row);
        json_free(&row);
    }
    fac_attach(out, "failed_groups", &names);
    (void)json_push_kv_int(out, "failed_groups_overflow", v->overflow);
    free(v);
}

static void fac_jobs_report(struct fac_jobs *j, double now, double window_s,
                            struct json_value *out)
{
    struct json_value classes;
    double lander = 0, lanes = 0;
    (void)json_push_kv_int(out, "total", (int64_t)j->n);
    fac_new_obj(&classes);
    (void)fac_classes(j, &classes);
    fac_attach(out, "classes", &classes);
    /* Unit index borrows strings in j->v, so consume it before duplicates
     * sorts that array. */
    fac_failed_section(j, out);
    (void)json_push_kv_int(out, "duplicates", fac_duplicates(j));
    if (fac_busy(j, now, &lander, &lanes)) {
        (void)json_push_kv_real(out, "lander_busy_pct",
                                lander * 100.0 / window_s);
        (void)json_push_kv_real(out, "lanes_busy_pct",
                                lanes * 100.0 / (FAC_LANES * window_s));
    }
    fac_lane_lint(j, out);
    fac_first_section(j, out);
    fac_cold_section(j, out);
}

static void fac_jobs_section(double now, double window_s,
                             struct json_value *out)
{
    struct fac_jobs j = {0};
    struct fac_src src = {0};
    char path[FAC_PATH];
    j.window_start = now - window_s;
    if (!fac_path(getenv("ZCL_DEV_FACTORY_VERDICTS"), ".local/state/development/test-verdicts",
                  j.verdict_root, sizeof(j.verdict_root)) || j.verdict_root[0] != '/')
        j.verdict_root[0] = 0;
    j.cwds = zcl_calloc(FAC_CWD_SLOTS, sizeof(*j.cwds), "dev_factory_cwds");
    if (!j.cwds ||
        !fac_path(getenv("ZCL_DEV_FACTORY_JOBS"),
                  ".local/state/development/devbuild.jobs.jsonl", path,
                  sizeof(path)))
        src.absent = true;
    else
        if (!fac_jobs_scan(path, &j, &src)) src.absent = true;
    fac_push_src(out, &src);
    if (!src.absent && !src.refused_rows) {
        fac_mark_first(&j);
        fac_jobs_report(&j, now, window_s, out);
    }
    fac_jobs_free(&j);
}

/* ── land outcomes ───────────────────────────────────────────────────────── */

struct fac_detail {
    char text[FAC_DETAIL_BYTES + 1];
    int64_t n;
};

struct fac_att {
    char id[65];
    bool test_known;
    char pair[FAC_PAIR];
    char key[64];
    bool real;
    bool early_failure;
    bool cpu_known;
    int64_t test_ms, lock_ms;
    double cpu_ms;
};
struct fac_atts {
    struct fac_att *v;
    size_t n;
    bool refused;
};
/* One sample per terminal row for task stages and per retained attempt for
 * execution stages. The claim snapshot survives lease retirement. Never
 * infer a proof match from the tree or a shared commit pair. */
enum fac_stage {
    FAC_CLAIM_SUBMIT, FAC_QUEUE, FAC_PUBLICATION, FAC_CONTEXT, FAC_INFERENCE,
    FAC_REVIEW, FAC_BYTES, FAC_INPUT, FAC_CACHED, FAC_OUTPUT,
    FAC_ATTEMPT, FAC_TEST, FAC_CPU, FAC_STAGES
};
static const char *const fac_stage_names[FAC_STAGES] = {
    "claim_to_submit", "queue", "claim_to_publication", "context", "inference",
    "review", "context_bytes", "input_tokens", "cached_input_tokens", "output_tokens",
    "attempt", "proof_test", "proof_cpu"
};

struct fac_samples {
    double values[FAC_MAX_ATTEMPTS];
    size_t n;
    double sum;
};

struct fac_reference {
    char id[65];
    size_t matches;
    double test_us, cpu_us;
};

#define FAC_ID_SLOTS (4u * FAC_MAX_ATTEMPTS)
struct fac_chain {
    struct fac_chain *parent;
    int64_t known, total, retries;
};

struct fac_lifecycle {
    struct fac_chain chains[FAC_MAX_ATTEMPTS];
    struct { char id[128]; bool submission; struct fac_chain *chain; } seen[FAC_ID_SLOTS];
    size_t nseen;
    struct fac_reference refs[FAC_MAX_ATTEMPTS];
    size_t nrefs;
    struct fac_samples stage[FAC_STAGES];
    int64_t outcomes, attempts, retries, omitted;
    bool overflow;
};

static void fac_sample(struct fac_lifecycle *l, enum fac_stage stage, double value)
{
    struct fac_samples *s = &l->stage[stage];
    if (s->n >= FAC_MAX_ATTEMPTS) {
        l->overflow = true;
        return;
    }
    s->values[s->n++] = value;
    s->sum += value;
}

static void fac_span(struct fac_lifecycle *l, enum fac_stage stage,
                     const struct json_value *v, const char *begin, const char *end)
{
    const struct json_value *a = json_get(v, begin), *b = json_get(v, end);
    if (a && b && a->type == JSON_INT && b->type == JSON_INT &&
        json_get_int(a) > 0 && json_get_int(b) >= json_get_int(a))
        fac_sample(l, stage, (double)(json_get_int(b) - json_get_int(a)));
}

static int fac_cmp_proof(const void *a, const void *b)
{
    return strcmp(((const struct fac_reference *)a)->id, ((const struct fac_reference *)b)->id);
}

/* Terminal rows are cumulative snapshots. Link overlapping histories by ID
 * and use the inherited submission time for disjoint, trimmed snapshots. */
static struct fac_chain *fac_chain_root(struct fac_chain *c)
{
    while (c->parent) {
        if (c->parent->parent) c->parent = c->parent->parent;
        c = c->parent;
    }
    return c;
}

static bool fac_link(struct fac_lifecycle *l, struct fac_chain *c, const char *id, bool submission)
{
    size_t slot = (fac_hash(id) ^ (unsigned)submission) % FAC_ID_SLOTS;
    while (l->seen[slot].chain) {
        if (l->seen[slot].submission == submission && !strcmp(l->seen[slot].id, id)) {
            struct fac_chain *prior = fac_chain_root(l->seen[slot].chain);
            if (prior != c) {
                prior->parent = c;
                c->known += prior->known;
                if (prior->total > c->total) c->total = prior->total;
                if (prior->retries > c->retries) c->retries = prior->retries;
            }
            return false;
        }
        slot = (slot + 1) % FAC_ID_SLOTS;
    }
    if (l->nseen >= 2 * FAC_MAX_ATTEMPTS || strlen(id) >= sizeof(l->seen[slot].id)) {
        l->overflow = true;
        return false;
    }
    l->nseen++;
    l->seen[slot].chain = c;
    l->seen[slot].submission = submission;
    memcpy(l->seen[slot].id, id, strlen(id) + 1);
    return true;
}

static void fac_execution(struct fac_lifecycle *l, struct fac_chain *c, const struct json_value *v)
{
    const char *attempt = fac_text(v, "attempt_id");
    if (*attempt && !fac_link(l, c, attempt, false)) return;
    c->known++;
    if (!*attempt) return;
    fac_span(l, FAC_ATTEMPT, v, "attempt_started_unix_us", "attempt_finished_unix_us");
    const char *id = fac_text(v, "proof_attempt_id");
    if (strlen(id) != 64) return;
    if (l->nrefs == FAC_MAX_ATTEMPTS) l->overflow = true;
    else memcpy(l->refs[l->nrefs++].id, id, 65);
}

static void fac_link_submission(struct fac_lifecycle *l, struct fac_chain *c,
                                const struct json_value *v)
{
    long long submitted = json_get_int(json_get(v, "first_submitted_unix_us"));
    if (submitted > 0) {
        const char *task = fac_text(v, "task_id");
        if (!*task) return;
        unsigned char digest[32];
        char hex[65], key[128];
        zcl_sha3_256((const unsigned char *)task, strlen(task), digest);
        zcl_hex_encode(digest, sizeof(digest), hex);
        int n = snprintf(key, sizeof(key), "@%lld:%s", submitted, hex);
        if (n > 0 && (size_t)n < sizeof(key)) (void)fac_link(l, c, key, true);
        else l->overflow = true;
    }
}

static void fac_executions(struct fac_lifecycle *l, const struct json_value *v)
{
    if (l->outcomes > FAC_MAX_ATTEMPTS) {
        l->overflow = true;
        return;
    }
    struct fac_chain *c = &l->chains[l->outcomes - 1];
    const struct json_value *past = json_get(v, "attempts");
    int64_t retries = json_get_int(json_get(v, "retry_count"));
    if (retries < 0 || retries > INT32_MAX) retries = 0;
    int64_t retained = past && past->type == JSON_ARR ? (int64_t)past->num_children : 0;
    int64_t omitted = json_get_int(json_get(v, "attempts_omitted"));
    if (omitted < 0 || omitted > retries) omitted = 0;
    if (retries - retained > omitted) omitted = retries - retained;
    c->total = omitted + retained + 1;
    c->retries = retries;
    const struct json_value *first = retained ? &past->children[0] : v;
    if (retries == retained && *fac_text(first, "previous_attempt_id")) c->retries++;

    fac_link_submission(l, c, v);
    for (int64_t i = 0; i < retained; i++) fac_execution(l, c, &past->children[i]);
    fac_execution(l, c, v);
}

static void fac_lifecycle_row(struct fac_lifecycle *l, const struct json_value *row, bool landed)
{
    const struct json_value *v = json_get(row, "lifecycle");
    l->outcomes++;
    fac_executions(l, v);
    fac_span(l, FAC_QUEUE, v, "first_submitted_unix_us", "first_started_unix_us");
    if (!*fac_text(v, "task_id") || !*fac_text(v, "attempt_id")) return;
    fac_span(l, FAC_CLAIM_SUBMIT, v, "claim_started_unix_us", "first_submitted_unix_us");
    if (landed) fac_span(l, FAC_PUBLICATION, v, "claim_started_unix_us", "attempt_finished_unix_us");
    const char *fields[] = {"context_elapsed_us", "inference_elapsed_us", "review_elapsed_us",
                            "context_bytes", "input_tokens", "cached_input_tokens", "output_tokens"};
    for (int i = FAC_CONTEXT; i <= FAC_OUTPUT; i++) {
        const struct json_value *n = json_get(v, fields[i - FAC_CONTEXT]);
        const char *reviewed = fac_text(v, "reviewed_candidate_id");
        if (i == FAC_REVIEW && *reviewed && strcmp(reviewed, fac_text(v, "candidate_id"))) continue;
        if (n && n->type == JSON_INT && json_get_int(n) >= 0)
            fac_sample(l, i, (double)json_get_int(n));
    }
}

static void fac_stage_report(struct fac_samples *s, int64_t total, int i, struct json_value *out)
{
    struct json_value row;
    fac_new_obj(&row);
    bool count = i >= FAC_BYTES && i <= FAC_OUTPUT;
    (void)json_push_kv_int(&row, "observed_count", (int64_t)s->n);
    (void)json_push_kv_int(&row, "missing_count", total - (int64_t)s->n);
    const char *keys[] = {count ? "p50" : "p50_us", count ? "p95" : "p95_us",
                          count ? "mean" : "mean_us"};
    if (s->n) {
        qsort(s->values, s->n, sizeof(double), fac_cmp_double);
        (void)json_push_kv_real(&row, keys[0], (s->values[(s->n-1)/2] + s->values[s->n/2]) / 2);
        (void)json_push_kv_real(&row, keys[1], fac_pct(s->values, s->n, .95));
        (void)json_push_kv_real(&row, keys[2], s->sum / (double)s->n);
    } else for (int k = 0; k < 3; k++) fac_push_null(&row, keys[k]);
    if (i == FAC_CPU && s->n) (void)json_push_kv_real(&row, "total_cpu_us", s->sum);
    else if (!count) fac_push_null(&row, "total_cpu_us");
    fac_attach(out, fac_stage_names[i], &row);
}

struct fac_outcomes {
    struct fac_lifecycle life;
    double window_start;
    int64_t counts[5]; /* landed failed conflict cancelled other */
    struct fac_detail details[FAC_MAX_DETAILS];
    size_t ndetails;
    int64_t detail_overflow;
};

static const char *const fac_states[4] = {"landed", "failed", "conflict",
                                          "cancelled"};

static int fac_state_index(const char *state)
{
    for (int i = 0; i < 4; i++)
        if (strcmp(state, fac_states[i]) == 0)
            return i;
    return 4;
}

/* First FAC_DETAIL_BYTES bytes of `s`, backed off to a UTF-8 boundary. */
static void fac_cut_detail(const char *s, char *out)
{
    size_t len = strlen(s);
    if (len > FAC_DETAIL_BYTES) {
        len = FAC_DETAIL_BYTES;
        while (len > 0 && ((unsigned char)s[len] & 0xC0) == 0x80)
            len--;
    }
    memcpy(out, s, len);
    out[len] = '\0';
}

static void fac_note_detail(struct fac_outcomes *o, const char *detail)
{
    char cut[FAC_DETAIL_BYTES + 1];
    fac_cut_detail(detail, cut);
    for (size_t i = 0; i < o->ndetails; i++) {
        if (strcmp(o->details[i].text, cut) == 0) {
            o->details[i].n++;
            return;
        }
    }
    if (o->ndetails >= FAC_MAX_DETAILS) {
        o->detail_overflow++;
        return;
    }
    memcpy(o->details[o->ndetails].text, cut, sizeof(cut));
    o->details[o->ndetails].n = 1;
    o->ndetails++;
}

static bool fac_outcome_line(const char *line, size_t len, void *ctx,
                             struct fac_src *src)
{
    struct fac_outcomes *o = ctx;
    struct json_value row;
    int64_t ts;
    int idx;
    json_init(&row);
    if (!json_read(&row, line, len) || row.type != JSON_OBJ ||
        !fac_parse_iso(fac_text(&row, "ts"), &ts)) {
        src->skipped++;
        json_free(&row);
        return true;
    }
    if ((double)ts >= o->window_start) {
        idx = fac_state_index(fac_text(&row, "state"));
        o->counts[idx]++;
        fac_lifecycle_row(&o->life, &row, idx == 0);
        if (idx != 0) {
            char capability[256];
            fac_note_detail(o, zcl_objectives_capability_failure_key(
                                   &row, capability, sizeof(capability))
                               ? capability : fac_text(&row, "detail"));
        }
    }
    json_free(&row);
    return true;
}

static int fac_cmp_detail(const void *a, const void *b)
{
    const struct fac_detail *x = a, *y = b;
    if (x->n != y->n)
        return x->n > y->n ? -1 : 1;
    return strcmp(x->text, y->text);
}

static void fac_outcomes_report(struct fac_outcomes *o, struct json_value *out)
{
    struct json_value counts, top;
    size_t shown;
    fac_new_obj(&counts);
    for (int i = 0; i < 4; i++)
        (void)json_push_kv_int(&counts, fac_states[i], o->counts[i]);
    (void)json_push_kv_int(&counts, "other", o->counts[4]);
    fac_attach(out, "counts", &counts);
    qsort(o->details, o->ndetails, sizeof(*o->details), fac_cmp_detail);
    json_init(&top);
    json_set_array(&top);
    shown = o->ndetails < FAC_TOP ? o->ndetails : FAC_TOP;
    for (size_t i = 0; i < shown; i++) {
        struct json_value row;
        fac_new_obj(&row);
        (void)json_push_kv_str(&row, "detail", o->details[i].text);
        (void)json_push_kv_int(&row, "n", o->details[i].n);
        (void)json_push_back(&top, &row);
        json_free(&row);
    }
    fac_attach(out, "top_non_landed", &top);
    (void)json_push_kv_int(out, "detail_overflow", o->detail_overflow);
    struct json_value life;
    for (int64_t i = 0; i < o->life.outcomes && i < FAC_MAX_ATTEMPTS; i++) {
        const struct fac_chain *c = &o->life.chains[i];
        if (c->parent) continue;
        int64_t missing = c->total > c->known ? c->total - c->known : 0;
        o->life.retries += c->retries;
        o->life.omitted += missing;
        o->life.attempts += c->known + missing;
    }
    fac_new_obj(&life);
    (void)json_push_kv_int(&life, "failure_count", o->counts[1] + o->counts[2]);
    (void)json_push_kv_int(&life, "retry_count", o->life.retries);
    (void)json_push_kv_int(&life, "attempts_omitted", o->life.omitted);
    (void)json_push_kv_int(&life, "publication_count", o->counts[0]);
    (void)json_push_kv_bool(&life, "overflow", o->life.overflow);
    if (!o->life.overflow)
        for (int i = 0; i < FAC_STAGES; i++)
            fac_stage_report(&o->life.stage[i], i < FAC_ATTEMPT ? o->life.outcomes : o->life.attempts, i, &life);
    fac_attach(out, "lifecycle", &life);
}

static void fac_attempts_window(double ws, struct fac_lifecycle *life, struct json_value *out);

static void fac_outcomes_section(double now, double window_s,
                                 struct json_value *attempts, struct json_value *out)
{
    struct fac_outcomes *o = zcl_calloc(1, sizeof(*o), "dev_factory_outcomes");
    struct fac_src src = {0};
    char dir[FAC_PATH], path[FAC_PATH + 32];
    if (!o) {
        fac_attempts_window(now - window_s, NULL, attempts);
        src.absent = true;
        fac_push_src(out, &src);
        return;
    }
    o->window_start = now - window_s;
    if (!fac_path(getenv("ZCL_DEV_FACTORY_LAND_DIR"), ".local/state/z23/dev/land", dir,
                  sizeof(dir)) ||
        snprintf(path, sizeof(path), "%s/outcomes.jsonl", dir) >=
            (int)sizeof(path))
        src.absent = true;
    else
        (void)fac_each_line(path, fac_outcome_line, o, &src);
    fac_push_src(out, &src);
    fac_attempts_window(o->window_start, &o->life, attempts);
    if (!src.absent)
        fac_outcomes_report(o, out);
    free(o);
}

/* ── proof attempts ──────────────────────────────────────────────────────── */


struct fac_group {
    char key[64];
    int64_t n, cpu_unknown, test_ms, lock_max, lock_sum;
    double cpu_ms;
};

struct fac_phase_ctx {
    char id[65], leaf[256];
    bool test_known, saw_binding;
    bool saw_test, saw_lint;
    bool self_known, children_known, self_bad, children_bad;
    int64_t test_ms, self_ms, children_ms, lock_ms;
};

static int64_t fac_token_int(const char *tok)
{
    return (int64_t)strtoll(tok, NULL, 10);
}

static bool fac_cpu_token(const char *tok, int64_t *out)
{
    char *end;
    errno = 0;
    long long value = strtoll(tok, &end, 10);
    if (end == tok || *end != '\0' || errno == ERANGE || value < 0)
        return false;
    *out = (int64_t)value;
    return true;
}

/* One key=value token of a phases line. */
static void fac_phase_token(const char *tok, bool is_test,
                            struct fac_phase_ctx *p)
{
    if (is_test && strncmp(tok, "elapsed_ms=", 11) == 0)
        p->test_known = fac_cpu_token(tok + 11, &p->test_ms);
    else if (strncmp(tok, "lint_wall_ms=", 13) == 0)
        p->saw_lint = true;
    else if (strncmp(tok, "proof_cpu_self_ms=", 18) == 0) {
        p->self_known = fac_cpu_token(tok + 18, &p->self_ms);
        p->self_bad |= !p->self_known;
    } else if (strncmp(tok, "proof_cpu_children_ms=", 22) == 0) {
        p->children_known = fac_cpu_token(tok + 22, &p->children_ms);
        p->children_bad |= !p->children_known;
    } else if (strncmp(tok, "queue_lock_wait_ms=", 19) == 0)
        p->lock_ms = fac_token_int(tok + 19);
}

static bool fac_phase_is_test(const char *line)
{
    const char *p = line;
    while ((p = strstr(p, "step=test")) != NULL) {
        if ((p == line || strchr(" \t\r\n", p[-1])) &&
            (p[9] == '\0' || strchr(" \t\r\n", p[9])))
            return true;
        p += 9;
    }
    return false;
}

static bool fac_phase_line(const char *line, size_t len, void *ctx,
                           struct fac_src *src)
{
    struct fac_phase_ctx *p = ctx;
    char *copy = zcl_malloc(len + 1, "dev_factory_phase");
    char *save = NULL;
    bool is_test;
    (void)src;
    if (!copy)
        return false;
    memcpy(copy, line, len + 1);
    is_test = fac_phase_is_test(line);
    if (!strncmp(line, "step=attempt ", 13)) {
        char local[65], base[65], pair[132];
        int end = 0;
        if (p->saw_binding || sscanf(line, "step=attempt proof_attempt_id=%64[0-9a-f] attempt=%255s local=%64[0-9a-f] base=%64[0-9a-f]%n",
                                    p->id, p->leaf, local, base, &end) != 4 || line[end] || strlen(p->id) != 64 ||
            (strlen(local) != 40 && strlen(local) != 64) || strlen(base) != strlen(local) ||
            snprintf(pair, sizeof(pair), "%s-%s.", local, base) <= 0 ||
            strncmp(pair, p->leaf, strlen(pair))) p->id[0] = 0;
        p->saw_binding = true;
    }
    p->saw_test = p->saw_test || is_test;
    for (char *t = strtok_r(copy, " \t\r", &save); t;
         t = strtok_r(NULL, " \t\r", &save))
        fac_phase_token(t, is_test, p);
    free(copy);
    return true;
}

static bool fac_selection_line(const char *line, size_t len, void *ctx,
                               struct fac_src *src)
{
    char *key = ctx;
    const char *sel = strstr(line, "test_selection=");
    const char *reason;
    char word[24] = "", why[40] = "unknown";
    (void)len;
    (void)src;
    if (!sel || key[0])
        return true;
    (void)sscanf(sel + 15, "%23s", word);
    reason = strstr(line, "reason=");
    if (reason)
        (void)sscanf(reason + 7, "%39s", why);
    if (strcmp(word, "exact") == 0)
        (void)snprintf(key, 64, "exact");
    else
        (void)snprintf(key, 64, "universal:%s", why);
    return true;
}

/* The selection key of an attempt dir, "unknown" when it has no log. */
static void fac_selection(const char *adir, char *key)
{
    char logs[FAC_PATH + 8], path[FAC_PATH + 320];
    struct fac_src ignore = {0};
    DIR *d;
    struct dirent *e;
    key[0] = '\0';
    if (snprintf(logs, sizeof(logs), "%s/logs", adir) >= (int)sizeof(logs))
        return;
    d = opendir(logs);
    while (d && (e = readdir(d)) && !key[0]) {
        size_t n = strlen(e->d_name);
        if (n > 19 && strcmp(e->d_name + n - 19, ".test-selection.log") == 0 &&
            snprintf(path, sizeof(path), "%s/%s", logs, e->d_name) <
                (int)sizeof(path))
            (void)fac_each_line(path, fac_selection_line, key, &ignore);
    }
    if (d)
        (void)closedir(d);
    if (!key[0])
        (void)snprintf(key, 64, "unknown");
}

static void fac_pair_of(const char *name, char *pair)
{
    size_t n = strcspn(name, ".");
    if (n >= FAC_PAIR)
        n = FAC_PAIR - 1;
    memcpy(pair, name, n);
    pair[n] = '\0';
}

static void fac_read_attempt(const char *dir, const char *name,
                             struct fac_att *a, bool recent)
{
    char adir[FAC_PATH + 300], path[FAC_PATH + 340];
    struct fac_phase_ctx p = {0};
    struct fac_src ignore = {0};
    memset(a, 0, sizeof(*a));
    fac_pair_of(name, a->pair);
    (void)snprintf(adir, sizeof(adir), "%s/%s", dir, name);
    (void)snprintf(path, sizeof(path), "%s/phases.txt", adir);
    (void)fac_each_line(path, fac_phase_line, &p, &ignore);
    a->real = p.saw_test || p.saw_lint;
    if (recent && !a->real) {
        struct zcl_dev_proof_history_failure failure;
        a->early_failure = zcl_dev_proof_history_failure_read_from(dir, name,
            &failure) && failure.attempt_binding_valid &&
            failure.classification == ZCL_PROOF_HISTORY_FAILURE;
    }
    a->test_ms = p.test_ms;
    a->test_known = p.test_known;
    if (!strcmp(name, p.leaf)) memcpy(a->id, p.id, sizeof(a->id));
    a->cpu_known = p.self_known && p.children_known &&
                   !p.self_bad && !p.children_bad;
    a->cpu_ms = (double)p.self_ms + (double)p.children_ms;
    a->lock_ms = p.lock_ms;
    if (recent && a->real)
        fac_selection(adir, a->key);
}


/* Directory age scopes the standalone report. A referenced proof is
 * scoped by its outcome, and ambiguous bindings remain unobserved. */
static void fac_match_proof(struct fac_lifecycle *life, const struct fac_att *a)
{
    if (!life || !life->nrefs || !a->id[0]) return;
    struct fac_reference key = {0};
    memcpy(key.id, a->id, sizeof(key.id));
    struct fac_reference *ref = bsearch(&key, life->refs, life->nrefs, sizeof(key), fac_cmp_proof);
    if (!ref) return;
    /* Any member of a sorted duplicate run has an equal neighbor. */
    if (ref > life->refs && !fac_cmp_proof(ref - 1, &key)) return;
    if (ref + 1 < life->refs + life->nrefs && !fac_cmp_proof(ref + 1, &key)) return;
    ref->matches++;
    ref->test_us = a->test_known ? (double)a->test_ms * 1000 : -1;
    ref->cpu_us = a->cpu_known ? a->cpu_ms * 1000 : -1;
}

static bool fac_attempt_dir(const char *dir, const char *name, struct stat *st)
{
    char path[FAC_PATH + 300];
    if (name[0] == '.' ||
        snprintf(path, sizeof(path), "%s/%s", dir, name) >= (int)sizeof(path))
        return false;
    return stat(path, st) == 0 && S_ISDIR(st->st_mode);
}

static bool fac_scan_attempts(const char *dir, double ws, struct fac_atts *as,
                              struct fac_lifecycle *life)
{
    DIR *d = opendir(dir);
    struct dirent *e;
    if (!d)
        return false;
    if (life) qsort(life->refs, life->nrefs, sizeof(*life->refs), fac_cmp_proof);
    while ((e = readdir(d))) {
        struct stat st;
        struct fac_att old;
        if (!fac_attempt_dir(dir, e->d_name, &st)) continue;
        bool recent = (double)st.st_mtime >= ws;
        if (!recent && (!life || !life->nrefs)) continue;
        if (recent && as->n >= FAC_MAX_ATTEMPTS) {
            as->refused = true;
            break;
        }
        struct fac_att *a = recent ? &as->v[as->n++] : &old;
        fac_read_attempt(dir, e->d_name, a, recent);
        fac_match_proof(life, a);
    }
    (void)closedir(d);
    return true;
}

static int fac_cmp_pair(const void *a, const void *b)
{
    return strcmp(((const struct fac_att *)a)->pair,
                  ((const struct fac_att *)b)->pair);
}

/* (commit, base) pairs with more than one real proof. */
static int64_t fac_superseded(struct fac_atts *as)
{
    int64_t sup = 0;
    size_t i = 0;
    qsort(as->v, as->n, sizeof(*as->v), fac_cmp_pair);
    while (i < as->n) {
        size_t j = i;
        int64_t real = 0;
        while (j < as->n && strcmp(as->v[j].pair, as->v[i].pair) == 0)
            real += as->v[j++].real;
        sup += real > 1;
        i = j;
    }
    return sup;
}

static struct fac_group *fac_group_for(struct fac_group *g, size_t *ng,
                                       const char *key)
{
    for (size_t i = 0; i < *ng; i++)
        if (strcmp(g[i].key, key) == 0)
            return &g[i];
    if (*ng >= FAC_MAX_GROUPS)
        return &g[FAC_MAX_GROUPS - 1];
    memset(&g[*ng], 0, sizeof(g[*ng]));
    (void)snprintf(g[*ng].key, sizeof(g[*ng].key), "%s", key);
    return &g[(*ng)++];
}

static void fac_group_emit(const struct fac_group *g, struct json_value *arr)
{
    struct json_value row;
    fac_new_obj(&row);
    (void)json_push_kv_str(&row, "key", g->key);
    (void)json_push_kv_int(&row, "n", g->n);
    (void)json_push_kv_real(&row, "avg_test_s",
                            (double)g->test_ms / 1000.0 / (double)g->n);
    if (g->n > g->cpu_unknown)
        (void)json_push_kv_real(&row, "avg_cpu_h", g->cpu_ms / 3600000.0 /
                                (double)(g->n - g->cpu_unknown));
    else
        fac_push_null(&row, "avg_cpu_h");
    (void)json_push_kv_int(&row, "cpu_unknown_attempts", g->cpu_unknown);
    (void)json_push_kv_str(&row, "cpu_scope", "self+children");
    (void)json_push_kv_int(&row, "lock_wait_max_ms", g->lock_max);
    (void)json_push_kv_int(&row, "lock_wait_sum_ms", g->lock_sum);
    (void)json_push_back(arr, &row);
    json_free(&row);
}

static void fac_attempts_report(struct fac_atts *as, struct json_value *out)
{
    struct fac_group groups[FAC_MAX_GROUPS];
    struct json_value by, lock;
    size_t ng = 0;
    int64_t real = 0, early = 0, lmax = 0, lsum = 0;
    for (size_t i = 0; i < as->n; i++) {
        const struct fac_att *a = &as->v[i];
        lsum += a->lock_ms;
        lmax = a->lock_ms > lmax ? a->lock_ms : lmax;
        early += a->early_failure;
        if (a->real) {
            struct fac_group *g = fac_group_for(groups, &ng, a->key);
            real++;
            g->n++;
            g->test_ms += a->test_ms;
            if (a->cpu_known)
                g->cpu_ms += a->cpu_ms;
            else
                g->cpu_unknown++;
            g->lock_sum += a->lock_ms;
            g->lock_max = a->lock_ms > g->lock_max ? a->lock_ms : g->lock_max;
        }
    }
    (void)json_push_kv_int(out, "attempts", (int64_t)as->n);
    /* An attempt-bound recorded early failure, not a claim of process death. */
    (void)json_push_kv_int(out, "short_refusals", early);
    (void)json_push_kv_int(out, "unclassified", (int64_t)as->n - real - early);
    (void)json_push_kv_str(out, "classification_basis",
        "short_refusals are attempt-bound archived early failures; "
        "unclassified lacks gate or attributable failure evidence and may be active or terminal");
    (void)json_push_kv_int(out, "real", real);
    (void)json_push_kv_int(out, "superseded", fac_superseded(as));
    fac_new_obj(&lock);
    (void)json_push_kv_int(&lock, "max", lmax);
    (void)json_push_kv_int(&lock, "sum", lsum);
    fac_attach(out, "lock_wait_ms", &lock);
    json_init(&by);
    json_set_array(&by);
    for (size_t i = 0; i < ng; i++)
        fac_group_emit(&groups[i], &by);
    fac_attach(out, "by_selection", &by);
}

static void fac_attempts_window(double ws, struct fac_lifecycle *life, struct json_value *out)
{
    struct fac_atts as = {0};
    struct fac_src src = {0};
    char dir[FAC_PATH];
    as.v = zcl_malloc(FAC_MAX_ATTEMPTS * sizeof(*as.v), "dev_factory_attempts");
    if (!as.v || !fac_path(getenv("ZCL_DEV_FACTORY_ATTEMPTS"),
                           ".local/state/z23/dev/land/wt/.cache/"
                           "zcl-dev-proof/attempts",
                           dir, sizeof(dir)) ||
        !fac_scan_attempts(dir, ws, &as, life))
        src.absent = true;
    src.refused_rows = as.refused;
    fac_push_src(out, &src);
    if (!src.absent && !src.refused_rows)
        fac_attempts_report(&as, out);
    if (life && !src.absent && !src.refused_rows)
        for (size_t i = 0; i < life->nrefs; i++) {
            const struct fac_reference *ref = &life->refs[i];
            if (ref->matches != 1) continue;
            if (ref->test_us >= 0) fac_sample(life, FAC_TEST, ref->test_us);
            if (ref->cpu_us >= 0) fac_sample(life, FAC_CPU, ref->cpu_us);
        }
    free(as.v);
}

/* ── host ────────────────────────────────────────────────────────────────── */

/* "some avg10=A avg60=B avg300=C ..." into an object; false if unreadable. */
static bool fac_pressure_one(const char *proc, const char *name,
                             struct json_value *out)
{
    char path[FAC_PATH + 64], line[256];
    double a10, a60, a300;
    FILE *fp;
    bool ok;
    if (snprintf(path, sizeof(path), "%s/pressure/%s", proc, name) >=
        (int)sizeof(path))
        return false;
    fp = fopen(path, "r");
    if (!fp)
        return false;
    ok = fgets(line, sizeof(line), fp) &&
         sscanf(line, "some avg10=%lf avg60=%lf avg300=%lf", &a10, &a60,
                &a300) == 3;
    (void)fclose(fp);
    if (!ok)
        return false;
    fac_new_obj(out);
    (void)json_push_kv_real(out, "avg10", a10);
    (void)json_push_kv_real(out, "avg60", a60);
    (void)json_push_kv_real(out, "avg300", a300);
    return true;
}

static void fac_push_null(struct json_value *obj, const char *key)
{
    struct json_value nul;
    json_init(&nul);
    json_set_null(&nul);
    fac_attach(obj, key, &nul);
}

/* Bytes in use on /dev/shm, or false when statvfs fails. */
static bool fac_shm_used(int64_t *used)
{
#if defined(_WIN32)
    (void)used;
    return false;
#else
    struct statvfs sv;
    if (statvfs("/dev/shm", &sv) != 0)
        return false;
    *used = (int64_t)(sv.f_blocks - sv.f_bfree) * (int64_t)sv.f_frsize;
    return true;
#endif
}

static void fac_host_section(struct json_value *out)
{
    static const char *const names[3] = {"memory", "io", "cpu"};
    const char *over = getenv("ZCL_DEV_FACTORY_PROC");
    const char *proc = over && over[0] ? over : "/proc";
    struct json_value pressure;
    int64_t used = 0;
    fac_new_obj(&pressure);
    for (int i = 0; i < 3; i++) {
        struct json_value one;
        if (fac_pressure_one(proc, names[i], &one))
            fac_attach(&pressure, names[i], &one);
        else
            fac_push_null(&pressure, names[i]);
    }
    fac_attach(out, "pressure", &pressure);
    if (fac_shm_used(&used))
        (void)json_push_kv_int(out, "shm_used_bytes", used);
    else
        fac_push_null(out, "shm_used_bytes");
}

/* ── entry ───────────────────────────────────────────────────────────────── */

static bool fac_hours(const struct json_value *input, int64_t *hours)
{
    const struct json_value *v = input ? json_get(input, "hours") : NULL;
    *hours = FAC_DEFAULT_HOURS;
    if (!v || v->type == JSON_NULL)
        return true;
    if (v->type != JSON_INT)
        return false;
    *hours = json_get_int(v);
    return *hours >= 1 && *hours <= FAC_MAX_HOURS;
}

void zcl_native_handle_dev_factory(const struct zcl_command_request *request,
                                   struct zcl_command_reply *reply)
{
    struct json_value jobs, land, att, host;
    int64_t hours;
    double now, window_s;
    if (!reply)
        return;
    if (!fac_hours(request ? request->input : NULL, &hours)) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "INVALID_INPUT",
                               "normalize", false, false,
                               "hours is an integer in 1..720",
                               "input.hours");
        return;
    }
    now = (double)platform_time_wall_unix();
    window_s = (double)hours * 3600.0;
    if (!zcl_dev_factory_dispatch(request ? request->input : NULL, now, window_s, reply)) return;
    fac_new_obj(&jobs);
    fac_new_obj(&land);
    fac_new_obj(&att);
    fac_new_obj(&host);
    fac_jobs_section(now, window_s, &jobs);
    fac_outcomes_section(now, window_s, &att, &land);
    fac_host_section(&host);
    (void)json_push_kv_int(&reply->data, "hours", hours);
    (void)json_push_kv_int(&reply->data, "window_s", (int64_t)window_s);
    (void)json_push_kv_int(&reply->data, "now", (int64_t)now);
    fac_attach(&reply->data, "jobs", &jobs);
    fac_attach(&reply->data, "land_outcomes", &land);
    fac_attach(&reply->data, "proof_attempts", &att);
    fac_attach(&reply->data, "host", &host);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
}
