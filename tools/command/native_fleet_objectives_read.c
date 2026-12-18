/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: The producers behind `fleet.objectives` — small static readers
 *          of outcomes.jsonl, a completed proof attempt's phases.txt and
 *          lint and test logs, `git log origin/main`
 *          through the no-shell spawn seam, and two line counts. Every
 *          producer answers UNMEASURED, never a fabricated zero, when its
 *          one named input is missing or unreadable.
 *
 * CONVERGENCE NOTE (matches tools/dev/fleet_observe.c's own note): a
 * stricter RFC 3339 parser already ships in
 * contexts/commons/packages/ztime, but that package is not wired into any
 * Makefile target that reaches this binary. obj_parse_iso8601() below is
 * the same small, dependency-free parser duplicated a second time rather
 * than widening this leaf's link graph to pull in an orphaned package. */

#include "native_fleet_objectives.h"
#include "native_dev_land_precheck.h"

#include "base/safe_alloc.h"
#include "json/json.h"
#include "platform/memory_stream.h"
#include "platform/state_root.h"
#include "platform/time_compat.h"
#include "util/spawn.h"
#include "util/path_util.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>

#define OBJ_LINE_MAX 4096u
#define OBJ_LINT_CEILING_LINES 1500

/* ── timestamp parsing ────────────────────────────────────────────────── */

static bool obj_digits(const char *s, int n, int *out)
{
    int v = 0;
    for (int i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9')
            return false;
        v = v * 10 + (s[i] - '0');
    }
    *out = v;
    return true;
}

static int64_t obj_days_from_civil(int64_t y, int m, int d)
{
    y -= (m <= 2);
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int64_t yoe = y - era * 400;
    int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

/* "YYYY-MM-DDTHH:MM:SSZ": the six punctuation bytes at their fixed offsets. */
static bool obj_iso8601_punctuation_ok(const char *s)
{
    static const int pos[] = {4, 7, 10, 13, 16, 19};
    static const char want[] = {'-', '-', 'T', ':', ':', 'Z'};
    for (size_t i = 0; i < sizeof(pos) / sizeof(pos[0]); i++)
        if (s[pos[i]] != want[i])
            return false;
    return true;
}

struct obj_iso8601_field {
    int offset;
    int width;
    int *out;
};

static bool obj_iso8601_digits_ok(const char *s, int *y, int *mo, int *d,
                                  int *h, int *mi, int *se)
{
    const struct obj_iso8601_field fields[] = {
        {0, 4, y}, {5, 2, mo}, {8, 2, d}, {11, 2, h}, {14, 2, mi}, {17, 2, se},
    };
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
        if (!obj_digits(s + fields[i].offset, fields[i].width, fields[i].out))
            return false;
    return true;
}

static bool obj_iso8601_ranges_ok(int mo, int d, int h, int mi, int se)
{
    if (mo < 1 || mo > 12)
        return false;
    if (d < 1 || d > 31)
        return false;
    if (h > 23)
        return false;
    if (mi > 59)
        return false;
    return se <= 60;
}

static bool obj_parse_iso8601(const char *s, int64_t *out)
{
    int y, mo, d, h, mi, se;
    if (!s || strlen(s) != 20)
        return false;
    if (!obj_iso8601_punctuation_ok(s))
        return false;
    if (!obj_iso8601_digits_ok(s, &y, &mo, &d, &h, &mi, &se))
        return false;
    if (!obj_iso8601_ranges_ok(mo, d, h, mi, se))
        return false;
    *out = obj_days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + se;
    return true;
}

/* ── shared paths ─────────────────────────────────────────────────────── */

static void obj_set_reason(struct zcl_objective_value *out, const char *fmt,
                           const char *arg)
{
    out->measured = false;
    (void)snprintf(out->reason, sizeof(out->reason), fmt, arg);
}

static bool obj_default_outcomes(char *out, size_t cap)
{
    char root[512];
    if (!platform_state_root(root, sizeof(root)))
        return false;
    return snprintf(out, cap, "%s/land/outcomes.jsonl", root) > 0;
}

static bool obj_default_attempts_dir(char *out, size_t cap)
{
    char root[512];
    if (!platform_state_root(root, sizeof(root)))
        return false;
    return snprintf(out, cap,
                    "%s/land/wt/.cache/zcl-dev-proof/attempts", root) > 0;
}

/* ── outcomes.jsonl scan ──────────────────────────────────────────────── */

/* The catalog groups by caller-supplied `note` (e.g. "traintrain43").
 * The result is meaningful only when callers reuse a note for one train
 * and use distinct notes for other trains. Empty or invalid notes cannot
 * identify a train. */
/* A decoded identity cannot exceed the complete ledger record holding it. */
#define OBJ_NOTE_MAX OBJ_LINE_MAX

/* Precheck appends its annotation even without a caller note. It cannot
 * identify a train. Keep valid keys byte-for-byte; this is only a validity
 * check, not permission to merge differently annotated named trains. */
static bool obj_note_has_identity(const char *note)
{
    size_t n = strlen(note);
    const size_t suffix = sizeof(ZCL_LAND_PRECHECK_SKIP_SUFFIX) - 1;
    while (n >= suffix && !memcmp(note + n - suffix, ZCL_LAND_PRECHECK_SKIP_SUFFIX, suffix))
        n -= suffix;
    return strspn(note, " \t\r\n\v\f") < n;
}

static void obj_row_group_key(const struct json_value *row, char *out,
                              size_t cap)
{
    const struct json_value *note = json_get(row, "note");
    const char *text = note && note->type == JSON_STR ? json_get_str(note) : "";
    (void)snprintf(out, cap, "%s",
                   obj_note_has_identity(text) ? text : "");
}

/* What makes one landed row a different landing from another. The queue's
 * `seq` is unique per row; a row without it falls back to its submit time,
 * proof attempt and start, and landing instant. A re-appended identical row
 * is the same landing, so it never ends a train. */
struct obj_landing_id {
    bool has_seq;
    int64_t seq;
    int64_t ts;
    int64_t attempt;
    int64_t started;
    int64_t landed_at;
};

struct obj_outcomes_stats {
    bool have_last_landed;
    int64_t last_landed_ts;
    int64_t last_landed_at; /* the row's landed_at, 0 when it has none */
    struct obj_landing_id last_landed_id;

    char last_landed_note[OBJ_NOTE_MAX];
};

/* The landing instant the outcome writer stamps (unix seconds), 0 for a row
 * written before that field existed. The row's `ts` is the SUBMIT time (the
 * land queue stamps it once at enqueue) and `started` is when its proof began,
 * so neither says when the train landed. */
static int64_t obj_row_landed_at(const struct json_value *row)
{
    const struct json_value *v = json_get(row, "landed_at");
    return v && v->type == JSON_INT && json_get_int(v) > 0 ? json_get_int(v) : 0;
}

static struct obj_landing_id obj_row_landing_id(const struct json_value *row,
                                                int64_t ts_unix)
{
    const struct json_value *seq = json_get(row, "seq");
    struct obj_landing_id id = {
        .has_seq = seq && seq->type == JSON_INT,
        .ts = ts_unix,
        .attempt = json_get_int(json_get(row, "attempt")),
        .started = json_get_int(json_get(row, "started")),
        .landed_at = obj_row_landed_at(row),
    };
    if (id.has_seq)
        id.seq = json_get_int(seq);
    return id;
}

static bool obj_landing_id_same(const struct obj_landing_id *a,
                                const struct obj_landing_id *b)
{
    if (a->has_seq && b->has_seq)
        return a->seq == b->seq;
    return a->has_seq == b->has_seq && a->ts == b->ts &&
           a->attempt == b->attempt && a->started == b->started &&
           a->landed_at == b->landed_at;
}

static void obj_outcomes_row(const struct json_value *row,
                             struct obj_outcomes_stats *stats)
{
    const char *state = json_get_str(json_get(row, "state"));
    const char *ts = json_get_str(json_get(row, "ts"));
    int64_t ts_unix;

    if (strcmp(state, "landed") != 0 || !ts[0])
        return;
    if (!obj_parse_iso8601(ts, &ts_unix))
        return;
    stats->have_last_landed = true;
    stats->last_landed_ts = ts_unix;
    stats->last_landed_at = obj_row_landed_at(row);
    stats->last_landed_id = obj_row_landing_id(row, ts_unix);
    obj_row_group_key(row, stats->last_landed_note,
                      sizeof(stats->last_landed_note));
}

/* Keep read-ahead local to one scan. Only the current record is copied,
 * including its LF when present, leaving room for the terminating NUL. */
struct obj_ledger_reader { // hardening-ok: bounded stdio read-ahead for JSONL framing, json_read decodes each record
    FILE *fp;
    size_t next, end;
    char block[8192];
};

/* 1: complete record (including final EOF record), 0: EOF, -1: unavailable. */
static int obj_ledger_line(struct obj_ledger_reader *reader, char *line,
                           size_t cap, size_t *len)
{
    *len = 0;
    for (;;) {
        if (reader->next == reader->end) {
            if (ferror(reader->fp))
                return -1;
            reader->next = 0;
            reader->end = fread(reader->block, 1, sizeof reader->block, reader->fp);
            if (!reader->end) {
                if (ferror(reader->fp))
                    return -1;
                break;
            }
        }
        const char *start = reader->block + reader->next;
        size_t n = reader->end - reader->next;
        const char *lf = memchr(start, '\n', n);
        if (lf)
            n = (size_t)(lf - start) + 1;
        if (n > cap - 1 - *len || memchr(start, 0, n))
            return -1;
        memcpy(line + *len, start, n);
        *len += n;
        reader->next += n;
        if (lf)
            break;
    }
    line[*len] = 0;
    return *len ? 1 : 0;
}

/* Track the newest landed train only after verifying the whole ledger. */
static bool obj_scan_outcomes(const char *path, struct obj_outcomes_stats *out,
                              char *reason, size_t reason_cap)
{
    char line[OBJ_LINE_MAX];
    FILE *fp;

    memset(out, 0, sizeof(*out));
    fp = fopen(path, "r");
    if (!fp) {
        (void)snprintf(reason, reason_cap, "missing outcomes file %s", path);
        return false;
    }
    size_t len;
    int status;
    struct obj_ledger_reader reader = { .fp = fp };
    while ((status = obj_ledger_line(&reader, line, sizeof line, &len)) == 1) {
        struct json_value row;
        json_init(&row);
        bool valid = json_read(&row, line, len) && row.type == JSON_OBJ;
        if (valid)
            obj_outcomes_row(&row, out);
        json_free(&row);
        if (!valid) { status = -1; break; }
    }
    if (fclose(fp) != 0 || status < 0) {
        memset(out, 0, sizeof *out);
        (void)snprintf(reason, reason_cap,
                       "Could not read complete outcome records. Check for read "
                       "errors or invalid JSON records, then retry. File: %s", path);
        return false;
    }
    return true;
}

/* ── one train's own rows ────────────────────────────────────────────── */

/* A growable set of distinct (attempt, started) pairs: the measured
 * outcomes ledger writes exactly one row per real attempt (each row's
 * `started` differs), so this dedup is a defensive no-op today, kept so a
 * future writer that re-logs one attempt (a retried phase under the same
 * started time) cannot double-count it. */
struct obj_pair_set {
    int64_t (*items)[2];
    size_t n;
    size_t cap;
    bool oom; /* a failed append makes the train statistics incomplete */
};

static bool obj_pair_add_new(struct obj_pair_set *set, int64_t attempt,
                             int64_t started)
{
    for (size_t i = 0; i < set->n; i++)
        if (set->items[i][0] == attempt && set->items[i][1] == started)
            return false;
    if (set->n == set->cap) {
        size_t next = set->cap ? set->cap * 2u : 16u;
        int64_t (*grown)[2] = zcl_realloc(
            set->items, next * sizeof(*grown), "fleet_objectives_pairs");
        if (!grown) {
            set->oom = true;
            return false;
        }
        set->items = grown;
        set->cap = next;
    }
    set->items[set->n][0] = attempt;
    set->items[set->n][1] = started;
    set->n++;
    return true;
}

struct obj_train_stats {
    bool found;
    bool invalid_start;
    int64_t earliest_epoch; /* the earliest row's `ts`: its submit time */
    struct obj_pair_set attempts; /* distinct (attempt, started) landed/failed */
    /* Genuine waiting, per attempt in file order. queue_wait sums
     * (started - ts) over each submit whose start is known; resubmit_gap
     * sums (next submit ts - previous attempt terminal_recorded_at), the
     * time a lane sat idle before it asked again. *_known count the
     * attempts that contributed, so an unknown stays unknown, not 0. */
    int64_t queue_wait, resubmit_gap, prev_terminal, last_seq;
    size_t queue_known, gap_known;
    /* The newest landed row. An EARLIER distinct landed row of the same note
     * ended its own train: what came before it is not this train. */
    const struct obj_landing_id *newest;
};

/* The row's submit time: `ts`, stamped once at enqueue. A row whose `ts`
 * is absent or unparseable makes the train unmeasured. */
static bool obj_row_start_epoch(const struct json_value *row, int64_t *out)
{
    const char *ts = json_get_str(json_get(row, "ts"));
    return ts[0] && obj_parse_iso8601(ts, out);
}

/* Fold one new attempt into the train's queue wait and resubmit gap. */
static void obj_train_note_wait(const struct json_value *row,
                               int64_t started, struct obj_train_stats *out)
{
    int64_t ts = 0, seq = json_get_int(json_get(row, "seq"));
    bool have_ts = obj_row_start_epoch(row, &ts);
    /* A second attempt under one seq shares its submit ts: its start is
     * not queue wait, and no resubmit happened. */
    if (have_ts && started >= ts && started > 0 &&
        !(seq > 0 && seq == out->last_seq)) {
        out->queue_wait += started - ts;
        out->queue_known++;
    }
    if (have_ts && out->prev_terminal > 0 && ts >= out->prev_terminal &&
        !(seq > 0 && seq == out->last_seq)) {
        out->resubmit_gap += ts - out->prev_terminal;
        out->gap_known++;
    }
    out->last_seq = seq;
    out->prev_terminal = json_get_int(json_get(row, "terminal_recorded_at"));
}

static void obj_train_stats_row(const struct json_value *row,
                                const char *note,
                                struct obj_train_stats *out)
{
    char key[OBJ_NOTE_MAX];
    const char *state;

    obj_row_group_key(row, key, sizeof(key));
    if (strcmp(key, note) != 0)
        return;
    state = json_get_str(json_get(row, "state"));
    if (strcmp(state, "landed") == 0 && out->newest) {
        int64_t ts_unix = 0;
        struct obj_landing_id id;
        (void)obj_row_start_epoch(row, &ts_unix);
        id = obj_row_landing_id(row, ts_unix);
        if (!obj_landing_id_same(&id, out->newest)) {
            /* A train ends at each landed row: restart after it. */
            out->found = false;
            out->invalid_start = false;
            out->attempts.n = 0;
            out->attempts.oom = false; /* moot: segment discarded */
            out->queue_wait = out->resubmit_gap = 0;
            out->prev_terminal = out->last_seq = 0;
            out->queue_known = out->gap_known = 0;
            return;
        }
    }
    if (!out->found && !out->invalid_start) {
        out->found = obj_row_start_epoch(row, &out->earliest_epoch);
        out->invalid_start = !out->found;
    }
    if (strcmp(state, "landed") != 0 && strcmp(state, "failed") != 0)
        return;
    int64_t started = json_get_int(json_get(row, "started"));
    if (!obj_pair_add_new(&out->attempts,
                          json_get_int(json_get(row, "attempt")), started))
        return;
    obj_train_note_wait(row, started, out);
}

/* Rows whose train identity is `note`, in file order, since the previous
 * landed row of that note (a landed row ends its train): the earliest
 * row's start (any state), and the count of distinct landed/failed
 * attempts. */
static bool obj_train_stats_for_note(const char *path, const char *note,
                                     const struct obj_landing_id *newest,
                                     struct obj_train_stats *out)
{
    char line[OBJ_LINE_MAX];
    FILE *fp;

    memset(out, 0, sizeof(*out));
    out->newest = newest;
    fp = fopen(path, "r");
    if (!fp)
        return false;
    size_t len;
    int status;
    struct obj_ledger_reader reader = { .fp = fp };
    while ((status = obj_ledger_line(&reader, line, sizeof line, &len)) == 1) {
        struct json_value row;
        json_init(&row);
        bool valid = json_read(&row, line, len) && row.type == JSON_OBJ;
        if (valid)
            obj_train_stats_row(&row, note, out);
        json_free(&row);
        if (!valid) { status = -1; break; }
    }
    bool closed = fclose(fp) == 0;
    return closed && status == 0 && !out->attempts.oom;
}

static void obj_train_stats_free(struct obj_train_stats *stats)
{
    free(stats->attempts.items);
    stats->attempts.items = NULL;
}

static bool obj_resolve_outcomes(const struct zcl_objectives_options *options,
                                 char *buf, size_t cap, const char **out)
{
    const char *use = options && options->outcomes ? options->outcomes : NULL;
    if (use) {
        *out = use;
        return true;
    }
    if (!obj_default_outcomes(buf, cap))
        return false;
    *out = buf;
    return true;
}

/* Both landing_latency_s and landing_attempts_per_train answer about the
 * newest train that finished landing; this pins down which train that is,
 * or names why neither can answer. */
static bool obj_newest_landed_train(
    const struct zcl_objectives_options *options, const char **use_out,
    char *path_buf, size_t path_cap, struct obj_outcomes_stats *stats,
    struct zcl_objective_value *v)
{
    if (!obj_resolve_outcomes(options, path_buf, path_cap, use_out)) {
        obj_set_reason(v, "%s", "state root unavailable");
        return false;
    }
    if (!obj_scan_outcomes(*use_out, stats, v->reason, sizeof(v->reason)))
        return false;
    if (!stats->have_last_landed) {
        obj_set_reason(v, "no landed row in %s", *use_out);
        return false;
    }
    if (!stats->last_landed_note[0]) {
        obj_set_reason(v, "%s", "newest landed row has no valid train note");
        return false;
    }
    return true;
}

/* Share the first complete train observation only within one request. */
static bool obj_landing_observe(const struct zcl_objectives_options *options,
    const char **use, char *path, size_t path_cap,
    struct obj_outcomes_stats *stats, struct obj_train_stats *train,
    struct zcl_objective_value *v)
{
    memset(train, 0, sizeof *train);
    /* A cache hit returns before the reader below names the ledger, so give the
     * caller a valid (empty) string on every path: callers print *use in their
     * reasons. */
    if (path_cap) path[0] = 0;
    *use = path;
    struct zcl_objectives_landing_cache *c = options ? options->landing_cache : NULL;
    if (!c) {
        if (!obj_newest_landed_train(options, use, path, path_cap, stats, v))
            return false;
        return obj_train_stats_for_note(*use, stats->last_landed_note,
                                      &stats->last_landed_id, train);
    }
    if (!c->filled) {
        c->ready = obj_newest_landed_train(options, use, path, path_cap, stats, v);
        if (c->ready) {
            c->train_ok = obj_train_stats_for_note(*use, stats->last_landed_note,
                                      &stats->last_landed_id, train);
            c->landed_at = stats->last_landed_at;
            c->submitted = stats->last_landed_ts;
            c->started = stats->last_landed_id.started;
            c->found = train->found;
            c->earliest = train->earliest_epoch;
            c->attempts = train->attempts.n;
            c->queue_wait = train->queue_wait;
            c->resubmit_gap = train->resubmit_gap;
            c->queue_known = train->queue_known;
            c->gap_known = train->gap_known;
            obj_train_stats_free(train);
        }
        (void)snprintf(c->reason, sizeof c->reason, "%s", v->reason);
        c->filled = true;
    }
    if (!c->ready) {
        (void)snprintf(v->reason, sizeof v->reason, "%s", c->reason);
        return false;
    }
    if (!obj_resolve_outcomes(options, path, path_cap, use)) {
        obj_set_reason(v, "%s", "state root unavailable");
        return false;
    }
    memset(stats, 0, sizeof *stats);
    stats->last_landed_at = c->landed_at;
    stats->last_landed_ts = c->submitted;
    stats->last_landed_id.started = c->started;
    train->found = c->found;
    train->earliest_epoch = c->earliest;
    train->attempts.n = c->attempts;
    train->queue_wait = c->queue_wait;
    train->resubmit_gap = c->resubmit_gap;
    train->queue_known = c->queue_known;
    train->gap_known = c->gap_known;
    return c->train_ok;
}

static struct zcl_objective_value obj_landing_latency_s(
    const struct zcl_objectives_options *options)
{
    struct zcl_objective_value v = {0};
    struct obj_outcomes_stats stats;
    struct obj_train_stats train;
    char path[512];
    const char *use = "";

    bool observed = obj_landing_observe(options, &use, path, sizeof path,
                                        &stats, &train, &v);
    if (!observed && v.reason[0]) return v;
    if (!observed || !train.found) {
        obj_set_reason(&v, "unavailable rows for the landed train in %s", use);
        obj_train_stats_free(&train);
        return v;
    }
    if (stats.last_landed_at <= 0) {
        obj_set_reason(&v, "newest landed row in %s has no landed_at (written "
                       "before the field existed)", use);
        obj_train_stats_free(&train);
        return v;
    }
    if (train.earliest_epoch < 0 ||
        stats.last_landed_ts < train.earliest_epoch ||
        stats.last_landed_at < stats.last_landed_ts) {
        obj_set_reason(&v, "invalid landing chronology in %s", use);
        obj_train_stats_free(&train);
        return v;
    }
    /* The value is the landing's own submit-to-landed time. The waiting
     * outside it (queue wait on every attempt, the lane's gap before each
     * resubmit) is exposed by landing_queue_wait_s and
     * landing_resubmit_gap_s, and summarised here. */
    v.measured = true;
    v.value = stats.last_landed_at - stats.last_landed_ts;
    int64_t queued = stats.last_landed_id.started - stats.last_landed_ts;
    char qbuf[48], gbuf[40];
    if (train.attempts.n > 1 && train.gap_known == 0)
        (void)snprintf(gbuf, sizeof gbuf, "resubmit gap unknown");
    else
        (void)snprintf(gbuf, sizeof gbuf, "resubmit gap %llds",
                       (long long)train.resubmit_gap);
    if (stats.last_landed_id.started > 0 && queued >= 0)
        (void)snprintf(qbuf, sizeof qbuf, "queued %llds before proof start",
                       (long long)queued);
    else
        (void)snprintf(qbuf, sizeof qbuf, "queue wait unknown");
    (void)snprintf(v.note, sizeof(v.note),
                   "final submit to landed; %s; train total %llds over %zu "
                   "attempt%s, %llds before the final submit (queue wait "
                   "%llds, %s across the train)",
                   qbuf,
                   (long long)(stats.last_landed_at - train.earliest_epoch),
                   train.attempts.n, train.attempts.n == 1 ? "" : "s",
                   (long long)(stats.last_landed_ts - train.earliest_epoch),
                   (long long)train.queue_wait, gbuf);
    obj_train_stats_free(&train);
    return v;
}

/* The newest landed train's genuine waiting, summed over its attempts:
 * time rows sat queued before their proof started (queue), or the lane sat
 * idle between an attempt ending and its resubmit (gap). */
static struct zcl_objective_value obj_landing_wait(
    const struct zcl_objectives_options *options, bool gap)
{
    struct zcl_objective_value v = {0};
    struct obj_outcomes_stats stats;
    struct obj_train_stats train;
    char path[512];
    const char *use;

    bool observed = obj_landing_observe(options, &use, path, sizeof path,
                                        &stats, &train, &v);
    if (!observed && v.reason[0]) return v;
    if (!observed || !train.found) {
        obj_set_reason(&v, "unavailable rows for the landed train in %s", use);
        obj_train_stats_free(&train);
        return v;
    }
    size_t known = gap ? train.gap_known : train.queue_known;
    if (known == 0 && !(gap && train.attempts.n <= 1)) {
        obj_set_reason(&v, gap ? "no terminal_recorded_at before a resubmit for "
                              "the landed train in %s"
                          : "no started time after a submit for the landed "
                              "train in %s", use);
        obj_train_stats_free(&train);
        return v;
    }
    v.measured = true;
    v.value = gap ? train.resubmit_gap : train.queue_wait;
    (void)snprintf(v.note, sizeof(v.note),
                   "summed over %zu attempt%s of the newest landed train",
                   train.attempts.n, train.attempts.n == 1 ? "" : "s");
    obj_train_stats_free(&train);
    return v;
}

static struct zcl_objective_value obj_landing_queue_wait_s(
    const struct zcl_objectives_options *options)
{
    return obj_landing_wait(options, false);
}

static struct zcl_objective_value obj_landing_resubmit_gap_s(
    const struct zcl_objectives_options *options)
{
    return obj_landing_wait(options, true);
}

static struct zcl_objective_value obj_landing_attempts_per_train(
    const struct zcl_objectives_options *options)
{
    struct zcl_objective_value v = {0};
    struct obj_outcomes_stats stats;
    struct obj_train_stats train;
    char path[512];
    const char *use = "";

    bool observed = obj_landing_observe(options, &use, path, sizeof path,
                                        &stats, &train, &v);
    if (!observed && v.reason[0]) return v;
    if (!observed || train.attempts.n == 0) {
        obj_set_reason(&v, "unavailable rows for the landed train in %s", use);
        obj_train_stats_free(&train);
        return v;
    }
    v.measured = true;
    v.value = (int64_t)train.attempts.n;
    obj_train_stats_free(&train);
    return v;
}

static bool obj_ends_with(const char *s, const char *suffix)
{
    size_t ls = strlen(s), lf = strlen(suffix);
    return ls >= lf && strcmp(s + ls - lf, suffix) == 0;
}

/* ── the newest completed proof attempt ───────────────────────────────── */

/* Where the proof numbers live, read-only, written by tools/dev/dev_proof.c
 * and `z23-lint run` into <attempt>/logs/:
 *
 *   phases.txt     "zcl.dev_proof_phase.v1 <phase> <ms> ms (cumulative <ms> ms)",
 *                  one row per finished phase. The dimension_lint_and_test
 *                  row is written when lint and test are both done (a later
 *                  phase, docs_fresh_join, follows it), so its presence marks
 *                  a COMPLETED attempt (an in-flight one is skipped) and its
 *                  cumulative is the proof wall through lint and test.
 *   *.lint.log     "-- lint timing: N gates, wall W ms, jobs J --" (the
 *                  rule is U+2500 dashes), the lint driver's own wall.
 *   *.test.log     "ALL TESTS PASSED ... (S.Ss wall, N workers)" or
 *                  "SOME TESTS FAILED ...", test_parallel's suite wall.
 *
 * Lint and test run CONCURRENTLY inside the single dimension_lint_and_test
 * phase, so no phase row can split them, and the attempt's phases.txt
 * "step=test" row spans the whole dimension, lint included. Each wall is
 * therefore taken from the log of the tool that ran it: proof_lint_wall_s
 * from the lint log, proof_test_wall_s from the test log, proof_wall_s from
 * the final cumulative. */
#define OBJ_DIMENSION_PHASE "zcl.dev_proof_phase.v1 dimension_lint_and_test "

/* Calls fn for each line, once, from its first OBJ_LINE_MAX bytes; the rest
 * of an over-long line is skipped. False when the file cannot be read. */
static bool obj_log_lines(const char *path,
                          void (*fn)(const char *line, void *user),
                          void *user)
{
    char line[OBJ_LINE_MAX];
    bool at_start = true;
    FILE *fp = fopen(path, "r");
    if (!fp)
        return false;
    while (fgets(line, sizeof(line), fp)) {
        size_t n = strlen(line);
        if (at_start)
            fn(line, user);
        at_start = n > 0 && line[n - 1] == '\n';
    }
    bool ok = !ferror(fp);
    (void)fclose(fp);
    return ok;
}

static void obj_dimension_line(const char *line, void *user)
{
    const char *at;
    char *end;
    long long ms;
    if (strncmp(line, OBJ_DIMENSION_PHASE, strlen(OBJ_DIMENSION_PHASE)) != 0)
        return;
    at = strstr(line, "(cumulative");
    if (!at)
        return;
    at += strlen("(cumulative");
    ms = strtoll(at, &end, 10);
    if (end != at && ms >= 0)
        *(int64_t *)user = ms;
}

static void obj_lint_wall_line(const char *line, void *user)
{
    const char *at = strstr(line, "lint timing:");
    char *end;
    long long ms;
    if (!at || !(at = strstr(at, ", wall ")))
        return;
    at += strlen(", wall ");
    ms = strtoll(at, &end, 10);
    if (end != at && ms >= 0)
        *(int64_t *)user = ms;
}

static void obj_test_wall_line(const char *line, void *user)
{
    const char *at;
    char *end;
    double s;
    /* A cached pass replayed stored results; its time is not a suite wall. */
    if (strncmp(line, "ALL TESTS PASSED (CACHED)", 25) == 0)
        return;
    if (strncmp(line, "ALL TESTS PASSED", 16) != 0 &&
        strncmp(line, "SOME TESTS FAILED", 17) != 0)
        return;
    /* The runner marks module bodies separately from the linked binary. */
    if (strstr(line, " (HOTSWAP MODULE "))
        return;
    at = strstr(line, "s wall,");
    if (!at)
        return;
    while (at > line && ((at[-1] >= '0' && at[-1] <= '9') || at[-1] == '.'))
        at--;
    s = strtod(at, &end);
    if (end != at && s >= 0.0 && s < 1e9)
        *(int64_t *)user = (int64_t)(s * 1000.0 + 0.5);
}

/* One completed attempt directory, <local>-<base>.<random>: the proof's pair
 * key (dev_proof.c) plus mkdtemp's random suffix, which carries no order. */
struct obj_attempt {
    char logs[1100];
    char key[200];     /* "<local>-<base>", the producer's pair key */
    int64_t proof_ms;
    int64_t recorded;  /* newest started/landed_at of the pair's outcome rows,
                        * 0 when the ledger has no row for the pair */
    time_t mtime;      /* phases.txt mtime, the last-resort order only */
};

struct obj_attempts {
    struct obj_attempt *items;
    size_t n;
    size_t cap;
};

/* The pair key out of an attempt directory name: everything before the last
 * dot, or the whole name when it has none. */
static bool obj_attempt_key(const char *name, char *out, size_t cap)
{
    const char *dot = strrchr(name, '.');
    size_t n = dot && dot != name ? (size_t)(dot - name) : strlen(name);
    if (n == 0 || n >= cap)
        return false;
    memcpy(out, name, n);
    out[n] = '\0';
    return true;
}

static bool obj_attempts_add(struct obj_attempts *set,
                             const struct obj_attempt *a)
{
    if (set->n == set->cap) {
        size_t cap = set->cap ? set->cap * 2 : 16;
        struct obj_attempt *items = zcl_realloc(set->items, cap * sizeof(*items),
                                           "fleet_objectives_attempts");
        if (!items)
            return false;
        set->items = items;
        set->cap = cap;
    }
    set->items[set->n++] = *a;
    return true;
}

/* One outcome row's pair time, into the candidate that pair names. */
static void obj_attempts_note_row(struct obj_attempts *set,
                                  const struct json_value *row)
{
    char pair[200];
    const char *local = json_get_str(json_get(row, "local"));
    const char *base = json_get_str(json_get(row, "base"));
    int64_t at = json_get_int(json_get(row, "started"));
    int64_t landed = obj_row_landed_at(row);
    if (landed > at)
        at = landed;
    if (!local[0] || !base[0] || at <= 0 ||
        snprintf(pair, sizeof(pair), "%s-%s", local, base) >= (int)sizeof(pair))
        return;
    for (size_t i = 0; i < set->n; i++)
        if (strcmp(set->items[i].key, pair) == 0 && at > set->items[i].recorded)
            set->items[i].recorded = at;
}

/* Folds the outcome ledger into the candidates: each outcome row names its
 * tip pair (local, base), and the proof's attempt directory is named for the
 * same pair, so the newest started/landed_at of a pair's rows is the time
 * that attempt was recorded. A missing or unreadable ledger leaves every
 * candidate unrecorded. */
static void obj_attempts_record(struct obj_attempts *set, const char *outcomes)
{
    char line[OBJ_LINE_MAX];
    FILE *fp = outcomes ? fopen(outcomes, "r") : NULL;
    size_t len;
    int status;
    if (!fp)
        return;
    struct obj_ledger_reader reader = { .fp = fp };
    while ((status = obj_ledger_line(&reader, line, sizeof line, &len)) == 1) {
        struct json_value row;
        json_init(&row);
        if (json_read(&row, line, len) && row.type == JSON_OBJ)
            obj_attempts_note_row(set, &row);
        json_free(&row);
    }
    bool closed = fclose(fp) == 0;
    if (!closed || status < 0)
        for (size_t i = 0; i < set->n; i++)
            set->items[i].recorded = 0;
}

/* True when a ranks after b. phases.txt carries no wall-clock stamp (its rows
 * are durations from a monotonic clock) and the directory name's random
 * suffix carries no order, so the order is the attempt's recorded time: the
 * newest started/landed_at of its pair's outcome rows. An attempt with a
 * recorded time outranks one without. The phases.txt mtime is the LAST
 * fallback only, for attempts the ledger never saw or ties; anything that
 * rewrites the file can touch it, so it never overrides a recorded key. */
static bool obj_attempt_newer(const struct obj_attempt *a,
                              const struct obj_attempt *b)
{
    if (a->recorded != b->recorded)
        return a->recorded > b->recorded;
    if (a->mtime != b->mtime)
        return a->mtime > b->mtime;
    return strcmp(a->logs, b->logs) > 0;
}

/* Reads one attempt directory; false unless it is a COMPLETED attempt. */
static bool obj_attempt_load(const char *dir, const char *name,
                             struct obj_attempt *a)
{
    char phases[1200];
    struct stat st;
    int64_t ms = -1;
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
        return false;
    if (!obj_attempt_key(name, a->key, sizeof(a->key)) ||
        snprintf(a->logs, sizeof(a->logs), "%s/%s/logs", dir, name) >=
            (int)sizeof(a->logs) ||
        snprintf(phases, sizeof(phases), "%s/phases.txt", a->logs) >=
            (int)sizeof(phases))
        return false;
    if (stat(phases, &st) != 0 || !S_ISREG(st.st_mode))
        return false;
    if (!obj_log_lines(phases, obj_dimension_line, &ms) || ms < 0)
        return false;
    a->proof_ms = ms;
    a->mtime = st.st_mtime;
    return true;
}

/* The newest completed attempt, or false. */
static bool obj_newest_completed_attempt(const char *dir,
                                         const char *outcomes,
                                         struct zcl_objectives_proof *out)
{
    DIR *d = opendir(dir);
    struct dirent *e;
    struct obj_attempts set = {0};
    size_t best = 0;
    bool complete = true;
    if (!d)
        return false;
    while ((e = readdir(d))) {
        struct obj_attempt a = {0};
        if (obj_attempt_load(dir, e->d_name, &a) && !obj_attempts_add(&set, &a)) {
            complete = false;
            break;
        }
    }
    (void)closedir(d);
    if (!complete || set.n == 0) {
        free(set.items);
        return false;
    }
    obj_attempts_record(&set, outcomes);
    for (size_t i = 1; i < set.n; i++)
        if (obj_attempt_newer(&set.items[i], &set.items[best]))
            best = i;
    memcpy(out->logs, set.items[best].logs, sizeof(out->logs));
    memcpy(out->key, set.items[best].key, sizeof(out->key));
    out->proof_ms = set.items[best].proof_ms;
    free(set.items);
    return true;
}

/* Every file in logs ending in suffix that carries a wall line: the one with
 * the smallest name wins, so readdir order never decides. */
static bool obj_scan_logs(const char *logs, const char *suffix,
                          void (*fn)(const char *line, void *user),
                          char *path, size_t cap, int64_t *ms)
{
    DIR *d = opendir(logs);
    struct dirent *e;
    char best[256] = "";
    int64_t found = -1;
    if (!d)
        return false;
    while ((e = readdir(d))) {
        char cand[1400];
        int64_t v = -1;
        if (!obj_ends_with(e->d_name, suffix) ||
            strlen(e->d_name) >= sizeof(best) ||
            snprintf(cand, sizeof(cand), "%s/%s", logs, e->d_name) >=
                (int)sizeof(cand) ||
            !obj_log_lines(cand, fn, &v) || v < 0)
            continue;
        if (best[0] == '\0' || strcmp(e->d_name, best) < 0) {
            (void)snprintf(best, sizeof(best), "%s", e->d_name);
            found = v;
        }
    }
    (void)closedir(d);
    if (best[0] == '\0' ||
        snprintf(path, cap, "%s/%s", logs, best) >= (int)cap)
        return false;
    *ms = found;
    return true;
}

/* The wall of one log kind (".lint.log" / ".test.log") in an attempt. The
 * producer names it exactly "<key><suffix>" (dev_proof.c writes
 * "<logs>/<pair key>.<dimension>.log"), so that file is read first. A
 * directory that does not follow that name is scanned for every file with the
 * suffix, and the one that carries the wall line wins, the smallest name
 * first, so readdir order never decides. */
static bool obj_log_wall(const struct zcl_objectives_proof *proof, const char *suffix,
                         void (*fn)(const char *line, void *user),
                         char *path, size_t cap, int64_t *ms)
{
    *ms = -1;
    if (snprintf(path, cap, "%s/%s%s", proof->logs, proof->key, suffix) <
            (int)cap &&
        obj_log_lines(path, fn, ms) && *ms >= 0)
        return true;
    return obj_scan_logs(proof->logs, suffix, fn, path, cap, ms);
}

static bool obj_completed_attempt_read(const struct zcl_objectives_options *options,
                                  struct zcl_objectives_proof *proof,
                                  struct zcl_objective_value *v)
{
    char dirbuf[512], outbuf[512];
    const char *outcomes = NULL;
    const char *dir = options && options->attempts_dir ? options->attempts_dir
                                                        : NULL;
    if (!dir) {
        if (!obj_default_attempts_dir(dirbuf, sizeof(dirbuf))) {
            obj_set_reason(v, "%s", "state root unavailable");
            return false;
        }
        dir = dirbuf;
    }
    if (!obj_resolve_outcomes(options, outbuf, sizeof(outbuf), &outcomes))
        outcomes = NULL;
    if (!obj_newest_completed_attempt(dir, outcomes, proof)) {
        obj_set_reason(v, "no completed proof attempt under %s", dir);
        return false;
    }
    return true;
}

/* A request shares its first selection, including a failure. Log reads stay
 * separate so each dimension retains its own missing and parsing behavior. */
static bool obj_completed_attempt(const struct zcl_objectives_options *options,
                                  struct zcl_objectives_proof *proof,
                                  struct zcl_objective_value *v)
{
    struct zcl_objectives_proof_cache *c = options ? options->proof_cache : NULL;
    memset(proof, 0, sizeof *proof);
    if (!c)
        return obj_completed_attempt_read(options, proof, v);
    if (!c->filled) {
        c->ok = obj_completed_attempt_read(options, proof, v);
        if (c->ok) {
            c->proof = *proof;
        }
        (void)snprintf(c->reason, sizeof c->reason, "%s", v->reason);
        c->filled = true;
    } else if (c->ok) {
        *proof = c->proof;
    }
    if (!c->ok)
        (void)snprintf(v->reason, sizeof v->reason, "%s", c->reason);
    return c->ok;
}

static struct zcl_objective_value obj_log_wall_s(
    const struct zcl_objectives_options *options, const char *suffix,
    void (*fn)(const char *line, void *user))
{
    struct zcl_objective_value v = {0};
    struct zcl_objectives_proof proof;
    char log[1300];
    int64_t ms = -1;
    if (!obj_completed_attempt(options, &proof, &v))
        return v;
    if (!obj_log_wall(&proof, suffix, fn, log, sizeof(log), &ms)) {
        obj_set_reason(&v, "no wall line in any *%s of the newest completed "
                           "attempt", suffix);
        return v;
    }
    v.measured = true;
    v.value = (ms + 500) / 1000;
    return v;
}

static struct zcl_objective_value obj_proof_lint_wall_s(
    const struct zcl_objectives_options *options)
{
    return obj_log_wall_s(options, ".lint.log", obj_lint_wall_line);
}

static struct zcl_objective_value obj_proof_test_wall_s(
    const struct zcl_objectives_options *options)
{
    return obj_log_wall_s(options, ".test.log", obj_test_wall_line);
}

static struct zcl_objective_value obj_proof_wall_s(
    const struct zcl_objectives_options *options)
{
    struct zcl_objective_value v = {0};
    struct zcl_objectives_proof proof;
    if (!obj_completed_attempt(options, &proof, &v))
        return v;
    v.measured = true;
    v.value = (proof.proof_ms + 500) / 1000;
    return v;
}

/* ── outcomes.jsonl windows ───────────────────────────────────────────── */

#define OBJ_DAY_S 86400
#define OBJ_HISTORY_DAYS_RATE 7
#define OBJ_HISTORY_DAYS_PRODUCT 7
#define OBJ_HISTORY_DAYS_CHURN 10

static int64_t obj_now(const struct zcl_objectives_options *options)
{
    return options && options->now > 0 ? options->now : platform_time_wall_unix();
}

static int64_t obj_utc_midnight(int64_t t)
{
    int64_t rem = t % OBJ_DAY_S;
    return t - (rem < 0 ? rem + OBJ_DAY_S : rem);
}

/* When an outcome row happened: landed_at when the writer stamped one, else
 * its ts (the submit time, the best a row from before landed_at can give). */
static bool obj_row_when(const struct json_value *row, int64_t *out)
{
    int64_t at = obj_row_landed_at(row);
    if (at > 0) {
        *out = at;
        return true;
    }
    return obj_parse_iso8601(json_get_str(json_get(row, "ts")), out);
}

struct obj_window {
    int64_t end;
    int64_t today_start;
    int64_t week_start;
    int64_t landed_today;
    int64_t landed_week;
    int64_t failed_week;
};

static void obj_window_row(const struct json_value *row, void *user)
{
    struct obj_window *w = user;
    const char *state = json_get_str(json_get(row, "state"));
    bool landed = strcmp(state, "landed") == 0;
    int64_t when;
    if ((!landed && strcmp(state, "failed") != 0) || !obj_row_when(row, &when))
        return;
    if (when > w->end)
        return;
    if (when >= w->week_start) {
        if (landed)
            w->landed_week++;
        else
            w->failed_week++;
    }
    if (landed && when >= w->today_start)
        w->landed_today++;
}

static bool obj_outcomes_window_read(const struct zcl_objectives_options *options,
                                     struct obj_window *w,
                                     struct zcl_objective_value *v)
{
    char path[512];
    const char *use;
    int64_t now = obj_now(options);
    memset(w, 0, sizeof(*w));
    w->end = now;
    w->today_start = obj_utc_midnight(now);
    w->week_start = now - (int64_t)OBJ_HISTORY_DAYS_RATE * OBJ_DAY_S;
    if (!obj_resolve_outcomes(options, path, sizeof(path), &use)) {
        obj_set_reason(v, "%s", "state root unavailable");
        return false;
    }
    return zcl_objectives_ledger_walk(use, obj_window_row, w, v->reason,
                                      sizeof(v->reason));
}

/* A request shares its first complete observation, including a read failure.
 * NULL preserves independent reads for callers measuring individual rows. */
static bool obj_outcomes_window(const struct zcl_objectives_options *options,
                                struct obj_window *w,
                                struct zcl_objective_value *v)
{
    struct zcl_objectives_window_cache *c = options ? options->window_cache : NULL;
    if (!c)
        return obj_outcomes_window_read(options, w, v);
    if (!c->filled) {
        c->ok = obj_outcomes_window_read(options, w, v);
        c->end = w->end; c->today_start = w->today_start; c->week_start = w->week_start;
        c->landed_today = w->landed_today; c->landed_week = w->landed_week;
        c->failed_week = w->failed_week;
        (void)snprintf(c->reason, sizeof(c->reason), "%s", v->reason);
        c->filled = true;
    } else {
        w->end = c->end; w->today_start = c->today_start; w->week_start = c->week_start;
        w->landed_today = c->landed_today; w->landed_week = c->landed_week;
        w->failed_week = c->failed_week;
        (void)snprintf(v->reason, sizeof(v->reason), "%s", c->reason);
    }
    return c->ok;
}

static struct zcl_objective_value obj_landed_rows_today(
    const struct zcl_objectives_options *options)
{
    struct zcl_objective_value v = {0};
    struct obj_window w;
    if (!obj_outcomes_window(options, &w, &v))
        return v;
    v.measured = true;
    v.value = w.landed_today;
    return v;
}

static struct zcl_objective_value obj_land_success_rate_7d(
    const struct zcl_objectives_options *options)
{
    struct zcl_objective_value v = {0};
    struct obj_window w;
    int64_t total;
    if (!obj_outcomes_window(options, &w, &v))
        return v;
    total = w.landed_week + w.failed_week;
    if (total == 0) {
        obj_set_reason(&v, "%s", "no landed or failed outcome in 7 days");
        return v;
    }
    v.measured = true;
    v.value = (w.landed_week * 100 + total / 2) / total;
    return v;
}

/* ── land_failure_repeats ─────────────────────────────────────────────── */

/* A failed land outcome is keyed by what failed, and the objective is the
 * highest count of in-window failed outcomes sharing one key. The window is
 * the OBJ_REPEAT_WINDOW_S before the NEWEST outcome's ts (never the wall
 * clock), so a fixture ledger answers the same on every day. State `conflict`
 * is a rebase problem and `cancelled`/`fenced` are not failures: only state
 * `failed` counts. The outcome rows carry no train field for a member that
 * re-proves alone, so one failure is deduped by (key, tip): the same tip
 * failing the same way on a later attempt counts once. */
#define OBJ_REPEAT_WINDOW_S ((int64_t)24 * 3600)
#define OBJ_KEY_MAX 256u
#define OBJ_TIP_MAX 48u
#define OBJ_CAPABILITY_LOG_MAX (1024u * 1024u)

struct obj_failure {
    char key[OBJ_KEY_MAX];
    char tip[OBJ_TIP_MAX];
};

struct obj_repeats {
    int64_t newest; /* newest ts of any row, 0 until one parses */
    int64_t floor;  /* first in-window ts, set before the second walk */
    struct obj_failure *items;
    size_t n;
    size_t cap;
    bool oom;
};

static void obj_repeat_put(char *out, size_t cap, const char *s, size_t len)
{
    if (len >= cap)
        len = cap - 1u;
    memcpy(out, s, len);
    out[len] = '\0';
}

static bool obj_key_char(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '-';
}

/* A test row's detail starts "test <group>: ..."; a detail with no group
 * ("test: no FAIL line ...") keys as plain "test". */
static void obj_repeat_test_key(const char *detail, char *out, size_t cap)
{
    size_t len = 0;
    if (strncmp(detail, "test ", 5) == 0)
        while (obj_key_char(detail[5 + len]))
            len++;
    if (len == 0)
        (void)snprintf(out, cap, "%s", "test");
    else
        obj_repeat_put(out, cap, detail + 5, len);
}

/* A lint row's detail names its gate as the first `check-...` token. */
static void obj_repeat_lint_key(const char *detail, char *out, size_t cap)
{
    const char *at = strstr(detail, "check-");
    size_t len = 0;
    while (at && obj_key_char(at[len]))
        len++;
    if (len == 0)
        (void)snprintf(out, cap, "%s", "lint");
    else
        obj_repeat_put(out, cap, at, len);
}

/* Capability outcomes truncate detail before the actionable violation. Read
 * the first source reach from the retained land log so unrelated omissions
 * do not look like one recurring gate failure. Missing or unfamiliar evidence
 * retains the gate-key fallback. */
static bool obj_repeat_capability_line(char *line, char *out, size_t cap,
                                       bool *found)
{
    *found = false;
    const char *violation = strstr(line, "VIOLATION");
    const char *reach = violation ? strstr(violation, "undeclared reach: ")
                                  : NULL;
    if (!reach)
        return false;
    const char *source = reach + strlen("undeclared reach: ");
    const char *uses = strstr(source, " uses ");
    if (!uses)
        return false;
    const char *capability = uses + strlen(" uses ");
    size_t source_len = (size_t)(uses - source);
    size_t capability_len = 0;
    while (obj_key_char(capability[capability_len]))
        capability_len++;
    if (source_len == 0 || capability_len == 0)
        return false;
    int n = snprintf(out, cap, "capability:%.*s:%.*s", (int)source_len, source,
                     (int)capability_len, capability);
    *found = n > 0 && (size_t)n < cap;
    return true;
}

bool zcl_objectives_capability_failure_key(const struct json_value *row,
                                            char *out, size_t cap)
{
    const char *detail = json_get_str(json_get(row, "detail"));
    const char *path = json_get_str(json_get(row, "log_path"));
    if (!strstr(detail, "check-capability-closure") || !path[0])
        return false;
    FILE *fp = fopen(path, "rb");
    if (!fp)
        return false;
    char *log = zcl_malloc(OBJ_CAPABILITY_LOG_MAX + 1u,
                           "fleet_objectives_capability_log");
    if (!log) {
        (void)fclose(fp);
        return false;
    }
    size_t len = fread(log, 1, OBJ_CAPABILITY_LOG_MAX, fp);
    bool valid = !ferror(fp) && !memchr(log, 0, len);
    (void)fclose(fp);
    if (!valid) {
        free(log);
        return false;
    }
    log[len] = '\0';
    bool found = false;
    for (char *line = log; line && *line;) {
        char *next = strchr(line, '\n');
        if (next)
            *next++ = '\0';
        if (obj_repeat_capability_line(line, out, cap, &found))
            break;
        line = next;
    }
    free(log);
    return found;
}

/* Any other dimension keys as itself, cut at its first ':' (some carry a
 * path suffix); a row with no dimension keys as "failed". */
static void obj_repeat_key(const struct json_value *row, char *out, size_t cap)
{
    const char *dim = json_get_str(json_get(row, "dimension"));
    const char *detail = json_get_str(json_get(row, "detail"));
    size_t len = 0;
    if (strcmp(dim, "test") == 0) {
        obj_repeat_test_key(detail, out, cap);
        return;
    }
    if (strcmp(dim, "lint") == 0) {
        if (zcl_objectives_capability_failure_key(row, out, cap))
            return;
        obj_repeat_lint_key(detail, out, cap);
        return;
    }
    while (dim[len] && dim[len] != ':')
        len++;
    if (len == 0)
        (void)snprintf(out, cap, "%s", "failed");
    else
        obj_repeat_put(out, cap, dim, len);
}

static void obj_repeats_newest_row(const struct json_value *row, void *user)
{
    struct obj_repeats *r = user;
    int64_t ts;
    if (obj_parse_iso8601(json_get_str(json_get(row, "ts")), &ts) &&
        ts > r->newest)
        r->newest = ts;
}

static bool obj_repeats_add(struct obj_repeats *r, const char *key,
                            const char *tip)
{
    for (size_t i = 0; i < r->n; i++)
        if (strcmp(r->items[i].key, key) == 0 &&
            strcmp(r->items[i].tip, tip) == 0)
            return true;
    if (r->n == r->cap) {
        size_t next = r->cap ? r->cap * 2u : 32u;
        struct obj_failure *grown = zcl_realloc(
            r->items, next * sizeof(*grown), "fleet_objectives_failures");
        if (!grown)
            return false;
        r->items = grown;
        r->cap = next;
    }
    obj_repeat_put(r->items[r->n].key, OBJ_KEY_MAX, key, strlen(key));
    obj_repeat_put(r->items[r->n].tip, OBJ_TIP_MAX, tip, strlen(tip));
    r->n++;
    return true;
}

static void obj_repeats_failed_row(const struct json_value *row, void *user)
{
    struct obj_repeats *r = user;
    char key[OBJ_KEY_MAX];
    int64_t ts;
    if (r->oom || strcmp(json_get_str(json_get(row, "state")), "failed") != 0)
        return;
    if (!obj_parse_iso8601(json_get_str(json_get(row, "ts")), &ts) ||
        ts < r->floor)
        return;
    obj_repeat_key(row, key, sizeof(key));
    if (!obj_repeats_add(r, key, json_get_str(json_get(row, "tip"))))
        r->oom = true;
}

/* The highest per-key count, the first key to reach it on a tie. */
static size_t obj_repeats_top(const struct obj_repeats *r, size_t *at)
{
    size_t best = 0;
    *at = 0;
    for (size_t i = 0; i < r->n; i++) {
        size_t count = 0;
        for (size_t j = 0; j < r->n; j++)
            if (strcmp(r->items[i].key, r->items[j].key) == 0)
                count++;
        if (count > best) {
            best = count;
            *at = i;
        }
    }
    return best;
}

static bool obj_repeats_collect(const char *path, struct obj_repeats *r,
                                struct zcl_objective_value *v)
{
    memset(r, 0, sizeof(*r));
    if (!zcl_objectives_ledger_walk(path, obj_repeats_newest_row, r, v->reason,
                                    sizeof(v->reason)))
        return false;
    r->floor = r->newest - OBJ_REPEAT_WINDOW_S;
    if (!zcl_objectives_ledger_walk(path, obj_repeats_failed_row, r, v->reason,
                                    sizeof(v->reason)))
        return false;
    if (r->oom) {
        obj_set_reason(v, "%s", "out of memory counting failures");
        return false;
    }
    return true;
}

static struct zcl_objective_value obj_land_failure_repeats(
    const struct zcl_objectives_options *options)
{
    struct zcl_objective_value v = {0};
    struct obj_repeats r;
    char path[512];
    const char *use;
    size_t at, top;

    if (!obj_resolve_outcomes(options, path, sizeof(path), &use)) {
        obj_set_reason(&v, "%s", "state root unavailable");
        return v;
    }
    if (obj_repeats_collect(use, &r, &v)) {
        top = obj_repeats_top(&r, &at);
        v.measured = true;
        v.value = (int64_t)top;
        if (top > 0)
            (void)snprintf(v.note, sizeof(v.note), "%s failed in %zu row%s",
                           r.items[at].key, top, top == 1 ? "" : "s");
    }
    free(r.items);
    return v;
}

/* ── origin/main checkout inputs ──────────────────────────────────────── */

#define OBJ_ORIGIN_MAIN "refs/remotes/origin/main"
#define OBJ_BLOB_MAX (1024u * 1024u)
#define OBJ_LIST_MAX 16384u
#define OBJ_SPAWN_MS 5000
#define OBJ_LINTC_REL "tools/lint/lintc"
#define OBJ_CYCLO_REL "tools/lint/cyclomatic_complexity_baseline.txt"

static const char *obj_repo_or_dot(const struct zcl_objectives_options *options)
{
    return options && options->repo ? options->repo : ".";
}

/* True when origin/main resolves in repo. Never fetches, and never falls back
 * to HEAD: a repo without origin/main reads its working tree instead. */
static bool obj_origin_resolves(const char *repo)
{
    const char *argv[] = {"git", "-C", repo, "rev-parse", "--verify",
                          "--quiet", OBJ_ORIGIN_MAIN, NULL};
    char out[64];
    return zcl_spawn_capture(argv, out, sizeof(out), OBJ_SPAWN_MS) == 0;
}

/* The stored bytes of repo-relative `rel` at revision, in a fresh buffer of
 * *len bytes. NULL when git cannot give the whole blob within OBJ_BLOB_MAX
 * bytes. `cat-file blob` runs no textconv or filters. */
char *zcl_objectives_checkout_blob(const char *repo, const char *revision,
                                   const char *rel, size_t *len)
{
    char spec[1024];
    const char *argv[] = {"git", "-C", repo, "cat-file", "blob", spec, NULL};
    struct zcl_spawn_binary_observation seen;
    char *buf;
    if (snprintf(spec, sizeof(spec), "%s:%s", revision, rel) >=
        (int)sizeof(spec))
        return NULL;
    buf = zcl_malloc(OBJ_BLOB_MAX, "fleet_objectives_blob");
    if (!buf)
        return NULL;
    struct zcl_result result = zcl_spawn_capture_binary(
        argv, buf, OBJ_BLOB_MAX, OBJ_SPAWN_MS, &seen);
    if (!result.ok || !seen.eof || seen.overflow || !seen.exit_observed ||
        seen.exit_code != 0) {
        free(buf);
        return NULL;
    }
    *len = seen.output_len;
    return buf;
}

bool zcl_objectives_checkout_revision(const char *repo, char out[65])
{
    const char *argv[] = {"git", "-C", repo, "rev-parse", "--verify",
                          "--quiet", OBJ_ORIGIN_MAIN "^{commit}", NULL};
    char text[128];
    out[0] = '\0';
    if (!obj_origin_resolves(repo))
        return true;
    if (zcl_spawn_capture(argv, text, sizeof(text), OBJ_SPAWN_MS) != 0)
        return false;
    size_t n = strcspn(text, "\r\n");
    if ((n != 40 && n != 64) || text[n] == '\0')
        return false;
    memcpy(out, text, n);
    out[n] = '\0';
    return true;
}

/* A read stream over an origin/main blob. fmemopen rejects an empty buffer,
 * and an empty blob reads as one blank line, which no baseline row counts. */
static FILE *obj_blob_stream(char *blob, size_t len)
{
    if (len == 0) {
        blob[0] = '\n';
        len = 1;
    }
    return platform_memory_stream_open_read(blob, len);
}

/* Counts an open stream, then closes it and frees its blob (NULL for a file).
 * `what` is the noun phrase the reason names, e.g. "pin row in baseline X". */
static struct zcl_objective_value obj_count_done(
    FILE *fp, char *blob, zcl_objectives_stream_count count, const char *what,
    struct zcl_objective_value v)
{
    int64_t n = count(fp);
    (void)fclose(fp);
    free(blob);
    if (n == -2)
        obj_set_reason(&v, "malformed %s", what);
    else if (n < 0)
        obj_set_reason(&v, "cannot read %s", what);
    else {
        v.measured = true;
        v.value = n;
    }
    return v;
}

/* Counts an explicit path on disk; the caller's own override, not origin/main. */
static struct zcl_objective_value obj_count_path(
    const char *path, zcl_objectives_stream_count count)
{
    struct zcl_objective_value v = {0};
    char what[1200];
    FILE *fp = fopen(path, "r");
    if (!fp) {
        obj_set_reason(&v, "no baseline file at %s", path);
        return v;
    }
    (void)snprintf(what, sizeof(what), "pin row in baseline %s", path);
    return obj_count_done(fp, NULL, count, what, v);
}

struct zcl_objective_value zcl_objectives_count_checkout(
    const char *repo, const char *rel, zcl_objectives_stream_count count,
    const char *what)
{
    char revision[65];
    if (!zcl_objectives_checkout_revision(repo, revision)) {
        struct zcl_objective_value v = {0};
        obj_set_reason(&v, "%s", "cannot resolve origin/main");
        return v;
    }
    return zcl_objectives_count_revision(repo, revision, rel, count, what);
}

struct zcl_objective_value zcl_objectives_count_revision(
    const char *repo, const char *revision, const char *rel,
    zcl_objectives_stream_count count, const char *what)
{
    struct zcl_objective_value v = {0};
    char path[1024];
    size_t len = 0;
    char *blob;
    FILE *fp;
    if (revision[0]) {
        blob = zcl_objectives_checkout_blob(repo, revision, rel, &len);
        if (!blob) {
            obj_set_reason(&v, "cannot read %s on origin/main", rel);
            return v;
        }
        fp = obj_blob_stream(blob, len);
        if (!fp) {
            free(blob);
            obj_set_reason(&v, "cannot read %s on origin/main", rel);
            return v;
        }
        (void)snprintf(v.note, sizeof(v.note), "%s", ZCL_OBJECTIVES_NOTE_ORIGIN);
        return obj_count_done(fp, blob, count, what, v);
    }
    if (snprintf(path, sizeof(path), "%s/%s", repo, rel) >= (int)sizeof(path)) {
        obj_set_reason(&v, "%s", "repo path too long");
        return v;
    }
    (void)snprintf(v.note, sizeof(v.note), "%s", ZCL_OBJECTIVES_NOTE_WORKTREE);
    fp = fopen(path, "r");
    if (!fp) {
        obj_set_reason(&v, "no file at %s", path);
        return v;
    }
    return obj_count_done(fp, NULL, count, what, v);
}

/* ── git log ──────────────────────────────────────────────────────────── */

/* The repo's origin/main, never fetched; HEAD only when it is absent. */
static const char *obj_git_main_ref(const char *repo)
{
    const char *argv[] = {"git", "-C", repo, "rev-parse", "--verify",
                          "--quiet", "refs/remotes/origin/main", NULL};
    char out[256];
    return zcl_spawn_capture(argv, out, sizeof(out), 5000) == 0
               ? "refs/remotes/origin/main"
               : "HEAD";
}

#define OBJ_GIT_OUT_MAX 65536u
#define OBJ_GIT_PATHS_MAX 8u

/* Commits reachable from the main ref with a committer time in the inclusive
 * `since` through `until` window, limited to `paths` when any. One %ct keeps
 * the output small; the count is a bounded read, and a full buffer is a
 * failure rather than a short count. The date filter must not prune recent
 * ancestors behind an old-dated commit (Git 2.37 and later). */
static bool obj_git_count_since(const char *repo, int64_t since, int64_t until,
                                const char *const *paths, size_t npaths,
                                int64_t *count)
{
    const char *argv[8 + OBJ_GIT_PATHS_MAX + 2];
    char since_arg[48];
    char *out = zcl_malloc(OBJ_GIT_OUT_MAX, "fleet_objectives_git");
    size_t n = 0;
    int64_t seen = 0;
    bool ok;
    if (!out || npaths > OBJ_GIT_PATHS_MAX ||
        snprintf(since_arg, sizeof(since_arg), "--since-as-filter=%lld",
                 (long long)since) >= (int)sizeof(since_arg)) {
        free(out);
        return false;
    }
    argv[n++] = "git";
    argv[n++] = "-C";
    argv[n++] = repo;
    argv[n++] = "log";
    argv[n++] = "--format=%ct";
    argv[n++] = since_arg;
    argv[n++] = obj_git_main_ref(repo);
    if (npaths) {
        argv[n++] = "--";
        for (size_t i = 0; i < npaths; i++)
            argv[n++] = paths[i];
    }
    argv[n] = NULL;
    ok = zcl_spawn_capture(argv, out, OBJ_GIT_OUT_MAX, 5000) == 0 &&
         strlen(out) < OBJ_GIT_OUT_MAX - 1u;
    for (const char *p = out; ok && *p;) {
        char *end;
        long long ct = strtoll(p, &end, 10);
        if (end != p && ct >= since && ct <= until)
            seen++;
        p = strchr(end, '\n');
        p = p ? p + 1 : end + strlen(end);
    }
    free(out);
    *count = seen;
    return ok;
}

static struct zcl_objective_value obj_git_window(
    const struct zcl_objectives_options *options, int64_t since, int64_t until,
    const char *const *paths, size_t npaths, int64_t *count)
{
    struct zcl_objective_value v = {0};
    const char *repo = options && options->repo ? options->repo : ".";
    if (!obj_git_count_since(repo, since, until, paths, npaths, count))
        obj_set_reason(&v, "git log failed in %s", repo);
    else
        v.measured = true;
    return v;
}

static struct zcl_objective_value obj_commits_landed_today(
    const struct zcl_objectives_options *options)
{
    int64_t now = obj_now(options);
    int64_t count = 0;
    struct zcl_objective_value v = obj_git_window(
        options, obj_utc_midnight(now), now, NULL, 0, &count);
    v.value = count;
    return v;
}

static const char *const k_product_paths[] = {"core/", "engine/", "contexts/",
                                              "apps/", "platform/"};
/* Paths that were generated in past commits; matched against git history, so a
 * path that has since left the tree still counts. Never shown as a document. */
static const char *const k_generated_paths[] = {
    "docs/CAPABILITY_INVENTORY.jsonl",
    "docs/API_REFERENCE.md", // error-doc-ref-ok: a git history path, not a document reference
};

/* Share, in percent, of the window's commits that touch a product path. */
static struct zcl_objective_value obj_product_commit_share_7d(
    const struct zcl_objectives_options *options)
{
    int64_t now = obj_now(options);
    int64_t since = now - (int64_t)OBJ_HISTORY_DAYS_PRODUCT * OBJ_DAY_S;
    int64_t total = 0, product = 0;
    struct zcl_objective_value v = obj_git_window(options, since, now, NULL, 0, &total);
    if (!v.measured)
        return v;
    v = obj_git_window(options, since, now, k_product_paths,
                       sizeof(k_product_paths) / sizeof(k_product_paths[0]),
                       &product);
    if (!v.measured)
        return v;
    if (total == 0) {
        obj_set_reason(&v, "%s", "no origin/main commit in 7 days");
        return v;
    }
    v.value = (product * 100 + total / 2) / total;
    return v;
}

static struct zcl_objective_value obj_generated_churn_10d(
    const struct zcl_objectives_options *options)
{
    int64_t now = obj_now(options);
    int64_t count = 0;
    struct zcl_objective_value v = obj_git_window(
        options, now - (int64_t)OBJ_HISTORY_DAYS_CHURN * OBJ_DAY_S, now,
        k_generated_paths,
        sizeof(k_generated_paths) / sizeof(k_generated_paths[0]), &count);
    v.value = count;
    return v;
}

/* ── lintc line ceiling ───────────────────────────────────────────────── */

static int64_t obj_file_line_count(const char *path)
{
    FILE *fp = fopen(path, "r");
    int64_t lines = 0;
    int c, last = '\n';
    if (!fp)
        return -1;
    while ((c = fgetc(fp)) != EOF) {
        if (c == '\n')
            lines++;
        last = c;
    }
    if (ferror(fp))
        lines = -1;
    if (last != '\n' && lines >= 0)
        lines++; /* count a final unterminated line */
    (void)fclose(fp);
    return lines;
}

/* Lines in buf[0..len): every newline, and a final unterminated line. */
static int64_t obj_buf_line_count(const char *buf, size_t len)
{
    int64_t lines = 0;
    for (size_t i = 0; i < len; i++) {
        if (buf[i] == '\n')
            lines++;
    }
    if (len && buf[len - 1] != '\n')
        lines++;
    return lines;
}

/* Counts the oversized .c families in a directory on disk. */
static void obj_lint_over_disk(const char *dir, struct zcl_objective_value *v)
{
    DIR *d = opendir(dir);
    struct dirent *e;
    int64_t over = 0;
    if (!d) {
        obj_set_reason(v, "cannot open %s", dir);
        return;
    }
    while ((e = readdir(d))) {
        char path[1024];
        int64_t lines;
        if (!obj_ends_with(e->d_name, ".c"))
            continue;
        if (snprintf(path, sizeof(path), "%s/%s", dir, e->d_name) <= 0)
            continue;
        lines = obj_file_line_count(path);
        if (lines < 0) {
            obj_set_reason(v, "cannot read lint family %s", path);
            (void)closedir(d);
            return;
        }
        if (lines > OBJ_LINT_CEILING_LINES)
            over++;
    }
    (void)closedir(d);
    v->measured = true;
    v->value = over;
}

#define OBJ_LINT_BATCH 64u

struct obj_lint_batch {
    char *oids[OBJ_LINT_BATCH];
    size_t sizes[OBJ_LINT_BATCH];
    size_t count, bytes;
};

/* git show concatenates raw blob bytes in argument order. Check the entire
 * capture before dividing it using the sizes from the pinned tree. */
static bool obj_lint_batch_read(const char *repo, struct obj_lint_batch *batch,
                                int64_t *over)
{
    const char *argv[OBJ_LINT_BATCH + 9] = {
        "git", "-C", repo, "--no-pager", "show", "--no-ext-diff",
        "--no-textconv", "--format="
    };
    struct zcl_spawn_binary_observation seen = {0};
    if (!batch->count) return true;
    for (size_t i = 0; i < batch->count; i++) argv[8 + i] = batch->oids[i];
    argv[8 + batch->count] = NULL;
    char *buf = zcl_malloc(OBJ_BLOB_MAX, "fleet_objectives_lint_batch");
    if (!buf) return false;
    struct zcl_result result = zcl_spawn_capture_binary(
        argv, buf, OBJ_BLOB_MAX, OBJ_SPAWN_MS, &seen);
    bool ok = result.ok && seen.eof && !seen.overflow && seen.exit_observed &&
              seen.exit_code == 0 && seen.output_len == batch->bytes;
    if (ok) {
        size_t off = 0;
        for (size_t i = 0; i < batch->count; i++) {
            if (obj_buf_line_count(buf + off, batch->sizes[i]) > OBJ_LINT_CEILING_LINES)
                (*over)++;
            off += batch->sizes[i];
        }
    }
    free(buf);
    batch->count = 0;
    batch->bytes = 0;
    return ok;
}

static bool obj_lint_blob_oid_valid(const char *id)
{
    size_t n = strlen(id);
    if (n != 40 && n != 64) return false;
    for (size_t i = 0; i < n; i++)
        if (!((id[i] >= '0' && id[i] <= '9') || (id[i] >= 'a' && id[i] <= 'f')))
            return false;
    return true;
}

static bool obj_lint_blob_size(const char *text, size_t *size)
{
    if (!text[0]) return false;
    for (size_t i = 0; text[i]; i++)
        if (text[i] < '0' || text[i] > '9') return false;
    char *end;
    errno = 0;
    unsigned long long value = strtoull(text, &end, 10);
    if (errno || *end || value > OBJ_BLOB_MAX) return false;
    *size = (size_t)value;
    return true;
}

/* The tree header precedes a tab and a NUL-framed path. */
static bool obj_lint_tree_entry(char *line, char **oid, size_t *size,
                                char **path)
{
    char mode[7], type[8], size_text[32];
    int used = 0;
    char *tab = strchr(line, '\t');
    if (!tab) return false;
    *tab = '\0';
    char id[65];
    if (sscanf(line, "%6s %7s %64s %31s%n", mode, type, id, size_text, &used) != 4 ||
        line[used] != '\0' || strcmp(type, "blob") != 0 ||
        (strcmp(mode, "100644") && strcmp(mode, "100755") && strcmp(mode, "120000")))
        return false;
    if (!obj_lint_blob_oid_valid(id) || !obj_lint_blob_size(size_text, size)) return false;
    char *id_start = strstr(line, id);
    if (!id_start) return false;
    id_start[strlen(id)] = '\0';
    *oid = id_start;
    *path = tab + 1;
    return true;
}

/* Git's NUL-framed names preserve newlines and reject incomplete records. */
static bool obj_lint_origin_walk(const char *repo, char *names, size_t len, int64_t *over,
                                 int64_t *families)
{
    size_t off = 0;
    struct obj_lint_batch batch = {0};
    while (off < len) {
        char *line = names + off;
        char *end = memchr(line, '\0', len - off);
        char *oid, *path = end ? memchr(line, '\t', (size_t)(end - line)) : NULL;
        size_t size;
        if (!end || end == line || !path ||
            strncmp(path + 1, OBJ_LINTC_REL "/", sizeof(OBJ_LINTC_REL)) != 0)
            return false;
        if (obj_ends_with(path + 1, ".c")) {
            if (!obj_lint_tree_entry(line, &oid, &size, &path)) return false;
            (*families)++;
            if ((batch.count == OBJ_LINT_BATCH || size > OBJ_BLOB_MAX - batch.bytes) &&
                !obj_lint_batch_read(repo, &batch, over))
                return false;
            batch.oids[batch.count] = oid;
            batch.sizes[batch.count++] = size;
            batch.bytes += size;
        }
        off = (size_t)(end - names) + 1;
    }
    return obj_lint_batch_read(repo, &batch, over);
}

/* Grow only after an observed overflow; the existing blob budget bounds the
 * metadata listing too, which can conservatively refuse a very large tree.
 * Every incomplete, timed-out or failed capture is refused. */
static char *obj_lint_origin_names(const char *repo, const char *revision,
                                   size_t *len)
{
    const char *argv[] = {"git", "-C", repo, "ls-tree", "-l", "-z",
                          revision, OBJ_LINTC_REL "/", NULL};
    size_t cap = OBJ_LIST_MAX;
    for (;;) {
        struct zcl_spawn_binary_observation seen = {0};
        char *names = zcl_malloc(cap, "fleet_objectives_lintc");
        if (!names) return NULL;
        struct zcl_result result = zcl_spawn_capture_binary(
            argv, names, cap, OBJ_SPAWN_MS, &seen);
        if (result.ok && seen.eof && !seen.overflow && seen.exit_observed && seen.exit_code == 0) {
            *len = seen.output_len;
            return names;
        }
        free(names);
        if (!seen.overflow || seen.timed_out || cap >= OBJ_BLOB_MAX)
            return NULL;
        cap *= 2;
        if (cap > OBJ_BLOB_MAX) cap = OBJ_BLOB_MAX;
    }
}

/* Counts the oversized .c families of tools/lint/lintc at origin/main. */
static void obj_lint_over_origin(const char *repo, const char *revision,
                                 struct zcl_objective_value *v)
{
    size_t len = 0;
    char *names;
    int64_t over = 0, families = 0;
    if (!(names = obj_lint_origin_names(repo, revision, &len))) {
        obj_set_reason(v, "cannot list %s on origin/main", OBJ_LINTC_REL);
        return;
    }
    if (!obj_lint_origin_walk(repo, names, len, &over, &families)) {
        obj_set_reason(v, "%s", "cannot read a lint family on origin/main");
    } else if (families == 0) {
        obj_set_reason(v, "no lint family at origin/main %s", OBJ_LINTC_REL);
    } else {
        v->measured = true;
        v->value = over;
    }
    free(names);
}

static bool obj_lint_revision_is_commit(const char *repo, const char *revision)
{
    const char *argv[] = {"git", "-C", repo, "cat-file", "-t", "--", revision, NULL};
    char type[32];
    return zcl_spawn_capture(argv, type, sizeof(type), OBJ_SPAWN_MS) == 0 &&
           strcmp(type, "commit\n") == 0;
}

/* The oversized .c families. An explicit lintc_dir wins; otherwise use a
 * supplied commit or forced worktree, or resolve origin/main automatically
 * with worktree fallback when no origin exists. */
static struct zcl_objective_value obj_lint_families_over_ceiling(
    const struct zcl_objectives_options *options)
{
    struct zcl_objective_value v = {0};
    const char *repo = obj_repo_or_dot(options);
    const char *revision = options ? options->checkout_revision : NULL;
    char resolved[65];
    char dir[1024];
    if (options && options->lintc_dir) {
        obj_lint_over_disk(options->lintc_dir, &v);
        return v;
    }
    if (!revision) {
        if (!zcl_objectives_checkout_revision(repo, resolved)) {
            obj_set_reason(&v, "%s", "cannot resolve origin/main commit");
            return v;
        }
        revision = resolved;
    } else if (revision[0] && !obj_lint_revision_is_commit(repo, revision)) {
        obj_set_reason(&v, "%s", "cannot resolve selected commit");
        return v;
    }
    if (revision[0]) {
        obj_lint_over_origin(repo, revision, &v);
        (void)snprintf(v.note, sizeof(v.note), "%s", ZCL_OBJECTIVES_NOTE_ORIGIN);
        return v;
    }
    if (snprintf(dir, sizeof(dir), "%s/%s", repo, OBJ_LINTC_REL) >=
        (int)sizeof(dir)) {
        obj_set_reason(&v, "%s", "repo path too long");
        return v;
    }
    obj_lint_over_disk(dir, &v);
    (void)snprintf(v.note, sizeof(v.note), "%s", ZCL_OBJECTIVES_NOTE_WORKTREE);
    return v;
}

/* ── cyclomatic complexity baseline ──────────────────────────────────── */

/* Mirrors LB_KEY in tools/lint/lintc/lintc.h without a lint implementation dependency. */
#define OBJ_BASELINE_KEY_MAX 320u

/* Whether one baseline line is a pin row, judged the way the lint gate's
 * loader (lb_parse_line in tools/lint/lintc/lib_ledger.c) judges it: blank lines
 * and lines whose first non-blank byte is '#' are not rows; every other
 * line must be path:function:M with M in 1..100000. -1 is not a row, 1 is
 * a pin, 0 is a line the gate would refuse as malformed. */
static int obj_baseline_line(const char *line)
{
    const char *p = line;
    const char *colon;
    char *end = NULL;
    long m;
    while (*p == ' ' || *p == '\t')
        p++;
    if (*p == '#' || *p == '\n' || *p == '\0')
        return -1;
    colon = strrchr(p, ':');
    if (!colon || colon == p || (size_t)(colon - p) >= OBJ_BASELINE_KEY_MAX)
        return 0;
    m = strtol(colon + 1, &end, 10);
    if (end == colon + 1)
        return 0;
    if (*end == '\n')
        end++;
    return (*end == '\0' && m >= 1 && m <= 100000) ? 1 : 0;
}

/* A baseline line longer than this is not a pin row the gate would accept
 * (its key limit is far smaller), so it reads as malformed. */
#define OBJ_BASELINE_LINE_MAX 4096

/* The kind of the line fgets just read (see obj_baseline_line). A line longer
 * than the buffer is drained: a comment of any length is skipped like the gate
 * skips it, anything else is no pin. */
static int obj_baseline_row_kind(FILE *fp, const char *line)
{
    int c;
    int kind = obj_baseline_line(line);
    if (strchr(line, '\n') || feof(fp))
        return kind;
    while ((c = fgetc(fp)) != EOF && c != '\n')
        ;
    return kind < 0 ? -1 : 0;
}

/* The pin rows of a baseline stream, or -1 when it cannot be read and -2 when
 * a line is one the gate would refuse. */
static int64_t obj_baseline_pins(FILE *fp)
{
    char line[OBJ_BASELINE_LINE_MAX];
    int64_t pins = 0;
    while (fgets(line, sizeof(line), fp)) {
        int kind = obj_baseline_row_kind(fp, line);
        if (kind == 0) {
            pins = -2;
            break;
        }
        if (kind > 0)
            pins++;
    }
    if (ferror(fp))
        pins = -1;
    return pins;
}

/* Pin rows of the cyclomatic baseline. An explicit baseline input is read on
 * disk; otherwise origin/main's copy is, and the working tree only when
 * origin/main does not resolve. */
static struct zcl_objective_value obj_functions_over_complexity_cap(
    const struct zcl_objectives_options *options)
{
    if (options && options->baseline)
        return obj_count_path(options->baseline, obj_baseline_pins);
    if (options && options->checkout_revision)
        return zcl_objectives_count_revision(obj_repo_or_dot(options),
            options->checkout_revision, OBJ_CYCLO_REL, obj_baseline_pins,
            "pin row in baseline " OBJ_CYCLO_REL);
    return zcl_objectives_count_checkout(obj_repo_or_dot(options), OBJ_CYCLO_REL,
                                         obj_baseline_pins,
                                         "pin row in baseline " OBJ_CYCLO_REL);
}

/* ── fresh_node_sync_eta_s: the C3 cold-sync stopwatch ledger ─────────── */

/* One cold sync is one stopwatch record. The objective grades the newest
 * record that carries a wall clock, and only while that record is fresh. */
#define OBJ_SYNC_FRESH_S (7 * OBJ_DAY_S)
#define OBJ_SYNC_PEER_MAX 64u
#define OBJ_SYNC_VERDICT_MAX 64u
#define OBJ_SYNC_BUILD_MAX 9u /* eight commit characters and the NUL */

struct obj_sync_newest {
    bool have;
    int64_t ts;
    int64_t wall_s;
    char verdict[OBJ_SYNC_VERDICT_MAX];
    char peer[OBJ_SYNC_PEER_MAX];
    char build[OBJ_SYNC_BUILD_MAX];
};

/* A JSON integer, or a real rounded to the nearest second. Anything else,
 * null included, is not a measurement. */
static bool obj_sync_number(const struct json_value *v, int64_t *out)
{
    if (!v)
        return false;
    if (v->type == JSON_INT) {
        *out = json_get_int(v);
        return *out >= 0;
    }
    if (v->type == JSON_REAL) {
        double d = json_get_real(v);
        if (!(d >= 0.0 && d < 1e15))
            return false;
        *out = (int64_t)(d + 0.5);
        return true;
    }
    return false;
}

/* The wall clock of a record, or -1 for a run that ended without one: only a
 * verdict "fail" (the harness RAN and the node never synced) counts as a run
 * with no wall clock. A skip, or any other row without a wall clock, is not a
 * measurement. False when the row is not a run at all. */
static bool obj_sync_wall(const struct json_value *row, int64_t *wall)
{
    if (obj_sync_number(json_get(row, "wall_clock_seconds"), wall))
        return true;
    if (strcmp(json_get_str(json_get(row, "verdict")), "fail") != 0)
        return false;
    *wall = -1;
    return true;
}

/* Keeps the newest run; a later line wins a tie in ts. */
static void obj_sync_row(const struct json_value *row,
                         struct obj_sync_newest *n)
{
    int64_t ts, wall;
    const char *s;
    if (!obj_sync_number(json_get(row, "ts"), &ts) ||
        !obj_sync_wall(row, &wall))
        return;
    if (n->have && ts < n->ts)
        return;
    n->have = true;
    n->ts = ts;
    n->wall_s = wall;
    s = json_get_str(json_get(row, "verdict"));
    obj_repeat_put(n->verdict, sizeof(n->verdict), s, strlen(s));
    s = json_get_str(json_get(row, "peer"));
    obj_repeat_put(n->peer, sizeof(n->peer), s, strlen(s));
    s = json_get_str(json_get(row, "build_commit"));
    obj_repeat_put(n->build, sizeof(n->build), s, strlen(s));
}

/* A malformed line, or one that is not an object, is skipped. */
static void obj_sync_try(const char *line, size_t len,
                         struct obj_sync_newest *n)
{
    struct json_value row;
    json_init(&row);
    if (json_read(&row, line, len) && row.type == JSON_OBJ)
        obj_sync_row(&row, n);
    json_free(&row);
}

/* Reads one line of at most cap - 1 bytes. An overlong line is drained to
 * its end and reported with *whole false, so a skipped line never grows the
 * buffer. Returns 1 for a line, 0 at EOF, -1 on a read error. */
static int obj_sync_line(FILE *fp, char *line, size_t cap, bool *whole)
{
    size_t len;
    if (!fgets(line, (int)cap, fp))
        return ferror(fp) ? -1 : 0;
    len = strlen(line);
    if (len > 0 && line[len - 1] == '\n') {
        *whole = true;
        return 1;
    }
    if (feof(fp)) {
        *whole = true;
        return 1;
    }
    *whole = false;
    int ch;
    do {
        ch = fgetc(fp);
    } while (ch != EOF && ch != '\n');
    return ferror(fp) ? -1 : 1;
}

/* 1 when the ledger was read, 0 when it does not exist, -1 when it cannot be
 * read to its end. */
static int obj_sync_scan(const char *path, struct obj_sync_newest *n)
{
    char line[OBJ_LINE_MAX];
    bool whole = false;
    int status;
    FILE *fp = fopen(path, "r");
    if (!fp)
        return errno == ENOENT ? 0 : -1;
    while ((status = obj_sync_line(fp, line, sizeof line, &whole)) == 1) {
        if (whole)
            obj_sync_try(line, strlen(line), n);
    }
    if (fclose(fp) != 0 || status < 0)
        return -1;
    return 1;
}

/* The host of "host:port", "[v6]:port" or a bare IPv6 address. */
static void obj_sync_host(const char *peer, char *host, size_t cap)
{
    const char *start = peer;
    const char *stop = peer + strlen(peer);
    size_t colons = 0;
    for (const char *p = peer; *p; p++)
        colons += *p == ':';
    if (peer[0] == '[') {
        const char *close = strchr(peer, ']');
        start = peer + 1;
        if (close)
            stop = close;
    } else if (colons == 1) {
        stop = strchr(peer, ':');
    }
    obj_repeat_put(host, cap, start, (size_t)(stop - start));
}

/* An empty peer is unknown, so it is treated as local: a run that cannot be
 * shown to come from the network never grades met. */
static bool obj_sync_loopback(const char *peer)
{
    char host[OBJ_SYNC_PEER_MAX];
    obj_sync_host(peer, host, sizeof(host));
    return host[0] == '\0' || strncmp(host, "127.", 4) == 0 ||
           strcmp(host, "::1") == 0 || strcasecmp(host, "localhost") == 0 ||
           strncmp(host, "::ffff:127.", 11) == 0;
}

static struct zcl_objective_value obj_fresh_node_sync_eta_s(
    const struct zcl_objectives_options *options)
{
    struct zcl_objective_value v = {0};
    struct obj_sync_newest n = {0};
    const char *env = getenv("ZCL_C3_STOPWATCH_HISTORY");
    const char *home = getenv("HOME");
    char path[1024];
    int64_t age_s, age_h;
    int len, scan;
    /* The ledger: ZCL_C3_STOPWATCH_HISTORY when set, else the release path
     * under HOME. A path that does not fit is no ledger, never a prefix. */
    if (env && env[0])
        len = snprintf(path, sizeof(path), "%s", env);
    else if (home && home[0])
        len = snprintf(path, sizeof(path),
                       "%s/.local/state/zclassic23-c3-stopwatch/history.jsonl",
                       home);
    else
        len = -1;
    if (len <= 0 || (size_t)len >= sizeof(path)) {
        obj_set_reason(&v, "%s", "no stopwatch ledger");
        return v;
    }
    scan = obj_sync_scan(path, &n);
    if (scan == 0) {
        obj_set_reason(&v, "%s", "no stopwatch ledger");
        return v;
    }
    if (scan < 0) {
        obj_set_reason(&v, "%s", "stopwatch ledger unreadable");
        return v;
    }
    if (!n.have) {
        obj_set_reason(&v, "%s",
                       "no stopwatch run in 7 days (no completed run in the ledger)");
        return v;
    }
    age_s = obj_now(options) - n.ts;
    age_h = age_s / 3600;
    if (age_s > OBJ_SYNC_FRESH_S) {
        (void)snprintf(v.reason, sizeof(v.reason),
                       "no stopwatch run in 7 days (newest %lld h, verdict %s)",
                       (long long)age_h, n.verdict);
        return v;
    }
    /* Fail closed: a run that did not pass (fail, seam, stalled) timed
     * something other than a completed sync, whatever its wall clock. */
    if (strcmp(n.verdict, "pass") != 0) {
        char wall[32] = "none";
        if (n.wall_s >= 0)
            (void)snprintf(wall, sizeof(wall), "%lld s", (long long)n.wall_s);
        /* The run happened and failed: that is UNMET, with the reason kept,
         * never "unmeasured" (a P0 product failure must not hide there). */
        v.unmet = true;
        (void)snprintf(v.reason, sizeof(v.reason),
                       "newest stopwatch run did not pass (verdict %s, "
                       "wall %s, age %lld h)",
                       n.verdict, wall, (long long)age_h);
        return v;
    }
    /* Fail closed: a local-peer run is a proxy, never a stranger's sync. It
     * stays unmeasured until a real-network run exists. */
    if (obj_sync_loopback(n.peer)) {
        (void)snprintf(v.reason, sizeof(v.reason),
                       "local-peer proxy (peer=%s, build=%s, age=%lld h); "
                       "a real-network run is needed for met",
                       n.peer, n.build, (long long)age_h);
        return v;
    }
    v.measured = true;
    v.value = n.wall_s;
    return v;
}

/* ── dispatch ─────────────────────────────────────────────────────────── */

struct obj_producer {
    const char *id;
    struct zcl_objective_value (*fn)(const struct zcl_objectives_options *);
};

static const struct obj_producer k_producers[] = {
    {"landing_latency_s", obj_landing_latency_s},
    {"landing_attempts_per_train", obj_landing_attempts_per_train},
    {"proof_lint_wall_s", obj_proof_lint_wall_s},
    {"proof_test_wall_s", obj_proof_test_wall_s},
    {"proof_wall_s", obj_proof_wall_s},
    {"commits_landed_today", obj_commits_landed_today},
    {"lint_families_over_ceiling", obj_lint_families_over_ceiling},
    {"functions_over_complexity_cap", obj_functions_over_complexity_cap},
    {"fresh_node_sync_eta_s", obj_fresh_node_sync_eta_s},
    {"node_rss_mb", zcl_objectives_node_rss_mb},
    {"node_tip_lag_blocks", zcl_objectives_node_tip_lag_blocks},
    {"node_warm_restart_s", zcl_objectives_node_warm_restart_s},
    {"shm_scratch_dead_bytes", zcl_objectives_shm_scratch_dead_bytes},
    {"tokens_per_landed_commit", zcl_objectives_tokens_per_landed_commit},
    {"landed_rows_today", obj_landed_rows_today},
    {"land_success_rate_7d", obj_land_success_rate_7d},
    {"land_failure_repeats", obj_land_failure_repeats},
    {"product_commit_share_7d", obj_product_commit_share_7d},
    {"generated_churn_10d", obj_generated_churn_10d},
    {"baseline_hardening_banned_str", zcl_objectives_baseline_hardening_banned_str},
    {"device_pair_ttl_h", zcl_objectives_device_pair_ttl_h},
    {"landing_queue_wait_s", obj_landing_queue_wait_s},
    {"landing_resubmit_gap_s", obj_landing_resubmit_gap_s},
};

struct zcl_objective_value zcl_objectives_measure(
    const struct zcl_objectives_options *options, const char *id)
{
    struct zcl_objective_value v = {0};
    size_t n = sizeof(k_producers) / sizeof(k_producers[0]);
    for (size_t i = 0; i < n; i++) {
        if (strcmp(k_producers[i].id, id) == 0)
            return k_producers[i].fn(options);
    }
    obj_set_reason(&v, "no producer wired for id %s", id);
    return v;
}

/* ── shared with fleet.goals ──────────────────────────────────────────── */

bool zcl_objectives_parse_iso8601(const char *s, int64_t *out)
{
    return obj_parse_iso8601(s, out);
}

bool zcl_objectives_outcomes_path(const struct zcl_objectives_options *options,
                                  char *buf, size_t cap, const char **out)
{
    return obj_resolve_outcomes(options, buf, cap, out);
}

bool zcl_objectives_ledger_walk(const char *path,
                                void (*row)(const struct json_value *, void *),
                                void *user, char *reason, size_t reason_cap)
{
    char line[OBJ_LINE_MAX];
    size_t len;
    int status;
    FILE *fp = fopen(path, "r");
    if (!fp) {
        (void)snprintf(reason, reason_cap, "missing ledger %s", path);
        return false;
    }
    struct obj_ledger_reader reader = { .fp = fp };
    while ((status = obj_ledger_line(&reader, line, sizeof line, &len)) == 1) {
        struct json_value value;
        json_init(&value);
        bool valid = json_read(&value, line, len) && value.type == JSON_OBJ;
        if (valid)
            row(&value, user);
        json_free(&value);
        if (!valid)
            status = -1;
        if (status < 0)
            break;
    }
    if (fclose(fp) != 0 || status < 0) {
        (void)snprintf(reason, reason_cap, "incomplete ledger %s", path);
        return false;
    }
    return true;
}
