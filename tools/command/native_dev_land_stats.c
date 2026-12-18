/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * dev.land.stats: a measured reading of the land queue from its outcomes
 * ledger, so any agent can see where landing throughput stands without
 * recomputing it by hand. Read-only; writes nothing.
 *
 * Input (zcl.land_stats_input.v1): hours (window, default 168 = 7 days,
 * 1..720), now (epoch override for tests), outcomes (ledger path override;
 * default <state root>/land/outcomes.jsonl), attempts (attempt directory
 * override), r2gate (r2gate custody directory override; the default is the
 * r2gate-v2 sibling of the dev state root, where r2gate writes).
 *
 * Output (zcl.land_stats.v1): source{} says exactly what was read and whether
 * the read was capped; totals{} counts rows by state in the window and the
 * failure rate; days[] gives per UTC day the proof slot's busy time; the
 * failures_by[] rows give the slot time each phase/dimension burned;
 * landed_duration{} the median and p90; queue_wait{} the submit-to-start
 * percentiles (null without samples), with shared_start_rows counting the
 * followers timed from their proof owner; proof_steps[] sums uniquely attributable
 * attempts once; landed_proof_cpu{} sums terminal counters once per uniquely
 * bound proof with an identity header; physical_proof_cpu{} gives total CPU
 * and nearest-rank percentiles for distinct measured attempts, with null
 * percentiles for empty or capped samples; attempts{} separates physical attempts
 * from attributed and unknown rows; bindings[] is its detail, the proof
 * pairs with the newest
 * ledger row first, shown while they fit LS_BINDING_BYTES and the rest
 * counted in bindings_omitted. A binding is ambiguous when its
 * pair has more than one attempt directory, regardless of timestamps.
 * The report is measured against the reply budget. It trims one row at a time
 * with a summary screen, empties screen before the final rows, and keeps the
 * newest days and highest-slot failure groups that fit; truncation flags and
 * omitted counts say exactly what was projected. Totals, source and
 * landed_duration stay whole.
 * matrix{} reads the local r2gate custody: every run directory counted,
 * the full test-parallel runs counted passed and failed, the newest eight
 * in recent[] and the newest one in latest{} with the suite's own counts,
 * its age and the first failing groups. It says what r2gate brought back
 * and nothing about the remote.
 * trains{} counts distinct train_commit members (or seq for solo rows) per
 * known proof pair; missing or mixed member identities remain unmeasured.
 * notes{} counts repeated note chains and first_pass{} reads the same notes
 * as submissions — notes, how many landed on their first row (landed_first
 * and permille), how many landed no row (unlanded), and lead_median_s, the
 * nearest-rank median of submit to first landing over lead_rows notes; a
 * row without a note is in neither;
 * screen is the short human report.
 *
 * Definitions, all from the row's own fields:
 *   end       terminal_recorded_at, else landed_at, else the ts stamp.
 *   duration  end - started for a row with started > 0 and end >= started;
 *             rows without both contribute no slot time.
 *   window    a row is in the window when its end >= now - hours * 3600.
 *   note      a row is kept under its note in ledger order whenever it has
 *             an end, before the window too: a note first submitted days
 *             ago and landed today is a retry today. A note is measured
 *             when any of its rows is in the window; its first row is its
 *             earliest. A row without a note is anonymous: it counts in
 *             totals{} and in neither notes{} nor first_pass{}. lead is the
 *             end of the note's first landed row minus its first row's ts,
 *             for a note with both; permille = landed_first * 1000 / notes.
 *   day       the UTC day a row ended on (a run across midnight is counted
 *             whole on the day it ended). busy_permille = busy_s / 86400
 *             for every day, including the current partial day.
 *   failure rate = failed / (landed + failed); conflict and cancelled rows
 *             never reached a verdict on the candidate and are excluded.
 *   percentiles use the nearest rank.
 * The ledger is read from its tail, at most LS_BYTES_MAX bytes; when the file
 * is larger, source.capped is true and source.window_covered says whether
 * the oldest row read still predates the window start and the row cap did
 * not stop the scan. The selected time window includes both endpoints. */

#include "command/native_command.h"
#include "command/native_fleet_objectives.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "dev/dev_proof_receipt.h"
#include "dev/dev_proof.h"
#include "dev/test_group_catalog.h"
#include "json/json.h"
#include "platform/directory_compat.h"
#include "platform/positioned_file.h"
#include "platform/private_directory.h"
#include "platform/state_root.h"
#include "platform/time_compat.h"

#include <stdarg.h>
#include <dirent.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/stat.h>
#include <unistd.h>
#endif

#define LS_DEFAULT_HOURS 168
#define LS_MAX_HOURS 720
#define LS_BYTES_MAX (32u << 20)
#define LS_ROWS_MAX 200000u
#define LS_LINE_MAX 65536u
#define LS_DAYS_MAX 40u
#define LS_FAIL_MAX 32u
#define LS_DAY_S 86400
#define LS_FAIL_TARGET_PERMILLE 50
#define LS_PATH 1024u
#define LS_DETAIL_MAX 128u
/* Short rows are capped by count; binding rows carry two 105-byte keys and
 * are capped by their serialized bytes. The report projection independently
 * measures the complete reply, including days, failures_by and screen. */
#define LS_BINDING_BYTES 6144u
#define LS_STEP_MAX 32u
#define LS_STEP_NAME_MAX 64u
#define LS_MATRIX_RECENT 8u
#define LS_MATRIX_FAILED_MAX 8u
#define LS_MATRIX_TEXT 16384u
#define LS_FAILED_REFS_MAX 128u
#define LS_PHYSICAL_MAX 4096u
#define LS_FAILED_ROWS_MAX 4096u
#define LS_FAILED_PHASE_BYTES (4u << 20)

enum ls_state { LS_LANDED, LS_FAILED, LS_CONFLICT, LS_CANCELLED, LS_OTHER, LS_NSTATES };

static const char *const ls_state_names[LS_NSTATES] = {
    "landed", "failed", "conflict", "cancelled", "other"};

struct ls_day {
    int64_t day; /* epoch day */
    int64_t busy_s;
    int64_t rows[LS_NSTATES];
};

struct ls_fail {
    char phase[24];
    char dimension[64];
    int64_t rows;
    int64_t slot_s;
};

struct ls_step {
    char *name;
    int64_t rows;
    uint64_t elapsed_ms, cpu_us;
    bool cpu_known;
};

struct ls_train_wait {
    int64_t *sample, start;
    uint8_t publication[32];
    bool owner;
};

struct ls_pair_row {
    char *key;
    char *member;
    struct ls_train_wait *wait;
    int64_t seq;
    bool unique_attempt;
};

struct ls_binding {
    const char *key;
    char *newest;
    int64_t rows, attempts;
    int64_t seq; /* the group's newest ledger row: what orders the sample */
    bool ambiguous;
};

struct ls_cpu_sample {
    uint8_t id[32];
    uint64_t ms;
    int64_t wall_ms;
};

struct ls_failed_ref {
    char attempt[144];
    int64_t rows;
    char group[ZCL_TEST_GROUP_FULL_MAX];
    uint64_t group_ms;
    int64_t group_attempts;
    size_t last;
};

enum ls_matrix_scope { LS_MATRIX_OTHER = 0, LS_MATRIX_PARTIAL = 1, LS_MATRIX_FULL = 2 };

/* One offloaded make r2gate holds a verdict for: what orders and counts
 * the runs. Strings are plain arrays: a run name is 12 bytes and a commit
 * 40, so a record needs no frame block of its own. */
struct ls_matrix_rec {
    char run[16], commit[41];
    int64_t ended_unix; /* 0 when the suite verdict carries none */
    int64_t groups_failed, make_rc;
    uint8_t verdict; /* 0 no suite verdict, 1 passed, 2 failed */
};

struct ls_matrix {
    int64_t runs, with_verdict, full_runs, full_passed, full_failed;
    struct ls_matrix_rec recent[LS_MATRIX_RECENT]; /* newest first */
    size_t nrecent;
    bool have_latest;
    struct ls_matrix_rec latest;
    char tree[41], mode[16];
    int64_t groups_total, groups_ran, groups_cached, self_skips;
    bool self_skips_known, failed_truncated;
    char *failed[LS_MATRIX_FAILED_MAX]; /* frame copies of the failing group names */
    size_t nfailed;
    bool readable;
};

/* One ledger row as a submission of its note, in ledger order. */
struct ls_note_row {
    char *note;             /* own copy; empty for an anonymous row */
    int64_t submitted, end; /* epoch seconds; submitted is 0 without a ts */
    uint32_t seq;
    uint8_t st, in_window;
};

struct ls_stats {
    /* Every byte of this reading comes from the reply's frame: nothing
     * here is freed by hand, and reply_free collects it on every path. */
    struct zcl_frame *fr;
    int64_t window_start, window_end;
    int64_t rows[LS_NSTATES];
    int64_t busy_s;
    int64_t read_rows, skipped, oversized;
    int64_t oldest_end;
    struct ls_day days[LS_DAYS_MAX];
    size_t ndays;
    int64_t day_overflow;
    struct ls_fail fails[LS_FAIL_MAX];
    size_t nfails;
    int64_t fail_overflow;
    int64_t *landed_s;
    size_t nlanded, cap_landed;
    int64_t *waits;
    size_t nwaits;
    int64_t shared_start_rows;
    struct ls_note_row **note_rows;
    struct ls_pair_row *pairs;
    size_t nnote_rows, npairs;
    uint32_t next_seq;
    int64_t unidentified_rows;
    int64_t unattributed, attributed, max_per_pair;
    int64_t unknown_seqs[LS_DETAIL_MAX];
    size_t nunknown_seqs;
    int64_t unknown_seqs_omitted;
    /* One per proof pair group, npairs big, all kept: which are shown is
     * decided at report time, newest first within LS_BINDING_BYTES. */
    struct ls_binding *bindings;
    size_t nbindings;
    int64_t attempts_found, attempts_missing;
    int64_t attributed_attempts, proof_pairs_retried, proof_rows_unattributed_retried;
    int64_t train_unattributed;
    int64_t train_proofs, train_measured, train_unknown, train_median, train_max;
    int64_t notes_distinct, notes_repeated, notes_repeated_rows;
    int64_t notes_named, notes_first_pass, notes_unlanded;
    int64_t *leads;
    size_t nleads, cap_leads;
    char failed_attempts_dir[LS_PATH];
    struct ls_failed_ref failed_refs[LS_FAILED_REFS_MAX];
    size_t nfailed_refs;
    int64_t failed_unknown_rows, failed_omitted_rows;
    size_t failed_examined_rows;
    int64_t failed_observed_rows, failed_observed_attempts, failed_unavailable_attempts;
    int64_t failed_overlap_rows;
    uint64_t failed_cpu_ms;
    int64_t landed_cpu_rows, landed_cpu_attempts;
    uint64_t landed_cpu_ms;
    struct ls_cpu_sample *physical;
    size_t nphysical, physical_retries;
    int64_t *walls;
    size_t nwalls;
    int64_t physical_seen, physical_count;
    uint64_t physical_ms;
    bool physical_capped;
    char *phase_body;
    size_t phase_cap;
    struct ls_matrix matrix;
    bool attempts_readable, attempt_error;
    struct ls_step *steps;
    size_t nsteps;
    bool oom;
};

struct ls_src {
    int64_t bytes_total, bytes_read;
    bool capped, rows_capped, absent;
};

static int64_t ls_int(const struct json_value *row, const char *key)
{
    const struct json_value *v = json_get(row, key);
    return v && v->type == JSON_INT ? json_get_int(v) : 0;
}

static const char *ls_text(const struct json_value *row, const char *key)
{
    const struct json_value *v = json_get(row, key);
    if (!v || v->type != JSON_STR || !json_get_str(v))
        return "";
    return json_get_str(v);
}

static enum ls_state ls_state_of(const char *s)
{
    for (int i = 0; i < LS_OTHER; i++)
        if (strcmp(s, ls_state_names[i]) == 0)
            return (enum ls_state)i;
    return LS_OTHER;
}

/* The row's end epoch, or 0 when it carries none. */
static int64_t ls_end(const struct json_value *row)
{
    int64_t t = ls_int(row, "terminal_recorded_at");
    if (t <= 0)
        t = ls_int(row, "landed_at");
    if (t <= 0 && !zcl_objectives_parse_iso8601(ls_text(row, "ts"), &t))
        t = 0;
    return t;
}

static struct ls_day *ls_day_for(struct ls_stats *s, int64_t day)
{
    for (size_t i = 0; i < s->ndays; i++)
        if (s->days[i].day == day)
            return &s->days[i];
    if (s->ndays >= LS_DAYS_MAX)
        return NULL;
    memset(&s->days[s->ndays], 0, sizeof(s->days[0]));
    s->days[s->ndays].day = day;
    return &s->days[s->ndays++];
}

static int64_t ls_add_duration(int64_t total, int64_t duration)
{
    return duration > INT64_MAX - total ? INT64_MAX : total + duration;
}

static void ls_note_failure(struct ls_stats *s, const struct json_value *row,
                            int64_t dur)
{
    const char *phase = ls_text(row, "phase"), *dim = ls_text(row, "dimension");
    struct ls_fail *f = NULL;
    for (size_t i = 0; i < s->nfails && !f; i++)
        if (strncmp(s->fails[i].phase, phase, sizeof(f->phase) - 1) == 0 &&
            strncmp(s->fails[i].dimension, dim, sizeof(f->dimension) - 1) == 0)
            f = &s->fails[i];
    if (!f && s->nfails < LS_FAIL_MAX) {
        f = &s->fails[s->nfails++];
        memset(f, 0, sizeof(*f));
        (void)snprintf(f->phase, sizeof(f->phase), "%s", phase);
        (void)snprintf(f->dimension, sizeof(f->dimension), "%s", dim);
    }
    if (!f) {
        s->fail_overflow++;
        return;
    }
    f->rows++;
    f->slot_s = ls_add_duration(f->slot_s, dur);
}

/* Room for one more landed duration; false (and s->oom) when it cannot grow.
 * The block that was outgrown is collected with the frame. */
static bool ls_landed_room(struct ls_stats *s)
{
    size_t want = s->cap_landed == 0 ? 1024 : s->cap_landed * 2;
    int64_t *grown;
    if (s->nlanded < s->cap_landed)
        return true;
    grown = zcl_frame_grow(s->fr, s->landed_s, s->nlanded * sizeof(*grown),
                           want * sizeof(*grown), "dev_land_stats_landed");
    if (!grown) {
        s->oom = true;
        return false;
    }
    s->landed_s = grown;
    s->cap_landed = want;
    return true;
}

static void ls_note_landed(struct ls_stats *s, int64_t dur)
{
    if (ls_landed_room(s))
        s->landed_s[s->nlanded++] = dur;
}

/* Keep the row as a submission of its note. Rows before the window are
 * kept too: a note first submitted days ago and landed today is a retry
 * today, not a first pass. */
static void ls_note_row(struct ls_stats *s, const struct json_value *row,
                        enum ls_state st, int64_t end, bool in_window)
{
    int64_t submitted = 0;
    struct ls_note_row *r = zcl_frame_calloc(s->fr, 1, sizeof(*r), "dev_land_stats_note_row");
    if (!r) {
        s->oom = true;
        return;
    }
    r->note = zcl_frame_strndup(s->fr, ls_text(row, "note"), LS_LINE_MAX, "dev_land_stats_note");
    if (!r->note) {
        s->oom = true;
        return;
    }
    if (zcl_objectives_parse_iso8601(ls_text(row, "ts"), &submitted))
        r->submitted = submitted;
    r->end = end;
    r->st = (uint8_t)st;
    r->in_window = in_window;
    r->seq = s->next_seq++;
    s->note_rows[s->nnote_rows++] = r;
}

/* The note's lead, submit to first landing; false when the frame cannot grow. */
static bool ls_lead_add(struct ls_stats *s, int64_t lead)
{
    if (s->nleads == s->cap_leads) {
        size_t want = s->cap_leads ? s->cap_leads * 2 : 64;
        int64_t *grown = zcl_frame_grow(s->fr, s->leads, s->nleads * sizeof(*grown),
                                        want * sizeof(*grown), "dev_land_stats_leads");
        if (!grown)
            return false;
        s->leads = grown;
        s->cap_leads = want;
    }
    s->leads[s->nleads++] = lead;
    return true;
}

static void ls_unknown(struct ls_stats *s, int64_t seq)
{
    s->unattributed++;
    if (seq > 0 && s->nunknown_seqs < LS_DETAIL_MAX)
        s->unknown_seqs[s->nunknown_seqs++] = seq;
    else
        s->unknown_seqs_omitted++;
}

static void ls_collect_train_wait(struct ls_stats *s, struct ls_pair_row *pair,
                                  const struct json_value *row, int64_t *sample)
{
    const char *proof = ls_text(row, "publication_proof");
    const struct json_value *life = json_get(row, "lifecycle");
    char intent[132];
    uint8_t digest[32], id[32];
    int n = snprintf(intent, sizeof(intent), "%s@%s", ls_text(row, "local"), ls_text(row, "base"));
    if (!sample || !life || life->type != JSON_OBJ || n <= 0 || (size_t)n >= sizeof(intent) ||
        strcmp(intent, ls_text(row, "proof_intent")) || strlen(proof) != 64 ||
        !zcl_hex_decode_lower(proof, digest, sizeof(digest)))
        return;
    const char *attempt = ls_text(life, "proof_attempt_id");
    if (json_get(life, "proof_attempt_id") &&
        (strlen(attempt) != 64 || !zcl_hex_decode_lower(attempt, id, sizeof(id))))
        return;
    struct ls_train_wait *w = zcl_frame_alloc(s->fr, sizeof(*w), "dev_land_stats_train_wait");
    if (!w) {
        s->oom = true;
        return;
    }
    w->sample = sample;
    w->start = ls_int(row, "started");
    w->owner = *attempt != 0;
    memcpy(w->publication, digest, sizeof(digest));
    pair->wait = w;
}

static void ls_collect_attempt(struct ls_stats *s, const struct json_value *row, int64_t *sample)
{
    const char *local = ls_text(row, "local"), *base = ls_text(row, "base");
    const char *member = ls_text(row, "train_commit");
    size_t len;
    char *key;
    if (!*local || !*base) {
        s->unidentified_rows++;
        ls_unknown(s, ls_int(row, "seq"));
        return;
    }
    len = strlen(local) + strlen(base) + 3;
    key = zcl_frame_alloc(s->fr, len, "dev_land_stats_attempt");
    if (!key) {
        s->oom = true;
        return;
    }
    (void)snprintf(key, len, "%s-%s.", local, base);
    struct ls_pair_row *pair = &s->pairs[s->npairs++];
    pair->key = key;
    pair->seq = ls_int(row, "seq");
    if (*member) {
        pair->member = zcl_frame_strndup(s->fr, member, SIZE_MAX, "dev_land_stats_member");
        if (!pair->member)
            s->oom = true;
        ls_collect_train_wait(s, pair, row, sample);
    }
}

/* Failure evidence is already owned by proof history. The outcome is only a
 * pointer; compare every bound field before using the retained attempt. */
static const char *ls_unique_text(const struct json_value *row, const char *key)
{
    const char *value = NULL;
    size_t count = 0;
    for (size_t i = 0; i < row->num_children; ++i) {
        if (strcmp(row->keys[i], key)) continue;
        ++count;
        if (row->children[i].type == JSON_STR)
            value = json_get_str(&row->children[i]);
    }
    return count == 1 && value && value[0] ? value : NULL;
}

static bool ls_failed_root_matches(const struct ls_stats *s, const char *root)
{
    char path[LS_PATH], canonical[LS_PATH];
    int n = root ? snprintf(path, sizeof(path), "%s/.cache/zcl-dev-proof/attempts", root) : -1;
    return n > 0 && (size_t)n < sizeof(path) && s->failed_attempts_dir[0] &&
        platform_directory_canonical_real(path, canonical, sizeof(canonical)) &&
        !strcmp(canonical, s->failed_attempts_dir);
}

static const char *ls_failed_binding(const struct ls_stats *s, const struct json_value *row,
                                     char group[ZCL_TEST_GROUP_FULL_MAX])
{
    const char *root = ls_unique_text(row, "failed_proof_root");
    const char *attempt = ls_unique_text(row, "failed_proof_attempt");
    const char *request = ls_unique_text(row, "failed_proof_request_sha3");
    const char *archive = ls_unique_text(row, "failed_proof_archive_sha3");
    const char *local = ls_unique_text(row, "local"), *base = ls_unique_text(row, "base");
    if (!attempt || !request || !archive || !local || !base ||
        !ls_failed_root_matches(s, root)) return NULL;
    struct zcl_dev_proof_history_failure failure;
    if (!zcl_dev_proof_history_failure_read_from(s->failed_attempts_dir, attempt, &failure) ||
        !failure.attempt_binding_valid || failure.classification != ZCL_PROOF_HISTORY_FAILURE ||
        strcmp(failure.local, local) || strcmp(failure.base, base) ||
        strcmp(failure.request_sha3, request) || strcmp(failure.archive_sha3, archive)) return NULL;
    (void)zcl_dev_proof_history_test_group(&failure, group, ZCL_TEST_GROUP_FULL_MAX);
    return attempt;
}

static void ls_collect_failed(struct ls_stats *s, const struct json_value *row)
{
    if (s->failed_examined_rows++ >= LS_FAILED_ROWS_MAX) {
        ++s->failed_unknown_rows;
        ++s->failed_omitted_rows;
        return;
    }
    char group[ZCL_TEST_GROUP_FULL_MAX];
    const char *attempt = ls_failed_binding(s, row, group);
    if (!attempt) { ++s->failed_unknown_rows; return; }
    for (size_t i = 0; i < s->nfailed_refs; ++i) {
        if (!strcmp(s->failed_refs[i].attempt, attempt)) {
            ++s->failed_refs[i].rows;
            return;
        }
    }
    if (s->nfailed_refs == LS_FAILED_REFS_MAX) {
        ++s->failed_unknown_rows;
        ++s->failed_omitted_rows;
        return;
    }
    struct ls_failed_ref *ref = &s->failed_refs[s->nfailed_refs++];
    (void)snprintf(ref->group, sizeof(ref->group), "%s", group);
    (void)snprintf(ref->attempt, sizeof(ref->attempt), "%s", attempt);
    ref->rows = 1;
}

static void ls_collect_extra(struct ls_stats *s, const struct json_value *row,
                             enum ls_state st, int64_t start)
{
    int64_t submitted, *sample = NULL;
    if (start > 0 && zcl_objectives_parse_iso8601(ls_text(row, "ts"), &submitted) &&
        submitted <= start) {
        sample = &s->waits[s->nwaits++];
        *sample = start - submitted;
    }
    if (st == LS_FAILED) ls_collect_failed(s, row);
    if (st != LS_LANDED)
        return;
    ls_collect_attempt(s, row, sample);
}

static void ls_row(struct ls_stats *s, const struct json_value *row)
{
    int64_t end = ls_end(row), start = ls_int(row, "started"), dur = 0;
    enum ls_state st = ls_state_of(ls_text(row, "state"));
    struct ls_day *d;
    if (end <= 0) {
        s->skipped++;
        return;
    }
    if (s->oldest_end == 0 || end < s->oldest_end)
        s->oldest_end = end;
    bool in_window = end >= s->window_start && end <= s->window_end;
    ls_note_row(s, row, st, end, in_window);
    if (!in_window)
        return;
    ls_collect_extra(s, row, st, start);
    if (start > 0 && end >= start)
        dur = end - start;
    s->rows[st]++;
    s->busy_s = ls_add_duration(s->busy_s, dur);
    d = ls_day_for(s, end / LS_DAY_S);
    if (d) {
        d->rows[st]++;
        d->busy_s = ls_add_duration(d->busy_s, dur);
    } else {
        s->day_overflow++;
    }
    if (st == LS_FAILED)
        ls_note_failure(s, row, dur);
    else if (st == LS_LANDED && dur > 0)
        ls_note_landed(s, dur);
}

static void ls_drain_line(FILE *fp)
{
    int c = fgetc(fp);
    while (c != EOF && c != '\n')
        c = fgetc(fp);
}

/* Position fp at the first whole line of the last LS_BYTES_MAX bytes. */
static bool ls_seek_tail(FILE *fp, struct ls_src *src)
{
    long size, start;
    if (fseek(fp, 0, SEEK_END) != 0 || (size = ftell(fp)) < 0)
        return false;
    src->bytes_total = size;
    start = size > (long)LS_BYTES_MAX ? size - (long)LS_BYTES_MAX : 0;
    src->capped = start > 0;
    src->bytes_read = size - start;
    if (fseek(fp, start > 0 ? start - 1 : 0, SEEK_SET) != 0)
        return false;
    if (start > 0)
        ls_drain_line(fp);
    return true;
}

static void ls_line(struct ls_stats *s, const char *line, size_t len)
{
    struct json_value row;
    json_init(&row);
    if (json_read(&row, line, len) && row.type == JSON_OBJ)
        ls_row(s, &row);
    else
        s->skipped++;
    s->read_rows++;
    json_free(&row);
}

static bool ls_read(const char *path, struct ls_stats *s, struct ls_src *src)
{
    FILE *fp = fopen(path, "rb");
    char *buf = zcl_frame_alloc(s->fr, LS_LINE_MAX + 2u, "dev_land_stats_line");
    if (!fp || !buf) {
        if (fp)
            (void)fclose(fp);
        src->absent = true;
        return false;
    }
    if (!ls_seek_tail(fp, src))
        src->absent = true;
    while (!src->absent && fgets(buf, (int)(LS_LINE_MAX + 2u), fp)) {
        size_t len = strlen(buf);
        if (len > 0 && buf[len - 1] == '\n')
            buf[--len] = '\0';
        else if (len > LS_LINE_MAX) {
            s->oversized++;
            ls_drain_line(fp);
            continue;
        }
        if (len == 0)
            continue;
        if (s->read_rows >= (int64_t)LS_ROWS_MAX) {
            src->rows_capped = true;
            break;
        }
        ls_line(s, buf, len);
    }
    bool ok = !src->absent && !ferror(fp);
    if (fclose(fp) != 0) ok = false;
    return ok;
}

static int ls_cmp_i64(const void *a, const void *b)
{
    const int64_t *x = a, *y = b;
    if (*x == *y)
        return 0;
    return *x < *y ? -1 : 1;
}

static int ls_cmp_note_row(const void *a, const void *b)
{
    const struct ls_note_row *x = *(const struct ls_note_row *const *)a;
    const struct ls_note_row *y = *(const struct ls_note_row *const *)b;
    int order = strcmp(x->note, y->note);
    return order ? order : (x->seq > y->seq) - (x->seq < y->seq);
}

static int ls_cmp_pair(const void *a, const void *b)
{
    const struct ls_pair_row *x = a, *y = b;
    int c = strcmp(x->key, y->key);
    if (c)
        return c;
    if (x->member && y->member)
        return strcmp(x->member, y->member);
    if (x->member || y->member)
        return x->member ? -1 : 1;
    return (x->seq > y->seq) - (x->seq < y->seq);
}

static int ls_cmp_step(const void *a, const void *b)
{
    const struct ls_step *x = a, *y = b;
    if (x->elapsed_ms != y->elapsed_ms)
        return x->elapsed_ms > y->elapsed_ms ? -1 : 1;
    return strcmp(x->name, y->name);
}

/* The binding sample is the most recent proof pairs: newest ledger row
 * first, ties by key so the same ledger gives the same bytes. */
static int ls_cmp_binding(const void *a, const void *b)
{
    const struct ls_binding *x = a, *y = b;
    if (x->seq != y->seq)
        return x->seq > y->seq ? -1 : 1;
    return strcmp(x->key, y->key);
}

static struct ls_step *ls_step_for(struct ls_stats *s, const char *name)
{
    struct ls_step *grown;
    for (size_t i = 0; i < s->nsteps; i++)
        if (strcmp(s->steps[i].name, name) == 0)
            return &s->steps[i];
    /* A retained phases file names a short, closed vocabulary (twelve
     * names today). A longer name, or more names than the reply can carry,
     * is not a step record this reading can sum: unreadable, never a
     * smaller total. */
    if (s->nsteps >= LS_STEP_MAX || strlen(name) >= LS_STEP_NAME_MAX) {
        s->attempt_error = true;
        return NULL;
    }
    grown = zcl_frame_grow(s->fr, s->steps, s->nsteps * sizeof(*grown),
                           (s->nsteps + 1) * sizeof(*grown), "dev_land_stats_steps");
    if (!grown) {
        s->oom = true;
        return NULL;
    }
    s->steps = grown;
    struct ls_step *step = &s->steps[s->nsteps];
    memset(step, 0, sizeof(*step));
    step->cpu_known = true;
    step->name = zcl_frame_strndup(s->fr, name, SIZE_MAX, "dev_land_stats_step_name");
    if (!step->name) {
        s->oom = true;
        return NULL;
    }
    s->nsteps++;
    return step;
}

static bool ls_number(const char *s, uint64_t *out)
{
    uint64_t n = 0;
    if (!*s)
        return false;
    for (; *s; s++) {
        if (*s < '0' || *s > '9')
            return false;
        unsigned digit = (unsigned)(*s - '0');
        if (n > (UINT64_MAX - digit) / 10)
            return false;
        n = n * 10 + digit;
    }
    *out = n;
    return true;
}

static bool ls_add_value(uint64_t *total, uint64_t value)
{
    if (value > UINT64_MAX - *total)
        return false;
    *total += value;
    return true;
}

static void ls_step_add(struct ls_stats *s, struct ls_step *step,
                        uint64_t elapsed, uint64_t user, uint64_t system,
                        bool have_cpu)
{
    step->rows++;
    if (!ls_add_value(&step->elapsed_ms, elapsed))
        s->attempt_error = true;
    if (!have_cpu) {
        step->cpu_known = false;
        return;
    }
    if (!ls_add_value(&step->cpu_us, user) ||
        !ls_add_value(&step->cpu_us, system))
        s->attempt_error = true;
}

static void ls_phase_line(struct ls_stats *s, char *line)
{
    char *save = NULL, *name = NULL;
    uint64_t elapsed = 0, user = 0, system = 0;
    bool have_elapsed = false, have_user = false, have_system = false;
    for (char *p = strtok_r(line, " \t\r\n", &save); p;
         p = strtok_r(NULL, " \t\r\n", &save)) {
        if (strncmp(p, "step=", 5) == 0)
            name = p + 5;
        else if (strncmp(p, "elapsed_ms=", 11) == 0)
            have_elapsed = ls_number(p + 11, &elapsed);
        else if (strncmp(p, "cpu_user_us=", 12) == 0)
            have_user = ls_number(p + 12, &user);
        else if (strncmp(p, "cpu_system_us=", 14) == 0)
            have_system = ls_number(p + 14, &system);
    }
    if (!name)
        return; /* phase notes are not step records */
    if (!*name || !have_elapsed) {
        s->attempt_error = true;
        return;
    }
    struct ls_step *step = ls_step_for(s, name);
    if (step)
        ls_step_add(s, step, elapsed, user, system, have_user && have_system);
}

/* The consumer only validates these object ids; no proof-receipt linkage is
 * needed in the production node or the wiki-runtime build. */
static bool ls_oid_valid(const char *hex, uint8_t out[ZCL_DEV_PROOF_OID_MAX])
{
    size_t n = strlen(hex);
    return (n == 40 || n == 64) && zcl_hex_decode_lower(hex, out, n / 2);
}

/* The proof writer starts a current-format phases file with an identity
 * record. It is not a timed step; bind it to this attempt before ignoring it. */
static bool ls_attempt_header(const char *line, const char *leaf)
{
    char id[65], attempt[192], local[65], base[65], pair[132];
    uint8_t decoded[ZCL_DEV_PROOF_OID_MAX];
    int end = 0;
    if (sscanf(line, "step=attempt proof_attempt_id=%64s attempt=%191s local=%64s base=%64s%n",
               id, attempt, local, base, &end) != 4 ||
        strcmp(line + end, "\n") || strlen(id) != 64 ||
        !zcl_hex_decode_lower(id, decoded, sizeof(decoded)) ||
        !ls_oid_valid(local, decoded) ||
        !ls_oid_valid(base, decoded) ||
        strcmp(attempt, leaf)) return false;
    int n = snprintf(pair, sizeof(pair), "%s-%s.", local, base);
    return n > 0 && (size_t)n < sizeof(pair) &&
        strncmp(leaf, pair, (size_t)n) == 0 &&
        strlen(leaf + n) == 6;
}

static void ls_landed_phase(struct ls_stats *s, const struct ls_binding *b);

static bool ls_attempt_is_directory(const char *root, const char *name)
{
    char path[LS_PATH];
    int n = snprintf(path, sizeof(path), "%s/%s", root, name);
    return n > 0 && (size_t)n < sizeof(path) &&
           platform_directory_probe_real(path) == PLATFORM_DIRECTORY_PROBE_OK;
}

/* Pairs are sorted by key, then by train member for deduplication. The last
 * member need not be the newest ledger row. Keep key order until reporting. */
static void ls_index_bindings(struct ls_stats *s)
{
    for (size_t i = 0; i < s->npairs;) {
        struct ls_binding *b = &s->bindings[s->nbindings++];
        b->key = s->pairs[i].key;
        b->seq = s->pairs[i].seq;
        do {
            if (s->pairs[i].seq > b->seq)
                b->seq = s->pairs[i].seq;
            b->rows++;
            i++;
        } while (i < s->npairs && strcmp(b->key, s->pairs[i].key) == 0);
    }
}

/* Compare the whole pair prefix, excluding exactly six suffix bytes. */
struct ls_prefix { const char *name; size_t len; };

static int ls_cmp_attempt_key(const void *key, const void *item)
{
    const struct ls_prefix *prefix = key;
    const struct ls_binding *b = item;
    int cmp = strncmp(prefix->name, b->key, prefix->len);
    return cmp ? cmp : (b->key[prefix->len] ? -1 : 0);
}

static struct ls_binding *ls_find_binding(const struct ls_stats *s, const char *name)
{
    size_t len = strlen(name);
    if (!s->nbindings || len <= 6)
        return NULL;
    const struct ls_prefix prefix = {name, len - 6};
    return bsearch(&prefix, s->bindings, s->nbindings, sizeof(*s->bindings),
                   ls_cmp_attempt_key);
}

static void ls_retry_sample(struct ls_stats *s, const char *leaf);

static void ls_mark_retry(struct ls_stats *s, struct ls_binding *b, const char *leaf)
{
    if (b->attempts == 2)
        ls_retry_sample(s, b->newest);
    ls_retry_sample(s, leaf);
    b->ambiguous = true;
    b->newest = NULL;
}

static void ls_scan_attempts(struct ls_stats *s, DIR *dir, const char *root)
{
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            if (errno)
                s->attempt_error = true;
            return;
        }
        struct ls_binding *b = ls_find_binding(s, entry->d_name);
        if (!b)
            continue;
        if (!ls_attempt_is_directory(root, entry->d_name)) {
            s->attempt_error = true;
            continue;
        }
        b->attempts++;
        if (b->attempts == 1) {
            b->newest = zcl_frame_strndup(s->fr, entry->d_name, SIZE_MAX, "dev_land_stats_newest");
            if (!b->newest) {
                s->oom = true;
                return;
            }
        } else {
            ls_mark_retry(s, b, entry->d_name);
        }
    }
}

static void ls_attempt_group(struct ls_stats *s,
                             const struct ls_binding *b, size_t first)
{
    int64_t count = b->attempts, rows = b->rows;
    s->attempts_found += count;
    if (count > s->max_per_pair)
        s->max_per_pair = count;
    /* A future proof_attempt_id will bind rows to physical attempts directly.
     * Until then only a unique pair is attributable; retries stay unknown. */
    if (count == 1) {
        ls_landed_phase(s, b);
        s->pairs[first].unique_attempt = true;
        s->attributed_attempts++;
        s->attributed += rows;
    } else {
        if (!count)
            s->attempts_missing += rows;
        else {
            s->proof_pairs_retried++;
            s->proof_rows_unattributed_retried += rows;
        }
        for (size_t i = first; i < first + (size_t)rows; i++)
            ls_unknown(s, s->pairs[i].seq);
    }
}

static void ls_attempts(struct ls_stats *s, const char *root)
{
    DIR *dir = opendir(root);
    if (!dir) {
        for (size_t i = 0; i < s->npairs; i++)
            ls_unknown(s, s->pairs[i].seq);
        return;
    }
    s->attempts_readable = true;
    s->bindings = zcl_frame_calloc(s->fr, s->npairs ? s->npairs : 1, sizeof(*s->bindings),
                                   "dev_land_stats_bindings");
    if (!s->bindings) {
        s->oom = true;
        (void)closedir(dir);
        return;
    }
    ls_index_bindings(s);
    if (s->nbindings)
        ls_scan_attempts(s, dir, root);
    if (closedir(dir) != 0)
        s->attempt_error = true;
    size_t first = 0;
    for (size_t i = 0; i < s->nbindings && !s->oom; i++) {
        ls_attempt_group(s, &s->bindings[i], first);
        first += (size_t)s->bindings[i].rows;
    }
    if (s->nsteps)
        qsort(s->steps, s->nsteps, sizeof(*s->steps), ls_cmp_step);
}

/* Retained phases are mutable observations, not receipt-bound cost facts.
 * Open without following links and accept only a stable bounded snapshot. */
static bool ls_failed_owned_file(const struct platform_positioned_file *file)
{
#if defined(_WIN32)
    /* An owner-only ACL supplies equivalent containment on Windows. */
    return platform_positioned_file_is_current_user_only(file);
#else
    struct stat st;
    intptr_t fd = platform_positioned_file_native_fd(file);
    return fd >= 0 && fstat((int)fd, &st) == 0 && S_ISREG(st.st_mode) &&
        st.st_uid == geteuid() && st.st_nlink == 1;
#endif
}

static bool ls_failed_file_ready(struct platform_positioned_file *f,
                                 struct platform_positioned_file_snapshot *before, bool clock_log)
{
    return ls_failed_owned_file(f) &&
        platform_positioned_file_snapshot(f, before) &&
        before->size <= (clock_log ? 8192u : LS_FAILED_PHASE_BYTES);
}

static bool ls_failed_read_all(const struct platform_positioned_file *f,
                               char *body, size_t size)
{
    size_t used = 0;
    while (used < size) {
        int64_t got = platform_positioned_file_read(f, body + used, size - used, used);
        if (got <= 0) return false;
        used += (size_t)got;
    }
    return true;
}

/* Each file is consumed before the next open. Geometric growth bounds the
 * frame across all attempts even when their files grow a byte at a time. */
static char *ls_phase_buffer(struct ls_stats *s, size_t size)
{
    if (!s->phase_body || size > s->phase_cap) {
        size_t cap = 4096;
        while (cap < size) cap *= 2;
        s->phase_body = zcl_frame_alloc(s->fr, cap + 1, "land_stats_phases");
        if (!s->phase_body) s->oom = true;
        s->phase_cap = cap;
    }
    return s->phase_body;
}

static char *ls_phase_snapshot(struct ls_stats *s, const char *attempt, size_t *size,
                               bool clock_log)
{
    char directory[LS_PATH];
    int n = snprintf(directory, sizeof(directory), "%s/%s", s->failed_attempts_dir, attempt);
    if (!s->failed_attempts_dir[0] || n <= 0 || (size_t)n >= sizeof(directory)) return NULL;
    uintptr_t held;
    if (!platform_private_directory_open_validated(directory, &held)) return NULL;
    struct platform_positioned_file f;
    struct platform_positioned_file_snapshot before, after;
    platform_positioned_file_init(&f);
    const char *leaf = clock_log ? "logs/phases.txt" : "phases.txt";
    bool opened = platform_positioned_file_open_beneath(&f, directory, leaf);
    platform_private_directory_close(held);
    if (!opened) return NULL;
    bool ok = ls_failed_file_ready(&f, &before, clock_log);
    char *body = ok ? ls_phase_buffer(s, (size_t)before.size) : NULL;
    ok = ok && body && ls_failed_read_all(&f, body, (size_t)before.size) && platform_positioned_file_snapshot(&f, &after) &&
        platform_positioned_file_snapshot_equal(&before, &after) && ls_failed_owned_file(&f);
    platform_positioned_file_close(&f);
    if (!ok) return NULL;
    body[before.size] = 0;
    *size = (size_t)before.size;
    return body;
}

static bool ls_clock_line(const char *line, char phase[64], uint64_t prev, uint64_t *elapsed)
{
    char delta[21], total[21], canonical[160];
    uint64_t step;
    if (sscanf(line, "zcl.dev_proof_phase.v1 %63[a-z0-9_] %20[0-9] ms  (cumulative %20[0-9] ms)",
               phase, delta, total) != 3 || !ls_number(delta, &step) ||
        !ls_number(total, elapsed) || *elapsed > INT64_MAX ||
        *elapsed < prev || step > *elapsed - prev) return false;
    int n = snprintf(canonical, sizeof canonical,
                     "zcl.dev_proof_phase.v1 %-28s %8llu ms  (cumulative %8llu ms)",
                     phase, (unsigned long long)step, (unsigned long long)*elapsed);
    return n > 0 && (size_t)n < sizeof canonical && !strcmp(canonical, line);
}

/* The monotonic worker clock already accounts for concurrent lint and test.
 * Require one terminal dimension, complete lines and nondecreasing totals.
 * This is an observation through that dimension, never a publication time. */
static int64_t ls_attempt_wall(struct ls_stats *s, const char *attempt)
{
    size_t size = 0;
    char *body = ls_phase_snapshot(s, attempt, &size, true);
    if (!body || !size || body[size - 1] != '\n' || memchr(body, 0, size)) return -1;
    uint64_t prev = 0;
    for (char *p = body; *p;) {
        char *end = strchr(p, '\n');
        *end = 0;
        char phase[64];
        uint64_t elapsed;
        if (!ls_clock_line(p, phase, prev, &elapsed)) return -1;
        if (!strcmp(phase, "dimension_lint_and_test"))
            return end[1] ? -1 : (int64_t)elapsed;
        prev = elapsed;
        p = end + 1;
    }
    return -1;
}

struct ls_failed_cpu_pair { uint64_t self, children; unsigned state; };

/* 1 means continue; 0 means incomplete; -1 means malformed. The producer
 * appends the self and reaped-child counters once, adjacent, at worker exit. */
static bool ls_failed_cpu_value(const char *text, uint64_t *out)
{
    return ls_number(text, out) && *out <= INT64_MAX;
}

static int ls_failed_cpu_line(char *line, size_t length, size_t row,
    const char *attempt, struct ls_failed_cpu_pair *cpu)
{
    if (!strncmp(line, "step=attempt", 12) &&
        (line[12] == 32 || line[12] == 9 || line[12] == 10))
        return row == 0 && ls_attempt_header(line, attempt) ? 1 : -1;
    if (!strncmp(line, "proof_cpu_self_ms=", 18)) {
        line[length - 1] = 0;
        if (cpu->state || !ls_failed_cpu_value(line + 18, &cpu->self)) return -1;
        cpu->state = 1;
        return 1;
    }
    if (!strncmp(line, "proof_cpu_children_ms=", 22)) {
        line[length - 1] = 0;
        if (cpu->state != 1 || !ls_failed_cpu_value(line + 22, &cpu->children)) return -1;
        cpu->state = 2;
        return 1;
    }
    return cpu->state ? 0 : 1;
}

/* Legacy phase files still contribute timed steps. CPU also requires the
 * producer's first-line identity and a complete, terminal counter pair.
 * A damaged counter must not prevent validation of later timed steps. */
static bool ls_landed_scan(struct ls_stats *s, const char *attempt,
                           const char *body, size_t size, uint64_t *cpu_ms)
{
    struct ls_failed_cpu_pair cpu = {0};
    bool valid = !strncmp(body, "step=attempt ", 13);
    size_t row = 0;
    while (size) {
        const char *lf = memchr(body, '\n', size);
        size_t len = lf ? (size_t)(lf - body) + 1 : size;
        char line[LS_LINE_MAX + 2];
        if (len > LS_LINE_MAX + (lf != NULL) || memchr(body, 0, len)) {
            s->attempt_error = true;
            return false;
        }
        memcpy(line, body, len);
        line[len] = 0;
        if (valid)
            valid = lf && ls_failed_cpu_line(line, len, row, attempt, &cpu) == 1;
        if (!strncmp(line, "step=attempt ", 13)) {
            if (row || !valid) s->attempt_error = true;
        } else {
            ls_phase_line(s, line);
        }
        row++;
        body += len;
        size -= len;
    }
    *cpu_ms = cpu.self;
    return valid && cpu.state == 2 && ls_add_value(cpu_ms, cpu.children);
}

/* This union is scoped by outcomes, not by attempt start time. An ambiguous
 * pair can contribute work without assigning any attempt to a landed row.
 * Only take samples after validating the header and both terminal counters. */
static void ls_physical_sample(struct ls_stats *s, const char *body, uint64_t ms,
                               const char *attempt)
{
    char id[65];
    if (s->nphysical == LS_PHYSICAL_MAX) {
        s->physical_capped = true;
        return;
    }
    struct ls_cpu_sample *sample = &s->physical[s->nphysical];
    if (sscanf(body, "step=attempt proof_attempt_id=%64s", id) != 1 ||
        strlen(id) != 64 || !zcl_hex_decode_lower(id, sample->id, sizeof(sample->id)))
        return;
    sample->ms = ms;
    /* The clock read reuses the phase buffer. Consume the header first. */
    sample->wall_ms = ls_attempt_wall(s, attempt);
    s->nphysical++;
}

static void ls_landed_phase(struct ls_stats *s, const struct ls_binding *b)
{
    s->physical_seen++;
    size_t size = 0;
    char *body = ls_phase_snapshot(s, b->newest, &size, false);
    if (!body) {
        s->attempt_error = true;
        return;
    }
    uint64_t ms;
    if (!ls_landed_scan(s, b->newest, body, size, &ms)) return;
    ls_physical_sample(s, body, ms, b->newest);
    if (!ls_add_value(&s->landed_cpu_ms, ms)) return;
    s->landed_cpu_attempts++;
    s->landed_cpu_rows += b->rows;
}

static int ls_failed_scan(char *body, size_t size, const char *attempt, uint64_t *cpu_ms)
{
    if (memchr(body, 0, size)) return -1;
    if (!size || body[size - 1] != '\n') return 0;
    size_t offset = 0, row = 0;
    struct ls_failed_cpu_pair cpu = {0};
    while (offset < size) {
        char *end = memchr(body + offset, '\n', size - offset);
        size_t length = (size_t)(end - (body + offset)) + 1;
        if (length > LS_LINE_MAX) return -1;
        char line[LS_LINE_MAX + 2];
        memcpy(line, body + offset, length);
        line[length] = 0;
        int result = ls_failed_cpu_line(line, length, row, attempt, &cpu);
        if (result != 1) return result;
        offset += length;
        ++row;
    }
    if (cpu.state != 2) return 0;
    if (!ls_add_value(&cpu.self, cpu.children)) return -1;
    *cpu_ms = cpu.self;
    return 1;
}

static int ls_failed_phase(struct ls_stats *s, const char *attempt, uint64_t *cpu_ms)
{
    s->physical_seen++;
    size_t size = 0;
    char *body = ls_phase_snapshot(s, attempt, &size, false);
    if (!body) return 0;
    int result = ls_failed_scan(body, size, attempt, cpu_ms);
    if (result == 1 && !strncmp(body, "step=attempt ", 13))
        ls_physical_sample(s, body, *cpu_ms, attempt);
    return result;
}

/* The failed projection will already read this exact leaf. Bound only the
 * additional opens. Never turn an incomplete retry into a landed sample. */
static void ls_retry_sample(struct ls_stats *s, const char *leaf)
{
    for (size_t i = 0; i < s->nfailed_refs; i++)
        if (!strcmp(leaf, s->failed_refs[i].attempt)) return;
    if (++s->physical_retries > LS_FAILED_REFS_MAX) {
        s->physical_capped = true;
        s->physical_seen++;
        return;
    }
    uint64_t ms;
    (void)ls_failed_phase(s, leaf, &ms);
}

static int ls_cpu_cmp(const void *a, const void *b)
{
    const struct ls_cpu_sample *x = a, *y = b;
    return memcmp(x->id, y->id, sizeof(x->id));
}

static int ls_cpu_ms_cmp(const void *a, const void *b)
{
    const struct ls_cpu_sample *x = a, *y = b;
    return (x->ms > y->ms) - (x->ms < y->ms);
}

/* Reject both sides of identity collisions. With truncated input there
 * could be an unseen duplicate, so never report a directory-order sample. */
static void ls_physical_total(struct ls_stats *s)
{
    if (s->physical_capped) return;
    qsort(s->physical, s->nphysical, sizeof(*s->physical), ls_cpu_cmp);
    for (size_t i = 0; i < s->nphysical;) {
        size_t first = i++;
        while (i < s->nphysical && !ls_cpu_cmp(&s->physical[first], &s->physical[i]))
            i++;
        if (i == first + 1 && ls_add_value(&s->physical_ms, s->physical[first].ms)) {
            if (s->physical[first].wall_ms >= 0)
                s->walls[s->nwalls++] = s->physical[first].wall_ms;
            s->physical[s->physical_count++] = s->physical[first];
        }
    }
    /* Only the compacted prefix contributed to observed_cpu_s. */
    qsort(s->physical, (size_t)s->physical_count, sizeof(*s->physical), ls_cpu_ms_cmp);
    qsort(s->walls, s->nwalls, sizeof(*s->walls), ls_cmp_i64);
}

/* Exclude any uniquely bound landed observation from the failed bucket; the
 * landed phase projection already counts that same physical attempt. */
static bool ls_failed_overlaps_landed(const struct ls_stats *s, const char *attempt)
{
    const struct ls_binding *b = ls_find_binding(s, attempt);
    return b && b->attempts == 1;
}

/* One pass over distinct, measured attempts. The first matching reference
 * owns the subtotal. Each subtotal is bounded by the checked grand total. */
static void ls_failed_group_add(struct ls_stats *s, size_t at, uint64_t ms)
{
    const char *group = s->failed_refs[at].group;
    if (!*group) return;
    for (size_t i = 0; i <= at; i++) {
        struct ls_failed_ref *first = &s->failed_refs[i];
        if (strcmp(first->group, group) || (i != at && !first->group_attempts)) continue;
        first->group_attempts++;
        first->group_ms += ms;
        first->last = at;
        return;
    }
}

static void ls_failed_phases(struct ls_stats *s)
{
    for (size_t i = 0; i < s->nfailed_refs; ++i) {
        struct ls_failed_ref *ref = &s->failed_refs[i];
        if (ls_failed_overlaps_landed(s, ref->attempt)) {
            s->failed_overlap_rows += ref->rows;
            s->failed_unknown_rows += ref->rows;
            continue;
        }
        uint64_t cpu_ms = 0;
        int result = ls_failed_phase(s, ref->attempt, &cpu_ms);
        if (result < 0) { s->attempt_error = true; continue; }
        if (result == 0) {
            ++s->failed_unavailable_attempts;
            s->failed_unknown_rows += ref->rows;
            continue;
        }
        if (!ls_add_value(&s->failed_cpu_ms, cpu_ms)) { s->attempt_error = true; continue; }
        ls_failed_group_add(s, i, cpu_ms);
        ++s->failed_observed_attempts;
        s->failed_observed_rows += ref->rows;
    }
}

/* One-based nearest rank, or zero for an empty sample. */
static size_t ls_rank(size_t n, int p)
{
    return ((size_t)p * n + 99) / 100;
}

static int64_t ls_pct(const int64_t *sorted, size_t n, int p)
{
    size_t rank = ls_rank(n, p);
    if (n == 0)
        return 0;
    return sorted[(rank < 1 ? 1 : rank) - 1];
}

/* One note's rows, sorted by ledger order: first_pass{} reads them as one
 * submission, notes{} as the chain notes{} always counted. */
static void ls_note_group(struct ls_stats *s, size_t first, size_t end)
{
    const struct ls_note_row *head = s->note_rows[first];
    size_t landed = end, rows = 0;
    int64_t lead;
    for (size_t i = first; i < end; i++) {
        const struct ls_note_row *r = s->note_rows[i];
        rows += r->in_window;
        if (r->st == LS_LANDED && landed == end)
            landed = i;
    }
    if (!rows)
        return;
    /* A row without a note is no chain: notes{} and first_pass{} read the
     * same named notes. */
    if (!head->note[0])
        return;
    s->notes_distinct++;
    if (rows > 1) {
        s->notes_repeated++;
        s->notes_repeated_rows += (int64_t)rows;
    }
    s->notes_named++;
    if (landed == end) {
        s->notes_unlanded++;
        return;
    }
    s->notes_first_pass += landed == first;
    lead = s->note_rows[landed]->end - head->submitted;
    if (head->submitted > 0 && lead >= 0 && !ls_lead_add(s, lead))
        s->oom = true;
}

static void ls_note_groups(struct ls_stats *s)
{
    if (s->nnote_rows)
        qsort(s->note_rows, s->nnote_rows, sizeof(*s->note_rows), ls_cmp_note_row);
    for (size_t i = 0; i < s->nnote_rows;) {
        size_t end = i + 1;
        while (end < s->nnote_rows && strcmp(s->note_rows[i]->note, s->note_rows[end]->note) == 0)
            end++;
        ls_note_group(s, i, end);
        i = end;
    }
    /* Sorted here, once: the JSON and the screen both read the median. */
    if (s->nleads)
        qsort(s->leads, s->nleads, sizeof(*s->leads), ls_cmp_i64);
}

static int64_t ls_train_size(const struct ls_pair_row *pairs, size_t first, size_t end)
{
    int mode = pairs[first].member ? 1 : pairs[first].seq > 0 ? 2 : 0;
    int64_t count = 0;
    if (end - first == 1)
        return 1;
    if (!mode)
        return -1;
    for (size_t i = first; i < end; i++) {
        int current = pairs[i].member ? 1 : pairs[i].seq > 0 ? 2 : 0;
        if (current != mode)
            return -1;
        if (i == first || (mode == 1 && strcmp(pairs[i - 1].member, pairs[i].member) != 0) ||
            (mode == 2 && pairs[i - 1].seq != pairs[i].seq))
            count++;
    }
    return count;
}

/* Followers can enter reconciliation after publication. Use the one proof
 * owner's start only for distinct members of the same publication. Leave
 * raw samples intact for partial, ambiguous or inconsistent observations. */
static void ls_shared_waits(struct ls_stats *s, size_t first, size_t end)
{
    const struct ls_train_wait *owner = NULL;
    for (size_t i = first; i < end; i++) {
        const struct ls_train_wait *w = s->pairs[i].wait;
        if (!w || (w->owner && owner) ||
            memcmp(w->publication, s->pairs[first].wait->publication, sizeof(w->publication)))
            return;
        if (w->owner)
            owner = w;
    }
    if (!owner)
        return;
    for (size_t i = first; i < end; i++) {
        const struct ls_train_wait *w = s->pairs[i].wait;
        if (w->start < owner->start || w->start - owner->start > *w->sample)
            return;
    }
    for (size_t i = first; i < end; i++) {
        const struct ls_train_wait *w = s->pairs[i].wait;
        if (w->start > owner->start) {
            *w->sample -= w->start - owner->start;
            s->shared_start_rows++;
        }
    }
}

static void ls_train_groups(struct ls_stats *s)
{
    size_t n = 0;
    int64_t *sizes;
    if (!s->npairs)
        return;
    sizes = zcl_frame_alloc(s->fr, s->npairs * sizeof(*sizes), "dev_land_stats_train_sizes");
    if (!sizes) {
        s->oom = true;
        return;
    }
    for (size_t i = 0; i < s->npairs;) {
        size_t end = i + 1;
        while (end < s->npairs && strcmp(s->pairs[i].key, s->pairs[end].key) == 0)
            end++;
        if (!s->pairs[i].unique_attempt) {
            s->train_unattributed += (int64_t)(end - i);
            i = end;
            continue;
        }
        int64_t count = ls_train_size(s->pairs, i, end);
        if (count > 1 && count == (int64_t)(end - i))
            ls_shared_waits(s, i, end);
        s->train_proofs++;
        if (count < 0)
            s->train_unknown++;
        else
            sizes[n++] = count;
        i = end;
    }
    s->train_measured = (int64_t)n;
    if (n) {
        qsort(sizes, n, sizeof(*sizes), ls_cmp_i64);
        s->train_median = ls_pct(sizes, n, 50);
        s->train_max = sizes[n - 1];
    }
}

/* Rounded permille of nonnegative num over den; den > 0. */
static int64_t ls_permille(int64_t num, int64_t den)
{
    int64_t whole = num / den, add = num % den, rem = den / 2, frac = 0;
    for (int i = 0; i < 1000; ++i) {
        if (rem >= den - add) { rem -= den - add; ++frac; }
        else rem += add;
    }
    if (whole > (INT64_MAX - frac) / 1000) return INT64_MAX;
    return whole * 1000 + frac;
}

static void ls_ymd(int64_t day, char *out, size_t cap)
{
    int64_t z = day + 719468, era = (z >= 0 ? z : z - 146096) / 146097;
    int64_t doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153;
    int64_t d = doy - (153 * mp + 2) / 5 + 1, m = mp < 10 ? mp + 3 : mp - 9;
    int64_t y = yoe + era * 400 + (m <= 2);
    (void)snprintf(out, cap, "%04lld-%02lld-%02lld", (long long)y,
                   (long long)m, (long long)d);
}

static int ls_cmp_day(const void *a, const void *b)
{
    const struct ls_day *x = a, *y = b;
    return (x->day > y->day) - (x->day < y->day);
}

static int ls_cmp_fail(const void *a, const void *b)
{
    const struct ls_fail *x = a, *y = b;
    int c;
    if (x->slot_s != y->slot_s)
        return x->slot_s > y->slot_s ? -1 : 1;
    c = strcmp(x->phase, y->phase);
    return c ? c : strcmp(x->dimension, y->dimension);
}

/* Failure rate in permille, or -1 when no row reached a verdict. */
static int64_t ls_failure_permille(const struct ls_stats *s)
{
    int64_t verdicts = s->rows[LS_LANDED] + s->rows[LS_FAILED];
    return verdicts > 0 ? ls_permille(s->rows[LS_FAILED], verdicts) : -1;
}

static bool ls_push_null(struct json_value *obj, const char *key)
{
    struct json_value nul;
    json_init(&nul);
    json_set_null(&nul);
    bool ok = json_push_kv(obj, key, &nul);
    json_free(&nul);
    return ok;
}

static bool ls_attach(struct json_value *obj, const char *key,
                      struct json_value *child)
{
    bool ok = json_push_kv(obj, key, child);
    json_free(child);
    return ok;
}

static void ls_new_obj(struct json_value *v)
{
    json_init(v);
    json_set_object(v);
}

/* ── Strict-matrix verdicts from r2gate custody ───────────────────────────
 * r2gate leaves one run.XXXXXXXX directory per offloaded make under its
 * evidence root and, once the make returned, an archive/ holding the source
 * identity, the make arguments (job-verdict.txt) and, for a test target, the
 * suite verdict (test-verdict.json). This reads that local custody and
 * nothing else: no remote is asked, so the block is true exactly of what
 * r2gate brought back. A full run is a test-parallel make with no --exact. */

/* At most cap-1 bytes of path, terminated; false when absent, unreadable or
 * larger (a verdict file is a few hundred bytes). */
static bool ls_slurp(const char *path, char *out, size_t cap)
{
    FILE *fp = fopen(path, "rb");
    size_t n;
    if (!fp)
        return false;
    n = fread(out, 1, cap - 1, fp);
    if (ferror(fp) || fclose(fp) != 0 || n == cap - 1) {
        out[0] = '\0';
        return false;
    }
    out[n] = '\0';
    return true;
}

static bool ls_line_is(const char *line, size_t len, const char *word)
{
    return strlen(word) == len && strncmp(line, word, len) == 0;
}

static bool ls_line_starts(const char *line, size_t len, const char *prefix)
{
    return len > strlen(prefix) && strncmp(line, prefix, strlen(prefix)) == 0;
}

/* The scope of an archived run from its make arguments: the whole matrix (a
 * test-parallel make with no --exact), part of it, another target, or -1
 * when the file is not a make verdict. */
static int ls_matrix_scope(const char *verdict, int64_t *make_rc)
{
    static const char args_head[] = "\narguments:\n";
    const char *line = strchr(verdict, '\n'), *next;
    bool test_parallel = false, exact = false;
    long long rc;
    size_t len;
    if (!line || strncmp(line, args_head, sizeof(args_head) - 1) != 0 ||
        sscanf(verdict, "make_rc=%lld", &rc) != 1)
        return -1;
    *make_rc = rc;
    for (line += sizeof(args_head) - 1; *line; line = next) {
        next = strchr(line, '\n');
        len = next ? (size_t)(next - line) : strlen(line);
        if (next)
            next++;
        if (ls_line_is(line, len, "test-parallel"))
            test_parallel = true;
        if (ls_line_starts(line, len, "--exact="))
            exact = true;
        if (ls_line_starts(line, len, "TEST_PARALLEL_ARGS="))
            exact = exact || strstr(line, "--exact") != NULL;
    }
    return test_parallel ? (exact ? LS_MATRIX_PARTIAL : LS_MATRIX_FULL) : LS_MATRIX_OTHER;
}

/* commit= and tree= of source-identity.txt: git object ids, 40 lowercase
 * hex each. */
static bool ls_matrix_identity(const char *root, const char *name,
                               struct ls_matrix_rec *r, char tree[41])
{
    char path[LS_PATH], identity[256];
    int n = snprintf(path, sizeof(path), "%s/%s/archive/source-identity.txt", root, name);
    return n > 0 && (size_t)n < sizeof(path) &&
           ls_slurp(path, identity, sizeof(identity)) &&
           sscanf(identity, "commit=%40[0-9a-f]\ntree=%40[0-9a-f]", r->commit, tree) == 2 &&
           strlen(r->commit) == 40 && strlen(tree) == 40;
}

/* The suite's own verdict when the archive holds one (v then holds the
 * document; otherwise v is left a fresh JSON_NULL). A run passes only when
 * make returned 0 and no group failed. */
static bool ls_matrix_suite(const char *root, const char *name,
                            struct ls_matrix_rec *r, struct json_value *v)
{
    char path[LS_PATH], text[LS_MATRIX_TEXT];
    const struct json_value *f, *e;
    int n = snprintf(path, sizeof(path), "%s/%s/archive/test-verdict.json", root, name);
    if (n <= 0 || (size_t)n >= sizeof(path) ||
        !ls_slurp(path, text, sizeof(text)) || !json_read(v, text, strlen(text)))
        return false;
    f = json_get(v, "groups_failed");
    e = json_get(v, "ended_unix");
    if (!f || f->type != JSON_INT || !e || e->type != JSON_INT)
        return false;
    r->groups_failed = json_get_int(f);
    r->ended_unix = json_get_int(e);
    r->verdict = r->make_rc == 0 && r->groups_failed == 0 ? 1 : 2;
    return true;
}

/* True when a is the newer record: the later end, ties by run name. */
static bool ls_matrix_newer(const struct ls_matrix_rec *a, const struct ls_matrix_rec *b)
{
    if (a->ended_unix != b->ended_unix)
        return a->ended_unix > b->ended_unix;
    return strcmp(a->run, b->run) < 0;
}

static void ls_matrix_keep(struct ls_matrix *m, const struct ls_matrix_rec *r)
{
    size_t at = 0;
    while (at < m->nrecent && ls_matrix_newer(&m->recent[at], r))
        at++;
    if (at >= LS_MATRIX_RECENT)
        return;
    if (m->nrecent < LS_MATRIX_RECENT)
        m->nrecent++;
    memmove(&m->recent[at + 1], &m->recent[at], (m->nrecent - at - 1) * sizeof(*r));
    m->recent[at] = *r;
}

/* The newest full run keeps its detail from the suite document: counts as
 * the suite wrote them and the first failing group names, frame copies. */
static void ls_matrix_detail(struct ls_stats *s, const struct json_value *v, const char *tree)
{
    struct ls_matrix *m = &s->matrix;
    const struct json_value *f = json_get(v, "failed_groups");
    const struct json_value *t = json_get(v, "failed_groups_truncated");
    const struct json_value *skips = json_get(v, "self_skips");
    size_t total = f && f->type == JSON_ARR ? json_size(f) : 0, i;
    char *copy;
    (void)snprintf(m->tree, sizeof(m->tree), "%s", tree);
    (void)snprintf(m->mode, sizeof(m->mode), "%s", ls_text(v, "mode"));
    m->groups_total = ls_int(v, "groups_total");
    m->groups_ran = ls_int(v, "groups_ran");
    m->groups_cached = ls_int(v, "groups_cached");
    m->self_skips_known = skips && skips->type == JSON_INT;
    m->self_skips = ls_int(v, "self_skips");
    for (i = 0; i < total && i < LS_MATRIX_FAILED_MAX; i++) {
        const struct json_value *g = json_at(f, i);
        if (!g || g->type != JSON_STR)
            continue;
        copy = zcl_frame_strndup(s->fr, json_get_str(g), 128, "dev_land_stats_matrix_failed");
        if (!copy) {
            s->oom = true;
            return;
        }
        m->failed[m->nfailed++] = copy;
    }
    m->failed_truncated = total > LS_MATRIX_FAILED_MAX || (t && t->type == JSON_BOOL && json_get_bool(t));
}

static void ls_matrix_take(struct ls_stats *s, const struct ls_matrix_rec *r,
                           const char *tree, const struct json_value *v)
{
    struct ls_matrix *m = &s->matrix;
    m->latest = *r;
    m->have_latest = true;
    m->nfailed = 0;
    m->failed_truncated = false;
    m->tree[0] = m->mode[0] = '\0';
    m->groups_total = m->groups_ran = m->groups_cached = m->self_skips = 0;
    m->self_skips_known = false;
    if (v)
        ls_matrix_detail(s, v, tree);
}

static void ls_matrix_run(struct ls_stats *s, const char *root, const char *name)
{
    struct ls_matrix *m = &s->matrix;
    char path[LS_PATH], verdict[4096], tree[41] = {0};
    struct json_value v;
    struct ls_matrix_rec r;
    bool have_suite;
    int scope;
    m->runs++;
    int n = snprintf(path, sizeof(path), "%s/%s/archive/job-verdict.txt", root, name);
    memset(&r, 0, sizeof(r));
    if (n <= 0 || (size_t)n >= sizeof(path) ||
        !ls_slurp(path, verdict, sizeof(verdict)))
        return;
    scope = ls_matrix_scope(verdict, &r.make_rc);
    if (scope < 0 || !ls_matrix_identity(root, name, &r, tree))
        return;
    m->with_verdict++;
    if (scope != LS_MATRIX_FULL)
        return;
    m->full_runs++;
    (void)snprintf(r.run, sizeof(r.run), "%s", name);
    json_init(&v);
    have_suite = ls_matrix_suite(root, name, &r, &v);
    m->full_passed += r.verdict == 1;
    m->full_failed += r.verdict == 2;
    ls_matrix_keep(m, &r);
    if (!m->have_latest || ls_matrix_newer(&r, &m->latest))
        ls_matrix_take(s, &r, tree, have_suite ? &v : NULL);
    json_free(&v);
}

static void ls_matrix(struct ls_stats *s, const char *root)
{
    struct ls_matrix *m = &s->matrix;
    struct dirent *entry;
    DIR *dir = opendir(root);
    if (!dir)
        return;
    m->readable = true;
    errno = 0;
    while ((entry = readdir(dir)) != NULL) {
        if (strlen(entry->d_name) == 12 && strncmp(entry->d_name, "run.", 4) == 0)
            ls_matrix_run(s, root, entry->d_name);
        errno = 0;
    }
    int read_err = errno;
    int close_rc = closedir(dir);
    if (read_err || close_rc != 0)
        m->readable = false;
}

static const char *ls_verdict_name(const struct ls_matrix_rec *r)
{
    return r->verdict == 1 ? "pass" : r->verdict == 2 ? "fail" : "none";
}

static bool ls_matrix_row(const struct ls_matrix_rec *r, struct json_value *row)
{
    ls_new_obj(row);
    return json_push_kv_str(row, "run", r->run) &&
        json_push_kv_str(row, "commit", r->commit) &&
        json_push_kv_int_or_null(row, "ended_unix", r->ended_unix > 0, r->ended_unix) &&
        json_push_kv_int_or_null(row, "groups_failed", r->verdict != 0, r->groups_failed) &&
        json_push_kv_int(row, "make_rc", r->make_rc) &&
        json_push_kv_str(row, "verdict", ls_verdict_name(r));
}

static bool ls_matrix_json(const struct ls_stats *s, int64_t now, struct json_value *out)
{
    const struct ls_matrix *m = &s->matrix;
    struct json_value v, row, list, fails, val;
    size_t i;
    bool ok = true;
    ls_new_obj(&v);
    ok &= json_push_kv_bool(&v, "readable", m->readable);
    ok &= json_push_kv_int(&v, "runs", m->runs);
    ok &= json_push_kv_int(&v, "with_verdict", m->with_verdict);
    ok &= json_push_kv_int(&v, "full_runs", m->full_runs);
    ok &= json_push_kv_int(&v, "full_passed", m->full_passed);
    ok &= json_push_kv_int(&v, "full_failed", m->full_failed);
    if (m->have_latest) {
        ok &= ls_matrix_row(&m->latest, &row);
        ok &= json_push_kv_str(&row, "tree", m->tree);
        ok &= json_push_kv_int_or_null(&row, "age_s", m->latest.ended_unix > 0,
                                       now - m->latest.ended_unix);
        ok &= json_push_kv_str(&row, "mode", m->mode);
        ok &= json_push_kv_int(&row, "groups_total", m->groups_total);
        ok &= json_push_kv_int(&row, "groups_ran", m->groups_ran);
        ok &= json_push_kv_int(&row, "groups_cached", m->groups_cached);
        ok &= json_push_kv_int_or_null(&row, "self_skips", m->self_skips_known, m->self_skips);
        ok &= json_push_kv_bool(&row, "failed_groups_truncated", m->failed_truncated);
        json_init(&fails);
        json_set_array(&fails);
        for (i = 0; i < m->nfailed; i++) {
            json_init(&val);
            json_set_str(&val, m->failed[i]);
            ok &= val.type == JSON_STR && json_push_back(&fails, &val);
            json_free(&val);
        }
        ok &= ls_attach(&row, "failed_groups", &fails);
        ok &= ls_attach(&v, "latest", &row);
    } else {
        ok &= ls_push_null(&v, "latest");
    }
    json_init(&list);
    json_set_array(&list);
    for (i = 0; i < m->nrecent; i++) {
        ok &= ls_matrix_row(&m->recent[i], &row);
        ok &= json_push_back(&list, &row);
        json_free(&row);
    }
    ok &= ls_attach(&v, "recent", &list);
    return ok & ls_attach(out, "matrix", &v);
}

static int64_t ls_mean_busy(const struct ls_stats *s)
{
    int64_t sum = 0;
    for (size_t i = 0; i < s->ndays; i++)
        sum += ls_permille(s->days[i].busy_s, LS_DAY_S);
    return s->ndays ? (sum + (int64_t)s->ndays / 2) / (int64_t)s->ndays : 0;
}

static bool ls_totals(const struct ls_stats *s, struct json_value *out)
{
    int64_t rate = ls_failure_permille(s);
    bool ok = true;
    for (int i = 0; i < LS_NSTATES; i++)
        ok &= json_push_kv_int(out, ls_state_names[i], s->rows[i]);
    ok &= json_push_kv_int_or_null(out, "failure_rate_permille", rate >= 0, rate);
    ok &= json_push_kv_int(out, "failure_target_permille", LS_FAIL_TARGET_PERMILLE);
    ok &= json_push_kv_int(out, "busy_s", s->busy_s);
    ok &= json_push_kv_int(out, "days_with_rows", (int64_t)s->ndays);
    return ok & json_push_kv_int(out, "busy_permille_mean_of_days", ls_mean_busy(s));
}

static bool ls_days(const struct ls_stats *s, size_t first, size_t count,
                    struct json_value *out)
{
    bool ok = true;
    json_init(out);
    json_set_array(out);
    for (size_t i = first; i < first + count; i++) {
        struct json_value row;
        char ymd[16];
        ls_new_obj(&row);
        ls_ymd(s->days[i].day, ymd, sizeof(ymd));
        ok &= json_push_kv_str(&row, "day", ymd);
        ok &= json_push_kv_int(&row, "busy_s", s->days[i].busy_s);
        ok &= json_push_kv_int(&row, "busy_permille",
                               ls_permille(s->days[i].busy_s, LS_DAY_S));
        for (int k = 0; k < LS_NSTATES; k++)
            ok &= json_push_kv_int(&row, ls_state_names[k], s->days[i].rows[k]);
        ok &= json_push_back(out, &row);
        json_free(&row);
    }
    return ok;
}

static bool ls_fails(const struct ls_stats *s, size_t count, struct json_value *out)
{
    bool ok = true;
    json_init(out);
    json_set_array(out);
    for (size_t i = 0; i < count; i++) {
        struct json_value row;
        ls_new_obj(&row);
        ok &= json_push_kv_str(&row, "phase", s->fails[i].phase);
        ok &= json_push_kv_str(&row, "dimension", s->fails[i].dimension);
        ok &= json_push_kv_int(&row, "rows", s->fails[i].rows);
        ok &= json_push_kv_int(&row, "slot_s", s->fails[i].slot_s);
        ok &= json_push_kv_int(&row, "slot_min",
            s->fails[i].slot_s / 60 + (s->fails[i].slot_s % 60 >= 30));
        ok &= json_push_back(out, &row);
        json_free(&row);
    }
    return ok;
}

static bool ls_attempt_json(const struct ls_stats *s, struct json_value *out)
{
    struct json_value v, list, row, val;
    bool ok = true;
    ls_new_obj(&v);
    ok &= json_push_kv_bool(&v, "readable", s->attempts_readable);
    ok &= json_push_kv_int(&v, "landed_rows", s->rows[LS_LANDED]);
    ok &= json_push_kv_int(&v, "rows_attributed", s->attributed);
    ok &= json_push_kv_int(&v, "rows_unattributed", s->unattributed);
    ok &= json_push_kv_int_or_null(&v, "proof_pairs_retried", s->attempts_readable,
                                   s->proof_pairs_retried);
    ok &= json_push_kv_int_or_null(&v, "proof_rows_unattributed_retried",
        s->attempts_readable, s->proof_rows_unattributed_retried);
    ok &= json_push_kv_int(&v, "unattributed_seqs_omitted", s->unknown_seqs_omitted);
    json_init(&list);
    json_set_array(&list);
    for (size_t i = 0; i < s->nunknown_seqs; i++) {
        json_init(&val);
        json_set_int(&val, s->unknown_seqs[i]);
        ok &= json_push_back(&list, &val);
        json_free(&val);
    }
    ok &= ls_attach(&v, "unattributed_seqs", &list);
    ok &= json_push_kv_int_or_null(&v, "found", s->attempts_readable, s->attempts_found);
    ok &= json_push_kv_int_or_null(&v, "missing", s->attempts_readable, s->attempts_missing);
    ok &= json_push_kv_int_or_null(&v, "max_per_pair", s->attempts_readable, s->max_per_pair);
    if (s->attempts_readable) {
        /* Sorted newest first already: show rows until the next would pass
         * the byte budget; everything after it is counted, not shown. */
        size_t shown = 0, used = 0;
        json_init(&list);
        json_set_array(&list);
        for (; shown < s->nbindings; shown++) {
            const struct ls_binding *b = &s->bindings[shown];
            size_t width;
            ls_new_obj(&row);
            ok &= json_push_kv_str(&row, "pair_prefix", b->key);
            ok &= json_push_kv_int(&row, "rows", b->rows);
            ok &= json_push_kv_int(&row, "attempts", b->attempts);
            ok &= json_push_kv_bool(&row, "ambiguous", b->ambiguous);
            if (b->newest)
                ok &= json_push_kv_str(&row, "newest", b->newest);
            else
                ok &= ls_push_null(&row, "newest");
            width = json_write(&row, NULL, 0) + 1;
            if (used + width > LS_BINDING_BYTES) {
                json_free(&row);
                break;
            }
            ok &= json_push_back(&list, &row);
            json_free(&row);
            used += width;
        }
        ok &= ls_attach(&v, "bindings", &list);
        ok &= json_push_kv_int(&v, "bindings_omitted", (int64_t)(s->nbindings - shown));
    } else {
        ok &= ls_push_null(&v, "bindings");
        ok &= json_push_kv_int(&v, "bindings_omitted", 0);
    }
    return ok & ls_attach(out, "attempts", &v);
}

static bool ls_landed_cpu_json(const struct ls_stats *s, struct json_value *out)
{
    struct json_value v;
    ls_new_obj(&v);
    bool ok = json_push_kv_str(&v, "source", "retained_mutable_phases_not_receipt_bound");
    ok &= json_push_kv_str(&v, "measurement", "terminal_self_plus_reaped_children");
    ok &= json_push_kv_int(&v, "landed_rows", s->rows[LS_LANDED]);
    ok &= json_push_kv_int(&v, "sampled_rows", s->landed_cpu_rows);
    ok &= json_push_kv_int(&v, "sampled_attempts", s->landed_cpu_attempts);
    ok &= json_push_kv_int(&v, "unknown_rows", s->rows[LS_LANDED] - s->landed_cpu_rows);
    if (s->landed_cpu_attempts)
        ok &= json_push_kv_real(&v, "observed_cpu_s", (double)s->landed_cpu_ms / 1000.0);
    else
        ok &= ls_push_null(&v, "observed_cpu_s");
    return ok & ls_attach(out, "landed_proof_cpu", &v);
}

static bool ls_repeat_question(const struct ls_stats *s, struct json_value *out)
{
    const struct ls_failed_ref *best = NULL;
    for (size_t i = 0; i < s->nfailed_refs; i++) {
        const struct ls_failed_ref *r = &s->failed_refs[i];
        if (r->group_attempts >= 2 && (!best || r->group_ms > best->group_ms))
            best = r;
    }
    if (!best || s->failed_omitted_rows) return ls_push_null(out, "repeat_question");
    struct json_value q;
    ls_new_obj(&q);
    bool ok = json_push_kv_bool(&q, "advisory_only", true) &&
        json_push_kv_str(&q, "group", best->group) &&
        json_push_kv_str(&q, "question", "Does this group reproduce the same failure on the unchanged base?") &&
        json_push_kv_int(&q, "attempts", best->group_attempts) &&
        json_push_kv_real(&q, "observed_cpu_s", (double)best->group_ms / 1000.0) &&
        json_push_kv_str(&q, "first_attempt", best->attempt) &&
        json_push_kv_str(&q, "last_attempt", s->failed_refs[best->last].attempt);
    return ok & ls_attach(out, "repeat_question", &q);
}

static bool ls_failed_cpu_json(const struct ls_stats *s, struct json_value *out)
{
    struct json_value v;
    bool ok = true;
    ls_new_obj(&v);
    ok &= json_push_kv_str(&v, "source", "retained_mutable_phases_not_receipt_bound");
    ok &= json_push_kv_str(&v, "unit", "cpu_seconds");
    ok &= json_push_kv_str(&v, "measurement", "terminal_self_plus_reaped_children");
    ok &= json_push_kv_int(&v, "failed_rows", s->rows[LS_FAILED]);
    ok &= json_push_kv_int(&v, "sampled_rows", s->failed_observed_rows);
    ok &= json_push_kv_int(&v, "sampled_attempts", s->failed_observed_attempts);
    ok &= json_push_kv_int(&v, "unavailable_attempts", s->failed_unavailable_attempts);
    ok &= json_push_kv_int(&v, "unknown_rows", s->failed_unknown_rows);
    ok &= json_push_kv_bool(&v, "all_read_failed_rows_observed", s->failed_unknown_rows == 0);
    ok &= json_push_kv_int(&v, "overlap_with_landed_rows", s->failed_overlap_rows);
    ok &= json_push_kv_int(&v, "omitted_rows", s->failed_omitted_rows);
    ok &= ls_repeat_question(s, &v);
    if (s->failed_observed_attempts)
        ok &= json_push_kv_real(&v, "observed_cpu_s", (double)s->failed_cpu_ms / 1000.0);
    else
        ok &= ls_push_null(&v, "observed_cpu_s");
    return ok & ls_attach(out, "failed_proof_cpu", &v);
}

static bool ls_cpu_pct(const struct ls_stats *s, struct json_value *v, const char *key, int p)
{
    size_t rank = ls_rank((size_t)s->physical_count, p);
    if (!rank || s->physical_capped || s->failed_omitted_rows)
        return ls_push_null(v, key);
    return json_push_kv_real(v, key, (double)s->physical[rank - 1].ms / 1000.0);
}

static bool ls_physical_json(const struct ls_stats *s, struct json_value *out)
{
    struct json_value v;
    ls_new_obj(&v);
    bool ok = json_push_kv_str(&v, "source", "retained_mutable_phases_not_receipt_bound");
    ok &= json_push_kv_str(&v, "scope", "landed_pairs_and_bound_failures_in_outcome_window");
    ok &= json_push_kv_str(&v, "measurement", "terminal_self_plus_reaped_children");
    ok &= json_push_kv_int(&v, "sampled_attempts", s->physical_count);
    ok &= json_push_kv_int(&v, "unknown_attempts", s->physical_seen - s->physical_count);
    ok &= json_push_kv_bool(&v, "capped", s->physical_capped || s->failed_omitted_rows);
    if (s->physical_count)
        ok &= json_push_kv_real(&v, "observed_cpu_s", (double)s->physical_ms / 1000.0);
    else
        ok &= ls_push_null(&v, "observed_cpu_s");
    ok &= ls_cpu_pct(s, &v, "median_cpu_s", 50);
    ok &= ls_cpu_pct(s, &v, "p95_cpu_s", 95);
    ok &= ls_cpu_pct(s, &v, "p99_cpu_s", 99);
    return ok & ls_attach(out, "physical_proof_cpu", &v);
}

static bool ls_wall_json(const struct ls_stats *s, struct json_value *out)
{
    struct json_value v;
    ls_new_obj(&v);
    bool capped = s->physical_capped || s->failed_omitted_rows;
    bool ok = json_push_kv_str(&v, "source", "retained_mutable_phases_not_receipt_bound");
    ok &= json_push_kv_str(&v, "scope", "physical_cpu_attempts_with_terminal_dimension");
    ok &= json_push_kv_str(&v, "measurement", "cumulative_through_dimension_lint_and_test");
    ok &= json_push_kv_int(&v, "sampled_attempts", (int64_t)s->nwalls);
    ok &= json_push_kv_int(&v, "unknown_attempts", s->physical_seen - (int64_t)s->nwalls);
    ok &= json_push_kv_bool(&v, "capped", capped);
    static const struct { const char *key; int p; } ranks[] = {
        {"median_s", 50}, {"p95_s", 95}, {"p99_s", 99}
    };
    for (size_t i = 0; i < sizeof ranks / sizeof ranks[0]; i++)
        ok &= capped || !s->nwalls ? ls_push_null(&v, ranks[i].key) :
            json_push_kv_real(&v, ranks[i].key,
                              (double)ls_pct(s->walls, s->nwalls, ranks[i].p) / 1000.0);
    return ok & ls_attach(out, "physical_proof_wall", &v);
}

static bool ls_extra_json(struct ls_stats *s, struct json_value *out)
{
    struct json_value v, steps;
    bool ok = true;
    ls_new_obj(&v);
    ok &= json_push_kv_int(&v, "rows", (int64_t)s->nwaits);
    ok &= json_push_kv_int(&v, "shared_start_rows", s->shared_start_rows);
    ok &= json_push_kv_int_or_null(&v, "median_s", s->nwaits > 0,
                                   ls_pct(s->waits, s->nwaits, 50));
    ok &= json_push_kv_int_or_null(&v, "p90_s", s->nwaits > 0,
                                   ls_pct(s->waits, s->nwaits, 90));
    ok &= json_push_kv_int_or_null(&v, "p95_s", s->nwaits > 0, ls_pct(s->waits, s->nwaits, 95));
    ok &= json_push_kv_int_or_null(&v, "p99_s", s->nwaits > 0, ls_pct(s->waits, s->nwaits, 99));
    ok &= ls_attach(out, "queue_wait", &v);
    ok &= ls_attempt_json(s, out);
    ok &= ls_landed_cpu_json(s, out);
    ok &= ls_failed_cpu_json(s, out);
    ok &= ls_physical_json(s, out);
    ok &= ls_wall_json(s, out);
    if (!s->attempts_readable) {
        ok &= ls_push_null(out, "proof_steps");
        return ok;
    }
    json_init(&steps);
    json_set_array(&steps);
    for (size_t i = 0; i < s->nsteps; i++) {
        ls_new_obj(&v);
        ok &= json_push_kv_str(&v, "step", s->steps[i].name);
        ok &= json_push_kv_int(&v, "rows", s->steps[i].rows);
        ok &= json_push_kv_real(&v, "elapsed_s", (double)s->steps[i].elapsed_ms / 1000.0);
        if (s->steps[i].cpu_known)
            ok &= json_push_kv_real(&v, "cpu_s", (double)s->steps[i].cpu_us / 1000000.0);
        else
            ok &= ls_push_null(&v, "cpu_s");
        ok &= json_push_back(&steps, &v);
        json_free(&v);
    }
    return ok & ls_attach(out, "proof_steps", &steps);
}

static bool ls_groups_json(const struct ls_stats *s, struct json_value *out)
{
    struct json_value v;
    bool ok = true;
    ls_new_obj(&v);
    ok &= json_push_kv_int(&v, "proofs", s->train_proofs);
    ok &= json_push_kv_int(&v, "rows", s->rows[LS_LANDED]);
    ok &= json_push_kv_int(&v, "rows_unattributed",
                           s->unidentified_rows + s->train_unattributed);
    ok &= json_push_kv_int(&v, "measured_proofs", s->train_measured);
    ok &= json_push_kv_int(&v, "membership_unknown_proofs", s->train_unknown);
    ok &= json_push_kv_int_or_null(&v, "median_rows_per_proof", s->train_measured > 0,
                                   s->train_median);
    ok &= json_push_kv_int_or_null(&v, "max_rows_per_proof", s->train_measured > 0,
                                   s->train_max);
    ok &= ls_attach(out, "trains", &v);
    ls_new_obj(&v);
    ok &= json_push_kv_int(&v, "distinct", s->notes_distinct);
    ok &= json_push_kv_int(&v, "repeated", s->notes_repeated);
    ok &= json_push_kv_int(&v, "rows_in_repeated", s->notes_repeated_rows);
    ok &= ls_attach(out, "notes", &v);
    ls_new_obj(&v);
    ok &= json_push_kv_int(&v, "notes", s->notes_named);
    ok &= json_push_kv_int(&v, "landed_first", s->notes_first_pass);
    ok &= json_push_kv_int_or_null(&v, "permille", s->notes_named > 0,
        s->notes_named ? ls_permille(s->notes_first_pass, s->notes_named) : 0);
    ok &= json_push_kv_int(&v, "unlanded", s->notes_unlanded);
    ok &= json_push_kv_int(&v, "lead_rows", (int64_t)s->nleads);
    ok &= json_push_kv_int_or_null(&v, "lead_median_s", s->nleads > 0,
                                   ls_pct(s->leads, s->nleads, 50));
    ok &= json_push_kv_int_or_null(&v, "lead_p95_s", s->nleads > 0, ls_pct(s->leads, s->nleads, 95));
    ok &= json_push_kv_int_or_null(&v, "lead_p99_s", s->nleads > 0, ls_pct(s->leads, s->nleads, 99));
    return ok & ls_attach(out, "first_pass", &v);
}

static bool ls_covered(const struct ls_stats *s, const struct ls_src *src)
{
    return !src->rows_capped &&
           (!src->capped || (s->oldest_end > 0 && s->oldest_end < s->window_start));
}

static bool ls_source(const struct ls_stats *s, const struct ls_src *src,
                      const char *path, struct json_value *out)
{
    return json_push_kv_str(out, "path", path) &&
        json_push_kv_int(out, "bytes_total", src->bytes_total) &&
        json_push_kv_int(out, "bytes_read", src->bytes_read) &&
        json_push_kv_int(out, "bytes_max", LS_BYTES_MAX) &&
        json_push_kv_bool(out, "capped", src->capped) &&
        json_push_kv_bool(out, "rows_capped", src->rows_capped) &&
        json_push_kv_bool(out, "window_covered", ls_covered(s, src)) &&
        json_push_kv_int(out, "rows_read", s->read_rows) &&
        json_push_kv_int(out, "rows_skipped", s->skipped) &&
        json_push_kv_int(out, "lines_oversized", s->oversized) &&
        json_push_kv_int(out, "days_dropped_rows", s->day_overflow) &&
        json_push_kv_int(out, "failure_groups_dropped_rows", s->fail_overflow);
}

struct ls_buf {
    char *out;
    size_t cap, n;
    bool truncated;
};

enum ls_screen_mode { LS_SCREEN_FULL, LS_SCREEN_SUMMARY, LS_SCREEN_NONE };

struct ls_view {
    size_t day_first, ndays, nfails;
    enum ls_screen_mode screen;
};

static void ls_put(struct ls_buf *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

static void ls_put(struct ls_buf *b, const char *fmt, ...)
{
    va_list ap;
    int w;
    if (b->cap == 0) {
        b->truncated = true;
        return;
    }
    size_t left = b->cap - b->n;
    va_start(ap, fmt);
    w = vsnprintf(b->out + b->n, left, fmt, ap);
    va_end(ap);
    if (w < 0) {
        b->truncated = true;
    } else if ((size_t)w >= left) {
        b->n = b->cap - 1;
        b->truncated = true;
    } else {
        b->n += (size_t)w;
    }
}

static void ls_screen_head(struct ls_buf *b, const struct ls_stats *s,
                           int64_t hours, int64_t med, int64_t p90)
{
    int64_t rate = ls_failure_permille(s);
    ls_put(b, "land stats, last %lld h: landed %lld, failed %lld, conflict %lld, "
              "cancelled %lld\n",
           (long long)hours, (long long)s->rows[LS_LANDED],
           (long long)s->rows[LS_FAILED], (long long)s->rows[LS_CONFLICT],
           (long long)s->rows[LS_CANCELLED]);
    if (rate < 0)
        ls_put(b, "failure rate: none (no landed or failed row), target under 5.0%%\n");
    else
        ls_put(b, "failure rate: %lld.%lld%% of landed+failed, target under 5.0%%\n",
               (long long)(rate / 10), (long long)(rate % 10));
    ls_put(b, "landed duration: median %lld s, p90 %lld s\n", (long long)med,
           (long long)p90);
}

static void ls_screen_trains(struct ls_buf *b, const struct ls_stats *s)
{
    int64_t unknown = s->unidentified_rows + s->train_unattributed;
    if (!s->train_measured)
        ls_put(b, "trains: %lld known proofs, %lld rows, member count unknown\n",
               (long long)s->train_proofs, (long long)s->rows[LS_LANDED]);
    else if (unknown || s->train_unknown)
        ls_put(b, "trains: %lld known proofs, %lld rows, measured max %lld; "
                  "%lld rows and %lld proof memberships unknown\n",
               (long long)s->train_proofs, (long long)s->rows[LS_LANDED],
               (long long)s->train_max, (long long)unknown,
               (long long)s->train_unknown);
    else
        ls_put(b, "trains: %lld proofs, %lld rows, max %lld per proof\n",
               (long long)s->train_proofs, (long long)s->rows[LS_LANDED],
               (long long)s->train_max);
}

static void ls_screen_landed_cpu(struct ls_buf *b, const struct ls_stats *s)
{
    if (s->landed_cpu_attempts)
        ls_put(b, "landed proof CPU: %.3f s", (double)s->landed_cpu_ms / 1000.0);
    else
        ls_put(b, "landed proof CPU: unknown");
    ls_put(b, ", %lld proofs, %lld unknown rows\n", (long long)s->landed_cpu_attempts,
           (long long)(s->rows[LS_LANDED] - s->landed_cpu_rows));
}

static void ls_screen_extra(struct ls_buf *b, const struct ls_stats *s)
{
    if (s->nwaits)
        ls_put(b, "queue wait: median %lld s, p90 %lld s, %lld row(s)\n",
               (long long)ls_pct(s->waits, s->nwaits, 50),
               (long long)ls_pct(s->waits, s->nwaits, 90), (long long)s->nwaits);
    else
        ls_put(b, "queue wait: unknown (0 measured rows)\n");
    if (!s->attempts_readable) {
        ls_put(b, "proof steps: attempts directory unreadable\n");
    } else {
        ls_put(b, "proof steps:");
        for (size_t i = 0; i < s->nsteps && i < 3; i++)
            ls_put(b, " %s %.3f s/attempt", s->steps[i].name,
                   s->attributed_attempts ? (double)s->steps[i].elapsed_ms /
                                                (1000.0 * (double)s->attributed_attempts) : 0.0);
        ls_put(b, "; attempts missing: %lld\n", (long long)s->attempts_missing);
    }
    ls_put(b, "attempt coverage: %lld landed, %lld attributed, %lld unknown\n",
           (long long)s->rows[LS_LANDED], (long long)s->attributed,
           (long long)s->unattributed);
    ls_screen_landed_cpu(b, s);
    ls_screen_trains(b, s);
    ls_put(b, "resubmits: %lld repeated notes, %lld rows\n",
           (long long)s->notes_repeated, (long long)s->notes_repeated_rows);
    ls_put(b, "first pass: %lld of %lld notes", (long long)s->notes_first_pass,
           (long long)s->notes_named);
    if (s->notes_named)
        ls_put(b, " (%lld permille), unlanded %lld",
               (long long)(ls_permille(s->notes_first_pass, s->notes_named)),
               (long long)s->notes_unlanded);
    if (s->nleads)
        ls_put(b, "; lead to main median %lld s over %lld notes",
               (long long)ls_pct(s->leads, s->nleads, 50), (long long)s->nleads);
    ls_put(b, "\n");
}

static void ls_screen_matrix(struct ls_buf *b, const struct ls_stats *s)
{
    const struct ls_matrix *m = &s->matrix;
    int64_t age;
    char when[32];
    if (!m->readable) {
        ls_put(b, "strict matrix: r2gate custody unreadable\n");
        return;
    }
    if (!m->have_latest) {
        ls_put(b, "strict matrix: no full run with a make verdict in %lld run(s)\n",
               (long long)m->runs);
        return;
    }
    age = m->latest.ended_unix > 0 ? s->window_end - m->latest.ended_unix : -1;
    if (age < 0)
        (void)snprintf(when, sizeof(when), "time unknown");
    else if (age < 3600)
        (void)snprintf(when, sizeof(when), "%lld min ago", (long long)(age / 60));
    else if (age < 86400)
        (void)snprintf(when, sizeof(when), "%lld h ago", (long long)(age / 3600));
    else
        (void)snprintf(when, sizeof(when), "%lld d ago", (long long)(age / 86400));
    ls_put(b, "strict matrix: %s %s at %.10s (%s): ran %lld, failed %lld; "
              "full runs %lld passed, %lld failed, %lld without a suite verdict\n",
           m->mode, m->latest.verdict == 1 ? "PASS" : "FAIL", m->latest.commit, when,
           (long long)m->groups_ran, (long long)m->latest.groups_failed,
           (long long)m->full_passed, (long long)m->full_failed,
           (long long)(m->full_runs - m->full_passed - m->full_failed));
}

/* The short human screen, written to out (cap bytes, always terminated). */
static bool ls_screen(const struct ls_stats *s, const struct ls_src *src,
                      int64_t hours, int64_t med, int64_t p90,
                      const struct ls_view *view, char *out, size_t cap)
{
    struct ls_buf b = {out, cap, 0, false};
    if (cap == 0)
        return true;
    out[0] = '\0';
    ls_screen_head(&b, s, hours, med, p90);
    if (view->screen == LS_SCREEN_SUMMARY) {
        ls_put(&b, "day/failure screen detail omitted to fit response budget\n");
    } else {
        for (size_t i = view->day_first; i < view->day_first + view->ndays; i++) {
            char ymd[16];
            int64_t pm = ls_permille(s->days[i].busy_s, LS_DAY_S);
            ls_ymd(s->days[i].day, ymd, sizeof(ymd));
            ls_put(&b, "slot %s: %lld.%lld%% busy\n", ymd, (long long)(pm / 10),
                   (long long)(pm % 10));
        }
        for (size_t i = 0; i < view->nfails; i++)
            ls_put(&b, "failed %s/%s: %lld row(s), %lld slot min\n",
                   s->fails[i].phase[0] ? s->fails[i].phase : "-",
                   s->fails[i].dimension[0] ? s->fails[i].dimension : "-",
                   (long long)s->fails[i].rows,
                   (long long)(s->fails[i].slot_s / 60 +
                               (s->fails[i].slot_s % 60 >= 30)));
    }
    if (src->capped || src->rows_capped)
        ls_put(&b, "capped: read the last %lld of %lld bytes%s\n",
               (long long)src->bytes_read, (long long)src->bytes_total,
               ls_covered(s, src) ? "" : "; the window is only partly covered");
    ls_screen_extra(&b, s);
    ls_screen_matrix(&b, s);
    return b.truncated;
}

static void ls_sort_report(struct ls_stats *s)
{
    qsort(s->days, s->ndays, sizeof(s->days[0]), ls_cmp_day);
    qsort(s->fails, s->nfails, sizeof(s->fails[0]), ls_cmp_fail);
    if (s->nlanded)
        qsort(s->landed_s, s->nlanded, sizeof(*s->landed_s), ls_cmp_i64);
    if (s->nwaits)
        qsort(s->waits, s->nwaits, sizeof(*s->waits), ls_cmp_i64);
    if (s->attempts_readable && s->nbindings)
        qsort(s->bindings, s->nbindings, sizeof(*s->bindings), ls_cmp_binding);
}

static bool ls_render(struct ls_stats *s, const struct ls_src *src,
                      const char *path, int64_t hours, int64_t now,
                      const struct ls_view *view, struct zcl_command_reply *reply)
{
    struct json_value totals, days, fails, landed, source;
    int64_t med, p90;
    char screen[8192];
    bool screen_truncated, ok = true;
    json_set_object(&reply->data);
    med = ls_pct(s->landed_s, s->nlanded, 50);
    p90 = ls_pct(s->landed_s, s->nlanded, 90);
    ls_new_obj(&totals);
    ls_new_obj(&landed);
    ls_new_obj(&source);
    ok &= ls_totals(s, &totals);
    ok &= ls_days(s, view->day_first, view->ndays, &days);
    ok &= ls_fails(s, view->nfails, &fails);
    ok &= json_push_kv_int(&landed, "n", (int64_t)s->nlanded);
    ok &= json_push_kv_int(&landed, "median_s", med);
    ok &= json_push_kv_int(&landed, "p90_s", p90);
    ok &= ls_source(s, src, path, &source);
    ok &= ls_extra_json(s, &reply->data);
    ok &= ls_groups_json(s, &reply->data);
    ok &= ls_matrix_json(s, now, &reply->data);
    if (view->screen == LS_SCREEN_NONE) {
        screen[0] = '\0';
        screen_truncated = true;
    } else {
        screen_truncated = view->screen != LS_SCREEN_FULL;
        screen_truncated |= ls_screen(s, src, hours, med, p90, view,
                                      screen, sizeof(screen));
    }
    ok &= json_push_kv_int(&reply->data, "hours", hours);
    ok &= json_push_kv_int(&reply->data, "window_s", hours * 3600);
    ok &= json_push_kv_int(&reply->data, "now", now);
    ok &= ls_attach(&reply->data, "source", &source);
    ok &= ls_attach(&reply->data, "totals", &totals);
    ok &= ls_attach(&reply->data, "days", &days);
    ok &= ls_attach(&reply->data, "failures_by", &fails);
    ok &= ls_attach(&reply->data, "landed_duration", &landed);
    ok &= json_push_kv_str(&reply->data, "screen", screen);
    ok &= json_push_kv_bool(&reply->data, "truncated",
        screen_truncated || view->ndays < s->ndays || view->nfails < s->nfails);
    ok &= json_push_kv_int(&reply->data, "days_omitted",
                           (int64_t)(s->ndays - view->ndays));
    ok &= json_push_kv_int(&reply->data, "failures_omitted",
                           (int64_t)(s->nfails - view->nfails));
    ok &= json_push_kv_bool(&reply->data, "screen_truncated", screen_truncated);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    return ok;
}

/* A refused request: code names the class, stage where it was refused. */
static void ls_refuse(struct zcl_command_reply *reply, int exit_code,
                      const char *code, const char *stage, const char *msg,
                      const char *evidence)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, exit_code, code,
                           stage, false, false, msg, evidence);
}

static size_t ls_report_budget(const struct zcl_command_request *request)
{
    size_t budget = request && request->spec && request->spec->budget_bytes > 0
        ? (size_t)request->spec->budget_bytes : SIZE_MAX;
    if (request && request->budget_bytes > 0 && request->budget_bytes < budget)
        budget = request->budget_bytes;
    if (request && request->success_data_budget_provided &&
        request->success_data_budget < budget)
        budget = request->success_data_budget;
    return budget;
}

static bool ls_view_shrink(const struct ls_stats *s, struct ls_view *view)
{
    if (view->screen == LS_SCREEN_FULL) { view->screen = LS_SCREEN_SUMMARY; return true; }
    size_t keep = view->screen == LS_SCREEN_SUMMARY;
    if (view->ndays > keep && view->ndays >= view->nfails) {
        view->ndays--;
        view->day_first = s->ndays - view->ndays;
        return true;
    }
    if (view->nfails > keep) {
        view->nfails--;
        return true;
    }
    if (view->screen == LS_SCREEN_SUMMARY) { view->screen = LS_SCREEN_NONE; return true; }
    return false;
}

static void ls_fit_report(const struct zcl_command_request *request,
                          struct ls_stats *s, const struct ls_src *src,
                          const char *path, int64_t hours, int64_t now,
                          struct zcl_command_reply *reply)
{
    struct ls_view view = {0, s->ndays, s->nfails, LS_SCREEN_FULL};
    size_t budget = ls_report_budget(request);
    ls_sort_report(s);
    for (;;) {
        if (!ls_render(s, src, path, hours, now, &view, reply)) {
            json_set_object(&reply->data);
            ls_refuse(reply, ZCL_COMMAND_EXIT_INTERNAL, "OUT_OF_MEMORY", "render",
                      "cannot allocate the land stats report", "dev.land.stats");
            return;
        }
        if (json_write(&reply->data, NULL, 0) <= budget)
            return;
        if (!ls_view_shrink(s, &view))
            break;
    }
    json_set_object(&reply->data);
    ls_refuse(reply, ZCL_COMMAND_EXIT_FAILED, "BUDGET_TOO_SMALL", "report",
              "the fixed land stats summary exceeds the reply budget",
              "dev.land.stats");
}

static void ls_invalid(struct zcl_command_reply *reply, const char *msg,
                       const char *evidence)
{
    ls_refuse(reply, ZCL_COMMAND_EXIT_INVALID, "INVALID_INPUT", "normalize",
              msg, evidence);
}

/* An absent key keeps *out; a present one must be an integer in [lo, hi]. */
static bool ls_input_int(const struct json_value *in, const char *key,
                         int64_t lo, int64_t hi, int64_t *out)
{
    const struct json_value *v = in ? json_get(in, key) : NULL;
    if (!v || v->type == JSON_NULL)
        return true;
    if (v->type != JSON_INT || json_get_int(v) < lo || json_get_int(v) > hi)
        return false;
    *out = json_get_int(v);
    return true;
}

static bool ls_path(const struct json_value *in, const char *key, const char *suffix,
                    char *out, size_t cap)
{
    const struct json_value *v = in ? json_get(in, key) : NULL;
    char root[512];
    int n;
    if (v && v->type == JSON_STR && json_get_str(v) && json_get_str(v)[0]) {
        n = snprintf(out, cap, "%s", json_get_str(v));
    } else {
        if (!platform_state_root(root, sizeof(root)))
            return false;
        n = snprintf(out, cap, "%s/%s", root, suffix);
    }
    return n > 0 && (size_t)n < cap;
}

/* r2gate writes its custody beside the dev state root (.../z23/r2gate-v2,
 * a sibling of .../z23/dev); the override names any directory. */
static bool ls_r2gate_path(const struct json_value *in, char *out, size_t cap)
{
    const struct json_value *v = in ? json_get(in, "r2gate") : NULL;
    char root[512];
    char *slash;
    int n;
    if (v && v->type == JSON_STR && json_get_str(v) && json_get_str(v)[0]) {
        n = snprintf(out, cap, "%s", json_get_str(v));
    } else {
        if (!platform_state_root(root, sizeof(root)))
            return false;
        slash = strrchr(root, '/');
        if (!slash || slash == root)
            return false;
        *slash = '\0';
        n = snprintf(out, cap, "%s/r2gate-v2", root);
    }
    return n > 0 && (size_t)n < cap;
}

/* The three row-indexed tables, each one frame block: zeroed, and collected
 * with the reply. */
static bool ls_alloc_extra(struct ls_stats *s)
{
    s->waits = zcl_frame_calloc(s->fr, LS_ROWS_MAX, sizeof(*s->waits), "dev_land_stats_waits");
    s->note_rows = zcl_frame_calloc(s->fr, LS_ROWS_MAX, sizeof(*s->note_rows), "dev_land_stats_notes");
    s->pairs = zcl_frame_calloc(s->fr, LS_ROWS_MAX, sizeof(*s->pairs), "dev_land_stats_pairs");
    s->physical = zcl_frame_calloc(s->fr, LS_PHYSICAL_MAX, sizeof(*s->physical), "dev_land_stats_cpu");
    s->walls = zcl_frame_calloc(s->fr, LS_PHYSICAL_MAX, sizeof(*s->walls), "dev_land_stats_wall");
    return s->waits && s->note_rows && s->pairs && s->physical && s->walls;
}

void zcl_native_handle_dev_land_stats(const struct zcl_command_request *request,
                                      struct zcl_command_reply *reply)
{
    const struct json_value *in = request ? request->input : NULL;
    int64_t hours = LS_DEFAULT_HOURS, now;
    struct ls_stats *s;
    struct ls_src src = {0};
    char path[LS_PATH], attempts[LS_PATH], r2gate[LS_PATH];
    if (!reply)
        return;
    now = (int64_t)platform_time_wall_unix();
    if (!ls_input_int(in, "hours", 1, LS_MAX_HOURS, &hours)) {
        ls_invalid(reply, "hours is an integer in 1..720", "input.hours");
        return;
    }
    if (!ls_input_int(in, "now", 1, INT64_MAX, &now)) {
        ls_invalid(reply, "now is a positive epoch in seconds", "input.now");
        return;
    }
    if (!ls_path(in, "outcomes", "land/outcomes.jsonl", path, sizeof(path))) {
        ls_invalid(reply, "the outcomes ledger path cannot be resolved", "input.outcomes");
        return;
    }
    if (!ls_path(in, "attempts", "land/wt/.cache/zcl-dev-proof/attempts",
                 attempts, sizeof(attempts))) {
        ls_invalid(reply, "the attempts directory path cannot be resolved", "input.attempts");
        return;
    }
    if (!ls_r2gate_path(in, r2gate, sizeof(r2gate))) {
        ls_invalid(reply, "the r2gate custody directory path cannot be resolved", "input.r2gate");
        return;
    }
    s = zcl_reply_alloc(reply, sizeof(*s), "dev_land_stats");
    if (!s) {
        ls_invalid(reply, "cannot allocate the stats", "oom");
        return;
    }
    s->fr = &reply->scratch;
    if (!ls_alloc_extra(s)) {
        ls_invalid(reply, "cannot allocate the stats", "oom");
        return;
    }
    if (!platform_directory_canonical_real(attempts, s->failed_attempts_dir, sizeof(s->failed_attempts_dir)))
        s->failed_attempts_dir[0] = 0;
    s->window_start = now - hours * 3600;
    s->window_end = now;
    if (!ls_read(path, s, &src))
        ls_refuse(reply, ZCL_COMMAND_EXIT_FAILED, "LEDGER_UNREADABLE", "read",
                  "the land outcomes ledger cannot be read", path);
    else {
        ls_note_groups(s);
        if (s->npairs)
            qsort(s->pairs, s->npairs, sizeof(*s->pairs), ls_cmp_pair);
        ls_attempts(s, attempts);
        ls_failed_phases(s);
        ls_physical_total(s);
        ls_train_groups(s);
        /* Custody of offloaded runs is advisory: unreadable is reported in
         * the block, never a refusal of the whole reading. */
        ls_matrix(s, r2gate);
        if (s->oom)
            ls_invalid(reply, "out of memory collecting stats", "oom");
        else if (s->attempt_error)
            ls_refuse(reply, ZCL_COMMAND_EXIT_FAILED, "ATTEMPT_UNREADABLE", "read",
                      "an attempt's phases cannot be read", attempts);
        else {
            ls_fit_report(request, s, &src, path, hours, now, reply);
        }
    }
}
