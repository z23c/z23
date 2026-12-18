/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: the advisory speculative pair of `dev land speculate`: the pair the
 *          land queue will prove next, predicted while the in-flight row is
 *          still proving, with the driver's own rebase and train stacking in a
 *          scratch worktree. Reads a queue snapshot; writes nothing of the
 *          queue's.
 *
 * ── SPECULATIVE PAIR (ADVISORY) ───────────────────────────────────────────
 *
 * WHY. One host proves one candidate at a time while a second sits idle. What
 * a second host proves can never be the landed proof, but it can prove the
 * pair the queue will prove NEXT and steer scheduling with the verdict, if it
 * learns that pair while the in-flight row N is still proving.
 *
 * EXACTNESS. A landed row pushes its `local`, so when N lands origin main is
 * exactly local(N). The next row is then rebased onto exactly local(N), so
 * the pair (local(N+1) rebased on local(N), local(N)) is what the driver
 * builds. This predicts it with the driver's own code in a scratch worktree:
 * dl_rebase_pair (the head's rebase, everything dl_rebase does but the
 * landing worktree's submodule seed) and dl_train_stack_rows (the stacking
 * dl_train_prepare_first runs), over the queue minus N and the rows bound to
 * N's pair. What it guarantees is the BASE and the TREE (and which rows ride):
 * they are exactly what the driver builds. It does NOT guarantee commit ids.
 * The speculative commits are unsigned predictions, made with signing and
 * hooks off whatever the landing repository's config says (an advisory leaf
 * never signs with the owner's key), while the driver's commits are signed
 * when that repository signs; and a rebased commit carries the committer time
 * of the moment it is made. So the driver's `local` differs from this one even
 * when the tree is identical. A consumer keys on (base, tree), which is what
 * the proof binds the content to, never on `local`.
 *
 * NOT PREDICTED. The stacked lint-land (which halves a red stack), the proof
 * dependencies, a row that conflicts only because main moves for another
 * reason, and N itself failing: the pair is a prediction that holds only if
 * N lands unchanged, and it names the in-flight (local, base) it came from.
 *
 * WIDTH. Explicit input takes precedence, followed by the environment
 * and land/config.json. Missing or invalid width refuses prediction.
 *
 * WRITES. It reads a snapshot the caller took under the decision's shared
 * locks and holds no lock itself, so the driver's beats are never delayed. It
 * writes no queue, ledger, log or ref and never touches the landing worktree:
 * the rebases run in a detached scratch worktree under a private temp
 * directory, removed again; the commits it makes are unreferenced objects in
 * the landing repository. A scratch a crashed call left behind (name prefix
 * z23-land-spec-, older than the longest budget, owned by this user) is
 * removed at the start of the next call. The only durable output is
 * --bundle_out, which the caller asked for and which is created exclusively.
 * Every git spawn is held to one deadline (dl_deadline_set), and a deadline
 * that passes anywhere is reported as budget_exhausted, never as a conflict. */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "command/native_dev_land_internal.h"
#include "dev_land_spec_runner.h"
#include "command/native_dev_land_remote_shared.h"

#include "base/safe_alloc.h"
#include "base/hex.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "platform/private_directory.h"
#include "platform/temp_directory.h"
#include "platform/time_compat.h"
#include "sha3/sha3.h"
#include "util/spawn.h"
#include "zutf8/zutf8.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define DL_SPEC_CLEANUP_MS (30 * 1000)
#define DL_SPEC_SCRATCH_PREFIX "z23-land-spec-"
/* Longer than the longest budget (600 s) plus its cleanup, so a scratch this
 * old belongs to no live call. */
#define DL_SPEC_STALE_SECS (20 * 60)
#define DL_SPEC_SWEEP_MAX 8

struct dl_spec {
    const struct dl_dirs *landing;
    const struct dl_row *snapshot_rows;
    size_t snapshot_count;
    struct dl_spec_args args;
    struct dl_dirs d; /* the landing dirs with `wt` the scratch worktree */
    char dir[PLATFORM_TEMP_PATH_MAX];
    bool opened, flight_seen;
    struct dl_row flight, head;
    struct dl_train train;
    size_t width;
    const char *width_source;
    char reason[40], detail[512];
    char local[80], base[80], tree[80];
    bool pair;
    struct json_value bundle;
    const char *tip_status, *tip_reason;
    char merged_tree[80];
    char forecast_merge_base[41];
    const char *cumulative_status, *cumulative_reason;
    char cumulative_detail[512];
    struct json_value conflicts;
};

/* The first reason wins. A failure after the deadline passed is the budget's,
 * whatever git reported when it was killed. */
static void dl_spec_none(struct dl_spec *s, const char *reason,
                         const char *detail)
{
    if (s->reason[0])
        return;
    if (dl_budget_ms(1) == 0 && strcmp(reason, "queue_moved") != 0 &&
        strcmp(reason, "width_unknown") != 0) {
        reason = "budget_exhausted";
        detail = "the time budget ran out before the pair was built";
    }
    (void)snprintf(s->reason, sizeof(s->reason), "%s", reason);
    (void)snprintf(s->detail, sizeof(s->detail), "%s", detail);
}

static bool dl_spec_flight(struct dl_spec *s, const struct dl_row *rows,
                           size_t n)
{
    for (size_t i = 0; i < n && !s->flight_seen; i++) {
        if (strcmp(rows[i].state, "inflight") != 0)
            continue;
        s->flight = rows[i];
        s->flight_seen = true;
    }
    if (!s->flight_seen) {
        dl_spec_none(s, "nothing_in_flight",
                     "no row is in flight, so no landing is about to move "
                     "main");
        return false;
    }
    const struct dl_row *f = &s->flight;
    if (s->args.remote_pins && strcmp(f->phase, "prove") != 0) {
        dl_spec_none(s, "in_flight_not_proving", "remote plans require an active proof");
        return false;
    }
    if ((strcmp(f->phase, "prove") != 0 && strcmp(f->phase, "push") != 0) ||
        !dl_sha_ok(f->local) || !dl_sha_ok(f->base)) {
        dl_spec_none(s, "in_flight_pair_not_final",
                     "the in-flight row has not fixed the (local, base) pair "
                     "it will push: it is still rebasing or preparing");
        return false;
    }
    return true;
}

/* The queue as it stands once the in-flight row has landed: without it and
 * without the rows bound to its pair, which land with it. */
static struct dl_row *dl_spec_after_landing(const struct dl_spec *s,
                                            const struct dl_row *rows,
                                            size_t n, size_t *count)
{
    struct dl_row *after = zcl_calloc(n ? n : 1, sizeof(*after),
                                      "dev.land.spec.rows");
    *count = 0;
    for (size_t i = 0; after && i < n; i++) {
        if (strcmp(rows[i].state, "inflight") == 0 ||
            (rows[i].proof_intent[0] &&
             strcmp(rows[i].proof_intent, s->flight.proof_intent) == 0))
            continue;
        after[(*count)++] = rows[i];
    }
    return after;
}

/* Can the driver start this row once N has landed? The train's own test of a
 * row (dl_train_joinable) minus its first-attempt rule: a retry or a
 * train_solo row is proved alone, a plain rebase onto local(N), and is as
 * predictable as a fresh one. A held, fenced, successor or already bound row
 * is not started that way. */
static bool dl_spec_startable(const struct dl_row *r)
{
    return !r->publication_hold && !r->predecessor_seq && !r->fence_peer &&
           !r->proof_intent[0] && !r->publication_signature[0] &&
           !r->pushed[0] && !r->push_diagnostic_pending;
}

static bool dl_spec_head(struct dl_spec *s, const struct dl_row *after,
                         size_t count)
{
    bool inflight = false;
    char detail[256];
    if (!dl_step_pick_row(after, count, &s->head, &inflight)) {
        dl_spec_none(s, "nothing_queued",
                     "no other row is queued behind the in-flight row");
        return false;
    }
    if (dl_spec_startable(&s->head))
        return true;
    (void)snprintf(detail, sizeof(detail),
                   "seq=%lld is next but cannot start from local(N) alone: "
                   "attempt=%lld train_solo=%lld hold=%d predecessor=%lld "
                   "fence_peer=%lld bound=%d",
                   s->head.seq, s->head.attempt, s->head.train_solo,
                   s->head.publication_hold, s->head.predecessor_seq,
                   s->head.fence_peer, s->head.proof_intent[0] != '\0');
    dl_spec_none(s, "next_row_not_joinable", detail);
    return false;
}

static bool dl_spec_width(struct dl_spec *s)
{
    if (s->args.width) {
        s->width = dl_train_width_limit(s->args.width);
        s->width_source = "input";
        return true;
    }
    if (getenv("ZCL_LAND_TRAIN_WIDTH")) {
        s->width = dl_train_width_limit(dl_train_width_parse(getenv("ZCL_LAND_TRAIN_WIDTH")));
        s->width_source = "environment";
    } else {
        s->width = dl_spec_width_load(s->landing->land);
        s->width_source = "config";
    }
    if (s->width) return true;
    s->width_source = "none";
    dl_spec_none(s, "width_unknown",
                 "pass input.train_width (1 for a solo proof, 2.." DL_STR(DL_TRAIN_MAX) " for a "
                 "train), or use a valid driver environment or land/config.json");
    return false;
}

#if !defined(_WIN32)
/* One entry of the temp directory: a scratch of this leaf, owned by this
 * user, older than any live call, and not the current call's. */
static bool dl_spec_stale(const struct dl_spec *s, const char *parent,
                          const char *name, char *path, size_t cap)
{
    struct stat st;
    return strncmp(name, DL_SPEC_SCRATCH_PREFIX,
                   strlen(DL_SPEC_SCRATCH_PREFIX)) == 0 &&
           snprintf(path, cap, "%s/%s", parent, name) < (int)cap &&
           strcmp(path, s->dir) != 0 && lstat(path, &st) == 0 &&
           S_ISDIR(st.st_mode) && st.st_uid == geteuid() &&
           platform_time_wall_unix() - (int64_t)st.st_mtime >= DL_SPEC_STALE_SECS;
}

/* The stale scratch's worktree, then its directory; false when git will not
 * remove the worktree, which is then left. */
static bool dl_spec_discard(const struct dl_spec *s, const char *path)
{
    char wt[PLATFORM_TEMP_PATH_MAX + 292];
    struct stat st;
    if (snprintf(wt, sizeof(wt), "%s/wt", path) >= (int)sizeof(wt))
        return false;
    if (lstat(wt, &st) == 0) {
        /* Twice forced: a worktree add killed half-way holds an
         * "initializing" lock that a single force does not break. */
        const char *rm[] = { "worktree", "remove", "--force", "--force", wt,
                             NULL };
        if (dl_git(s->landing->wt, rm, NULL, 0, DL_GIT_TIMEOUT_MS) != 0)
            return false;
    }
    (void)platform_private_directory_remove_empty(path);
    return true;
}
#endif

/* Remove the scratch worktrees and directories a crashed call left: only
 * names this leaf makes, owned by this user, older than any live call, at
 * most DL_SPEC_SWEEP_MAX per call. A checkout git will not remove is left. */
static void dl_spec_sweep(const struct dl_spec *s)
{
#if !defined(_WIN32)
    char parent[PLATFORM_TEMP_PATH_MAX], path[PLATFORM_TEMP_PATH_MAX + 288];
    const char *slash = strrchr(s->dir, '/');
    size_t plen = slash ? (size_t)(slash - s->dir) : 0, swept = 0;
    DIR *dir;
    struct dirent *e;
    if (!plen || plen >= sizeof(parent))
        return;
    memcpy(parent, s->dir, plen);
    parent[plen] = '\0';
    dir = opendir(parent);
    dl_deadline_set(platform_time_monotonic_ms() + DL_SPEC_CLEANUP_MS);
    while (dir && swept < DL_SPEC_SWEEP_MAX && (e = readdir(dir)) != NULL)
        if (dl_spec_stale(s, parent, e->d_name, path, sizeof(path)) &&
            dl_spec_discard(s, path))
            swept++;
    if (dir)
        (void)closedir(dir);
    dl_deadline_set(0);
#else
    (void)s;
#endif
}

/* The private scratch directory, made first so a crashed call's leftovers are
 * cleared at the start of every call. */
static void dl_spec_scratch(struct dl_spec *s)
{
    if (!platform_temp_directory_create(DL_SPEC_SCRATCH_PREFIX, s->dir,
                                        sizeof(s->dir)))
        s->dir[0] = '\0';
    else
        dl_spec_sweep(s);
}

/* A detached, empty scratch worktree in the repository the landing worktree
 * belongs to: its own checkout, index and rebase state, no ref. */
static bool dl_spec_open(struct dl_spec *s, const char *base)
{
    s->d = *s->landing;
    if (!s->dir[0] ||
        snprintf(s->d.wt, sizeof(s->d.wt), "%s/wt", s->dir) >=
            (int)sizeof(s->d.wt)) {
        dl_spec_none(s, "scratch_unavailable",
                     "cannot make a private scratch directory");
        return false;
    }
    const char *add[] = { "-c", "core.hooksPath=/dev/null", "worktree", "add",
                          "--quiet", "--detach", "--no-checkout", s->d.wt,
                          base, NULL };
    s->opened = dl_git(s->landing->wt, add, NULL, 0, DL_GIT_TIMEOUT_MS) == 0;
    if (!s->opened)
        dl_spec_none(s, "scratch_unavailable",
                     "cannot add a scratch worktree beside the landing "
                     "worktree");
    return s->opened;
}

static void dl_spec_close(struct dl_spec *s)
{
    const char *rm[] = { "worktree", "remove", "--force", s->d.wt, NULL };
    if (!s->dir[0])
        return;
    dl_deadline_set(platform_time_monotonic_ms() + DL_SPEC_CLEANUP_MS);
    if (s->opened)
        (void)dl_git(s->landing->wt, rm, NULL, 0, DL_GIT_TIMEOUT_MS);
    (void)platform_private_directory_remove_empty(s->dir);
    dl_deadline_set(0);
}

/* The head's rebase onto local(N): what dl_train_rebase does for its turn.
 * A conflict is reported only when git showed unmerged paths and the budget
 * is still alive: a rebase killed at the deadline also fails the probe that
 * lists them, and a git failure with no unmerged path is no conflict. */
static bool dl_spec_rebase(struct dl_spec *s)
{
    char why[512] = "";
    dl_train_reset_pair(&s->head);
    s->head.log_path[0] = '\0';
    int rc = dl_rebase_pair(&s->d, &s->head, s->flight.local, why,
                            sizeof(why));
    if (rc == 1)
        return true;
    bool unmerged = rc == 0 && why[0] &&
                    strncmp(why, DL_CONFLICT_NO_PATHS,
                            strlen(DL_CONFLICT_NO_PATHS)) != 0;
    dl_spec_none(s, unmerged ? "rebase_conflict" : "rebase_failed",
                 why[0] ? why : "the rebase did not complete");
    return false;
}

/* A queue row, by seq, in the state it was read in with its tip unchanged. A
 * row that has left the file (terminal rows are dropped from it) is not. */
static bool dl_spec_row_same(const struct dl_row *rows, size_t n,
                             const struct dl_row *want, const char *state)
{
    for (size_t i = 0; i < n; i++)
        if (rows[i].seq == want->seq)
            return strcmp(rows[i].state, state) == 0 &&
                   strcmp(rows[i].tip, want->tip) == 0;
    return false;
}

static bool dl_spec_row_inputs_same(const struct dl_row *a, const struct dl_row *b)
{
    return a->seq == b->seq && a->priority_seq == b->priority_seq &&
        a->attempt == b->attempt && a->train_solo == b->train_solo &&
        a->publication_hold == b->publication_hold &&
        a->predecessor_seq == b->predecessor_seq && a->fence_peer == b->fence_peer &&
        strcmp(a->tip, b->tip) == 0 && strcmp(a->state, b->state) == 0 &&
        strcmp(a->phase, b->phase) == 0 && strcmp(a->train_group, b->train_group) == 0 &&
        strcmp(a->proof_intent, b->proof_intent) == 0;
}

static bool dl_spec_queue_inputs_same(const struct dl_spec *s,
                                      const struct dl_row *rows, size_t n)
{
    if (n != s->snapshot_count) return false;
    for (size_t i = 0; i < n; i++)
        if (!dl_spec_row_inputs_same(&s->snapshot_rows[i], &rows[i])) return false;
    return dl_spec_width_load(s->landing->land) == s->width;
}

static bool dl_spec_flight_same(const struct dl_spec *s, const struct dl_row *r)
{
    return strcmp(r->state, "inflight") == 0 && r->attempt == s->flight.attempt &&
        strcmp(r->local, s->flight.local) == 0 && strcmp(r->base, s->flight.base) == 0;
}

/* The queue still holds the in-flight row, in flight on the same attempt with
 * the same (local, base), and every row of the pair as read. A row that is
 * gone, or changed, is a queue that moved. */
static bool dl_spec_current(const struct dl_spec *s)
{
    struct dl_row *rows = NULL;
    size_t n = 0;
    char qpath[4096 + 32];
    bool ok = snprintf(qpath, sizeof(qpath), "%s/queue.jsonl",
                       s->landing->land) < (int)sizeof(qpath) &&
              dl_load_rows(qpath, &rows, &n, NULL, 0);
    bool flight = false;
    for (size_t i = 0; ok && i < n; i++) {
        if (rows[i].seq != s->flight.seq)
            continue;
        flight = dl_spec_flight_same(s, &rows[i]);
        break;
    }
    ok = ok && flight && dl_spec_row_same(rows, n, &s->head, "queued");
    if (ok && s->args.remote_pins)
        ok = dl_spec_queue_inputs_same(s, rows, n);
    for (size_t j = 0; ok && j < s->train.n; j++)
        ok = dl_spec_row_same(rows, n, &s->train.m[j], "queued");
    free(rows);
    return ok;
}

/* The pair: the stacked tip when the train formed, else the head's rebase;
 * its tree read back from the scratch worktree left at exactly that commit. */
static bool dl_spec_pair(struct dl_spec *s)
{
    char spec[96];
    const char *rp[] = { "rev-parse", "--verify", "--quiet", spec, NULL };
    (void)snprintf(s->local, sizeof(s->local), "%s",
                   s->train.n ? s->train.tip : s->head.local);
    (void)snprintf(s->base, sizeof(s->base), "%s", s->head.base);
    (void)snprintf(spec, sizeof(spec), "%s^{tree}", s->local);
    if (dl_train_checkout(&s->d, s->local) &&
        dl_git(s->d.wt, rp, s->tree, sizeof(s->tree), DL_GIT_TIMEOUT_MS) == 0) {
        s->tree[strcspn(s->tree, "\r\n")] = '\0';
        if (dl_sha_ok(s->tree))
            return true;
    }
    dl_spec_none(s, "rebase_failed",
                 "cannot read the tree of the predicted pair");
    return false;
}

/* Evidence capture preserves NUL-delimited paths and detects incomplete output. */
static bool dl_spec_git_observe(const struct dl_spec *s, const char *const *args,
                                char *out, size_t cap, struct zcl_spawn_evidence *e)
{
    const char *argv[20] = { "git", "--no-replace-objects", "-C", s->d.wt,
        "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null" };
    size_t n = 8;
    for (size_t i = 0; args[i]; i++) {
        if (n + 1 >= sizeof(argv) / sizeof(argv[0])) return false;
        argv[n++] = args[i];
    }
    argv[n] = NULL;
    int limit = dl_budget_ms(DL_GIT_TIMEOUT_MS);
    if (limit <= 0) return false;
    int rc = zcl_spawn_capture_evidence(argv, out, cap, limit, e);
    return rc >= 0 && e->exit_observed && !e->timed_out &&
        e->stdout_complete && e->stderr_complete && !e->stdout_truncated;
}

static bool dl_spec_tip_commit(struct dl_spec *s)
{
    char out[64];
    struct zcl_spawn_evidence e = {0};
    const char *args[] = { "cat-file", "-t", s->args.tip, NULL };
    return dl_spec_git_observe(s, args, out, sizeof(out), &e) &&
        e.exit_code == 0 && e.stdout_observed == 7 && !memcmp(out, "commit\n", 7);
}

/* The complete path list must fit and contain valid UTF-8. */
static bool dl_spec_conflict_paths(struct dl_spec *s, char *out, size_t n)
{
    size_t pos = 41, count = 0;
    while (pos < n) {
        size_t end = pos;
        while (end < n && out[end]) {
            unsigned char c = (unsigned char)out[end];
            if (c < 32 || c == 127) return false;
            end++;
        }
        if (end == n || end == pos || end - pos > 4096 || ++count > 64 ||
            !zutf8_validate_n(out + pos, end - pos)) return false;
        struct json_value item;
        json_init(&item);
        json_set_str(&item, out + pos);
        bool ok = item.type == JSON_STR && json_get_str(&item) &&
                  json_push_back(&s->conflicts, &item);
        json_free(&item);
        if (!ok) return false;
        pos = end + 1;
    }
    return count > 0;
}

/* An incomplete tree or path list is unknown, never a partial verdict. */
static bool dl_spec_merge_output(struct dl_spec *s, char *out, size_t n, int rc)
{
    if (n < 41 || out[40] != '\0') return false;
    char tree[41];
    memcpy(tree, out, 40); tree[40] = '\0';
    if (!dl_sha_ok(tree)) return false;
    if (rc == 0) {
        if (n != 41) return false;
        (void)snprintf(s->merged_tree, sizeof(s->merged_tree), "%s", tree);
        return true;
    }
    return rc == 1 && dl_spec_conflict_paths(s, out, n);
}

/* Bind the returned pair to the exact endpoint used by merge-tree. */
static bool dl_spec_tip_pair_bound(struct dl_spec *s)
{
    char spec[96], out[128];
    struct zcl_spawn_evidence e = {0};
    if (snprintf(spec, sizeof(spec), "%s^{tree}", s->local) >= (int)sizeof(spec))
        return false;
    const char *tree_args[] = { "rev-parse", "--verify", spec, NULL };
    if (!dl_spec_git_observe(s, tree_args, out, sizeof(out), &e) ||
        e.exit_code != 0 || e.stdout_observed != 41 || out[40] != 10 ||
        memcmp(out, s->tree, 40)) return false;
    const char *ancestor_args[] = { "merge-base", "--is-ancestor", s->base,
                                    s->local, NULL };
    memset(&e, 0, sizeof(e));
    return dl_spec_git_observe(s, ancestor_args, out, sizeof(out), &e) &&
           e.exit_code == 0 && e.stdout_observed == 0;
}

static void dl_spec_tip_probe(struct dl_spec *s)
{
    s->tip_status = "unknown";
    s->tip_reason = "projected_pair_unbound";
    if (!dl_spec_tip_pair_bound(s)) return;
    s->tip_reason = "tip_not_commit_or_unavailable";
    if (!dl_spec_tip_commit(s)) return;
    char *out = zcl_malloc(16384, "dev.land.spec.tip.merge");
    if (!out) { s->tip_reason = "out_of_memory"; return; }
    const char *args[] = { "merge-tree", "--write-tree", "--name-only", "--no-messages",
                           "-z", s->local, s->args.tip, NULL };
    struct zcl_spawn_evidence e = {0};
    bool captured = dl_spec_git_observe(s, args, out, 16384, &e);
    if (captured && dl_spec_merge_output(s, out, (size_t)e.stdout_observed, e.exit_code)) {
        s->tip_status = e.exit_code == 0 ? "clean" : "conflict";
        s->tip_reason = e.exit_code == 0 ? "merge_clean" : "merge_conflicts";
    } else {
        json_free(&s->conflicts);
        json_init(&s->conflicts);
        json_set_array(&s->conflicts);
        s->tip_reason = dl_budget_ms(1) == 0 ? "budget_exhausted" : "merge_unavailable_or_incomplete";
    }
    free(out);
}

/* This is an ordered page of pairwise observations, not a cumulative train
 * projection. Every uncertain Git result stays unknown. */
#define DL_FORECAST_PAGE 8u
#define DL_FORECAST_PATHS 65536u
#define DL_FORECAST_PATH_LIMIT 512u
#define DL_FORECAST_COMPARISONS 65536u

static bool dl_forecast_path_list(const char *out, size_t n)
{
    size_t count = 0;
    for (size_t i = 0; i < n;) {
        const char *end = memchr(out + i, '\0', n - i);
        if (!end || end == out + i || ++count > DL_FORECAST_PATH_LIMIT)
            return false;
        i = (size_t)(end - out) + 1;
    }
    return true;
}

static const struct dl_row *dl_forecast_row(const struct dl_row *rows, size_t n,
                                             long long seq)
{
    for (size_t i = 0; i < n; i++)
        if (rows[i].seq == seq) return &rows[i];
    return NULL;
}

static bool dl_forecast_snapshot(const struct dl_row *rows, size_t n,
                                 const struct dl_spec *s, char hex[65])
{
    struct sha3_256_ctx hash;
    unsigned char digest[32];
    char line[512];
    sha3_256_init(&hash);
    int len = snprintf(line, sizeof(line), "forecast-v1 %s %lld\n",
                       s->args.forecast_base, s->args.forecast_seq);
    if (len < 0 || (size_t)len >= sizeof(line)) return false;
    sha3_256_write(&hash, (const unsigned char *)line, (size_t)len);
    for (size_t i = 0; i < n; i++) {
        len = snprintf(line, sizeof(line), "%lld %lld %s %s %d %lld %lld %s %d %d %d\n",
                       rows[i].seq, rows[i].priority_seq, rows[i].state,
                       rows[i].tip, rows[i].publication_hold, rows[i].predecessor_seq,
                       rows[i].fence_peer, rows[i].proof_intent,
                       rows[i].publication_signature[0] != '\0',
                       rows[i].pushed[0] != '\0', rows[i].push_diagnostic_pending);
        if (len < 0 || (size_t)len >= sizeof(line)) return false;
        sha3_256_write(&hash, (const unsigned char *)line, (size_t)len);
    }
    sha3_256_finalize(&hash, digest);
    zcl_hex_encode(digest, sizeof(digest), hex);
    return true;
}

static bool dl_forecast_merge_base(struct dl_spec *s, const char *tip, char base[41])
{
    char out[128];
    struct zcl_spawn_evidence e = {0};
    const char *args[] = { "merge-base", "--all", s->args.forecast_base, tip, NULL };
    if (!dl_spec_git_observe(s, args, out, sizeof(out), &e) ||
        e.exit_code != 0 || e.stdout_observed != 41 || out[40] != '\n')
        return false;
    memcpy(base, out, 40); base[40] = '\0';
    return dl_sha_ok(base);
}

static bool dl_forecast_paths(struct dl_spec *s, const char *tip, char *out,
                              size_t *len, char base[41])
{
    struct zcl_spawn_evidence e = {0};
    const char *args[] = { "diff", "--no-ext-diff", "--no-renames", "--name-only",
                           "-z", base, tip, "--", NULL };
    if (!dl_forecast_merge_base(s, tip, base) ||
        !dl_spec_git_observe(s, args, out, DL_FORECAST_PATHS, &e) ||
        e.exit_code != 0) return false;
    *len = (size_t)e.stdout_observed;
    return dl_forecast_path_list(out, *len);
}

static bool dl_forecast_path_overlap(const char *a, const char *b)
{
    size_t al = strlen(a), bl = strlen(b);
    return !strcmp(a, b) || (al < bl && !memcmp(a, b, al) && b[al] == '/') ||
           (bl < al && !memcmp(a, b, bl) && a[bl] == '/');
}

/* -1 means unknown: never turn a budget or work-cap stop into disjoint. */
static int dl_forecast_overlap(const char *a, size_t an, const char *b, size_t bn)
{
    size_t comparisons = 0;
    for (size_t i = 0; i < an; i += strlen(a + i) + 1) {
        for (size_t j = 0; j < bn; j += strlen(b + j) + 1) {
            if (++comparisons > DL_FORECAST_COMPARISONS ||
                (comparisons % 64 == 0 && dl_budget_ms(1) == 0)) return -1;
            if (dl_forecast_path_overlap(a + i, b + j)) return 1;
        }
    }
    return dl_budget_ms(1) == 0 ? -1 : 0;
}

#if defined(ZCL_TESTING)
int zcl_dev_land_forecast_overlap_test(const char *a, size_t an, const char *b,
                                       size_t bn, bool expired)
{
    dl_deadline_set(expired ? platform_time_monotonic_ms() - 1 : 0);
    int result = dl_forecast_overlap(a, an, b, bn);
    dl_deadline_set(0);
    return result;
}
#endif

static const struct dl_row *dl_forecast_next(const struct dl_row *rows, size_t n,
    const struct dl_row *target, const struct dl_row *after)
{
    const struct dl_row *best = NULL;
    for (size_t i = 0; i < n; i++) {
        const struct dl_row *r = &rows[i];
        if ((strcmp(r->state, "queued") && strcmp(r->state, "inflight")) ||
            !dl_queued_precedes(r, target) ||
            (after && !dl_queued_precedes(after, r))) continue;
        if (!best || dl_queued_precedes(r, best)) best = r;
    }
    return best;
}

static const char *dl_forecast_merge(struct dl_spec *s, const char *target,
                                      const char *prior)
{
    char *out = zcl_malloc(16384, "land forecast merge");
    if (!out) return "unknown";
    const char *args[] = { "merge-tree", "--write-tree", "--name-only",
                           "--no-messages", "-z", prior, target, NULL };
    struct zcl_spawn_evidence e = {0};
    json_free(&s->conflicts);
    json_init(&s->conflicts);
    json_set_array(&s->conflicts);
    bool ok = dl_spec_git_observe(s, args, out, 16384, &e) &&
              dl_spec_merge_output(s, out, (size_t)e.stdout_observed, e.exit_code);
    free(out);
    return !ok ? "unknown" : e.exit_code == 0 ? "clean_overlap" : "conflict";
}

static bool dl_forecast_bound(const struct dl_row *row);

/* The queue snapshot is the input to the advisory. Do not report a result
 * after the rows have moved while its scratch rebases were running. */
static bool dl_forecast_still_current(struct dl_spec *s, const char *snapshot)
{
    struct dl_row *rows = NULL;
    size_t n = 0;
    char path[4096 + 32], current[65];
    bool ok = snprintf(path, sizeof path, "%s/queue.jsonl", s->landing->land) <
                  (int)sizeof path &&
              dl_load_rows(path, &rows, &n, NULL, 0) &&
              dl_forecast_snapshot(rows, n, s, current) &&
              !strcmp(snapshot, current);
    free(rows);
    return ok;
}

static bool dl_forecast_has_commit(struct dl_spec *s, const char *tip)
{
    char out[64];
    struct zcl_spawn_evidence e = {0};
    const char *args[] = { "cat-file", "-t", tip, NULL };
    return dl_sha_ok(tip) && dl_spec_git_observe(s, args, out, sizeof out, &e) &&
        e.exit_code == 0 && e.stdout_observed == 7 && !memcmp(out, "commit\n", 7);
}

/* One exact driver rebase on an owned detached scratch; never fetch a
 * missing candidate or change a queue row. */
static int dl_forecast_rebase(struct dl_spec *s, const struct dl_row *input,
                              const char *onto, char next[80], char why[512])
{
    if (!dl_forecast_has_commit(s, input->tip))
        return -1;
    struct dl_row *row = zcl_malloc(sizeof(*row), "land forecast rebase row");
    if (!row) return -1;
    *row = *input;
    int rc = dl_rebase_pair(&s->d, row, onto, why, 512);
    if (rc == 1)
        (void)snprintf(next, 80, "%s", row->local);
    free(row);
    return rc;
}

static bool dl_forecast_prefix_bounded(const struct dl_row *rows, size_t n,
                                       const struct dl_row *target)
{
    const struct dl_row *after = NULL;
    for (size_t i = 0; i <= DL_FORECAST_PAGE; i++) {
        after = dl_forecast_next(rows, n, target, after);
        if (!after) return true;
    }
    return false;
}

static void dl_forecast_record(struct dl_spec *s, int rc, const char *why)
{
    if (rc == 1) {
        s->cumulative_status = "clean";
        s->cumulative_reason = "ordered_rebase_clean";
    } else if (rc == 0 && why[0] && strncmp(why, DL_CONFLICT_NO_PATHS,
                                            strlen(DL_CONFLICT_NO_PATHS))) {
        s->cumulative_status = "conflict";
        s->cumulative_reason = "ordered_rebase_conflict";
        (void)snprintf(s->cumulative_detail, sizeof s->cumulative_detail, "%s", why);
    } else {
        s->cumulative_reason = "target_unavailable_or_rebase_failed";
    }
}

static void dl_forecast_cumulative(struct dl_spec *s, const struct dl_row *rows,
                                   size_t n, const struct dl_row *target,
                                   const char *snapshot)
{
    s->cumulative_status = "unknown";
    s->cumulative_reason = "scratch_unavailable";
    if (!dl_forecast_prefix_bounded(rows, n, target)) {
        s->cumulative_reason = "predecessor_limit";
        return;
    }
    if (!dl_spec_open(s, s->args.forecast_base)) {
        if (dl_budget_ms(1) == 0) s->cumulative_reason = "budget_exhausted";
        return;
    }
    char onto[80], next[80], why[512] = "";
    (void)snprintf(onto, sizeof onto, "%s", s->args.forecast_base);
    const struct dl_row *after = NULL, *row = NULL;
    while ((row = dl_forecast_next(rows, n, target, after)) != NULL) {
        if (dl_forecast_bound(row)) { s->cumulative_reason = "bound_or_split"; return; }
        if (dl_forecast_rebase(s, row, onto, next, why) != 1) {
            s->cumulative_reason = dl_budget_ms(1) == 0 ? "budget_exhausted" :
                                   "predecessor_unavailable_or_conflict";
            return;
        }
        (void)snprintf(onto, sizeof onto, "%s", next);
        after = row;
    }
    int rc = dl_forecast_rebase(s, target, onto, next, why);
    if (dl_budget_ms(1) == 0) { s->cumulative_reason = "budget_exhausted"; return; }
    if (!dl_forecast_still_current(s, snapshot)) {
        s->cumulative_reason = dl_budget_ms(1) == 0 ? "budget_exhausted" : "queue_moved";
        return;
    }
    if (dl_budget_ms(1) == 0) { s->cumulative_reason = "budget_exhausted"; return; }
    dl_forecast_record(s, rc, why);
}

static bool dl_forecast_bound(const struct dl_row *row)
{
    return strcmp(row->state, "queued") || row->proof_intent[0] ||
           row->predecessor_seq || row->fence_peer || row->publication_hold ||
           row->publication_signature[0] || row->pushed[0] ||
           row->push_diagnostic_pending;
}

#if defined(ZCL_TESTING)
static void dl_forecast_set_test_flag(struct dl_row *row, unsigned flag)
{
    if (flag == 1) row->publication_signature[0] = 'a';
    if (flag == 2) row->pushed[0] = 'a';
    if (flag == 3) row->push_diagnostic_pending = true;
}

bool zcl_dev_land_forecast_bound_test(unsigned flag)
{
    struct dl_row *row = zcl_calloc(1, sizeof(*row), "land forecast bound test");
    if (!row) return false;
    (void)snprintf(row->state, sizeof(row->state), "queued");
    dl_forecast_set_test_flag(row, flag);
    bool result = dl_forecast_bound(row);
    free(row);
    return result;
}

bool zcl_dev_land_forecast_snapshot_flag_test(unsigned flag)
{
    struct dl_row *row = zcl_calloc(1, sizeof(*row), "land forecast snapshot test row");
    struct dl_spec *s = zcl_calloc(1, sizeof(*s), "land forecast snapshot test spec");
    char before[65], after[65];
    if (!row || !s) { free(row); free(s); return false; }
    s->args.forecast_base = "0000000000000000000000000000000000000000";
    s->args.forecast_seq = 1;
    bool ok = dl_forecast_snapshot(row, 1, s, before);
    dl_forecast_set_test_flag(row, flag);
    ok = ok && dl_forecast_snapshot(row, 1, s, after) && strcmp(before, after);
    free(s); free(row);
    return ok;
}
#endif

static bool dl_forecast_valid(struct dl_spec *s, const struct dl_row *rows, size_t n,
                              const struct dl_row *target, const struct dl_row *after,
                              char *a, char *b, size_t *an, char snapshot[65])
{
    return dl_forecast_snapshot(rows, n, s, snapshot) &&
        (!s->args.forecast_snapshot || !strcmp(snapshot, s->args.forecast_snapshot)) &&
        target && !dl_forecast_bound(target) &&
        a && b &&
        (!s->args.forecast_cursor || (after && dl_queued_precedes(after, target))) &&
        dl_forecast_paths(s, target->tip, a, an, s->forecast_merge_base);
}

static const char *dl_forecast_row_status(struct dl_spec *s,
    const struct dl_row *target, const struct dl_row *row,
    const char *a, size_t an, char *b, const char **reason)
{
    size_t bn = 0;
    char base[41];
    const char *status = "unknown";
    bool split = dl_forecast_bound(row);
    *reason = split ? "bound_or_split" : "unavailable_or_incomplete";
    if (!split && dl_forecast_paths(s, row->tip, b, &bn, base)) {
        if (strcmp(base, s->forecast_merge_base)) {
            *reason = "different_merge_bases";
            return status;
        }
        int overlap = dl_forecast_overlap(a, an, b, bn);
        if (overlap >= 0)
            status = overlap ? dl_forecast_merge(s, target->tip, row->tip) : "disjoint";
    }
    return status;
}

static bool dl_forecast_append(struct dl_spec *s, struct json_value *items,
                               const struct dl_row *target, const struct dl_row *row,
                               const char *a, size_t an, char *b, size_t *unknown)
{
    const char *reason = NULL;
    const char *status = dl_forecast_row_status(s, target, row, a, an, b, &reason);
    if (!strcmp(status, "unknown")) (*unknown)++;
    struct json_value item;
    json_init(&item); json_set_object(&item);
    bool ok = json_push_kv_int(&item, "seq", row->seq) &&
        json_push_kv_str(&item, "tip", row->tip) &&
        json_push_kv_str(&item, "status", status) &&
        (strcmp(status, "unknown") || json_push_kv_str(&item, "reason", reason)) &&
        (strcmp(status, "conflict") || json_push_kv(&item, "conflicts", &s->conflicts)) &&
        json_push_back(items, &item);
    json_free(&item);
    return ok;
}

static bool dl_forecast_cumulative_header(struct dl_spec *s, struct json_value *page)
{
    return json_push_kv_str(page, "cumulative_scope", "ordered_queue_prefix_at_snapshot") &&
        json_push_kv_str(page, "cumulative_status", s->cumulative_status ? s->cumulative_status : "unknown") &&
        json_push_kv_str(page, "cumulative_reason", s->cumulative_reason ? s->cumulative_reason : "invalid_snapshot") &&
        (!s->cumulative_detail[0] || json_push_kv_str(page, "cumulative_detail", s->cumulative_detail));
}

static bool dl_forecast_header(struct dl_spec *s, struct json_value *page,
    const char *snapshot, const char *base_compatibility, bool valid, bool more,
    size_t unknown)
{
    return json_push_kv_str(page, "scope", "pairwise_snapshot_not_cumulative") &&
        json_push_kv_str(page, "base", s->args.forecast_base) &&
        json_push_kv_str(page, "base_compatibility", base_compatibility) &&
        json_push_kv_str(page, "snapshot", snapshot) &&
        json_push_kv_int(page, "target_seq", s->args.forecast_seq) &&
        json_push_kv_int(page, "after_seq", s->args.forecast_cursor) &&
        json_push_kv_str(page, "status_scope", "page_and_remaining_suffix") &&
        json_push_kv_str(page, "status", !valid ? "unknown" :
                         (more || unknown) ? "partial" : "complete") &&
        dl_forecast_cumulative_header(s, page) &&
        json_push_kv_str(page, "predecessor_base_compatibility", "unknown");
}

static bool dl_forecast_encode(struct dl_spec *s, struct json_value *out,
    struct json_value *items, const struct dl_row *target, const struct dl_row *after,
    const char *snapshot, const char *base_compatibility, bool valid, bool more,
    size_t unknown)
{
    struct json_value page;
    json_init(&page); json_set_object(&page);
    bool encoded = dl_forecast_header(s, &page, snapshot, base_compatibility,
                                      valid, more, unknown) &&
        (!target || json_push_kv_str(&page, "target_tip", target->tip)) &&
        (!more || !after || json_push_kv_int(&page, "cursor", after->seq)) &&
        json_push_kv(&page, "rows", items) &&
        json_push_kv(out, "pending_forecast", &page);
    json_free(&page);
    return encoded;
}

static void dl_forecast_run(struct dl_spec *s, const struct dl_row *rows, size_t n,
                            struct json_value *out)
{
    struct json_value items;
    json_init(&items); json_set_array(&items);
    const struct dl_row *target = dl_forecast_row(rows, n, s->args.forecast_seq);
    const struct dl_row *after = s->args.forecast_cursor ?
        dl_forecast_row(rows, n, s->args.forecast_cursor) : NULL;
    char *a = zcl_malloc(DL_FORECAST_PATHS, "land forecast target paths");
    char *b = zcl_malloc(DL_FORECAST_PATHS, "land forecast row paths");
    size_t an = 0, count = 0, unknown = 0;
    char snapshot[65] = "";
    const char *base_compatibility = target ?
        dl_forecast_merge(s, target->tip, s->args.forecast_base) : "unknown";
    /* A conflicting direct merge still has a valid queue snapshot. The
     * landing driver rebases commits in order and can give a different result. */
    bool snapshot_valid = strcmp(base_compatibility, "unknown") != 0 &&
        dl_forecast_valid(s, rows, n, target, after, a, b, &an, snapshot);
    bool valid = snapshot_valid && !strcmp(base_compatibility, "clean_overlap");
    if (!strcmp(base_compatibility, "clean_overlap")) base_compatibility = "clean";
    const struct dl_row *r = NULL;
    while (valid && count < DL_FORECAST_PAGE &&
           (r = dl_forecast_next(rows, n, target, after)) != NULL) {
        if (!dl_forecast_append(s, &items, target, r, a, an, b, &unknown)) {
            valid = false;
            break;
        }
        after = r; count++;
    }
    bool more = valid && dl_forecast_next(rows, n, target, after) != NULL;
    if (snapshot_valid) dl_forecast_cumulative(s, rows, n, target, snapshot);
    bool encoded = dl_forecast_encode(s, out, &items, target, after, snapshot,
                                      base_compatibility, valid, more, unknown);
    if (!encoded) {
        json_free(out);
        json_init(out); json_set_object(out);
        (void)json_push_kv_str(out, "status", "unknown");
    }
    json_free(&items); free(a); free(b);
}

static void dl_spec_bundle(struct dl_spec *s)
{
    static const char *const keys[] = { "bundle", "bundle_sha256", "offer" };
    char lane[64];
    struct zcl_command_reply *sub = zcl_calloc(1, sizeof(*sub),
                                               "dev.land.spec.bundle");
    json_init(&s->bundle);
    json_set_object(&s->bundle);
    if (!sub) {
        (void)json_push_kv_str(&s->bundle, "error", "out of memory");
        return;
    }
    (void)snprintf(lane, sizeof(lane), "spec-%lld", s->head.seq);
    zcl_command_reply_init(sub, "zcl.land.v1");
    if (zcl_dlr_bundle_pair(s->d.wt, s->local, s->base, s->args.bundle_out,
                            lane, sub)) {
        for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
            const char *v = json_get_str(json_get(&sub->data, keys[i]));
            if (v)
                (void)json_push_kv_str(&s->bundle, keys[i], v);
        }
    } else {
        (void)json_push_kv_str(&s->bundle, "error", sub->error.code);
        (void)json_push_kv_str(&s->bundle, "message", sub->error.message);
    }
    zcl_command_reply_free(sub);
    free(sub);
}

static bool dl_spec_remote_pair(const struct dl_spec *s)
{
#if defined(_WIN32)
    (void)s;
    return false;
#else
    char live[4096];
    const char *destination = json_get_str(json_get(s->args.remote_pins, "destination"));
    if (!realpath(s->landing->wt, live) || strcmp(live, destination) == 0) return false;
    const char *ancestor[] = { "merge-base", "--is-ancestor", s->base, s->local, NULL };
    return strcmp(s->base, s->flight.local) == 0 && strcmp(s->base, s->local) != 0 &&
        s->train.n < s->width &&
        dl_git(s->d.wt, ancestor, NULL, 0, DL_GIT_TIMEOUT_MS) == 0;
#endif
}

static void dl_spec_build(struct dl_spec *s, const struct dl_row *after,
                          size_t count)
{
    if (s->width >= 2 && dl_train_fresh(&s->head))
        (void)dl_train_stack_rows(&s->d, &s->head, &s->train, after, count,
                                  s->width, dl_rebase_pair);
    /* A stack cut short by the deadline would be a shorter train than the
     * driver forms: not a pair. */
    if (dl_budget_ms(1) == 0) {
        dl_spec_none(s, "budget_exhausted", "");
        return;
    }
    s->pair = dl_spec_pair(s);
    if (s->pair && s->args.tip)
        dl_spec_tip_probe(s);
    if (s->pair && !dl_spec_current(s)) {
        s->pair = false;
        dl_spec_none(s, "queue_moved",
                     "the in-flight row or a row of the pair changed or left "
                     "the queue while the pair was built");
    }
    if (s->pair && s->args.remote_pins && !dl_spec_remote_pair(s)) {
        s->pair = false;
        dl_spec_none(s, "remote_pair_unavailable", "candidate ancestry or isolated verifier destination unavailable");
    }
    if (s->pair && s->args.bundle_out)
        dl_spec_bundle(s);
}

static void dl_spec_run(struct dl_spec *s, const struct dl_row *rows, size_t n)
{
    size_t count = 0;
    struct dl_row *after = NULL;
    if (!dl_spec_flight(s, rows, n))
        return;
    after = dl_spec_after_landing(s, rows, n, &count);
    if (!after) {
        dl_spec_none(s, "rebase_failed", "out of memory");
        return;
    }
    if (dl_spec_head(s, after, count) && dl_spec_width(s) &&
        dl_spec_open(s, s->flight.local) && dl_spec_rebase(s))
        dl_spec_build(s, after, count);
    free(after);
}

/* One row of the pair: its queue seq, its submitted tip, and its own commit in
 * the stacked history (the head's own is its rebase result). */
static void dl_spec_encode_row(struct json_value *rows,
                               const struct dl_row *row, const char *commit)
{
    struct json_value item;
    json_init(&item);
    json_set_object(&item);
    if (json_push_kv_str(&item, "tip", row->tip) &&
        json_push_kv_str(&item, "commit", commit))
        (void)json_push_kv_int(&item, "seq", row->seq);
    (void)json_push_back(rows, &item);
    json_free(&item);
}

static void dl_spec_encode_pair(const struct dl_spec *s,
                                struct json_value *out)
{
    struct json_value pair, rows;
    json_init(&pair);
    json_set_object(&pair);
    (void)json_push_kv_str(&pair, "local", s->local);
    (void)json_push_kv_str(&pair, "base", s->base);
    (void)json_push_kv_str(&pair, "tree", s->tree);
    (void)json_push_kv_bool(&pair, "unsigned", true);
    (void)json_push_kv_str(&pair, "identity",
                           "base and tree are exactly what the driver builds; "
                           "local and each commit are unsigned predictions "
                           "made with signing off, and a rebased commit "
                           "carries the time it is made, so the driver's own "
                           "commit ids differ: key on base and tree, never "
                           "on local");
    json_init(&rows);
    json_set_array(&rows);
    dl_spec_encode_row(&rows, &s->head, s->head.local);
    for (size_t j = 0; j < s->train.n; j++)
        dl_spec_encode_row(&rows, &s->train.m[j], s->train.commit[j]);
    (void)json_push_kv(&pair, "rows", &rows);
    json_free(&rows);
    (void)json_push_kv(out, "pair", &pair);
    json_free(&pair);
}

static void dl_spec_encode_tip(const struct dl_spec *s, struct json_value *out)
{
    struct json_value tip;
    json_init(&tip);
    json_set_object(&tip);
    (void)json_push_kv_str(&tip, "tip", s->args.tip);
    (void)json_push_kv_str(&tip, "base", s->base);
    (void)json_push_kv_str(&tip, "tree", s->tree);
    (void)json_push_kv_str(&tip, "status", s->tip_status);
    (void)json_push_kv_str(&tip, "reason", s->tip_reason);
    if (!strcmp(s->tip_status, "clean"))
        (void)json_push_kv_str(&tip, "merged_tree", s->merged_tree);
    if (!strcmp(s->tip_status, "conflict"))
        (void)json_push_kv(&tip, "conflicts", &s->conflicts);
    (void)json_push_kv(out, "tip_compatibility", &tip);
    json_free(&tip);
}

static void dl_spec_encode_flight(const struct dl_spec *s,
                                  struct json_value *out)
{
    struct json_value f;
    json_init(&f);
    json_set_object(&f);
    (void)json_push_kv_int(&f, "seq", s->flight.seq);
    (void)json_push_kv_str(&f, "phase", s->flight.phase);
    (void)json_push_kv_int(&f, "attempt", s->flight.attempt);
    (void)json_push_kv_str(&f, "local", s->flight.local);
    (void)json_push_kv_str(&f, "base", s->flight.base);
    (void)json_push_kv(out, "in_flight", &f);
    json_free(&f);
}

static void dl_spec_encode(const struct dl_spec *s, struct json_value *out)
{
    (void)json_push_kv_str(out, "schema", "zcl.land.speculative_pair.v1");
    (void)json_push_kv_str(out, "prediction",
                           "a prediction that holds only if the in-flight row "
                           "lands unchanged; discard it when the queue's "
                           "in-flight local or base differs from in_flight "
                           "below");
    (void)json_push_kv_str(out, "status", s->pair ? "pair" : "none");
    (void)json_push_kv_int(out, "train_width", (int64_t)s->width);
    (void)json_push_kv_str(out, "train_width_source",
                           s->width_source ? s->width_source : "none");
    if (s->flight_seen)
        dl_spec_encode_flight(s, out);
    if (s->pair) {
        dl_spec_encode_pair(s, out);
        if (s->args.remote_pins &&
            !dl_spec_remote_plan(s->args.remote_pins, &s->bundle, s->local, s->base, s->tree, out))
            (void)json_push_kv_str(out, "remote_plan_error", "bundle or plan unavailable");
        if (s->args.tip) dl_spec_encode_tip(s, out);
    } else {
        (void)json_push_kv_str(out, "reason", s->reason);
        (void)json_push_kv_str(out, "detail", s->detail);
    }
    if (s->bundle.type == JSON_OBJ)
        (void)json_push_kv(out, "bundle", &s->bundle);
}

void dl_train_speculate(const struct dl_dirs *d, const struct dl_row *rows,
                        size_t n, const struct dl_spec_args *args,
                        struct json_value *out)
{
    struct dl_spec *s = zcl_calloc(1, sizeof(*s), "dev.land.spec");
    if (!s) {
        (void)json_push_kv_str(out, "status", "none");
        (void)json_push_kv_str(out, "reason", "rebase_failed");
        (void)json_push_kv_str(out, "detail", "out of memory");
        return;
    }
    s->landing = d;
    s->snapshot_rows = rows;
    s->snapshot_count = n;
    s->args = *args;
    json_init(&s->bundle);
    json_init(&s->conflicts);
    json_set_array(&s->conflicts);
    /* Unsigned and hookless for every git child of this call, then the
     * budget: the sweep of a crashed call's scratch has its own. */
    dl_unsigned_scratch_set(true);
    dl_spec_scratch(s);
    if (args->forecast_seq)
        s->d = *d;
    dl_deadline_set(platform_time_monotonic_ms() +
                    (args->budget_ms > 0 ? args->budget_ms
                                         : DL_SPEC_BUDGET_MS));
    if (args->forecast_seq)
        dl_forecast_run(s, rows, n, out);
    else
        dl_spec_run(s, rows, n);
    dl_deadline_set(0);
    dl_spec_close(s);
    dl_unsigned_scratch_set(false);
    if (s->pair && s->args.remote_pins && !dl_spec_current(s)) {
        s->pair = false;
        dl_spec_none(s, "queue_moved", "queue or width changed while staging the remote bundle");
    }
    if (!args->forecast_seq)
        dl_spec_encode(s, out);
    json_free(&s->bundle);
    json_free(&s->conflicts);
    free(s);
}
