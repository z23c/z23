/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: the dev.land queue row and the few host helpers that the land
 *          train module (native_dev_land_train.c) and the objectives
 *          snapshot (native_dev_land_objectives.c) share with the landing
 *          service (native_dev_land.c). Nothing outside those three files
 *          includes this header. */

#ifndef ZCL_NATIVE_DEV_LAND_INTERNAL_H
#define ZCL_NATIVE_DEV_LAND_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "command/native_command.h"
#include "native_dev_land_engine.h"

/* Bounded budgets shared with the train module. */
#define DL_LOG_CAP   (2u * 1024u * 1024u)
#define DL_NOTE_MAX  512u

/* The lander environment and its speculative replay share storage for 24
 * rows. The command registry separately bounds explicit forecast input. */
#define DL_TRAIN_MAX 24
#define DL_TRAIN_SEQ_DIGITS 19
/* "1:", 64 SHA3 hex digits, ':', then seq=Git-OID entries. Each entry
 * reserves a comma, with the last comma's byte used for the terminator. */
#define DL_TRAIN_GROUP_CAP (67 + DL_TRAIN_MAX * (DL_TRAIN_SEQ_DIGITS + 42))

/* Attempt ceiling for a host-load retry (a source-identity race or a
 * timeout). A real red dimension is terminal on the first attempt. */
#define DL_ATTEMPT_MAX 3

/* Wall-clock ceiling for the git actions step performs. */
#define DL_GIT_TIMEOUT_MS  (10 * 60 * 1000)

struct dl_dirs {
    char root[4096];
    char land[4096];
    char logs[4096];
    char wt[4096];
};

/* state:   queued | inflight | landed | failed | conflict | cancelled
 * phase:   "" | rebase | prebuild | prove | push  (meaningful when
 *          inflight). A legacy "regen" phase persisted by an older binary
 *          still loads; nothing writes it. The queue never amends a tip:
 *          `local` is the rebased row as submitted, and every downstream
 *          step proves and pushes exactly it. */
struct dl_failure_identity {
    char root[4096], attempt[144], request[65], archive[65];
};
struct zcl_submit_claim_guard;
const struct json_value *dl_claim_snapshot(const struct zcl_submit_claim_guard *guard);

#define DL_LIFECYCLE_CAP 4096u
struct dl_row {
    /* Optional, bounded JSON evidence. Never used for queue authority. */
    char lifecycle[DL_LIFECYCLE_CAP];
    bool lifecycle_overflow;
    long long seq;
    long long priority_seq;
    char ts[64];
    char tip[80];
    char worktree[4096];
    char note[DL_NOTE_MAX + 1];
    char engine_refs[DL_ENGINE_REFS_CAP];
    char state[16];
    char phase[16];
    long long attempt;
    long long started;
    /* Unix seconds at which the outcome writer recorded state "landed"; 0 for
     * every other row. `ts` is the SUBMIT time and `started` the proof start,
     * so only this says when the train landed. */
    long long landed_at;
    /* First native terminal-recording observation, not child exit/fsync.
     * 0 unknown (including legacy). Consumer owns clock/window validation. */
    long long terminal_recorded_at;
    char base[80];
    char local[80];
    char tree[80];
    char proof_intent[176];
    /* Optional host-local retained proof identity, never verdict authority. */
    struct dl_failure_identity failed_proof;
    long long predecessor_seq;
    char predecessor_local[80], predecessor_base[80], predecessor_tree[80];
    char predecessor_intent[176];
    /* Signed Git landing intent, bound to the exact proven pair. The bundle
     * lives under land/ and its digest is checked again before dispatch. */
    char publication_target[65];
    char publication_proof[65];
    char publication_bundle[65];
    char publication_signer[65];
    char publication_signature[129];
    char remote_tip[65];
    char remote_source[65];
    char remote_signer[65];
    char remote_signature[129];
    char pushed[80];
    char dimension[48];
    char log_path[4096];
    /* Keep the complete bounded worktree-dependency refusal, including its
     * repair command, rather than truncating the upstream 1024-byte text. */
    char detail[1024];
    /* A possible send without durable diagnostics forbids another send.
     * Remote observation remains authoritative, including after a crash. */
    bool push_diagnostic_pending;
    long long fence_peer;
    bool publication_hold;
    /* The origin main this queued row was last replayed onto by the
     * queued-row conflict precheck, so a fresh step process does not
     * replay it again until main moves. A cache, never authority: absence, empty or a fitting
     * non-SHA string only means "not checked yet". */
    char prechecked[80];
    /* Uncertain precheck answers against `uncertain_main`; at
     * DL_PRECHECK_TRIES the check leaves the row alone until main moves.
     * Also a cache: absence, empty or a fitting non-SHA string
     * means "no answers yet". */
    char uncertain_main[80];
    long long uncertain_tries;
    /* Set once the producer-stale recovery has been spent for this row until
     * main moves. Written before the recovery runs; independent of dimension.
     * Optional on disk: an older row loads as "not tried". */
    long long producer_recovered;
    /* Digest of the last phase mail posted for this row (state, phase,
     * attempt, tip, dimension, note, detail, log); 0 means nothing posted.
     * Optional on disk: an older row loads as 0, an older binary ignores
     * the key. A cache that only decides whether a repeat row is mailed. */
    long long phase_mail;
    /* Land trains (native_dev_land_train.c). train_solo: a red train
     * released this row, so it never forms or joins a train again. Optional
     * on disk. train_commit: while the row rides in a train, its own commit
     * in the stacked history; "" otherwise. */
    long long train_solo;
    char train_commit[80];
    long long train_width; /* Advisory width of the bound proof, 0 unknown. */
    /* Versioned, replicated split cohort; empty retains legacy behavior. */
    char train_group[DL_TRAIN_GROUP_CAP];
    /* The core seal the rebase re-derived (native_dev_land_reseal.c): the
     * ROOT the row's last ritual commit carried and the ROOT it carries on
     * the new main. Both "" when nothing was re-derived. Optional on disk. */
    char seal_old_root[65];
    char seal_new_root[65];
    /* Advisory identity of the synthetic stack base used for this replay. */
    char stack_base[80];
    long long stack_cuts;
    /* The red-main breaker mark (native_dev_land_red_breaker.c): "" or
     * "parked:<group>:<since seq>:<since unix>:<at unix>" on a queued row,
     * "cleared:..." on the row whose passing proof cleared the group.
     * Optional on disk; a malformed value loads as "". */
    char red_main[128];
};

/* ── core seal re-derivation (native_dev_land_reseal.c) ───────────────── */

/* True when the newline-separated path list is non-empty and names only
 * the four derived core seal files. */
bool dl_seal_paths_only(const char *paths);
/* Verdicts of the seal checks: certainly yes, certainly no, or a tool
 * (git, make) failed or timed out, which is retryable and never a no. */
enum { DL_SEAL_NO = 0, DL_SEAL_YES = 1, DL_SEAL_ERR = -1 };
/* The git runner a seal check reads objects through: the landing worktree,
 * or the queued precheck's deadline-bound scratch runner. */
struct dl_seal_git {
    int (*run)(void *ctx, const char *const *args, char *out, size_t cap);
    void *ctx;
};
/* `commit` itself ran the unseal ritual: it changed the manifest and its
 * UNSEAL.md is its parent's bytes plus a non-empty tail (object reads only).
 * A DL_SEAL_* verdict. */
int dl_seal_ritual_commit(const struct dl_seal_git *g, const char *commit);
/* May the queue re-derive this row's seal at all? Read with `wt` checked out
 * at the tip, before the replay moves it: both the tip and `main` re-froze
 * the manifest since their merge base, no core/ path but the manifest and
 * the log changed on both sides, no unseal token is present and the tip's
 * own seal verifies. `why` names the first rule that declined. */
struct dl_seal_gate {
    int verdict;
    char why[320];
};
void dl_reseal_gate(const char *wt, const char *main, struct dl_seal_gate *gate);
/* Continue a rebase stopped in `wt` whose unmerged list `paths` names only
 * seal files, re-deriving the seal at each pick that itself ran the unseal
 * ritual, when `gate` allowed it. 1: the rebase completed; 0: declined,
 * `paths` holds the unmerged list to report, `why` says why the seal was
 * not re-derived (empty when other files conflict) and the caller aborts
 * the rebase exactly as before; -1: a tool failed or timed out (`why`),
 * retryable, the caller aborts the rebase. */
int dl_reseal_rebase(const char *wt, struct dl_row *row,
                     const struct dl_seal_gate *gate, char *paths, size_t cap,
                     char *why, size_t why_cap);
/* The queue's own commits are signed unless this is the unsigned fixture
 * (ZCL_LAND_ALLOW_UNSIGNED=1 under the proof stub). */
bool dl_fixture_unsigned(void);
/* The advisory speculative prediction builds unsigned: while it is set on the
 * calling thread, dl_git passes `-c commit.gpgsign=false` and no hooks, and
 * the code that names -S itself (dl_linear_commit, the resealer) names
 * --no-gpg-sign instead. */
void dl_unsigned_scratch_set(bool on);
bool dl_commit_unsigned(void);
/* What dl_conflict_why names when git showed no unmerged path. */
#define DL_CONFLICT_NO_PATHS "rebase refused the tip"
/* Append the optional seal_old_root/seal_new_root members to an encoded
 * row line of `size` bytes ending in "}\n"; returns the new size. */
size_t dl_seal_append(const struct dl_row *r, char *out, size_t cap,
                      size_t size);

/* ── the objectives snapshot (native_dev_land_objectives.c) ───────────── */

/* Append one zcl.objectives_snapshot.v1 line to <land>/objectives.jsonl for a
 * row dl_record_outcome has just appended to outcomes.jsonl in state
 * "landed". `fresh` is false for a replayed or already-recorded row, which
 * writes nothing. Best effort: a failure is logged to the row's attempt log
 * and never changes the outcome, the push or the reply. */
void dl_objectives_snapshot(const struct dl_dirs *d, const struct dl_row *r,
                            bool fresh);

/* ── host helpers the train module calls (native_dev_land.c) ───────────── */

/* Append one complete line to `path` (O_APPEND, full-write loop). */
bool dl_append_row(const char *path, const char *line, size_t len);

bool dl_dirs_make(struct dl_dirs *d);
bool dl_seq_in(const struct zcl_command_request *req, long long *out);
bool dl_fence_blocks(const struct dl_dirs *d, long long seq);
/* The rows each stamp their log; these are the land leaf's own primitives. */
void dl_fail(struct zcl_command_reply *reply, const char *code,
             const char *phase, const char *msg, const char *evidence);
void dl_log(const struct dl_row *row, const char *text);
void dl_log_path(const struct dl_dirs *d, struct dl_row *row);
/* Preparation is observational: retain every durable authority field. */
bool dl_progress_merge(struct dl_row *progress, const struct dl_row *durable);
bool dl_commit_merge_durable(struct dl_row *row, const struct dl_row *durable,
                              bool progress);
bool dl_prepare_progress(const struct dl_dirs *d, struct dl_row *head,
                         const struct dl_row *candidate, const char *target);
void dl_step_reply(struct zcl_command_reply *reply, const struct dl_row *row,
                   const char *state);
bool dl_commit_or_report(const struct dl_dirs *d, struct dl_row *row,
                         bool terminal, struct zcl_command_reply *reply,
                         const char *intended_state);
bool dl_stubbed(void);
bool dl_sha_ok(const char *s);
int dl_git(const char *dir, const char *const *args, char *out, size_t cap,
           int timeout_ms);

/* Queue one tip exactly as the CLI does (native_dev_land.c). */
void zcl_native_dev_land_submit_local(const struct zcl_command_request *request, const char *refs,
                                      struct zcl_command_reply *reply);
int dl_rebase(const struct dl_dirs *d, struct dl_row *row,
              const char *observed_main, char *why, size_t why_cap);
/* dl_rebase without the landing worktree's submodule seed: the same rebase
 * and the same (local, base), for a scratch worktree that proves nothing. */
int dl_rebase_pair(const struct dl_dirs *d, struct dl_row *row,
                   const char *observed_main, char *why, size_t why_cap);
typedef int (*dl_stack_git_fn)(void *, const char *const *, char *, size_t);
typedef bool (*dl_stack_commit_fn)(void *, const char *, const char *const *,
                                   size_t, char [80]);
typedef char dl_stack_oid_t[80];
struct dl_stack_writer {
    dl_stack_git_fn run;
    void *ctx;
    bool sign;
    bool fixture_identity;
    const char *message;
};
int dl_stack_cuts(dl_stack_git_fn run, void *ctx, const char *land_dir,
                  const char *mb, const char *tip, char cuts[][80],
                  size_t max, size_t *n);
int dl_stack_base(dl_stack_git_fn run, void *ctx, dl_stack_commit_fn commit,
                  void *commit_ctx, const char *mb, const dl_stack_oid_t cuts[],
                  size_t n, char base[80], char *why, size_t why_cap);
bool dl_stack_write(void *ctx, const char *tree, const char *const *parents,
                    size_t count, char out[80]);
int dl_stack_origin(dl_stack_git_fn run, void *ctx, const char *land_dir,
                    const char *mb, const char *tip, struct dl_stack_writer *writer,
                    char base[80], size_t *count, char *why, size_t why_cap);
size_t dl_stack_append(const char *base, long long count, char *out,
                       size_t cap, size_t size);
bool dl_stack_status(struct json_value *obj, const char *base, long long count);
/* The next row: inflight first, else a live red-main repair, else the first
 * unparked queued row by hold (unheld first), priority, then seq. The wrapper
 * resolves the existing landing checkout. False when there is none. */
bool dl_step_pick_row(const struct dl_row *rows, size_t nrows,
                      struct dl_row *pick, bool *inflight);
/* Same selector with an explicit landing checkout for red-main repair
 * promotion. Inflight ownership always precedes queued repairs. */
bool dl_step_pick_row_in_wt(const char *wt, const struct dl_row *rows,
                            size_t nrows, struct dl_row *pick, bool *inflight);
/* A wall-clock deadline (monotonic ms, 0 none) for every dl_git spawn of the
 * calling thread, and a budget cut to it (0 once it has passed). Only the
 * advisory speculative prediction sets one. */
void dl_deadline_set(int64_t at_ms);
int dl_budget_ms(int limit_ms);
bool dl_push_identity_ok(const struct dl_dirs *d, const struct dl_row *row);
void dl_publication_clear(struct dl_row *r);
bool dl_proof_intent_bind(const struct dl_dirs *d, struct dl_row *row);
bool dl_wt_proof_deps_ensure(const struct dl_dirs *d, struct dl_row *head,
                             const struct dl_row *r,
                             bool stubbed, char *why, size_t why_cap);
int dl_lint_candidate(const struct dl_dirs *d, struct dl_row *head,
                       struct dl_row *row);
#if defined(ZCL_TESTING) && !defined(_WIN32)
void zcl_dev_land_train_prepare_hook_for_test(void (*hook)(void));
bool zcl_dev_land_prepare_lint_for_test(const struct dl_dirs *d,
    struct dl_row *row, struct zcl_command_reply *reply);
int zcl_dev_land_lint_test(const char *const argv[], const char *log,
                           char *detail, size_t detail_cap,
                           char *dimension, size_t dimension_cap,
                           int64_t timeout_ms);
#endif
bool dl_queued_precedes(const struct dl_row *row, const struct dl_row *best);
/* Hold-aware order for choosing the next queued row. */
bool dl_pick_precedes(const struct dl_row *row, const struct dl_row *best);
/* Plan at most cap due rows in the pick order observed at entry. */
size_t dl_precheck_plan(struct dl_row *rows, size_t n, const char *observed_main,
                        struct dl_row **order, size_t cap);
int dl_rows_lock(const char *landdir);
void dl_unlock(int fd);
bool dl_load_rows(const char *qpath, struct dl_row **rows_out, size_t *n_out,
                  char *why, size_t why_cap);
bool dl_rewrite_rows(const char *landdir, const char *qpath,
                     const struct dl_row *rows, size_t n);
/* The concrete next command for a conflict or failed row; false for any
 * other state. `row` may be NULL. */
bool dl_row_next_text(const struct dl_row *row, const char *state,
                      char *out, size_t cap);
bool dl_history_read(const char *path,
                     bool (*visit)(const struct dl_row *, void *),
                     void *context, char *why, size_t why_cap);
/* Run `edit` over the live queue rows under queue.lock: it returns -1 to
 * refuse, 0 when nothing changed, 1 to rewrite the queue with its edits. */
bool dl_rows_edit(const struct dl_dirs *d,
                  int (*edit)(struct dl_row *, size_t, void *), void *context);
/* Post one land event row to the board through the mail leaf, the same
 * advisory path every phase and outcome mail takes. */
bool dl_board_post(const struct dl_dirs *d, const struct dl_row *r,
                   const char *event);
/* Seal one bound member under its own bundle and signed landing intent
 * (its own seq; `head`'s target and proof digest); an already sealed
 * member is verified again. */
bool dl_train_seal_member(const struct dl_dirs *d, const struct dl_row *head,
                          struct dl_row *member);

/* ── land trains (native_dev_land_train.c) ─────────────────────────────── */

struct json_value;

/* dl_proof_intent_bind, preceded by the train when ZCL_LAND_TRAIN_WIDTH is
 * on and queued rows can be stacked onto the prepared head; *members is the
 * count bound to the head's pair (0: the head proves alone). */
/* Positive: prepared and bound train; zero: prepare solo; negative: stop. */
int dl_train_prepare_first(const struct dl_dirs *d, struct dl_row *row,
                           size_t *members);
#if defined(ZCL_TESTING)
bool dl_lint_helper_enabled_for_test(void);
bool dl_lifecycle_codec_for_test(void);
#endif
/* Which stacked members a red lint-land names (native_dev_land_train_culprit.c).
 * Member 0 is the head; hit[i] is set for each member whose own commits
 * changed a path the failure names, path[i] the first such path. */
#define DL_CULPRIT_MAX 8
struct dl_culprit {
    bool hit[DL_CULPRIT_MAX];
    char path[DL_CULPRIT_MAX][96];
    char gate[64];
};
/* The number of members hit, or 0 when the failure does not name them with
 * confidence (no path, a path no member changed, a truncated body, a printed
 * fix, more than half the members). from[i]..to[i] is member i's range. */
size_t dl_train_culprits(const char *wt, char *detail, const char *const from[],
                         const char *const to[], size_t n,
                         struct dl_culprit *out);
/* Advisory test-group partition; zero means retain ordinary halving. */
#define DL_GROUP_MAX 16
struct dl_group_member {
    long long seq;
    char commit[80], tip[80];
};
size_t dl_group_parse(const char *detail, char groups[][128], size_t cap);
bool dl_group_hit(const char *selected, char groups[][128], size_t count);
size_t dl_group_partition(size_t n, size_t groups, const bool suspect[],
                          size_t order[]);
bool dl_group_select(const char *wt, const char *base,
                     const struct dl_group_member members[], size_t n,
                     char groups[][128], size_t count, bool suspect[],
                     const struct dl_row *head);
#if defined(ZCL_TESTING) && !defined(_WIN32)
bool dl_group_test_split(struct dl_row *rows, size_t n, const bool suspect[]);
#endif
#if defined(ZCL_TESTING)
bool dl_group_test_budget(const int64_t times[], size_t ntimes, size_t n,
                          const bool route_hits[], const bool exact_hits[],
                          bool hits[], bool exact[], size_t *calls);
#endif
/* The row heads a formed train (train_commit and the stacked proof_intent
 * persist together); false for every plain row, which no train code reads
 * the queue or the outcome history for. */
void dl_train_forget_group(struct dl_row *rows, size_t n, const struct dl_row *hit);
bool dl_train_group_valid(const struct dl_row *row);
bool dl_train_formed(const struct dl_row *row);
/* Log the bound failure. Optional groups are advisory split hints only. */
size_t dl_train_failure_evidence(const struct dl_dirs *d, const struct dl_row *row,
                                 const char *detail, char groups[][128]);
/* A failed train proof is no verdict on any member: requeue the cohort as
 * bounded subgroups or conservative solos. False: not a bound train. */
bool dl_train_fallback(const struct dl_dirs *d, struct dl_row *row,
                       const char *detail, struct zcl_command_reply *reply, bool confirmed);
/* Main red on the group the train failed: every member proves alone next,
 * without bisection, carrying `red_main` (when non-empty) so a passing
 * landing clears train_solo once main recovers. False when no queued row
 * rides in the pair. */
bool dl_train_release_solo(const struct dl_dirs *d, struct dl_row *row,
                           const char *red_main, const char *detail,
                           struct zcl_command_reply *reply);
/* A superseded pair can never publish: release the rows bound to it. */
void dl_train_unbind(const struct dl_dirs *d, const char *intent,
                     long long head, bool solo);
/* Every row bound to a formed train's pair is live, unchanged and sealed;
 * a strict no-op (true, nothing read) for a row that heads no train. */
bool dl_train_gate(const struct dl_dirs *d, struct dl_row *row,
                   struct zcl_command_reply *reply);
/* Refuse (reply set, true) a queued row that rides in a live train. */
bool dl_train_refuse_bound(const struct dl_dirs *d, const struct dl_row *rows,
                           size_t n, const struct dl_row *member,
                           const char *stage, struct zcl_command_reply *reply);
/* dl_rebase for a row's own turn: first clears a binding it no longer has. */
int dl_train_rebase(const struct dl_dirs *d, struct dl_row *row,
                    const char *observed_main, char *why, size_t why_cap);
/* Add the queued rows riding in the in-flight row's pair to its status. */
void dl_train_status(struct json_value *inflight, const struct dl_row *rows,
                     size_t n);
/* The train's stacking, shared with the advisory speculative prediction
 * (native_dev_land_speculative.c). A train is the head's prepared tip plus up
 * to DL_TRAIN_MAX - 1 stacked members, each rebased on the previous. */
#define DL_STR_(x) #x
#define DL_STR(x) DL_STR_(x)
struct dl_train {
    size_t n;
    char tip[80];
    struct dl_row m[DL_TRAIN_MAX - 1];
    char commit[DL_TRAIN_MAX - 1][80]; /* each member's commit in the stack */
    char red[1024];                    /* the last red stacked lint's detail */
};
/* A rebase of a row's tip onto a commit: dl_rebase for the driver,
 * dl_rebase_pair for the advisory speculative prediction. */
typedef int (*dl_rebase_fn)(const struct dl_dirs *, struct dl_row *,
                            const char *, char *, size_t);
/* Effective width for new trains; the caller supplies a parsed override. */
size_t dl_train_width_limit(size_t width);
/* Effective width using ZCL_LAND_TRAIN_WIDTH; invalid or unset means solo. */
size_t dl_train_width(void);
/* A row that may head a train or ride in one. */
bool dl_train_fresh(const struct dl_row *r);
/* A queued, unheld first-attempt row of the head's group with no pair yet. */
bool dl_train_joinable(const struct dl_row *r, const struct dl_row *head);
/* Forget the pair a row carried, before its own rebase. */
void dl_train_reset_pair(struct dl_row *row);
/* Check `commit` out, detached, in d->wt. */
bool dl_train_checkout(const struct dl_dirs *d, const char *commit);
/* Stack up to the caller's effective width, or rebuild an intact split
 * cohort at its original size. True when any rebase ran. */
bool dl_train_stack_rows(const struct dl_dirs *d, const struct dl_row *head,
                         struct dl_train *t, const struct dl_row *rows,
                         size_t n, size_t width, dl_rebase_fn rebase);

/* The advisory speculative pair of `dev land speculate`
 * (native_dev_land_speculative.c):
 * the pair the queue will prove NEXT, predicted while the in-flight row is
 * still proving. `width` is the train width to assume (1 solo, 2..DL_TRAIN_MAX; 0 when
 * the caller gave none: read ZCL_LAND_TRAIN_WIDTH or the persisted width),
 * `budget_ms` bounds the whole
 * prediction, `bundle_out` (absolute path or NULL) also writes the pair's git
 * bundle and offer. */
#define DL_SPEC_BUDGET_MS (2 * 60 * 1000)
struct dl_spec_args {
    size_t width;
    int64_t budget_ms;
    const char *bundle_out;
    const struct json_value *remote_pins;
    const char *tip;
    const char *forecast_base;
    const char *forecast_snapshot;
    long long forecast_seq, forecast_cursor;
};
bool dl_spec_dispatch_input(struct dl_spec_args *args, const struct json_value *pins,
                            struct zcl_command_reply *reply);
/* `rows` is a queue snapshot the caller read under the decision's shared
 * locks and has released; the prediction takes no lock and writes no queue,
 * ledger or ref. `out` is an initialized JSON object this fills. */
void dl_train_speculate(const struct dl_dirs *d, const struct dl_row *rows,
                        size_t n, const struct dl_spec_args *args,
                        struct json_value *out);

#endif
