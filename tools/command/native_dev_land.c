/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: dev.land — submit a tip for proof and push, ask what happened,
 *          drive one scheduler step or one bounded integrator session.
 *
 * ── CONTRACT (this file is the whole implementation) ──────────────────────
 *
 * WHY. Landing a commit costs a rebase, a lint pass, an exact proof and a
 * fast-forward push. Today every agent runs that sequence itself and blocks
 * on it for the whole 15-25 minutes, and two agents doing it at once race at
 * the push. The waiting is the cost, not the work. This leaf splits the two:
 * an agent SUBMITS and returns in milliseconds; a resident loop STEPS the
 * queue; the agent PULLS the outcome later. Nothing an agent calls blocks on
 * a proof, a build, or another host.
 *
 * INPUT (zcl.land_input.v1)
 *   action    string, required: submit | attach | attach_publish | status |
 *             step | drive | cancel | fence_replace; also the first positional.
 *   tip       submit only, required: a commit-ish resolved in the submitting
 *             checkout; the row stores the full 40-hex commit id.
 *   worktree  submit only, optional: the checkout that holds the tip.
 *             Default: the checkout root above the current directory.
 *   note      submit only, optional free text carried into the outcome row.
 *   precheck  submit only, optional: `skip` queues without the local lint
 *             precheck (core gates plus every check-* gate a lint row named in
 *             the last 7 days of outcomes.jsonl, run through the lane's
 *             build/bin/z23-lint) and appends " [precheck skipped]" to the note.
 *             A failing gate refuses PRECHECK_FAILED and queues nothing.
 *   seq       cancel: required. attach and attach_publish: optional; omitted,
 *             they target the ONE
 *             live PASS row lacking intent, else ATTACH_TARGET_NONE|AMBIGUOUS.
 *   base/head attach and attach_publish: optional exact 40-hex pair pins;
 *             supply both to refuse if a reviewed row has changed.
 *   wait_ms   attach_publish only: bounded wait for that explicitly pinned
 *             proof, without holding the landing step lock between polls.
 *   json      status only, optional bool: drop the human screen.
 *
 * STATE. <platform_state_root>/land (0700):
 *   queue.jsonl     one JSON object per line; the live request rows.
 *   outcomes.jsonl  one appended row per terminal outcome, newest last.
 *   objectives.jsonl  one snapshot line of the objectives catalog per landed
 *                   outcome (native_dev_land_objectives.c); best effort.
 *   queue.lock      the short row-file lock (seq assignment, rewrite).
 *   step.lock       the queue's own step lock: exclusive, NON-BLOCKING,
 *                   taken before step touches anything and held across the
 *                   whole step (rebase, lint, proof request, status read,
 *                   push), released on every exit path. A second `dev land
 *                   step` invocation that cannot take it replies STEP_BUSY
 *                   (ZCL_COMMAND_STATUS_BLOCKED, retryable) without
 *                   touching the queue or the worktree; the caller retries.
 *                   It is never held across separate step calls: a second
 *                   host proving the same tip is not this host's problem.
 *                   Queued exact proofs retain a shared lock from before
 *                   request claim through completion, so preparation and
 *                   proof cannot mutate/read this checkout concurrently.
 *   wt/             the private landing worktree, created once and reused.
 *   logs/           one log per attempt; a failure row names its log.
 *                   logs/precheck.log: one line per queued row the
 *                   queued-row conflict precheck replayed, and its verdict
 *                   or why it has none; bounded per row per observed main.
 * Each outcome posts a note when mail is enabled. The row carries ref=<tip> for correlation.
 *
 * OUTPUT (zcl.land.v1) on ok=true: leaf is always "dev.land", plus per
 * action: submit {seq, tip, state:"queued"}; status {queued, in_flight,
 * outcomes, steer, incident} plus screen unless json=true; step {state}
 * where state is one of empty | started | proving | landed | failed |
 * conflict | rebased | queued (a moving-main successor); cancel
 * {seq, state:"cancelled"}.
 * A started step whose proof covers a land train (ZCL_LAND_TRAIN_WIDTH)
 * reports train_members, the count of queued rows bound to its pair; status lists
 * them under in_flight.train_members and shows each bound queued row's
 * train_intent and train_commit. Outcomes may include the bound train_width.
 *
 * STEER. status fills one steer object for the row step would pick
 * (in-flight first, else unparked queued rows, else none). Among queued
 * rows, unheld precedes held, then priority order and queue sequence:
 * candidate, seq, phase, owner, lease, proof_state, receiver_driver,
 * first_missing_transition, wake_command, remote_state. remote_state is
 * the cached origin/main ref in the submitting checkout, never a fetch.
 * owner is the step.lock holder's pid while a beat holds the lock, and
 * unclaimed when the lock is free. incident is drain_absent when that
 * row is still queued, the lock is observably free, and either the
 * z23-land-step timer is not armed or the row is older than the drain
 * idle bound (ZCL_LAND_DRAIN_IDLE_SEC, default 900s — a healthy timer
 * claims within one 20s period, so 900s is a dead drain, not a gap
 * between beats). The wake command is then `z23 dev land step`:
 * another authorized integrator adopts by calling that same step. A
 * held lock is not an incident; a second step returns STEP_BUSY and
 * does not push. status does not create step.lock and does not hold it.
 * It never initializes the state/land/log directories or repairs permissions;
 * an unavailable existing private root is reported instead of created.
 *
 * attach replies {seq, tip, state:"attached", target:explicit|resolved}.
 * attach_publish makes the same explicit signed intent, then runs the
 * existing current-base publication beat before releasing step.lock.
 * A beat blocked on PUBLICATION_INTENT_REQUIRED names seq, tip and base in
 * error.evidence and `z23 dev land attach --seq=N` in next_action.
 *
 * step ALSO carries persist:"failed" (plus persist_reason) alongside the
 * `state` it names when the row's own commit to queue.jsonl/outcomes.jsonl
 * did not durably land — queue lock contention or an I/O error rewriting
 * the file. `state` still names what step just did (rebase, proof request,
 * push...) so the transcript reads right, but persist:"failed" is the
 * signal that it was NOT recorded: the row stays at its last-persisted
 * phase and a later step re-drives it. A caller must treat state:"landed"
 * with persist:"failed" as NOT landed from the queue's point of view even
 * though the push already happened — a subsequent step detects that case
 * (the tip is already an ancestor of origin/main) and records it as landed
 * without re-proving, rather than pushing it a second time.
 *
 * PROCESS RULE. `git`, `make` (lint-land, install-hooks), and the existing
 * Linux `devbuild` admission wrapper for watcher creation run through
 * util/spawn.h's zcl_spawn_capture(); popen(), system() and shell command
 * strings are forbidden and gated. The exact proof is requested through the
 * dev.proof machinery (tools/dev/dev_proof.c), never re-implemented. The
 * final push carries no --no-verify: it goes through the installed
 * pre-push hook like any other push to main, and that hook's exact-receipt
 * admission (tools/dev/z23_git_hook.c) is what keeps it fast. One driver
 * steps this queue at a time: `step` holds step.lock for its whole run, and
 * a second driver that finds it held gets STEP_BUSY and retries rather than
 * racing the first driver's rebase/lint against the worktree.
 *
 * submit, status and cancel touch only local files. step returns after
 * requesting proof. drive performs at most four resumable cycles, releasing
 * step.lock before a foreground proof and reclaiming it only for the
 * publication beat. A stopped driver leaves the same durable queue row.
 */

/* realpath() is declared by glibc only through the fortify inline unless a
 * feature-test macro asks for it; without this the file compiles today by
 * accident of -O2 and is a hard C23 error at -O0 or on another libc. Must
 * precede the first #include, which is where <features.h> is read. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "command/native_command.h"
#include "command/native_submit_claim_guard.h"
#include "command/native_dev_land_drain.h"
#include "command/native_dev_land_main_red.h"
#include "command/native_dev_land_observation.h"
#include "command/native_dev_land_red_breaker.h"
#include "command/native_dev_land_held_green.h"
#include "command/native_dev_land_status_compact.h"
#include "command/native_dev_land_prepare.h"
#include "command/native_dev_land_qualify.h"
#include "command/native_dev_land_read.h"
#include "command/native_dev_land_attestation.h"
#include "command/native_dev_land_window.h"
#include "command/native_dev_land_internal.h"
#include "command/native_dev_land_remote_shared.h"
#include "command/native_dev_land_cancel.h"
#include "command/native_dev_land_prioritize.h"
#include "command/native_dev_land_precheck.h"
#include "command/native_dev_land_selfupgrade.h"
#include "util/clientversion.h"
#include "command/native_devagent.h"
#include "command/native_dev_agents.h"
#include "dependency_links.h"
#include "proof_dependencies.h"

#include "base/safe_alloc.h"
#include "base/hex.h"
#include "config/command_catalog.h"
#include "crypto/sha256.h"
#include "sha3/sha3.h"
#include "json/json.h"
#include "zutf8/zutf8.h"
#include "platform/directory_compat.h"
#include "platform/file_clone.h"
#include "platform/file_metadata.h"
#include "platform/path_compat.h"
#include "platform/logical_cpu.h"
#include "platform/os_proc.h"
#include "platform/private_file.h"
#include "platform/positioned_file.h"
#include "platform/ram_scratch.h"
#include "platform/state_root.h"
#include "platform/time_compat.h"
#include "util/spawn.h"
#include "util/file_tree_ops.h"

#include "command/native_dev_loop_command.h"
#include "dev_land_spec_runner.h"
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
#include "dev_proof.h"
#include "dev_proof_budget.h"
#include "devloop.h"
#include "dev_proof_signer.h"
#if defined(__linux__)
#include "dev_proof_warm_tu_harvest.h"
#endif
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#if defined(_WIN32)
#include <direct.h>
#include <io.h>
#else
#include <signal.h>
#include <sys/file.h>
#endif
#if defined(__linux__)
#include <sys/sysmacros.h>
#endif

/* mingw's <fcntl.h> has no O_CLOEXEC: descriptors on Windows are not
 * inherited unless the handle is explicitly marked inheritable, so the
 * flag is a no-op there rather than a missing guarantee. */
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

#define DL_LEAF "dev.land"

/* Bounded budgets: every file this leaf reads or writes is capped, so a
 * hostile state dir cannot grow the process without bound. */
/* Keep the full historical row budget available to its original fields. */
#define DL_LEGACY_LINE_CAP 32768u
#define DL_ENGINE_MEMBER_CAP (2u * DL_ENGINE_REFS_CAP + 40u)
#define DL_LINE_CAP (DL_LEGACY_LINE_CAP + DL_ENGINE_MEMBER_CAP + DL_LIFECYCLE_CAP + 16u)
#define DL_FILE_CAP  (1024u * 1024u)
#define DL_GIT_CAP   (256u * 1024u)

/* Wall-clock ceiling for the lint pass step performs (the git ceiling is
 * in native_dev_land_internal.h). */
#define DL_LINT_TIMEOUT_MS (30 * 60 * 1000)

/* ── failure ───────────────────────────────────────────────────────────── */

void dl_fail(struct zcl_command_reply *reply, const char *code,
                    const char *phase, const char *msg, const char *evidence)
{
    (void)json_push_kv_str(&reply->data, "leaf", DL_LEAF);
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_FAILED, code, phase, false,
                           false, msg, evidence);
    reply->error.human_action_required = true;
}

/* Another driver already holds step.lock. Nothing has been read or touched
 * yet — the lock is the first thing step takes — so this always fires
 * before any queue or worktree access. Retryable: the caller is expected to
 * step again shortly rather than treat this as a real failure. The lock is
 * a plain open+flock, not a pid-file, so the holder is read from the
 * kernel's /proc/locks (never from the file); for shared locks it reports
 * one observed holder, not an exclusive owner or a complete holder list.
 * The evidence says "unknown" where the kernel does not say, and always
 * names the queue directory. */
static bool dl_lock_holder_pid(const char *path, int *pid_out, bool include_shared);

static void dl_step_busy(struct zcl_command_reply *reply, const char *landdir)
{
    char evidence[4096 + 96], path[4096 + 32], holder[24] = "unknown";
    int pid = 0;
    int n = landdir ? snprintf(path, sizeof(path), "%s/step.lock", landdir)
                    : -1;
    if (n > 0 && (size_t)n < sizeof(path) &&
        dl_lock_holder_pid(path, &pid, true))
        (void)snprintf(holder, sizeof(holder), "%d", pid);
    (void)snprintf(evidence, sizeof(evidence), "holder_pid=%s queue=%s",
                   holder, landdir ? landdir : "");
    (void)json_push_kv_str(&reply->data, "leaf", DL_LEAF);
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_BLOCKED,
                           ZCL_COMMAND_EXIT_BLOCKED, "STEP_BUSY", "step",
                           true, false,
                           "another process holds the queue step lock; "
                           "retry",
                           evidence);
}

/* ── input accessors ───────────────────────────────────────────────────── */

static const char *dl_str(const struct zcl_command_request *req,
                          const char *key)
{
    const struct json_value *v;
    if (!req || !req->input)
        return NULL;
    v = json_get(req->input, key);
    if (v && v->type == JSON_STR && json_get_str(v) && json_get_str(v)[0])
        return json_get_str(v);
    return NULL;
}

bool dl_seq_in(const struct zcl_command_request *req, long long *out)
{
    const struct json_value *v;
    if (!req || !req->input || !out)
        return false;
    v = json_get(req->input, "seq");
    if (v && v->type == JSON_INT && json_get_int(v) >= 1) {
        *out = json_get_int(v);
        return true;
    }
    return false;
}

/* ── validators ────────────────────────────────────────────────────────── */

/* A commit-ish this leaf will hand to git: hex only, 7..64 characters. A
 * branch name or a ref expression is deliberately refused — the queue row is
 * evidence about ONE commit, and a name is a moving answer to that. */
static bool dl_tipish_ok(const char *s)
{
    size_t n;
    if (!s || !s[0])
        return false;
    n = strlen(s);
    if (n < 7 || n > 64)
        return false;
    for (const char *p = s; *p; p++) {
        if (!isxdigit((unsigned char)*p))
            return false;
    }
    return true;
}

bool dl_sha_ok(const char *s)
{
    return s && strlen(s) == 40 && dl_tipish_ok(s);
}

/* ── state dirs ────────────────────────────────────────────────────────── */

static bool dl_mkdir_one(const char *path)
{
    struct stat st;
#if defined(_WIN32)
    if (_mkdir(path) == 0)
        return true;
#else
    if (mkdir(path, 0700) == 0)
        return true;
#endif
    if (errno != EEXIST)
        return false;
    return stat(path, &st) == 0 && (st.st_mode & S_IFMT) == S_IFDIR;
}

static bool dl_dirs_resolve(struct dl_dirs *d, bool create)
{
    int n;
    if (d)
        d->land[0] = '\0';
    if (!d || !(create ? platform_state_root(d->root, sizeof(d->root))
                       : platform_state_root_existing(d->root, sizeof(d->root))))
        return false;
    n = snprintf(d->land, sizeof(d->land), "%s/land", d->root);
    if (n <= 0 || (size_t)n >= sizeof(d->land)) {
        d->land[0] = '\0';
        return false;
    }
    n = snprintf(d->logs, sizeof(d->logs), "%s/land/logs", d->root);
    if (n <= 0 || (size_t)n >= sizeof(d->logs))
        return false;
    n = snprintf(d->wt, sizeof(d->wt), "%s/land/wt", d->root);
    if (n <= 0 || (size_t)n >= sizeof(d->wt))
        return false;
    return !create || (dl_mkdir_one(d->land) && dl_mkdir_one(d->logs));
}

bool dl_dirs_make(struct dl_dirs *d)
{
    return dl_dirs_resolve(d, true);
}

/* A regular file where the queue directory belongs is not a missing state
 * root. Name that path, and the send command for the host that has a queue. */
static void dl_state_dir_fail(struct zcl_command_reply *reply,
                              const char *action, const struct dl_dirs *d)
{
    struct stat st;
    if (d && d->land[0] && stat(d->land, &st) == 0 &&
        (st.st_mode & S_IFMT) != S_IFDIR) {
        dl_fail(reply, "STATE_DIR_FAILED", action,
                "this host has no land queue: the land path is not a directory",
                d->land);
        (void)snprintf(reply->error.next_action,
                       sizeof(reply->error.next_action), "%s",
                       "z23 dev land send --host=<queue-host> "
                       "--lane=<name> --commit=<sha>");
        return;
    }
    dl_fail(reply, "STATE_DIR_FAILED", action,
            "cannot resolve the owner-private state root",
            "platform_state_root");
}

/* ── time ──────────────────────────────────────────────────────────────── */

static void dl_now_iso(char out[64])
{
    time_t now = platform_time_wall_time_t();
    struct tm tm_utc;
    memset(&tm_utc, 0, sizeof(tm_utc));
#if defined(_WIN32)
    (void)gmtime_s(&tm_utc, &now);
#else
    (void)gmtime_r(&now, &tm_utc);
#endif
    (void)strftime(out, 64, "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
}

/* ── JSON string escaping (rows are machine-written, never trusted) ────── */

static const char *dl_escape_short(unsigned char c)
{
    switch (c) {
    case '"': return "\\\"";
    case '\\': return "\\\\";
    case '\n': return "\\n";
    case '\r': return "\\r";
    case '\t': return "\\t";
    default: return NULL;
    }
}

static bool dl_escape(const char *in, char *out, size_t cap)
{
    size_t used = 0;
    if (out && cap) out[0] = '\0';
    if (!in || !out || cap == 0)
        return false;
    if (!zutf8_validate_n(in, strlen(in)))
        return false;
    for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
        const char *rep = dl_escape_short(*p);
        char tmp[8];
        /* used < cap; subtraction avoids overflowing capacity arithmetic. */
        if (rep) {
            if (cap - used <= 2)
                return false;
            out[used++] = rep[0];
            out[used++] = rep[1];
        } else if (*p < 0x20) {
            int w = snprintf(tmp, sizeof(tmp), "\\u%04x", *p);
            if (w != 6 || cap - used <= 6)
                return false;
            memcpy(out + used, tmp, 6);
            used += 6;
        } else {
            if (cap - used <= 1)
                return false;
            out[used++] = (char)*p;
        }
    }
    out[used] = '\0';
    return true;
}

/* ── minimal per-line field extraction ─────────────────────────────────── */

static bool dl_line_int(const char *line, const char *key, long long *out)
{
    char pat[64];
    const char *p;
    char *end;
    long long n;
    (void)snprintf(pat, sizeof(pat), "\"%s\":", key);
    p = strstr(line, pat);
    if (!p)
        return false;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t')
        p++;
    errno = 0;
    n = strtoll(p, &end, 10);
    if (errno != 0 || end == p)
        return false;
    *out = n;
    return true;
}

enum dl_string_state { DL_STRING_INVALID, DL_STRING_ABSENT, DL_STRING_FOUND };
struct dl_string_result {
    enum dl_string_state state;
    const char *value;
    size_t length;
};

/* Value is copied into caller-owned storage; no JSON allocation is borrowed.
 * ABSENT has no value, unlike FOUND with an empty string. INVALID never
 * masquerades as optional absence. Every caller must choose its policy. */
[[nodiscard]] static struct dl_string_result dl_doc_string(
    const struct json_value *doc, const char *key, char *out, size_t cap)
{
    struct dl_string_result result = { .state = DL_STRING_INVALID };
    if (out && cap) out[0] = '\0';
    if (!doc || doc->type != JSON_OBJ || !key || !out || cap == 0)
        return result;
    const struct json_value *value = json_get(doc, key);
    if (!value) result.state = DL_STRING_ABSENT;
    else if (value->type == JSON_STR && value->val.s) {
        size_t length = strlen(value->val.s);
        if (length < cap) {
            memcpy(out, value->val.s, length + 1);
            result = (struct dl_string_result){ DL_STRING_FOUND, out, length };
        }
    }
    return result;
}

[[nodiscard]] static struct dl_string_result dl_line_string(
    const char *line, const char *key, char *out, size_t cap)
{
    if (out && cap) out[0] = '\0';
    if (!line) return (struct dl_string_result){ .state = DL_STRING_INVALID };
    struct json_value doc;
    json_init(&doc);
    bool valid = json_read(&doc, line, strlen(line));
    struct dl_string_result result = valid
        ? dl_doc_string(&doc, key, out, cap)
        : (struct dl_string_result){ .state = DL_STRING_INVALID };
    json_free(&doc);
    return result;
}

static bool dl_optional_evidence_key(const char *key)
{
    return strcmp(key, "failed_proof_root") == 0 || strcmp(key, "failed_proof_attempt") == 0 ||
        strcmp(key, "failed_proof_request_sha3") == 0 || strcmp(key, "failed_proof_archive_sha3") == 0 ||
        strcmp(key, "terminal_recorded_at") == 0 || strcmp(key, "engine_attempts_json") == 0;
}

static bool dl_row_members_ok(const struct json_value *doc)
{
    enum { DL_ROW_MEMBER_MAX = 64 };
    if (!doc || doc->type != JSON_OBJ || doc->num_children > DL_ROW_MEMBER_MAX)
        return false;
    for (size_t i = 0; i < doc->num_children; i++) {
        if ((doc->children[i].type == JSON_OBJ || doc->children[i].type == JSON_ARR) &&
            !dl_optional_evidence_key(doc->keys[i]) && strcmp(doc->keys[i], "lifecycle"))
            return false;
        for (size_t j = 0; j < i; j++)
            if (strcmp(doc->keys[i], doc->keys[j]) == 0 &&
                !dl_optional_evidence_key(doc->keys[i]) && strcmp(doc->keys[i], "train_width")) return false;
    }
    return true;
}

/* ── bounded file IO ───────────────────────────────────────────────────── */

/* Callers (dl_load_rows) read errno right after a false return to tell
 * "the file does not exist yet" (ENOENT: an empty queue, nothing wrong)
 * from every other failure (a real read error, or the file simply being
 * over budget), which must NOT be treated as empty — treating an oversize
 * queue as empty would let the next rewrite erase every row it holds. So
 * every failure path here sets its own distinct errno rather than leaving
 * whatever a prior, unrelated syscall happened to set. */
static bool dl_read_file(const char *path, char *out, size_t cap,
                         size_t *len_out)
{
    FILE *f;
    size_t n;
    if (!path || !out || cap == 0) {
        errno = EINVAL;
        return false;
    }
    f = fopen(path, "rb");
    if (!f)
        return false; /* errno is fopen's own: ENOENT means "no file yet" */
    n = fread(out, 1, cap - 1, f);
    if (ferror(f)) {
        int saved = errno;
        (void)fclose(f);
        errno = saved ? saved : EIO;
        return false;
    }
    /* A file over the budget is refused, never truncated: half a row is not
     * a smaller row, it is a different one. */
    if (!feof(f)) {
        (void)fclose(f);
        errno = EFBIG;
        return false;
    }
    out[n] = '\0';
    (void)fclose(f);
    if (len_out)
        *len_out = n;
    return true;
}

/* With O_APPEND, concurrent submitters never interleave bytes as long as
 * each row is completed by the writer that started it. A single write()
 * is not that guarantee on its own: it can return early (EINTR, or a
 * short write under memory pressure) after only some of the row landed,
 * and the next line written — by this row or another submitter's row —
 * would fuse onto those leftover bytes into one unparseable line. Loop
 * until every byte is written or a real error (not EINTR) stops us. */
bool dl_append_row(const char *path, const char *line, size_t len)
{
    int fd;
    size_t off = 0;
    if (!path || !line || len == 0)
        return false;
    fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0)
        return false;
    while (off < len) {
        ssize_t w = write(fd, line + off, len - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            (void)close(fd);
            return false;
        }
        if (w == 0) {
            (void)close(fd);
            return false;
        }
        off += (size_t)w;
    }
    (void)close(fd);
    return true;
}

static bool dl_append_text(const char *path, const char *text)
{
    size_t len;
    if (!text)
        return false;
    len = strlen(text);
    return len == 0 ? true : dl_append_row(path, text, len);
}

/* Sweep this leaf's own proof generation pools (disk beside the landing
 * worktree, and this host's RAM root when it offers one) for generations
 * whose attempt already finished, and log what came off disk. Called at
 * the start of every submit (sweep stale ones at the next submit) and at
 * the start of every step (which is what runs again right after an
 * attempt lands, fails, or is superseded, so a pool left behind by one
 * attempt is cleared before the next one asks for a generation). Advisory
 * only, like the reap it wraps: finding nothing to remove is success,
 * never a step or submit failure. */
static void dl_pool_sweep_and_log(const struct dl_dirs *d)
{
#ifdef ZCL_DEV_BUILD
    size_t removed = 0;
    uint64_t bytes = 0;
    char why[160] = {0}, line[256], path[4096 + 32];
    bool ok = zcl_dev_proof_generation_pool_sweep(d->wt, &removed, &bytes,
                                                  why, sizeof(why));
    if (ok && !removed)
        return;
    if (snprintf(path, sizeof(path), "%s/pool-sweep.log", d->logs) >=
            (int)sizeof(path))
        return;
    if (!ok)
        (void)snprintf(line, sizeof(line),
                       "pool_sweep: could not compute a pool path: %s\n",
                       why);
    else
        (void)snprintf(line, sizeof(line),
                       "pool_sweep: removed=%zu bytes=%llu\n", removed,
                       (unsigned long long)bytes);
    (void)dl_append_text(path, line);
#else
    /* No real dev_proof.c pool to sweep outside the dev binary (a hermetic
     * land test stubs the proof itself, and never creates one). */
    (void)d;
#endif
}

/* ── rows ──────────────────────────────────────────────────────────────── */

/* dl_rebase() and dl_already_landed() hand row->worktree to `git fetch` as
 * the repository argument, a POSITIONAL slot git itself parses for leading
 * "-" options ("--upload-pack=..." reaches arbitrary exec). dl_load_rows's
 * own doc comment says the queue "survives a foreign write" — queue.jsonl
 * is exactly the kind of file a crafted row can appear in without ever
 * going through dl_submit's own checkout-root resolution — so the row
 * parser rejects non-path shapes without consulting mutable filesystem
 * state. Submit and drive require a directory under HOME or the checkout parent. */
static bool dl_worktree_shape_ok(const char *wt)
{
    if (!wt || !wt[0])
        return true; /* absent: dl_rebase falls back to origin only */
    if (wt[0] != '/')
        return false;
    for (const char *p = wt; *p; p++) {
        if (*p == '/' && p[1] == '-')
            return false;
    }
    return true;
}

static bool dl_worktree_under_home(const char *wt)
{
    const char *home = getenv("HOME");
    if (home && home[0]) {
        size_t hlen = strlen(home);
        if (strncmp(wt, home, hlen) == 0 &&
            (wt[hlen] == '/' || wt[hlen] == '\0'))
            return true;
    }
    return false;
}

static bool dl_worktree_under_checkout(const char *wt, const char *checkout)
{
    char root[4096];
    if (!checkout && zcl_devagent_checkout_root(NULL, root, sizeof(root)))
        checkout = root;
    const char *slash = checkout ? strrchr(checkout, '/') : NULL;
    if (!slash || slash == checkout) return false;
    size_t plen = (size_t)(slash - checkout);
    return strncmp(wt, checkout, plen) == 0 && (wt[plen] == '/' || wt[plen] == '\0');
}

/* Availability and local path authority are execution preconditions, not
 * reasons to forget an admitted request when another checkout reads it. */
static const char *dl_worktree_source_error(const char *wt, const char *checkout)
{
    struct stat st;
    if (!wt || !wt[0] || !dl_worktree_shape_ok(wt))
        return "landing_source_worktree_invalid: supply an absolute checkout path";
    if (stat(wt, &st) != 0 || !S_ISDIR(st.st_mode))
        return "landing_source_worktree_unavailable: the checkout directory is missing or inaccessible";
    if (!dl_worktree_under_home(wt) && !dl_worktree_under_checkout(wt, checkout))
        return "landing_source_worktree_outside_receiver_scope: use a checkout under the receiver's HOME or its checkout parent";
    return NULL;
}

static bool dl_worktree_ok(const char *wt)
{
    return !wt || !wt[0] || !dl_worktree_source_error(wt, NULL);
}

#if !defined(_WIN32)
static bool dl_worktree_present(const char *wt)
{
    return wt && wt[0] && dl_worktree_ok(wt);
}

static bool dl_worktree_file(const char *wt, const char *relative,
                             char *out, size_t cap)
{
    if (!dl_worktree_present(wt))
        return false;
    int n = snprintf(out, cap, "%s/%s", wt, relative);
    return n >= 0 && (size_t)n < cap;
}
#endif

static bool dl_hold_field(const struct json_value *doc, bool *hold)
{
    size_t found = 0;
    *hold = false;
    for (size_t i = 0; i < doc->num_children; i++) {
        if (strcmp(doc->keys[i], "publication_hold") != 0)
            continue;
        if (++found != 1 || doc->children[i].type != JSON_BOOL)
            return false;
        *hold = json_get_bool(&doc->children[i]);
    }
    return true;
}

static bool dl_held_priority(const struct json_value *field, bool hold, long long *out)
{
    if (field->type == JSON_INT) {
        *out = json_get_int(field);
        return true;
    }
    if (!hold || field->type != JSON_STR || !field->val.s ||
        strncmp(field->val.s, "held:", 5) != 0) return false;
    const char *digits = field->val.s + 5;
    if (*digits < '1' || *digits > '9') return false;
    long long value = 0;
    for (; *digits; digits++) {
        if (*digits < '0' || *digits > '9') return false;
        int digit = *digits - '0';
        if (value > (LLONG_MAX - digit) / 10) return false;
        value = value * 10 + digit;
    }
    *out = value;
    return true;
}

struct dl_row_prefix {
    long long priority;
    bool has_priority, hold;
};

static bool dl_row_json_ok(const struct json_value *doc, struct dl_row_prefix *prefix)
{
    const struct json_value *field;
    bool ok = dl_row_members_ok(doc);
    if (ok) ok = dl_hold_field(doc, &prefix->hold);
    field = ok ? json_get(doc, "priority_seq") : NULL;
    prefix->has_priority = field != NULL;
    if (field) ok = dl_held_priority(field, prefix->hold, &prefix->priority);
    field = ok ? json_get(doc, "push_diagnostic_pending") : NULL;
    if (field)
        ok = field->type == JSON_INT && json_get_int(field) >= 0 && json_get_int(field) <= 1;
    field = ok ? json_get(doc, "fence_peer") : NULL;
    if (field) ok = field->type == JSON_INT && json_get_int(field) >= 0;
    return ok;
}

static bool dl_row_state_ok(const struct dl_row *r)
{
    return strcmp(r->state, "queued") == 0 ||
           strcmp(r->state, "inflight") == 0 ||
           strcmp(r->state, "landed") == 0 ||
           strcmp(r->state, "failed") == 0 ||
           strcmp(r->state, "conflict") == 0 ||
           strcmp(r->state, "fenced") == 0 ||
           strcmp(r->state, "cancelled") == 0;
}

/* "regen" is accepted only so a row persisted by a binary that still had a
 * regen phase loads; nothing writes it any more. */
static bool dl_row_phase_ok(const struct dl_row *r)
{
    return !r->phase[0] || strcmp(r->phase, "rebase") == 0 ||
           strcmp(r->phase, "regen") == 0 ||
           strcmp(r->phase, "prebuild") == 0 ||
           strcmp(r->phase, "prove") == 0 ||
           strcmp(r->phase, "push") == 0 ||
           strcmp(r->phase, DLRB_PHASE) == 0 ||
           strcmp(r->phase, DLHG_PHASE) == 0;
}

static bool dl_row_pair_ok(const struct dl_row *r)
{
    if ((r->base[0] && !dl_sha_ok(r->base)) ||
        (r->local[0] && !dl_sha_ok(r->local)))
        return false;
    if (strcmp(r->state, "inflight") == 0 &&
        (strcmp(r->phase, "prove") == 0 ||
         strcmp(r->phase, "push") == 0))
        return dl_sha_ok(r->base) && dl_sha_ok(r->local);
    return true;
}

static bool dl_hex_ok(const char *s, size_t length)
{
    if (!s || strlen(s) != length)
        return false;
    for (size_t i = 0; i < length; i++)
        if (!((s[i] >= '0' && s[i] <= '9') ||
              (s[i] >= 'a' && s[i] <= 'f')))
            return false;
    return true;
}

/* Dependency fields are authority: inspect only unique, typed top-level keys.
 * Absence (or a complete empty tuple) preserves legacy independent rows. */
static bool dl_chain_shape_ok(const struct dl_row *r)
{
    char intent[176];
    if (!r->predecessor_seq)
        return !r->predecessor_local[0] && !r->predecessor_base[0] &&
            !r->predecessor_tree[0] && !r->predecessor_intent[0];
    (void)snprintf(intent, sizeof(intent), "%s@%s", r->predecessor_local, r->predecessor_base);
    return r->predecessor_seq > 0 && r->predecessor_seq < r->seq &&
        dl_hex_ok(r->predecessor_local, 40) && dl_hex_ok(r->predecessor_base, 40) &&
        dl_hex_ok(r->predecessor_tree, 40) && strcmp(intent, r->predecessor_intent) == 0;
}

static bool dl_chain_fields_parse(const char *line, struct dl_row *r)
{
    static const char *const names[] = { "predecessor_seq", "predecessor_local",
        "predecessor_base", "predecessor_tree", "predecessor_intent" };
    char *targets[] = { NULL, r->predecessor_local, r->predecessor_base,
        r->predecessor_tree, r->predecessor_intent };
    const size_t caps[] = { 0, sizeof(r->predecessor_local), sizeof(r->predecessor_base),
        sizeof(r->predecessor_tree), sizeof(r->predecessor_intent) };
    struct json_value doc; json_init(&doc);
    unsigned seen = 0;
    bool ok = json_read(&doc, line, strlen(line)) && doc.type == JSON_OBJ;
    for (size_t i = 0; ok && i < doc.num_children; ++i) {
        for (size_t j = 0; ok && j < 5; ++j) {
            if (strcmp(doc.keys[i], names[j]) != 0) continue;
            const struct json_value *v = &doc.children[i];
            ok = !(seen & (1u << j)) && v->type == (j ? JSON_STR : JSON_INT);
            seen |= 1u << j;
            if (!ok) break;
            if (!j) r->predecessor_seq = json_get_int(v);
            else {
                const char *value = json_get_str(v);
                ok = strlen(value) < caps[j];
                if (ok) (void)snprintf(targets[j], caps[j], "%s", value);
            }
        }
    }
    json_free(&doc);
    return ok && (seen == 0 || seen == 31) && dl_chain_shape_ok(r);
}

static bool dl_publication_shape_ok(const struct dl_row *r)
{
    bool present = r->publication_target[0] || r->publication_proof[0] ||
        r->publication_bundle[0] || r->publication_signer[0] ||
        r->publication_signature[0];
    if (!present)
        return true;
    return dl_hex_ok(r->publication_target, 64) &&
        dl_hex_ok(r->publication_proof, 64) &&
        dl_hex_ok(r->publication_bundle, 64) &&
        dl_hex_ok(r->publication_signer, 64) &&
        dl_hex_ok(r->publication_signature, 128);
}

static bool dl_remote_receipt_shape_ok(const struct dl_row *r)
{
    bool present = r->remote_tip[0] || r->remote_source[0] ||
        r->remote_signer[0] || r->remote_signature[0];
    if (!present) return true;
    return dl_sha_ok(r->remote_tip) && dl_sha_ok(r->remote_source) &&
        dl_hex_ok(r->remote_signer, 64) &&
        dl_hex_ok(r->remote_signature, 128);
}

void dl_publication_clear(struct dl_row *r)
{
    r->train_width = 0; /* Proof binding cleared or replaced by the caller. */
    r->publication_target[0] = '\0';
    r->publication_proof[0] = '\0';
    r->publication_bundle[0] = '\0';
    r->publication_signer[0] = '\0';
    r->publication_signature[0] = '\0';
    r->remote_tip[0] = '\0';
    r->remote_source[0] = '\0';
    r->remote_signer[0] = '\0';
    r->remote_signature[0] = '\0';
}

static bool dl_hold_row_ok(const struct dl_row *r)
{
    return !r->publication_hold || (!r->publication_signature[0] &&
        !r->pushed[0] && !r->push_diagnostic_pending && !r->fence_peer &&
        strcmp(r->phase, "push") != 0);
}

static bool dl_failure_root_ok(const char *root)
{
    size_t n = strlen(root);
    if (n < 2 || root[0] != '/' || root[n - 1] == '/') return false;
    if (strstr(root, "//") || strstr(root, "/./") || strstr(root, "/../")) return false;
    if (strcmp(root + n - 2, "/.") == 0 || (n >= 3 && strcmp(root + n - 3, "/..") == 0)) return false;
    for (const unsigned char *p = (const unsigned char *)root; *p; p++)
        if (*p < 32 || *p == 127) return false;
    return true;
}

static bool dl_failure_shape(const struct dl_row *r)
{
    char prefix[164];
    if (strcmp(r->state, "failed") != 0 &&
        !(strcmp(r->state, "inflight") == 0 && strcmp(r->phase, "prove") == 0)) return false;
    if (!dl_sha_ok(r->local) || !dl_sha_ok(r->base) || !dl_failure_root_ok(r->failed_proof.root) ||
        !dl_hex_ok(r->failed_proof.request, 64) || !dl_hex_ok(r->failed_proof.archive, 64)) return false;
    int n = snprintf(prefix, sizeof(prefix), "%s-%s.", r->local, r->base);
    if (n <= 0 || n >= (int)sizeof(prefix) || strncmp(prefix, r->failed_proof.attempt, (size_t)n)) return false;
    const char *suffix = r->failed_proof.attempt + n;
    return strlen(suffix) == 6 && strspn(suffix, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") == 6;
}

static bool dl_failure_member(const struct json_value *doc, const char *key, char *out, size_t cap)
{
    size_t found = 0;
    for (size_t i = 0; i < doc->num_children; i++) {
        if (strcmp(doc->keys[i], key)) continue;
        const struct json_value *value = &doc->children[i];
        if (++found != 1 || value->type != JSON_STR || !value->val.s || strlen(value->val.s) >= cap) return false;
        memcpy(out, value->val.s, strlen(value->val.s) + 1);
    }
    return found == 1;
}

static bool dl_chain_pair_bound(const struct dl_row *r);

static bool dl_train_width_known(const struct dl_row *r)
{
    return r->train_width >= 1 && r->train_width <= DL_TRAIN_MAX && dl_chain_pair_bound(r);
}

static long long dl_train_width_field(const struct json_value *doc)
{
    long long width = 0;
    for (size_t i = 0; i < doc->num_children; i++) {
        if (strcmp(doc->keys[i], "train_width")) continue;
        const struct json_value *value = &doc->children[i];
        if (width || value->type != JSON_INT) return 0;
        width = json_get_int(value);
        if (width < 1 || width > DL_TRAIN_MAX) return 0;
    }
    return width;
}

static void dl_proof_observations_parse(const char *line, struct dl_row *r)
{
    struct json_value doc = {0};
    bool parsed = !strstr(line, "\\u0000") && json_read(&doc, line, strlen(line));
    if (parsed && r->proof_intent[0]) {
        r->train_width = dl_train_width_field(&doc);
        if (!dl_train_width_known(r)) r->train_width = 0;
    }
    bool ok = parsed &&
        dl_failure_member(&doc, "failed_proof_root", r->failed_proof.root, sizeof(r->failed_proof.root)) &&
        dl_failure_member(&doc, "failed_proof_attempt", r->failed_proof.attempt, sizeof(r->failed_proof.attempt)) &&
        dl_failure_member(&doc, "failed_proof_request_sha3", r->failed_proof.request, sizeof(r->failed_proof.request)) &&
        dl_failure_member(&doc, "failed_proof_archive_sha3", r->failed_proof.archive, sizeof(r->failed_proof.archive));
    if (!ok || !dl_failure_shape(r)) memset(&r->failed_proof, 0, sizeof(r->failed_proof));
    json_free(&doc);
}

static bool dl_terminal_state(const char *state)
{
    return strcmp(state, "failed") == 0 || strcmp(state, "conflict") == 0 ||
        strcmp(state, "cancelled") == 0 || strcmp(state, "landed") == 0 || strcmp(state, "fenced") == 0;
}

static void dl_terminal_time_parse(const char *line, struct dl_row *r)
{
    struct json_value doc = {0}; size_t found = 0; bool ok = true;
    r->terminal_recorded_at = 0;
    if (!dl_terminal_state(r->state) || strstr(line, "\\u0000") || !json_read(&doc, line, strlen(line))) return;
    for (size_t i = 0; i < doc.num_children; i++) {
        if (strcmp(doc.keys[i], "terminal_recorded_at")) continue;
        const struct json_value *value = &doc.children[i];
        if (++found != 1 || value->type != JSON_INT || json_get_int(value) <= 0) { ok = false; break; }
        r->terminal_recorded_at = json_get_int(value);
    }
    if (!ok) r->terminal_recorded_at = 0;
    json_free(&doc);
}

static bool dl_row_semantics_ok(const struct dl_row *r)
{
    if (strcmp(r->state, "fenced") == 0 && (!r->publication_signature[0] ||
        !dl_sha_ok(r->base) || !dl_sha_ok(r->local) || !dl_sha_ok(r->tree)))
        return false;
    return dl_train_group_valid(r) && dl_row_state_ok(r) && dl_row_phase_ok(r) && dl_row_pair_ok(r) &&
           dl_publication_shape_ok(r) && dl_remote_receipt_shape_ok(r) && dl_hold_row_ok(r);
}

static bool dl_priority_parse(struct dl_row *r, long long priority,
                              bool has_priority)
{
    if (has_priority && (priority < 1 || priority > r->seq))
        return false;
    r->priority_seq = has_priority ? priority : r->seq;
    return true;
}

/* Optional replay caches: invalid field representations obstruct the row.
 * A fitting string that is not a commit id still invalidates only the cache;
 * it never grants authority and costs at most another replay. */
static bool dl_prechecked_parse(const char *line, struct dl_row *r)
{
    struct dl_string_result checked = dl_line_string(line, "prechecked_main",
        r->prechecked, sizeof(r->prechecked));
    struct dl_string_result uncertain = dl_line_string(line, "precheck_uncertain_main",
        r->uncertain_main, sizeof(r->uncertain_main));
    if (checked.state == DL_STRING_INVALID || uncertain.state == DL_STRING_INVALID)
        return false;
    if (checked.state != DL_STRING_FOUND || !dl_sha_ok(r->prechecked))
        r->prechecked[0] = '\0';
    if (uncertain.state != DL_STRING_FOUND ||
        !dl_sha_ok(r->uncertain_main) ||
        !dl_line_int(line, "precheck_uncertain", &r->uncertain_tries) ||
        r->uncertain_tries < 0) {
        r->uncertain_main[0] = '\0';
        r->uncertain_tries = 0;
    }
    return true;
}

static bool dl_required_row_strings(const struct json_value *doc, struct dl_row *r)
{
    return dl_doc_string(doc, "tip", r->tip, sizeof(r->tip)).state == DL_STRING_FOUND &&
        dl_sha_ok(r->tip) &&
        dl_doc_string(doc, "state", r->state, sizeof(r->state)).state == DL_STRING_FOUND;
}

static bool dl_row_strings(const char *line, struct dl_row *r)
{
    const struct { const char *key; char *out; size_t cap; } fields[] = {
        { "ts", r->ts, sizeof(r->ts) },
        { "worktree", r->worktree, sizeof(r->worktree) },
        { "note", r->note, sizeof(r->note) },
        { "phase", r->phase, sizeof(r->phase) },
        { "base", r->base, sizeof(r->base) },
        { "local", r->local, sizeof(r->local) },
        { "tree", r->tree, sizeof(r->tree) },
        { "train_commit", r->train_commit, sizeof(r->train_commit) },
        { "train_group", r->train_group, sizeof(r->train_group) },
        { "proof_intent", r->proof_intent, sizeof(r->proof_intent) },
        { "publication_target", r->publication_target, sizeof(r->publication_target) },
        { "publication_proof", r->publication_proof, sizeof(r->publication_proof) },
        { "publication_bundle", r->publication_bundle, sizeof(r->publication_bundle) },
        { "publication_signer", r->publication_signer, sizeof(r->publication_signer) },
        { "publication_signature", r->publication_signature, sizeof(r->publication_signature) },
        { "remote_tip", r->remote_tip, sizeof(r->remote_tip) },
        { "remote_source", r->remote_source, sizeof(r->remote_source) },
        { "remote_signer", r->remote_signer, sizeof(r->remote_signer) },
        { "remote_signature", r->remote_signature, sizeof(r->remote_signature) },
        { "tip_pushed", r->pushed, sizeof(r->pushed) },
        { "dimension", r->dimension, sizeof(r->dimension) },
        { "log_path", r->log_path, sizeof(r->log_path) },
        { "detail", r->detail, sizeof(r->detail) },
        { "seal_old_root", r->seal_old_root, sizeof(r->seal_old_root) },
        { "seal_new_root", r->seal_new_root, sizeof(r->seal_new_root) },
        { "stack_base", r->stack_base, sizeof(r->stack_base) },
        { "red_main", r->red_main, sizeof(r->red_main) }
    };
    struct json_value doc;
    json_init(&doc);
    bool ok = json_read(&doc, line, strlen(line)) && dl_required_row_strings(&doc, r);
    for (size_t i = 0; ok && i < sizeof(fields) / sizeof(fields[0]); i++) {
        struct dl_string_result value = dl_doc_string(&doc, fields[i].key,
            fields[i].out, fields[i].cap);
        ok = value.state != DL_STRING_INVALID;
    }
    json_free(&doc);
    return ok;
}

static bool dl_parse_dispatch_fields(const char *line, struct dl_row *r)
{
    long long pending = 0;
    (void)dl_line_int(line, "push_diagnostic_pending", &pending);
    r->push_diagnostic_pending = pending != 0;
    (void)dl_line_int(line, "fence_peer", &r->fence_peer);
    (void)dl_line_int(line, "producer_recovered", &r->producer_recovered);
    /* Absent, non-integer or out-of-range (ERANGE) text stays 0; any other non-zero integer (or "1x") is spent. */
    r->producer_recovered = r->producer_recovered != 0;
    (void)dl_line_int(line, "train_solo", &r->train_solo);
    (void)dl_line_int(line, "stack_cuts", &r->stack_cuts);
    if (!dl_sha_ok(r->stack_base) || r->stack_cuts < 1 || r->stack_cuts > 32) {
        r->stack_base[0] = '\0'; r->stack_cuts = 0;
    }
    r->train_solo = r->train_solo != 0;
    if (!dl_sha_ok(r->train_commit))
        r->train_commit[0] = '\0';
    (void)dl_line_int(line, "phase_mail", &r->phase_mail);
    if (r->phase_mail < 0)
        r->phase_mail = 0;
    return dl_chain_fields_parse(line, r) && r->fence_peer >= 0 &&
        (strcmp(r->state, "fenced") != 0 || r->fence_peer > 0);
}

static bool dl_parse_row_fields(const char *line, struct dl_row *r,
                                const struct dl_row_prefix *prefix)
{
    memset(r, 0, sizeof(*r));
    r->publication_hold = prefix->hold;
    if (!dl_line_int(line, "seq", &r->seq) || r->seq < 1)
        return false;
    if (!dl_priority_parse(r, prefix->priority, prefix->has_priority))
        return false;
    if (!dl_row_strings(line, r)) return false;
    if (!dl_worktree_shape_ok(r->worktree))
        return false;
    if (!dl_line_int(line, "attempt", &r->attempt) || r->attempt < 1)
        return false;
    (void)dl_line_int(line, "started", &r->started);
    (void)dl_line_int(line, "landed_at", &r->landed_at);
    dl_proof_observations_parse(line, r);
    dl_terminal_time_parse(line, r);
    if (!dlrb_field_ok(r->red_main))
        r->red_main[0] = 0;
    return dl_prechecked_parse(line, r) && dl_parse_dispatch_fields(line, r) &&
           dl_row_semantics_ok(r);
}

/* Queue copies own the bytes. Strip the nested object before the legacy
 * scalar scanner runs, so evidence can never shadow an authoritative key. */
static void dl_life_store(struct dl_row *r, struct json_value *life)
{
    /* Trim oldest attempts first. The count still accounts for omitted spans. */
    int64_t retries = json_get_int(json_get(life, "retry_count"));
    if (retries > 0 && !json_get(life, "attempts_omitted"))
        (void)json_push_kv_int(life, "attempts_omitted", 0);
    struct json_value *omitted = json_get_mut(life, "attempts_omitted");
    struct json_value *past = json_get_mut(life, "attempts");
    if (omitted && past && retries >= (int64_t)past->num_children)
        json_set_int(omitted, retries - (int64_t)past->num_children);
    while (past && past->type == JSON_ARR && past->num_children > 1 &&
           json_write(life, NULL, 0) >= sizeof(r->lifecycle)) {
        json_free(&past->children[0]);
        past->num_children--;
        if (omitted && retries >= (int64_t)past->num_children)
            json_set_int(omitted, retries - (int64_t)past->num_children);
        memmove(past->children, past->children + 1, past->num_children * sizeof(*past->children));
        json_init(&past->children[past->num_children]);
    }
    if (json_write(life, r->lifecycle, sizeof(r->lifecycle)) >= sizeof(r->lifecycle))
        r->lifecycle_overflow = true;
}

static void dl_life_read(const struct dl_row *r, struct json_value *life)
{
    if (!r->lifecycle[0] || !json_read(life, r->lifecycle, strlen(r->lifecycle)))
        json_set_object(life);
}

static void dl_life_text(struct json_value *life, const char *key, const char *text)
{
    struct json_value *v = json_get_mut(life, key);
    if (v) json_set_str(v, text);
    else (void)json_push_kv_str(life, key, text);
}

static void dl_life_time(struct json_value *life, const char *key, int64_t now)
{
    if (now > 0 && !json_get(life, key)) (void)json_push_kv_int(life, key, now);
}

static void dl_life_id(struct json_value *life, const struct dl_row *r)
{
    char id[64];
    (void)snprintf(id, sizeof(id), "%lld.%lld", r->seq, r->attempt);
    dl_life_text(life, "attempt_id", id);
}

static void dl_life_start(struct dl_row *r)
{
    struct json_value life = {0};
    int64_t now = platform_time_realtime_us();
    dl_life_read(r, &life);
    dl_life_id(&life, r);
    dl_life_time(&life, "first_started_unix_us", now);
    dl_life_time(&life, "attempt_started_unix_us", now);
    dl_life_store(r, &life);
    json_free(&life);
}

static void dl_life_finish(struct dl_row *r, const char *retry)
{
    struct json_value life = {0};
    dl_life_read(r, &life);
    if (!json_get(&life, "attempt_id")) dl_life_id(&life, r);
    if (!retry && !json_get(&life, "candidate_id")) dl_life_text(&life, "candidate_id", r->tip);
    dl_life_time(&life, "attempt_finished_unix_us", platform_time_realtime_us());
    if (r->dimension[0])
        dl_life_text(&life, "failure_dimension", r->dimension);
    if (retry) dl_life_text(&life, "retry_reason", retry);
    if (retry) {
        char record[4224];
        size_t n = json_write(&life, record, sizeof(record));
        if (n + 1 < sizeof(record)) {
            memcpy(record + n, "\n", 2);
            dl_log(r, record);
        }
    }
    dl_life_store(r, &life);
    json_free(&life);
}

static bool dl_attempt_field(const char *key)
{
    return !strncmp(key, "attempt_", 8) || !strcmp(key, "previous_attempt_id") ||
        !strcmp(key, "failure_dimension") || !strcmp(key, "retry_reason") ||
        !strcmp(key, "proof_attempt_id");
}

static int64_t dl_next_retry_count(const struct json_value *old)
{
    int64_t count = json_get_int(json_get(old, "retry_count"));
    if (count < 0 || count > INT32_MAX) count = 0;
    return count < INT32_MAX ? count + 1 : count;
}

/* A completed attempt is immutable. Keep bounded history in the same row
 * through in-place retries and sequence rollover, without recursive copies. */
static void dl_life_advance(const struct json_value *old, struct json_value *life, bool resubmit)
{
    struct json_value past = {0}, attempt = {0};
    json_set_object(&attempt);
    json_set_array(&past);
    const struct json_value *history = json_get(old, "attempts");
    if (history && history->type == JSON_ARR)
        for (size_t i = history->num_children > 5 ? history->num_children - 5 : 0;
             i < history->num_children; i++)
            (void)json_push_back(&past, &history->children[i]);
    for (size_t i = 0; i < old->num_children; i++) {
        const char *key = old->keys[i];
        if (!strcmp(key, "attempts") || !strcmp(key, "retry_count") || !strcmp(key, "attempts_omitted")) continue;
        bool per_attempt = dl_attempt_field(key);
        if (per_attempt || !resubmit)
            (void)json_push_kv(per_attempt ? &attempt : life, key, &old->children[i]);
    }
    if (resubmit && !json_get(&attempt, "retry_reason"))
        dl_life_text(&attempt, "retry_reason", "resubmitted");
    (void)json_push_back(&past, &attempt);
    (void)json_push_kv(life, "attempts", &past);
    (void)json_push_kv_int(life, "retry_count", dl_next_retry_count(old));
    dl_life_text(life, "previous_attempt_id", json_get_str(json_get(old, "attempt_id")));
    json_free(&attempt);
    json_free(&past);
}

static void dl_life_next(struct dl_row *r)
{
    struct json_value old = {0}, life = {0};
    dl_life_read(r, &old);
    json_set_object(&life);
    dl_life_advance(&old, &life, false);
    dl_life_id(&life, r);
    dl_life_store(r, &life);
    json_free(&life);
    json_free(&old);
}

static void dl_retry(struct dl_row *row, const char *reason, bool immediate)
{
    if (!strcmp(reason, "host_load"))
        (void)snprintf(row->dimension, sizeof(row->dimension), "host_load");
    dl_life_finish(row, reason);
    row->dimension[0] = 0;
    row->attempt++;
    dl_life_next(row);
    if (immediate) dl_life_start(row);
}

static void dl_push_retry(struct dl_row *row)
{
    if (row->attempt < DL_ATTEMPT_MAX) dl_retry(row, "push", false);
    else row->attempt++; /* Preserve the existing exhaustion sentinel. */
}

static void dl_life_reply(const struct dl_row *r, struct json_value *out)
{
    struct json_value life = {0};
    if (!r->lifecycle[0]) return;
    dl_life_read(r, &life);
    if (!json_get(&life, "candidate_id")) dl_life_text(&life, "candidate_id", r->tip);
    (void)json_push_kv(out, "lifecycle", &life);
    json_free(&life);
}

static bool dl_parse_engine_row(struct json_value *doc, struct dl_row *r,
                                const struct dl_row_prefix *prefix)
{
    char refs[DL_ENGINE_REFS_CAP] = "", clean[DL_LINE_CAP];
    char saved[DL_LIFECYCLE_CAP] = "";
    struct json_value *life = json_get_mut(doc, "lifecycle");
    if (life) {
        if (life->type == JSON_OBJ && json_write(life, saved, sizeof(saved)) >= sizeof(saved)) return false;
        json_set_null(life);
    }
    size_t seen = 0;
    for (size_t i = 0; i < doc->num_children; i++) {
        if (strcmp(doc->keys[i], "engine_attempts_json")) continue;
        struct json_value *v = &doc->children[i];
        seen++;
        if (v->type == JSON_STR && !dl_engine_refs_pack(v, refs)) refs[0] = 0;
        json_set_null(v);
    }
    if (json_write(doc, clean, sizeof(clean)) >= sizeof(clean) ||
        !dl_parse_row_fields(clean, r, prefix)) return false;
    (void)snprintf(r->lifecycle, sizeof(r->lifecycle), "%s", saved);
    if (seen == 1)
        memcpy(r->engine_refs, refs, sizeof(refs));
    return true;
}

static bool dl_parse_row(const char *line, struct dl_row *r)
{
    if (!line || !*line || !r) return false;
    struct json_value doc = {0};
    struct dl_row_prefix prefix = {0};
    size_t length = strlen(line);
    bool ok = json_read(&doc, line, length) && dl_row_json_ok(&doc, &prefix);
    if (ok && (json_get(&doc, "engine_attempts_json") || json_get(&doc, "lifecycle"))) {
        ok = dl_parse_engine_row(&doc, r, &prefix);
        json_free(&doc);
        return ok;
    }
    json_free(&doc);
    return ok && length < DL_LEGACY_LINE_CAP && dl_parse_row_fields(line, r, &prefix);
}

static bool dl_escape_proof_fields(const struct dl_row *r,
                                    char base[160], char local[160],
                                    char tree[160], char intent[352], char dependency[512])
{
    if (!dl_chain_shape_ok(r)) return false;
    if (r->predecessor_seq && snprintf(dependency, 512,
        ",\"predecessor_seq\":%lld,\"predecessor_local\":\"%s\",\"predecessor_base\":\"%s\","
        "\"predecessor_tree\":\"%s\",\"predecessor_intent\":\"%s\"",
        r->predecessor_seq, r->predecessor_local, r->predecessor_base,
        r->predecessor_tree, r->predecessor_intent) >= 512) return false;
    return dl_escape(r->base, base, 160) &&
           dl_escape(r->local, local, 160) &&
           dl_escape(r->tree, tree, 160) &&
           dl_escape(r->proof_intent, intent, 352);
}

struct dl_publication_escapes {
    char target[130], proof[130], bundle[130], signer[130];
    char signature[258], remote_tip[130], remote_source[130];
    char remote_signer[130], remote_signature[258];
};

static bool dl_escape_start_fields(const struct dl_row *r, char ts[128],
                                    char tip[160], char wt[8192],
                                    char note[2048], char state[64],
                                    char phase[64])
{
    return dl_escape(r->ts, ts, 128) && dl_escape(r->tip, tip, 160) &&
        dl_escape(r->worktree, wt, 8192) &&
        dl_escape(r->note, note, 2048) &&
        dl_escape(r->state, state, 64) &&
        dl_escape(r->phase, phase, 64);
}

static bool dl_escape_publication_fields(const struct dl_row *r,
                                          struct dl_publication_escapes *e)
{
    return dl_escape(r->publication_target, e->target, sizeof(e->target)) &&
        dl_escape(r->publication_proof, e->proof, sizeof(e->proof)) &&
        dl_escape(r->publication_bundle, e->bundle, sizeof(e->bundle)) &&
        dl_escape(r->publication_signer, e->signer, sizeof(e->signer)) &&
        dl_escape(r->publication_signature, e->signature,
                  sizeof(e->signature)) &&
        dl_escape(r->remote_tip, e->remote_tip, sizeof(e->remote_tip)) &&
        dl_escape(r->remote_source, e->remote_source,
                  sizeof(e->remote_source)) &&
        dl_escape(r->remote_signer, e->remote_signer,
                  sizeof(e->remote_signer)) &&
        dl_escape(r->remote_signature, e->remote_signature,
                  sizeof(e->remote_signature));
}

static const char *dl_hold_literal(bool hold)
{
    return hold ? "true" : "false";
}

static bool dl_row_encoding_start(const struct dl_row *r, char *row, size_t *cap,
                                   char out[40], char *engine_member, size_t engine_cap)
{
    if (!r || !row || *cap == 0 || r->lifecycle_overflow) return false;
    if (!dl_engine_refs_member(r->engine_refs, engine_member, engine_cap)) return false;
    size_t row_cap = DL_LEGACY_LINE_CAP + strlen(engine_member);
    if (*cap > row_cap) *cap = row_cap;
    int n = r->publication_hold
        ? snprintf(out, 40, "\"held:%lld\"", r->priority_seq)
        : snprintf(out, 40, "%lld", r->priority_seq);
    return n >= 0 && n < 40;
}


/* The optional "landed_at":N, member; empty for a row that never landed. */
static bool dl_landed_at_member(const struct dl_row *r, char *out, size_t cap)
{
    out[0] = '\0';
    return r->landed_at <= 0 ||
           snprintf(out, cap, "\"landed_at\":%lld,", r->landed_at) < (int)cap;
}

static size_t dl_failure_append(const struct dl_row *r, char *out, size_t cap, size_t size)
{
    char root[8192], member[8704];
    if (!dl_failure_shape(r) || !dl_escape(r->failed_proof.root, root, sizeof(root)) || size < 2) return size;
    int n = snprintf(member, sizeof(member), ",\"failed_proof_root\":\"%s\",\"failed_proof_attempt\":\"%s\","
        "\"failed_proof_request_sha3\":\"%s\",\"failed_proof_archive_sha3\":\"%s\"}\n",
        root, r->failed_proof.attempt, r->failed_proof.request, r->failed_proof.archive);
    if (n <= 0 || n >= (int)sizeof(member) || (size_t)n >= cap - (size - 2)) return size;
    memcpy(out + size - 2, member, (size_t)n + 1);
    return size - 2 + (size_t)n;
}

static size_t dl_int_member_append(char *out, size_t cap, size_t size, const char *key, long long value)
{
    char member[80];
    if (value <= 0 || size < 2) return size;
    int n = snprintf(member, sizeof(member), ",\"%s\":%lld}\n", key, value);
    if (n <= 0 || n >= (int)sizeof(member) || (size_t)n >= cap - (size - 2)) return size;
    memcpy(out + size - 2, member, (size_t)n + 1);
    return size - 2 + (size_t)n;
}

static size_t dl_proof_observations_append(const struct dl_row *r, char *out, size_t cap, size_t size)
{
    size = dl_failure_append(r, out, cap, size);
    if (dl_terminal_state(r->state))
        size = dl_int_member_append(out, cap, size, "terminal_recorded_at", r->terminal_recorded_at);
    if (dl_train_width_known(r))
        size = dl_int_member_append(out, cap, size, "train_width", r->train_width);
    return size;
}

static size_t dl_life_insert(const struct dl_row *r, char *out, size_t cap, size_t size)
{
    /* Keep publication_hold at the legacy tail. Only add evidence after
     * reserving space for every existing receipt and admission field. */
    if (r->lifecycle[0]) {
        const char prefix[] = ",\"lifecycle\":";
        size_t bytes = strlen(r->lifecycle), extra = sizeof(prefix) - 1 + bytes;
        char *hold = strstr(out, ",\"publication_hold\":");
        if (!hold || size + extra >= cap) return 0;
        memmove(hold + extra, hold, size - (size_t)(hold - out) + 1);
        memcpy(hold, prefix, sizeof(prefix) - 1);
        memcpy(hold + sizeof(prefix) - 1, r->lifecycle, bytes);
        size += extra;
    }
    return size;
}

static bool dl_encode_row(const struct dl_row *r, char *out, size_t cap,
                          size_t *len_out)
{
    char e_ts[128], e_tip[160], e_wt[8192], e_note[2048], e_state[64];
    char e_phase[64], e_base[160], e_local[160], e_tree[160];
    char e_intent[352], e_pushed[160];
    char dependency[512] = "";
    char engine_member[DL_ENGINE_MEMBER_CAP];
    struct dl_publication_escapes p;
    /* dl_escape can expand each detail byte to a six-byte JSON escape. */
    char e_dim[128], e_log[8192], e_detail[1024 * 6 + 16];
    int w;
    char landed_at[40];
    char priority[40];
    size_t wire_cap = cap;
    if (!dl_row_encoding_start(r, out, &cap, priority, engine_member, sizeof(engine_member)) ||
        !dl_landed_at_member(r, landed_at, sizeof(landed_at)))
        return false;
    if (!dl_escape_start_fields(r, e_ts, e_tip, e_wt, e_note, e_state,
                                e_phase) ||
        !dl_escape_proof_fields(r, e_base, e_local, e_tree, e_intent, dependency) ||
        !dl_escape_publication_fields(r, &p) ||
        !dl_escape(r->pushed, e_pushed, sizeof(e_pushed)) ||
        !dl_escape(r->dimension, e_dim, sizeof(e_dim)) ||
        !dl_escape(r->log_path, e_log, sizeof(e_log)) ||
        !dl_escape(r->detail, e_detail, sizeof(e_detail)))
        return false;
    w = snprintf(out, cap,
                 "{\"seq\":%lld,\"priority_seq\":%s,\"ts\":\"%s\",\"tip\":\"%s\","
                 "\"worktree\":\"%s\",\"note\":\"%s\",\"state\":\"%s\","
                 "\"phase\":\"%s\",\"attempt\":%lld,\"started\":%lld,%s"
                 "\"base\":\"%s\",\"local\":\"%s\",\"tree\":\"%s\","
                 "\"proof_intent\":\"%s\",\"tip_pushed\":\"%s\","
                 "\"publication_target\":\"%s\",\"publication_proof\":\"%s\","
                 "\"publication_bundle\":\"%s\",\"publication_signer\":\"%s\","
                 "\"publication_signature\":\"%s\","
                 "\"remote_tip\":\"%s\",\"remote_source\":\"%s\","
                 "\"remote_signer\":\"%s\",\"remote_signature\":\"%s\","
                 "\"dimension\":\"%s\",\"log_path\":\"%s\","
                 "\"prechecked_main\":\"%s\","
                 "\"precheck_uncertain_main\":\"%s\","
                 "\"precheck_uncertain\":%lld,\"producer_recovered\":%lld,"
                 "\"phase_mail\":%lld,\"train_solo\":%lld,"
                 "\"train_commit\":\"%s\",\"train_group\":\"%s\",\"detail\":\"%s\","
                 "\"push_diagnostic_pending\":%d,\"fence_peer\":%lld,"
                 "\"publication_hold\":%s%s%s}\n",
                 r->seq, priority, e_ts, e_tip, e_wt, e_note, e_state, e_phase,
                 r->attempt, r->started, landed_at, e_base, e_local, e_tree, e_intent,
                 e_pushed, p.target, p.proof, p.bundle, p.signer, p.signature,
                 p.remote_tip, p.remote_source, p.remote_signer,
                 p.remote_signature,
                 /* Unescaped on purpose: dl_prechecked_parse() and the
                  * precheck admit only a 40-hex commit id or "". */
                 e_dim, e_log, r->prechecked, r->uncertain_main,
                 r->uncertain_tries, r->producer_recovered, r->phase_mail,
                 r->train_solo, dl_sha_ok(r->train_commit) ? r->train_commit : "", r->train_group,
                 e_detail,
                 r->push_diagnostic_pending ? 1 : 0,
                 r->fence_peer, dl_hold_literal(r->publication_hold), dependency, engine_member);
    if (w <= 0 || (size_t)w >= cap)
        return false;
    size_t size = dl_proof_observations_append(r, out, cap, (size_t)w);
    size = dl_seal_append(r, out, cap, size);
    size = dl_stack_append(r->stack_base, r->stack_cuts, out, cap, size);
    size = dlrb_append(r, out, cap, size);
    size = dl_life_insert(r, out, wire_cap, size);
    if (len_out)
        *len_out = size;
    return size != 0;
}

#if defined(ZCL_TESTING)
/* Exercise the production row encoder with deterministic, bounded strings. */
bool zcl_native_dev_land_test_encode_text(const char *text, bool detail,
                                         char *out, size_t cap,
                                         size_t *len_out)
{
    struct dl_row row = {0};
    if (!text)
        return false;
    size_t len = strlen(text);
    char *field = detail ? row.detail : row.note;
    size_t field_cap = detail ? sizeof(row.detail) : sizeof(row.note);
    if (len >= field_cap)
        return false;
    memcpy(field, text, len + 1);
    return dl_encode_row(&row, out, cap, len_out);
}
#endif

#if defined(ZCL_TESTING)
/* A maximal legacy line plus three complete receipt references must retain
 * its old evidence too. Exercise the actual writer, head pin and row reader. */
bool zcl_native_dev_land_test_max_engine_row(const char *packed)
{
    struct dl_row row = { .seq = 1, .priority_seq = 1, .attempt = 1 }, decoded;
    char out[DL_LINE_CAP];
    size_t len = 0;
    memcpy(row.state, "failed", 7);
    memset(row.tip, 'a', 40);
    memcpy(row.base, row.tip, 41);
    memcpy(row.local, row.tip, 41);
    snprintf(row.failed_proof.attempt, sizeof(row.failed_proof.attempt), "%s-%s.aaaaaa", row.tip, row.tip);
    memset(row.failed_proof.request, '1', 64);
    memset(row.failed_proof.archive, '2', 64);
    memset(row.note, '"', sizeof(row.note) - 1);
    memset(row.detail, 1, sizeof(row.detail) - 1);
    memset(row.log_path, '"', sizeof(row.log_path) - 1);
    memset(row.worktree, '"', sizeof(row.worktree) - 1);
    row.worktree[0] = '/';
    memcpy(row.failed_proof.root, "/x", 3);
    if (!dl_encode_row(&row, out, sizeof(out), &len) || len >= DL_LEGACY_LINE_CAP - 1) return false;
    size_t need = DL_LEGACY_LINE_CAP - 1 - len;
    if (2 + (need + 1) / 2 >= sizeof(row.failed_proof.root)) return false;
    memset(row.failed_proof.root + 2, '"', need / 2);
    if (need % 2) row.failed_proof.root[2 + need / 2] = 'x';
    if (!dl_encode_row(&row, out, DL_LEGACY_LINE_CAP, &len) || len != DL_LEGACY_LINE_CAP - 1) return false;
    if (strlen(packed) >= sizeof(row.engine_refs)) return false;
    memcpy(row.engine_refs, packed, strlen(packed) + 1);
    return dl_encode_row(&row, out, sizeof(out), &len) && len >= DL_LEGACY_LINE_CAP &&
        dl_parse_row(out, &decoded) && !strcmp(decoded.engine_refs, packed) &&
        !strcmp(decoded.failed_proof.root, row.failed_proof.root) && !strcmp(decoded.detail, row.detail);
}
#endif

#if defined(ZCL_TESTING)
/* Fixture-only composition of the real serializer and row reader. The queue
 * status projection omits detail; this checks decoded bytes before file IO. */
bool zcl_native_dev_land_test_encode_detail(const char *detail, bool terminal,
                                           char *out, size_t cap)
{
    struct dl_row row = { .seq = 1, .priority_seq = 1, .attempt = 1 };
    struct dl_row decoded;
    if (!detail || strlen(detail) >= sizeof(row.detail)) return false;
    memcpy(row.detail, detail, strlen(detail) + 1);
    memcpy(row.tip, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 41);
    (void)snprintf(row.state, sizeof(row.state), "%s", terminal ? "failed" : "queued");
    return dl_encode_row(&row, out, cap, NULL) && dl_parse_row(out, &decoded) &&
           strcmp(decoded.detail, detail) == 0;
}
#endif

static bool dl_queue_row_ok(const char *line, struct dl_row *r,
                            long long last_seq)
{
    return dl_parse_row(line, r) &&
           (strcmp(r->state, "queued") == 0 ||
            strcmp(r->state, "inflight") == 0) &&
           r->seq > last_seq;
}

#if defined(ZCL_TESTING)
bool zcl_native_dev_land_test_chain_codec(const char *line, char *out, size_t cap)
{
    struct dl_row row;
    return dl_parse_row(line, &row) && dl_encode_row(&row, out, cap, NULL);
}

#endif

static bool dl_rows_reserve(struct dl_row **rows, size_t *cap, size_t n,
                             char *why, size_t why_cap)
{
    if (n < *cap)
        return true;
    size_t next = *cap == 0 ? 16 : *cap * 2;
    if (next > 65536) {
        if (why && why_cap)
            (void)snprintf(why, why_cap, "queue_row_capacity_exceeded");
        errno = EOVERFLOW;
        return false;
    }
    struct dl_row *grow = (struct dl_row *)zcl_realloc(
        *rows, next * sizeof(**rows), "dev.land.rows");
    if (!grow) {
        if (why && why_cap)
            (void)snprintf(why, why_cap, "queue_row_allocation_failed");
        errno = ENOMEM;
        return false;
    }
    *rows = grow;
    *cap = next;
    return true;
}

/* A malformed or legacy queue row is an obstruction, never permission to
 * forget that work. Preserve the file byte-for-byte and name the offending
 * record so another worker can diagnose it. A missing file is empty. */
bool dl_load_rows(const char *qpath, struct dl_row **rows_out,
                         size_t *n_out, char *why, size_t why_cap)
{
    char *text;
    struct dl_row *rows = NULL;
    size_t n = 0, cap = 0;
    char *save = NULL, *line;
    int read_errno = 0;
    size_t record = 0;
    long long last_seq = 0;
    if (!qpath || !rows_out || !n_out)
        return false;
    *rows_out = NULL;
    *n_out = 0;
    text = (char *)zcl_malloc(DL_FILE_CAP, "dev.land.file");
    if (!text)
        return false;
    if (!dl_read_file(qpath, text, DL_FILE_CAP, NULL)) {
        read_errno = errno;
        free(text);
        if (read_errno != ENOENT && why && why_cap)
            (void)snprintf(why, why_cap, "queue_read_failed_errno_%d",
                           read_errno);
        return read_errno == ENOENT;
    }
    for (line = strtok_r(text, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        struct dl_row r;
        record++;
        if (!dl_queue_row_ok(line, &r, last_seq)) {
            if (why && why_cap)
                (void)snprintf(why, why_cap,
                               "malformed_queue_record_%zu", record);
            free(rows);
            free(text);
            errno = EINVAL;
            return false;
        }
        last_seq = r.seq;
        if (!dl_rows_reserve(&rows, &cap, n, why, why_cap)) {
            free(rows);
            free(text);
            return false;
        }
        rows[n++] = r;
    }
    free(text);
    *rows_out = rows;
    *n_out = n;
    return true;
}


/* ── lock-free read view for projections (native_dev_land_read.h) ──────── */

#define DL_VIEW_ROWS_MAX 32768u
#define DL_VIEW_TAIL_BYTES (2u * 1024u * 1024u)
#define DL_VIEW_OUTCOMES_MAX 4096u

struct dl_view_set {
    struct zcl_dl_row_view *rows;
    size_t n, cap, skipped;
};

/* Rows already passed the queue codec, including top-level key uniqueness.
 * Do not promote its legacy substring integer reader into projection time. */
static bool dl_view_landed_at(const char *line, long long *out)
{
    struct json_value doc = {0};
    *out = 0;
    /* Embedded nulls can obscure decoded key identity; leave the clock unknown. */
    if (strstr(line, "\\u0000")) return true;
    bool ok = json_read(&doc, line, strlen(line)) && doc.type == JSON_OBJ;
    const struct json_value *field = ok ? json_get(&doc, "landed_at") : NULL;
    long long value = field && field->type == JSON_INT ? json_get_int(field) : 0;
    if (value > 0) *out = value;
    json_free(&doc);
    return ok;
}

static bool dl_view_push(struct dl_view_set *s, const struct dl_row *r,
                         const char *line)
{
    struct zcl_dl_row_view *v;
    long long landed_at = 0;
    if (strcmp(r->state, "landed") == 0 && !dl_view_landed_at(line, &landed_at))
        return false;
    if (s->n == s->cap) {
        size_t ncap = s->cap ? s->cap * 2 : 32;
        struct zcl_dl_row_view *grow;
        if (ncap > DL_VIEW_ROWS_MAX)
            return false;
        grow = (struct zcl_dl_row_view *)zcl_realloc(
            s->rows, ncap * sizeof(*grow), "dev.land.view");
        if (!grow)
            return false;
        s->rows = grow;
        s->cap = ncap;
    }
    v = &s->rows[s->n++];
    memset(v, 0, sizeof(*v));
    v->seq = r->seq;
    v->landed_at = landed_at;
    (void)snprintf(v->tip12, sizeof(v->tip12), "%.12s", r->tip);
    (void)snprintf(v->state, sizeof(v->state), "%s", r->state);
    (void)snprintf(v->phase, sizeof(v->phase), "%s", r->phase);
    (void)snprintf(v->dimension, sizeof(v->dimension), "%s", r->dimension);
    (void)snprintf(v->note, sizeof(v->note), "%.63s", r->note);
    (void)snprintf(v->ts, sizeof(v->ts), "%s", r->ts);
    return true;
}

/* One parse per line; a bad line is counted and skipped, never fatal. */
static bool dl_view_lines(struct dl_view_set *s, char *text, size_t len)
{
    struct dl_row *row = (struct dl_row *)zcl_malloc(sizeof(*row), "dev.land.viewrow");
    bool ok = row != NULL;
    for (char *line = text; ok && line < text + len;) {
        char *end = memchr(line, '\n', (size_t)(text + len - line));
        char *next = end ? end + 1 : text + len;
        if (end)
            *end = '\0';
        if (line[0] && memchr(line, 0, strlen(line)) == NULL) {
            if (!dl_parse_row(line, row))
                s->skipped++;
            else
                ok = dl_view_push(s, row, line);
        }
        line = next;
    }
    free(row);
    return ok;
}

static bool dl_view_queue(struct dl_view_set *s, const char *qpath)
{
    size_t len = 0;
    char *text = (char *)zcl_malloc(DL_FILE_CAP, "dev.land.viewfile");
    bool ok;
    if (!text)
        return false;
    if (!dl_read_file(qpath, text, DL_FILE_CAP, &len)) {
        ok = errno == ENOENT;
        free(text);
        return ok;
    }
    ok = dl_view_lines(s, text, len);
    free(text);
    return ok;
}

/* The last DL_VIEW_TAIL_BYTES of outcomes.jsonl, minus a cut first line. */
static bool dl_view_tail_read(const char *opath, char **text, size_t *len,
                              bool *cut)
{
    FILE *f = fopen(opath, "rb");
    long size;
    size_t start = 0, got;
    *text = NULL;
    *len = 0;
    if (!f)
        return errno == ENOENT;
    if (fseek(f, 0, SEEK_END) != 0 || (size = ftell(f)) < 0) {
        (void)fclose(f);
        return false;
    }
    *cut = (size_t)size > DL_VIEW_TAIL_BYTES;
    if (*cut)
        start = (size_t)size - DL_VIEW_TAIL_BYTES;
    *text = (char *)zcl_malloc(DL_VIEW_TAIL_BYTES + 1, "dev.land.viewtail");
    if (!*text || fseek(f, (long)start, SEEK_SET) != 0) {
        (void)fclose(f);
        return false;
    }
    got = fread(*text, 1, DL_VIEW_TAIL_BYTES, f);
    (void)fclose(f);
    (*text)[got] = '\0';
    *len = got;
    return true;
}

static bool dl_view_outcomes(struct dl_view_set *s, const char *opath)
{
    char *text = NULL, *body;
    size_t len = 0, first = s->n;
    bool cut = false;
    bool ok = dl_view_tail_read(opath, &text, &len, &cut);
    if (ok && text) {
        body = text;
        /* A tail that starts mid-line drops its first, partial line. */
        if (cut) {
            char *nl = memchr(text, '\n', len);
            body = nl ? nl + 1 : text + len;
        }
        ok = dl_view_lines(s, body, len - (size_t)(body - text));
    }
    free(text);
    if (ok && s->n - first > DL_VIEW_OUTCOMES_MAX) {
        size_t drop = s->n - first - DL_VIEW_OUTCOMES_MAX;
        memmove(&s->rows[first], &s->rows[first + drop],
                DL_VIEW_OUTCOMES_MAX * sizeof(*s->rows));
        s->n -= drop;
    }
    return ok;
}

bool zcl_dev_land_rows_read(struct zcl_dl_row_view **rows, size_t *n,
                            size_t *skipped)
{
    struct dl_view_set s = {0};
    struct dl_dirs *d;
    char qpath[4096 + 32], opath[4096 + 32];
    bool ok = false;
    if (!rows || !n)
        return false;
    *rows = NULL;
    *n = 0;
    if (skipped)
        *skipped = 0;
    d = (struct dl_dirs *)zcl_malloc(sizeof(*d), "dev.land.viewdirs");
    if (!d)
        return false;
    if (!dl_dirs_resolve(d, false)) {
        free(d);
        return true; /* no state root yet: nothing queued, nothing landed */
    }
    if (snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", d->land) <
            (int)sizeof(qpath) &&
        snprintf(opath, sizeof(opath), "%s/outcomes.jsonl", d->land) <
            (int)sizeof(opath))
        ok = dl_view_queue(&s, qpath) && dl_view_outcomes(&s, opath);
    free(d);
    if (!ok) {
        free(s.rows);
        return false;
    }
    *rows = s.rows;
    *n = s.n;
    if (skipped)
        *skipped = s.skipped;
    return true;
}
static const char *dl_reason_or_path(const char *why, const char *path)
{
    return why && why[0] ? why : path;
}

static bool dl_queue_file_flush(FILE *f)
{
    if (fflush(f) != 0)
        return false;
#if defined(_WIN32)
    return _commit(_fileno(f)) == 0;
#else
    return fsync(fileno(f)) == 0;
#endif
}

static bool dl_queue_parent_flush(const char *landdir)
{
#if defined(ZCL_TESTING)
    if (getenv("ZCL_LAND_TEST_DIR_SYNC_FAIL"))
        return false;
#endif
    return platform_private_parent_flush(landdir);
}

/* Whole-file rewrite under the row lock: flush the file before rename and
 * the parent after rename, so a pre-push checkpoint survives a restart. */
bool dl_rewrite_rows(const char *landdir, const char *qpath,
                            const struct dl_row *rows, size_t n)
{
    char tmp[4096 + 32];
    FILE *f;
    char *line;
    size_t len = 0;
    if (!landdir || !qpath || (!rows && n > 0))
        return false;
    if (snprintf(tmp, sizeof(tmp), "%s/queue.jsonl.tmp", landdir) >=
        (int)sizeof(tmp))
        return false;
    line = (char *)zcl_malloc(DL_LINE_CAP, "dev.land.line");
    if (!line)
        return false;
    f = fopen(tmp, "wb");
    if (!f) {
        free(line);
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        if (!dl_encode_row(&rows[i], line, DL_LINE_CAP, &len) ||
            (len > 0 && fwrite(line, 1, len, f) != len)) {
            (void)fclose(f);
            free(line);
            (void)unlink(tmp);
            return false;
        }
    }
    free(line);
    if (!dl_queue_file_flush(f)) {
        (void)fclose(f);
        (void)unlink(tmp);
        return false;
    }
    if (fclose(f) != 0) {
        (void)unlink(tmp);
        return false;
    }
    /* dl_rewrite_rows always runs under dl_rows_lock, so queue.jsonl.tmp
     * has exactly one writer at a time: a failed rename leaves a stale
     * temp file behind for the next rewrite to overwrite, but leaving it
     * after a failure that stops here (rather than at rename) is pure
     * litter — clean it up rather than leaving proof of a failed rewrite
     * on disk indefinitely. */
    if (rename(tmp, qpath) != 0) {
        (void)unlink(tmp);
        return false;
    }
    return dl_queue_parent_flush(landdir);
}

/* ── locks ─────────────────────────────────────────────────────────────── */

static int dl_lock_path(const char *path, bool nonblocking)
{
    int fd;
    if (!path)
        return -1;
    fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
#if !defined(_WIN32)
    if (flock(fd, nonblocking ? (LOCK_EX | LOCK_NB) : LOCK_EX) != 0) {
        (void)close(fd);
        return -1;
    }
#else
    (void)nonblocking;
#endif
    return fd;
}

int dl_rows_lock(const char *landdir)
{
    char path[4096 + 32];
    if (!landdir ||
        snprintf(path, sizeof(path), "%s/queue.lock", landdir) >=
            (int)sizeof(path))
        return -1;
    return dl_lock_path(path, false);
}

/* The queue's step lock. Non-blocking on purpose: a step that cannot have
 * it says so and returns, because a step that waited would be exactly the
 * blocking this leaf exists to remove. Reuses dl_lock_path(), the same
 * open+flock(LOCK_EX|LOCK_NB) helper queue.lock uses, rather than a second
 * raw lock primitive. Windows refuses step before this POSIX helper is used. */
[[maybe_unused]] static int dl_step_lock(const char *landdir)
{
    char path[4096 + 32];
    if (!landdir ||
        snprintf(path, sizeof(path), "%s/step.lock", landdir) >=
            (int)sizeof(path))
        return -1;
    return dl_lock_path(path, true);
}

void dl_unlock(int fd)
{
    if (fd < 0)
        return;
#if !defined(_WIN32)
    (void)flock(fd, LOCK_UN);
#endif
    (void)close(fd);
}

/* ── git, and only git ─────────────────────────────────────────────────── */

/* An optional wall-clock deadline for the calling thread (monotonic ms; 0 is
 * none, the only state the landing driver ever runs in). The advisory
 * speculative-pair prediction sets one so every git spawn it makes, however
 * deep inside the rebase code it shares with the driver, is held to one
 * budget. */
static _Thread_local int64_t g_dl_deadline_ms;
/* The same calling thread, when it runs the advisory prediction: its git
 * children never sign and run no hook, whatever the landing repository's
 * config says (dl_git passes the per-command config; dl_commit_unsigned()
 * tells the code that names -S itself). The driver never sets it. */
static _Thread_local bool g_dl_unsigned_scratch;

void dl_deadline_set(int64_t at_ms)
{
    g_dl_deadline_ms = at_ms;
}

void dl_unsigned_scratch_set(bool on)
{
    g_dl_unsigned_scratch = on;
}

bool dl_commit_unsigned(void)
{
    return g_dl_unsigned_scratch;
}

/* `limit_ms` cut to what is left of the deadline; 0 when it has passed. */
int dl_budget_ms(int limit_ms)
{
    if (!g_dl_deadline_ms)
        return limit_ms;
    int64_t left = g_dl_deadline_ms - platform_time_monotonic_ms();
    if (left <= 0)
        return 0;
    return left < limit_ms ? (int)left : limit_ms;
}

static int dl_git_observed(const char *dir, const char *const *args, char *out,
                           size_t cap, int timeout_ms, bool *timed_out)
{
    const char *argv[96];
    size_t n = 0;
    if (timed_out)
        *timed_out = false;
    if (out && cap)
        out[0] = '\0';
    if (!dir || !args)
        return -1;
    timeout_ms = dl_budget_ms(timeout_ms);
    if (g_dl_deadline_ms && timeout_ms <= 0) {
        if (timed_out)
            *timed_out = true;
        return -1;
    }
    argv[n++] = "git";
    argv[n++] = "-C";
    argv[n++] = dir;
    if (g_dl_unsigned_scratch) {
        argv[n++] = "-c";
        argv[n++] = "commit.gpgsign=false";
        argv[n++] = "-c";
        argv[n++] = "core.hooksPath=/dev/null";
    }
    for (size_t i = 0; args[i]; i++) {
        if (n + 2 > sizeof(argv) / sizeof(argv[0]))
            return -1;
        argv[n++] = args[i];
    }
    argv[n] = NULL;
    {
        char sink[2];
        return zcl_spawn_capture_observed(argv, out ? out : sink,
                                          out ? cap : sizeof(sink),
                                          timeout_ms, timed_out);
    }
}

/* Run one git command in `dir` and capture its stdout. No shell is ever
 * involved: argv goes straight to execvp through util/spawn.h. Returns the
 * child's exit status, or -1 when the launch itself failed. */
int dl_git(const char *dir, const char *const *args, char *out,
                  size_t cap, int timeout_ms)
{
    return dl_git_observed(dir, args, out, cap, timeout_ms, NULL);
}

static void dl_trim_suffix(char *s, const char *chars)
{
    size_t n;
    if (!s)
        return;
    n = strlen(s);
    while (n > 0 && strchr(chars, s[n - 1]))
        s[--n] = '\0';
}

static void dl_trim(char *s)
{
    dl_trim_suffix(s, "\n\r \t");
}

/* Resolve a commit-ish to its full commit id in `dir`. */
static bool dl_rev_parse(const char *dir, const char *what, char out[80])
{
    char spec[160], buf[256];
    const char *args[] = { "rev-parse", "--verify", "--quiet", spec, NULL };
    if (!dir || !what || !out)
        return false;
    if (snprintf(spec, sizeof(spec), "%s^{commit}", what) >=
        (int)sizeof(spec))
        return false;
    if (dl_git(dir, args, buf, sizeof(buf), DL_GIT_TIMEOUT_MS) != 0)
        return false;
    dl_trim(buf);
    if (!dl_sha_ok(buf))
        return false;
    (void)snprintf(out, 80, "%s", buf);
    return true;
}

/* ── the mail outbox (agents learn by pulling, never by waiting) ───────── */

/* Sibling sub-dispatch into dev.agent.mail: the land leaf never appends to
 * the mail store directly. A raw row cannot carry the mail leaf's
 * sequencing (the land queue's own seq would collide with the outbox's seq
 * space) and rows without to/body, or with a kind outside the mail set,
 * never parse back — every such outcome was skipped by every pull while
 * the global cursor stood still. Posting through the owning leaf keeps one
 * writer, one seq space, and rows every reader parses. Same in-process
 * shape the worker leaf uses for its result mail. */
struct dl_msub {
    struct json_value payload;
    struct zcl_command_request request;
    struct zcl_command_reply reply;
    bool ran;
    bool valid;
};

static void dl_msub_begin(struct dl_msub *s)
{
    json_init(&s->payload);
    json_set_object(&s->payload);
    memset(&s->request, 0, sizeof(s->request));
    s->request.input = &s->payload;
    s->request.spec =
        zcl_command_registry_find(zcl_command_catalog(), "dev.agent.mail",
                                  NULL);
    s->request.view = "normal";
    zcl_command_reply_init(&s->reply, "zcl.agent_mail.v1");
    s->ran = false;
    s->valid = s->request.spec != NULL;
}

static void dl_msub_end(struct dl_msub *s)
{
    zcl_command_reply_free(&s->reply);
    json_free(&s->payload);
    s->ran = false;
}

static bool dl_msub_ok(const struct dl_msub *s)
{
    return s && s->ran && s->reply.status == ZCL_COMMAND_STATUS_PASSED;
}

/* The log file's own name: the mail leaf refuses absolute paths anywhere
 * in a body, and the full path is local-only evidence that never crosses
 * hosts. */
static const char *dl_log_base(const char *path)
{
    const char *slash = path ? strrchr(path, '/') : NULL;
    const char *back = path ? strrchr(path, '\\') : NULL;
    const char *base = slash && back ? (slash > back ? slash : back)
                                     : (slash ? slash : back);
    if (base)
        return base + 1;
    return path ? path : "";
}

/* Full outcome text. False when it does not fit: the caller falls back to
 * the reduced row rather than truncating evidence mid-field. */
static bool dl_outbox_body(const struct dl_row *r, const char *event,
                           char *out, size_t cap)
{
    int w = snprintf(out, cap,
                     "land=%s\nstate=%s\ntip=%s\nattempt=%lld\n"
                     "dimension=%s\nnote=%s\ndetail=%s\nlog=%s\n",
                     event, r->state, r->tip, r->attempt, r->dimension,
                     r->note, r->detail, dl_log_base(r->log_path));
    return w > 0 && (size_t)w < cap;
}

/* Extract only a registered gate. The diagnostic suffix can carry local paths. */
static const char *dl_mail_lint_gate(const struct dl_row *r)
{
    static const char *const names[] = {
#define LINT_GATE(name, base, cmd, flags) name,
#include "../lint/lintc/gates.def"
#undef LINT_GATE
    };
    const char *line = r->detail;
    if (strcmp(r->dimension, "lint") != 0) return "";
    if (strncmp(line, "lint ", 5) == 0) line += 5;
    if (strncmp(line, "FAIL ", 5) != 0) return "";
    line += 5;
    const char *end = strchr(line, ':');
    if (!end) return "";
    size_t n = (size_t)(end - line);
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        if (strlen(names[i]) == n && memcmp(names[i], line, n) == 0)
            return names[i];
    return "";
}

/* The row that always fits: alphabet-constrained fields only, so a body
 * that somehow will not compose never cancels the outcome. Same fail-safe
 * shape as the worker leaf's reduced result mail. */
static void dl_outbox_body_reduced(const struct dl_row *r, const char *event,
                                   char *out, size_t cap)
{
    const char *dim = r->dimension;
    if (strcmp(dim, "generated") && strcmp(dim, "compile") &&
        strcmp(dim, "lint") && strcmp(dim, "test")) dim = "";
    (void)snprintf(out, cap,
                   "land=%s\nstate=%s\ntip=%s\nattempt=%lld\nreduced=1\n"
                   "queue_seq=%lld\nlocal_commit=%s\nremote_base=%s\n"
                   "dimension=%s\ngate=%s\n",
                   event, r->state, r->tip, r->attempt, r->seq,
                   dl_sha_ok(r->local) ? r->local : "",
                   dl_sha_ok(r->base) ? r->base : "", dim, dl_mail_lint_gate(r));
}

static bool dl_mail_post(const char *body, const char *ref)
{
    struct dl_msub sub;
    bool posted;
    dl_msub_begin(&sub);
    if (!sub.valid) {
        dl_msub_end(&sub);
        return false;
    }
    posted = json_push_kv_str(&sub.payload, "action", "post") &&
             json_push_kv_str(&sub.payload, "to", "*") &&
             json_push_kv_str(&sub.payload, "kind", "note") &&
             json_push_kv_str(&sub.payload, "body", body) &&
             json_push_kv_str(&sub.payload, "ref", ref ? ref : "") &&
             json_push_kv_str(&sub.payload, "from", DL_LEAF);
    if (posted) {
        zcl_command_handler_fn mail_handler = zcl_native_handle_dev_agent_mail;
        mail_handler(&sub.request, &sub.reply);
        /* Ran means the sibling handler was invoked, never that it
         * accepted: acceptance is the reply's own status. */
        sub.ran = true;
        posted = dl_msub_ok(&sub);
    }
    dl_msub_end(&sub);
    return posted;
}

static bool dl_outbox(const struct dl_dirs *d, const struct dl_row *r,
                      const char *event)
{
    /* Bodies stay below the mail leaf's own cap; the full text worst case
     * (note 512 + detail 255 + headers) fits with room to spare. */
    char dir[4096 + 16], full[2048];
    struct stat st;
    if (!d || !r || !event)
        return false;
    if (snprintf(dir, sizeof(dir), "%s/mail", d->root) >= (int)sizeof(dir))
        return false;
    /* Only when the mail leaf's directory already exists: this leaf creates
     * no mailbox of its own and never guesses at another leaf's layout. */
    if (stat(dir, &st) != 0)
        return errno == ENOENT;
    if ((st.st_mode & S_IFMT) != S_IFDIR)
        return false;
    if (dl_outbox_body(r, event, full, sizeof(full)) &&
        dl_mail_post(full, r->tip))
        return true;
    dl_outbox_body_reduced(r, event, full, sizeof(full));
    return dl_mail_post(full, r->tip);
}

bool dl_board_post(const struct dl_dirs *d, const struct dl_row *r,
                   const char *event)
{
    return dl_outbox(d, r, event);
}

/* ── outcomes ──────────────────────────────────────────────────────────── */

/* Keep the encoded length local to avoid GCC inlining-related -Wdangling-pointer. */
static bool dl_write_row(const char *path, const struct dl_row *r)
{
    char line[DL_LINE_CAP];
    size_t len = 0;
    return dl_encode_row(r, line, sizeof(line), &len) &&
           dl_append_row(path, line, len);
}

static bool dl_outcome_request_matches(const struct dl_row *row,
                                       const struct dl_row *want)
{
    return row->seq == want->seq &&
           strcmp(row->tip, want->tip) == 0 &&
           strcmp(row->ts, want->ts) == 0 &&
           strcmp(row->worktree, want->worktree) == 0;
}

static bool dl_outcome_inputs_match(const struct dl_row *row,
                                    const struct dl_row *want)
{
    return strcmp(row->note, want->note) == 0 &&
           row->predecessor_seq == want->predecessor_seq &&
           strcmp(row->predecessor_local, want->predecessor_local) == 0 &&
           strcmp(row->predecessor_base, want->predecessor_base) == 0 &&
           strcmp(row->predecessor_tree, want->predecessor_tree) == 0 &&
           strcmp(row->predecessor_intent, want->predecessor_intent) == 0 &&
           (!want->base[0] || strcmp(row->base, want->base) == 0) &&
           (!want->local[0] || strcmp(row->local, want->local) == 0);
}

/* History grows independently of the active queue. Scan every terminal record
 * with bounded memory, retaining only the caller's projection. Blank lines
 * keep their historical meaning (ignored); NUL and partial records refuse. */
#define DL_HISTORY_BYTES_MAX (64u * 1024u * 1024u)
#define DL_HISTORY_RECORDS_MAX 65536u
struct dl_history_reader {
    char line[DL_LINE_CAP];
    size_t used, record;
    bool (*visit)(const struct dl_row *, void *);
    void *context;
};

static bool dl_history_record(struct dl_history_reader *r)
{
    if (!r->used) return true;
    size_t length = r->used;
    r->line[length] = '\0';
    r->used = 0;
    if (++r->record > DL_HISTORY_RECORDS_MAX) {
        errno = EFBIG;
        return false;
    }
    struct dl_row row;
    bool parsed = dl_parse_row(r->line, &row);
    if (length >= DL_LEGACY_LINE_CAP && !parsed) {
        errno = EFBIG;
        return false;
    }
    if (!parsed || strcmp(row.state, "queued") == 0 ||
        strcmp(row.state, "inflight") == 0) {
        errno = EINVAL;
        return false;
    }
    if (!r->visit(&row, r->context)) {
        errno = EINVAL;
        return false;
    }
    return true;
}

static bool dl_history_bytes(struct dl_history_reader *r,
                              const unsigned char *bytes, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (bytes[i] == '\n') {
            if (!dl_history_record(r)) return false;
        } else {
            if (!bytes[i] || r->used == sizeof(r->line) - 1) {
                r->record++;
                errno = bytes[i] ? EFBIG : EINVAL;
                return false;
            }
            r->line[r->used++] = (char)bytes[i];
        }
    }
    return true;
}

enum dl_history_result { DL_HISTORY_OK, DL_HISTORY_FAILED, DL_HISTORY_CHANGED };

#if defined(ZCL_TESTING)
static void (*dl_test_history_snapshot_hook)(struct platform_positioned_file *, void *);
static void *dl_test_history_snapshot_context;
void zcl_native_dev_land_test_history_snapshot_hook(
    void (*hook)(struct platform_positioned_file *, void *), void *context);
void zcl_native_dev_land_test_history_snapshot_hook(
    void (*hook)(struct platform_positioned_file *, void *), void *context)
{
    dl_test_history_snapshot_hook = hook;
    dl_test_history_snapshot_context = context;
}
static void dl_test_history_snapshot_run(struct platform_positioned_file *file)
{
    if (!dl_test_history_snapshot_hook) return;
    void (*hook)(struct platform_positioned_file *, void *) = dl_test_history_snapshot_hook;
    void *context = dl_test_history_snapshot_context;
    zcl_native_dev_land_test_history_snapshot_hook(NULL, NULL);
    hook(file, context);
}
#endif

static enum dl_history_result dl_history_snapshot_result(
    struct platform_positioned_file *file,
    const struct platform_positioned_file_snapshot *before)
{
#if defined(ZCL_TESTING)
    dl_test_history_snapshot_run(file);
#endif
    struct platform_positioned_file_snapshot after;
    if (!platform_positioned_file_snapshot(file, &after)) {
        errno = EIO;
        return DL_HISTORY_FAILED;
    }
    if (!platform_positioned_file_snapshot_equal(before, &after)) {
        errno = EAGAIN;
        return DL_HISTORY_CHANGED;
    }
    return DL_HISTORY_OK;
}

static enum dl_history_result dl_history_stream(
    struct platform_positioned_file *file, struct dl_history_reader *reader)
{
    struct platform_positioned_file_snapshot before;
    if (!platform_positioned_file_snapshot(file, &before)) {
        errno = EIO;
        return DL_HISTORY_FAILED;
    }
    if (before.size > DL_HISTORY_BYTES_MAX) {
        errno = EFBIG;
        return DL_HISTORY_FAILED;
    }
    unsigned char bytes[4096];
    uint64_t offset = 0;
    while (offset < before.size) {
        size_t need = before.size - offset < sizeof(bytes)
            ? (size_t)(before.size - offset) : sizeof(bytes);
        int64_t n = platform_positioned_file_read(file, bytes, need, offset);
        if (n <= 0 || (uint64_t)n > need) {
            errno = EIO;
            return DL_HISTORY_FAILED;
        }
        if (!dl_history_bytes(reader, bytes, (size_t)n)) return DL_HISTORY_FAILED;
        offset += (uint64_t)n;
    }
    if (reader->used) {
        reader->record++;
        errno = reader->used >= DL_LEGACY_LINE_CAP ? EFBIG : EINVAL;
        return DL_HISTORY_FAILED;
    }
    return dl_history_snapshot_result(file, &before);
}

static void dl_history_failure_reason(enum dl_history_result result,
    const struct dl_history_reader *reader, int error, char *why, size_t cap)
{
    if (!why || !cap) return;
    if (result == DL_HISTORY_CHANGED)
        (void)snprintf(why, cap, "outcomes_snapshot_changed");
    else if (error == EINVAL && reader && reader->record)
        (void)snprintf(why, cap, "malformed_outcome_record_%zu", reader->record);
    else
        (void)snprintf(why, cap, "outcomes_read_failed_errno_%d", error);
}

static enum dl_history_result dl_history_read_result(const char *path,
    bool (*visit)(const struct dl_row *, void *), void *context,
    char *why, size_t why_cap)
{
    struct platform_positioned_file file;
    platform_positioned_file_init(&file);
    errno = 0;
    bool opened = platform_positioned_file_open(&file, path);
    if (!opened && errno == ENOENT) return DL_HISTORY_OK;
    struct dl_history_reader *reader = NULL;
    enum dl_history_result result = DL_HISTORY_FAILED;
    if (opened) {
        reader = zcl_calloc(1, sizeof(*reader), "dev.land.history");
        if (reader) {
            reader->visit = visit;
            reader->context = context;
            result = dl_history_stream(&file, reader);
        } else errno = ENOMEM;
    }
    int saved = errno ? errno : EIO;
    if (result != DL_HISTORY_OK)
        dl_history_failure_reason(result, reader, saved, why, why_cap);
    free(reader);
    platform_positioned_file_close(&file);
    if (result != DL_HISTORY_OK) errno = saved;
    return result;
}

bool dl_history_read(const char *path,
    bool (*visit)(const struct dl_row *, void *), void *context,
    char *why, size_t why_cap)
{
    return dl_history_read_result(path, visit, context, why, why_cap) == DL_HISTORY_OK;
}

struct dl_resume {
    struct json_value life;
    char prior[DL_LIFECYCLE_CAP];
    const char *worktree;
    long long seq;
};

static void dl_resume_observe(struct dl_resume *resume, const struct dl_row *row)
{
    if (!resume || !row->lifecycle[0] || row->seq <= resume->seq ||
        strcmp(row->worktree, resume->worktree)) return;
    struct json_value old = {0};
    struct json_value *life = &resume->life;
    const char *task = json_get_str(json_get(life, "task_id"));
    const char *previous = json_get_str(json_get(life, "previous_attempt_id"));
    dl_life_read(row, &old);
    if ((*task && !strcmp(task, json_get_str(json_get(&old, "task_id")))) ||
        (!*task && *previous && !strcmp(previous, json_get_str(json_get(&old, "attempt_id"))))) {
        const char *keys[] = {"claim_started_unix_us", "first_submitted_unix_us",
                              "first_started_unix_us", "claim_source_id", "task_id"};
        for (size_t i = 0; i < sizeof(keys)/sizeof(*keys); i++) {
            const struct json_value *v = json_get(&old, keys[i]);
            if (!v) continue;
            struct json_value *dest = json_get_mut(life, keys[i]);
            if (!dest) (void)json_push_kv(life, keys[i], v);
            else if (v->type == JSON_INT) json_set_int(dest, json_get_int(v));
            else json_set_str(dest, json_get_str(v));
        }
        memcpy(resume->prior, row->lifecycle, sizeof(resume->prior));
        resume->seq = row->seq;
    }
    json_free(&old);
}

static void dl_life_submit(struct dl_row *row, struct dl_resume *resume)
{
    struct json_value *life = &resume->life;
    struct json_value prior = {0};
    if (resume->prior[0] && json_read(&prior, resume->prior, strlen(resume->prior)))
        dl_life_advance(&prior, life, true);
    json_free(&prior);
    dl_life_time(life, "first_submitted_unix_us", platform_time_realtime_us());
    dl_life_id(life, row);
    dl_life_store(row, life);
    json_free(life);
}

#if defined(ZCL_TESTING)
static bool dl_retry_history_ok(const struct json_value *life)
{
    const struct json_value *past = json_get(life, "attempts");
    const struct json_value *prior = json_at(past, 1);
    return json_get_int(json_get(life, "retry_count")) == 3 &&
        !strcmp(json_get_str(json_get(json_at(past, 0), "retry_reason")), "push") &&
        !strcmp(json_get_str(json_get(prior, "attempt_id")), "1.2") &&
        json_get_int(json_get(prior, "attempt_started_unix_us")) > 0 &&
        json_get_int(json_get(prior, "attempt_finished_unix_us")) > 0 &&
        !strcmp(json_get_str(json_get(prior, "failure_dimension")), "host_load") &&
        !json_get(json_at(past, 2), "failure_dimension") &&
        !strcmp(json_get_str(json_get(json_at(past, 0), "failure_dimension")), "proof") &&
        !strcmp(json_get_str(json_get(prior, "retry_reason")), "host_load");
}

bool dl_lifecycle_codec_for_test(void)
{
    struct dl_row row = {.seq = 1, .attempt = 1, .dimension = "proof"};
    struct dl_resume resume = {.worktree = row.worktree};
    char wire[DL_LINE_CAP];
    size_t len = 0;
    if (!dl_encode_row(&row, wire, sizeof(wire), &len)) return false;
    dl_life_start(&row);
    dl_retry(&row, "push", true);
    dl_retry(&row, "host_load", false);
    if (row.dimension[0]) return false;
    dl_life_start(&row);
    dl_life_finish(&row, NULL);
    if (dl_encode_row(&row, wire, len + 1, NULL) ||
        !dl_encode_row(&row, wire, sizeof(wire), NULL) || !strstr(wire, "\"lifecycle\":")) return false;
    json_set_object(&resume.life);
    dl_life_text(&resume.life, "previous_attempt_id", "1.3");
    dl_resume_observe(&resume, &row);
    row.seq++;
    row.attempt = 1;
    dl_life_submit(&row, &resume);
    struct json_value life = {0};
    dl_life_read(&row, &life);
    bool ok = dl_retry_history_ok(&life);
    int64_t first = json_get_int(json_get(&life, "first_submitted_unix_us"));
    json_free(&life);
    for (int i = 0; i < 5; i++) dl_retry(&row, "host_load", true);
    dl_life_read(&row, &life);
    const struct json_value *past = json_get(&life, "attempts");
    ok = ok && past && past->num_children == 6 && first > 0 &&
        json_get_int(json_get(&life, "first_submitted_unix_us")) == first &&
        json_get_int(json_get(&life, "retry_count")) == 8 &&
        json_get_int(json_get(&life, "attempts_omitted")) == 2;
    json_free(&life);
    return ok;
}
#endif

struct dl_outcome_scan {
    struct dl_resume *resume;
    const struct dl_row *want;
    struct dl_row *found;
    bool *present;
    long long *high_water;
};

static bool dl_scan_outcome_row(const struct dl_row *row, void *context)
{
    struct dl_outcome_scan *s = context;
    dl_resume_observe(s->resume, row);
    if (row->seq > *s->high_water) *s->high_water = row->seq;
    if (!s->want || !dl_outcome_request_matches(row, s->want)) return true;
    if (!dl_outcome_inputs_match(row, s->want) || *s->present) return false;
    *s->present = true;
    if (s->found) *s->found = *row;
    return true;
}

/* Match the request identity during replay and recover the sequence high-water
 * mark. A valid suffix never excuses malformed earlier history. */
static bool dl_scan_outcomes(const struct dl_dirs *d, const struct dl_row *want,
                             struct dl_row *found, bool *present,
                             long long *high_water)
{
    char path[4096 + 32];
    if (!d || !present || !high_water) return false;
    *present = false;
    *high_water = 0;
    if (snprintf(path, sizeof(path), "%s/outcomes.jsonl", d->land) >=
        (int)sizeof(path)) return false;
    struct dl_outcome_scan scan = {NULL, want, found, present, high_water};
    return dl_history_read(path, dl_scan_outcome_row, &scan, NULL, 0);
}

static void dl_terminal_observe(struct dl_row *r)
{
    /* Observation after terminal state is known, before append. This is
     * neither child-exit time nor the append/fsync completion time. */
    r->terminal_recorded_at = 0;
    if (!dl_terminal_state(r->state)) return;
    int64_t now = platform_time_wall_unix();
    if (now > 0) r->terminal_recorded_at = (long long)now;
}

static bool dl_record_outcome(const struct dl_dirs *d, struct dl_row *r)
{
    char path[4096 + 32];
    struct dl_row prior;
    bool present = false;
    long long high_water = 0;
    if (!d || !r ||
        !dl_scan_outcomes(d, r, &prior, &present, &high_water) ||
        snprintf(path, sizeof(path), "%s/outcomes.jsonl", d->land) >=
            (int)sizeof(path))
        return false;
    if (!present && strcmp(r->state, "landed") == 0 && r->landed_at == 0)
        r->landed_at = (long long)platform_time_wall_unix();
    if (present)
        *r = prior;
    else {
        dl_terminal_observe(r);
        if (!r->fence_peer) dl_life_finish(r, NULL);
        if (
#if defined(ZCL_TESTING)
        (getenv("ZCL_LAND_TEST_REFUSE_OUTCOME_APPEND") &&
         getenv("ZCL_DEVLOOP_TEST_PROCESS")) ||
#endif
        !dl_write_row(path, r))
            return false;
    }
    /* Best effort and after the outcome is durable: only a row appended just
     * now is sensed, so a replay or a mail retry never adds a second line. */
    dl_objectives_snapshot(d, r, !present);
    return dl_outbox(d, r, "outcome");
}

/* ── commuting tickets: the named call site node2's leaf plugs into ─────
 *
 * A landing does not invalidate what commutes with it. node2 owns
 * dev.proof.tickets: a per-group ticket set saying which groups a proof may
 * legitimately skip because the change under test cannot affect them. This
 * is the ONE place that admission belongs — between "the base is fixed" and
 * "ask for the proof" — and it is deliberately a named function rather than
 * a comment, so the ticket leaf has an exact seam to land in and nothing
 * else in this file has to move.
 *
 * Until that leaf exists there is no ticket set on this host, so the answer
 * is "admit nothing", the proof runs whole, and the queue is merely slower
 * than it will be. Fail-closed: a missing ticket service must never be read
 * as a ticket that admits everything. */
static bool dl_tickets_admit(const struct dl_row *row, const char *base,
                             char *groups, size_t cap)
{
    (void)row;
    (void)base;
    if (groups && cap)
        groups[0] = '\0';
    return false;
}

/* ── the private landing worktree ──────────────────────────────────────── */

static bool dl_wt_ready(const char *wt)
{
    char marker[4096 + 16];
    struct stat st;
    if (!wt ||
        snprintf(marker, sizeof(marker), "%s/.git", wt) >=
            (int)sizeof(marker))
        return false;
    return stat(marker, &st) == 0;
}

/* Whether THIS worktree's own git config already points at an installed
 * hook set. Worktree config (`git config --worktree`) is per-worktree, not
 * shared with the checkout that spawned it, so `git worktree add` alone
 * leaves a brand-new worktree naked even when the source checkout has hooks
 * armed — the landing loop must arm this one itself.
 *
 * A nonempty core.hooksPath is not proof of anything: it can point at a
 * directory that was never populated (a stale config, a test rig, an
 * operator typo), and git silently treats a missing or non-executable
 * pre-push as "no hook" rather than an error — the exact failure mode this
 * leaf's whole contract forbids ("no --no-verify: it goes through the
 * installed pre-push hook like any other push"). So this checks the actual
 * file, not just the setting that names it. */
static bool dl_wt_hooks_ready(const char *wt)
{
    char out[DL_GIT_CAP], hook[4096 + 16];
    const char *args[] = { "config", "--worktree", "--get",
                           "core.hooksPath", NULL };
    struct stat st;
    if (dl_git(wt, args, out, sizeof(out), DL_GIT_TIMEOUT_MS) != 0)
        return false;
    dl_trim(out);
    if (out[0] == '\0')
        return false;
    if (out[0] == '/') {
        if (snprintf(hook, sizeof(hook), "%s/pre-push", out) >=
            (int)sizeof(hook))
            return false;
    } else {
        if (!wt ||
            snprintf(hook, sizeof(hook), "%s/%s/pre-push", wt, out) >=
                (int)sizeof(hook))
            return false;
    }
    return stat(hook, &st) == 0 && S_ISREG(st.st_mode) &&
          access(hook, X_OK) == 0;
}

/* Test-only escape hatch: a throwaway git rig (bare origin + clone, no
 * checkout of this repository) carries no Makefile to run `make
 * install-hooks` in. Tests point this at a fixture hooks directory holding
 * a real executable `pre-push` instead of invoking `make`. Never read
 * outside a test process — dlx_isolate()/dlx_restore() in test_dev_land.c
 * set and clear it the same way they do ZCL_LAND_PROOF_STUB. */
static const char *dl_hooks_stub_dir(void)
{
#if defined(ZCL_TESTING)
    const char *s = getenv("ZCL_LAND_HOOKS_STUB_DIR");
    return s && s[0] ? s : NULL;
#else
    /* A leaked test env var must never turn an operator's production
     * binary's push into a fixture hook that admits anything. */
    return NULL;
#endif
}

/* Byte-for-byte equality of two existing regular files, so a refresh only
 * rewrites when the installed copy really drifted. Any read or size
 * mismatch is simply "not identical"; callers treat that as repair work,
 * never as a hard failure of its own. */
static bool dl_bytes_identical(const char *a, const char *b)
{
#if defined(_WIN32)
    (void)a; (void)b;
    return false;
#else
    FILE *fa = a ? fopen(a, "rb") : NULL;
    FILE *fb = b ? fopen(b, "rb") : NULL;
    char ba[65536], bb[65536];
    bool same = fa && fb;
    while (same) {
        size_t na = fread(ba, 1, sizeof ba, fa);
        size_t nb = fread(bb, 1, sizeof bb, fb);
        same = na == nb && memcmp(ba, bb, na) == 0;
        if (na < sizeof ba || nb < sizeof bb)
            break; /* EOF on at least one side; lengths already compared */
    }
    if (fa) {
        if (ferror(fa))
            same = false;
        (void)fclose(fa);
    }
    if (fb) {
        if (ferror(fb))
            same = false;
        (void)fclose(fb);
    }
    return same;
#endif
}

/* True when the installed hook copy matches the binary the worktree's own
 * build produced — the exact byte equality check-git-hooks-installed
 * demands of a proof generation. A worktree with no built binary yet
 * (a fixture, or a fresh clone before its first lint pass) has nothing
 * to drift from and counts as fresh. */
static bool dl_wt_hooks_fresh(const char *wt)
{
    char out[DL_GIT_CAP], bin[4096 + 96], installed[4096 + 16];
    const char *args[] = { "config", "--worktree", "--get",
                           "core.hooksPath", NULL };
    struct stat st;
    if (dl_git(wt, args, out, sizeof(out), DL_GIT_TIMEOUT_MS) != 0)
        return false;
    dl_trim(out);
    if (!out[0])
        return false;
    if (snprintf(bin, sizeof(bin), "%s/build/bin/z23-git-hook", wt) >=
            (int)sizeof(bin) ||
        stat(bin, &st) != 0 || !S_ISREG(st.st_mode))
        return true;
    if (out[0] == '/') {
        if (snprintf(installed, sizeof(installed), "%s/z23-git-hook",
                     out) >= (int)sizeof(installed))
            return false;
    } else {
        if (snprintf(installed, sizeof(installed), "%s/%s/z23-git-hook",
                     wt, out) >= (int)sizeof(installed))
            return false;
    }
    return dl_bytes_identical(bin, installed);
}

/* Arm this worktree's own pre-push hook so the push below is admitted, or
 * refused, the same way an operator's checkout would be: `make
 * install-hooks` writes a --worktree-scoped core.hooksPath, which `git
 * worktree add` never inherits on its own. This is not best-effort — an
 * unarmed worktree would make every push here silently equivalent to
 * `--no-verify`, which is exactly the fleet rule this leaf must not break. */
static bool dl_wt_hooks_ensure(const char *wt, char *why, size_t why_cap)
{
    const char *stub_dir = dl_hooks_stub_dir();
    char buf[DL_GIT_CAP];
    if (dl_wt_hooks_ready(wt) &&
        (stub_dir || dl_wt_hooks_fresh(wt)))
        return true;
    if (stub_dir) {
        const char *ext_args[] = { "config", "extensions.worktreeConfig",
                                   "true", NULL };
        const char *hook_args[] = { "config", "--worktree",
                                    "core.hooksPath", stub_dir, NULL };
        if (dl_git(wt, ext_args, NULL, 0, DL_GIT_TIMEOUT_MS) != 0 ||
            dl_git(wt, hook_args, NULL, 0, DL_GIT_TIMEOUT_MS) != 0) {
            (void)snprintf(why, why_cap, "%s",
                           "cannot arm the test hook stub");
            return false;
        }
        return true;
    }
    {
        const char *argv[] = { "make", "-C", wt, "install-hooks", NULL };
        int rc = zcl_spawn_capture(argv, buf, sizeof(buf),
                                   DL_LINT_TIMEOUT_MS);
        if (rc != 0 || !dl_wt_hooks_ready(wt)) {
            (void)snprintf(why, why_cap,
                           "make install-hooks failed in the landing "
                           "worktree: %.400s",
                           buf);
            return false;
        }
    }
    return true;
}

/* Create the landing worktree once from the submitting checkout, and reuse
 * it forever after. It is a git worktree, not a clone: it shares the object
 * database, so making one costs a checkout and no fetch. Every return that
 * hands back an existing or freshly created worktree also arms its hooks,
 * so the push phase always goes through the same pre-push admission an
 * operator's own checkout uses. */
static bool dl_wt_ensure(const struct dl_dirs *d, const struct dl_row *r,
                         char *why, size_t why_cap)
{
    const char *base_args[] = { "worktree", "add", "--detach", d->wt,
                                "origin/main", NULL };
    const char *head_args[] = { "worktree", "add", "--detach", d->wt,
                                "HEAD", NULL };
    if (!d || !r)
        return false;
    if (dl_wt_ready(d->wt))
        return dl_wt_hooks_ensure(d->wt, why, why_cap);
    if (!r->worktree[0] || !dl_worktree_ok(r->worktree)) {
        (void)snprintf(why, why_cap, "%s",
                       "source checkout unavailable or outside receiver policy; admission retained in outcomes");
        return false;
    }
    if (dl_git(r->worktree, base_args, NULL, 0, DL_GIT_TIMEOUT_MS) == 0 &&
        dl_wt_ready(d->wt))
        return dl_wt_hooks_ensure(d->wt, why, why_cap);
    if (dl_git(r->worktree, head_args, NULL, 0, DL_GIT_TIMEOUT_MS) == 0 &&
        dl_wt_ready(d->wt))
        return dl_wt_hooks_ensure(d->wt, why, why_cap);
    (void)snprintf(why, why_cap, "git worktree add %s failed", d->wt);
    return false;
}

/* ── failure triage ────────────────────────────────────────────────────── */

/* Host-load failures: the source-identity capture race and the timeouts.
 * These say nothing about the change under test, so they earn a retry; a
 * red dimension does not. */
static bool dl_host_load_failure(const char *text)
{
    static const char *const marks[] = {
        "exact source capture failed",
        "source identity",
        "PROOF_WAIT_TIMEOUT",
        "proof_wait_timeout",
        "Resource temporarily unavailable",
        "Cannot allocate memory",
        "timed out",
    };
    if (!text)
        return false;
    for (size_t i = 0; i < sizeof(marks) / sizeof(marks[0]); i++) {
        if (strstr(text, marks[i]))
            return true;
    }
    return false;
}

/* Copy `line` into `out` (cap bytes, NUL-terminated), replacing every
 * control byte (and DEL) with a space and truncating rather than growing.
 * dl_escape() expands a raw control byte other than \n/\r/\t into a 6-byte
 * "\u00XX" sequence, so a `detail` field dense with control bytes can grow
 * past e_detail's cap in dl_encode_row and make the whole row unpersistable.
 * Replacing them here — before they ever reach row->detail — keeps the
 * worst-case expansion in dl_escape to the 2x of a quote or backslash,
 * which always fits. */
static void dl_sanitize_copy(const char *line, char *out, size_t cap)
{
    size_t used = 0;
    if (!out || cap == 0)
        return;
    if (!line) {
        out[0] = '\0';
        return;
    }
    for (const unsigned char *p = (const unsigned char *)line;
         *p && used + 1 < cap; p++)
        out[used++] = (*p < 0x20 || *p == 0x7f) ? ' ' : (char)*p;
    out[used] = '\0';
}

static bool dl_actionable_strong(const char *s)
{
    return strncmp(s, "FAIL", 4) == 0 || strstr(s, ": FAIL") ||
           strstr(s, ": error:") || strstr(s, "fatal error:") ||
           strstr(s, "undefined reference");
}

static bool dl_actionable_compile(const char *s)
{
    return strstr(s, " -c ") &&
           (strstr(s, "zcc ") || strstr(s, "clang ") || strstr(s, "gcc ") ||
            strncmp(s, "cc ", 3) == 0);
}

static bool dl_actionable_pass(const char *s)
{
    return strncmp(s, "PASS", 4) == 0 && (s[4] == '\0' || strchr(" \t\r", s[4]));
}

/* A line that records what the gate observed, not a second failure. */
static bool dl_gate_observation(const char *s)
{
    return strstr(s, "observed") || strstr(s, "exit status") ||
           strstr(s, "exit=") || strstr(s, "response body") ||
           strstr(s, "actual=") || strstr(s, "expected");
}

/* The failure line, then up to four observed-evidence lines that follow it.
 * A later strong failure does not replace the first one. A weak needle stays
 * provisional until a strong line resets the window. */
struct dl_gate_window {
    char *out;
    size_t cap;
    size_t used;
    unsigned follows;
    bool locked;
    bool open;
    bool have;
};

static void dl_gate_window_init(struct dl_gate_window *w, char *out, size_t cap)
{
    w->out = out;
    w->cap = cap;
    w->used = 0;
    w->follows = 0;
    w->locked = false;
    w->open = false;
    w->have = false;
    if (out && cap)
        out[0] = '\0';
}

static void dl_gate_window_clear(struct dl_gate_window *w)
{
    w->used = 0;
    w->follows = 0;
    w->locked = false;
    w->open = false;
    w->have = false;
    if (w->out && w->cap)
        w->out[0] = '\0';
}

static bool dl_gate_window_add(struct dl_gate_window *w, const char *line)
{
    char clean[4096];
    size_t n, room, take;
    if (!w->out || w->cap < 2)
        return false;
    dl_sanitize_copy(line, clean, sizeof(clean));
    n = strlen(clean);
    room = w->cap - 1 - w->used;
    if (w->used) {
        if (room < 2)
            return false;
        w->out[w->used++] = '\n';
        room--;
    }
    take = n < room ? n : room;
    while (take > 0 && ((unsigned char)clean[take] & 0xC0) == 0x80)
        take--;
    memcpy(w->out + w->used, clean, take);
    w->used += take;
    w->out[w->used] = '\0';
    return take == n;
}

static bool dl_gate_window_skip(const char *result)
{
    return result[0] == '\0' || dl_actionable_pass(result) ||
           dl_actionable_compile(result);
}

static void dl_gate_window_lock(struct dl_gate_window *w, const char *line)
{
    if (w->locked) {
        w->open = false;
        return;
    }
    dl_gate_window_clear(w);
    w->locked = true;
    w->open = true;
    w->have = true;
    (void)dl_gate_window_add(w, line);
}

static void dl_gate_window_follow(struct dl_gate_window *w, const char *result,
                                  const char *line)
{
    if (!w->open || w->follows >= 4 || !dl_gate_observation(result) ||
        !dl_gate_window_add(w, line))
        w->open = false;
    else
        w->follows++;
}

static bool dl_gate_window_needle(const char *line)
{
    static const char *const needles[] = {
        "FAIL", "fail", "error:", "Error", "ERROR", "undefined reference",
        "refused", "assert", "cannot execute", "No such file or directory",
    };
    for (size_t i = 0; i < sizeof(needles) / sizeof(needles[0]); i++)
        if (strstr(line, needles[i]))
            return true;
    return false;
}

static void dl_gate_window_line(struct dl_gate_window *w, char *line)
{
    const char *result;
    if (!w || !line)
        return;
    dl_trim_suffix(line, "\n\r");
    result = line + strspn(line, " \t\r");
    if (dl_gate_window_skip(result))
        return;
    if (dl_actionable_strong(result)) {
        dl_gate_window_lock(w, line);
        return;
    }
    if (w->have) {
        dl_gate_window_follow(w, result, line);
        return;
    }
    if (!dl_gate_window_needle(line))
        return;
    w->have = true;
    w->open = true;
    (void)dl_gate_window_add(w, line);
}

/* The first line a person can act on, plus the observed-evidence lines that
 * follow it. A tail is not an answer; this is. */
static void dl_first_actionable(const char *text, char *out, size_t cap)
{
    struct dl_gate_window w;
    char *copy, *save = NULL, *line;
    size_t len;
    dl_gate_window_init(&w, out, cap);
    if (!text || !out || cap == 0)
        return;
    len = strlen(text) + 1;
    copy = (char *)zcl_malloc(len, "dev.land.triage");
    if (!copy)
        return;
    memcpy(copy, text, len);
    for (line = strtok_r(copy, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save))
        dl_gate_window_line(&w, line);
    free(copy);
}

#if defined(ZCL_TESTING)
void zcl_dev_land_test_first_actionable(const char *text, char *out, size_t cap);
void zcl_dev_land_test_first_actionable(const char *text, char *out, size_t cap)
{
    dl_first_actionable(text, out, cap);
}
#endif

/* ── the proof, through the existing dev.proof machinery ───────────────── */

enum dl_proof {
    DL_PROOF_MISSING = -3,
    DL_PROOF_UNAVAILABLE = -2,
    DL_PROOF_FAILED = -1,
    DL_PROOF_PENDING = 0,
    DL_PROOF_PASSED = 1,
};

/* The test-only proof stub. A test that ran a REAL 15-minute proof would not
 * be a test of this queue, so the stub replaces the proof and nothing else:
 * every rebase, push, row and lock below is the production path. */
static const char *dl_stub(void)
{
#if defined(ZCL_TESTING)
    const char *s = getenv("ZCL_LAND_PROOF_STUB");
    return s && s[0] ? s : NULL;
#else
    /* The development binary lands real code: a leaked test env var must
     * never turn its step into an evidence-free "pass" pushed to main, so
     * only the test build reads the stub. Neither a production nor a
     * development binary can be told to skip a proof. */
    return NULL;
#endif
}

/* The train module asks only whether the proof is stubbed (tests). */
bool dl_stubbed(void)
{
    return dl_stub() != NULL;
}

/* The queued pair is already durable. Any worker with this checkout can run
 * the existing one-pair foreground proof, then a later land step consumes
 * its signed receipt. Keep the exact input in the row detail so losing the
 * originating process does not lose the next action. */
static void dl_proof_step_detail(const char *wt, const char *local,
                                 const char *base, char *detail, size_t cap)
{
    (void)wt;
    int n = snprintf(detail, cap,
        "dev proof step --local_commit=%s --remote_base=%s; "
        "root=dev land status in_flight.proof_step.root",
        local, base);
    if (n < 0 || (size_t)n >= cap)
        (void)snprintf(detail, cap,
                       "proof pending; exact step exceeds row detail budget");
}

#ifdef ZCL_DEV_BUILD
static void dl_proof_status_detail(const struct zcl_dev_proof_status *status,
                                   const char *wt, const char *local,
                                   const char *base, char *detail, size_t cap)
{
    const char *arm = getenv("ZCL_LAND_START_PROOF_WATCHER");
    if ((status->state == ZCL_DEV_PROOF_STATE_MISSING ||
         (status->state == ZCL_DEV_PROOF_STATE_RUNNING &&
          status->worker_id == 0)) &&
        !zcl_native_dev_loop_proof_queue_ready(wt) &&
        !(arm && strcmp(arm, "1") == 0)) {
        dl_proof_step_detail(wt, local, base, detail, cap);
        return;
    }
    (void)snprintf(detail, cap, "%s",
                   status->detail[0] ? status->detail
                                     : zcl_dev_proof_state_name(status->state));
}
#endif

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
/* A one-shot service owns its cgroup only until the step returns. Launch
 * the existing watcher through host admission so its verification lifetime
 * belongs to the development scope, not that completed service beat.
 * Preparation stays in its original containment. A bounded admission wait
 * or unknown readiness leaves the same exact proof request pending. */
#if defined(__linux__)
static void dl_watcher_launch_scheduled(const char *wt, const char *scheduler,
    bool (*is_ready)(const char *), char *detail, size_t cap)
{
    char image[PATH_MAX], input[PATH_MAX * 2 + 128];
    char output[4096];
    if (!os_proc_exe_path(image, sizeof(image))) {
        (void)snprintf(detail, cap, "proof_watcher_admission_unavailable: paths");
        return;
    }
    struct json_value request;
    json_init(&request); json_set_object(&request);
    bool ok = json_push_kv_str(&request, "root", wt) &&
        json_push_kv_str(&request, "mode", "verify");
    size_t len = ok ? json_write(&request, NULL, 0) : 0;
    ok = ok && len > 0 && len < sizeof(input) - 8;
    if (ok) {
        memcpy(input, "--input=", 8);
        ok = json_write(&request, input + 8, sizeof(input) - 8) == len;
    }
    json_free(&request);
    if (!ok) {
        (void)snprintf(detail, cap, "proof_watcher_admission_unavailable: input");
        return;
    }
    const char *argv[] = { scheduler, "--wait", "--project", "z23", image,
        "dev", "loop", "ensure", input, NULL };
    int rc = zcl_spawn_capture(argv, output, sizeof(output), 10000);
    /* Exit success alone is not evidence that the singleton is ready.
     * Conversely, an observer timeout does not prove that launch failed. */
    if (is_ready && is_ready(wt))
        (void)snprintf(detail, cap, "resident_proof_watcher_ready");
    else
        (void)snprintf(detail, cap,
            "proof_watcher_admission_deferred: exit=%d; readiness_unconfirmed", rc);
}
#if defined(ZCL_TESTING)
void zcl_native_dev_land_test_watcher_launch(const char *wt,
    const char *scheduler, char *detail, size_t cap)
{
    dl_watcher_launch_scheduled(wt, scheduler, NULL, detail, cap);
}
#endif
#if defined(ZCL_DEV_BUILD)
static void dl_watcher_kick_scheduled(const char *wt, char *detail, size_t cap)
{
    char scheduler[PATH_MAX];
    const char *home = getenv("HOME");
    int n = home ? snprintf(scheduler, sizeof(scheduler), "%s/bin/devbuild",
                            home) : -1;
    if (n <= 0 || (size_t)n >= sizeof(scheduler)) {
        (void)snprintf(detail, cap, "proof_watcher_admission_unavailable: paths");
        return;
    }
    dl_watcher_launch_scheduled(wt, scheduler,
        zcl_native_dev_loop_proof_queue_ready, detail, cap);
}
#endif
#endif
#endif

#ifdef ZCL_DEV_BUILD
/* A proof request is durable before a worker claims it. An unarmed landing
 * names the exact dev.proof.step input so another worker can take it. Only an
 * operator's explicit ZCL_LAND_START_PROOF_WATCHER=1 choice starts the
 * resident verify watcher here.
 *
 * The non-Linux path reaches dev.loop's internal async-start entry point THROUGH a local
 * function-pointer variable, never by calling it by name, for the same
 * reason native_vault_command.c's vault_dispatch() calls target->handler(...)
 * instead of naming the routed leaf's handler directly: a literal
 * `zcl_native_handle_dev_loop_start_async(&req, &reply)` call site here
 * makes tools/lint/lintc/gate_command_input_keys_run.c's call-graph closure walk
 * INTO that function's real callee, dev_loop_ensure() (native_dev_command.c),
 * which genuinely reads "root"/"mode" off ITS OWN request — and the closure
 * has no notion of which struct instance a callee reads, only that the
 * call graph reaches it, so it folds those reads up into whichever leaf's
 * handler reached them by name. That handler here is
 * zcl_native_handle_dev_land, so a named call previously made "root"/"mode"
 * look like part of dev.land's real, caller-facing input contract, when no
 * caller of `dev land` ever supplies either: kick_input is built entirely
 * from `wt` (this function's own parameter) and the literal "verify", never
 * from dev.land's own request. Routing through a function pointer breaks
 * that false edge exactly like vault_dispatch's target->handler(...) does,
 * without needing dev.loop.start.async to be its own registered leaf (it
 * isn't one — it is an internal, unregistered wrapper around the real
 * dev.loop.ensure handler, used only by in-process callers that want the
 * non-blocking, wait_ready=false variant). */
#if defined(__linux__)
static void dl_watcher_kick(const char *wt, char *detail, size_t cap)
{
    if (wt && wt[0] && !zcl_native_dev_loop_proof_queue_ready(wt))
        dl_watcher_kick_scheduled(wt, detail, cap);
}
#else
static void dl_watcher_kick(const char *wt, char *detail, size_t cap)
{
    struct json_value kick_input;
    struct zcl_command_request req;
    struct zcl_command_reply reply;
    const char *err, *mode;
    const struct json_value *mode_v;
    zcl_command_handler_fn start_watcher = zcl_native_handle_dev_loop_start_async;

    if (!wt || !wt[0] || zcl_native_dev_loop_proof_queue_ready(wt))
        return;
    json_init(&kick_input);
    json_set_object(&kick_input);
    memset(&req, 0, sizeof(req));
    zcl_command_reply_init(&reply, "zcl.dev_loop_status.v1");
    if (json_push_kv_str(&kick_input, "root", wt) &&
        json_push_kv_str(&kick_input, "mode", "verify")) {
        req.input = &kick_input;
        start_watcher(&req, &reply);
        if (reply.exit_code == ZCL_COMMAND_EXIT_OK) {
            (void)snprintf(detail, cap, "%s",
                           "resident_proof_watcher_started");
        } else if (strcmp(reply.error.code, "WATCHER_MODE_MISMATCH") == 0) {
            mode_v = json_get(&reply.data, "mode");
            mode = (mode_v && mode_v->type == JSON_STR)
                       ? json_get_str(mode_v) : "";
            (void)snprintf(detail, cap,
                           "resident_proof_watcher_mode_mismatch: %s",
                           mode && mode[0] ? mode : "unknown");
        } else {
            err = reply.error.message[0] ? reply.error.message
                : (reply.error.evidence[0] ? reply.error.evidence
                                           : "start_failed");
            (void)snprintf(detail, cap,
                           "resident_proof_watcher_absent: %s", err);
        }
    } else {
        (void)snprintf(detail, cap, "%s",
                       "resident_proof_watcher_absent: request_alloc");
    }
    zcl_command_reply_free(&reply);
    json_free(&kick_input);
}
#endif
#endif

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
/* A land row is a fresh submission. The proof layer's ensure keeps a settled
 * `.failed` marker for the exact (local, base) pair on purpose (it never
 * respends a worker on its own), so a resubmission of a pair whose last
 * attempt failed used to read that stale failure back and fail at once
 * (seqs 724 and 726, head_changed_during_proof). Queue one fresh attempt
 * instead. zcl_dev_proof_retry archives the failed attempt's record beside
 * its logs (failure.txt) and refuses while a request, lease or worker is
 * live, so an identical in-flight retry is never queued twice. Returns true
 * with `note` naming the kept evidence when a fresh attempt was queued. */
static bool dl_proof_requeue_failed(const char *wt, const char *local,
                                    const char *base, char *note, size_t cap)
{
    struct zcl_dev_proof_status prior = {0}, again = {0};
    if (!zcl_dev_proof_status_read(wt, local, base, &prior) ||
        prior.state != ZCL_DEV_PROOF_STATE_FAILED)
        return false;
    if (!zcl_dev_proof_retry(wt, local, base, &again)) {
        (void)snprintf(note, cap, "prior proof failure kept, retry refused: %.160s",
                       again.detail);
        return false;
    }
    (void)snprintf(note, cap,
                   "fresh proof queued; prior failure kept as evidence: %.160s",
                   prior.detail);
    return true;
}
#endif

/* The stub arm of dl_proof_request: always pending. */
static enum dl_proof dl_proof_request_stub(const char *stub, const char *wt,
                                           const char *local,
                                           const char *base, char *detail,
                                           size_t cap)
{
#if defined(ZCL_TESTING)
    if (strcmp(stub, "unavailable") == 0) return DL_PROOF_UNAVAILABLE;
    /* "status" reads the settled state through the production reader, so it
     * also takes the production fresh-submission retry. */
    char note[256] = "";
    if (strcmp(stub, "status") == 0)
        (void)dl_proof_requeue_failed(wt, local, base, note, sizeof(note));
    if (note[0]) {
        (void)snprintf(detail, cap, "%s", note);
        return DL_PROOF_PENDING;
    }
#endif
    if (strcmp(stub, "watcher_absent") == 0)
        (void)snprintf(detail, cap, "%s", "resident_proof_watcher_absent");
    else if (strcmp(stub, "manual") == 0)
        dl_proof_step_detail(wt, local, base, detail, cap);
    else
        (void)snprintf(detail, cap, "proof stub: %s", stub);
    return DL_PROOF_PENDING;
}

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
static void dl_failure_capture(struct dl_row *row, const struct zcl_dev_proof_status *status);
#endif

static enum dl_proof dl_proof_request(const char *wt, const char *local,
                                      const char *base, char *detail,
                                      size_t cap, struct dl_row *bound_row)
{
    const char *stub = dl_stub();
    char note[256] = "";
    (void)note;
    if (bound_row) memset(&bound_row->failed_proof, 0, sizeof(bound_row->failed_proof));
    if (detail && cap)
        detail[0] = '\0';
    if (stub)
        return dl_proof_request_stub(stub, wt, local, base, detail, cap);
#ifdef ZCL_DEV_BUILD
    {
        struct zcl_dev_proof_status status = {0};
        (void)dl_proof_requeue_failed(wt, local, base, note, sizeof(note));
        bool ensured = zcl_dev_proof_ensure(wt, local, base, &status);
        if (bound_row) dl_failure_capture(bound_row, &status);
        if (!ensured) {
            (void)snprintf(detail, cap, "%s",
                           status.detail[0] ? status.detail
                                            : "proof_ensure_failed");
            return DL_PROOF_FAILED;
        }
        (void)snprintf(detail, cap, "%s%s%s", note, note[0] ? "; " : "",
                       status.detail[0] ? status.detail : "proof requested");
        if (status.state == ZCL_DEV_PROOF_STATE_PASSED)
            return DL_PROOF_PASSED;
        if (status.state == ZCL_DEV_PROOF_STATE_FAILED)
            return DL_PROOF_FAILED;
        if (!zcl_native_dev_loop_proof_queue_ready(wt)) {
            const char *arm = getenv("ZCL_LAND_START_PROOF_WATCHER");
            if (arm && strcmp(arm, "1") == 0)
                dl_watcher_kick(wt, detail, cap);
            else
                dl_proof_step_detail(wt, local, base, detail, cap);
        }
        return DL_PROOF_PENDING;
    }
#else
    (void)wt;
    (void)local;
    (void)base;
    (void)snprintf(detail, cap, "%s",
                   "exact proofs need the dev binary (make dev-bin)");
    return DL_PROOF_UNAVAILABLE;
#endif
}

/* How long a queued, never-claimed proof request may read as an ordinary
 * pending state before the land status names its idleness. Default 15
 * minutes (a claim follows a healthy resident within seconds); tests lower
 * it through the environment the same way other bounds are forced. */
static int64_t dl_proof_idle_bound_s(void)
{
    const char *forced = getenv("ZCL_LAND_PROOF_IDLE_SEC");
    if (forced && forced[0]) {
        long parsed = strtol(forced, NULL, 10);
        if (parsed >= 0)
            return (int64_t)parsed;
    }
    return 900;
}

/* Append the named-idleness note to a pending detail when the unclaimed
 * request's age crosses the idle bound. Split out so the land-side unit
 * seam can exercise exactly this judgment hermetically. */
[[maybe_unused]] static void dl_proof_idle_note_append(int64_t age_s, char *detail, size_t cap)
{
    if (age_s < dl_proof_idle_bound_s())
        return;
    char idle[96];
    int wrote = snprintf(idle, sizeof(idle),
                         "; proof_request_idle_age_s=%lld "
                         "(no worker has claimed the queued request)",
                         (long long)age_s);
    if (wrote <= 0 || detail == NULL || detail[0] == '\0')
        return;
    size_t used = strlen(detail);
    if (used + 1 >= cap)
        return;
    size_t room = cap - used - 1;
    size_t add = (size_t)wrote < room ? (size_t)wrote : room;
    memcpy(detail + used, idle, add);
    detail[used + add] = '\0';
}

#if defined(ZCL_TESTING)
/* Hermetic seam for test_dev_land: the same judgment dl_proof_read applies
 * to a real status, without needing a resident watcher in a fixture rig. */
bool zcl_native_dev_land_test_idle_note(int64_t age_s, char *detail,
                                        size_t cap)
{
    size_t before = detail ? strlen(detail) : 0;
    dl_proof_idle_note_append(age_s, detail, cap);
    return detail ? strlen(detail) > before : false;
}

int64_t zcl_native_dev_land_test_idle_bound(void)
{
    return dl_proof_idle_bound_s();
}
#endif

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
/* The land verdict a settled proof status maps to. A failure names its
 * settled reason as the dimension, exactly as it always has. */
static enum dl_proof dl_proof_status_map(
    const struct zcl_dev_proof_status *status, char *dimension,
    size_t dim_cap)
{
    switch (status->state) {
    case ZCL_DEV_PROOF_STATE_PASSED:
        return DL_PROOF_PASSED;
    case ZCL_DEV_PROOF_STATE_FAILED:
        (void)snprintf(dimension, dim_cap, "%s",
                       status->detail[0] ? status->detail : "proof");
        return DL_PROOF_FAILED;
    case ZCL_DEV_PROOF_STATE_INVALID:
        return DL_PROOF_UNAVAILABLE;
    case ZCL_DEV_PROOF_STATE_NO_VERDICT:
        (void)snprintf(dimension, dim_cap, "%s", "proof_no_verdict");
        return DL_PROOF_PENDING;
    case ZCL_DEV_PROOF_STATE_MISSING:
        return DL_PROOF_MISSING;
    default:
        return DL_PROOF_PENDING;
    }
}
#endif

/* Stub "status": the proof itself is not run, but its settled state is
 * read through the production status reader, so a test can plant a real
 * attempt's failure record and watch the queue consume it. */
static enum dl_proof dl_proof_stub_status(const char *wt, const char *local,
                                          const char *base, char *dimension,
                                          size_t dim_cap, char *detail,
                                          size_t cap)
{
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
    struct zcl_dev_proof_status status = {0};
    if (!zcl_dev_proof_status_read(wt, local, base, &status)) {
        (void)snprintf(detail, cap, "%s",
                       status.detail[0] ? status.detail
                                        : "proof_status_unreadable");
        return DL_PROOF_FAILED;
    }
    (void)snprintf(detail, cap, "%s",
                   status.detail[0] ? status.detail
                                    : zcl_dev_proof_state_name(status.state));
    return dl_proof_status_map(&status, dimension, dim_cap);
#else
    (void)wt;
    (void)local;
    (void)base;
    (void)dimension;
    (void)dim_cap;
    (void)snprintf(detail, cap, "%s", "proof stub: status unavailable");
    return DL_PROOF_UNAVAILABLE;
#endif
}

#if defined(ZCL_TESTING)
/* Test seam for the producer recovery: the stand-in "rebuild" appends one
 * byte to a counter under the isolated state root, and the stubs below read
 * it. Production never compiles this. */
static bool dl_producer_stub_path(char *path, size_t cap)
{
    const char *state = getenv("XDG_STATE_HOME");
    return state && state[0] &&
           snprintf(path, cap, "%s/producer-recovery-count", state) <
               (int)cap;
}

static long dl_producer_stub_runs(void)
{
    char path[PATH_MAX];
    struct stat st;
    if (!dl_producer_stub_path(path, sizeof(path)) || stat(path, &st) != 0)
        return 0;
    return (long)st.st_size;
}

static bool dl_producer_stub_record(void)
{
    char path[PATH_MAX];
    FILE *f = dl_producer_stub_path(path, sizeof(path))
                  ? fopen(path, "ab") : NULL;
    if (!f)
        return false;
    bool ok = fputc('x', f) != EOF;
    return fclose(f) == 0 && ok;
}

/* Only the testing-only producer stubs skip the rebuild. */
static bool dl_producer_stub_active(void)
{
    const char *stub = dl_stub();
    return stub && strncmp(stub, "producer_stale", 14) == 0;
}

/* "producer_stale" always refuses with the producer-source detail;
 * "producer_stale_once" refuses until one recovery has run, then passes.
 * The "_nv" forms present the same refusal as a NO_VERDICT (pending) status,
 * the way the proof status reader classifies an exact-match record.
 * "producer_stale_text" is a RUNNING (pending) status whose detail merely
 * contains the producer-stale text. "no_verdict_other" is a NO_VERDICT whose
 * detail is not producer-stale. "producer_host_load" is a host-load failure. */
static bool dl_proof_stub_producer(const char *stub, enum dl_proof *out,
                                   char *dimension, size_t dim_cap,
                                   char *detail, size_t cap)
{
    bool nv = strncmp(stub, "producer_stale_nv", 17) == 0;
    bool once = strstr(stub, "_once") != NULL;
    bool other = strcmp(stub, "no_verdict_other") == 0;
    bool unavailable = strstr(stub, "_nv_unavailable") != NULL;
    if (strcmp(stub, "producer_host_load") == 0) {
        (void)snprintf(dimension, dim_cap, "test");
        (void)snprintf(detail, cap, "proof stub: timed out");
        *out = DL_PROOF_FAILED;
        return true;
    }
    if (strcmp(stub, "producer_stale_text") == 0) {
        (void)snprintf(detail, cap, "%s",
                       "background_verification_running: "
                       "proof_producer_source_mismatch");
        *out = DL_PROOF_PENDING;
        return true;
    }
    if (!nv && !other && strncmp(stub, "producer_stale", 14) != 0)
        return false;
    if (once && dl_producer_stub_runs() > 0) {
        (void)snprintf(detail, cap, "proof stub: pass");
        *out = DL_PROOF_PASSED;
        return true;
    }
    const char *refusal = "proof_producer_source_mismatch";
    if (other) refusal = "proof_unclassified_no_verdict";
    else if (unavailable) refusal = "proof_producer_source_id_unavailable";
    (void)snprintf(detail, cap, "%s", refusal);
    (void)snprintf(dimension, dim_cap, "%s",
                   nv || other ? "proof_no_verdict" : detail);
    *out = nv || other ? DL_PROOF_PENDING : DL_PROOF_FAILED;
    return true;
}
#endif

static enum dl_proof dl_proof_stub_read(const char *stub, const char *wt,
                                        const char *local, const char *base,
                                        char *dimension, size_t dim_cap,
                                        char *detail, size_t cap)
{
#if defined(ZCL_TESTING)
    enum dl_proof produced;
    if (dl_proof_stub_producer(stub, &produced, dimension, dim_cap, detail,
                               cap))
        return produced;
    int red = dlrb_stub_read(stub, wt, local, dimension, dim_cap, detail, cap);
    if (red)
        return red == 1 ? DL_PROOF_PASSED : DL_PROOF_FAILED;
#endif
    if (strcmp(stub, "status") == 0)
        return dl_proof_stub_status(wt, local, base, dimension, dim_cap,
                                    detail, cap);
    if (strcmp(stub, "pass") == 0) {
        (void)snprintf(detail, cap, "proof stub: pass");
        return DL_PROOF_PASSED;
    }
    if (strcmp(stub, "fail") == 0) {
        (void)snprintf(dimension, dim_cap, "lint");
        (void)snprintf(detail, cap, "proof stub: fail");
        return DL_PROOF_FAILED;
    }
    #if defined(ZCL_TESTING)
    if (strcmp(stub, "unavailable") == 0) return DL_PROOF_UNAVAILABLE;
#endif
    if (strcmp(stub, "missing") == 0) {
        (void)snprintf(detail, cap, "%s", "proof worker lost its request");
        return DL_PROOF_MISSING;
    }
    if (strcmp(stub, "cancelled") == 0) {
        /* The settled text a requester signal leaves (seq 48's shape). */
        (void)snprintf(dimension, dim_cap, "test");
        (void)snprintf(detail, cap, "%s",
                       "child_proof_cancelled_test_budget_ms_3600000_"
                       "elapsed_ms_215489_idle_ms_213923");
        return DL_PROOF_FAILED;
    }
#if defined(ZCL_TESTING)
    /* A queued, never-claimed request of the given age, judged by the same
     * idle-bound helper dl_proof_read applies to a real status. */
    if (strcmp(stub, "idle_unclaimed") == 0 || strcmp(stub, "idle_fresh") == 0) {
        (void)snprintf(detail, cap, "%s", "resident_proof_request_queued");
        dl_proof_idle_note_append(strcmp(stub, "idle_fresh") == 0 ? 5 : 3219,
                                  detail, cap);
        return DL_PROOF_PENDING;
    }
#endif
    if (strcmp(stub, "watcher_absent") == 0)
        (void)snprintf(detail, cap, "%s", "resident_proof_watcher_absent");
    else if (strcmp(stub, "manual") == 0)
        dl_proof_step_detail(wt, local, base, detail, cap);
    else
        (void)snprintf(detail, cap, "proof stub: %s", stub);
    return DL_PROOF_PENDING;
}

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
static void dl_failure_capture(struct dl_row *row, const struct zcl_dev_proof_status *status)
{
    if (status->proof_attempt_id[0] && !strcmp(row->local, status->local_commit) &&
        !strcmp(row->base, status->remote_base)) {
        struct json_value life = {0};
        dl_life_read(row, &life);
        dl_life_text(&life, "proof_attempt_id", status->proof_attempt_id);
        dl_life_store(row, &life);
        json_free(&life);
    }
    memset(&row->failed_proof, 0, sizeof(row->failed_proof));
    if (status->state != ZCL_DEV_PROOF_STATE_FAILED || !status->failure_identity.valid ||
        strcmp(row->local, status->local_commit) || strcmp(row->base, status->remote_base)) return;
    const struct zcl_dev_proof_failure_identity *id = &status->failure_identity;
    memcpy(row->failed_proof.root, id->canonical_root, sizeof(row->failed_proof.root));
    memcpy(row->failed_proof.attempt, id->attempt, sizeof(row->failed_proof.attempt));
    memcpy(row->failed_proof.request, id->request_sha3, sizeof(row->failed_proof.request));
    memcpy(row->failed_proof.archive, id->archive_sha3, sizeof(row->failed_proof.archive));
    if (!dl_failure_shape(row)) memset(&row->failed_proof, 0, sizeof(row->failed_proof));
}
#endif

#if defined(ZCL_TESTING)
/* Hermetic composition: actual status snapshot -> production capture/codec.
 * No proof execution, lease, or post-hoc archive selection. */
bool zcl_native_dev_land_test_failure_capture(const char *root, const char *local,
    const char *base, bool reset, char *out, size_t cap)
{
    struct dl_row row = {.seq = 1, .priority_seq = 1, .attempt = 1};
    struct zcl_dev_proof_status status = {0};
    if (!zcl_dev_proof_status_read(root, local, base, &status)) return false;
    (void)snprintf(row.tip, sizeof(row.tip), "%s", local);
    (void)snprintf(row.local, sizeof(row.local), "%s", local);
    (void)snprintf(row.base, sizeof(row.base), "%s", base);
    (void)snprintf(row.state, sizeof(row.state), "failed");
    dl_failure_capture(&row, &status);
    if (reset) {
        memset(&row.failed_proof, 0, sizeof(row.failed_proof));
        (void)snprintf(row.state, sizeof(row.state), "queued");
    }
    return dl_encode_row(&row, out, cap, NULL);
}

bool zcl_native_dev_land_test_failure_replay(const char *root, const char *line,
    char *out, size_t cap)
{
    struct dl_dirs d = {0}; struct dl_row row;
    if (!dl_parse_row(line, &row)) return false;
    (void)snprintf(d.root, sizeof(d.root), "%s", root);
    (void)snprintf(d.land, sizeof(d.land), "%s", root);
    (void)snprintf(d.wt, sizeof(d.wt), "%s", root);
    if (!dl_record_outcome(&d, &row)) return false;
    /* A later PASS/empty attribution cannot rewrite the first terminal row. */
    (void)snprintf(row.state, sizeof(row.state), "landed");
    memset(&row.failed_proof, 0, sizeof(row.failed_proof));
    return dl_record_outcome(&d, &row) && dl_encode_row(&row, out, cap, NULL);
}

/* Same real first-write/replay path with a changed candidate timestamp.
 * Fixture root has no mailbox and the harness supplies offline node inputs. */
bool zcl_native_dev_land_test_terminal_record(const char *root, const char *line,
    char *out, size_t cap)
{
    struct dl_dirs d = {0}; struct dl_row row;
    if (!dl_parse_row(line, &row)) return false;
    (void)snprintf(d.root, sizeof(d.root), "%s", root);
    (void)snprintf(d.land, sizeof(d.land), "%s", root);
    (void)snprintf(d.wt, sizeof(d.wt), "%s", root);
    if (!dl_record_outcome(&d, &row)) return false;
    long long original = row.terminal_recorded_at;
    row.terminal_recorded_at = 4102444800LL;
    return dl_record_outcome(&d, &row) && row.terminal_recorded_at == original &&
        dl_encode_row(&row, out, cap, NULL);
}
#endif

static enum dl_proof dl_proof_read(const char *wt, const char *local,
                                   const char *base, char *dimension,
                                   size_t dim_cap, char *detail, size_t cap, struct dl_row *bound_row)
{
    const char *stub = dl_stub();
    if (bound_row) memset(&bound_row->failed_proof, 0, sizeof(bound_row->failed_proof));
    if (detail && cap)
        detail[0] = '\0';
    if (dimension && dim_cap)
        dimension[0] = '\0';
    if (stub)
        return dl_proof_stub_read(stub, wt, local, base, dimension,
                                  dim_cap, detail, cap);
#ifdef ZCL_DEV_BUILD
    {
        struct zcl_dev_proof_status status = {0};
        if (!zcl_dev_proof_status_read(wt, local, base, &status)) {
            (void)snprintf(detail, cap, "%s",
                           status.detail[0] ? status.detail
                                            : "proof_status_unreadable");
            return DL_PROOF_FAILED;
        }
        dl_proof_status_detail(&status, wt, local, base, detail, cap);
        if (bound_row) dl_failure_capture(bound_row, &status);
        /* An unclaimed request that has sat past the idle bound is named,
         * not left as a bare "queued": a driver reading this status must
         * be able to tell "a worker is coming" from "nothing has consumed
         * this request for N seconds" — the difference between waiting
         * and investigating the resident. Observed live 2026-09-09/10: a
         * request sat 36 hours behind an alive-but-silent watcher while
         * every consumer read an ordinary "proving" state. */
        dl_proof_idle_note_append(status.request_age_s, detail, cap);
        return dl_proof_status_map(&status, dimension, dim_cap);
    }
#else
    (void)wt;
    (void)local;
    (void)base;
    (void)snprintf(detail, cap, "%s",
                   "exact proofs need the dev binary (make dev-bin)");
    return DL_PROOF_UNAVAILABLE;
#endif
}

/* Test-only escape hatch for the signature check below: a fixture repo may
 * carry no signing key. Same build-mode guard as dl_stub(): the test build
 * only, never the development binary that lands code. A leaked env var must
 * never let a binary queue an unsigned tip for push. */
static const char *dl_allow_unsigned(void)
{
#if defined(ZCL_TESTING)
    return getenv("ZCL_LAND_ALLOW_UNSIGNED");
#else
    return NULL;
#endif
}

/* ── submit ────────────────────────────────────────────────────────────── */

static bool dl_fence_reserve(const struct dl_dirs *d, long long *seq);
static bool dl_cancel_fence_guard(const struct dl_dirs *d, long long seq,
                                  struct zcl_command_reply *reply)
{
    if (!dl_fence_blocks(d, seq)) return false;
    dl_fail(reply, "FENCE_ACTIVE", "cancel",
             "a paired fence must be reconciled without ordinary cancellation", d->land);
    return true;
}

static bool dl_submit_next_seq(const struct dl_dirs *d,
                               const struct dl_row *rows, size_t nrows,
                               long long *seq, const char **why, struct dl_resume *resume)
{
    bool unused_present = false;
    long long high_water = 0;
    struct dl_outcome_scan scan = {resume, NULL, NULL, &unused_present, &high_water};
    char path[4096 + 32];
    if (snprintf(path, sizeof(path), "%s/outcomes.jsonl", d->land) >= (int)sizeof(path) ||
        !dl_history_read(path, dl_scan_outcome_row, &scan, NULL, 0) ||
        high_water == LLONG_MAX) {
        *why = "outcomes.jsonl unreadable, malformed, or exhausted";
        return false;
    }
    if (*seq <= high_water) *seq = high_water + 1;
    for (size_t i = 0; i < nrows; i++) {
        if (rows[i].seq == LLONG_MAX) {
            *why = "queue sequence exhausted";
            return false;
        }
        if (rows[i].seq >= *seq) *seq = rows[i].seq + 1;
    }
    if (!dl_fence_reserve(d, seq)) {
        *why = "fenced replacement journal malformed or sequence exhausted";
        return false;
    }
    return true;
}

/* Called with the queue lock held. A duplicate is either answered here or
 * refused until a durable terminal outcome has been replayed. */
static bool dl_submit_live_duplicate(const struct dl_dirs *d,
                                     const struct dl_row *rows, size_t nrows,
                                     const char *tip, const char *worktree,
                                     struct zcl_command_reply *reply)
{
    for (size_t i = 0; i < nrows; ++i) {
        if (strcmp(rows[i].tip, tip) != 0 ||
            strcmp(rows[i].worktree, worktree) != 0)
            continue;
        struct dl_row terminal;
        bool terminal_seen = false;
        long long high_water = 0;
        if (!dl_scan_outcomes(d, &rows[i], &terminal, &terminal_seen,
                              &high_water)) {
            dl_fail(reply, "QUEUE_READ_FAILED", "submit",
                    "cannot compare the live row with terminal history",
                    "outcomes.jsonl unreadable or malformed");
            return true;
        }
        if (terminal_seen) {
            dl_fail(reply, "TERMINAL_REPLAY_PENDING", "submit",
                    "the matching row has a durable terminal outcome awaiting queue replay",
                    "run dev land step, then resubmit if current-base work is still needed");
            return true;
        }
        (void)json_push_kv_str(&reply->data, "leaf", DL_LEAF);
        (void)json_push_kv_int(&reply->data, "seq", rows[i].seq);
        (void)json_push_kv_str(&reply->data, "tip", rows[i].tip);
        (void)json_push_kv_str(&reply->data, "state", rows[i].state);
        (void)json_push_kv_str(&reply->data, "phase", rows[i].phase);
        (void)dl_engine_refs_render(&reply->data, rows[i].engine_refs);
        (void)json_push_kv_bool(&reply->data, "deduplicated", true);
        reply->status = ZCL_COMMAND_STATUS_PASSED;
        reply->exit_code = 0;
        return true;
    }
    return false;
}

static void dl_submit_claim_diagnostic(struct zcl_command_reply *reply,
                                       const char *stage)
{
    if (!strcmp(reply->error.code, "CLAIM_OWNER_CONFLICT")) {
        (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action),
            "For your own guarded claim, release it with the same exclusive_owner before submit; "
            "otherwise coordinate with the claim holder.");
        return;
    }
    if (strcmp(reply->error.code, "CLAIM_OVERLAP")) return;
    for (size_t i = 0; i < reply->data.num_children; ++i) {
        if (!strcmp(reply->data.keys[i], "failure_facts") &&
            reply->data.children[i].type == JSON_OBJ) {
            (void)json_push_kv_str(&reply->data.children[i], "claim_check_stage", stage);
            return;
        }
    }
}

struct dl_queue_admission {
    unsigned cap;
    bool p0;
};

static bool dl_submit_admission_env(struct dl_queue_admission *admission,
                                    struct zcl_command_reply *reply)
{
    const char *cap = getenv("ZCL_LAND_QUEUE_CAP");
    if (cap && *cap) {
        unsigned long value = strtoul(cap, NULL, 10);
        if (cap[strspn(cap, "0123456789")] || value < 1 || value > 64) {
            dl_fail(reply, "BAD_LAND_QUEUE_CAP", "admit",
                    "ZCL_LAND_QUEUE_CAP must be empty or a decimal integer from 1 to 64",
                    "ZCL_LAND_QUEUE_CAP");
            return false;
        }
        admission->cap = (unsigned)value;
    }
    const char *priority = getenv("ZCL_LAND_PRIORITY");
    if (priority && *priority) {
        if (strcmp(priority, "p0") != 0) {
            dl_fail(reply, "BAD_LAND_PRIORITY", "admit",
                    "ZCL_LAND_PRIORITY must be empty or p0", "ZCL_LAND_PRIORITY");
            return false;
        }
        admission->p0 = true;
    }
    return true;
}

struct dl_queue_live {
    const struct dl_row *rows;
    size_t nrows, live;
    bool *settled;
};

static int dl_queue_seq_compare(const void *key, const void *item)
{
    long long seq = *(const long long *)key;
    const struct dl_row *row = item;
    return (seq > row->seq) - (seq < row->seq);
}

static bool dl_queue_count_outcome(const struct dl_row *outcome, void *context)
{
    struct dl_queue_live *queue = context;
    const struct dl_row *row = bsearch(&outcome->seq, queue->rows, queue->nrows,
                                       sizeof(*row), dl_queue_seq_compare);
    if (!row || !dl_outcome_request_matches(outcome, row)) return true;
    size_t index = (size_t)(row - queue->rows);
    if (queue->settled[index] || !dl_outcome_inputs_match(outcome, row)) return false;
    queue->settled[index] = true;
    queue->live--;
    return true;
}

/* queue.jsonl holds only queued/inflight rows. An outcome can already be
 * durable while its active row is still awaiting replay. */
static bool dl_submit_queue_admit(const struct dl_dirs *d, const struct dl_row *rows,
                                   size_t nrows, struct dl_queue_admission admission,
                                   struct zcl_command_reply *reply)
{
    unsigned effective = admission.cap + (unsigned)admission.p0;
    if (!admission.cap || nrows < effective) return true;
    char path[4096 + 32];
    struct dl_queue_live queue = {rows, nrows, nrows,
        zcl_reply_alloc(reply, nrows * sizeof(bool), "dev.land.admit.settled")};
    if (!queue.settled ||
        snprintf(path, sizeof(path), "%s/outcomes.jsonl", d->land) >= (int)sizeof(path) ||
        !dl_history_read(path, dl_queue_count_outcome, &queue, NULL, 0)) {
        dl_fail(reply, "QUEUE_READ_FAILED", "admit", "cannot count live queued requests",
                "terminal history or admission scratch unavailable");
        return false;
    }
    if (queue.live < effective) return true;
    char message[192];
    (void)snprintf(message, sizeof(message),
                   "land queue is full (live_queued=%zu cap=%u effective_cap=%u)",
                   queue.live, admission.cap, effective);
    dl_fail(reply, "QUEUE_FULL", "admit", message, "queue.jsonl");
    reply->error.retryable = true;
    (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action),
                   "Drain the queue or wait and retry. Use ZCL_LAND_PRIORITY=p0 only for P0/infra work.");
    return false;
}

/* Leave space for the bounded reader to observe EOF and terminate its buffer. */
static bool dl_submit_append_fits(const char *qpath, size_t len)
{
    struct stat st;
    if (stat(qpath, &st) != 0) return errno == ENOENT && len < DL_FILE_CAP - 1;
    return st.st_size >= 0 && (uintmax_t)st.st_size < DL_FILE_CAP - 1 &&
        len < DL_FILE_CAP - 1 - (size_t)st.st_size;
}

/* Finish admission under the same lock that loaded rows. Owns rows and lock
 * on every path so duplicate retries cannot race sequence assignment. */
static void dl_submit_loaded(const struct dl_dirs *d, struct dl_row *r,
                             struct dl_row *rows, size_t nrows, int lock,
                             const char *qpath, const char *tip,
                             const char *worktree,
                             struct zcl_submit_claim_guard *claim,
                             struct dl_queue_admission admission,
                             struct zcl_command_reply *reply)
{
    char line[DL_LINE_CAP];
    size_t len = 0;
    long long seq = 1;
    const char *seq_why = NULL;
    if (dl_submit_live_duplicate(d, rows, nrows, tip, worktree, reply) ||
        !dl_submit_queue_admit(d, rows, nrows, admission, reply)) {
        free(rows);
        dl_unlock(lock);
        zcl_submit_claim_free(claim);
        return;
    }
    if (!zcl_submit_claim_check(claim, reply)) {
        dl_submit_claim_diagnostic(reply, "enqueue_locked");
        free(rows);
        dl_unlock(lock);
        zcl_submit_claim_free(claim);
        return;
    }
    struct dl_resume resume = {.worktree = r->worktree};
    json_copy(&resume.life, dl_claim_snapshot(claim));
    if (!dl_submit_next_seq(d, rows, nrows, &seq, &seq_why, &resume)) {
        json_free(&resume.life);
        free(rows);
        dl_unlock(lock);
        zcl_submit_claim_free(claim);
        dl_fail(reply, "QUEUE_READ_FAILED", "submit",
                "cannot assign a unique sequence while outcomes are unreadable",
                seq_why);
        return;
    }
    free(rows);
    r->seq = seq;
    r->priority_seq = seq;
    dl_life_submit(r, &resume);
    if (!dl_encode_row(r, line, sizeof(line), &len) ||
        !dl_submit_append_fits(qpath, len) ||
        !dl_append_row(qpath, line, len)) {
        dl_unlock(lock);
        zcl_submit_claim_free(claim);
        dl_fail(reply, "QUEUE_WRITE_FAILED", "submit",
                "cannot append the request row within the queue file budget", qpath);
        return;
    }
    dl_unlock(lock);
    zcl_submit_claim_free(claim);
    dl_outbox(d, r, "queued");
    dl_life_reply(r, &reply->data);
    (void)json_push_kv_str(&reply->data, "leaf", DL_LEAF);
    (void)json_push_kv_int(&reply->data, "seq", r->seq);
    (void)json_push_kv_str(&reply->data, "tip", r->tip);
    (void)json_push_kv_str(&reply->data, "state", "queued");
    (void)dl_engine_refs_render(&reply->data, r->engine_refs);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
}

/* Before the precheck: a retry of a tip already live in the queue attaches to
 * its row and never runs or refuses the precheck (the worktree may have moved
 * on since). Builds qpath. True when the reply is final (attached, or a
 * failure to resolve the queue path); any lock or read trouble falls through
 * to the locked lookup in dl_submit_loaded, which reports it. */
static bool dl_submit_prelookup(const struct dl_dirs *d, const char *root,
                                const char *tip, char *qpath, size_t cap,
                                struct zcl_command_reply *reply)
{
    struct dl_row *rows = NULL;
    size_t nrows = 0;
    char why[128] = {0};
    bool done;
    int lock;
    if (snprintf(qpath, cap, "%s/queue.jsonl", d->land) >= (int)cap) {
        dl_fail(reply, "QUEUE_WRITE_FAILED", "submit",
                "the queue path does not fit its buffer",
                "platform_state_root too long");
        return true;
    }
    lock = dl_rows_lock(d->land);
    if (lock < 0)
        return false;
    if (!dl_load_rows(qpath, &rows, &nrows, why, sizeof(why))) {
        dl_unlock(lock);
        return false;
    }
    done = dl_submit_live_duplicate(d, rows, nrows, tip, root, reply);
    free(rows);
    dl_unlock(lock);
    return done;
}

static const char *const DL_SUBMIT_MARKS[] = { "rebase-merge", "rebase-apply",
    "MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "sequencer" };
enum { DL_SUBMIT_MARK_COUNT = sizeof(DL_SUBMIT_MARKS) / sizeof(DL_SUBMIT_MARKS[0]),
       DL_MARKER_PATH_CAP = 4096,
       DL_MARKER_BATCH_CAP = DL_SUBMIT_MARK_COUNT * DL_MARKER_PATH_CAP + 1 };

#if defined(ZCL_TESTING)
static _Thread_local const char *dl_test_marker_batch_text;
static _Thread_local int dl_test_marker_batch_rc;
void zcl_native_dev_land_test_marker_batch(const char *text, int rc);
void zcl_native_dev_land_test_marker_batch(const char *text, int rc)
{
    dl_test_marker_batch_text = text;
    dl_test_marker_batch_rc = rc;
}
#endif

static int dl_marker_batch_capture(const char *root, char *buf, size_t cap)
{
#if defined(ZCL_TESTING)
    if (dl_test_marker_batch_text) {
        (void)snprintf(buf, cap, "%s", dl_test_marker_batch_text);
        return dl_test_marker_batch_rc;
    }
#endif
    const char *args[2 * DL_SUBMIT_MARK_COUNT + 2];
    args[0] = "rev-parse";
    for (size_t i = 0; i < DL_SUBMIT_MARK_COUNT; i++) {
        args[2 * i + 1] = "--git-path";
        args[2 * i + 2] = DL_SUBMIT_MARKS[i];
    }
    args[2 * DL_SUBMIT_MARK_COUNT + 1] = NULL;
    return dl_git(root, args, buf, cap, DL_GIT_TIMEOUT_MS);
}

/* Ambiguous framing never supplies a prefix of the marker set. Preserve the
 * original per-path resolver for unsupported Git and unusual path bytes. */
static bool dl_marker_batch_parse(char *buf, size_t cap, char **paths, size_t count)
{
    size_t len = strlen(buf);
    if (len + 1 >= cap) return false;
    char *row = buf;
    for (size_t i = 0; i < count; i++) {
        char *end = strchr(row, '\n');
        if (!end || end == row || (size_t)(end - row) >= DL_MARKER_PATH_CAP)
            return false;
        for (char *p = row; p < end; p++)
            if ((unsigned char)*p < 32 || (unsigned char)*p == 127) return false;
        /* dl_trim used to strip trailing spaces: retain its interpretation
         * through the original resolver rather than guessing here. */
        if (end[-1] == ' ') return false;
        *end = '\0';
        paths[i] = row;
        row = end + 1;
    }
    return *row == '\0';
}

static char *dl_marker_batch(const char *root, char **paths)
{
    char *buf = zcl_malloc(DL_MARKER_BATCH_CAP, "land_marker_paths");
    if (!buf) return NULL;
    if (dl_marker_batch_capture(root, buf, DL_MARKER_BATCH_CAP) == 0 &&
        dl_marker_batch_parse(buf, DL_MARKER_BATCH_CAP, paths, DL_SUBMIT_MARK_COUNT)) return buf;
    free(buf);
    return NULL;
}

static bool dl_submit_marker_check(const char *root, const char *mark,
    const char *rel, struct zcl_command_reply *reply)
{
    char path[8192];
    int n = platform_path_is_absolute(rel) ? snprintf(path, sizeof(path), "%s", rel)
                         : snprintf(path, sizeof(path), "%s/%s", root, rel);
    if (!rel[0] || n < 0 || (size_t)n >= sizeof(path)) {
        dl_fail(reply, "WORKTREE_STATE_UNAVAILABLE", "submit",
                "Git operation state path is empty or exceeds its bound", mark);
        return false;
    }
    bool marker_present, marker_unreadable;
#if defined(_WIN32)
    enum platform_file_shape shape = platform_file_shape_read(path);
    marker_present = shape != PLATFORM_FILE_SHAPE_MISSING && shape != PLATFORM_FILE_SHAPE_UNREADABLE;
    marker_unreadable = shape == PLATFORM_FILE_SHAPE_UNREADABLE;
#else
    struct stat st;
    marker_present = lstat(path, &st) == 0;
    marker_unreadable = !marker_present && errno != ENOENT;
#endif
    if (marker_present) {
        dl_fail(reply, "WORKTREE_BUSY", "submit",
                "finish or abort the unfinished Git operation, then resubmit", mark);
        return false;
    }
    if (marker_unreadable) {
        dl_fail(reply, "WORKTREE_STATE_UNAVAILABLE", "submit",
                "cannot inspect the submitting worktree's Git state", mark);
        return false;
    }
    return true;
}

static bool dl_submit_markers_check(const char *root, struct zcl_command_reply *reply)
{
    char *paths[DL_SUBMIT_MARK_COUNT];
    char *batch = dl_marker_batch(root, paths);
    bool ok = true;
    for (size_t i = 0; i < DL_SUBMIT_MARK_COUNT; i++) {
        char rel[DL_MARKER_PATH_CAP];
        const char *path = batch ? paths[i] : rel;
        const char *args[] = { "rev-parse", "--git-path", DL_SUBMIT_MARKS[i], NULL };
        if (!batch && dl_git(root, args, rel, sizeof(rel), DL_GIT_TIMEOUT_MS) != 0) {
            dl_fail(reply, "WORKTREE_STATE_UNAVAILABLE", "submit",
                    "cannot inspect the submitting worktree's Git state", DL_SUBMIT_MARKS[i]);
            ok = false;
            break;
        }
        if (!batch) dl_trim(rel);
        if (!dl_submit_marker_check(root, DL_SUBMIT_MARKS[i], path, reply)) {
            ok = false;
            break;
        }
    }
    free(batch);
    return ok;
}

#if !defined(_WIN32)
/* Admit the candidate only after verifying this worktree has no unfinished
 * Git operation. Worktrees share objects, but --git-path resolves each marker
 * in the submitting worktree's own Git directory. Unreadable state refuses. */
static bool dl_submit_tip_resolve(const char *root, const char *tip,
                                  char full[80],
                                  struct zcl_command_reply *reply)
{
    if (!dl_rev_parse(root, tip, full)) {
        dl_fail(reply, "TIP_UNKNOWN", "submit",
                "that commit does not exist in the checkout",
                "git rev-parse --verify refused the tip");
        return false;
    }
    return dl_submit_markers_check(root, reply);
}
#endif

/* A qualify refusal as a typed error: QUALIFY_<REFUSAL>, with the step or
 * group, the retained log and the paths it names in data. */
static void dl_qualify_refuse(struct zcl_command_reply *reply,
                              const struct zcl_land_qualify *qr)
{
    const char *name = zcl_dev_land_qualify_refusal(qr->code);
    char code[64] = "QUALIFY_";
    size_t n = strlen(code);
    for (size_t i = 0; name[i] && n + 1 < sizeof(code); i++)
        code[n++] = (char)toupper((unsigned char)name[i]);
    code[n] = '\0';
    (void)json_push_kv_str(&reply->data, "refusal", name);
    (void)json_push_kv_str(&reply->data,
                           qr->code == ZCL_LAND_QUALIFY_GROUP_FAILED
                               ? "group" : "step", qr->name);
    if (qr->log[0])
        (void)json_push_kv_str(&reply->data, "log", qr->log);
    if (qr->paths[0])
        (void)json_push_kv_str(&reply->data, "paths", qr->paths);
    if (qr->detail[0])
        (void)json_push_kv_str(&reply->data, "detail", qr->detail);
    dl_fail(reply, code, "submit", "the lane did not qualify; nothing was queued",
            qr->detail[0] ? qr->detail : qr->log);
}

#if defined(ZCL_TESTING)
/* Test seam: stand in for a passed --qualify run, qualifying the worktree's
 * HEAD without the gates, so the precheck's qualified path is reachable
 * without the heavy qualify rig. */
static _Thread_local bool dl_test_qualify_head;
void zcl_native_dev_land_test_qualify_head(bool on);
void zcl_native_dev_land_test_qualify_head(bool on)
{
    dl_test_qualify_head = on;
}
#endif

static bool dl_qualify_run(const char *worktree, bool exempt,
                           struct zcl_land_qualify *qr)
{
#if defined(ZCL_TESTING)
    if (dl_test_qualify_head) {
        const char *args[] = { "rev-parse", "HEAD", NULL };
        char head[64];
        if (dl_git(worktree, args, head, sizeof(head), DL_GIT_TIMEOUT_MS) != 0)
            return false;
        dl_trim(head);
        (void)snprintf(qr->tip, sizeof(qr->tip), "%s", head);
        return true;
    }
#endif
    return zcl_dev_land_qualify(worktree, exempt, qr);
}

/* submit --qualify: run the pre-submit gates in the lane's worktree and
 * bind the submission to the tip they qualified. */
static const char *dl_submit_qualify(const struct zcl_command_request *req,
                                     struct zcl_command_reply *reply,
                                     char *buf, size_t cap,
                                     struct zcl_land_qualify *qr)
{
    const char *bypass = dl_allow_unsigned();
    bool exempt = bypass && strcmp(bypass, "1") == 0 && dl_stub() != NULL;
    const char *worktree = dl_str(req, "worktree");
    if (!worktree || dl_str(req, "tip")) {
        dl_fail(reply, "BAD_INPUT", "submit",
                "qualify needs --worktree and qualifies its HEAD, not a --tip",
                "input.worktree missing or input.tip present");
        return NULL;
    }
    if (!dl_qualify_run(worktree, exempt, qr)) {
        dl_qualify_refuse(reply, qr);
        return NULL;
    }
    (void)snprintf(buf, cap, "%s", qr->tip);
    return buf;
}

/* The initial tip a submission names: an explicit
 * --tip, or the HEAD of --worktree. */
static const char *dl_submit_tip(const struct zcl_command_request *req,
                                 struct zcl_command_reply *reply)
{
    const char *tip = dl_str(req, "tip");
    if (!tip && dl_str(req, "worktree")) return "HEAD";
    if (tip && dl_tipish_ok(tip)) return tip;
    dl_fail(reply, "BAD_INPUT", "submit", "tip must be a commit id or --worktree must name a checkout", "input.tip missing or invalid");
    return NULL;
}

/* A qualified submission says which test groups it ran, [] when none, how many
 * there were, and whether they were routed or deferred. A deferred selection
 * ran no groups here; group_count is the number recorded as locally passed. */
static void dl_submit_report_groups(struct zcl_command_reply *reply,
                                    const struct zcl_land_qualify *qr)
{
    struct json_value list;
    if (!qr->tip[0] || reply->status != ZCL_COMMAND_STATUS_PASSED)
        return;
    json_init(&list);
    json_set_array(&list);
    for (const char *p = qr->groups; *p;) {
        size_t n = strcspn(p, " ");
        struct json_value item;
        char name[128];
        (void)snprintf(name, sizeof(name), "%.*s", (int)n, p);
        json_init(&item);
        json_set_str(&item, name);
        (void)json_push_back(&list, &item);
        json_free(&item);
        p += n + (p[n] == ' ' ? 1 : 0);
    }
    (void)json_push_kv(&reply->data, "groups", &list);
    json_free(&list);
    (void)json_push_kv_int(&reply->data, "group_count",
                           (int64_t)qr->group_count);
    (void)json_push_kv_bool(&reply->data, "groups_truncated",
                            qr->groups_truncated);
    (void)json_push_kv_str(&reply->data, "selection", qr->selection);
    (void)json_push_kv_str(&reply->data, "selection_cause",
                           qr->selection_cause);
}

/* The local lint precheck, before anything is queued. note_buf holds the note
 * the row will carry. The mode is validated and the skip marker applied on
 * every path. Two paths do not run the gates: --qualify (it already ran
 * lint-land on exactly this tip, and its row records that) and the receive entry
 * (the sending host ran the precheck; a skip it chose is in the note). Any
 * other tip must be the worktree's HEAD, since the gates lint the worktree. */
static void dl_submit_note_basename(const char *path, char *note, size_t cap)
{
    static const char *const shared[] = {
        "main", "wt", "z23", "clone", "worktree", "checkout"
    };
    size_t end = strlen(path), start;
    while (end > 1 && (path[end - 1] == '/' || path[end - 1] == '\\')) end--;
    start = end;
    while (start > 0 && path[start - 1] != '/' && path[start - 1] != '\\') start--;
    size_t length = end - start;
    if (!length || length >= cap) return;
    for (size_t i = 0; i < sizeof(shared) / sizeof(shared[0]); i++)
        if (strlen(shared[i]) == length && memcmp(path + start, shared[i], length) == 0)
            return;
    memcpy(note, path + start, length);
    note[length] = '\0';
}

static void dl_submit_default_note(const char *root, const char *top,
                                   char *note, size_t cap)
{
    char path[2 * DL_MARKER_PATH_CAP + 2], canonical[DL_MARKER_PATH_CAP];
    int n = platform_path_is_absolute(top)
        ? snprintf(path, sizeof(path), "%s", top)
        : snprintf(path, sizeof(path), "%s/%s", root, top);
    if (n <= 0 || (size_t)n >= sizeof(path) ||
        !platform_directory_canonical_real(path, canonical, sizeof(canonical))) return;
    dl_submit_note_basename(canonical, note, cap);
}

static bool dl_submit_precheck(const struct zcl_command_request *req,
                               const struct dl_dirs *d, const char *root,
                               const char *top, const char *full, bool sender_checked,
                               const struct zcl_land_qualify *qr,
                               char *note_buf, size_t cap,
                               struct zcl_command_reply *reply)
{
    const char *note = dl_str(req, "note");
    if (note) (void)snprintf(note_buf, cap, "%s", note);
    else dl_submit_default_note(root, top, note_buf, cap);
    const struct json_value *budget = json_get(req->input, "precheck_budget_ms");
    return zcl_dev_land_precheck_budgeted(DL_LEAF, root, d->land, dl_str(req, "precheck"),
                                 full, sender_checked || qr->tip[0] != '\0',
                                 note_buf, cap, budget ? json_get_int(budget) : 0, reply);
}

static bool dl_submit_resolve_root(const struct zcl_command_request *req, const char *checkout,
                                   char *root, size_t cap,
                                   struct zcl_command_reply *reply)
{
    const char *worktree = dl_str(req, "worktree");
    if (!worktree && !zcl_devagent_checkout_root(NULL, root, cap)) {
        dl_fail(reply, "NO_CHECKOUT", "submit",
                "run this inside a Z23 checkout or pass --worktree",
                "no checkout root above the current directory");
        return false;
    }
    const char *why = worktree && !platform_directory_canonical_real(worktree, root, cap)
        ? "cannot resolve --worktree to an existing directory" : dl_worktree_source_error(root, checkout);
    if (!why) return true;
    dl_fail(reply, "WORKTREE_UNAVAILABLE", "submit",
            "use a persistent worktree under HOME, such as ~/.z23/lanes/<name>", why);
    return false;
}

/* 2026-12-01 18:12:46Z: a test fixture ran `git config user.email
 * fixture@example.invalid` and `git config commit.gpgsign false` (no
 * --worktree) inside a real worktree, which is the shared .git/config of
 * every worktree in the repository; three reviewed tips then came out
 * unsigned under that identity and TIP_UNSIGNED said only "N". An address
 * whose local part starts with "fixture", or that carries a test-domain
 * word, has that shape. */
static bool dl_committer_fixture_shaped(const char *email)
{
    return strncmp(email, "fixture", 7) == 0 || strstr(email, "invalid") ||
           strstr(email, "localhost") || strstr(email, "selftest");
}

/* The committer email of the tip, captured for the refusal text only. Any
 * failure (Git refuses, nothing captured, or a byte outside printable ASCII,
 * which a Git-cleaned address never carries) leaves the committer unknown;
 * nothing here can refuse a submit. */
static bool dl_submit_committer(const char *root, const char *spec,
                                char *out, size_t cap)
{
    const char *args[] = { "git", "-C", root, "log", "-1",
        "--no-show-signature", "--format=format:%ce", spec, "--", NULL };
    size_t length = 0;
    if (!zcl_submit_git_capture(args, out, cap, &length) ||
        length == 0 || length >= cap || memchr(out, 0, length))
        return false;
    for (size_t i = 0; i < length; i++)
        if ((unsigned char)out[i] <= 0x20 || (unsigned char)out[i] >= 0x7f)
            return false;
    out[length] = 0;
    return true;
}

/* The TIP_UNSIGNED detail: today's bare %G? letter when the committer is
 * unknown, else that letter, the committer, and the repair its shape calls
 * for. Composed into the reply's own evidence width; an address too long for
 * the hint drops to the short form rather than be cut mid-sentence. Every
 * repair form resets the author: `--amend` and every rebase keep the ORIGINAL
 * AUTHOR, so `--amend -S` alone re-signs a tip that stays fixture-authored
 * and the push refuses it as PUSH_IDENTITY_PRIVATE (dl_push_identity_ok); a
 * series takes the same amend through `rebase --exec`, since a bare
 * `--gpg-sign` rebase would keep every fixture author. The author clause
 * itself rides in the message, which the CLI wraps in full; this field is
 * one terminal line. */
static const char *dl_unsigned_tip_detail(const char *sig, const char *committer,
                                          char *out, size_t cap)
{
    static const char unknown[] = "git log -1 --format=%G? said nothing";
    static const char plain[] =
        "git commit --amend --no-edit -S --reset-author (series: git rebase "
        "--gpg-sign --exec 'git commit --amend --no-edit -S --reset-author' "
        "origin/main), then resubmit";
    static const char fixture[] =
        "a test fixture may have written the shared .git/config user.*. Fix: "
        "git config --local --unset user.name; git config --local --unset "
        "user.email; git commit --amend --no-edit -S --reset-author and resubmit";
    const char *fallback = sig[0] ? sig : unknown;
    if (!committer)
        return fallback;
    int n = snprintf(out, cap, "%s committer=%s: %s", sig, committer,
                     dl_committer_fixture_shaped(committer) ? fixture : plain);
    if (n > 0 && (size_t)n < cap)
        return out;
    n = snprintf(out, cap, "%s committer=%s: %s", sig, committer, plain);
    return n > 0 && (size_t)n < cap ? out : fallback;
}

/* The TIP_UNSIGNED message: today's sentence, plus, once the committer is
 * known, the rule the repair above exists for. Two fixed literals always fit
 * the reply's message width; the fit check only keeps the unknown-committer
 * fallback exactly today's text. */
static const char *dl_unsigned_tip_message(const char *committer,
                                           char *out, size_t cap)
{
    static const char first[] =
        "main takes signed commits only; sign the tip and resubmit";
    static const char clause[] =
        "author and committer must both be the configured user.email, or the "
        "push refuses it (PUSH_IDENTITY_PRIVATE)";
    if (!committer)
        return first;
    int n = snprintf(out, cap, "%s; %s", first, clause);
    return n > 0 && (size_t)n < cap ? out : first;
}

static bool dl_submit_require_signed_tip(const char *allow_unsigned,
                                         const char *sig,
                                         const char *root, const char *spec,
                                         struct zcl_command_reply *reply)
{
    if (sig[0] == 'G')
        return true;
    /* Isolated tests may lack a signing key. Both test controls are required. */
    if (allow_unsigned && strcmp(allow_unsigned, "1") == 0 && dl_stub() != NULL)
        return true;
    if (sig[0] == 'U') {
        dl_fail(reply, "TIP_SIGNER_UNTRUSTED", "submit",
                "Git verified the signature but could not establish signer trust "
                "on the queue host. Ask the queue operator to verify the signer.",
                sig);
    } else {
        /* Refusal path only: the capture never runs for a signed tip or an
         * isolated unsigned fixture, so a submit launches no extra Git. */
        char committer[160], detail[sizeof(reply->error.evidence)];
        char message[sizeof(reply->error.message)];
        const char *who = dl_submit_committer(root, spec, committer,
                                              sizeof(committer)) ? committer : NULL;
        dl_fail(reply, "TIP_UNSIGNED", "submit",
                dl_unsigned_tip_message(who, message, sizeof(message)),
                dl_unsigned_tip_detail(sig, who, detail, sizeof(detail)));
    }
    return false;
}


/* Capture marker paths and Git identity together. Malformed framing never
 * supplies partial identity; marker fallback retains its existing behavior. */
static bool dl_submit_fact_rows(const char *root, bool markers, char *buf,
                                size_t cap, char **rows)
{
    const char *args[24] = { "git", "-C", root, "rev-parse" };
    size_t n = 4;
#ifdef _WIN32
    args[n++] = "--path-format=relative";
#endif
    if (markers) {
        for (size_t i = 0; i < DL_SUBMIT_MARK_COUNT; i++) {
            args[n++] = "--git-path";
            args[n++] = DL_SUBMIT_MARKS[i];
        }
    }
    args[n++] = "--show-toplevel";
    args[n++] = "--git-common-dir";
    args[n] = NULL;
    size_t length = 0;
    if (!zcl_submit_git_capture(args, buf, cap - 1, &length) ||
        memchr(buf, 0, length)) return false;
    buf[length] = 0;
    return dl_marker_batch_parse(buf, cap, rows,
                                 markers ? DL_SUBMIT_MARK_COUNT + 2 : 2);
}

static bool dl_submit_copy_facts(char **rows, char *top, char *common)
{
    int a = snprintf(top, DL_MARKER_PATH_CAP, "%s", rows[0]);
    int b = snprintf(common, DL_MARKER_PATH_CAP, "%s", rows[1]);
    return a > 0 && a < DL_MARKER_PATH_CAP && b > 0 && b < DL_MARKER_PATH_CAP;
}

static bool dl_submit_facts_fast(const char *root, char *top, char *common,
                                 bool *parsed, struct zcl_command_reply *reply)
{
    char buf[(DL_SUBMIT_MARK_COUNT + 2) * DL_MARKER_PATH_CAP + 1];
    char *rows[DL_SUBMIT_MARK_COUNT + 2];
    *parsed = dl_submit_fact_rows(root, true, buf, sizeof(buf), rows);
    if (!*parsed) return false;
    for (size_t i = 0; i < DL_SUBMIT_MARK_COUNT; i++)
        if (!dl_submit_marker_check(root, DL_SUBMIT_MARKS[i], rows[i], reply)) return false;
    return dl_submit_copy_facts(rows + DL_SUBMIT_MARK_COUNT, top, common);
}

static bool dl_submit_facts(const char *root, char *top, char *common,
                            struct zcl_command_reply *reply)
{
    bool parsed = false;
#if defined(ZCL_TESTING)
    if (!dl_test_marker_batch_text)
#endif
    {
        bool ok = dl_submit_facts_fast(root, top, common, &parsed, reply);
        if (parsed) return ok;
    }
    if (!dl_submit_markers_check(root, reply)) return false;
    char buf[2 * DL_MARKER_PATH_CAP + 1];
    char *rows[2];
    if (dl_submit_fact_rows(root, false, buf, sizeof(buf), rows) &&
        dl_submit_copy_facts(rows, top, common)) return true;
    dl_fail(reply, "GIT_FAILED", "submit", "cannot resolve worktree identity",
            "Git directory facts were unavailable or ambiguous");
    return false;
}

static bool dl_submit_identity(const char *root, const char *tip, bool qualify,
                               char full[80], struct zcl_command_reply *reply)
{
    char spec[96], out[80];
    if ((strcmp(tip, "HEAD") != 0 && !dl_tipish_ok(tip)) ||
        snprintf(spec, sizeof(spec), "%s^{commit}", tip) >= (int)sizeof(spec)) {
        dl_fail(reply, "TIP_UNKNOWN", "submit", "that commit does not exist in the checkout", "invalid tip");
        return false;
    }
    const char *args[] = { "git", "-C", root, "log", "-1",
        "--no-show-signature", "--format=format:%H%x00%G?%x00", spec, "--", NULL };
    size_t length = 0;
    if (!zcl_submit_git_capture(args, out, sizeof(out), &length)) {
        dl_fail(reply, "TIP_UNKNOWN", "submit", "that commit does not exist in the checkout", "git log refused the tip");
        return false;
    }
    if (length != 43 || out[40] != 0 || out[42] != 0 ||
        (!out[41] || !strchr("GBUXYREN", out[41])) || !dl_sha_ok(out)) {
        dl_fail(reply, "GIT_FAILED", "submit", "cannot verify commit identity", "ambiguous Git log output");
        return false;
    }
    (void)snprintf(full, 80, "%s", out);
    char sig[2] = { out[41], 0 };
    return qualify || dl_submit_require_signed_tip(dl_allow_unsigned(), sig,
                                                   root, spec, reply);
}

struct dl_submission {
    struct dl_queue_admission admission;
    struct dl_dirs dirs;
    struct zcl_land_qualify qualify;
    char qpath[4096 + 32];
    char root[4096], top[4096], common[4096], full[80], tip[64];
    char note[DL_NOTE_MAX + 1];
    char engine_refs[DL_ENGINE_REFS_CAP];
};

/* A duplicate discovered during claim checking retains its original row. */
static bool dl_submit_claim_early(struct dl_submission *s,
                                  struct zcl_command_reply *reply)
{
    struct zcl_submit_claim_guard *claim =
        zcl_submit_claim_prepare(s->root, s->top, s->common, s->full, reply);
    if (!claim) return false;
    struct zcl_command_reply checked;
    zcl_command_reply_init(&checked, "zcl.land.v1");
    bool ok = zcl_submit_claim_lock(claim, &checked) &&
              zcl_submit_claim_check(claim, &checked);
    zcl_submit_claim_free(claim);
    if (ok) {
        zcl_command_reply_free(&checked);
        return true;
    }
    dl_submit_claim_diagnostic(&checked, "before_prechecks");
    if (dl_submit_prelookup(&s->dirs, s->root, s->full, s->qpath,
                            sizeof(s->qpath), reply)) {
        zcl_command_reply_free(&checked);
        return false;
    }
    zcl_command_reply_free(reply);
    *reply = checked;
    return false;
}

static bool dl_submit_verify_tip(struct dl_submission *s, const char *tip, bool qualify,
                                 struct zcl_command_reply *reply)
{
    return dl_submit_identity(s->root, tip, qualify, s->full, reply) &&
           dl_submit_facts(s->root, s->top, s->common, reply);
}

static bool dl_submit_initial(const struct zcl_command_request *req,
                              bool sender_checked, bool qualify, const char *checkout,
                              struct dl_submission *s,
                              struct zcl_command_reply *reply)
{
    if (!zcl_dev_land_precheck_input_valid(req->input, sender_checked, reply)) return false;
    if (qualify && (!dl_str(req, "worktree") || dl_str(req, "tip"))) {
        dl_fail(reply, "BAD_INPUT", "submit",
                "qualify needs --worktree and qualifies its HEAD, not a --tip",
                "invalid qualify input");
        return false;
    }
    const char *tip = dl_submit_tip(req, reply);
    if (!tip || !dl_submit_resolve_root(req, checkout, s->root, sizeof(s->root), reply)) return false;
    if (!dl_dirs_make(&s->dirs)) {
        dl_state_dir_fail(reply, "submit", &s->dirs);
        return false;
    }
    dl_pool_sweep_and_log(&s->dirs);
    if (!dl_submit_verify_tip(s, tip, qualify, reply)) return false;
    const char *note = dl_str(req, "note");
    if (note && strlen(note) > DL_NOTE_MAX) {
        dl_fail(reply, "BAD_INPUT", "submit", "note is at most 512 characters",
                "input.note over the row budget");
        return false;
    }
    /* Attach to an existing immutable request before rerunning any gates. */
    if (dl_submit_prelookup(&s->dirs, s->root, s->full, s->qpath,
                            sizeof(s->qpath), reply)) return false;
    return dl_submit_claim_early(s, reply);
}

static bool dl_submit_qualified(const struct zcl_command_request *req,
                                struct dl_submission *s,
                                struct zcl_command_reply *reply)
{
    const char *tip = dl_submit_qualify(req, reply, s->tip, sizeof(s->tip),
                                        &s->qualify);
    if (!tip || !dl_submit_verify_tip(s, tip, false, reply)) return false;
    return !dl_submit_prelookup(&s->dirs, s->root, s->full, s->qpath,
                                sizeof(s->qpath), reply);
}

/* Git capture precedes claim then queue lock. The loaded-row helper owns
 * both locks through duplicate detection and append, releasing before mail. */
static void dl_submit_enqueue(struct dl_submission *s,
                              struct zcl_command_reply *reply)
{
    struct dl_row row = {0};
    row.attempt = 1;
    (void)snprintf(row.tip, sizeof(row.tip), "%s", s->full);
    (void)snprintf(row.worktree, sizeof(row.worktree), "%s", s->root);
    (void)snprintf(row.note, sizeof(row.note), "%s", s->note);
    memcpy(row.engine_refs, s->engine_refs, sizeof(row.engine_refs));
    (void)snprintf(row.state, sizeof(row.state), "queued");
    char ts[64];
    dl_now_iso(ts);
    (void)snprintf(row.ts, sizeof(row.ts), "%s", ts);
    struct zcl_submit_claim_guard *claim =
        zcl_submit_claim_prepare(s->root, s->top, s->common, s->full, reply);
    if (!claim) return;
    if (!zcl_submit_claim_lock(claim, reply)) {
        zcl_submit_claim_free(claim);
        return;
    }
    int lock = dl_rows_lock(s->dirs.land);
    if (lock < 0) {
        zcl_submit_claim_free(claim);
        dl_fail(reply, "QUEUE_WRITE_FAILED", "submit", "cannot take the queue lock", s->qpath);
        return;
    }
    struct dl_row *rows = NULL;
    size_t nrows = 0;
    char why[128] = {0};
    if (!dl_load_rows(s->qpath, &rows, &nrows, why, sizeof(why))) {
        dl_unlock(lock);
        zcl_submit_claim_free(claim);
        dl_fail(reply, "QUEUE_READ_FAILED", "submit",
                "cannot append while the queue cannot be read",
                dl_reason_or_path(why, s->qpath));
        return;
    }
    dl_submit_loaded(&s->dirs, &row, rows, nrows, lock, s->qpath,
                     s->full, s->root, claim, s->admission, reply);
    dl_submit_report_groups(reply, &s->qualify);
}

static void dl_submit(const struct zcl_command_request *req,
                      bool sender_checked, const char *refs, const char *checkout,
                      struct zcl_command_reply *reply)
{
    struct dl_submission s = {0};
    if (!dl_submit_admission_env(&s.admission, reply)) return;
    if (refs) (void)snprintf(s.engine_refs, sizeof(s.engine_refs), "%s", refs);
    const struct json_value *flag = json_get(req->input, "qualify");
    bool qualify = flag && flag->type == JSON_BOOL && flag->val.b;
    if (!dl_submit_initial(req, sender_checked, qualify, checkout, &s, reply)) return;
    if (qualify && !dl_submit_qualified(req, &s, reply)) return;
    if (!dl_submit_precheck(req, &s.dirs, s.root, s.top, s.full, sender_checked,
                            &s.qualify, s.note, sizeof(s.note), reply)) return;
    dl_submit_enqueue(&s, reply);
}
static bool dl_cancel_push_settled(const struct dl_dirs *d, const char *qpath,
                                   long long seq, struct dl_row *settled);
static bool dl_push_pair_same(const struct dl_row *a, const struct dl_row *b);

/* ── cancel ────────────────────────────────────────────────────────────── */

static int dl_cancel_acquire(const struct dl_dirs *d, const char *qpath,
                              long long seq, struct dl_row *settled,
                              bool *push_settled, struct zcl_command_reply *reply)
{
    memset(settled, 0, sizeof(*settled));
    if (dl_cancel_fence_guard(d, seq, reply)) return -1;
    *push_settled = dl_cancel_push_settled(d, qpath, seq, settled);
    int lock = dl_rows_lock(d->land);
    if (lock < 0) {
        dl_fail(reply, "QUEUE_READ_FAILED", "cancel", "cannot take the queue lock", qpath);
        return -1;
    }
    if (dl_cancel_fence_guard(d, seq, reply)) { dl_unlock(lock); return -1; }
    return lock;
}

/* Drop `seq` from the live rows into `hit`, compacting the rest in place
 * (`*nrows` becomes the kept count). A durable push checkpoint means the
 * remote may already have moved even if this process has not heard back:
 * preserve the row for reconciliation unless the same pair was just
 * observed settled as refused. A bound train member's commits ride in its
 * head's pair, so it is never cancelled out from under that pair. Returns
 * 1 taken, 0 absent, -1 refused (the reply names why). */
static int dl_cancel_take(const struct dl_dirs *d, struct dl_row *rows,
                          size_t *nrows, long long seq,
                          bool push_settled, const struct dl_row *settled,
                          struct dl_row *hit, struct zcl_command_reply *reply)
{
    size_t kept = 0;
    bool found = false;
    for (size_t i = 0; i < *nrows; i++) {
        if (rows[i].seq == seq && !found) {
            if (strcmp(rows[i].phase, "push") == 0 &&
                !(push_settled && dl_push_pair_same(&rows[i], settled))) {
                dl_fail(reply, "PUSH_OUTCOME_UNKNOWN", "cancel",
                        "a push checkpoint must be reconciled before cancellation",
                        "run dev land step to observe the exact remote");
                return -1;
            }
            if (dl_train_refuse_bound(d, rows, *nrows, &rows[i], "cancel",
                                      reply))
                return -1;
            found = true;
            *hit = rows[i];
            continue;               /* dropped from the live queue */
        }
        rows[kept++] = rows[i];
    }
    if (found) dl_train_forget_group(rows, kept, hit);
    *nrows = kept;
    return found ? 1 : 0;
}

static void dl_cancel(const struct zcl_command_request *req,
                      struct zcl_command_reply *reply)
{
    struct dl_dirs d;
    struct dl_row *rows = NULL;
    size_t nrows = 0, kept = 0;
    char qpath[4096 + 32];
    long long seq = 0;
    struct dl_row hit;
    int lock;
    if (!dl_seq_in(req, &seq)) {
        dl_fail(reply, "BAD_INPUT", "cancel",
                "cancel needs the request sequence number, 1 or more",
                "input.seq missing or not a positive integer");
        return;
    }
    if (!dl_dirs_make(&d)) {
        dl_state_dir_fail(reply, "cancel", &d);
        return;
    }
    if (snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", d.land) >=
        (int)sizeof(qpath)) {
        dl_fail(reply, "QUEUE_READ_FAILED", "cancel",
                "the queue path does not fit its buffer",
                "platform_state_root too long");
        return;
    }
    struct dl_row settled;
    bool push_settled = false;
    lock = dl_cancel_acquire(&d, qpath, seq, &settled, &push_settled, reply);
    if (lock < 0) return;
    char queue_why[128] = {0};
    if (!dl_load_rows(qpath, &rows, &nrows, queue_why,
                      sizeof(queue_why))) {
        dl_unlock(lock);
        dl_fail(reply, "QUEUE_READ_FAILED", "cancel",
                "cannot read the queue file",
                dl_reason_or_path(queue_why, qpath));
        return;
    }
    memset(&hit, 0, sizeof(hit));
    kept = nrows;
    int taken = dl_cancel_take(&d, rows, &kept, seq, push_settled, &settled,
                               &hit, reply);
    if (taken <= 0) {
        free(rows);
        dl_unlock(lock);
        if (taken == 0)
            dl_fail(reply, "SEQ_UNKNOWN", "cancel",
                    "no live request carries that sequence number",
                    "run `dev land status` for the live sequence numbers");
        return;
    }
    (void)snprintf(hit.state, sizeof(hit.state), "cancelled");
    hit.phase[0] = '\0';
    (void)snprintf(hit.detail, sizeof(hit.detail), "%s",
                   "cancelled by the operator");
    if (!dl_record_outcome(&d, &hit)) {
        free(rows);
        dl_unlock(lock);
        dl_fail(reply, "OUTCOME_WRITE_FAILED", "cancel",
                "cannot record the terminal outcome; request remains live",
                "outcomes.jsonl or mail/outbox.jsonl");
        return;
    }
    if (!dl_rewrite_rows(d.land, qpath, rows, kept)) {
        free(rows);
        dl_unlock(lock);
        dl_fail(reply, "QUEUE_WRITE_FAILED", "cancel",
                "cannot rewrite the queue file", qpath);
        return;
    }
    free(rows);
    dl_unlock(lock);
    (void)json_push_kv_str(&reply->data, "leaf", DL_LEAF);
    (void)json_push_kv_int(&reply->data, "seq", seq);
    (void)json_push_kv_str(&reply->data, "tip", hit.tip);
    (void)json_push_kv_str(&reply->data, "state", hit.state);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
}

/* ── steer: one re-readable projection of the row step would pick ──────── */

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

static const char DL_WAKE_STEP[] = "z23 dev land step";
static const char DL_WAKE_BUSY[] =
    "none (step.lock held; z23 dev land step returns STEP_BUSY and does not push)";

enum dl_beat {
    DL_BEAT_FREE = 0,
    DL_BEAT_HELD = 1,
    DL_BEAT_UNKNOWN = 2
};

enum dl_timer_unit {
    DL_TIMER_ABSENT = 0,
    DL_TIMER_ARMED = 1,
    DL_TIMER_UNKNOWN = 2
};

struct dl_steer_view {
    char candidate[80];
    long long seq;
    char phase[24];
    char owner[32];
    char lease[24];
    char proof_state[128];
    char receiver_driver[96];
    char missing[24];
    char wake[180];
    char remote_state[96];
    char incident[24];
};

static int64_t dl_drain_idle_bound_s(void)
{
    const char *forced = getenv("ZCL_LAND_DRAIN_IDLE_SEC");
    long parsed;
    if (!forced || !forced[0])
        return 900;
    parsed = strtol(forced, NULL, 10);
    if (parsed < 0)
        return 900;
    return (int64_t)parsed;
}

/* Howard Hinnant's civil-from-days inverse, days since 1970-01-01 UTC. */
static int64_t dl_civil_days(int year, int month, int day)
{
    int64_t y = year;
    int m = month;
    int64_t era;
    unsigned yoe, doy, doe;
    y -= m <= 2;
    m += m > 2 ? -3 : 9;
    era = (y >= 0 ? y : y - 399) / 400;
    yoe = (unsigned)(y - era * 400);
    doy = (153u * (unsigned)m + 2u) / 5u + (unsigned)day - 1u;
    doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

static bool dl_iso_unix(const char *ts, int64_t *out)
{
    int y, mo, d, h, mi, s;
    if (!ts || sscanf(ts, "%d-%d-%dT%d:%d:%d", &y, &mo, &d, &h, &mi, &s) != 6)
        return false;
    if (mo < 1 || mo > 12 || d < 1 || d > 31)
        return false;
    if (h < 0 || h > 23 || mi < 0 || mi > 59 || s < 0 || s > 60)
        return false;
    *out = dl_civil_days(y, mo, d) * 86400 +
           (int64_t)h * 3600 + (int64_t)mi * 60 + s;
    return true;
}

static int64_t dl_row_age(const struct dl_row *row, int64_t now, int64_t bound)
{
    int64_t then = 0;
    int64_t age;
    if (!row || !dl_iso_unix(row->ts, &then))
        return bound;
    age = now - then;
    if (age < 0)
        return 0;
    return age;
}

static bool dl_lock_holder_pid(const char *path, int *pid_out, bool include_shared)
{
#if !defined(__linux__)
    (void)path;
    (void)pid_out;
    (void)include_shared;
    return false;
#else
    struct stat st;
    FILE *f;
    char line[256];
    unsigned maj, min;
    unsigned long ino;
    if (!path || !pid_out || stat(path, &st) != 0)
        return false;
    maj = major(st.st_dev);
    min = minor(st.st_dev);
    ino = (unsigned long)st.st_ino;
    f = fopen("/proc/locks", "re");
    if (!f)
        return false;
    while (fgets(line, sizeof(line), f)) {
        int pid = 0;
        unsigned lm = 0, ln = 0;
        unsigned long lino = 0;
        char mode[6];
        if (sscanf(line, "%*d: FLOCK ADVISORY %5s %d %x:%x:%lu",
                   mode, &pid, &lm, &ln, &lino) != 5 ||
            (strcmp(mode, "WRITE") != 0 &&
             !(include_shared && strcmp(mode, "READ") == 0)))
            continue;
        if (lm == maj && ln == min && lino == ino && pid > 0) {
            *pid_out = pid;
            (void)fclose(f);
            return true;
        }
    }
    (void)fclose(f);
    return false;
#endif
}

#if defined(_WIN32)
static enum dl_beat dl_lock_state(const char *landdir, const char *name, int *pid_out)
{
    (void)landdir;
    (void)name;
    if (pid_out)
        *pid_out = 0;
    return DL_BEAT_UNKNOWN;
}
#else
/* Observes a named lock. Does not create it and does not keep it: status is
 * not a beat. LOCK_EX|LOCK_NB fails while its owner holds the lock. */
static enum dl_beat dl_lock_state(const char *landdir, const char *name, int *pid_out)
{
    char path[4096 + 32];
    int fd;
    int err;
    if (pid_out)
        *pid_out = 0;
    if (!landdir ||
        snprintf(path, sizeof(path), "%s/%s", landdir, name) >=
            (int)sizeof(path))
        return DL_BEAT_UNKNOWN;
    fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT)
            return DL_BEAT_FREE;
        return DL_BEAT_UNKNOWN;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
        (void)flock(fd, LOCK_UN);
        (void)close(fd);
        return DL_BEAT_FREE;
    }
    err = errno;
    (void)close(fd);
    if (err == EWOULDBLOCK || err == EAGAIN) {
        if (pid_out)
            (void)dl_lock_holder_pid(path, pid_out, false);
        return DL_BEAT_HELD;
    }
    return DL_BEAT_UNKNOWN;
}
#endif

static enum dl_timer_unit dl_timer_unit_state(void)
{
#if defined(_WIN32)
    return DL_TIMER_ABSENT;
#else
    const char *home = getenv("HOME");
    char path[4096];
    struct stat st;
    int n;
    if (!home || !home[0])
        return DL_TIMER_UNKNOWN;
    n = snprintf(path, sizeof(path),
                 "%s/.config/systemd/user/timers.target.wants/"
                 "z23-land-step.timer",
                 home);
    if (n <= 0 || (size_t)n >= sizeof(path))
        return DL_TIMER_UNKNOWN;
    if (lstat(path, &st) == 0)
        return DL_TIMER_ARMED;
    return DL_TIMER_ABSENT;
#endif
}

static const char *dl_timer_word(enum dl_timer_unit timer)
{
    if (timer == DL_TIMER_ARMED)
        return "timer_unit=armed";
    if (timer == DL_TIMER_ABSENT)
        return "timer_unit=absent";
    return "timer_unit=unknown";
}

bool dl_queued_precedes(const struct dl_row *row,
                               const struct dl_row *best)
{
    return !best || row->priority_seq < best->priority_seq ||
           (row->priority_seq == best->priority_seq && row->seq < best->seq);
}

/* Which queued row starts next: an unheld row precedes a held one (a
 * publication hold defers its own row, never the rows queued behind it),
 * then the queue order. Train membership and splitting use
 * dl_queued_precedes alone: a cohort keeps its sequence order and its head
 * stays first, held or not. */
bool dl_pick_precedes(const struct dl_row *row, const struct dl_row *best)
{
    if (!best) return true;
    if (row->publication_hold != best->publication_hold)
        return best->publication_hold;
    return dl_queued_precedes(row, best);
}

static const struct dl_row *dl_pick_steer(const char *wt,
                                         const struct dl_row *rows, size_t n)
{
    size_t i;
    const struct dl_row *best = NULL;
    if (!rows)
        return NULL;
    for (i = 0; i < n; i++) {
        if (strcmp(rows[i].state, "inflight") == 0)
            return &rows[i];
    }
    best = dlrb_pick_repair_row(wt, "origin/main", rows, n);
    if (best)
        return best;
    for (i = 0; i < n; i++)
        if (strcmp(rows[i].state, "queued") == 0 && !dlrb_is_parked(&rows[i]) &&
            !dlhg_is_parked(&rows[i]) &&
            dl_pick_precedes(&rows[i], best))
            best = &rows[i];
    return best;
}

static const char *dl_missing_of(const struct dl_row *row)
{
    if (!row)
        return "none";
    if (strcmp(row->state, "queued") == 0)
        return "claim";
    if (strcmp(row->state, "inflight") != 0)
        return "none";
    if (row->phase[0] == '\0' || strcmp(row->phase, "rebase") == 0 ||
        strcmp(row->phase, "regen") == 0)
        return "rebase";
    if (strcmp(row->phase, "prebuild") == 0)
        return "lint";
    if (strcmp(row->phase, "prove") == 0)
        return "proof";
    if (strcmp(row->phase, "push") == 0)
        return row->publication_signature[0] ? "remote_receipt" : "push";
    return "other";
}

static void dl_one_line(const char *in, char *out, size_t cap)
{
    size_t j = 0;
    if (!out || cap == 0)
        return;
    if (!in)
        in = "";
    while (in[0] && j + 1 < cap) {
        char c = in[0];
        if (c == '\n' || c == '\r' || c == '\t')
            c = ' ';
        out[j++] = c;
        in++;
    }
    out[j] = '\0';
}

static void dl_steer_phase(const struct dl_row *row, char *out, size_t cap)
{
    if (strcmp(row->state, "queued") == 0) {
        (void)snprintf(out, cap, "queued");
        return;
    }
    if (row->phase[0])
        (void)snprintf(out, cap, "%s", row->phase);
    else
        (void)snprintf(out, cap, "inflight");
}

static void dl_steer_proof(const struct dl_row *row, char *out, size_t cap)
{
    if (strcmp(row->phase, "prove") == 0) {
        if (row->detail[0])
            dl_one_line(row->detail, out, cap);
        else
            (void)snprintf(out, cap, "pending");
        return;
    }
    if (strcmp(row->phase, "push") == 0) {
        (void)snprintf(out, cap, "passed");
        return;
    }
    (void)snprintf(out, cap, "not_requested");
}

static bool dl_drain_absent(const struct dl_row *row, enum dl_beat beat,
                            enum dl_timer_unit timer, int64_t age,
                            int64_t bound)
{
    if (!row)
        return false;
    if (strcmp(row->state, "queued") != 0)
        return false;
    if (beat != DL_BEAT_FREE)
        return false;
    if (timer == DL_TIMER_ABSENT)
        return true;
    return age >= bound;
}

static bool dl_copy_path(const char *src, char *out, size_t cap)
{
    size_t n;
    if (!src || !out || cap == 0)
        return false;
    n = strlen(src);
    if (n + 1 > cap)
        return false;
    memcpy(out, src, n + 1);
    return true;
}

static bool dl_join_realpath(const char *base, const char *rel,
                             char *out, size_t cap)
{
#if defined(_WIN32)
    (void)base;
    (void)rel;
    (void)out;
    (void)cap;
    return false;
#else
    char joined[PATH_MAX];
    char resolved[PATH_MAX];
    if (!base || !rel || !rel[0])
        return false;
    if (snprintf(joined, sizeof(joined), "%s/%s", base, rel) >=
        (int)sizeof(joined))
        return false;
    if (!realpath(joined, resolved))
        return false;
    return dl_copy_path(resolved, out, cap);
#endif
}

static bool dl_gitdir_file(const char *wt, const char *git_file,
                           char *out, size_t cap)
{
    char buf[512];
    char *p;
    if (!dl_read_file(git_file, buf, sizeof(buf), NULL))
        return false;
    if (strncmp(buf, "gitdir: ", 8) != 0)
        return false;
    p = buf + 8;
    dl_trim(p);
    while (*p == ' ')
        p++;
    if (p[0] == '/')
        return dl_copy_path(p, out, cap);
    return dl_join_realpath(wt, p, out, cap);
}

static bool dl_resolve_gitdir(const char *wt, char *out, size_t cap)
{
    char path[4096];
    struct stat st;
    if (!wt ||
        snprintf(path, sizeof(path), "%s/.git", wt) >= (int)sizeof(path))
        return false;
    if (stat(path, &st) != 0)
        return false;
    if (S_ISDIR(st.st_mode))
        return dl_copy_path(path, out, cap);
    return dl_gitdir_file(wt, path, out, cap);
}

static bool dl_loose_sha(const char *gitdir, const char *ref, char out[80])
{
    char path[4096];
    char buf[80];
    if (!gitdir || !ref ||
        snprintf(path, sizeof(path), "%s/%s", gitdir, ref) >= (int)sizeof(path))
        return false;
    if (!dl_read_file(path, buf, sizeof(buf), NULL))
        return false;
    dl_trim(buf);
    if (!dl_sha_ok(buf))
        return false;
    memcpy(out, buf, 41);
    return true;
}

static bool dl_sha_from_packed(char *text, const char *ref, char out[80])
{
    char *save = NULL;
    char *line;
    if (!text || !ref)
        return false;
    for (line = strtok_r(text, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char *sp;
        if (line[0] == '#' || line[0] == '^' || line[0] == '\0')
            continue;
        sp = strchr(line, ' ');
        if (!sp)
            continue;
        *sp = '\0';
        if (strcmp(sp + 1, ref) != 0)
            continue;
        if (!dl_sha_ok(line))
            return false;
        memcpy(out, line, 40);
        out[40] = '\0';
        return true;
    }
    return false;
}

static bool dl_packed_sha(const char *gitdir, const char *ref, char out[80])
{
    char path[4096];
    char *text;
    bool ok;
    if (!gitdir ||
        snprintf(path, sizeof(path), "%s/packed-refs", gitdir) >=
            (int)sizeof(path))
        return false;
    text = (char *)zcl_malloc(DL_FILE_CAP, "dev.land.packed-refs");
    if (!text)
        return false;
    ok = dl_read_file(path, text, DL_FILE_CAP, NULL) &&
         dl_sha_from_packed(text, ref, out);
    free(text);
    return ok;
}

static bool dl_ref_sha(const char *gitdir, char out[80])
{
    static const char ref[] = "refs/remotes/origin/main";
    if (dl_loose_sha(gitdir, ref, out))
        return true;
    return dl_packed_sha(gitdir, ref, out);
}

static bool dl_common_gitdir(const char *gitdir, char *out, size_t cap)
{
    char path[4096];
    char buf[512];
    if (!gitdir ||
        snprintf(path, sizeof(path), "%s/commondir", gitdir) >=
            (int)sizeof(path))
        return false;
    if (!dl_read_file(path, buf, sizeof(buf), NULL))
        return false;
    dl_trim(buf);
    if (!buf[0])
        return false;
    if (buf[0] == '/')
        return dl_copy_path(buf, out, cap);
    return dl_join_realpath(gitdir, buf, out, cap);
}

static void dl_cached_remote(const char *wt, char *out, size_t cap)
{
    char gitdir[PATH_MAX];
    char common[PATH_MAX];
    char sha[80];
    if (!wt || !wt[0]) {
        (void)snprintf(out, cap, "unknown: no submitter worktree");
        return;
    }
    if (!dl_resolve_gitdir(wt, gitdir, sizeof(gitdir))) {
        (void)snprintf(out, cap, "unknown: gitdir unreadable");
        return;
    }
    if (dl_ref_sha(gitdir, sha) ||
        (dl_common_gitdir(gitdir, common, sizeof(common)) &&
         dl_ref_sha(common, sha))) {
        (void)snprintf(out, cap, "cached:%s", sha);
        return;
    }
    (void)snprintf(out, cap, "unknown: cached origin/main ref missing");
}

static void dl_driver_idle(enum dl_beat beat, enum dl_timer_unit timer,
                           char *out, size_t cap)
{
    if (beat == DL_BEAT_HELD) {
        (void)snprintf(out, cap, "beat_active");
        return;
    }
    if (beat == DL_BEAT_FREE)
        (void)snprintf(out, cap, "idle %s", dl_timer_word(timer));
    else
        (void)snprintf(out, cap, "unknown: step.lock unreadable %s",
                       dl_timer_word(timer));
}

/* A drive may retain queue execution while no individual step owns its lock. */
static bool dl_driver_observed(const struct dl_dirs *d, struct dl_steer_view *s)
{
    int pid = 0;
    enum dl_beat driver = dl_lock_state(d ? d->land : NULL, "drive.lock", &pid);
    if (driver == DL_BEAT_FREE)
        return false;
    if (driver == DL_BEAT_HELD && pid > 0)
        (void)snprintf(s->receiver_driver, sizeof(s->receiver_driver),
                       "drive_active pid:%d", pid);
    else if (driver == DL_BEAT_HELD)
        (void)snprintf(s->receiver_driver, sizeof(s->receiver_driver),
                       "drive_active pid:unknown");
    else
        (void)snprintf(s->receiver_driver, sizeof(s->receiver_driver),
                       "unknown: drive.lock unreadable");
    (void)snprintf(s->wake, sizeof(s->wake),
                   "observe: z23 dev land status");
    return true;
}

static void dl_steer_compose(const struct dl_dirs *d, const struct dl_row *rows,
                             size_t nrows, int64_t now, struct dl_steer_view *s)
{
    const struct dl_row *row;
    enum dl_beat beat;
    enum dl_timer_unit timer;
    int pid = 0;
    int64_t bound = dl_drain_idle_bound_s();
    int64_t age;

    memset(s, 0, sizeof(*s));
    (void)snprintf(s->candidate, sizeof(s->candidate), "none");
    (void)snprintf(s->phase, sizeof(s->phase), "none");
    (void)snprintf(s->owner, sizeof(s->owner), "none");
    (void)snprintf(s->lease, sizeof(s->lease), "none");
    (void)snprintf(s->proof_state, sizeof(s->proof_state), "none");
    (void)snprintf(s->missing, sizeof(s->missing), "none");
    (void)snprintf(s->wake, sizeof(s->wake), "none");
    (void)snprintf(s->remote_state, sizeof(s->remote_state),
                   "unknown: no eligible row");
    (void)snprintf(s->incident, sizeof(s->incident), "none");
    timer = dl_timer_unit_state();
    beat = dl_lock_state(d ? d->land : NULL, "step.lock", &pid);
    dl_driver_idle(beat, timer, s->receiver_driver, sizeof(s->receiver_driver));
    row = dl_pick_steer(d ? d->wt : NULL, rows, nrows);
    if (!row)
        return;
    (void)snprintf(s->candidate, sizeof(s->candidate), "%s", row->tip);
    s->seq = row->seq;
    dl_steer_phase(row, s->phase, sizeof(s->phase));
    dl_steer_proof(row, s->proof_state, sizeof(s->proof_state));
    (void)snprintf(s->missing, sizeof(s->missing), "%s", dl_missing_of(row));
    dl_cached_remote(row->worktree, s->remote_state, sizeof(s->remote_state));
    age = dl_row_age(row, now, bound);
    if (beat == DL_BEAT_HELD) {
        if (pid > 0)
            (void)snprintf(s->owner, sizeof(s->owner), "pid:%d", pid);
        else
            (void)snprintf(s->owner, sizeof(s->owner), "pid:unknown");
        (void)snprintf(s->lease, sizeof(s->lease), "step.lock:held");
        (void)snprintf(s->wake, sizeof(s->wake), "%s", DL_WAKE_BUSY);
        (void)snprintf(s->receiver_driver, sizeof(s->receiver_driver),
                       "beat_active");
        return;
    }
    (void)snprintf(s->owner, sizeof(s->owner), "unclaimed");
    (void)snprintf(s->lease, sizeof(s->lease), "none");
    (void)snprintf(s->wake, sizeof(s->wake), "%s", DL_WAKE_STEP);
    if (dl_driver_observed(d, s))
        return;
    if (beat == DL_BEAT_FREE)
        (void)snprintf(s->receiver_driver, sizeof(s->receiver_driver),
                       "no_active_drain %s", dl_timer_word(timer));
    else
        (void)snprintf(s->receiver_driver, sizeof(s->receiver_driver),
                       "unknown: step.lock unreadable %s",
                       dl_timer_word(timer));
    if (dl_drain_absent(row, beat, timer, age, bound))
        (void)snprintf(s->incident, sizeof(s->incident), "drain_absent");
}

static void dl_steer_append_screen(char *screen, size_t cap, size_t *used,
                                   const struct dl_steer_view *s)
{
    int w;
    if (!screen || !used || !s || *used >= cap)
        return;
    w = snprintf(screen + *used, cap - *used,
                 "steer.candidate: %s\n"
                 "steer.seq: %lld\n"
                 "steer.phase: %s\n"
                 "steer.owner: %s\n"
                 "steer.lease: %s\n"
                 "steer.proof_state: %s\n"
                 "steer.receiver_driver: %s\n"
                 "steer.first_missing_transition: %s\n"
                 "steer.wake_command: %s\n"
                 "steer.remote_state: %s\n"
                 "incident: %s\n",
                 s->candidate, s->seq, s->phase, s->owner, s->lease,
                 s->proof_state, s->receiver_driver, s->missing, s->wake,
                 s->remote_state, s->incident);
    if (w > 0 && (size_t)w < cap - *used)
        *used += (size_t)w;
}

static bool dl_steer_push(struct zcl_command_reply *reply,
                          const struct dl_steer_view *s)
{
    struct json_value obj;
    if (!reply || !s)
        return false;
    json_init(&obj);
    json_set_object(&obj);
    bool ok = json_push_kv_str(&obj, "candidate", s->candidate) &&
         json_push_kv_int(&obj, "seq", s->seq) &&
         json_push_kv_str(&obj, "phase", s->phase) &&
         json_push_kv_str(&obj, "owner", s->owner) &&
         json_push_kv_str(&obj, "lease", s->lease) &&
         json_push_kv_str(&obj, "proof_state", s->proof_state) &&
         json_push_kv_str(&obj, "receiver_driver", s->receiver_driver) &&
         json_push_kv_str(&obj, "first_missing_transition", s->missing) &&
         json_push_kv_str(&obj, "wake_command", s->wake) &&
         json_push_kv_str(&obj, "remote_state", s->remote_state) &&
         json_push_kv(&reply->data, "steer", &obj) &&
         json_push_kv_str(&reply->data, "incident", s->incident);
    json_free(&obj);
    return ok;
}

static bool dl_publication_signature_verify(const struct dl_row *row);
static bool dl_publication_receipt_verify(const struct dl_row *row);

/* Verify only the one matched pair, never every history row. */
static void dl_status_verify_train(struct dlsc_hit *hit,
                                   const struct dl_row *rows, size_t nrows)
{
    if (!hit->published_seq) return;
    for (size_t i = 0; i < nrows; i++) {
        if (rows[i].seq != hit->q_seq) continue;
        if (dl_publication_signature_verify(&rows[i]) &&
            dl_publication_signature_verify(&hit->published_row) &&
            dl_publication_receipt_verify(&hit->published_row)) return;
        break;
    }
    hit->published_seq = 0;
}

static bool dl_fence_status(const struct dl_dirs *d, struct zcl_command_reply *reply);

/* ── status ────────────────────────────────────────────────────────────── */

static const char *dl_hold_display(const struct dl_row *r)
{
    return r->publication_hold ? " publication HELD" : "";
}

static bool dl_push_proof_action(struct json_value *obj,
                                  const struct dl_row *r,
                                  const char *proof_root)
{
    if (strcmp(r->phase, "prove") != 0 ||
        !dl_sha_ok(r->local) || !dl_sha_ok(r->base))
        return true;
    struct json_value step;
    json_init(&step);
    json_set_object(&step);
    bool ok = json_push_kv_str(&step, "command", "dev.proof.step") &&
         json_push_kv_str(&step, "root", proof_root) &&
         json_push_kv_str(&step, "local_commit", r->local) &&
         json_push_kv_str(&step, "remote_base", r->base) &&
         json_push_kv(obj, "proof_step", &step);
    json_free(&step);
    return ok;
}

static bool dl_push_publication_fields(struct json_value *obj,
                                        const struct dl_row *r)
{
    return json_push_kv_str(obj, "publication_target",
                            r->publication_target) &&
           json_push_kv_str(obj, "publication_proof",
                            r->publication_proof) &&
           json_push_kv_str(obj, "publication_bundle",
                            r->publication_bundle) &&
           json_push_kv_str(obj, "publication_signer",
                            r->publication_signer) &&
           json_push_kv_str(obj, "remote_tip", r->remote_tip) &&
           json_push_kv_str(obj, "remote_source", r->remote_source) &&
           json_push_kv_str(obj, "remote_signer", r->remote_signer);
}

static bool dl_push_inflight_evidence(struct json_value *obj,
                                       const struct dl_row *r)
{
    return json_push_kv_str(obj, "detail", r->detail) &&
           json_push_kv_bool(obj, "publication_hold", r->publication_hold) &&
           json_push_kv_str(obj, "dispatch_state",
                            strcmp(r->phase, "push") == 0 ? "unknown" :
                            "not_attempted") &&
           /* The queue has no canonical publication or receipt roots. */
           json_push_kv_str(obj, "acceptance_state", "unknown");
}

static bool dl_push_inflight(struct json_value *obj, const struct dl_row *r,
                             const char *proof_root, long long now)
{
    long long elapsed = now - r->started;
    if (elapsed < 0)
        elapsed = 0;
    dl_life_reply(r, obj);
    return json_push_kv_int(obj, "seq", r->seq) &&
           json_push_kv_str(obj, "tip", r->tip) &&
           json_push_kv_str(obj, "phase", r->phase) &&
           json_push_kv_int(obj, "attempt", r->attempt) &&
           json_push_kv_int(obj, "elapsed_s", elapsed) &&
           json_push_kv_str(obj, "base", r->base) &&
           json_push_kv_str(obj, "local", r->local) &&
           json_push_kv_str(obj, "tree", r->tree) &&
           json_push_kv_str(obj, "proof_intent", r->proof_intent) &&
           dl_stack_status(obj, r->stack_base, r->stack_cuts) &&
           dl_push_inflight_evidence(obj, r) &&
           dl_push_publication_fields(obj, r) &&
           dl_push_proof_action(obj, r, proof_root);
}

static bool dl_push_fence_disposition(struct json_value *item, const struct dl_row *r)
{
    return json_push_kv_str(item, "acceptance_state", "unknown") &&
        json_push_kv_int(item, "fence_peer", r->fence_peer) &&
        json_push_kv_str(item, "historical_git_acceptance",
                         strcmp(r->state, "landed") == 0 ? "verified" : "unknown") &&
        json_push_kv_str(item, "future_dispatch",
                         strcmp(r->state, "fenced") == 0 ? "fenced" : "complete");
}

static bool dl_push_outcome_times(struct json_value *item, const struct dl_row *r)
{
    dl_life_reply(r, item);
    /* ts is submission time; legacy outcomes may have no recorded completion. */
    return json_push_kv_str(item, "ts", r->ts) &&
        (strcmp(r->state, "landed") != 0 || r->landed_at <= 0 ||
         json_push_kv_int(item, "landed_at", r->landed_at));
}

/* The concrete next command for a row that ended in conflict or failed.
 * Text only: nothing here runs git or touches the queue. Returns false for
 * any other state. `row` may be NULL (placeholders then stand in). */
bool dl_row_next_text(const struct dl_row *row, const char *state,
                      char *out, size_t cap)
{
    char submit[512];
    bool conflict = strcmp(state, "conflict") == 0;
    const char *wt = row && row->worktree[0] &&
                     strlen(row->worktree) < 300 ? row->worktree : "<lane>";
    if (!conflict && strcmp(state, "failed") != 0)
        return false;
    (void)snprintf(submit, sizeof(submit),
                   "z23-dev dev land submit --worktree=%s", wt);
    if (conflict)
        (void)snprintf(out, cap, "git fetch origin main, rebase this lane on "
                       "origin/main, then submit again: %s", submit);
    else if (row && strstr(row->detail, "; log: "))
        /* The gate-diagnostic detail already names its log, and
         * test_dev_land_watch_phase.c pins the bare status text for it. */
        (void)snprintf(out, cap, "z23 dev land status");
    else if (row && row->log_path[0] && strlen(row->log_path) < 300)
        (void)snprintf(out, cap, "read the log at %s, fix the cause, then "
                       "submit again: %s", row->log_path, submit);
    else
        (void)snprintf(out, cap, "z23 dev land status names the failure; fix "
                       "the cause, then submit again: %s", submit);
    return true;
}

static bool dl_push_failed_next(struct json_value *item, const struct dl_row *r)
{
    char text[1100];
    if (!dl_row_next_text(r, r->state, text, sizeof(text)))
        return true;
    return json_push_kv_str(item, "next_action", text);
}

static bool dl_push_outcome_detail(struct json_value *item, const struct dl_row *r)
{
    return json_push_kv_str(item, "detail", r->detail) &&
           dl_stack_status(item, r->stack_base, r->stack_cuts) &&
           dl_engine_refs_render(item, r->engine_refs) && dl_push_failed_next(item, r);
}

static bool dl_push_outcome_row(struct json_value *arr,
                                const struct dl_row *r)
{
    struct json_value item;
    bool ok;
    json_init(&item);
    json_set_object(&item);
    ok = json_push_kv_int(&item, "seq", r->seq) &&
         dl_push_outcome_times(&item, r) &&
         json_push_kv_str(&item, "tip", r->tip) &&
         json_push_kv_str(&item, "state", r->state) &&
         dl_push_fence_disposition(&item, r) &&
         json_push_kv_int(&item, "attempt", r->attempt) &&
         json_push_kv_str(&item, "tip_pushed", r->pushed) &&
         json_push_kv_str(&item, "remote_tip", r->remote_tip) &&
         json_push_kv_str(&item, "remote_source", r->remote_source) &&
         json_push_kv_str(&item, "remote_signer", r->remote_signer) &&
         json_push_kv_str(&item, "remote_signature",
                          r->remote_signature) &&
         json_push_kv_str(&item, "dimension", r->dimension) &&
         json_push_kv_str(&item, "log_path", r->log_path) &&
         dl_push_outcome_detail(&item, r) &&
         json_push_back(arr, &item);
    json_free(&item);
    return ok;
}

struct dl_outcome_tail {
    struct dl_row *last;
    size_t *count;
    struct dlmr_window *window;
    struct dlsc_hit *hit;
    size_t nhits;
};

static bool dl_collect_outcome_tail(const struct dl_row *row, void *context)
{
    struct dl_outcome_tail *tail = context;
    dlmr_note(tail->window, row->seq, row->state, row->dimension,
              row->worktree, row->tip, row->detail);
    for (size_t i = 0; i < tail->nhits; i++)
        dlsc_hit_outcome(&tail->hit[i], row);
    if (*tail->count == 10) {
        for (size_t k = 1; k < *tail->count; k++)
            tail->last[k - 1] = tail->last[k];
        (*tail->count)--;
    }
    tail->last[(*tail->count)++] = *row;
    return true;
}

static bool dl_status_flag(const struct zcl_command_request *req, const char *key)
{
    const struct json_value *v = req && req->input ? json_get(req->input, key) : NULL;
    return v && v->type == JSON_BOOL && json_get_bool(v);
}

static bool dl_status_paths_fit(const struct dl_dirs *d, char *qpath,
                                size_t qcap, char *opath, size_t ocap,
                                struct zcl_command_reply *reply)
{
    if (snprintf(qpath, qcap, "%s/queue.jsonl", d->land) >= (int)qcap ||
        snprintf(opath, ocap, "%s/outcomes.jsonl", d->land) >= (int)ocap) {
        dl_fail(reply, "QUEUE_READ_FAILED", "status",
                "the queue paths do not fit their buffers",
                "platform_state_root too long");
        return false;
    }
    return true;
}

struct dl_status_view {
    struct dl_row *rows;
    size_t nrows, nqueued, nlast, noutcomes, nred;
    bool have_inflight, want_json, poll;
    bool brief;
    struct dlsc_recent recent;
    struct dlsc_hit hit;
    struct dlsc_hit *batch;
    size_t nbatch;
    struct dl_row last[10];
    struct dlmr_suspect main_red[DLMR_SUSPECTS_MAX];
    struct json_value outcomes;
};

static bool dl_status_bucket_rows(struct dl_status_view *v, struct json_value *data,
                                  const char *wt, long long now)
{
    const struct dl_row *flight = NULL;
    for (size_t i = 0; i < v->nrows; i++) {
        const struct dl_row *row = &v->rows[i];
        if (strcmp(row->state, "queued") == 0)
            v->nqueued++;
        else if (!flight && strcmp(row->state, "inflight") == 0)
            flight = row;
    }
    v->have_inflight = flight != NULL;
    if (v->brief) { v->recent.flight = flight; return true; }
    if (!flight)
        return true;
    struct json_value inflight = {0};
    json_set_object(&inflight);
    bool ok = dl_push_inflight(&inflight, flight, wt, now);
    if (ok) {
        dl_train_status(&inflight, v->rows, v->nrows);
        ok = json_push_kv(data, "in_flight", &inflight);
    }
    json_free(&inflight);
    return ok;
}

static bool dl_status_push_outcome(struct json_value *outcomes,
                                    const struct dl_row *r, bool compact,
                                    const struct dlmr_suspect *sus, size_t nsus)
{
    return (compact ? dlsc_push_row(outcomes, r)
                    : dl_push_outcome_row(outcomes, r)) &&
           dlmr_push_row_hint(&outcomes->children[outcomes->num_children - 1],
                              sus, nsus, r->seq, r->tip);
}

static bool dl_status_collect_outcomes(struct dl_status_view *v, const char *opath,
                                       char *read_why, size_t why_cap,
                                       enum dl_history_result *history_result)
{
    struct dlmr_window window = {0};
    if (v->brief) {
        *history_result = dl_history_read_result(opath, dlsc_record_recent, &v->recent, read_why, why_cap);
        return *history_result == DL_HISTORY_OK;
    }
    /* The last ten outcomes, oldest first; the window behind the main-red
     * advisory is folded from the same single pass. */
    struct dl_outcome_tail tail = {v->last, &v->nlast, &window,
                                   v->batch ? v->batch : &v->hit, v->batch ? v->nbatch : 1};
    *history_result = dl_history_read_result(opath, dl_collect_outcome_tail, &tail, read_why, why_cap);
    if (*history_result != DL_HISTORY_OK || v->poll)
        return *history_result == DL_HISTORY_OK;
    v->nred = dlmr_suspects(&window, v->main_red, DLMR_SUSPECTS_MAX);
    bool compact = !v->want_json;
    bool selected = dlsc_hit_is_listed(&v->hit, &v->hit.o_row);
    v->noutcomes = v->nlast + (selected ? 1u : 0u);
    /* The caller's own row leads, wherever it sits in the ledger. */
    if (selected && !dl_status_push_outcome(&v->outcomes, &v->hit.o_row, compact,
                                             v->main_red, v->nred))
        return false;
    size_t first = compact ? dlsc_first(v->nlast) : 0;
    for (size_t k = 0; k < v->nlast; k++) {
        if (dlsc_hit_is_listed(&v->hit, &v->last[k]))
            v->noutcomes--;
        else if (k >= first && !dl_status_push_outcome(&v->outcomes, &v->last[k],
                                                       compact, v->main_red, v->nred))
            return false;
    }
    return true;
}

static bool dl_status_screen_header(size_t nqueued,
                                    bool have_inflight, char *screen,
                                    size_t cap, size_t *used)
{
    int w = snprintf(screen, cap,
                     "land: %zu queued, %s\n", nqueued,
                     have_inflight ? "1 in flight" : "nothing in flight");
    if (w <= 0 || (size_t)w >= cap)
        return false;
    *used = (size_t)w;
    return true;
}

static bool dl_status_screen_inflight(struct dl_row *rows, size_t nrows,
                                      long long now, char *screen,
                                      size_t cap, size_t *used)
{
    for (size_t i = 0; i < nrows; i++) {
        long long elapsed;
        int w;
        if (strcmp(rows[i].state, "inflight") != 0)
            continue;
        elapsed = now - rows[i].started;
        if (elapsed < 0)
            elapsed = 0;
        w = snprintf(screen + *used, cap - *used,
                     "  #%lld %.12s %-8s attempt %lld, %llds%s\n",
                     rows[i].seq, rows[i].tip, rows[i].phase,
                     rows[i].attempt, elapsed, dl_hold_display(&rows[i]));
        if (w <= 0 || (size_t)w >= cap - *used)
            return false;
        *used += (size_t)w;
    }
    return true;
}

static bool dl_status_screen_queued(struct dl_row *rows, size_t nrows,
                                    char *screen, size_t cap, size_t *used)
{
    for (size_t i = 0; i < nrows; i++) {
        int w;
        if (strcmp(rows[i].state, "queued") != 0)
            continue;
        w = snprintf(screen + *used, cap - *used,
                     "  #%lld %.12s %s priority #%lld%s\n",
                     rows[i].seq, rows[i].tip,
                     dlhg_is_parked(&rows[i]) ? DLHG_PHASE :
                     dlrb_is_parked(&rows[i]) ? "parked" : "queued",
                     rows[i].priority_seq, dl_hold_display(&rows[i]));
        if (w <= 0 || (size_t)w >= cap - *used)
            return false;
        *used += (size_t)w;
    }
    return dlrb_screen(rows, nrows, screen, cap, used);
}

/* One screen line for a non-landed outcome. A conflict or failed row also
 * shows the first line of its detail, cut to 80 bytes, so the reason is
 * visible without a second command. */
static int dl_status_other_line(const struct dl_row *r, char *at, size_t cap)
{
    char head[84] = "";
    size_t n = 0;
    if (strcmp(r->state, "conflict") == 0 || strcmp(r->state, "failed") == 0) {
        while (r->detail[n] && r->detail[n] != '\n' && n < 80)
            n++;
        (void)snprintf(head, sizeof(head), " - %.*s", (int)n, r->detail);
    }
    return snprintf(at, cap, "  #%lld %.12s %s %s%s%s%s\n", r->seq, r->tip,
                    r->state, r->dimension[0] ? r->dimension : "",
                    r->log_path[0] ? " " : "", r->log_path,
                    n ? head : "");
}

static bool dl_status_screen_outcomes(const struct dl_row *last, size_t nlast,
                                      char *screen, size_t cap, size_t *used)
{
    for (size_t k = 0; k < nlast; k++) {
        int w;
        if (strcmp(last[k].state, "landed") == 0)
            w = snprintf(screen + *used, cap - *used,
                         "  #%lld %.12s landed as %.12s\n", last[k].seq,
                         last[k].tip, last[k].pushed);
        else
            w = dl_status_other_line(&last[k], screen + *used, cap - *used);
        if (w <= 0 || (size_t)w >= cap - *used)
            return false;
        *used += (size_t)w;
    }
    return true;
}

static void dl_status_read_failure(struct zcl_command_reply *reply,
    enum dl_history_result history_result, const char *read_why, const char *qpath)
{
    const char *message = history_result == DL_HISTORY_CHANGED
        ? "outcomes changed while reading; retry status"
        : read_why[0] ? "cannot read the outcomes file" : "cannot encode the status reply";
    dl_fail(reply, "QUEUE_READ_FAILED", "status", message,
            dl_reason_or_path(read_why, qpath));
    if (history_result == DL_HISTORY_CHANGED) {
        reply->error.retryable = true;
        reply->error.human_action_required = false;
        (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action),
                       "%s", "z23 dev land status");
        (void)zcl_command_reply_add_next(reply, "dev.land.status", "{}",
                                        "retry the read-only status snapshot");
    }
}

/* One bounded, read-only comparison in the existing landing object store. */
static int dl_status_ancestor_probe(const struct dl_dirs *d,
                                    const struct dl_row *row,
                                    const struct dl_row *target,
                                    int timeout_ms,
                                    bool *timed_out)
{
    const char *args[] = { "--no-replace-objects", "merge-base", "--is-ancestor",
                           row->tip, target->tip, NULL };
    return dl_git_observed(d->wt, args, NULL, 0, timeout_ms, timed_out);
}

static bool dl_status_ancestor_skip(const struct dl_row *row,
                                    const struct dl_row *target)
{
    return row->seq == target->seq ||
           (strcmp(row->state, "queued") && strcmp(row->state, "inflight")) ||
           !strcmp(row->tip, target->tip);
}

static const char *dl_status_ancestor_probe_fail(int rc, bool timed_out)
{
    if (timed_out) return "comparison budget exhausted";
    if (rc != 0 && rc != 1) return "ancestry unavailable";
    return NULL;
}

static bool dl_status_ancestor_record(struct json_value *rows,
                                      const struct dl_row *row)
{
    struct json_value item;
    json_init(&item);
    json_set_object(&item);
    if (!json_push_kv_int(&item, "seq", row->seq) ||
        !json_push_kv_str(&item, "tip", row->tip) ||
        !json_push_kv_str(&item, "state", row->state)) {
        json_free(&item);
        return false;
    }
    bool added = json_push_back(rows, &item);
    json_free(&item);
    return added;
}

static const struct dl_row *dl_status_live_seq(const struct dl_row *rows,
                                                size_t nrows, int64_t seq)
{
    for (size_t i = 0; i < nrows; ++i)
        if (rows[i].seq == seq &&
            (!strcmp(rows[i].state, "queued") || !strcmp(rows[i].state, "inflight")))
            return &rows[i];
    return NULL;
}

static const struct dl_row *dl_status_ancestor_target(const struct dl_row *rows,
    size_t nrows, const struct dlsc_hit *hit)
{
    enum dlsc_where where = dlsc_hit_where(hit);
    if (where != DLSC_QUEUED && where != DLSC_IN_FLIGHT) return NULL;
    return dl_status_live_seq(rows, nrows, hit->seq);
}

static const char *dl_status_ancestor_scan(const struct dl_dirs *d,
    const struct dl_row *rows, size_t nrows, const struct dl_row *target,
    struct json_value *found, size_t *checked, int64_t start, bool *ok)
{
    for (size_t i = 0; i < nrows; ++i) {
        const struct dl_row *row = &rows[i];
        if (dl_status_ancestor_skip(row, target)) continue;
        int64_t now = platform_time_monotonic_ms();
        if (now < start) return "clock unavailable";
        int64_t remaining = 500 - (now - start);
        if (*checked == 64 || remaining <= 0) return "comparison budget exhausted";
        if (!dl_sha_ok(row->tip)) return "queued tip unavailable";
        bool timed_out = false;
        int rc = dl_status_ancestor_probe(d, row, target,
                                          remaining < 100 ? (int)remaining : 100,
                                          &timed_out);
        ++*checked;
        const char *fail = dl_status_ancestor_probe_fail(rc, timed_out);
        if (fail) return fail;
        if (rc == 0 && !dl_status_ancestor_record(found, row)) { *ok = false; return ""; }
    }
    return "";
}

static const char *dl_status_ancestor_ready(const struct dl_dirs *d,
    const struct dl_row *target, int64_t start)
{
    struct stat st;
    if (!target) return "target not live";
    if (!dl_sha_ok(target->tip)) return "target tip unavailable";
    if (stat(d->wt, &st) != 0 || !S_ISDIR(st.st_mode)) return "repository unavailable";
    if (start <= 0) return "clock unavailable";
    bool timed_out = false;
    int rc = dl_status_ancestor_probe(d, target, target, 100, &timed_out);
    if (timed_out) return "comparison budget exhausted";
    if (rc != 0) return "target object or repository unavailable";
    return "";
}

/* Extra ancestry comparisons are opt-in; incomplete work stays unknown. */
static bool dl_status_ancestors(struct json_value *data, const struct dl_dirs *d,
    const struct dl_row *rows, size_t nrows, const struct dlsc_hit *hit,
    const struct zcl_command_request *req)
{
    const struct json_value *details = req && req->input ? json_get(req->input, "details") : NULL;
    if (!hit->seq || !details || details->type != JSON_BOOL || !json_get_bool(details)) return true;
    const struct dl_row *target = dl_status_ancestor_target(rows, nrows, hit);
    struct json_value object, found;
    json_init(&object); json_set_object(&object);
    json_init(&found); json_set_array(&found);
    const char *reason = "";
    size_t checked = 0;
    bool ok = true;
    int64_t start = platform_time_monotonic_ms();
    reason = dl_status_ancestor_ready(d, target, start);
    if (!reason[0]) reason = dl_status_ancestor_scan(d, rows, nrows, target, &found, &checked, start, &ok);
    ok = ok && json_push_kv_str(&object, "status", reason[0] ? "unknown" : "complete") &&
         json_push_kv_str(&object, "reason", reason) &&
         json_push_kv_int(&object, "comparisons", (int64_t)checked) &&
         json_push_kv(&object, "rows", &found) &&
         json_push_kv(data, "queued_ancestors", &object);
    json_free(&found); json_free(&object);
    return ok;
}

/* An explicit pair never falls through to a partial queue-wide scan. */
static bool dl_status_exact_filters(const struct json_value *in)
{
    const struct json_value *details = json_get(in, "details");
    const struct json_value *poll = json_get(in, "poll");
    return !(details && details->type == JSON_BOOL && json_get_bool(details)) &&
           !(poll && poll->type == JSON_BOOL && json_get_bool(poll)) &&
           !json_get(in, "tip") && !json_get(in, "note");
}

static bool dl_status_exact_valid(const struct zcl_command_request *req,
                                  struct zcl_command_reply *reply)
{
    const struct json_value *in = req ? req->input : NULL;
    const struct json_value *prior = json_get(in, "ancestor_seq");
    if (!prior) return true;
    const struct json_value *seq = json_get(in, "seq");
    if (seq && seq->type == JSON_INT && json_get_int(seq) > 0 &&
        prior->type == JSON_INT && json_get_int(prior) > 0 &&
        json_get_int(prior) < json_get_int(seq) && dl_status_exact_filters(in))
        return true;
    dl_fail(reply, "BAD_INPUT", "status",
            "ancestor_seq must be positive and smaller than seq; omit tip, note, poll=true and details=true",
            "input.ancestor_seq");
    return false;
}

struct dl_exact_relation {
    int64_t seq, prior_seq;
    const struct dl_row *target, *prior;
    const char *relation, *reason;
    int comparisons;
};

static void dl_status_exact_probe(const struct dl_dirs *d, struct dl_exact_relation *r)
{
    struct stat st;
    if (!r->target) r->reason = "target not live";
    else if (!r->prior) r->reason = "ancestor not live";
    else if (!dl_sha_ok(r->target->tip) || !dl_sha_ok(r->prior->tip))
        r->reason = "tip unavailable";
    else if (stat(d->wt, &st) != 0 || !S_ISDIR(st.st_mode))
        r->reason = "repository unavailable";
    else {
        bool timed_out = false;
        int rc = dl_status_ancestor_probe(d, r->prior, r->target, 100, &timed_out);
        r->comparisons = 1;
        if (timed_out) r->reason = "comparison budget exhausted";
        else if (rc == 0) r->relation = "ancestor";
        else if (rc == 1) r->relation = "not_ancestor";
        else r->reason = "ancestry unavailable";
    }
}

static bool dl_status_exact_emit(struct json_value *data, const struct dl_exact_relation *r)
{
    struct json_value object;
    json_init(&object); json_set_object(&object);
    bool ok = json_push_kv_int(&object, "seq", r->seq) &&
        json_push_kv_int(&object, "ancestor_seq", r->prior_seq) &&
        (!r->target || json_push_kv_str(&object, "tip", r->target->tip)) &&
        (!r->prior || json_push_kv_str(&object, "ancestor_tip", r->prior->tip)) &&
        json_push_kv_str(&object, "graph", "local_landing_repository") &&
        json_push_kv_str(&object, "relation", r->relation) &&
        json_push_kv_str(&object, "reason", r->reason) &&
        json_push_kv_int(&object, "comparisons", r->comparisons) &&
        json_push_kv(data, "ancestor_relation", &object);
    json_free(&object);
    return ok;
}

/* One Git invocation; missing rows, repository or objects stay unknown. */
static bool dl_status_exact_relation(struct json_value *data, const struct dl_dirs *d,
                                     const struct dl_row *rows, size_t nrows,
                                     const struct zcl_command_request *req)
{
    const struct json_value *value = json_get(req->input, "ancestor_seq");
    if (!value) return true;
    struct dl_exact_relation r = {
        .seq = json_get_int(json_get(req->input, "seq")),
        .prior_seq = json_get_int(value), .relation = "unknown", .reason = ""
    };
    r.target = dl_status_live_seq(rows, nrows, r.seq);
    r.prior = dl_status_live_seq(rows, nrows, r.prior_seq);
    dl_status_exact_probe(d, &r);
    return dl_status_exact_emit(data, &r);
}

static bool dl_status_ancestry(struct json_value *data, const struct dl_dirs *d,
    const struct dl_row *rows, size_t nrows, const struct dlsc_hit *hit,
    const struct zcl_command_request *req)
{
    return dl_status_ancestors(data, d, rows, nrows, hit, req) &&
           dl_status_exact_relation(data, d, rows, nrows, req);
}

static bool dl_status_batch_valid(const struct json_value *input, const struct json_value *seqs)
{
    const struct json_value *poll = json_get(input, "poll");
    if (seqs->type != JSON_ARR || !seqs->num_children || seqs->num_children > 8 ||
        input->num_children != (poll ? 2u : 1u) + (json_get(input, "brief") != NULL) ||
        (poll && (poll->type != JSON_BOOL || !json_get_bool(poll))))
        return false;
    for (size_t i = 0; i < seqs->num_children; i++) {
        const struct json_value *seq = &seqs->children[i];
        if (seq->type != JSON_INT || json_get_int(seq) <= 0) return false;
        for (size_t j = 0; j < i; j++)
            if (json_get_int(&seqs->children[j]) == json_get_int(seq)) return false;
    }
    return true;
}

static bool dl_status_open(const struct zcl_command_request *req,
                           struct zcl_command_reply *reply, struct dl_dirs *d)
{
    const struct json_value *seqs = req ? json_get(req->input, "seqs") : NULL;
    if (seqs && !dl_status_batch_valid(req->input, seqs)) {
        dl_fail(reply, "BAD_INPUT", "status",
                "supply 1 to 8 distinct positive sequences alone or with poll=true", "input.seqs");
        return false;
    }
    if (!dl_status_exact_valid(req, reply)) return false;
    if (dl_dirs_resolve(d, false)) return true;
    dl_fail(reply, "STATE_DIR_FAILED", "status",
            "the existing owner-private state root is unavailable",
            "platform_state_root_existing");
    return false;
}

static bool dl_status_hit_begin(struct dl_status_view *v, const struct zcl_command_request *req)
{
    if (v->brief) return true;
    const struct json_value *seqs = req ? json_get(req->input, "seqs") : NULL;
    if (!seqs) {
        dlsc_hit_init(&v->hit, req ? req->input : NULL);
        for (size_t i = 0; i < v->nrows; i++)
            dlsc_hit_queue(&v->hit, &v->rows[i]);
        return true;
    }
    /* Each hit can retain two full rows. Keep batch storage off the stack. */
    v->poll = true;
    v->nbatch = seqs->num_children;
    v->batch = zcl_calloc(v->nbatch, sizeof(*v->batch), "dev.land.status.batch");
    if (!v->batch) return false;
    for (size_t j = 0; j < v->nbatch; j++) {
        v->batch[j].active = true;
        v->batch[j].seq = json_get_int(&seqs->children[j]);
        for (size_t i = 0; i < v->nrows; i++)
            dlsc_hit_queue(&v->batch[j], &v->rows[i]);
    }
    return true;
}

static size_t dl_status_data_budget(const struct zcl_command_request *req)
{
    if (req && req->success_data_budget_provided)
        return req->success_data_budget;
    /* Direct handlers lack the registry's envelope measurement. */
    size_t cap = 65536;
    if (req && req->budget_bytes && req->budget_bytes < cap)
        cap = req->budget_bytes;
    return cap > 1024 ? cap - 1024 : 0;
}

#if !defined(_WIN32)
enum { DL_LOG_TAIL = 16384, DL_LOG_LINES = 16 };

static int dl_status_log_open(const struct dl_dirs *d, const char *path)
{
    size_t prefix = strlen(d->logs);
    if (strncmp(path, d->logs, prefix) != 0 || path[prefix] != '/') return -1;
    const char *name = path + prefix + 1;
    /* Attempt logs are direct children. Never resolve a ledger-supplied directory. */
    if (!name[0] || strchr(name, '/') || !strcmp(name, ".") || !strcmp(name, ".."))
        return -1;
    int flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC;
    int land = open(d->land, flags | O_DIRECTORY);
    if (land < 0) return -1;
    int logs = openat(land, "logs", flags | O_DIRECTORY);
    close(land);
    if (logs < 0) return -1;
    int fd = openat(logs, name, flags | O_NONBLOCK);
    close(logs);
    return fd;
}

static ssize_t dl_status_log_tail(int fd, char tail[DL_LOG_TAIL + 1], bool *partial)
{
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) return -1;
    off_t start = st.st_size > DL_LOG_TAIL ? st.st_size - DL_LOG_TAIL : 0;
    *partial = start > 0;
    return pread(fd, tail, (size_t)(st.st_size - start), start);
}

static const char *dl_status_terminal_string_end(const char *p, const char *end)
{
    while (p < end) {
        if (*p == '\a') return p + 1;
        if (*p == '\033' && end - p > 1 && p[1] == '\\') return p + 2;
        p++;
    }
    return p;
}

static const char *dl_status_csi_end(const char *p, const char *end)
{
    while (p < end && *p >= ' ' && *p <= '?') p++;
    return p < end && *p >= '@' && *p <= '~' ? p + 1 : p;
}

/* Consume CSI, terminal strings (OSC, DCS, SOS, PM and APC), and short escapes. */
static const char *dl_status_escape_end(const char *p, const char *end)
{
    if (p == end) return p;
    char kind = *p++;
    if (kind == '[') return dl_status_csi_end(p, end);
    if (kind && strchr("]PX^_", kind))
        return dl_status_terminal_string_end(p, end);
    if (kind < ' ' || kind > '~') return p - 1;
    if (kind > '/') return p;
    while (p < end && *p >= ' ' && *p <= '/') p++;
    return p < end && *p >= '0' && *p <= '~' ? p + 1 : p;
}

static void dl_status_log_ascii(char *text, size_t len)
{
    char *out = text;
    const char *end = text + len;
    for (const char *p = text; p < end;) {
        unsigned char ch = (unsigned char)*p++;
        if (ch == '\033')
            p = dl_status_escape_end(p, end);
        else if (ch == '\n' || (ch >= ' ' && ch <= '~'))
            *out++ = (char)ch;
    }
    *out = '\0';
}

static const char *dl_status_failure_marker(const char *line)
{
    const char *marker = strstr(line, "FAIL");
    if (!marker) marker = strstr(line, "error:");
    return marker ? marker : strstr(line, "NEW ");
}

static char *dl_status_excerpt_start(char *text)
{
    char *recent[DL_LOG_LINES];
    char *marked = NULL;
    size_t lines = 0;
    for (char *p = text; *p;) {
        char *end = strchr(p, '\n');
        if (end) *end = '\0';
        if (p[strspn(p, " ")]) {
            recent[lines % DL_LOG_LINES] = p;
            if (dl_status_failure_marker(p))
                marked = lines ? recent[(lines - 1) % DL_LOG_LINES] : p;
            lines++;
        }
        if (!end) break;
        *end = '\n';
        p = end + 1;
    }
    if (marked) return marked;
    size_t first = lines > DL_LOG_LINES ? lines - DL_LOG_LINES : 0;
    return lines ? recent[first % DL_LOG_LINES] : text;
}

static size_t dl_status_excerpt_lines(char *p, const char *lines[DL_LOG_LINES])
{
    size_t count = 0;
    while (*p && count < DL_LOG_LINES) {
        char *end = strchr(p, '\n');
        if (end) *end = '\0';
        if (p[strspn(p, " ")]) lines[count++] = p;
        if (!end) break;
        p = end + 1;
    }
    return count;
}

static void dl_status_excerpt_copy(char *p, char out[DLSC_EXCERPT_MAX + 1])
{
    const char *lines[DL_LOG_LINES];
    size_t count = dl_status_excerpt_lines(p, lines);
    size_t used = 0;
    for (size_t i = 0; i < count; i++) {
        if (i) out[used++] = '\n';
        /* Reserve bytes for later lines even when a source line is huge. */
        size_t left = count - i;
        size_t cap = (DLSC_EXCERPT_MAX - used - (left - 1)) / left;
        const char *line = lines[i];
        const char *marker = dl_status_failure_marker(line);
        if (marker && (size_t)(marker - line) + 6 > cap)
            line = marker - cap / 3;
        size_t len = strlen(line);
        if (len > cap) len = cap;
        memcpy(out + used, line, len);
        used += len;
    }
    out[used] = '\0';
}

static void dl_status_failure_excerpt(const struct dl_dirs *d,
                                      const struct dlsc_hit *hit,
                                      char out[DLSC_EXCERPT_MAX + 1])
{
    if (!hit->seq || !dlsc_hit_is_listed(hit, &hit->o_row) ||
        strcmp(hit->o_row.state, "failed") != 0 || !hit->o_row.log_path[0])
        return;
    int fd = dl_status_log_open(d, hit->o_row.log_path);
    if (fd < 0) return;
    char tail[DL_LOG_TAIL + 1];
    bool partial = false;
    ssize_t len = dl_status_log_tail(fd, tail, &partial);
    close(fd);
    if (len <= 0) return;
    char *end = tail + len;
    char *newline = partial ? memchr(tail, '\n', (size_t)len) : NULL;
    /* Prefer whole lines, but retain a diagnostic on a single oversized line. */
    char *start = newline && newline + 1 < end ? newline + 1 : tail;
    dl_status_log_ascii(start, (size_t)(end - start));
    dl_status_excerpt_copy(dl_status_excerpt_start(start), out);
}
#endif

static bool dl_status_push_screen(struct json_value *data,
                                  const struct dl_status_view *v, long long now,
                                  const struct dl_steer_view *steer,
                                  size_t budget)
{
    char screen[DLSC_SCREEN_CAP];
    size_t used;
    if (!dl_status_screen_header(v->nqueued, v->have_inflight, screen,
                                 sizeof(screen), &used))
        return false;
    size_t header = used;
    bool rendered =
        dl_status_screen_inflight(v->rows, v->nrows, now, screen, sizeof(screen), &used) &&
        dl_status_screen_queued(v->rows, v->nrows, screen, sizeof(screen), &used) &&
        dlmr_screen(v->main_red, v->nred, screen, sizeof(screen), &used) &&
        dl_status_screen_outcomes(v->last, v->nlast, screen, sizeof(screen), &used);
    if (!rendered)
        screen[used] = '\0';
    dl_steer_append_screen(screen, sizeof(screen), &used, steer);
    struct json_value text = {.type = JSON_STR, .val.s = screen};
    /* Escaped screen text is secondary to the structured snapshot. */
    if (json_write(&text, NULL, 0) > budget / 3)
        screen[header] = '\0';
    return json_push_kv(data, "screen", &text);
}

static bool dl_status_selections(struct dl_status_view *v, struct json_value *data)
{
    if (!v->batch) {
        dl_status_verify_train(&v->hit, v->rows, v->nrows);
        return dlsc_push_mine(data, &v->hit);
    }
    for (size_t i = 0; i < v->nbatch; i++)
        dl_status_verify_train(&v->batch[i], v->rows, v->nrows);
    return dlsc_push_submissions(data, v->batch, v->nbatch);
}

static bool dl_status_push_result(struct zcl_command_reply *reply,
                                  const struct zcl_command_request *req,
                                  const struct dl_dirs *d, struct dl_status_view *v,
                                  long long now)
{
    struct json_value *data = &reply->data;
    size_t budget = dl_status_data_budget(req);
    struct dl_steer_view steer;
    dl_steer_compose(d, v->rows, v->nrows, now, &steer);
    if (v->brief)
        return dlsc_coordinator(data, &v->recent, v->rows, v->nrows, v->nqueued,
                                now, steer.incident, budget);
    if (!json_push_kv_str(data, "leaf", DL_LEAF) ||
        !json_push_kv_int(data, "queued_count", (int64_t)v->nqueued) ||
        !dl_status_selections(v, data) || !dl_steer_push(reply, &steer))
        return false;
    if (v->poll && !dlsc_brief_replace(data))
        return false;
    if (!dl_status_ancestry(data, d, v->rows, v->nrows, &v->hit, req) ||
        !dl_fence_status(d, reply))
        return false;
    if (v->poll)
        return json_write(data, NULL, 0) <= budget;
    char excerpt[DLSC_EXCERPT_MAX + 1] = {0};
#if !defined(_WIN32)
    dl_status_failure_excerpt(d, &v->hit, excerpt);
#endif
    return dlmr_push_status(data, v->main_red, v->nred) &&
           dlrb_push_status(data, v->rows, v->nrows) &&
           (v->want_json || dl_status_push_screen(data, v, now, &steer, budget)) &&
           dlsc_fit_rows(data, budget, v->rows, v->nrows, v->nqueued,
                         &v->outcomes, v->noutcomes,
                         dlsc_hit_is_listed(&v->hit, &v->hit.o_row), !v->want_json, excerpt);
}

static void dl_status(const struct zcl_command_request *req,
                      struct zcl_command_reply *reply)
{
    struct dl_dirs d;
    struct dl_status_view v = {
        .want_json = dl_status_flag(req, "json"), .poll = dl_status_flag(req, "poll"),
        .brief = dl_status_flag(req, "brief")
    };
    char qpath[4096 + 32], opath[4096 + 32];
    char read_why[128] = {0};
    enum dl_history_result history_result = DL_HISTORY_OK;
    long long now = (long long)platform_time_wall_unix();
    if (!dl_status_open(req, reply, &d)) return;
    static_assert(DLSC_LANDED + DLSC_FAILED <= sizeof(v.last) / sizeof(v.last[0]));
    v.recent.rows = v.last;
    if (!dl_status_paths_fit(&d, qpath, sizeof(qpath), opath,
                             sizeof(opath), reply))
        return;
    char queue_why[128] = {0};
    if (!dl_load_rows(qpath, &v.rows, &v.nrows, queue_why,
                      sizeof(queue_why))) {
        dl_fail(reply, "QUEUE_READ_FAILED", "status",
                "cannot read the queue file",
                dl_reason_or_path(queue_why, qpath));
        return;
    }
    json_set_array(&v.outcomes);
    bool ok = dl_status_hit_begin(&v, req) &&
              dl_status_bucket_rows(&v, &reply->data, d.wt, now) &&
              dl_status_collect_outcomes(&v, opath, read_why, sizeof(read_why),
                                         &history_result);
    if (ok) ok = dl_status_push_result(reply, req, &d, &v, now);
    free(v.batch);
    free(v.rows);
    json_free(&v.outcomes);
    if (!ok) {
        json_set_object(&reply->data);
        dl_status_read_failure(reply, history_result, read_why, qpath);
        return;
    }
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
}

/* ── step: one scheduler beat, and it never waits ──────────────────────── */

static bool dl_terminal_checkpoint(const struct dl_dirs *d,
                                    struct dl_row *row)
{
    if (!dl_record_outcome(d, row)) return false;
#if defined(ZCL_TESTING)
    if (getenv("ZCL_LAND_TEST_DIE_AFTER_OUTCOME") &&
        getenv("ZCL_DEVLOOP_TEST_PROCESS"))
        _exit(81);
#endif
    return true;
}

/* FNV-1a over one string and its terminator, so field borders count. */
static uint64_t dl_fnv_str(uint64_t h, const char *s)
{
    do {
        h ^= (unsigned char)*s;
        h *= 1099511628211ULL;
    } while (*s++);
    return h;
}

/* As dl_fnv_str, but the digits right after the idle note's age key are not
 * hashed: the age grows every step, and that growth alone must not post the
 * same idleness again. The key text and the terminator are hashed. */
static uint64_t dl_fnv_detail(uint64_t h, const char *s)
{
    static const char key[] = "proof_request_idle_age_s=";
    const size_t klen = sizeof(key) - 1;
    for (;;) {
        if (strncmp(s, key, klen) == 0) {
            for (size_t i = 0; i < klen; i++) {
                h ^= (unsigned char)s[i];
                h *= 1099511628211ULL;
            }
            s += klen;
            while (*s >= '0' && *s <= '9')
                s++;
            continue;
        }
        h ^= (unsigned char)*s;
        h *= 1099511628211ULL;
        if (*s == '\0')
            return h;
        s++;
    }
}

static const char *dl_or_empty(const char *s)
{
    return s ? s : "";
}

/* Digest of what a phase row says: pure, NULL fields read as empty, never 0. */
long long zcl_dev_land_phase_digest(const char *state, const char *phase,
                                    long long attempt, const char *dimension,
                                    const char *note, const char *detail,
                                    const char *log_base, const char *tip)
{
    char attempt_text[32];
    uint64_t h = 14695981039346656037ULL;
    (void)snprintf(attempt_text, sizeof(attempt_text), "%lld", attempt);
    h = dl_fnv_str(h, dl_or_empty(state));
    h = dl_fnv_str(h, dl_or_empty(phase));
    h = dl_fnv_str(h, attempt_text);
    h = dl_fnv_str(h, dl_or_empty(tip));
    h = dl_fnv_str(h, dl_or_empty(dimension));
    h = dl_fnv_str(h, dl_or_empty(note));
    h = dl_fnv_detail(h, dl_or_empty(detail));
    h = dl_fnv_str(h, dl_or_empty(log_base));
    return (long long)((h & 0x3fffffffffffffffULL) | 1);
}

/* Digest of what a phase row says. Never 0 (0 means "nothing posted"). */
static long long dl_phase_digest(const struct dl_row *r)
{
    return zcl_dev_land_phase_digest(r->state, r->phase, r->attempt,
                                     r->dimension, r->note, r->detail,
                                     dl_log_base(r->log_path), r->tip);
}

/* Record on `row` what this phase row says and report whether it differs
 * from `posted`, the digest the stored row carries. Only the mail depends
 * on the answer; the row is written either way. */
static bool dl_phase_stamp(struct dl_row *row, long long posted)
{
    row->phase_mail = dl_phase_digest(row);
    return row->phase_mail != posted;
}

/* Persist one row back into the queue file, or drop it and record it as an
 * outcome when its state is terminal. */
#if defined(__linux__) && (defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING))
static bool dl_row_identity(const struct dl_row *pick, char hex[65]);
static _Thread_local char g_dl_su_expected_row[65];
static _Thread_local bool g_dl_su_row_checked;
static _Thread_local bool g_dl_su_row_transitioned;

/* The first trial write compares the exact durable row under queue.lock.
 * A snapshot alone cannot credit the candidate with another driver's work. */
static bool dl_su_commit_identity(const struct dl_row *stored)
{
    if (!g_dl_su_expected_row[0]) return true;
    char hex[65];
    return g_dl_su_row_checked && dl_row_identity(stored, hex) &&
        !strcmp(hex, g_dl_su_expected_row);
}

static void dl_su_commit_observed(bool persisted)
{
    if (persisted && g_dl_su_expected_row[0]) {
        g_dl_su_expected_row[0] = '\0';
        g_dl_su_row_transitioned = true;
    }
}
#endif

/* The caller holds queue.lock. Reconcile the observed identity and current
 * durable controls before replacing a row or recording its terminal state. */
static bool dl_commit_admit_write(struct dl_row *row, const struct dl_row *stored,
                                  bool terminal, bool progress)
{
#if defined(__linux__) && (defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING))
    if (!dl_su_commit_identity(stored)) return false;
#endif
    if (!dl_commit_merge_durable(row, stored, progress)) return false;
    return terminal || dl_hold_row_ok(row);
}

static bool dl_commit_row_mode(const struct dl_dirs *d, struct dl_row *row,
                               bool terminal, bool progress)
{
    struct dl_row *rows = NULL;
    size_t nrows = 0, kept = 0;
    char qpath[4096 + 32];
    bool ok, found = false, post = false, held_seal = false;
    int lock;
    if (snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", d->land) >=
        (int)sizeof(qpath))
        return false;
    lock = dl_rows_lock(d->land);
    if (lock < 0)
        return false;
    if (!dl_load_rows(qpath, &rows, &nrows, NULL, 0)) {
        dl_unlock(lock);
        return false;
    }
    for (size_t i = 0; i < nrows; i++) {
        if (rows[i].seq == row->seq) {
            found = true;
            if (!dl_commit_admit_write(row, &rows[i], terminal, progress)) {
                held_seal = true;
                break;
            }
            if (terminal)
                continue;
            post = dl_phase_stamp(row, rows[i].phase_mail);
            rows[kept++] = *row;
            continue;
        }
        rows[kept++] = rows[i];
    }
    /* The row was picked (under the step lock) before this commit takes
     * the row lock. If `cancel` removed it from queue.jsonl in between,
     * `row->seq` is no longer present here: there is nothing left to keep
     * "inflight" and no cancelled row should ever get a second, later
     * outcome appended on top of cancel's own. Refuse instead of silently
     * treating an unmatched rewrite as success. */
    if (!found || held_seal) {
        free(rows);
        dl_unlock(lock);
        return false;
    }
    /* The terminal observation is the checkpoint. If append or mail
     * delivery fails, keep the live row so another step can retry. If the
     * process dies after append but before this rewrite, replay recognizes
     * the exact outcome and removes the row without running work again. */
    ok = !terminal || dl_terminal_checkpoint(d, row);
    if (ok)
        ok = dl_rewrite_rows(d->land, qpath, rows, kept);
#if defined(__linux__) && (defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING))
    dl_su_commit_observed(ok);
#endif
    free(rows);
    dl_unlock(lock);
    /* The digest was stamped into the row before this post and is written
     * with it. A phase row whose post fails is therefore not resent until
     * the row changes. Accepted: the post was already best-effort and the
     * board is advisory. Terminal outcome rows do not use this path. */
    if (ok && post)
        (void)dl_outbox(d, row, "phase");
    return ok;
}

static bool dl_commit_row(const struct dl_dirs *d, struct dl_row *row,
                          bool terminal)
{
    return dl_commit_row_mode(d, row, terminal, false);
}

bool dl_prepare_progress(const struct dl_dirs *d, struct dl_row *head,
                         const struct dl_row *candidate, const char *target)
{
    struct dl_row progress = *head;
    int n = snprintf(progress.detail, sizeof(progress.detail),
        "preparing target=%s source=%s base=%s%s", target,
        candidate->local, candidate->base,
        candidate == head ? "" : " (tentative stack; not a bound proof pair)");
    if (n > 0 && (size_t)n < sizeof(progress.detail) &&
        dl_commit_row_mode(d, &progress, false, true))
        return true;
    (void)snprintf(head->dimension, sizeof(head->dimension), "preparation_persist");
    (void)snprintf(head->detail, sizeof(head->detail),
        "cannot persist preparation progress for %s; child not started", target);
    return false;
}

static size_t dl_successor_index(const struct dl_row *rows, size_t nrows,
                                 const struct dl_row *row)
{
    for (size_t i = 0; i < nrows; i++)
        if (rows[i].seq == row->seq &&
            strcmp(rows[i].tip, row->tip) == 0 &&
            strcmp(rows[i].state, "inflight") == 0)
            return i;
    return SIZE_MAX;
}

void dl_log(const struct dl_row *row, const char *text);

/* Append the higher-sequence successor while keeping its original claim
 * priority. The original tip stays byte-identical; a crash sees either
 * the old row or its successor, never both or neither. The drive loop
 * bounds work per call while a later caller can retry. */
static bool dl_requeue_successor(const struct dl_dirs *d, struct dl_row *row,
                                 long long *predecessor)
{
    struct dl_row *rows = NULL;
    size_t nrows = 0, at = SIZE_MAX;
    char qpath[4096 + 32];
    const char *why = NULL;
    long long next_seq = 1;
    int lock;
    bool ok = false;
    if (!d || !row || !predecessor ||
        snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", d->land) >=
            (int)sizeof(qpath))
        return false;
    lock = dl_rows_lock(d->land);
    if (lock < 0) return false;
    if (!dl_load_rows(qpath, &rows, &nrows, NULL, 0) || nrows == 0)
        goto done;
    at = dl_successor_index(rows, nrows, row);
    if (at == SIZE_MAX) goto done; /* cancel won the row lock */
    if (!dl_submit_next_seq(d, rows, nrows, &next_seq, &why, NULL)) {
        dl_log(row, why);
        dl_log(row, "\n");
        goto done;
    }
    struct dl_row successor = *row;
    successor.publication_hold = rows[at].publication_hold;
    successor.seq = next_seq;
    (void)snprintf(successor.state, sizeof(successor.state), "queued");
    (void)snprintf(successor.phase, sizeof(successor.phase), "rebase");
    successor.attempt = 1;
    dl_life_next(&successor);
    successor.started = 0;
    successor.local[0] = '\0';
    successor.base[0] = '\0';
    successor.tree[0] = '\0';
    successor.proof_intent[0] = '\0';
    memset(&successor.failed_proof, 0, sizeof(successor.failed_proof));
    successor.terminal_recorded_at = 0;
    dl_publication_clear(&successor);
    successor.dimension[0] = '\0';
    successor.producer_recovered = 0;
    successor.phase_mail = 0;
    for (size_t i = at + 1; i < nrows; i++) rows[i - 1] = rows[i];
    rows[nrows - 1] = successor;
    ok = dl_rewrite_rows(d->land, qpath, rows, nrows);
    if (ok) {
        *predecessor = row->seq;
        *row = successor;
    }
done:
    free(rows);
    dl_unlock(lock);
    if (ok) dl_outbox(d, row, "queued");
    return ok;
}

void dl_step_reply(struct zcl_command_reply *reply,
                          const struct dl_row *row, const char *state)
{
    (void)json_push_kv_str(&reply->data, "leaf", DL_LEAF);
    (void)json_push_kv_str(&reply->data, "state", state);
    if (row) {
        (void)json_push_kv_int(&reply->data, "seq", row->seq);
        (void)json_push_kv_bool(&reply->data, "publication_hold", row->publication_hold);
        (void)json_push_kv_str(&reply->data, "tip", row->tip);
        (void)json_push_kv_str(&reply->data, "phase", row->phase);
        (void)json_push_kv_int(&reply->data, "attempt", row->attempt);
        if (row->pushed[0])
            (void)json_push_kv_str(&reply->data, "tip_pushed", row->pushed);
        if (row->remote_signature[0]) {
            (void)json_push_kv_str(&reply->data, "remote_tip",
                                   row->remote_tip);
            (void)json_push_kv_str(&reply->data, "remote_source",
                                   row->remote_source);
            (void)json_push_kv_str(&reply->data, "remote_signer",
                                   row->remote_signer);
            (void)json_push_kv_str(&reply->data, "remote_signature",
                                   row->remote_signature);
        }
        if (row->dimension[0])
            (void)json_push_kv_str(&reply->data, "dimension",
                                   row->dimension);
        else if (row->attempt > 1) {
            /* Step clients also display the preceding host-load retry. */
            struct json_value life = {0};
            dl_life_read(row, &life);
            const struct json_value *past = json_get(&life, "attempts");
            if (past && past->num_children &&
                !strcmp(json_get_str(json_get(json_at(past, past->num_children - 1), "retry_reason")), "host_load"))
                (void)json_push_kv_str(&reply->data, "dimension", "host_load");
            json_free(&life);
        }
        if (row->log_path[0])
            (void)json_push_kv_str(&reply->data, "log_path", row->log_path);
        if (row->detail[0])
            (void)json_push_kv_str(&reply->data, "detail", row->detail);
    }
    /* A failed step used to return only the row. The author needs one
     * command to run next. A caller that already named a more specific
     * action keeps it: json_get returns the first key. */
    char next_text[1100];
    if (state && !json_get(&reply->data, "next_action") &&
        dl_row_next_text(row, state, next_text, sizeof(next_text)))
        (void)json_push_kv_str(&reply->data, "next_action", next_text);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
}

/* Commit the row and say so honestly either way. A commit failure here
 * (queue lock contention, an I/O error rewriting queue.jsonl) means the
 * state `intended_state` names was NEVER durably recorded: a terminal
 * commit leaves the row inflight and off outcomes.jsonl and mail/outbox,
 * a phase commit leaves the row at its last-persisted phase. Either way
 * the caller must not claim `intended_state` happened — it reports
 * persist:"failed" plus the reason instead, so an agent pulling status
 * sees the truth and a later step re-drives the row rather than treating
 * it as done. Returns true when the commit landed (caller proceeds to
 * build its normal reply via dl_step_reply); false when it already wrote
 * the persist-failure reply itself. */
bool dl_commit_or_report(const struct dl_dirs *d, struct dl_row *row,
                                bool terminal,
                                struct zcl_command_reply *reply,
                                const char *intended_state)
{
    if (dl_commit_row(d, row, terminal))
        return true;
    dl_step_reply(reply, row, intended_state);
    (void)json_push_kv_str(&reply->data, "persist", "failed");
    (void)json_push_kv_str(
        &reply->data, "persist_reason",
        terminal ? "outcome not recorded in queue.jsonl/outcomes.jsonl; "
                   "the row remains inflight and will be re-driven"
                 : "phase update not recorded in queue.jsonl; the row "
                   "remains at its last-persisted phase and will be "
                   "re-driven");
    return false;
}

void dl_log_path(const struct dl_dirs *d, struct dl_row *row)
{
    (void)snprintf(row->log_path, sizeof(row->log_path),
                   "%s/land-%lld-a%lld.log", d->logs, row->seq,
                   row->attempt);
}

void dl_log(const struct dl_row *row, const char *text)
{
    if (row->log_path[0] && text)
        (void)dl_append_text(row->log_path, text);
}

bool zcl_dev_land_beat_format(const struct zcl_land_beat *b, char *out, size_t cap)
{
    char duration[32] = "unknown";
    if (out && cap) out[0] = '\0';
    if (!b || !out || !cap) return false;
    if (!b->beat || !b->base || !b->local || !b->tree) return false;
    if (b->started_us >= 0 && b->finished_us >= b->started_us)
        (void)snprintf(duration, sizeof(duration), "%lld",
                      (long long)(b->finished_us - b->started_us));
    int n = snprintf(out, cap,
        "zcl.dev_land.beat.v1 seq=%lld attempt=%lld base=%s local=%s tree=%s beat=%s elapsed_us=%s\n",
        b->seq, b->attempt, b->base, b->local, b->tree, b->beat, duration);
    if (n <= 0 || (size_t)n >= cap) { out[0] = '\0'; return false; }
    return true;
}

static void dl_beat(const struct dl_row *row, const char *beat, int64_t started)
{
    char wire[768];
    struct zcl_land_beat b = { beat, row->base, row->local, row->tree,
        row->seq, row->attempt, started, platform_time_monotonic_us() };
    if (zcl_dev_land_beat_format(&b, wire, sizeof(wire))) dl_log(row, wire);
}

/* ── rebase conflicts on generated documents ────────────────────────────
 *
 * The queue never regenerates, amends or merges a generated document: the
 * tip that lands is the tip that was reviewed and signed. A document that is
 * generated or checked from the code is an ordinary freshness gate, and the
 * author owns the fix. A rebase that conflicts on one is therefore REFUSED
 * like any other conflict, with the one thing the author needs added: the
 * make target that rewrites the file. Neither side is picked, nothing is
 * resolved, nothing is folded. The one exception is not a document: the core
 * seal files, which native_dev_land_reseal.c re-derives (never merges) for a
 * row whose own commits ran the unseal ritual. */
struct dl_generated_doc {
    const char *path;
    const char *fix;
};

static const struct dl_generated_doc DL_GENERATED_DOCS[] = {
    { "docs/agent/EXECUTOR_HEURISTICS.md", "make docs-executor-routing" },
    { "docs/dev/CODEBASE_MAP.md", "make fix-doc-counts" },
    /* Build output under build/gen since the tracked copies were deleted. A
     * row cut before that still edits them; there is nothing to regenerate. */
    { "docs/CAPABILITY_INVENTORY.jsonl",
      "git rm docs/CAPABILITY_INVENTORY.jsonl (it is build output under build/gen now)" },
    { "docs/API_REFERENCE.md", // error-doc-ref-ok:retired git path, not a document
      "git rm docs/API_REFERENCE.md (it is build output under build/gen now)" }, // error-doc-ref-ok:retired git path
};

/* True when the newline-separated unmerged list `paths` names `path`. */
static bool dl_paths_name(const char *paths, const char *path)
{
    size_t n = strlen(path);
    for (const char *p = paths; p && *p;) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        while (len > 0 && (p[len - 1] == '\r' || p[len - 1] == ' '))
            len--;
        if (len == n && strncmp(p, path, n) == 0)
            return true;
        p = eol ? eol + 1 : NULL;
    }
    return false;
}

/* The conflict message for the unmerged list `paths`: the paths with
 * newlines as spaces, exactly as every conflict has always been named, and
 * for each generated document among them the target that rewrites it. The
 * hint is composed first so a long path list is what gets truncated. */
static void dl_conflict_why(const char *paths, char *why, size_t cap)
{
    char hint[512] = "";
    size_t hint_len = 0, room;
    if (!why || cap == 0)
        return;
    for (size_t i = 0; paths && i < sizeof(DL_GENERATED_DOCS) /
                                        sizeof(DL_GENERATED_DOCS[0]); i++) {
        int w;
        if (!dl_paths_name(paths, DL_GENERATED_DOCS[i].path))
            continue;
        w = snprintf(hint + hint_len, sizeof(hint) - hint_len,
                     "%s%s: generated document, the queue does not "
                     "regenerate or pick a side; rebase onto origin/main "
                     "yourself, run `%s`, commit and resubmit",
                     hint_len ? "; " : " -- ", DL_GENERATED_DOCS[i].path,
                     DL_GENERATED_DOCS[i].fix);
        if (w < 0 || (size_t)w >= sizeof(hint) - hint_len) {
            hint_len = strlen(hint);
            break;
        }
        hint_len += (size_t)w;
    }
    room = hint_len < cap ? cap - 1 - hint_len : 0;
    (void)snprintf(why, cap, "%.*s%s", (int)room,
                   paths && paths[0] ? paths : DL_CONFLICT_NO_PATHS, hint);
    for (char *p = why; *p; p++) {
        if (*p == '\n')
            *p = ' ';
    }
}

bool dl_fixture_unsigned(void)
{
    const char *allow = dl_allow_unsigned();
    return allow && strcmp(allow, "1") == 0 && dl_stub() != NULL;
}

static int dl_tree_git(void *ctx, const char *const *args, char *out, size_t cap);

/* Preserve the resolved source while giving the integrated proposal a linear
 * publication identity. The queue retains the original submitted tip.
 * `replay` marks a commit dl_rebase() will replay onto a newer main, where
 * its parent and tree both change: its message then records only what stays
 * true after that replay, the submitted tip and the base it was cut from. */
static bool dl_linear_commit(const struct dl_dirs *d, struct dl_row *row,
    const char *base, const char *tree, bool replay, char commit[80])
{
    char message[512];
    if (replay)
        (void)snprintf(message, sizeof(message),
            "Prepare candidate for linear publication\n\n"
            "Original-Candidate: %s\nOriginal-Base: %s", row->tip, base);
    else
        (void)snprintf(message, sizeof(message),
            "Prepare integrated candidate for linear publication\n\n"
            "Original-Candidate: %s\nIntegrated-Base: %s\nSource-Tree: %s",
            row->tip, base, tree);
    struct dl_stack_writer writer = { dl_tree_git, (void *)d->wt,
        !dl_commit_unsigned() && !dl_fixture_unsigned(), false, message };
    const char *parents[] = { base };
    if (!dl_stack_write(&writer, tree, parents, 1, commit))
        return false;
    char checked[80];
    return dl_rev_parse(d->wt, commit, checked) && strcmp(commit, checked) == 0;
}

static void dl_linear_log(struct dl_row *row, const char *base,
    const char *commit, const char *tree, bool replay)
{
    char note[480];
    if (replay)
        (void)snprintf(note, sizeof(note),
            "linearized merge-bearing candidate %s as %s at merge-base %s "
            "with exact tree %s; replaying it onto current main\n",
            row->tip, commit, base, tree);
    else
        (void)snprintf(note, sizeof(note),
            "prepared linear candidate %s from %s with exact tree %s\n",
            commit, row->tip, tree);
    dl_log(row, note);
}

static bool dl_linearize(const struct dl_dirs *d, struct dl_row *row,
    const char *base, bool replay, char *why, size_t why_cap)
{
    char range[160], merges[80], tree[80], commit[80], checked[80];
    (void)snprintf(range, sizeof(range), "%s..%s", base, row->tip);
    const char *merges_args[] = { "rev-list", "--merges", "--max-count=1", range, NULL };
    const char *tree_args[] = { "rev-parse", "HEAD^{tree}", NULL };
    const char *checkout_args[] = { "checkout", "--quiet", "--detach", commit, NULL };
    (void)snprintf(why, why_cap, "cannot prepare a tree-preserving linear landing candidate");
    if (dl_git(d->wt, merges_args, merges, sizeof(merges), DL_GIT_TIMEOUT_MS) != 0)
        return false;
    dl_trim(merges);
    if (!merges[0]) return true;
    if (dl_git(d->wt, tree_args, tree, sizeof(tree), DL_GIT_TIMEOUT_MS) != 0)
        return false;
    dl_trim(tree);
    if (!dl_linear_commit(d, row, base, tree, replay, commit) ||
        dl_git(d->wt, checkout_args, NULL, 0, DL_GIT_TIMEOUT_MS) != 0 ||
        dl_git(d->wt, tree_args, checked, sizeof(checked), DL_GIT_TIMEOUT_MS) != 0)
        return false;
    dl_trim(checked);
    if (strcmp(tree, checked) != 0) return false;
    dl_linear_log(row, base, commit, tree, replay);
    return true;
}

typedef int (*dl_tree_git_fn)(void *, const char *const *, char *, size_t);
enum { DL_TREE_ANCESTORS = 256, DL_TREE_CAPTURE = 35000 };

static bool dl_tree_oid(const char *s)
{
    if (!dl_sha_ok(s)) return false;
    for (; *s; ++s) if (!(*s >= '0' && *s <= '9') && !(*s >= 'a' && *s <= 'f')) return false;
    return true;
}

static bool dl_tree_record(char *p, char *end, const char *tree, char match[80])
{
    char *space = strchr(p, ' ');
    if (!space || space >= end) return false;
    *space = '\0'; *end = '\0';
    if (!dl_tree_oid(p) || !dl_tree_oid(space + 1) || strlen(p) != strlen(space + 1)) return false;
    if (!match[0] && !strcmp(space + 1, tree)) (void)snprintf(match, 80, "%s", p);
    return true;
}

static int dl_equal_tree_parse(char *tree, size_t tree_cap, char *stream, size_t stream_cap, char match[80])
{
    size_t tn = strlen(tree), len = strlen(stream);
    if (!tn || tree[tn - 1] != '\n' || tn + 1 >= tree_cap ||
        len + 1 >= stream_cap || (len && stream[len - 1] != '\n')) return -1;
    tree[--tn] = '\0';
    if (!dl_tree_oid(tree)) return -1;
    if (!len) return 0;
    match[0] = '\0'; size_t count = 0;
    for (char *p = stream; *p;) {
        char *end = strchr(p, '\n');
        if (!end || ++count > DL_TREE_ANCESTORS || !dl_tree_record(p, end, tree, match)) return -1;
        p = end + 1;
    }
    return match[0] ? 1 : 0;
}

#if defined(ZCL_TESTING)
int zcl_dev_land_equal_tree_parse_test(char *tree, size_t tree_cap, char *stream, size_t stream_cap);
int zcl_dev_land_equal_tree_parse_test(char *tree, size_t tree_cap, char *stream, size_t stream_cap)
{ char match[80]; return dl_equal_tree_parse(tree, tree_cap, stream, stream_cap, match); }
#endif

/* Return 1 only after validating the complete bounded first-parent stream;
 * zero declines the shortcut, and -1 refuses an unreliable observation. */
static int dl_equal_tree_ancestor(dl_tree_git_fn run, void *ctx,
                                  const char *main, const char *tip, char base[80])
{
    char tree[80], stream[DL_TREE_CAPTURE], mb[80], match[80];
    const char *mb_args[] = { "--no-replace-objects", "merge-base", main, tip, NULL };
    const char *tree_args[] = { "--no-replace-objects", "show", "-s", "--format=%T", main, NULL };
    const char *log_args[] = { "--no-replace-objects", "log", "--first-parent", "-n", "256",
                               "--format=%H %T", tip, "--not", main, NULL };
    base[0] = '\0';
    int rc = run(ctx, mb_args, mb, sizeof(mb));
    if (rc == 1) return 0;
    if (rc != 0) return -1;
    size_t n = strlen(mb);
    if (!n || mb[n - 1] != '\n' || n + 1 >= sizeof(mb)) return -1;
    mb[n - 1] = '\0';
    if (!dl_tree_oid(mb)) return -1;
    (void)snprintf(base, 80, "%s", mb);
    if (run(ctx, tree_args, tree, sizeof(tree)) != 0 ||
        run(ctx, log_args, stream, sizeof(stream)) != 0) return -1;
    rc = dl_equal_tree_parse(tree, sizeof(tree), stream, sizeof(stream), match);
    if (rc <= 0) return rc;
    const char *anc_args[] = { "--no-replace-objects", "merge-base", "--is-ancestor", mb, match, NULL };
    rc = run(ctx, anc_args, NULL, 0);
    return rc == 0 ? 1 : rc == 1 ? 0 : -1;
}

static int dl_tree_git(void *ctx, const char *const *args, char *out, size_t cap)
{
    return dl_git(ctx, args, out, cap, DL_GIT_TIMEOUT_MS);
}

static bool dl_linearize_equal_tree(const struct dl_dirs *d, struct dl_row *row,
                                    const char *main, char *why, size_t why_cap)
{
    char tree[80], commit[80], checked[80];
    const char *tree_args[] = { "--no-replace-objects", "rev-parse", "HEAD^{tree}", NULL };
    const char *checkout[] = { "checkout", "--quiet", "--detach", commit, NULL };
    (void)snprintf(why, why_cap, "cannot prepare an equivalent-base landing candidate");
    if (dl_git(d->wt, tree_args, tree, sizeof(tree), DL_GIT_TIMEOUT_MS) != 0) return false;
    dl_trim(tree);
    if (!dl_sha_ok(tree) || !dl_linear_commit(d, row, main, tree, false, commit) ||
        dl_git(d->wt, checkout, NULL, 0, DL_GIT_TIMEOUT_MS) != 0 ||
        dl_git(d->wt, tree_args, checked, sizeof(checked), DL_GIT_TIMEOUT_MS) != 0) return false;
    dl_trim(checked);
    if (strcmp(tree, checked)) return false;
    dl_linear_log(row, main, commit, tree, false);
    return true;
}

/* A tip main has moved past is rebased, and a plain `git rebase` replays
 * each non-merge commit one at a time, DISCARDING the conflict resolutions
 * the tip's own merges of main recorded. A long-lived candidate that merged
 * main into itself (resolving a generated file and real source by
 * hand) therefore re-conflicts on a later replayed commit, on source it had
 * already resolved; the generated-artifact auto-resolve correctly declines
 * that, and the row ends as a conflict nobody needed (land queue row 30,
 * the then-tracked capability inventory). Cut the tip's exact tree as ONE commit
 * on merge-base(main, tip) first -- the same tree-preserving step and the
 * same signer an integrated tip takes above -- so the rebase replays the
 * candidate's net change once and conflicts only where that net change and
 * main's newer work really overlap. A tip with no merges past the merge
 * base is replayed commit by commit exactly as before. */
static bool dl_linearize_for_rebase(const struct dl_dirs *d,
    struct dl_row *row, const char *observed_main, char *why, size_t why_cap)
{
    char mb[80];
    int equal = dl_equal_tree_ancestor(dl_tree_git, (void *)d->wt, observed_main, row->tip, mb);
    if (equal < 0) { (void)snprintf(why, why_cap, "cannot verify equivalent-base ancestry"); return false; }
    if (equal > 0) return dl_linearize_equal_tree(d, row, observed_main, why, why_cap);
    if (!mb[0]) return true;
    char decline[256] = ""; size_t cuts = 0;
    struct dl_stack_writer writer = { dl_tree_git, (void *)d->wt,
        !dl_commit_unsigned() && !dl_fixture_unsigned(), false, NULL };
    int stack = dl_stack_origin(dl_tree_git, (void *)d->wt, d->land, mb,
                                row->tip, &writer, row->stack_base, &cuts,
                                decline, sizeof(decline));
    row->stack_cuts = (long long)cuts;
    if (stack != 1 && decline[0]) { dl_log(row, "stack declined: "); dl_log(row, decline); dl_log(row, "\n"); }
    return dl_linearize(d, row, stack == 1 ? row->stack_base : mb, true, why, why_cap);
}

/* Resolve and check out the exact submitted tip in the private worktree. */
static bool dl_tip_checkout(const struct dl_dirs *d, struct dl_row *row,
                            const char *observed_main, bool *integrated,
                            char *why, size_t why_cap)
{
    char buf[DL_GIT_CAP];
    const char *ancestor_args[] = { "--no-replace-objects", "merge-base",
                                    "--is-ancestor", observed_main, row->tip, NULL };
    const char *checkout_args[] = { "checkout", "--quiet", "--force",
                                    "--detach", row->tip, NULL };
    if (!dl_rev_parse(d->wt, row->tip, row->local)) {
        if (!dl_worktree_ok(row->worktree)) {
            (void)snprintf(why, why_cap, "%s",
                           "source checkout unavailable or outside receiver policy");
            return false;
        }
        /* The tip lives in another checkout: fetch that ONE object rather
         * than every ref the other checkout happens to hold. The locator
         * passed its current receiver policy above, but "--" still
         * goes in front of it: a positional git argument is git's own to
         * parse, and nothing downstream of this call should have to keep
         * proving that guarantee held all the way here. */
        const char *pull_args[] = { "fetch", "--quiet", "--no-tags", "--",
                                    row->worktree, row->tip, NULL };
        (void)dl_git(d->wt, pull_args, buf, sizeof(buf), DL_GIT_TIMEOUT_MS);
        if (!dl_rev_parse(d->wt, row->tip, row->local)) {
            (void)snprintf(why, why_cap,
                           "the landing worktree cannot resolve the tip");
            return false;
        }
    }
    if (dl_git(d->wt, checkout_args, buf, sizeof(buf), DL_GIT_TIMEOUT_MS) !=
        0) {
        (void)snprintf(why, why_cap, "cannot check the tip out for landing");
        return false;
    }
    int ancestor = dl_git(d->wt, ancestor_args, buf, sizeof(buf),
                          DL_GIT_TIMEOUT_MS);
    if (ancestor != 0 && ancestor != 1) {
        (void)snprintf(why, why_cap, "cannot establish landing tip ancestry");
        return false;
    }
    *integrated = ancestor == 0;
    if (*integrated)
        return dl_linearize(d, row, observed_main, false, why, why_cap);
    return dl_linearize_for_rebase(d, row, observed_main, why, why_cap);
}

/* Move the row's base to a newly observed main. The producer-recovery mark
 * is spent only until main moves, so it clears only when the base changes. */
static void dl_row_move_base(struct dl_row *row, const char *observed_main)
{
    if (strcmp(row->base, observed_main) != 0)
        row->producer_recovered = 0;
    (void)snprintf(row->base, sizeof(row->base), "%s", observed_main);
}

/* A rebase a killed step left in the landing worktree (a stop the resealer
 * was settling, say) makes every later `git rebase` exit 128, which would
 * end the next row as a conflict it never had. Abort it first; false when
 * one is left and cannot be aborted. */
static bool dl_rebase_clear_leftover(const struct dl_dirs *d)
{
    static const char *const dirs[] = { "rebase-merge", "rebase-apply" };
    const char *abort_args[] = { "rebase", "--abort", NULL };
    char buf[DL_GIT_CAP];
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        const char *where[] = { "rev-parse", "--path-format=absolute",
                                "--git-path", dirs[i], NULL };
        struct stat st;
        if (dl_git(d->wt, where, buf, sizeof(buf), DL_GIT_TIMEOUT_MS) != 0)
            return false;
        dl_trim(buf);
        if (stat(buf, &st) != 0)
            continue;
        if (dl_git(d->wt, abort_args, buf, sizeof(buf), DL_GIT_TIMEOUT_MS) != 0)
            return false;
    }
    return true;
}

/* A rebase stopped in the landing worktree that the resealer did not
 * finish: name the conflict, with why the seal was not re-derived, and
 * abort. 0 conflict, -1 a seal tool failed (a host-load failure the step
 * retries). */
static int dl_rebase_refused(const struct dl_dirs *d, const char *paths,
                             const char *seal_why, int sealed, char *why,
                             size_t why_cap)
{
    const char *abort_args[] = { "rebase", "--abort", NULL };
    char buf[DL_GIT_CAP];
    if (sealed < 0)
        (void)snprintf(why, why_cap, "core seal tool failed: %s", seal_why);
    else
        dl_conflict_why(paths, why, why_cap);
    size_t used = strlen(why);
    if (sealed == 0 && seal_why[0] && used + 1 < why_cap)
        (void)snprintf(why + used, why_cap - used,
                       " -- core seal not re-derived: %s", seal_why);
    (void)dl_git(d->wt, abort_args, buf, sizeof(buf), DL_GIT_TIMEOUT_MS);
    return sealed < 0 ? -1 : 0;
}

/* A replay mints commits. Sign them, matching dlq_rebase(), unless this
 * thread is the unsigned advisory scratch or the unsigned fixture seam.
 * Ambient commit.gpgsign is off on the land host, so a plain rebase
 * publishes signature N and the remote rejects the whole update. */
static bool dl_rebase_signs(void)
{
    return !dl_commit_unsigned() && !dl_fixture_unsigned();
}

static int dl_rebase_replay(const struct dl_dirs *d, const char *onto, const char *base,
                            char *buf, size_t cap)
{
    const char *args[10];
    size_t n = 0;
    args[n++] = "--no-replace-objects";
    args[n++] = "-c";
    args[n++] = "rerere.autoupdate=false";
    args[n++] = "rebase";
    if (dl_rebase_signs())
        args[n++] = "--gpg-sign";
    if (base[0]) args[n++] = "--onto";
    args[n++] = onto;
    if (base[0]) args[n++] = base;
    args[n] = NULL;
    return dl_git(d->wt, args, buf, cap, DL_GIT_TIMEOUT_MS);
}

/* The replay asked for a signature and git stopped with no unmerged path.
 * Abort so the next row does not inherit the sequencer. 0 is the conflict
 * outcome (the author resubmits a signed child); -1 leaves the sequencer
 * and is a setup failure. */
static int dl_rebase_sign_refused(const struct dl_dirs *d, char *why,
                                  size_t why_cap)
{
    const char *abort_args[] = { "rebase", "--abort", NULL };
    char buf[DL_GIT_CAP];
    if (dl_git(d->wt, abort_args, buf, sizeof(buf), DL_GIT_TIMEOUT_MS) != 0) {
        (void)snprintf(why, why_cap, "%s",
                       "rebase could not sign the replay and could not be aborted");
        return -1;
    }
    (void)snprintf(why, why_cap, "%s",
                   "rebase could not sign the replay; fetch origin main, "
                   "run git rebase --gpg-sign origin/main, and submit the new commit");
    return 0;
}

/* Rebase the row's tip onto origin/main inside the private landing
 * worktree. Returns 1 prepared, 0 conflict, -1 setup failure.
 *
 * A conflict is never settled here: it is named (dl_conflict_why()) and the
 * rebase aborted, whatever paths it touches. The one exception is a stop on
 * the core seal files alone, which dl_reseal_rebase() settles for a row
 * that ran the unseal ritual itself (native_dev_land_reseal.c); any other
 * path still conflicts as before, and a declined reseal says why. A replay
 * that cannot be signed is refused the same way, before a proof, and the
 * submitted tip is left in place. A tip already descended from observed
 * main is not rewritten. */
int dl_rebase_pair(const struct dl_dirs *d, struct dl_row *row,
                   const char *observed_main, char *why, size_t why_cap)
{
    char buf[DL_GIT_CAP];
    bool integrated = false;
    const char *unmerged_args[] = { "diff", "--name-only", "--diff-filter=U", NULL };
    struct dl_seal_gate gate = { DL_SEAL_NO, "" };
    row->stack_base[0] = '\0'; row->stack_cuts = 0;
    if (!dl_rebase_clear_leftover(d)) {
        (void)snprintf(why, why_cap, "%s", "cannot abort a rebase left in the "
                                           "landing worktree");
        return -1;
    }
    if (!dl_tip_checkout(d, row, observed_main, &integrated, why, why_cap))
        return -1;
    dl_row_move_base(row, observed_main);
    row->seal_old_root[0] = row->seal_new_root[0] = '\0';
    /* Read at the tip, before the replay moves the checkout off it. */
    if (!integrated)
        dl_reseal_gate(d->wt, observed_main, &gate);
    /* Replaying an already-integrated merge discards its resolution and
     * can reintroduce conflicts from previously published work. Skip only
     * that replay; preparation and exact proof below remain mandatory. */
    if (!integrated &&
        dl_rebase_replay(d, observed_main, row->stack_base, buf, sizeof(buf)) != 0) {
        char paths[DL_GIT_CAP], seal_why[400];
        (void)dl_git(d->wt, unmerged_args, paths, sizeof(paths),
                     DL_GIT_TIMEOUT_MS);
        dl_trim(paths);
        if (!paths[0] && dl_rebase_signs())
            return dl_rebase_sign_refused(d, why, why_cap);
        int sealed = dl_reseal_rebase(d->wt, row, &gate, paths, sizeof(paths),
                                      seal_why, sizeof(seal_why));
        if (sealed != 1)
            return dl_rebase_refused(d, paths, seal_why, sealed, why, why_cap);
    }
    if (!dl_rev_parse(d->wt, "HEAD", row->local)) {
        (void)snprintf(why, why_cap, "the rebased head cannot be named");
        return -1;
    }
    return 1;
}

#if defined(ZCL_TESTING)
/* Drive the production replay against one checkout. The caller owns the
 * git objects and the signing config. */
int zcl_dev_land_rebase_pair_test(const char *wt, const char *tip,
                                  const char *onto, char *why, size_t why_cap)
{
    struct dl_dirs d;
    struct dl_row row;
    if (!wt || !tip || !onto || !why || why_cap == 0)
        return -1;
    memset(&d, 0, sizeof(d));
    memset(&row, 0, sizeof(row));
    if (snprintf(d.wt, sizeof(d.wt), "%s", wt) >= (int)sizeof(d.wt) ||
        snprintf(row.tip, sizeof(row.tip), "%s", tip) >= (int)sizeof(row.tip) ||
        snprintf(row.worktree, sizeof(row.worktree), "%s", wt) >=
            (int)sizeof(row.worktree))
        return -1;
    why[0] = '\0';
    return dl_rebase_pair(&d, &row, onto, why, why_cap);
}
#endif

/* dl_rebase_pair() plus the landing worktree's submodule seed. The pair
 * (local, base) is complete without the seed, so the advisory speculative
 * prediction stops at dl_rebase_pair() and never touches vendor/tor. */
int dl_rebase(const struct dl_dirs *d, struct dl_row *row,
              const char *observed_main, char *why, size_t why_cap)
{
    char buf[DL_GIT_CAP];
    int rc = dl_rebase_pair(d, row, observed_main, why, why_cap);
    if (rc != 1)
        return rc;
    /* WHY. git worktree add leaves vendor/tor as an empty gitlink. Proof
     * generation then points the submodule url at that empty directory and
     * fails. Seed it from the submitting checkout, which already has the
     * gitlink. Fixture rigs under the proof stub have no submodule, so the
     * live landing is the exercise of this path. */
    if (!dl_stub()) {
        char cfg[4096 + 64];
        const char *gl[] = {
            "-c", "protocol.file.allow=always", "-c", cfg,
            "submodule", "update", "--init", "--no-fetch", "--",
            "vendor/tor", NULL
        };
        const char *reason = dl_worktree_source_error(row->worktree, NULL);
        if (reason) {
            (void)snprintf(why, why_cap, "%s", reason);
            return -1;
        }
        /* row->worktree is bounded to 4096 bytes by its storage. */
        (void)snprintf(cfg, sizeof(cfg), "submodule.vendor/tor.url=%s/vendor/tor", row->worktree);
        if (dl_git(d->wt, gl, buf, sizeof(buf), DL_GIT_TIMEOUT_MS) != 0) {
            (void)snprintf(why, why_cap, "%s", "landing_worktree_gitlink_failed: "
                           "verify the submitting checkout has the pinned vendor/tor submodule initialized");
            return -1;
        }
    }
    return 1;
}

/* make lint-land (lint-fast plus cheap gates that failed in proof lint) in the
 * landing worktree. Returns the child status; the transcript is appended to
 * the attempt log either way. */
static int dl_lint_run(const struct dl_dirs *d, const struct dl_row *head,
                       struct dl_row *row, const char *const argv[]);

#if defined(ZCL_TESTING)
static _Thread_local const char *g_dl_lint_test_helper;
static _Thread_local unsigned g_dl_solo_preparations;
unsigned zcl_dev_land_solo_preparations(void);
unsigned zcl_dev_land_solo_preparations(void) { return g_dl_solo_preparations; }
void zcl_dev_land_lint_helper_for_test(const char *path);
void zcl_dev_land_lint_helper_for_test(const char *path) { g_dl_lint_test_helper = path; }
bool dl_lint_helper_enabled_for_test(void) { return g_dl_lint_test_helper && g_dl_lint_test_helper[0]; }
#endif

static int dl_lint_fast(const struct dl_dirs *d, struct dl_row *head,
                        struct dl_row *row)
{
    char jobs[16];
    if (!platform_build_jobs_arg(jobs)) {
        (void)snprintf(row->dimension, sizeof(row->dimension), "%s", "preparation_config");
        (void)snprintf(row->detail, sizeof(row->detail), "%s", "ZCL_BUILD_MAX_JOBS must be a positive uint32 decimal");
        dl_log(row, row->detail);
        dl_log(row, "\n");
        return -1;
    }
    const char *argv[] = { "make", jobs, "-C", d->wt, "lint-land", NULL };
#if defined(ZCL_TESTING)
    const char *fixture = g_dl_lint_test_helper;
    if (fixture && fixture[0]) { argv[0] = fixture; argv[1] = d->wt; argv[2] = jobs; argv[3] = NULL; }
#endif
    if (!dl_prepare_progress(d, head, row, "lint-land"))
        return -1;
    return dl_lint_run(d, head, row, argv);
}

/* Does the candidate range add a compiled source file? 1 yes, 0 no, -1 when
 * git could not answer. */
static int dl_range_adds_source(const char *wt, const char *base,
                                const char *local)
{
    char out[4096];
    const char *args[] = { "diff", "--no-renames", "--diff-filter=A",
                           "--name-only", base, local, "--", "*.c", NULL };
    if (!dl_sha_ok(base) || !dl_sha_ok(local) ||
        dl_git(wt, args, out, sizeof(out), DL_GIT_TIMEOUT_MS) != 0)
        return -1;
    return out[0] != '\0' ? 1 : 0;
}

#if defined(ZCL_TESTING)
int zcl_native_dev_land_test_range_adds_source(const char *wt,
                                               const char *base,
                                               const char *local)
{
    return dl_range_adds_source(wt, base, local);
}
#endif

/* A new compiled source is what the full-lint-only gates in `make
 * lint-preflight` exist for — capability closure above all: a source with
 * no module_capabilities.def row passes lint-land and then fails the
 * proof's lint dimension, a whole proof spent on a gate that answers in
 * under a minute. Those gates read built objects, so they are too dear for
 * every landing and are run only when the range adds a `.c` file. A range
 * git cannot classify runs them: the cost of a needless minute is smaller
 * than the cost of the proof they would have saved. */
static int dl_lint_new_source(const struct dl_dirs *d, struct dl_row *head,
                              struct dl_row *row)
{
    char jobs[16];
    if (dl_range_adds_source(d->wt, row->base, row->local) == 0)
        return 0;
    if (!platform_build_jobs_arg(jobs)) {
        fprintf(stderr, "[dev.land] build jobs: ZCL_BUILD_MAX_JOBS must be a positive uint32 decimal\n");
        return -1;
    }
    const char *argv[] = { "make", jobs, "-C", d->wt, "lint-preflight",
                           NULL };
    if (!dl_prepare_progress(d, head, row, "lint-preflight"))
        return -1;
    return dl_lint_run(d, head, row, argv);
}

/* Everything the landing lints before it asks for a proof. */
int dl_lint_candidate(const struct dl_dirs *d, struct dl_row *head,
                       struct dl_row *row)
{
    int rc = dl_lint_fast(d, head, row);
    return rc != 0 ? rc : dl_lint_new_source(d, head, row);
}

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
/* Escape arbitrary child bytes to ASCII, so neither byte limits nor bad
 * child output can put an incomplete UTF-8 sequence in a JSON detail. */
static bool dl_lint_append_body(char *body, size_t cap, size_t *used, const char *line)
{
    for (const unsigned char *p = (const unsigned char *)line; *p; p++) {
        unsigned char c = *p;
        size_t n = c >= 0x7f ? 4u : 1u;
        if (n > cap - 1 - *used) { body[*used] = '\0'; return false; }
        if (n == 1) body[(*used)++] = c < 0x20 ? ' ' : (char)c;
        else {
            char encoded[3];
            zcl_hex_encode(&c, 1, encoded);
            body[(*used)++] = '\\'; body[(*used)++] = 'x';
            body[(*used)++] = encoded[0]; body[(*used)++] = encoded[1];
        }
    }
    body[*used] = '\0';
    return true;
}
#endif

#if !defined(_WIN32) && (defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING))
/* Only lint's own failed-gate frame can supply the body; PASS output and
 * the verdict summary precede it and are not the gate's diagnosis. */
static bool dl_lint_line(FILE *f, char *line, size_t cap, bool *clipped, size_t *remaining)
{
    size_t used = 0;
    bool any = false, ended = false;
    int c;
    *clipped = false;
    while ((!remaining || *remaining) && (c = fgetc(f)) != EOF) {
        if (remaining) --*remaining;
        any = true;
        if (c == 0 || used + 1 >= cap) *clipped = true;
        else line[used++] = (char)c;
        if (c == '\n') { ended = true; break; }
    }
    /* Neither EOF nor the size boundary completes an unterminated line. */
    if (remaining && any && !ended) *clipped = true;
    line[used] = '\0';
    return any;
}

static bool dl_lint_frame(const char *line, char *gate, size_t cap)
{
    static const char prefix[] = "──── FAIL log: ";
    static const char rule[] = "─";
    if (strncmp(line, prefix, sizeof(prefix) - 1) != 0) return false;
    const char *name = line + sizeof(prefix) - 1;
    size_t n = strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./");
    if (!n || n >= cap || name[n] != ' ') return false;
    const char *p = name + n + 1;
    for (int i = 0; i < 28; i++, p += sizeof(rule) - 1)
        if (strncmp(p, rule, sizeof(rule) - 1) != 0) return false;
    if (!(*p == '\0' || (*p == '\n' && p[1] == '\0') ||
          (*p == '\r' && p[1] == '\n' && p[2] == '\0'))) return false;
    (void)snprintf(gate, cap, "%.*s", (int)n, name);
    return true;
}

static void dl_lint_render(char *detail, size_t cap, const char *gate,
                           const char *body, bool clipped)
{
    char rendered[1100];
    int written = snprintf(rendered, sizeof(rendered), "FAIL %s: %s", gate, body);
    clipped |= written < 0 || (size_t)written >= cap;
    if (clipped && cap > 20) {
        size_t take = cap - 20;
        if (take > strlen(rendered)) take = strlen(rendered);
        while (take && ((unsigned char)rendered[take] & 0xc0) == 0x80) take--;
        (void)snprintf(detail, cap, "%.*s [detail truncated]", (int)take, rendered);
    } else (void)snprintf(detail, cap, "%s", rendered);
}

/* Unattributed failures: the real cause (a missing helper, say) sits after
 * the passing preamble, so keep it, and the frame's last lines, beside the head. */
struct dl_lint_cause {
    char cause[141];
    char tail[3][51];
    unsigned seen;
};
static bool dl_lint_cause_line(const char *line)
{
    return strstr(line, "cannot execute") || strstr(line, "No such file or directory") ||
        strstr(line, ": command not found");
}
static void dl_lint_cause_add(struct dl_lint_cause *c, const char *line)
{
    size_t used = 0;
    char *slot = c->tail[c->seen % 3];
    if (!c->cause[0] && dl_lint_cause_line(line)) {
        (void)dl_lint_append_body(c->cause, sizeof(c->cause), &used, line);
        used = 0;
    }
    slot[0] = '\0';
    (void)dl_lint_append_body(slot, sizeof(c->tail[0]), &used, line);
    c->seen++;
}
static void dl_lint_cause_body(const struct dl_lint_cause *c, const char *head,
                               char *body, size_t cap)
{
    size_t n = c->cause[0] ? (size_t)snprintf(body, cap, "%s", c->cause) : 0;
    unsigned first = c->seen > 3 ? c->seen - 3 : 0;
    for (unsigned i = first; i < c->seen && n < cap; i++) {
        const char *t = c->tail[i % 3];
        if (c->cause[0] && strncmp(t, c->cause, strlen(t)) == 0) continue;
        n += (size_t)snprintf(body + n, cap - n, "%s%s", n ? " / " : "", t);
    }
    if (n < cap) (void)snprintf(body + n, cap - n, "%s%.200s", n ? " | " : "", head);
}
struct dl_lint_excerpt {
    char text[701];
    size_t used;
    bool clipped;
};
static void dl_lint_excerpt_add(struct dl_lint_excerpt *e, const char *line, bool clipped)
{
    if (e->clipped) return;
    bool complete = dl_lint_append_body(e->text, sizeof(e->text), &e->used, line);
    e->clipped = clipped || !complete;
}
/* Only the gate named by the validated frame may claim its verdict. */
static bool dl_lint_attributed_fail(const char *line, const char *gate)
{
    size_t n = strlen(gate);
    if (line[0] != '[' || strncmp(line + 1, gate, n) != 0 ||
        line[n + 1] != ']' || strncmp(line + n + 2, " FAIL", 5) != 0) return false;
    char c = line[n + 7];
    return c == '\0' || c == ':' || c == ' ' || c == '\r' || c == '\n';
}
/* A selftest runs before the real check and prints expected diagnostics;
 * once it has finished, the gate's own verdict follows. */
static bool dl_lint_selftest_done(const char *line)
{
    return strstr(line, "selftest ok") || strstr(line, "SELFTEST PASS") ||
        ((strstr(line, "selftest") || strstr(line, "self-test")) &&
         (strstr(line, ": PASS") || strstr(line, ": OK")));
}
static bool dl_lint_verdict_line(const char *line)
{
    return strstr(line, "VIOLATION") || strstr(line, "NEW/GROWN") ||
        strstr(line, ": FAIL") || strstr(line, ": NEW") || strstr(line, " NEW ");
}
struct dl_lint_scan {
    struct dl_lint_excerpt prefix, diagnosis;
    struct dl_lint_cause cs;
    bool attributed;
    struct dl_lint_excerpt post; /* after the last selftest, from the first verdict line */
    bool marked, led;
};
/* Unattributed lines after the last selftest marker; the excerpt restarts at
 * the first verdict-shaped line so the verdict leads the detail. */
static void dl_lint_post_add(struct dl_lint_scan *s, const char *line, bool clipped)
{
    if (!clipped && dl_lint_selftest_done(line)) {
        memset(&s->post, 0, sizeof(s->post));
        s->marked = true; s->led = false;
        return;
    }
    if (!s->marked) return;
    if (!s->led && !clipped && dl_lint_verdict_line(line)) {
        memset(&s->post, 0, sizeof(s->post));
        s->led = true;
    }
    dl_lint_excerpt_add(&s->post, line, clipped);
}
/* One body line of the failed frame; false once the diagnosis is full. */
static bool dl_lint_scan_line(struct dl_lint_scan *s, const char *line, bool clipped,
                              const char *gate)
{
    if (!s->attributed && !clipped && dl_lint_attributed_fail(line, gate)) s->attributed = true;
    if (s->attributed) dl_lint_excerpt_add(&s->diagnosis, line, clipped);
    else {
        dl_lint_excerpt_add(&s->prefix, line, clipped);
        dl_lint_cause_add(&s->cs, line);
        dl_lint_post_add(s, line, clipped);
    }
    return !(s->attributed && s->diagnosis.clipped);
}
/* The attributed diagnosis, else what followed the last selftest, else the head. */
static struct dl_lint_excerpt *dl_lint_chosen(struct dl_lint_scan *s)
{
    if (s->attributed) return &s->diagnosis;
    return s->marked && s->post.used ? &s->post : &s->prefix;
}
static bool dl_lint_body_snapshot(FILE *f, char *detail, size_t cap, size_t remaining)
{
    char line[4096], gate[256], next[256], merged[1000];
    struct dl_lint_scan s = {};
    bool line_clipped = false, found = false;
    while (dl_lint_line(f, line, sizeof(line), &line_clipped, &remaining)) {
        if (!found) {
            found = !line_clipped && dl_lint_frame(line, gate, sizeof(gate));
            continue;
        }
        if (!line_clipped && dl_lint_frame(line, next, sizeof(next))) break;
        if (line[strspn(line, " \t\r\n")] == '\0') continue;
        if (!dl_lint_scan_line(&s, line, line_clipped, gate)) break;
    }
    struct dl_lint_excerpt *chosen = dl_lint_chosen(&s);
    if (!chosen->used) return false;
    if (chosen == &s.prefix && chosen->clipped) {
        dl_lint_cause_body(&s.cs, chosen->text, merged, sizeof(merged));
        dl_lint_render(detail, cap, gate, merged, true);
        return true;
    }
    dl_lint_render(detail, cap, gate, chosen->text, chosen->clipped);
    return true;
}

static bool dl_lint_body(FILE *f, char *detail, size_t cap)
{
    struct stat st;
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 0 || st.st_size > 32 * 1024 * 1024) return false;
    return dl_lint_body_snapshot(f, detail, cap, (size_t)st.st_size);
}
#if defined(ZCL_TESTING)
bool zcl_dev_land_lint_snapshot_test(FILE *f, size_t size, char *detail, size_t cap);
bool zcl_dev_land_lint_snapshot_test(FILE *f, size_t size, char *detail, size_t cap)
{
    struct stat st;
    return f && fstat(fileno(f), &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 0 &&
        size <= 32u * 1024u * 1024u && size <= (size_t)st.st_size &&
        dl_lint_body_snapshot(f, detail, cap, size);
}
#endif

static bool dl_lint_copy_log(const char *source, const char *dest)
{
    FILE *in = fopen(source, "rb"), *out = NULL;
    if (in) out = fopen(dest, "ab");
    if (!in || !out) { if (in) fclose(in); return false; }
    char buf[16384]; size_t n; bool ok = true;
    while ((n = fread(buf, 1, sizeof(buf), in)) != 0)
        if (fwrite(buf, 1, n, out) != n) { ok = false; break; }
    if (ferror(in)) ok = false;
    if (fclose(in) != 0) ok = false;
    if (fclose(out) != 0) ok = false;
    return ok;
}

static bool dl_lint_host_load(FILE *f)
{
    char line[4096];
    rewind(f);
    while (fgets(line, sizeof(line), f))
        if (dl_host_load_failure(line)) return true;
    return false;
}

/* A gate's log can include expected errors from passing subtests. */
static bool dl_lint_has_failed_gate(FILE *f)
{
    char line[4096], gate[256];
    bool clipped;
    rewind(f);
    while (dl_lint_line(f, line, sizeof(line), &clipped, NULL))
        if (!clipped && dl_lint_frame(line, gate, sizeof(gate))) return true;
    return false;
}

static bool dl_lint_is_host_failure(FILE *f, int rc,
                                    const struct zcl_dev_proof_step_report *report)
{
    if (rc == 0) return false;
    if (report->cause == ZCL_DEV_PROOF_KILL_NO_PROGRESS ||
        report->cause == ZCL_DEV_PROOF_KILL_HARD_CEILING) return true;
    if (!f || dl_lint_has_failed_gate(f)) return false;
    return dl_lint_host_load(f);
}

static void dl_lint_fallback(FILE *f, char *out, size_t cap)
{
    struct dl_gate_window w;
    char line[4096];
    bool clipped;
    dl_gate_window_init(&w, out, cap);
    rewind(f);
    while (dl_lint_line(f, line, sizeof(line), &clipped, NULL)) {
        if (clipped)
            continue;
        dl_gate_window_line(&w, line);
    }
}

enum dl_lint_observation { DL_LINT_CURRENT, DL_LINT_BUSY, DL_LINT_GONE, DL_LINT_STALE, DL_LINT_UNREADABLE };

#if defined(ZCL_TESTING)
static _Thread_local int g_dl_lint_finished_fd = -1, g_dl_lint_resume_fd = -1;
void zcl_dev_land_lint_finished_barrier(int ready_fd, int resume_fd)
{ g_dl_lint_finished_fd = ready_fd; g_dl_lint_resume_fd = resume_fd; }
static bool dl_lint_finished_barrier(void)
{
    if (g_dl_lint_finished_fd < 0 || g_dl_lint_resume_fd < 0) return true;
    char c = 'x';
    bool ok = write(g_dl_lint_finished_fd, &c, 1) == 1 && read(g_dl_lint_resume_fd, &c, 1) == 1;
    g_dl_lint_finished_fd = g_dl_lint_resume_fd = -1;
    return ok;
}
#endif

static enum dl_lint_observation dl_lint_find_row(const struct dl_row *rows, size_t nrows,
                                                 const struct dl_row *head)
{
    for (size_t i = 0; i < nrows; ++i) {
        if (rows[i].seq != head->seq) continue;
        /* Prepared local/base are not durable until proof binding. */
        return rows[i].attempt == head->attempt && !strcmp(rows[i].tip, head->tip) &&
            !strcmp(rows[i].state, head->state) ? DL_LINT_CURRENT : DL_LINT_STALE;
    }
    return DL_LINT_GONE;
}

static enum dl_lint_observation dl_lint_observe(const struct dl_dirs *d, const struct dl_row *head)
{
    if (!d || !head) return DL_LINT_CURRENT; /* existing isolated lint fixture */
    char path[4096 + 32], qpath[4096 + 32];
    if (snprintf(path, sizeof(path), "%s/queue.lock", d->land) >= (int)sizeof(path) ||
        snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", d->land) >= (int)sizeof(qpath)) return DL_LINT_UNREADABLE;
    int lock = dl_lock_path(path, true);
    if (lock < 0) return errno == EWOULDBLOCK || errno == EAGAIN ? DL_LINT_BUSY : DL_LINT_UNREADABLE;
    struct stat st;
    if (stat(qpath, &st) != 0 || !S_ISREG(st.st_mode)) { dl_unlock(lock); return DL_LINT_UNREADABLE; }
    struct dl_row *rows = NULL; size_t nrows = 0;
    bool loaded = dl_load_rows(qpath, &rows, &nrows, NULL, 0);
    enum dl_lint_observation result = loaded ? dl_lint_find_row(rows, nrows, head) : DL_LINT_UNREADABLE;
    free(rows); dl_unlock(lock); return result;
}

static bool dl_lint_child_anchorable(void)
{
    struct sigaction disposition = {0};
    return sigaction(SIGCHLD, NULL, &disposition) == 0 && disposition.sa_handler == SIG_DFL &&
           !(disposition.sa_flags & SA_NOCLDWAIT);
}

static int dl_lint_observation_stop(struct zcl_dev_proof_step *step, bool started,
                                    enum dl_lint_observation *observed,
                                    struct zcl_dev_proof_step_report *report)
{
    if (started && !step->finished) zcl_dev_proof_step_cancel(step);
    if (started && step->report.rc == -1) *observed = DL_LINT_UNREADABLE;
    *report = step->report; return -1;
}

/* 1 means completed, 0 means the queue lock is busy, -1 means refusal. */
static int dl_lint_completion(const struct dl_dirs *d, const struct dl_row *head,
                              struct zcl_dev_proof_step *step, int64_t deadline,
                              enum dl_lint_observation *observed)
{
#if defined(ZCL_TESTING)
    if (!dl_lint_finished_barrier()) { *observed = DL_LINT_UNREADABLE; return -1; }
#endif
    *observed = dl_lint_observe(d, head);
    if (*observed == DL_LINT_BUSY && platform_time_monotonic_ms() < deadline) return 0;
    if (*observed != DL_LINT_CURRENT) return -1;
    if (!step->finished) (void)zcl_dev_proof_step_poll(step);
    if (step->report.rc == -1) { *observed = DL_LINT_UNREADABLE; return -1; }
    return 1;
}

static int dl_lint_start_step(struct zcl_dev_proof_step *step, const char *path,
                              const char *const argv[], const struct zcl_dev_proof_budget *budget,
                              int64_t deadline, enum dl_lint_observation *observed,
                              struct zcl_dev_proof_step_report *report)
{
    if (platform_time_monotonic_ms() >= deadline) { *observed = DL_LINT_UNREADABLE; return -1; }
    if (zcl_dev_proof_step_start(step, ".", path, argv, budget)) return 0;
    if (step->report.rc < 0) *observed = DL_LINT_UNREADABLE;
    *report = step->report; return step->report.rc ? step->report.rc : -1;
}

static int dl_lint_watched(const struct dl_dirs *d, const struct dl_row *head,
                           const char *path, const char *const argv[],
                           const struct zcl_dev_proof_budget *budget,
                           struct zcl_dev_proof_step_report *report,
                           enum dl_lint_observation *observed)
{
    struct zcl_dev_proof_step step = {0};
    int64_t deadline = platform_time_monotonic_ms() + budget->budget_ms;
    bool started = false;
    if (!dl_lint_child_anchorable()) { *observed = DL_LINT_UNREADABLE; return -1; }
    for (;;) {
        *observed = dl_lint_observe(d, head);
        if (*observed == DL_LINT_BUSY && platform_time_monotonic_ms() < deadline) {
            if (started && !step.finished) (void)zcl_dev_proof_step_poll_deferred(&step);
            platform_sleep_ms(100); continue;
        }
        if (*observed != DL_LINT_CURRENT) {
            return dl_lint_observation_stop(&step, started, observed, report);
        }
        if (!started) {
            int rc = dl_lint_start_step(&step, path, argv, budget, deadline, observed, report);
            if (rc != 0) return rc;
            started = true;
        }
        if (step.finished || zcl_dev_proof_step_poll_deferred(&step)) {
            int complete = dl_lint_completion(d, head, &step, deadline, observed);
            if (complete == 0) continue;
            if (complete < 0) return dl_lint_observation_stop(&step, true, observed, report);
            *report = step.report;
            return step.report.rc;
        }
        platform_sleep_ms(100);
    }
}

static int dl_lint_run_budget(const struct dl_dirs *d, const struct dl_row *head,
                              struct dl_row *row, const char *const argv[],
                              int64_t timeout_ms)
{
    char path[sizeof(row->log_path) + 32];
    int n = snprintf(path, sizeof(path), "%s.lint.XXXXXX", row->log_path);
    if (n <= 0 || (size_t)n >= sizeof(path)) return -1;
    int fd = mkstemp(path);
    if (fd < 0) return -1;
    close(fd);
    const struct zcl_dev_proof_budget budget = {
        .budget_ms = timeout_ms, .ceiling_ms = timeout_ms,
        .no_progress_ms = timeout_ms,
    };
    struct zcl_dev_proof_step_report report = {0};
    enum dl_lint_observation observed = DL_LINT_CURRENT;
    int rc = dl_lint_watched(d, head, path, argv, &budget, &report, &observed);
    FILE *f = fopen(path, "r");
    if (rc != 0 && f && !dl_lint_body(f, row->detail, sizeof(row->detail)))
        dl_lint_fallback(f, row->detail, sizeof(row->detail));
    bool host_load = dl_lint_is_host_failure(f, rc, &report);
    if (f) fclose(f);
    if (!dl_lint_copy_log(path, row->log_path)) rc = -1;
    else (void)unlink(path);
    if (observed != DL_LINT_CURRENT) {
        (void)snprintf(row->dimension, sizeof(row->dimension), "%s",
                       observed == DL_LINT_GONE ? "preparation_cancelled" : "preparation_observation");
        (void)snprintf(row->detail, sizeof(row->detail), "%s",
                       observed == DL_LINT_GONE ? "preparation request is no longer queued" :
                       observed == DL_LINT_STALE ? "preparation request identity changed" :
                       "cannot verify the preparation request in the queue");
    } else if (rc != 0)
        (void)snprintf(row->dimension, sizeof(row->dimension), "%s",
                       host_load ? "host_load" : "lint");
    return rc;
}

static int dl_lint_run(const struct dl_dirs *d, const struct dl_row *head,
                       struct dl_row *row, const char *const argv[])
{
    return dl_lint_run_budget(d, head, row, argv, DL_LINT_TIMEOUT_MS);
}
#else
static int dl_lint_run(const struct dl_dirs *d, const struct dl_row *head,
                       struct dl_row *row, const char *const argv[])
{
    (void)d; (void)head;
    char *buf;
    int rc;
    buf = (char *)zcl_malloc(DL_LOG_CAP, "dev.land.lint");
    if (!buf)
        return -1;
    rc = zcl_spawn_capture(argv, buf, DL_LOG_CAP, DL_LINT_TIMEOUT_MS);
    dl_log(row, buf);
    if (rc != 0) {
        dl_first_actionable(buf, row->detail, sizeof(row->detail));
        if (dl_host_load_failure(buf))
            (void)snprintf(row->dimension, sizeof(row->dimension),
                           "host_load");
        else
            (void)snprintf(row->dimension, sizeof(row->dimension), "lint");
    }
    free(buf);
    return rc;
}
#endif

#if defined(ZCL_TESTING) && !defined(_WIN32)
int zcl_dev_land_lint_row_test(long long seq, const char *const argv[], const char *log,
                               char *dimension, size_t dimension_cap)
{
    struct dl_dirs d; struct dl_row *rows = NULL, row = {0}; size_t nrows = 0;
    char qpath[4096 + 32];
    if (!dl_dirs_resolve(&d, false) ||
        snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", d.land) >= (int)sizeof(qpath)) return -1;
    int lock = dl_rows_lock(d.land);
    if (lock < 0) return -1;
    bool loaded = dl_load_rows(qpath, &rows, &nrows, NULL, 0), found = false;
    for (size_t i = 0; loaded && i < nrows; ++i)
        if (rows[i].seq == seq) { row = rows[i]; found = true; break; }
    free(rows); dl_unlock(lock);
    if (!found) return -1;
    (void)snprintf(row.log_path, sizeof(row.log_path), "%s", log);
    int rc = dl_lint_run_budget(&d, &row, &row, argv, 10000);
    (void)snprintf(dimension, dimension_cap, "%s", row.dimension);
    return rc;
}

bool zcl_dev_land_lint_stale_test(long long seq)
{
    struct dl_dirs d; struct dl_row *rows = NULL, row = {0}; size_t nrows = 0;
    char qpath[4096 + 32];
    if (!dl_dirs_resolve(&d, false) ||
        snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", d.land) >= (int)sizeof(qpath)) return false;
    int lock = dl_rows_lock(d.land); if (lock < 0) return false;
    bool loaded = dl_load_rows(qpath, &rows, &nrows, NULL, 0), found = false;
    for (size_t i = 0; loaded && i < nrows; ++i)
        if (rows[i].seq == seq) { row = rows[i]; found = true; break; }
    free(rows); dl_unlock(lock); if (!found || dl_lint_observe(&d, &row) != DL_LINT_CURRENT) return false;
    ++row.attempt;
    if (dl_lint_observe(&d, &row) != DL_LINT_STALE) return false;
    --row.attempt; row.tip[0] = row.tip[0] == 'a' ? 'b' : 'a';
    return dl_lint_observe(&d, &row) == DL_LINT_STALE;
}

int zcl_dev_land_lint_test(const char *const argv[], const char *log,
                           char *detail, size_t detail_cap,
                           char *dimension, size_t dimension_cap,
                           int64_t timeout_ms)
{
    struct dl_row row = {0};
    (void)snprintf(row.log_path, sizeof(row.log_path), "%s", log);
    int rc = dl_lint_run_budget(NULL, NULL, &row, argv,
                                timeout_ms > 0 ? timeout_ms : DL_LINT_TIMEOUT_MS);
    (void)snprintf(detail, detail_cap, "%s", row.detail);
    (void)snprintf(dimension, dimension_cap, "%s", row.dimension);
    return rc;
}
#endif

/* ── proof-generation dependencies the landing worktree must hold ───────
 *
 * dev_proof.c's prepare_generation() only ever COPIES the entries in its
 * `dependencies[]` array (vendor/lib, vendor/include, the four vendor/tor
 * archives, build/githooks and, on Linux, the two hotswap rollback fixture
 * images) out of paths->root — this worktree — into the proof's private
 * generation; it never builds any of them itself. Separately, the receipt's
 * build-identity capture reads build/dev-proof/plan.env straight from
 * paths->root. A bare `git worktree add` inherits none of this: vendored
 * archives are gitignored, the Tor submodule is not checked out into a
 * fresh worktree, and nothing has ever linked a test binary here — so
 * every one of them is missing the first time a fresh landing worktree
 * reaches this point, and the proof refuses by name
 * (`proof_generation_dependency_unavailable:<dep> (<fix>)` for the copied
 * set; `proof_toolchain_or_policy_unavailable` for the proof plan).
 * build/githooks is already handled: dl_wt_hooks_ensure() above arms it
 * unconditionally via `make install-hooks`, which every push needs
 * regardless of the proof. What is left is primed here, once per worktree
 * lifetime, so the proof always finds the rest already in place. */

/* Landing dependencies own independent inodes: a new hardlink changes the
 * donor's ctime and can invalidate another sealed proof generation. The
 * platform clone seam is available in every build profile; unsupported
 * cloning falls back to bytes copied into the same exclusive temporary file.
 * Preserve mode and mtime before publication, as the old hardlink did. */
#if !defined(_WIN32)
static bool dl_same_inode(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

static bool dl_same_copy_metadata(const struct stat *a, const struct stat *b)
{
    if (a->st_mode != b->st_mode || a->st_size != b->st_size)
        return false;
#if defined(__APPLE__)
    return a->st_mtimespec.tv_sec == b->st_mtimespec.tv_sec &&
           a->st_mtimespec.tv_nsec == b->st_mtimespec.tv_nsec;
#elif defined(_WIN32)
    return a->st_mtime == b->st_mtime;
#else
    return a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
           a->st_mtim.tv_nsec == b->st_mtim.tv_nsec;
#endif
}

static bool dl_same_file_snapshot(const struct stat *a, const struct stat *b)
{
    if (!dl_same_inode(a, b) || !dl_same_copy_metadata(a, b) ||
        a->st_nlink != b->st_nlink)
        return false;
#if defined(__APPLE__)
    return a->st_ctimespec.tv_sec == b->st_ctimespec.tv_sec &&
           a->st_ctimespec.tv_nsec == b->st_ctimespec.tv_nsec;
#elif defined(_WIN32)
    return a->st_ctime == b->st_ctime;
#else
    return a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
           a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
#endif
}

static int dl_materialize_tmp_open(const char *target, char *tmp,
                                   size_t tmp_size)
{
    int n = snprintf(tmp, tmp_size, "%s.tmp.XXXXXX", target);
    if (n <= 0 || (size_t)n >= tmp_size) return -1;
    int fd = mkstemp(tmp);
    if (fd < 0) return -1;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) == 0) return fd;
    (void)close(fd);
    (void)unlink(tmp);
    return -1;
}

static bool dl_materialize_parent_flush(const char *target)
{
    char parent[4096 + 96];
    size_t target_len = strlen(target);
    if (target_len >= sizeof(parent)) return false;
    memcpy(parent, target, target_len + 1);
    char *slash = strrchr(parent, '/');
    if (!slash || slash == parent) return false;
    *slash = '\0';
    return platform_private_parent_flush(parent);
}

static bool dl_materialize_published(const char *target,
                                     const struct stat *completed,
                                     bool repair)
{
    struct stat observed;
    bool ok = lstat(target, &observed) == 0 && observed.st_nlink == 1 &&
              dl_same_inode(completed, &observed) &&
              dl_same_copy_metadata(completed, &observed);
    if (ok && repair) ok = dl_materialize_parent_flush(target);
    return ok;
}

#if !defined(_WIN32)
static bool dl_materialize_copy_fallback(int input, int output,
                                         const struct stat *source_st)
{
    bool ok = true;
    uint64_t remaining = (uint64_t)source_st->st_size;
    while (ok && remaining) {
        unsigned char buf[65536];
        size_t want = remaining < sizeof(buf) ? (size_t)remaining : sizeof(buf);
        ssize_t got = read(input, buf, want);
        ssize_t off = 0;
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0) {
            ok = false;
            break;
        }
        remaining -= (uint64_t)got;
        while (ok && off < got) {
            ssize_t wrote = write(output, buf + off, (size_t)(got - off));
            if (wrote < 0 && errno == EINTR)
                continue;
            if (wrote <= 0)
                ok = false;
            else
                off += wrote;
        }
    }
    return ok;
}

static bool dl_materialize_stamp_output(int output,
                                        const struct stat *source_st,
                                        const char *explained_alias, bool ok)
{
    /* Landing steps refuse on Windows; POSIX hosts preserve nanoseconds. */
    const struct timespec times[2] = {
#if defined(__APPLE__)
        source_st->st_atimespec, source_st->st_mtimespec,
#else
        source_st->st_atim, source_st->st_mtim,
#endif
    };
    if (ok)
        ok = futimens(output, times) == 0;
    if (ok && explained_alias)
        ok = fsync(output) == 0;
    return ok;
}

static bool dl_materialize_recheck_input(int input,
                                         const struct stat *source_st,
                                         struct stat *observed, bool ok)
{
    if (ok)
        ok = fstat(input, observed) == 0 &&
             dl_same_file_snapshot(source_st, observed);
    return ok;
}

static bool dl_materialize_recheck_alias(const char *target,
                                         const char *explained_alias,
                                         const struct stat *source_st,
                                         struct stat *observed, bool ok)
{
    /* A repair may replace only the exact two names checked by preflight.
     * Recheck after the bounded copy, before publishing a replacement. */
    if (ok && explained_alias)
        ok = lstat(target, observed) == 0 &&
             dl_same_file_snapshot(source_st, observed) &&
             lstat(explained_alias, observed) == 0 &&
             dl_same_file_snapshot(source_st, observed);
    return ok;
}

static bool dl_materialize_recheck_output(int output, const char *tmp,
                                          const struct stat *source_st,
                                          struct stat *observed,
                                          struct stat *completed, bool ok)
{
    if (ok)
        ok = fstat(output, completed) == 0 &&
             S_ISREG(completed->st_mode) && completed->st_nlink == 1 &&
             !dl_same_inode(source_st, completed) &&
             dl_same_copy_metadata(source_st, completed) &&
             lstat(tmp, observed) == 0 &&
             dl_same_file_snapshot(completed, observed);
    return ok;
}

static bool dl_materialize_close_publish(int input, int output,
                                         const char *tmp, const char *target,
                                         const struct stat *completed,
                                         const char *explained_alias, bool ok)
{
    if (close(input) != 0)
        ok = false;
    if (close(output) != 0)
        ok = false;
    if (ok && rename(tmp, target) != 0)
        ok = false;
    if (ok)
        ok = dl_materialize_published(target, completed,
                                      explained_alias != NULL);
    if (!ok)
        (void)unlink(tmp);
    return ok;
}
#endif

static bool dl_materialize_file(const char *source, const char *target,
                                const struct stat *source_st,
                                const char *explained_alias)
{
#if defined(_WIN32)
    /* dev land step already refuses with STEP_WINDOWS_UNAVAILABLE before
     * any caller reaches dl_materialize()/dl_materialize_file() (see
     * dl_step below) -- POSIX hardlink/permission-bit semantics below have
     * no portable Windows equivalent worth building for a path that never
     * runs there, so this arm keeps the refusal instead of the body. */
    (void)source; (void)target; (void)source_st;
    return false;
#else
    int input, output;
    char tmp[4096 + 96];
    bool ok;
    struct stat observed, completed;
    int flags = O_RDONLY | O_CLOEXEC;
#if !defined(_WIN32)
    flags |= O_NOFOLLOW;
#endif
    input = open(source, flags);
    if (input < 0)
        return false;
    if (source_st->st_size < 0 || fstat(input, &observed) != 0 ||
        !S_ISREG(observed.st_mode) ||
        !dl_same_file_snapshot(source_st, &observed)) {
        (void)close(input);
        return false;
    }
    /* A crash before rename can leave a staged copy. A PID-only name could
     * collide after PID reuse and hold every later repair of nlink==2.
     * mkstemp gives each attempt a distinct exclusive name; old staging
     * debris cannot prevent recovery of the actual target inode. */
    output = dl_materialize_tmp_open(target, tmp, sizeof(tmp));
    if (output < 0) {
        (void)close(input);
        return false;
    }
    enum platform_file_clone_result cloned =
        platform_file_clone_fd(input, output);
    ok = cloned != PLATFORM_FILE_CLONE_REFUSED;
    if (ok && cloned == PLATFORM_FILE_CLONE_UNAVAILABLE)
        ok = dl_materialize_copy_fallback(input, output, source_st);
    if (ok)
        ok = fchmod(output, source_st->st_mode & 07777) == 0;
    ok = dl_materialize_stamp_output(output, source_st, explained_alias, ok);
    ok = dl_materialize_recheck_input(input, source_st, &observed, ok);
    ok = dl_materialize_recheck_alias(target, explained_alias, source_st,
                                      &observed, ok);
    ok = dl_materialize_recheck_output(output, tmp, source_st, &observed,
                                       &completed, ok);
    return dl_materialize_close_publish(input, output, tmp, target,
                                        &completed, explained_alias, ok);
#endif
}

static bool dl_materialize(const char *source, const char *target)
{
#if defined(_WIN32)
    (void)source; (void)target;
    return false;
#else
    struct stat source_st, target_st;
    DIR *dir;
    struct dirent *entry;
    bool ok;
    if (lstat(source, &source_st) != 0)
        return false;
    if (lstat(target, &target_st) == 0)
        return true; /* the caller already checked readiness */
    if (S_ISREG(source_st.st_mode))
        return dl_materialize_file(source, target, &source_st, NULL);
    if (!S_ISDIR(source_st.st_mode))
        return false; /* fail closed: only plain files and directories */
    dir = opendir(source);
    if (!dir)
        return false;
    if (!dl_mkdir_one(target)) {
        (void)closedir(dir);
        return false;
    }
    ok = true;
    while (ok && (entry = readdir(dir)) != NULL) {
        char child_source[4096 + 96], child_target[4096 + 96];
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;
        if (snprintf(child_source, sizeof(child_source), "%s/%s", source,
                     entry->d_name) >= (int)sizeof(child_source) ||
            snprintf(child_target, sizeof(child_target), "%s/%s", target,
                     entry->d_name) >= (int)sizeof(child_target) ||
            !dl_materialize(child_source, child_target))
            ok = false;
    }
    return closedir(dir) == 0 && ok;
#endif
}
#endif

/* A local mkdir -p for a dependency's target directory. dev_proof.c has its
 * own private version of this (dependency_parent_ensure); it is not
 * exported, so this is the smallest reimplementation rather than a second
 * layering violation to reach it. */
#if !defined(_WIN32)
static bool dl_mkdir_parents(const char *path)
{
    char buf[4096 + 96];
    char *slash;
    if (!path || snprintf(buf, sizeof(buf), "%s", path) >= (int)sizeof(buf))
        return false;
    slash = strrchr(buf, '/');
    if (!slash || slash == buf)
        return true;
    *slash = '\0';
    for (char *p = buf + 1;; p++) {
        if (*p != '/' && *p != '\0')
            continue;
        char saved = *p;
        *p = '\0';
        if (!dl_mkdir_one(buf))
            return false;
        *p = saved;
        if (!saved)
            break;
    }
    return true;
}
#endif

/* vendor/lib, vendor/include and the four vendor/tor archives: expensive to
 * build (minutes of `make vendor`) but cheap to copy from an already-primed
 * submitting checkout. This is exactly the set `make worktree-prime`
 * copies (minus its Tor submodule `git` init, which a proof reading these
 * exact paths by `lstat` does not need); rather than shell out to that
 * make target — which would require this worktree, and every hermetic test
 * rig exercising this path, to carry its own Makefile — this uses the
 * dl_materialize() clone-or-copy primitive above, which mirrors the
 * proof's own generation-prep copier without depending on it (see that
 * function's comment for why). Each entry is checked and refused by name,
 * matching dev_proof.c's own vocabulary, so a dependency missing from the
 * submitting checkout too is never silently skipped. The rows come from
 * tools/dev/proof_dependencies.def (ZCL_DEP_LAND). */

/* .git marks a submodule as actually checked out in this worktree; the
 * gitlink entry every `git worktree add` carries is metadata alone and
 * never populates the working tree the way an init/checkout does. */
#if !defined(_WIN32)
static bool dl_wt_submodule_ready(const char *wt, const char *subpath)
{
    char marker[4096 + 16];
    struct stat st;
    if (!wt || !subpath ||
        snprintf(marker, sizeof(marker), "%s/%s/.git", wt, subpath) >=
            (int)sizeof(marker))
        return false;
    return stat(marker, &st) == 0;
}
#endif

/* `make worktree-prime` (Makefile:2400) initialises this submodule BEFORE
 * copying any vendor/tor archive into a fresh worktree; a bare `git
 * worktree add` never checks a submodule out on its own, so the first time
 * a landing worktree reaches here vendor/tor is a nonempty-once-copied-into,
 * uninitialised directory and tools/dev/source-identity.sh refuses outright
 * ("nonempty uninitialised gitlink would omit bytes: vendor/tor") the very
 * next time this worktree's own build/dev-proof/plan.env is captured.
 * This has to run, and succeed, before any vendor/tor entry below is
 * materialized — mirroring worktree-prime's ordering instead of inventing
 * a second one. It goes through dl_git(), the one git spawn seam this
 * whole file uses: no second way to launch git. */
#if !defined(_WIN32)
static bool dl_wt_submodule_ensure(const struct dl_dirs *d,
                                   const char *subpath, char *why,
                                   size_t why_cap)
{
    char buf[DL_GIT_CAP];
    const char *argv[] = { "submodule", "update", "--init", "--", subpath,
                           NULL };
    if (dl_wt_submodule_ready(d->wt, subpath))
        return true;
    if (dl_git(d->wt, argv, buf, sizeof(buf), DL_GIT_TIMEOUT_MS) != 0 ||
        !dl_wt_submodule_ready(d->wt, subpath)) {
        (void)snprintf(why, why_cap,
                       "proof_generation_dependency_unavailable:%s "
                       "(submodule init failed)",
                       subpath);
        return false;
    }
    return true;
}
#endif

/* Whether the tip's own tree names vendor/tor as a real submodule (a
 * 160000/commit gitlink entry) rather than a plain directory of tracked
 * files. Every hermetic test rig in this file is a throwaway git repo with
 * no .gitmodules, where vendor/tor is fixture files committed as ordinary
 * blobs — there is no submodule to init or pin there, and treating it as
 * one would refuse those rigs for a condition that does not apply to them.
 * Only a real gitlink entry triggers the init-then-pin-check sequence
 * below; anything else (a normal tree, or the path missing outright) is
 * left to the existing lstat-and-copy path unchanged. */
#if !defined(_WIN32)
static bool dl_wt_vendor_tor_is_submodule(const struct dl_dirs *d,
                                          const struct dl_row *r)
{
    char out[512];
    const char *args[] = { "ls-tree", r->tip, "--", "vendor/tor", NULL };
    if (dl_git(d->wt, args, out, sizeof(out), DL_GIT_TIMEOUT_MS) != 0)
        return false;
    return strncmp(out, "160000 commit ", 14) == 0;
}
#endif

#if !defined(_WIN32)
static bool dl_wt_vendor_tor_fast_accept(const struct dl_dirs *d,
                                         const char *tip_pin,
                                         const char *src_args[])
{
    /* FAST ACCEPT, before the submitting checkout is consulted at all.
     * dl_wt_vendor_ensure() has already run dl_wt_submodule_ensure() on
     * THIS worktree, so d->wt's own vendor/tor is initialised or the
     * caller already refused; and the archive it materialized survives in
     * the landing worktree across trains. When that worktree is already
     * standing on the very commit the tip pins AND still holds the
     * archive built for it, the submitting checkout has nothing left to
     * prove — re-deriving the pin from a fresh checkout every train is
     * what makes an uninitialised submodule over there refuse a tip that
     * is fine. Accept-or-fall-through only: nothing here ever refuses. */
    if (dl_wt_submodule_ready(d->wt, "vendor/tor")) {
        char wt_dir[4096 + 96], wt_pin[80], archive[4096 + 96];
        struct platform_file_metadata metadata;
        if (snprintf(wt_dir, sizeof(wt_dir), "%s/vendor/tor", d->wt) <
                (int)sizeof(wt_dir) &&
            snprintf(archive, sizeof(archive), "%s/vendor/tor/libtor.a",
                     d->wt) < (int)sizeof(archive) &&
            dl_git(wt_dir, src_args, wt_pin, sizeof(wt_pin),
                   DL_GIT_TIMEOUT_MS) == 0) {
            dl_trim(wt_pin);
            if (dl_sha_ok(wt_pin) && strcmp(wt_pin, tip_pin) == 0 &&
                platform_file_metadata_read(archive, &metadata) ==
                    PLATFORM_FILE_METADATA_OK)
                return true;
        }
    }
    return false;
}

/* The vendor/tor archives dl_materialize() is about to reuse were built by
 * the SUBMITTING checkout, against whatever commit that checkout's own
 * vendor/tor working tree happened to be at — not necessarily the commit
 * the tip being proven actually pins. Nothing before this compared the
 * two, so a submitting checkout sitting on a stale or ahead vendor/tor
 * would hand the proof a libtor.a built from source that does not match
 * what the tip's gitlink names, and the proof would never know. This
 * checks the landing worktree's own pinned gitlink for the tip
 * (`<tip>:vendor/tor`, resolved through the worktree's shared object
 * database regardless of which worktree the blob table lives under)
 * against the submitting checkout's checked-out submodule HEAD, and
 * refuses by name on any mismatch or unresolved side rather than reusing
 * an archive that was never proven to belong to this tip. */
static bool dl_wt_vendor_tor_pin_matches(const struct dl_dirs *d,
                                         const struct dl_row *r, char *why,
                                         size_t why_cap)
{
    char spec[128], tip_pin[80], src_pin[80], src_dir[4096 + 96];
    const char *tip_args[] = { "rev-parse", "--verify", "--quiet", spec,
                               NULL };
    const char *src_args[] = { "rev-parse", "--verify", "--quiet", "HEAD",
                               NULL };
    if (snprintf(spec, sizeof(spec), "%s:vendor/tor", r->tip) >=
        (int)sizeof(spec)) {
        (void)snprintf(why, why_cap, "%s",
                       "proof_generation_dependency_unavailable:vendor/tor "
                       "(tip commit too long)");
        return false;
    }
    if (dl_git(d->wt, tip_args, tip_pin, sizeof(tip_pin),
              DL_GIT_TIMEOUT_MS) != 0) {
        (void)snprintf(why, why_cap, "%s",
                       "proof_generation_dependency_unavailable:vendor/tor "
                       "(tip carries no vendor/tor gitlink)");
        return false;
    }
    dl_trim(tip_pin);
    if (!dl_sha_ok(tip_pin)) {
        (void)snprintf(why, why_cap, "%s",
                       "proof_generation_dependency_unavailable:vendor/tor "
                       "(tip carries no vendor/tor gitlink)");
        return false;
    }
    if (dl_wt_vendor_tor_fast_accept(d, tip_pin, src_args))
        return true;
    if (!dl_worktree_present(r->worktree) ||
        snprintf(src_dir, sizeof(src_dir), "%s/vendor/tor", r->worktree) >=
            (int)sizeof(src_dir)) {
        (void)snprintf(why, why_cap, "%s",
                       "proof_generation_dependency_unavailable:"
                       "vendor/tor/libtor.a (no source checkout)");
        return false;
    }
    /* An UNINITIALISED vendor/tor over there is not a mismatch, and must
     * not be reported as one. `git -C <checkout>/vendor/tor rev-parse
     * HEAD` on a bare gitlink directory walks up to the ENCLOSING
     * superproject's .git and answers with the superproject's own HEAD —
     * a commit that is not a submodule commit at all — so the comparison
     * below would refuse naming a sha that means nothing. Name the real
     * condition, and the one command that fixes it, instead. */
    if (!dl_wt_submodule_ready(r->worktree, "vendor/tor")) {
        (void)snprintf(why, why_cap,
                       "proof_generation_dependency_unavailable:vendor/tor "
                       "(submodule uninitialised in %s; run git submodule "
                       "update --init vendor/tor)",
                       r->worktree);
        return false;
    }
    if (dl_git(src_dir, src_args, src_pin, sizeof(src_pin),
              DL_GIT_TIMEOUT_MS) != 0) {
        (void)snprintf(why, why_cap, "%s",
                       "proof_generation_dependency_unavailable:"
                       "vendor/tor/libtor.a (submitting checkout's "
                       "vendor/tor is not checked out)");
        return false;
    }
    dl_trim(src_pin);
    if (!dl_sha_ok(src_pin)) {
        (void)snprintf(why, why_cap, "%s",
                       "proof_generation_dependency_unavailable:"
                       "vendor/tor/libtor.a (submitting checkout's "
                       "vendor/tor is not checked out)");
        return false;
    }
    if (strcmp(tip_pin, src_pin) != 0) {
        (void)snprintf(why, why_cap,
                       "proof_generation_dependency_unavailable:"
                       "vendor/tor/libtor.a (submodule commit %s != tip "
                       "%s)",
                       src_pin, tip_pin);
        return false;
    }
    return true;
}

#if !defined(_WIN32)
/* Materialize one proof-generation dependency into the land worktree. */
static bool dl_wt_vendor_dep_ensure(const struct dl_dirs *d,
                                    const struct dl_row *r, const char *dep,
                                    bool *tor_pin_checked, char *why,
                                    size_t why_cap)
{
    char source[4096 + 96], target[4096 + 96];
    struct stat st;
    if (snprintf(target, sizeof(target), "%s/%s", d->wt, dep) >=
            (int)sizeof(target) ||
        snprintf(source, sizeof(source), "%s/%s", r->worktree, dep) >=
            (int)sizeof(source)) {
        (void)snprintf(why, why_cap,
                       "proof_generation_dependency_path_too_long:%s", dep);
        return false;
    }
    if (strncmp(dep, "vendor/tor/", 11) == 0 &&
        dl_wt_vendor_tor_is_submodule(d, r)) {
        if (!dl_wt_submodule_ensure(d, "vendor/tor", why, why_cap))
            return false;
        if (!*tor_pin_checked) {
            if (!dl_wt_vendor_tor_pin_matches(d, r, why, why_cap))
                return false;
            *tor_pin_checked = true;
        }
    }
    if (lstat(target, &st) == 0)
        return true; /* already materialized in this worktree */
    if (!r->worktree[0] || !dl_worktree_ok(r->worktree) ||
        lstat(source, &st) != 0) {
        (void)snprintf(why, why_cap,
                       "proof_generation_dependency_unavailable:%s "
                       "(make vendor)",
                       dep);
        return false;
    }
    if (!dl_mkdir_parents(target) || !dl_materialize(source, target)) {
        (void)snprintf(why, why_cap,
                       "proof_generation_dependency_copy_failed:%s", dep);
        return false;
    }
    return true;
}
#endif

static bool dl_wt_vendor_ensure(const struct dl_dirs *d,
                                const struct dl_row *r, char *why,
                                size_t why_cap)
{
#if defined(_WIN32)
    /* dev land step already refuses with STEP_WINDOWS_UNAVAILABLE before
     * any caller reaches here (see dl_step below); mirror that refusal
     * instead of building a portable lstat/hardlink dependency check for
     * a path Windows never runs. */
    (void)d; (void)r;
    (void)snprintf(why, why_cap,
                   "proof_generation_dependency_check_unavailable:windows");
    return false;
#else
    bool tor_pin_checked = false;
    size_t dep_count;
    const struct zcl_dep_row *dep_rows = zcl_dep_rows(&dep_count);
    for (size_t i = 0; i < dep_count; i++)
        if ((dep_rows[i].consumers & ZCL_DEP_LAND) &&
            !dl_wt_vendor_dep_ensure(d, r, dep_rows[i].path,
                                     &tor_pin_checked, why, why_cap))
            return false;
    return true;
#endif
}

/* The rollback test group dlopens these two fixture images by name on
 * Linux; the proof's own dependency check names `make test_parallel` as
 * their fix and lists them only on Linux. Copying is still a POSIX file
 * materialize, and Darwin tests force it via ZCL_LAND_DEPS_TEST_FORCE so
 * a planted fixture is not left behind. Production Darwin land still
 * skips the call (see dl_wt_proof_deps_ensure). */
static const char *const DL_HOTSWAP_DEPS[] = {
    "build/hotswap/zcl_rollback_fixture_a.so",
    "build/hotswap/zcl_rollback_fixture_b.so",
};

static bool dl_wt_hotswap_ensure(const struct dl_dirs *d,
                                 const struct dl_row *r, char *why,
                                 size_t why_cap)
{
    for (size_t i = 0;
        i < sizeof(DL_HOTSWAP_DEPS) / sizeof(DL_HOTSWAP_DEPS[0]); i++) {
        char source[4096 + 96], target[4096 + 96];
        struct stat st;
        if (snprintf(target, sizeof(target), "%s/%s", d->wt,
                     DL_HOTSWAP_DEPS[i]) >= (int)sizeof(target) ||
            snprintf(source, sizeof(source), "%s/%s", r->worktree,
                     DL_HOTSWAP_DEPS[i]) >= (int)sizeof(source)) {
            (void)snprintf(why, why_cap,
                           "proof_generation_dependency_path_too_long:%s",
                           DL_HOTSWAP_DEPS[i]);
            return false;
        }
        if (stat(target, &st) == 0)
            continue;
        if (!r->worktree[0] || !dl_worktree_ok(r->worktree) || stat(source, &st) != 0) {
            (void)snprintf(why, why_cap,
                           "proof_generation_dependency_unavailable:%s "
                           "(make test_parallel)",
                           DL_HOTSWAP_DEPS[i]);
            return false;
        }
        if (!dl_mkdir_parents(target) ||
            !dl_materialize(source, target)) {
            (void)snprintf(why, why_cap,
                           "proof_generation_dependency_copy_failed:%s",
                           DL_HOTSWAP_DEPS[i]);
            return false;
        }
    }
    return true;
}
#endif

/* Test-only escape hatch: exercises the copy-based priming above (vendor
 * archives, hotswap fixtures) against a fixture checkout even though
 * ZCL_LAND_PROOF_STUB also skips lint and the proof itself in the same
 * step. Never read outside a test process, the same guard and reasoning as
 * dl_hooks_stub_dir() above. build/dev-proof/plan.env is not covered:
 * building it needs a real Makefile, which the throwaway git rigs this
 * unlocks for have none of. */
#if !defined(_WIN32)
static bool dl_deps_test_force(void)
{
#if defined(ZCL_TESTING)
    const char *s = getenv("ZCL_LAND_DEPS_TEST_FORCE");
    return s && s[0];
#else
    return false;
#endif
}
#endif

/* Bound on how many extra names one dependency's inode may carry into the
 * leaf's own generation pools before this refuses instead of repairing. A
 * legitimate proof pool holds a handful of generations at once; anything
 * past this is either a runaway pool (item C's sweep failed to run) or not
 * this code's link to explain. */
#define DL_DEPENDENCY_POOL_PARTNER_MAX 15

struct dl_dependency_repair {
    const struct dl_dirs *dirs;
    const struct dl_row *row;
    char *why;
    size_t why_cap;
    size_t repaired;
    bool apply;
    bool require_single;
    /* The leaf's own generation roots (dev_proof.c's `.z23p` disk pool
     * beside the landing worktree, and the RAM root's `z23p` pool when this
     * host offers one). A link into either is this code's own doing, not a
     * foreign alias, so it is explained and repaired rather than refused. */
    char disk_gen_parent[4096];
    char ram_gen_parent[4096];
    bool has_ram_gen_parent;
};

#if !defined(_WIN32)
static void dl_generation_roots_compute(const struct dl_dirs *d,
                                        struct dl_dependency_repair *repair)
{
    (void)snprintf(repair->disk_gen_parent, sizeof(repair->disk_gen_parent),
                   "%s/.z23p", d->land);
    char ram_root[PATH_MAX];
    repair->has_ram_gen_parent = false;
    if (platform_ram_scratch_root(ram_root, sizeof(ram_root), 0) &&
        snprintf(repair->ram_gen_parent, sizeof(repair->ram_gen_parent),
                 "%s/z23p", ram_root) < (int)sizeof(repair->ram_gen_parent))
        repair->has_ram_gen_parent = true;
}

/* The 32-character lowercase hex tag dev_proof.c's generation_prepare()
 * derives -- the only shape of entry either generation pool ever holds. */
static bool dl_generation_tag_name(const char *name)
{
    size_t len = name ? strlen(name) : 0;
    if (len != 32) return false;
    for (size_t i = 0; i < len; i++) {
        char c = name[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return false;
    }
    return true;
}

/* Look for other names of the same inode as `before` under every generation
 * directory inside `pool_parent`. Each match is a proof generation's own
 * private materialised copy sharing an inode with the worktree file because
 * an older binary linked it instead of copying -- exactly the legacy state
 * item A's fix leaves behind. Every match found is appended to `partners`
 * (bounded by DL_DEPENDENCY_POOL_PARTNER_MAX); returns false only when that
 * bound overflows, never for an absent or otherwise-unreadable pool root. */
static bool dl_generation_pool_scan(
    const char *pool_parent, const char *relative, const struct stat *before,
    const char *target_real, char partners[][4096 + 96],
    size_t *partner_count)
{
    if (!pool_parent || !pool_parent[0]) return true;
    DIR *dir = opendir(pool_parent);
    if (!dir) return true;
    struct dirent *entry;
    bool ok = true;
    while (ok && (entry = readdir(dir)) != NULL) {
        if (!dl_generation_tag_name(entry->d_name)) continue;
        char candidate[4096 + 96], candidate_real[PATH_MAX];
        struct stat candidate_st;
        if (snprintf(candidate, sizeof(candidate), "%s/%s/%s", pool_parent,
                     entry->d_name, relative) >= (int)sizeof(candidate))
            continue;
        if (!realpath(candidate, candidate_real) ||
            strcmp(candidate_real, target_real) == 0)
            continue;
        if (lstat(candidate, &candidate_st) != 0 ||
            !S_ISREG(candidate_st.st_mode) ||
            !dl_same_inode(before, &candidate_st))
            continue;
        if (*partner_count >= DL_DEPENDENCY_POOL_PARTNER_MAX) {
            ok = false;
            break;
        }
        (void)snprintf(partners[*partner_count], sizeof(partners[0]), "%s",
                       candidate);
        (*partner_count)++;
    }
    (void)closedir(dir);
    return ok;
}
#endif

#if !defined(_WIN32)
static bool dl_dependency_repair_locate(
    const struct dl_dependency_repair *repair, const char *relative,
    uint64_t links, char *target, size_t target_cap, char *donor,
    size_t donor_cap, char *target_real, struct stat *before)
{
    if (links < 2 ||
        snprintf(target, target_cap, "%s/%s", repair->dirs->wt,
                 relative) >= (int)target_cap ||
        !dl_worktree_file(repair->row->worktree, relative, donor, donor_cap) ||
        !realpath(target, target_real) ||
        lstat(target, before) != 0 || !S_ISREG(before->st_mode) ||
        before->st_nlink != links)
        return false;
    return true;
}

static bool dl_dependency_repair_train_donor(const char *donor,
                                             char *donor_real,
                                             const char *target_real,
                                             const struct stat *before)
{
    struct stat donor_st;
    return realpath(donor, donor_real) &&
           strcmp(target_real, donor_real) != 0 &&
           lstat(donor, &donor_st) == 0 &&
           dl_same_file_snapshot(before, &donor_st);
}

static bool dl_dependency_repair_scan(
    const struct dl_dependency_repair *repair, const char *relative,
    const struct stat *before, const char *target_real,
    char partners[][4096 + 96], size_t *partner_count)
{
    return dl_generation_pool_scan(repair->disk_gen_parent, relative, before,
                                   target_real, partners, partner_count) &&
           (!repair->has_ram_gen_parent ||
            dl_generation_pool_scan(repair->ram_gen_parent, relative, before,
                                    target_real, partners, partner_count));
}

static bool dl_dependency_repair_replace(const char *target,
                                         const struct stat *before,
                                         bool have_train_donor,
                                         const char *donor,
                                         char partners[][4096 + 96],
                                         size_t partner_count)
{
    struct stat after;
    const char *alias =
        have_train_donor ? donor : (partner_count > 0 ? partners[0] : NULL);
    if (!alias ||
        !dl_materialize_file(target, target, before, alias) ||
        lstat(target, &after) != 0 || !S_ISREG(after.st_mode) ||
        after.st_nlink != 1 || dl_same_inode(before, &after) ||
        !dl_same_copy_metadata(before, &after))
        return false;
    return true;
}

static bool dl_dependency_repair_recheck(const struct stat *before,
                                         uint64_t links, bool have_train_donor,
                                         const char *donor,
                                         char partners[][4096 + 96],
                                         size_t partner_count)
{
    /* Every name that explained this link must still be exactly the
     * pre-repair inode, now missing only the name just replaced. */
    uint64_t expected_remaining = links - 1;
    if (have_train_donor) {
        struct stat recheck;
        if (lstat(donor, &recheck) != 0 ||
            (uint64_t)recheck.st_nlink != expected_remaining ||
            !dl_same_inode(before, &recheck))
            return false;
    }
    for (size_t i = 0; i < partner_count; i++) {
        struct stat recheck;
        if (lstat(partners[i], &recheck) != 0 ||
            (uint64_t)recheck.st_nlink != expected_remaining ||
            !dl_same_inode(before, &recheck))
            return false;
    }
    return true;
}

/* A link count is explainable only when every extra name is either the
 * submitting train's own checkout (the donor case dev land priming used
 * before this repair existed) or one of the leaf's own generation pools
 * (the case item A's fix could still leave behind from an older binary, or
 * from a race with a proof generation still materialising this same file).
 * Any name outside those roots is not this code's link, so it still
 * refuses -- fail closed, same reason string as before. */
static bool dl_dependency_repair_one(const char *relative, uint64_t links,
                                     void *opaque)
{
    struct dl_dependency_repair *repair = opaque;
    if (repair->require_single) {
        (void)snprintf(repair->why, repair->why_cap,
                       "proof_generation_dependency_links_changed:%s",
                       relative);
        return false;
    }
#if !defined(_WIN32)
    char target[4096 + 96], donor[4096 + 96];
    char target_real[PATH_MAX], donor_real[PATH_MAX];
    struct stat before;
    if (!dl_dependency_repair_locate(repair, relative, links, target,
                                     sizeof(target), donor, sizeof(donor),
                                     target_real, &before)) {
        (void)snprintf(repair->why, repair->why_cap,
                       "proof_generation_dependency_unexplained_links:%s",
                       relative);
        return false;
    }
    bool have_train_donor = dl_dependency_repair_train_donor(
        donor, donor_real, target_real, &before);

    char partners[DL_DEPENDENCY_POOL_PARTNER_MAX][4096 + 96];
    size_t partner_count = 0;
    bool scan_ok = dl_dependency_repair_scan(repair, relative, &before,
                                             target_real, partners,
                                             &partner_count);

    size_t accounted = (have_train_donor ? (size_t)1 : (size_t)0) +
                       partner_count;
    if (!scan_ok || accounted + 1 != links) {
        (void)snprintf(repair->why, repair->why_cap,
                       "proof_generation_dependency_unexplained_links:%s",
                       relative);
        return false;
    }
    if (!repair->apply)
        return true;
    if (!dl_dependency_repair_replace(target, &before, have_train_donor,
                                      donor, partners, partner_count)) {
        (void)snprintf(repair->why, repair->why_cap,
                       "proof_generation_dependency_repair_failed:%s",
                       relative);
        return false;
    }
    if (!dl_dependency_repair_recheck(&before, links, have_train_donor,
                                      donor, partners, partner_count)) {
        (void)snprintf(repair->why, repair->why_cap,
                       "proof_generation_dependency_repair_failed:%s",
                       relative);
        return false;
    }
    repair->repaired++;
    return true;
#else
    (void)links;
    (void)snprintf(repair->why, repair->why_cap,
                   "proof_generation_dependency_repair_unavailable:%s",
                   relative);
    return false;
#endif
}

static bool dl_wt_dependency_links_repair(const struct dl_dirs *d,
                                          const struct dl_row *r,
                                          bool stubbed, char *why,
                                          size_t why_cap)
{
    struct dl_dependency_repair repair = {
        .dirs = d, .row = r, .why = why, .why_cap = why_cap,
    };
    dl_generation_roots_compute(d, &repair);
    struct zcl_dependency_link_stats stats;
    char scan_why[4096];
    why[0] = '\0';
    /* Preflight the complete bounded set before changing any name. */
    if (!zcl_dependency_links_scan(d->wt, dl_dependency_repair_one, &repair,
                                   &stats, scan_why, sizeof(scan_why)))
        goto scan_failed;
    if (!stats.linked)
        return true;
#if !defined(ZCL_DEV_PROOF_MATERIALIZER_CLONES) || \
    ZCL_DEV_PROOF_MATERIALIZER_CLONES != 1
    if (!stubbed) {
        (void)snprintf(why, why_cap, "%s",
                       "proof_generation_dependency_materializer_unqualified");
        return false;
    }
#else
    (void)stubbed;
#endif
    repair.apply = true;
    if (!zcl_dependency_links_scan(d->wt, dl_dependency_repair_one, &repair,
                                   &stats, scan_why, sizeof(scan_why)))
        goto scan_failed;
    /* Any new unexplained link observed after repair still prevents proof
     * admission. These pathname checks are not a cross-process lock. */
    repair.require_single = true;
    if (!zcl_dependency_links_scan(d->wt, dl_dependency_repair_one, &repair,
                                   &stats, scan_why, sizeof(scan_why)))
        goto scan_failed;
    char note[160];
    (void)snprintf(note, sizeof(note),
                   "dependency_repair: files=%zu links=2->1 remaining_linked=0\n",
                   repair.repaired);
    dl_log(r, note);
    return true;

scan_failed:
    if (!why[0])
        (void)snprintf(why, why_cap,
                       "proof_generation_dependency_scan_failed:%.4000s",
                       scan_why);
    return false;
}
#endif

/* The copy-based dependencies (vendor archives, hotswap fixtures) run
 * whenever a real proof is about to be requested, or when a test forces
 * them on despite the proof stub. The proof plan always needs a real
 * `make` invocation against a real Makefile, so it stays gated on the
 * proof stub alone: no hermetic test rig here carries one. Any failure
 * refuses with the failing dependency's own typed reason; none of them
 * silently continues past a missing one. */

/* Keep the landing worktree's installed native hooks byte-identical to the
 * binary its own lint prerequisites just rebuilt. The proof generation
 * copies build/githooks into its private generation, and
 * check-git-hooks-installed compares that copy against the generation's
 * freshly built binary: a stale installed copy fails a whole proof cycle
 * at the lint dimension even though nothing in the candidate is wrong —
 * observed 2026-09-10, when a landing worktree created 2026-09-08 held a
 * hook binary two days older than the one its own `make lint-land` just
 * linked. This is the same repair `make install-hooks` performs, scoped
 * to the one file that can drift between a worktree's creation and its
 * nth rebase, plus the four symlinks that name it. */
/* The four installed hook names are symlinks to the one native binary;
 * recreate any that went missing rather than failing a whole proof over a
 * name. */
#if !defined(_WIN32)
static bool dl_wt_hook_links_ensure(const struct dl_dirs *d, char *why,
                                     size_t why_cap, bool *repaired)
{
    static const char *const k_links[] = {
        "pre-push", "post-commit", "post-merge", "post-checkout"
    };
    char link[4096 + 96];
    for (size_t i = 0; i < sizeof(k_links) / sizeof(k_links[0]); i++) {
        struct stat st;
        if (snprintf(link, sizeof(link), "%s/build/githooks/%s", d->wt,
                     k_links[i]) >= (int)sizeof(link)) {
            (void)snprintf(why, why_cap,
                           "landing_worktree_hooks_path_too_long:%s",
                           k_links[i]);
            return false;
        }
#if defined(_WIN32)
        if (stat(link, &st) == 0)
            continue;
        (void)snprintf(why, why_cap,
                       "landing_worktree_hook_links_posix_only:%s",
                       k_links[i]);
        return false;
#else
        if (lstat(link, &st) == 0)
            continue;
        if (symlink("z23-git-hook", link) != 0) {
            (void)snprintf(why, why_cap,
                           "landing_worktree_hook_link_failed:%s", k_links[i]);
            return false;
        }
        *repaired = true;
#endif
    }
    return true;
}
#endif

/* True when the installed hook copy already matches `bin` byte for byte;
 * a missing, non-regular, or drifted copy is repair work, not a failure. */
#if !defined(_WIN32)
static bool dl_wt_hooks_installed_matches(const char *bin,
                                           const char *installed)
{
    struct stat installed_st;
    return stat(installed, &installed_st) == 0 &&
           S_ISREG(installed_st.st_mode) &&
           dl_bytes_identical(bin, installed);
}

static bool dl_wt_hooks_refresh(const struct dl_dirs *d,
                                const struct dl_row *row,
                                char *why, size_t why_cap)
{
#if defined(_WIN32)
    (void)d; (void)row;
    (void)snprintf(why, why_cap, "%s",
                   "STEP_WINDOWS_UNAVAILABLE: POSIX landing hooks");
    return false;
#else
    char bin[4096 + 96], submitter[4096 + 96], installed[4096 + 96];
    struct stat bin_st;
    bool repaired = false;
    if (snprintf(bin, sizeof(bin), "%s/build/bin/z23-git-hook", d->wt) >=
            (int)sizeof(bin) ||
        snprintf(installed, sizeof(installed),
                 "%s/build/githooks/z23-git-hook", d->wt) >=
            (int)sizeof(installed)) {
        (void)snprintf(why, why_cap, "%s",
                       "landing_worktree_hooks_path_too_long");
        return false;
    }
    if (stat(bin, &bin_st) != 0 || !S_ISREG(bin_st.st_mode)) {
        /* The lint pass normally links the binary itself. When it did not
         * (a stubbed step, or a worktree whose build was cleaned), the
         * submitting checkout's own build of the same source is the same
         * deterministic bytes the proof generation will build, so it is
         * an honest source for the installed copy — never a silent pass:
         * if neither tree holds a binary, the named refusal below stands. */
        if (!row->worktree[0] || !dl_worktree_ok(row->worktree) ||
            snprintf(submitter, sizeof(submitter),
                     "%s/build/bin/z23-git-hook", row->worktree) >=
                (int)sizeof(submitter) ||
            stat(submitter, &bin_st) != 0 || !S_ISREG(bin_st.st_mode)) {
            (void)snprintf(why, why_cap, "%s",
                           "landing_worktree_hook_binary_missing "
                           "(lint-fast prerequisites should have built it)");
            return false;
        }
        (void)snprintf(bin, sizeof(bin), "%s", submitter);
    }
    if (!dl_wt_hooks_installed_matches(bin, installed)) {
        if (!dl_mkdir_parents(installed) ||
            !dl_materialize_file(bin, installed, &bin_st, NULL)) {
            (void)snprintf(why, why_cap,
                           "landing_worktree_hook_refresh_failed:%.80s",
                           installed);
            return false;
        }
        repaired = true;
    }
    if (!dl_wt_hook_links_ensure(d, why, why_cap, &repaired))
        return false;
    if (repaired) {
        char note[96];
        (void)snprintf(note, sizeof(note),
                       "hooks: refreshed the installed native hooks from "
                       "the rebuilt binary\n");
        dl_log(row, note);
    }
    return true;
#endif
}
#endif

#if !defined(_WIN32)
struct dl_prepare_context {
    const struct dl_dirs *dirs;
    struct dl_row *head;
    const struct dl_row *candidate;
};

static bool dl_prepare_begin(void *context, const char *target)
{
    const struct dl_prepare_context *prepare = context;
    return dl_prepare_progress(prepare->dirs, prepare->head,
                                prepare->candidate, target);
}

static void dl_prepare_log(void *context, const char *text)
{
    const struct dl_prepare_context *prepare = context;
    dl_log(prepare->candidate, text);
}

#ifdef ZCL_TESTING
void zcl_dev_land_prepare_log_for_test(void *path, const char *text)
{
    struct dl_row row = {0};
    (void)snprintf(row.log_path, sizeof(row.log_path), "%s", (const char *)path);
    const struct dl_prepare_context prepare = { .candidate = &row };
    dl_prepare_log((void *)&prepare, text);
}
#endif

#endif

#if defined(ZCL_TESTING)
static _Thread_local unsigned g_dl_deps_calls;
static _Thread_local char g_dl_deps_source[80];
unsigned zcl_dev_land_deps_calls(void);
const char *zcl_dev_land_deps_source(void);
unsigned zcl_dev_land_deps_calls(void) { return g_dl_deps_calls; }
const char *zcl_dev_land_deps_source(void) { return g_dl_deps_source; }
#endif
#if defined(__linux__)
static bool dl_wt_fixture_prepare(const struct dl_dirs *d,
    struct dl_row *head, const struct dl_row *r, char *why, size_t why_cap)
{
    const char *donor = r->worktree[0] && dl_worktree_ok(r->worktree)
        ? r->worktree : NULL;
    struct dl_prepare_context prepare = { d, head, r };
    return zcl_dev_land_fixtures_prepare_observed(d->wt, donor, why, why_cap,
        dl_prepare_log, &prepare, dl_prepare_begin) &&
        dl_wt_hotswap_ensure(d, r, why, why_cap);
}
#endif
bool dl_wt_proof_deps_ensure(const struct dl_dirs *d,
                                    struct dl_row *head,
                                    const struct dl_row *r, bool stubbed,
                                    char *why, size_t why_cap)
{
#if defined(ZCL_TESTING)
    ++g_dl_deps_calls;
    (void)snprintf(g_dl_deps_source, sizeof(g_dl_deps_source), "%s", r->local);
#endif
#if defined(_WIN32)
    (void)d;
    (void)head;
    (void)r;
    (void)stubbed;
    (void)snprintf(why, why_cap, "%s",
                   "STEP_WINDOWS_UNAVAILABLE: POSIX landing dependencies");
    return false;
#else
    if (!stubbed || dl_deps_test_force()) {
        /* The installed native hooks must match the binary the lint pass
         * just rebuilt, or the proof's own generation fails its hook gate
         * on a drift this worktree acquired by aging. First prerequisite,
         * so a hooks miss refuses before any vendor copy runs. */
        if (!dl_wt_hooks_refresh(d, r, why, why_cap))
            return false;
        if (!dl_wt_vendor_ensure(d, r, why, why_cap))
            return false;
#if defined(__linux__)
        if (!dl_wt_fixture_prepare(d, head, r, why, why_cap))
            return false;
#elif !defined(_WIN32)
        /* Production Darwin proofs do not require the Linux-only rollback
         * fixtures. Tests that plant them still force the copy. */
        if (dl_deps_test_force() &&
            !dl_wt_hotswap_ensure(d, r, why, why_cap))
            return false;
#endif
        if (!dl_wt_dependency_links_repair(d, r, stubbed, why, why_cap))
            return false;
    }
    struct dl_prepare_context prepare = { d, head, r };
    if (!stubbed && !zcl_dev_land_proof_tools_prepare_observed(d->wt, why, why_cap, dl_prepare_log, &prepare, dl_prepare_begin))
        return false;
    if (!stubbed && !zcl_dev_land_restart_plan_prepare_observed(d->wt, why, why_cap, dl_prepare_log, &prepare, dl_prepare_begin))
        return false;
    return true;
#endif
}

/* Observe the remote before deciding whether a request landed or needs
 * rebase/proof. An unavailable observation preserves the existing request
 * and proof for retry; it is neither a negative result nor a cached pass. */
static bool dl_fetch_remote_main(const char *wt, char observed_main[80])
{
    char buf[DL_GIT_CAP];
    const char *fetch_args[] = {
        "fetch", "--quiet", "--no-tags", "--refmap=", "origin",
        "+refs/heads/main:refs/remotes/origin/main", NULL
    };
    observed_main[0] = '\0';
    /* Request main explicitly: configured fetch mappings may omit it.
     * Refresh only the local tracking cache even after a remote rewind;
     * publication still requires ancestry against this actual observation.
     * Capture the exact fetched commit before any candidate-object fetch
     * can replace FETCH_HEAD. No cached tracking ref is a fallback. */
    if (dl_git(wt, fetch_args, buf, sizeof(buf), DL_GIT_TIMEOUT_MS) == 0 &&
        dl_rev_parse(wt, "FETCH_HEAD", observed_main) &&
        dl_sha_ok(observed_main))
        return true;
    observed_main[0] = '\0';
    return false;
}

static bool dl_observe_remote_main(const struct dl_dirs *d,
                                   const struct dl_row *row,
                                   char observed_main[80], bool mutated,
                                   struct zcl_command_reply *reply)
{
    if (dl_fetch_remote_main(d->wt, observed_main))
        return true;
    dl_log(row, "remote observation unavailable: cannot fetch and resolve "
                "origin refs/heads/main; retaining request for retry\n");
    (void)json_push_kv_str(&reply->data, "leaf", DL_LEAF);
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_BLOCKED,
                           ZCL_COMMAND_EXIT_BLOCKED,
                           "REMOTE_OBSERVATION_UNAVAILABLE", "observe_remote",
                           true, mutated,
                           "cannot freshly observe origin main; retry this step",
                           "origin refs/heads/main fetch or commit resolution failed");
    (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action),
                   "%s", "z23 dev land step");
    return false;
}

/* A push can succeed before its landed outcome is persisted. Reconcile
 * that row against the freshly observed commit without another proof/push. */
static bool dl_already_landed(const struct dl_dirs *d, struct dl_row *row,
                              const char *observed_main)
{
    char buf[DL_GIT_CAP], commit[80];
    const char *ancestor_args[] = { "--no-replace-objects", "merge-base",
                                    "--is-ancestor", commit, observed_main, NULL };
    if (row->local[0] && dl_sha_ok(row->local)) {
        (void)snprintf(commit, sizeof(commit), "%s", row->local);
    } else if (!dl_rev_parse(d->wt, row->tip, commit)) {
        if (!row->worktree[0] || !dl_worktree_ok(row->worktree))
            return false;
        {
            /* Same "--" before the row-supplied path as dl_rebase(): see
             * that call site's comment. */
            const char *pull_args[] = { "fetch", "--quiet", "--no-tags",
                                        "--", row->worktree, row->tip,
                                        NULL };
            (void)dl_git(d->wt, pull_args, buf, sizeof(buf),
                         DL_GIT_TIMEOUT_MS);
        }
        if (!dl_rev_parse(d->wt, row->tip, commit))
            return false;
    }
    if (dl_git(d->wt, ancestor_args, buf, sizeof(buf), DL_GIT_TIMEOUT_MS) !=
        0)
        return false;
    (void)snprintf(row->local, sizeof(row->local), "%s", commit);
    (void)snprintf(row->pushed, sizeof(row->pushed), "%s", commit);
    (void)snprintf(row->state, sizeof(row->state), "landed");
    row->phase[0] = '\0';
    (void)snprintf(row->detail, sizeof(row->detail), "%s",
                   "already an ancestor of origin/main; recorded as landed "
                   "without re-proving");
    return true;
}

/* A missing observation and a reconciled landing both finish this step.
 * Only a fresh remote that does not contain the candidate permits proof. */
static bool dl_publication_verify(const struct dl_dirs *d,
                                   const struct dl_row *row);
static bool dl_publication_remote_observe(const struct dl_dirs *d,
                                           const struct dl_row *row,
                                           char tip[65], char source[65]);
static bool dl_publication_receipt_seal(struct dl_row *row);
static bool dl_publication_receipt_verify(const struct dl_row *row);

static bool dl_reconcile_signed_landing(const struct dl_dirs *d,
                                        struct dl_row *row,
                                        const char *observed_main,
                                        struct zcl_command_reply *reply)
{
        char output[512];
        const char *ancestor[] = { "--no-replace-objects", "merge-base",
            "--is-ancestor", row->local, observed_main, NULL };
        if (dl_git(d->wt, ancestor, output, sizeof(output),
                   DL_GIT_TIMEOUT_MS) != 0)
            return false;
        if (!dl_publication_verify(d, row)) {
            dl_fail(reply, "PUBLICATION_INTENT_INVALID", "observe_remote",
                    "stored Git landing intent no longer verifies", d->land);
            return true;
        }
        if (!row->remote_signature[0]) {
            if ((!dl_observation_take(d, row, row->remote_tip,
                                      row->remote_source) &&
                 !dl_publication_remote_observe(d, row, row->remote_tip,
                                                 row->remote_source)) ||
                !dl_publication_receipt_seal(row) ||
                !dl_commit_row(d, row, false)) {
                dl_fail(reply, "REMOTE_RECEIPT_UNAVAILABLE", "observe_remote",
                        "independent fetch or signed receipt persistence failed",
                        d->land);
                return true;
            }
        }
        if (!dl_publication_receipt_verify(row)) {
            dl_fail(reply, "REMOTE_RECEIPT_INVALID", "observe_remote",
                    "persisted independent remote receipt is invalid",
                    d->land);
            return true;
        }
        (void)snprintf(row->pushed, sizeof(row->pushed), "%s", row->local);
        (void)snprintf(row->state, sizeof(row->state), "landed");
        row->phase[0] = '\0';
        (void)snprintf(row->detail, sizeof(row->detail), "%s",
                       "independent fetch, source and ancestry receipt verified");
        if (dl_commit_or_report(d, row, true, reply, "landed"))
            dl_step_reply(reply, row, "landed");
        return true;
}

static bool dl_reconcile_landing(const struct dl_dirs *d, struct dl_row *row,
                                  char observed_main[80], bool mutated,
                                  struct zcl_command_reply *reply)
{
    if (!dl_observe_remote_main(d, row, observed_main, mutated, reply))
        return true;
    if (row->publication_signature[0])
        return dl_reconcile_signed_landing(d, row, observed_main, reply);
    const char *allow_unsigned = dl_allow_unsigned();
    if (!(allow_unsigned && strcmp(allow_unsigned, "1") == 0 && dl_stub()))
        return false;
    if (!dl_already_landed(d, row, observed_main))
        return false;
    if (dl_commit_or_report(d, row, true, reply, "landed"))
        dl_step_reply(reply, row, "landed");
    return true;
}

/* Seal the prepared tree and exact proof pair in the row before asking a
 * worker to prove it. A replacement driver can recover the same request
 * after the initiating process dies. */
/* ── LAND-WINDOW: the two-lander proving window ────────────────────────────
 * Before a fresh row is prepared, a foreign host's open window on the base
 * this row would prove on defers the step (STEP_DEFERRED, retryable). A
 * started proof announces this host's window with an estimate measured from
 * the landing worktree's proof attempts; a proof still pending past it is
 * re-announced; every other settled step closes it, LANDED when the row
 * landed and RELEASED otherwise. ZCL_LAND_WINDOW=0 turns all of it off
 * (test builds: off unless ZCL_LAND_WINDOW=1); ZCL_LAND_WINDOW_HOST names
 * this host, else the host name. Mail trouble is logged, never fatal. */

struct dl_window {
    char host[ZCL_LAND_WINDOW_HOST_MAX + 1];
    char sidecar[4096 + 32];
    struct zcl_land_window_self self;
};

static bool dl_window_host(char host[ZCL_LAND_WINDOW_HOST_MAX + 1])
{
    const char *named = getenv("ZCL_LAND_WINDOW_HOST");
    if (named && named[0])
        (void)snprintf(host, ZCL_LAND_WINDOW_HOST_MAX + 1, "%s", named);
    else
        zcl_agents_host_name(host, ZCL_LAND_WINDOW_HOST_MAX + 1);
    return zcl_land_window_host_ok(host);
}

static bool dl_window_on(const struct dl_dirs *d, struct dl_window *w)
{
    const char *on = getenv("ZCL_LAND_WINDOW");
#if defined(ZCL_TESTING)
    if (!on || strcmp(on, "1") != 0)
        return false;
#else
    if (on && strcmp(on, "0") == 0)
        return false;
#endif
    if (!d || !dl_window_host(w->host) ||
        snprintf(w->sidecar, sizeof(w->sidecar), "%s/window.state",
                 d->land) >= (int)sizeof(w->sidecar))
        return false;
    w->self = (struct zcl_land_window_self){ w->sidecar, w->host, DL_LEAF };
    return true;
}

static void dl_window_log(const struct dl_row *row, const char *note)
{
    if (!row || !note || !note[0])
        return;
    dl_log(row, "land window: ");
    dl_log(row, note);
    dl_log(row, "\n");
}

static void dl_step_deferred(struct zcl_command_reply *reply,
                             const struct zcl_land_window_hit *hit)
{
    char evidence[256];
    (void)snprintf(evidence, sizeof(evidence),
                   "host=%s candidate=%s base=%s seconds_left=%lld",
                   hit->host, hit->candidate, hit->base,
                   (long long)hit->seconds_left);
    (void)json_push_kv_str(&reply->data, "leaf", DL_LEAF);
    (void)json_push_kv_str(&reply->data, "window_host", hit->host);
    (void)json_push_kv_str(&reply->data, "window_candidate", hit->candidate);
    (void)json_push_kv_str(&reply->data, "window_base", hit->base);
    (void)json_push_kv_int(&reply->data, "window_seconds_left",
                           hit->seconds_left);
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_BLOCKED,
                           ZCL_COMMAND_EXIT_BLOCKED, "STEP_DEFERRED", "window",
                           true, false,
                           "another host is proving on this base; step again "
                           "after its window closes",
                           evidence);
    (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action),
                   "%s", "z23 dev land step");
}

/* True when the step deferred (reply written). Fail-open: no window, a
 * failed scan, a worktree or fetch problem all proceed to the normal step,
 * which reports its own failures. */
static bool dl_window_defer(const struct dl_dirs *d, const struct dl_row *row,
                            struct zcl_command_reply *reply)
{
    struct dl_window w;
    struct zcl_land_window_hit hit;
    char main_now[80], why[1024] = "", note[160];
    int64_t now = platform_time_wall_unix();
    if (!dl_window_on(d, &w) ||
        !zcl_land_window_foreign(w.host, NULL, now, ZCL_LAND_WINDOW_GRACE_S,
                                 &hit))
        return false;
    if (hit.stale > 0) {
        (void)snprintf(note, sizeof(note),
                       "ignored %lld stale foreign window(s) past "
                       "expected-done + %d min",
                       (long long)hit.stale, ZCL_LAND_WINDOW_GRACE_S / 60);
        dl_window_log(row, note);
    }
    if (!hit.open || !dl_wt_ensure(d, row, why, sizeof(why)) ||
        !dl_fetch_remote_main(d->wt, main_now) ||
        !zcl_land_window_foreign(w.host, main_now, now,
                                 ZCL_LAND_WINDOW_GRACE_S, &hit) ||
        !hit.open)
        return false;
    dl_step_deferred(reply, &hit);
    return true;
}

static void dl_window_begin(const struct dl_dirs *d, const struct dl_row *row)
{
    struct dl_window w;
    struct zcl_land_window_estimate e;
    char note[256];
    if (!dl_window_on(d, &w))
        return;
    zcl_land_window_estimate(d->wt, NULL, &e);
    (void)zcl_land_window_begin(&w.self, row->local, row->base,
                                platform_time_wall_unix(), &e, note,
                                sizeof(note));
    dl_window_log(row, note);
}

static void dl_window_tick(const struct dl_dirs *d, const struct dl_row *row)
{
    struct dl_window w;
    char note[256];
    if (!dl_window_on(d, &w))
        return;
    (void)zcl_land_window_tick(&w.self, d->wt, platform_time_wall_unix(),
                               note, sizeof(note));
    dl_window_log(row, note);
}

/* After a step: keep the window of a proof that is still running, close
 * any other (LANDED for the row that just landed). */
[[maybe_unused]] static void dl_window_settle(const struct dl_dirs *d,
                                              const struct dl_row *row,
                                              const struct zcl_command_reply *reply)
{
    struct dl_window w;
    const char *state;
    char note[256];
    bool proving, landed;
    if (reply->status != ZCL_COMMAND_STATUS_PASSED || !dl_window_on(d, &w))
        return;
    state = json_get_str(json_get(&reply->data, "state"));
    if (!state)
        return;
    proving = row && (strcmp(state, "started") == 0 ||
                      strcmp(state, "proving") == 0);
    landed = row && strcmp(state, "landed") == 0;
    (void)zcl_land_window_close(&w.self, proving ? row->local : NULL,
                                proving ? row->base : NULL,
                                landed ? row->local : NULL, note,
                                sizeof(note));
    dl_window_log(row, note);
}

bool dl_proof_intent_bind(const struct dl_dirs *d, struct dl_row *row)
{
    memset(&row->failed_proof, 0, sizeof(row->failed_proof));
    row->terminal_recorded_at = 0;
    char rev[96];
    char tree[256];
    const char *args[] = { "rev-parse", "--verify", "--quiet", rev, NULL };
    int n;
    if (!dl_sha_ok(row->local) || !dl_sha_ok(row->base))
        return false;
    n = snprintf(rev, sizeof(rev), "%s^{tree}", row->local);
    if (n <= 0 || (size_t)n >= sizeof(rev) ||
        dl_git(d->wt, args, tree, sizeof(tree), DL_GIT_TIMEOUT_MS) != 0)
        return false;
    dl_trim(tree);
    if (!dl_sha_ok(tree))
        return false;
    (void)snprintf(row->tree, sizeof(row->tree), "%s", tree);
    dl_publication_clear(row);
    n = snprintf(row->proof_intent, sizeof(row->proof_intent), "%s@%s",
                 row->local, row->base);
    return n > 0 && (size_t)n < sizeof(row->proof_intent);
}

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
/* The settled failure's evidence digest, read through the same status
 * reader the verdict came from. Empty when the record carries none. */
static bool dl_failed_status_read(const char *wt, const char *local, const char *base,
                                  struct zcl_dev_proof_status *status)
{
    const char *stub = dl_stub();
#if defined(ZCL_DEV_BUILD)
    if (stub && strcmp(stub, "status") != 0) return false;
#else
    if (!stub || strcmp(stub, "status") != 0) return false;
#endif
    return zcl_dev_proof_status_read(wt, local, base, status) &&
           status->state == ZCL_DEV_PROOF_STATE_FAILED;
}

static void dl_proof_evidence_read(const char *wt, const char *local,
                                   const char *base, char *out, size_t cap,
                                   struct zcl_dev_proof_failure_identity *identity)
{
    out[0] = '\0';
    memset(identity, 0, sizeof(*identity));
    struct zcl_dev_proof_status status = {0};
    if (dl_failed_status_read(wt, local, base, &status)) {
        (void)snprintf(out, cap, "%s", status.evidence);
        *identity = status.failure_identity;
    }
}

#if !defined(_WIN32)
static const char *dl_frame_text(const char *line, bool *prefixed, unsigned long *number)
{
    static const char prefix[] = "  first| L";
    if (strncmp(line, prefix, sizeof(prefix) - 1) != 0) {
        *prefixed = false;
        return line;
    }
    const char *p = line + sizeof(prefix) - 1;
    if (!isdigit((unsigned char)*p)) return NULL;
    char *end;
    errno = 0;
    unsigned long value = strtoul(p, &end, 10);
    if (errno || end[0] != ':' || end[1] != ' ') return NULL;
    *prefixed = true;
    *number = value;
    return end + 2;
}

static bool dl_frame_c1(const char *line, size_t i, size_t n)
{
    return (unsigned char)line[i] == 0xc2 && i + 1 < n &&
           (unsigned char)line[i + 1] >= 0x80 && (unsigned char)line[i + 1] <= 0x9f;
}

static bool dl_frame_safe_append(char *out, size_t cap, size_t *used, const char *line)
{
    size_t n = strlen(line);
    if (!zutf8_validate_n(line, n)) return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)line[i];
        bool c1 = dl_frame_c1(line, i, n);
        if ((c < 0x20 && c != '\n' && c != '\t') || c == 0x7f || c1) {
            unsigned char next = c1 ? (unsigned char)line[++i] : 0;
            int wrote = c1 ? snprintf(out + *used, cap - *used, "\\x%02X\\x%02X", c, next)
                           : snprintf(out + *used, cap - *used, "\\x%02X", c);
            if (wrote < 0 || (size_t)wrote >= cap - *used) return false;
            *used += (size_t)wrote;
        } else {
            if (*used + 1 >= cap) return false;
            out[(*used)++] = (char)c;
        }
    }
    return true;
}

static int dl_frame_open(const struct zcl_dev_proof_failure_identity *identity,
                         const char *local, const char *base, const char *step)
{
    int fd = open(identity->canonical_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    const char *parts[] = {".cache", "zcl-dev-proof", "attempts", identity->attempt, "logs"};
    for (size_t i = 0; fd >= 0 && i < sizeof(parts) / sizeof(parts[0]); i++) {
        int next = openat(fd, parts[i], O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        close(fd);
        fd = next;
    }
    if (fd < 0) return -1;
    char name[160];
    int n = snprintf(name, sizeof(name), "%s-%s.%s.log", local, base, step);
    int logfd = n > 0 && (size_t)n < sizeof(name)
                    ? openat(fd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK) : -1;
    if (logfd < 0 && errno == ENOENT)
        { n = snprintf(name, sizeof(name), "%s.log", step);
          if (n > 0 && (size_t)n < sizeof(name))
              logfd = openat(fd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK); }
    close(fd);
    return logfd;
}

struct dl_frame_scan {
    char frame[65537];
    size_t used, frame_used, raw_used;
    unsigned count;
    bool inside, overflow, prefixed;
    unsigned long previous;
};

static void dl_frame_begin(struct dl_frame_scan *s, const char *text,
                           bool prefixed, unsigned long number)
{
    if (!s->inside && strncmp(text, "--- evidence ", 13) == 0) {
        s->inside = true; s->overflow = false; s->frame_used = 0; s->raw_used = 0;
        s->prefixed = prefixed; s->previous = number;
    } else if (s->inside && (prefixed != s->prefixed ||
               (prefixed && (s->previous == ULONG_MAX || number != s->previous + 1)))) {
        s->overflow = true;
    }
}

static void dl_frame_scan_line(struct dl_frame_scan *s, const char *line,
                               char *out, size_t cap)
{
    bool prefixed = false;
    unsigned long number = 0;
    const char *text = dl_frame_text(line, &prefixed, &number);
    if (!text) { if (s->inside) s->overflow = true; return; }
    dl_frame_begin(s, text, prefixed, number);
    if (!s->inside) return;
    if (prefixed) s->previous = number;
    size_t len = strlen(text);
    s->raw_used += len;
    if (!len || text[len - 1] != '\n' || s->raw_used > 16384) s->overflow = true;
    if (!s->overflow && !dl_frame_safe_append(s->frame, sizeof(s->frame), &s->frame_used, text))
        s->overflow = true;
    if (strncmp(text, "--- end evidence ---", 20) != 0) return;
    if (!s->overflow && s->used + s->frame_used < cap) {
        memcpy(out + s->used, s->frame, s->frame_used);
        s->used += s->frame_used; out[s->used] = '\0'; s->count++;
    }
    s->inside = false;
}

static void dl_frame_scan_file(FILE *f, char *out, size_t cap)
{
    char line[16385];
    struct dl_frame_scan scan = {0};
    while (scan.count < 4 && fgets(line, sizeof(line), f))
        dl_frame_scan_line(&scan, line, out, cap);
}
#endif

/* The retained log is an observation associated with the validated failure
 * attempt; its bytes are not covered by the failure-record binding. */
static void dl_retained_frames(const char *wt, const char *local, const char *base,
                               const struct zcl_dev_proof_failure_identity *identity,
                               char *out, size_t cap)
{
    out[0] = '\0';
#if !defined(_WIN32)
    if (!identity->valid) return;
    int logfd = dl_frame_open(identity, local, base, "test");
    if (logfd < 0) return;
    struct stat before, after;
    if (fstat(logfd, &before) != 0 || !S_ISREG(before.st_mode) ||
        before.st_size < 0 || before.st_size > 32 * 1024 * 1024) {
        close(logfd);
        return;
    }
    FILE *f = fdopen(logfd, "r");
    if (!f) { close(logfd); return; }
    dl_frame_scan_file(f, out, cap);
    bool stable = fstat(fileno(f), &after) == 0 && dl_same_file_snapshot(&before, &after);
    fclose(f);
    struct zcl_dev_proof_status now = {0};
    if (!stable || !zcl_dev_proof_status_read(wt, local, base, &now) ||
        !now.failure_identity.valid ||
        strcmp(identity->attempt, now.failure_identity.attempt) ||
        strcmp(identity->archive_sha3, now.failure_identity.archive_sha3)) out[0] = '\0';
#else
    (void)wt; (void)local; (void)base; (void)identity; (void)cap;
#endif
}

/* Like retained test frames, this is an observation from the exact bound
 * attempt, not an attestation of the mutable log bytes. */
static void dl_retained_lint(const char *wt, const char *local, const char *base,
                             const struct zcl_dev_proof_failure_identity *identity,
                             char *out, size_t cap)
{
    out[0] = '\0';
#if !defined(_WIN32)
    if (!identity->valid) return;
    int fd = dl_frame_open(identity, local, base, "lint");
    if (fd < 0) { (void)snprintf(out, cap, "lint log unavailable"); return; }
    struct stat before, after;
    if (fstat(fd, &before) != 0 || !S_ISREG(before.st_mode) ||
        before.st_size < 0 || before.st_size > 32 * 1024 * 1024) {
        close(fd); (void)snprintf(out, cap, "lint log unavailable or exceeds 32 MiB"); return;
    }
    FILE *f = fdopen(fd, "r");
    if (!f) { close(fd); return; }
    if (!dl_lint_body(f, out, cap))
        dl_lint_fallback(f, out, cap);
    bool stable = fstat(fileno(f), &after) == 0 && dl_same_file_snapshot(&before, &after);
    fclose(f);
    struct zcl_dev_proof_status now = {0};
    if (!stable || !zcl_dev_proof_status_read(wt, local, base, &now) ||
        !now.failure_identity.valid || strcmp(identity->attempt, now.failure_identity.attempt) ||
        strcmp(identity->archive_sha3, now.failure_identity.archive_sha3)) out[0] = '\0';
#else
    (void)wt; (void)local; (void)base; (void)identity; (void)cap;
#endif
}

/* The failing step's own log, repo-relative, when the digest's `logs:` line
 * names the attempt directory and the log exists there. A proof dimension
 * logs as `<local>-<base>.<step>.log`, any other step as `<step>.log`. The
 * land outcome used to say only "FAIL check-x"; the diagnosis lives here. */
static bool dl_evidence_log_pointer(const struct dl_dirs *d,
                                    const struct dl_row *row,
                                    const char *evidence, char *out,
                                    size_t cap)
{
    const char *line = strncmp(evidence, "logs: ", 6) == 0
                           ? evidence : strstr(evidence, "\nlogs: ");
    char dir[512], rel[1024], abs_path[PATH_MAX + 1100];
    if (!line || !row->dimension[0])
        return false;
    line += line == evidence ? 6 : 7;
    size_t n = strcspn(line, "\n");
    if (n == 0 || n >= sizeof(dir))
        return false;
    (void)snprintf(dir, sizeof(dir), "%.*s", (int)n, line);
    for (int form = 0; form < 2; form++) {
        if (form == 0)
            (void)snprintf(rel, sizeof(rel), "%s/%.64s-%.64s.%s.log", dir,
                           row->local, row->base, row->dimension);
        else
            (void)snprintf(rel, sizeof(rel), "%s/%s.log", dir,
                           row->dimension);
        (void)snprintf(abs_path, sizeof(abs_path), "%s/%s", d->wt, rel);
        if (access(abs_path, R_OK) == 0)
            return snprintf(out, cap, "%s", rel) < (int)cap;
    }
    return false;
}

static void dl_lint_proof_detail(const struct dl_dirs *d, const struct dl_row *row,
                                 const struct zcl_dev_proof_failure_identity *identity,
                                 char first[256])
{
    if (strcmp(row->dimension, "lint") != 0) return;
    char lint[250] = "";
    dl_retained_lint(d->wt, row->local, row->base, identity, lint, sizeof(lint));
    if (strncmp(lint, "lint log unavailable", 20) == 0) {
        char original[160] = "";
        size_t used = 0;
        bool complete = dl_lint_append_body(original, sizeof(original), &used, first);
        (void)snprintf(first, 256, "%s%s; %.60s", original,
                       complete ? "" : " [detail truncated]", lint);
    } else if (lint[0]) (void)snprintf(first, 256, "lint %s", lint);
}


/* Name what failed on the settled row. The digest's first line leads the
 * detail with the settled token kept after it, its first word becomes the
 * dimension, and the whole digest is written beside the attempt's land log
 * (land-N-aK.evidence) so it outlives the proof's attempt directory. The
 * failure was already classified on the bare token; nothing here feeds
 * back into a retry or a verdict. */
static void dl_failed_proof_evidence(const struct dl_dirs *d,
                                     struct dl_row *row, const char *token)
{
    char evidence[1280], first[256], path[sizeof(row->log_path) + 16];
    struct zcl_dev_proof_failure_identity identity;
    dl_proof_evidence_read(d->wt, row->local, row->base, evidence,
                           sizeof(evidence), &identity);
    if (!evidence[0]) return;
    size_t n = strcspn(evidence, "\n");
    char line[1280];
    (void)snprintf(line, sizeof(line), "%.*s", (int)n, evidence);
    dl_sanitize_copy(line, first, sizeof(first));
    size_t word = strcspn(first, " :");
    if (word > 0 && word < sizeof(row->dimension))
        (void)snprintf(row->dimension, sizeof(row->dimension), "%.*s",
                       (int)word, first);
    dl_lint_proof_detail(d, row, &identity, first);
    size_t tlen = strlen(token) < 96 ? strlen(token) : 96;
    char where[1100] = "";
    char logrel[1024];
    if (dl_evidence_log_pointer(d, row, evidence, logrel, sizeof(logrel)))
        (void)snprintf(where, sizeof(where), "; log: %s", logrel);
    size_t room = sizeof(row->detail) - tlen - 4 - strlen(where);
    if (room > sizeof(row->detail)) room = 0;
    size_t cut = strlen(first) < room ? strlen(first) : room;
    while (cut > 0 && ((unsigned char)first[cut] & 0xC0) == 0x80) cut--;
    (void)snprintf(row->detail, sizeof(row->detail), "%.*s [%.*s]%s",
                   (int)cut, first, (int)tlen, token, where);
    dl_log(row, "proof evidence:\n");
    dl_log(row, evidence);
    dl_log(row, "\n");
    char frames[262145] = {0};
    if (strcmp(row->dimension, "test") == 0)
        dl_retained_frames(d->wt, row->local, row->base, &identity,
                           frames, sizeof(frames));
    if (frames[0]) {
        dl_log(row, "retained attempt log observation (unbound log bytes):\n");
        dl_log(row, frames);
    }
    size_t len = strlen(row->log_path);
    if (len < 4 || strcmp(row->log_path + len - 4, ".log") != 0) return;
    (void)snprintf(path, sizeof(path), "%.*s.evidence", (int)(len - 4),
                   row->log_path);
    (void)remove(path);
    (void)dl_append_text(path, token);
    (void)dl_append_text(path, "\n");
    (void)dl_append_text(path, evidence);
    (void)dl_append_text(path, "\n");
    if (frames[0]) {
        (void)dl_append_text(path, "retained attempt log observation (unbound log bytes):\n");
        (void)dl_append_text(path, frames);
    }
}

/* A later attempt for the same pair can replace the status after capture. */
static bool dl_train_failure_matches(const struct dl_row *row,
                                     const struct zcl_dev_proof_failure_identity *id)
{
    return dl_failure_shape(row) &&
           !strcmp(row->failed_proof.root, id->canonical_root) &&
           !strcmp(row->failed_proof.attempt, id->attempt) &&
           !strcmp(row->failed_proof.request, id->request_sha3) &&
           !strcmp(row->failed_proof.archive, id->archive_sha3);
}
#endif

/* Preserve the exact settled pair before train fallback clears its identity.
 * Diagnostics are best effort and never participate in the verdict. */
size_t dl_train_failure_evidence(const struct dl_dirs *d, const struct dl_row *row,
                                 const char *detail, char groups[][128])
{
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
    struct zcl_dev_proof_status status = {0};
    if (dl_failed_status_read(d->wt, row->local, row->base, &status) &&
        status.failure_identity.valid && status.evidence[0]) {
        char label[384];
        (void)snprintf(label, sizeof(label),
                       "train proof evidence local=%s base=%s attempt=%s:\n",
                       row->local, row->base, status.failure_identity.attempt);
        dl_log(row, label);
        dl_log(row, status.evidence);
        dl_log(row, "\n");
        /* The status reader separates the exit token from its digest. Only
         * substitute a complete bound digest for that exact bare token. */
        if (detail && !strcmp(detail, "child_proof_failed_exit_1") &&
            !strcmp(status.detail, detail) && !strncmp(status.evidence, "test ", 5) &&
            strlen(status.evidence) < sizeof(status.evidence) - 1 &&
            dl_train_failure_matches(row, &status.failure_identity))
            detail = status.evidence;
    }
#else
    (void)d;
    (void)row;
#endif
    return groups ? dl_group_parse(detail, groups, DL_GROUP_MAX) : 0;
}

static bool dl_preparation_observation_failure(const struct dl_dirs *d, struct dl_row *row,
                                               struct zcl_command_reply *reply)
{
    bool cancelled = !strcmp(row->dimension, "preparation_cancelled");
    if (!cancelled && strcmp(row->dimension, "preparation_observation")) return false;
    dl_fail(reply, cancelled ? "PREPARATION_CANCELLED" : "QUEUE_READ_FAILED", "prebuild", row->detail, d->land);
    return true;
}

static void dl_start_proof(const struct dl_dirs *d, struct dl_row *row,
                           struct zcl_command_reply *reply, size_t members)
{
    memset(&row->failed_proof, 0, sizeof(row->failed_proof));
    row->terminal_recorded_at = 0;
    char detail[512];
    enum dl_proof p;
    (void)snprintf(row->phase, sizeof(row->phase), "prove");
    if (!members && !dl_proof_intent_bind(d, row)) {
        if (dl_preparation_observation_failure(d, row, reply)) return;
        if (strcmp(row->dimension, "preparation_persist") == 0) {
            dl_fail(reply, "QUEUE_WRITE_FAILED", "prebuild", row->detail, d->land);
            return;
        }
        (void)snprintf(row->state, sizeof(row->state), "failed");
        (void)snprintf(row->dimension, sizeof(row->dimension),
                       "proof_intent");
        (void)snprintf(row->detail, sizeof(row->detail), "%s",
                       "cannot bind the prepared tree to the exact proof pair");
        if (dl_commit_or_report(d, row, true, reply, "failed"))
            dl_step_reply(reply, row, "failed");
        return;
    }
    row->train_width = (long long)members + 1;
    if (!dl_commit_row(d, row, false)) {
        dl_fail(reply, "QUEUE_WRITE_FAILED", "proof_intent",
                "cannot persist the prepared tree and proof pair", d->land);
        return;
    }
    p = dl_proof_request(d->wt, row->local, row->base, detail,
                         sizeof(detail), row);
    (void)snprintf(row->detail, sizeof(row->detail), "%s", detail);
    dl_log(row, detail);
    dl_log(row, "\n");
    if (p == DL_PROOF_UNAVAILABLE || p == DL_PROOF_FAILED) {
        if (members && dl_train_fallback(d, row, detail, reply, p == DL_PROOF_FAILED))
            return;
        (void)snprintf(row->state, sizeof(row->state), "failed");
        (void)snprintf(row->dimension, sizeof(row->dimension), "proof");
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
        if (p == DL_PROOF_FAILED)
            dl_failed_proof_evidence(d, row, detail);
#endif
        if (dl_commit_or_report(d, row, true, reply, "failed"))
            dl_step_reply(reply, row, "failed");
        return;
    }
    if (dl_commit_or_report(d, row, false, reply, "started")) {
        dl_step_reply(reply, row, "started");
        if (members)
            (void)json_push_kv_int(&reply->data, "train_members",
                                   (long long)members);
        dl_window_begin(d, row);
    }
}

/* Requeue a seal tool failure as host-load, bounded by DL_ATTEMPT_MAX. */
static bool dl_step_start_seal_retry(const struct dl_dirs *d,
                                     struct dl_row *row, const char *why,
                                     struct zcl_command_reply *reply)
{
    if (!strstr(why, "core seal tool failed") ||
        row->attempt >= DL_ATTEMPT_MAX)
        return false;
    dl_retry(row, "host_load", false);
    dl_log(row, why);
    dl_log(row, "\n");
    (void)snprintf(row->phase, sizeof(row->phase), "rebase");
    (void)snprintf(row->state, sizeof(row->state), "queued");
    (void)snprintf(row->detail, sizeof(row->detail), "%s", why);
    if (dl_commit_or_report(d, row, false, reply, "rebased"))
        dl_step_reply(reply, row, "rebased");
    return true;
}

static bool dl_step_start_lint_stopped(const struct dl_dirs *d,
                                       struct dl_row *row,
                                       struct zcl_command_reply *reply)
{
    /* The lint pass is what the proof would discover last and cheapest to
     * discover first. The proof stub skips it: a test of this queue is not
     * a test of the lint suite. */
    bool run_lint = !dl_stub();
#if defined(ZCL_TESTING)
    if (g_dl_lint_test_helper) run_lint = true;
#endif
    if (run_lint && dl_lint_candidate(d, row, row) != 0) {
        if (dl_preparation_observation_failure(d, row, reply)) return true;
        if (strcmp(row->dimension, "preparation_persist") == 0) {
            dl_fail(reply, "QUEUE_WRITE_FAILED", "prebuild", row->detail, d->land);
            return true;
        }
        bool retry = strcmp(row->dimension, "host_load") == 0 &&
                     row->attempt < DL_ATTEMPT_MAX;
        if (retry) {
            dl_retry(row, "host_load", false);
            (void)snprintf(row->phase, sizeof(row->phase), "rebase");
            (void)snprintf(row->state, sizeof(row->state), "queued");
            if (dl_commit_or_report(d, row, false, reply, "rebased"))
                dl_step_reply(reply, row, "rebased");
            return true;
        }
        (void)snprintf(row->state, sizeof(row->state), "failed");
        if (dl_commit_or_report(d, row, true, reply, "failed"))
            dl_step_reply(reply, row, "failed");
        return true;
    }
    return false;
}

#if defined(ZCL_TESTING) && !defined(_WIN32)
bool zcl_dev_land_prepare_lint_for_test(const struct dl_dirs *d,
    struct dl_row *row, struct zcl_command_reply *reply)
{
    return dl_step_start_lint_stopped(d, row, reply);
}
#endif

static bool dl_step_start_deps_failed(const struct dl_dirs *d,
                                      struct dl_row *row,
                                      struct zcl_command_reply *reply,
                                      char *why, size_t why_cap)
{
    /* The exact proof's own private generation only ever COPIES its
     * dependencies out of this worktree, and reads the proof plan
     * straight from it; it never builds any of them. The stub skips the
     * make-based proof plan for the same reason it skips lint: it
     * replaces the proof, not the worktree the proof would have used. */
    if (!dl_wt_proof_deps_ensure(d, row, row, dl_stub() != NULL, why, why_cap)) {
        if (strcmp(row->dimension, "preparation_persist") == 0) {
            dl_fail(reply, "QUEUE_WRITE_FAILED", "prebuild", row->detail, d->land);
            return true;
        }
        (void)snprintf(row->state, sizeof(row->state), "failed");
        (void)snprintf(row->dimension, sizeof(row->dimension),
                       "worktree_deps");
        (void)snprintf(row->detail, sizeof(row->detail), "%s", why);
        dl_log(row, why);
        dl_log(row, "\n");
        if (dl_commit_or_report(d, row, true, reply, "failed"))
            dl_step_reply(reply, row, "failed");
        return true;
    }
    return false;
}

static void dl_step_prepare_candidate(const struct dl_dirs *d, struct dl_row *row,
                                      struct zcl_command_reply *reply)
{
    char why[1024], tickets[512];
    (void)snprintf(row->phase, sizeof(row->phase), "prebuild");
    size_t members = 0;
    int train = dl_train_prepare_first(d, row, &members);
    if (train < 0) {
        if (!strcmp(row->dimension, "host_load")) {
            bool retry = row->attempt < DL_ATTEMPT_MAX;
            if (retry) {
                dl_retry(row, "host_load", false);
                (void)snprintf(row->phase, sizeof(row->phase), "rebase");
            }
            (void)snprintf(row->state, sizeof(row->state), "%s", retry ? "queued" : "failed");
            if (dl_commit_or_report(d, row, !retry, reply, retry ? "rebased" : "failed"))
                dl_step_reply(reply, row, retry ? "rebased" : "failed");
            return;
        }
        if (!dl_preparation_observation_failure(d, row, reply))
            dl_fail(reply, "PREPARATION_FAILED", "prebuild", row->detail, d->land);
        return;
    }
    if (!train) {
#if defined(ZCL_TESTING)
        ++g_dl_solo_preparations;
#endif
        if (dl_step_start_lint_stopped(d, row, reply)) return;
    }
    if (dl_tickets_admit(row, row->base, tickets, sizeof(tickets)))
        dl_log(row, tickets);
    (void)snprintf(row->phase, sizeof(row->phase), "prebuild");
    if (!train && dl_step_start_deps_failed(d, row, reply, why, sizeof(why))) return;
    dl_start_proof(d, row, reply, members);
}

static bool dl_publication_proof_digest(const struct dl_dirs *d,
                                        const struct dl_row *row, char digest[65]);

static void dl_step_start(const struct dl_dirs *d, struct dl_row *row,
                          struct zcl_command_reply *reply,
                          char observed_main[80])
{
    char why[1024];
    int rebased;

    (void)snprintf(row->state, sizeof(row->state), "inflight");
    (void)snprintf(row->phase, sizeof(row->phase), "rebase");
    row->started = (long long)platform_time_wall_unix();
    dl_life_start(row);
    dl_log_path(d, row);
    if (!dl_commit_row(d, row, false)) {
        dl_fail(reply, "QUEUE_WRITE_FAILED", "start",
                "cannot mark the request in flight", d->land);
        return;
    }
    why[0] = '\0';
    if (!dl_wt_ensure(d, row, why, sizeof(why))) {
        (void)snprintf(row->state, sizeof(row->state), "failed");
        (void)snprintf(row->dimension, sizeof(row->dimension), "worktree");
        (void)snprintf(row->detail, sizeof(row->detail), "%s", why);
        dl_log(row, why);
        dl_log(row, "\n");
        if (dl_commit_or_report(d, row, true, reply, "failed"))
            dl_step_reply(reply, row, "failed");
        return;
    }
    if (dl_reconcile_landing(d, row, observed_main, true, reply))
        return;
    if (dlhg_reuse(d, row, observed_main, dl_publication_proof_digest)) {
        dl_start_proof(d, row, reply, 0);
        return;
    }
    rebased = dl_train_rebase(d, row, observed_main, why, sizeof(why));
    if (rebased == 0) {
        (void)snprintf(row->state, sizeof(row->state), "conflict");
        (void)snprintf(row->dimension, sizeof(row->dimension), "rebase");
        (void)snprintf(row->detail, sizeof(row->detail), "%s", why);
        dl_log(row, "rebase conflict: ");
        dl_log(row, why);
        dl_log(row, "\n");
        if (dl_commit_or_report(d, row, true, reply, "conflict"))
            dl_step_reply(reply, row, "conflict");
        return;
    }
    if (rebased < 0 && dl_step_start_seal_retry(d, row, why, reply))
        return;
    if (rebased < 0) {
        (void)snprintf(row->state, sizeof(row->state), "failed");
        (void)snprintf(row->dimension, sizeof(row->dimension), "rebase");
        (void)snprintf(row->detail, sizeof(row->detail), "%s", why);
        dl_log(row, why);
        dl_log(row, "\n");
        if (dl_commit_or_report(d, row, true, reply, "failed"))
            dl_step_reply(reply, row, "failed");
        return;
    }
    dl_step_prepare_candidate(d, row, reply);
}

static void dl_prepare(const struct dl_dirs *d, struct dl_row *row,
                         struct zcl_command_reply *reply, char observed_main[80])
{
    int64_t started = platform_time_monotonic_us();
    if (dl_window_defer(d, row, reply))
        return;
    dl_step_start(d, row, reply, observed_main);
    dl_beat(row, "prepare", started);
}

/* The lease adds an expected-old-value comparison; it never grants history
 * replacement. Verify the exact proven pair's fast-forward ancestry first. */
/* Publication diagnostics are evidence, never acceptance authority. Binary
 * merged capture preserves exit/EOF/overflow separately; protocol Git reads
 * continue through dl_git's stdout-only seam. An incomplete diagnostic leaves
 * the durable pending checkpoint armed and forbids another unrecorded send. */
static bool dl_push_diagnostic(const struct dl_dirs *d, const struct dl_row *row,
                               const struct zcl_spawn_binary_observation *o,
                               char *output)
{
#if defined(_WIN32)
    (void)d; (void)row; (void)o; (void)output;
    return false; /* Native landing mutations require POSIX private-file semantics. */
#else
    char path[4096 + 96];
    if (snprintf(path, sizeof(path), "%s/push-%lld-a%lld.diagnostic",
                 d->logs, row->seq, row->attempt) >= (int)sizeof(path))
        return false;
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                   0600);
    if (fd < 0) return false;
    FILE *f = fdopen(fd, "wb");
    if (!f) { (void)close(fd); return false; }
    for (size_t i = 0; i < o->output_len; ++i) {
        unsigned char byte = (unsigned char)output[i];
        if (byte != '\n' && byte != '\t' && (byte < 32 || byte > 126))
            output[i] = '?';
    }
    bool ok = fprintf(f,
        "publication diagnostic v1\nseq=%lld attempt=%lld target=%s\n"
        "base=%s head=%s\nargv=git -C <owned-worktree> push "
        "--force-with-lease=refs/heads/main:%s origin %s:refs/heads/main\n"
        "exit_observed=%d exit_code=%d timed_out=%d eof=%d overflow=%d bytes=%zu\n",
        row->seq, row->attempt, row->publication_target, row->base, row->local,
        row->base, row->local, o->exit_observed, o->exit_code, o->timed_out,
        o->eof, o->overflow, o->output_len) > 0 &&
        fwrite(output, 1, o->output_len, f) == o->output_len &&
        fputs("\nEND publication diagnostic\n", f) >= 0 &&
        dl_queue_file_flush(f);
    if (fclose(f) != 0) ok = false;
    return ok && dl_queue_parent_flush(d->logs);
#endif
}

static bool dl_publication_target(const struct dl_dirs *d, char out[65]);

static bool dl_push_receiver_bound(const struct dl_dirs *d, const struct dl_row *row)
{
    char target[65];
    return !row->publication_signature[0] ||
        (dl_publication_target(d, target) && strcmp(target, row->publication_target) == 0);
}

static bool dl_push_proven_pair(const struct dl_dirs *d,
                                const struct dl_row *row,
                                char *out, size_t out_cap, bool *recorded)
{
    *recorded = false;
    if (row->publication_hold) {
        (void)snprintf(out, out_cap, "%s", "publication refused: candidate publication hold");
        return false;
    }
    const char *ancestry[] = { "--no-replace-objects", "merge-base",
        "--is-ancestor", row->base, row->local, NULL };
    int rc = dl_git(d->wt, ancestry, out, out_cap, DL_GIT_TIMEOUT_MS);
    if (rc != 0) {
        if (rc == 1 || !out[0])
            (void)snprintf(out, out_cap, "%s", rc == 1
                ? "publication refused: proven base is not an ancestor of candidate"
                : "publication refused: cannot establish proven-pair ancestry");
        return false;
    }
    char lease[128], refspec[128];
    int n = snprintf(lease, sizeof(lease), "--force-with-lease=refs/heads/main:%s",
                     row->base);
    int m = snprintf(refspec, sizeof(refspec), "%s:refs/heads/main", row->local);
    if (n <= 0 || (size_t)n >= sizeof(lease) ||
        m <= 0 || (size_t)m >= sizeof(refspec)) {
        (void)snprintf(out, out_cap, "%s",
            "publication refused: exact ref arguments exceed bounded capacity");
        return false;
    }
    /* Re-read the complete expanded receiver set immediately before dispatch,
     * after checkpoint/barrier work; a changed receiver never gets a send. */
    if (!dl_push_receiver_bound(d, row)) {
        (void)snprintf(out, out_cap, "%s", "publication refused: signed receiver changed before dispatch");
        return false;
    }
    const char *push[] = { "git", "-C", d->wt, "push", lease, "origin",
                           refspec, NULL };
    struct zcl_spawn_binary_observation observation = {0};
    int64_t started = platform_time_monotonic_us();
    (void)zcl_spawn_capture_binary_merged(push, out, out_cap - 1,
                                         DL_GIT_TIMEOUT_MS, &observation);
    dl_beat(row, "push", started);
    out[observation.output_len] = '\0';
    *recorded = dl_push_diagnostic(d, row, &observation, out);
    return observation.exit_observed && observation.exit_code == 0 &&
           !observation.timed_out;
}

/* Git landing has its own local publication intent. It binds the existing
 * exact proof and configured origin, not a Commons package publication. */
#if !defined(_WIN32) || defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
static bool dl_publication_file_sha256(const char *path, uint64_t max_bytes,
                                        char out[65])
{
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot before, after;
    struct sha256_ctx hash;
    uint8_t bytes[65536], digest[32];
    uint64_t offset = 0;
    bool ok;
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open(&file, path))
        return false;
    ok = platform_positioned_file_snapshot(&file, &before) &&
         before.size > 0 && before.size <= max_bytes;
    sha256_init(&hash);
    while (ok && offset < before.size) {
        size_t want = before.size - offset > sizeof(bytes) ? sizeof(bytes) :
                      (size_t)(before.size - offset);
        int64_t got = platform_positioned_file_read(&file, bytes, want, offset);
        if (got <= 0) { ok = false; break; }
        sha256_write(&hash, bytes, (size_t)got);
        offset += (uint64_t)got;
    }
    ok = ok && platform_positioned_file_snapshot(&file, &after) &&
         platform_positioned_file_snapshot_equal(&before, &after);
    platform_positioned_file_close(&file);
    if (!ok) return false;
    sha256_finalize(&hash, digest);
    zcl_hex_encode(digest, sizeof(digest), out);
    return true;
}
#endif

static bool dl_single_url_line(char *out, size_t length)
{
    if (!length || memchr(out, '\0', length)) return false;
    /* Remove one protocol terminator only. A second empty URL is still a
     * second receiver entry and must not disappear through whitespace trim. */
    if (out[length - 1] == '\n') --length;
    out[length] = '\0';
    return length > 0 && !memchr(out, '\n', length) && !memchr(out, '\r', length);
}

static bool dl_single_origin_url(const char *wt, bool push, char *out, size_t cap)
{
    const char *fetch[] = { "git", "-C", wt, "remote", "get-url", "--all", "origin", NULL };
    const char *send[] = { "git", "-C", wt, "remote", "get-url", "--all", "--push", "origin", NULL };
    struct zcl_spawn_binary_observation o = {0};
    if (cap < 2) return false;
    (void)zcl_spawn_capture_binary(push ? send : fetch, out, cap - 1,
                                   DL_GIT_TIMEOUT_MS, &o);
    return o.exit_observed && o.exit_code == 0 && !o.overflow && o.eof && !o.timed_out &&
        dl_single_url_line(out, o.output_len);
}

static bool dl_origin_config_rows(const char *bytes, size_t length)
{
    unsigned fetch = 0, push = 0;
    size_t at = 0;
    while (at < length) {
        const char *end = memchr(bytes + at, '\0', length - at);
        if (!end) return false;
        size_t row = (size_t)(end - (bytes + at));
        const char *value = memchr(bytes + at, '\n', row);
        if (!value || value + 1 == end) return false;
        size_t key = (size_t)(value - (bytes + at));
        if (key == 17 && memcmp(bytes + at, "remote.origin.url", key) == 0)
            ++fetch;
        else if (key == 21 && memcmp(bytes + at, "remote.origin.pushurl", key) == 0)
            ++push;
        else return false;
        for (++value; value < end; ++value)
            if ((unsigned char)*value < 32 || (unsigned char)*value == 127) return false;
        if (fetch > 1 || push > 1) return false;
        at += row + 1;
    }
    return fetch == 1;
}

#if defined(ZCL_TESTING)
bool zcl_native_dev_land_test_origin_config(const char *bytes, size_t length)
{
    return bytes && dl_origin_config_rows(bytes, length);
}
#endif

static bool dl_origin_configured(const char *wt)
{
    char raw[8448];
    const char *args[] = {"git", "-C", wt, "config", "--null", "--get-regexp",
        "^remote\\.origin\\.(url|pushurl)$", NULL};
    struct zcl_spawn_binary_observation o = {0};
    struct zcl_result captured = zcl_spawn_capture_binary(args, raw, sizeof(raw),
                                                         DL_GIT_TIMEOUT_MS, &o);
    return captured.ok && o.exit_observed && o.exit_code == 0 && !o.overflow && o.eof &&
        !o.timed_out && dl_origin_config_rows(raw, o.output_len);
}

static bool dl_publication_target(const struct dl_dirs *d, char out[65])
{
    char fetch[4096], push[4096];
    static const char domain[] = "zcl.dev_land.git_target.v1\nrefs/heads/main\n";
    struct sha256_ctx hash;
    uint8_t digest[32];
    if (!dl_origin_configured(d->wt) ||
        !dl_single_origin_url(d->wt, false, fetch, sizeof(fetch)) ||
        !dl_single_origin_url(d->wt, true, push, sizeof(push)))
        return false;
    if (!fetch[0] || strcmp(fetch, push) != 0 ||
        strchr(fetch, '\n') || strchr(fetch, '\r'))
        return false;
    sha256_init(&hash);
    sha256_write(&hash, (const uint8_t *)domain, sizeof(domain) - 1);
    sha256_write(&hash, (const uint8_t *)fetch, strlen(fetch));
    sha256_finalize(&hash, digest);
    zcl_hex_encode(digest, sizeof(digest), out);
    return true;
}

#if !defined(_WIN32) || defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
static bool dl_publication_bundle_path(const struct dl_dirs *d,
                                        const struct dl_row *row,
                                        char *out, size_t cap)
{
    int n = snprintf(out, cap, "%s/publication.%lld.%.40s.bundle",
                     d->land, row->seq, row->local);
    return dl_sha_ok(row->local) && n > 0 && (size_t)n < cap;
}
#endif

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
static bool dl_publication_tree_check(const struct dl_dirs *d,
                                       const struct dl_row *row)
{
    char rev[96], observed[128], pair[176];
    if (snprintf(rev, sizeof(rev), "%s^{tree}", row->local) >=
            (int)sizeof(rev) ||
        snprintf(pair, sizeof(pair), "%s@%s", row->local, row->base) >=
            (int)sizeof(pair) || strcmp(pair, row->proof_intent) != 0)
        return false;
    const char *args[] = { "rev-parse", "--verify", "--quiet", rev, NULL };
    if (dl_git(d->wt, args, observed, sizeof(observed), DL_GIT_TIMEOUT_MS) != 0)
        return false;
    dl_trim(observed);
    return strcmp(observed, row->tree) == 0;
}
#endif

static bool dl_publication_message(const struct dl_row *row,
                                    char *out, size_t cap)
{
    static const char domain[] = "zcl.dev_land.publication_intent.v1";
    int n;
    if (!row || !dl_hex_ok(row->publication_target, 64) ||
        !dl_hex_ok(row->publication_proof, 64) ||
        !dl_hex_ok(row->publication_bundle, 64) ||
        !dl_sha_ok(row->base) || !dl_sha_ok(row->local) ||
        !dl_sha_ok(row->tree) || !row->proof_intent[0])
        return false;
    n = snprintf(out, cap,
        "%s\noperator\nrefs/heads/main\n%lld\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n",
        domain, row->seq, row->publication_target, row->base, row->local,
        row->tree, row->publication_proof, row->publication_bundle,
        row->proof_intent);
    return n > 0 && (size_t)n < cap;
}

static bool dl_publication_signature_verify(const struct dl_row *row)
{
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
    char message[1024];
    uint8_t signer[32], signature[64];
    const char *why = NULL;
    return dl_publication_shape_ok(row) && row->publication_signature[0] &&
        dl_publication_message(row, message, sizeof(message)) &&
        zcl_hex_decode_lower(row->publication_signer, signer, sizeof(signer)) &&
        zcl_hex_decode_lower(row->publication_signature, signature, sizeof(signature)) &&
        zcl_dev_proof_signer_verify((const uint8_t *)message, strlen(message),
                                    signer, signature, &why);
#else
    (void)row;
    return false;
#endif
}

static bool dl_publication_verify(const struct dl_dirs *d,
                                   const struct dl_row *row)
{
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
    char target[65], bundle_path[4096 + 128], bundle[65], proof[65];
    if (!dl_publication_signature_verify(row) ||
        !dl_publication_tree_check(d, row) ||
        !dl_publication_target(d, target) ||
        strcmp(target, row->publication_target) != 0 ||
        !dl_publication_bundle_path(d, row, bundle_path,
                                    sizeof(bundle_path)) ||
        !dl_publication_file_sha256(bundle_path, 512u * 1024u * 1024u,
                                    bundle) ||
        strcmp(bundle, row->publication_bundle) != 0 ||
        !dl_publication_proof_digest(d, row, proof) ||
        strcmp(proof, row->publication_proof) != 0)
        return false;
    return true;
#else
    (void)d; (void)row;
    return false;
#endif
}

static bool dl_publication_bundle_make(const struct dl_dirs *d,
                                        const struct dl_row *row,
                                        char digest[65])
{
#if defined(_WIN32)
    (void)d; (void)row; (void)digest;
    return false;
#else
    char path[4096 + 128], tmp[4096 + 160], excluded[80];
    char head[128], output[2048];
    int fd;
    if (!dl_publication_bundle_path(d, row, path, sizeof(path)) ||
        snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid()) >=
            (int)sizeof(tmp) ||
        snprintf(excluded, sizeof(excluded), "^%s", row->base) >=
            (int)sizeof(excluded))
        return false;
    const char *head_args[] = { "rev-parse", "HEAD", NULL };
    if (dl_git(d->wt, head_args, head, sizeof(head), DL_GIT_TIMEOUT_MS) != 0)
        return false;
    dl_trim(head);
    if (strcmp(head, row->local) != 0)
        return false;
    const char *create[] = { "bundle", "create", tmp, "HEAD", excluded, NULL };
    const char *verify[] = { "bundle", "verify", tmp, NULL };
    bool ok = dl_git(d->wt, create, output, sizeof(output), DL_GIT_TIMEOUT_MS) == 0 &&
              dl_git(d->wt, verify, output, sizeof(output), DL_GIT_TIMEOUT_MS) == 0;
    if (ok) {
        fd = open(tmp, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        ok = fd >= 0 && fsync(fd) == 0;
        if (fd >= 0) (void)close(fd);
    }
    if (ok)
        ok = rename(tmp, path) == 0 && dl_queue_parent_flush(d->land);
    if (!ok) {
        (void)unlink(tmp);
        return false;
    }
    return dl_publication_file_sha256(path, 512u * 1024u * 1024u, digest);
#endif
}

static bool dl_publication_proof_digest(const struct dl_dirs *d,
                                         const struct dl_row *row,
                                         char digest[65])
{
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
#if defined(ZCL_TESTING)
    if (dl_stub() && strcmp(dl_stub(), "pass") == 0) {
        struct sha256_ctx hash;
        uint8_t bytes[32];
        static const char domain[] = "zcl.dev_land.test_proof_stub.v1";
        sha256_init(&hash);
        sha256_write(&hash, (const uint8_t *)domain, sizeof(domain) - 1);
        sha256_write(&hash, (const uint8_t *)row->proof_intent,
                     strlen(row->proof_intent));
        sha256_finalize(&hash, bytes);
        zcl_hex_encode(bytes, sizeof(bytes), digest);
        return true;
    }
#endif
    struct zcl_dev_proof_status status = {0};
    return !dl_stub() &&
        zcl_dev_proof_status_read(d->wt, row->local, row->base, &status) &&
        status.state == ZCL_DEV_PROOF_STATE_PASSED &&
        dl_publication_file_sha256(status.receipt_path, 1024u * 1024u,
                                   digest);
#else
    (void)d; (void)row; (void)digest;
    return false;
#endif
}

static bool dl_publication_sign(struct dl_row *row)
{
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
    char message[1024];
    uint8_t signer[32], signature[64];
    const char *why = NULL;
    if (!dl_publication_message(row, message, sizeof(message)) ||
        !zcl_dev_proof_signer_sign((const uint8_t *)message, strlen(message),
                                   signer, signature, &why))
        return false;
    zcl_hex_encode(signer, sizeof(signer), row->publication_signer);
    zcl_hex_encode(signature, sizeof(signature), row->publication_signature);
    return true;
#else
    (void)row;
    return false;
#endif
}

#if !defined(_WIN32)
/* Fetch into a new object store: neither the lander's tracking ref nor its
 * local object database is evidence that the remote contains these bytes. */
[[maybe_unused]] static bool dl_observer_receiver_same(const char *scratch, const char *locator)
{
    char effective[4096], output[2048];
    const char *add[] = { "remote", "add", "origin", locator, NULL };
    if (dl_git(scratch, add, output, sizeof(output), DL_GIT_TIMEOUT_MS) != 0)
        return false;
    return dl_single_origin_url(scratch, false, effective, sizeof(effective)) &&
        strcmp(effective, locator) == 0;
}
#endif

static bool dl_publication_remote_observe(const struct dl_dirs *d,
                                           const struct dl_row *row,
                                           char tip[65], char source[65])
{
#if defined(_WIN32)
    (void)d; (void)row; (void)tip; (void)source;
    return false;
#else
    char scratch[4096 + 96], locator[4096], output[2048];
    char target[65];
    bool ok = false;
    int64_t started = platform_time_monotonic_us();
    tip[0] = '\0';
    source[0] = '\0';
    if (!dl_publication_target(d, target) ||
        strcmp(target, row->publication_target) != 0 ||
        snprintf(scratch, sizeof(scratch), "%s/observe.%lld.XXXXXX",
                 d->land, row->seq) >= (int)sizeof(scratch) ||
        !mkdtemp(scratch))
        return false;
    const char *init[] = { "init", "--bare", "--quiet", NULL };
    if (!dl_single_origin_url(d->wt, false, locator, sizeof(locator)))
        goto done;
    if (locator[0] == '-')
        goto done;
    if (dl_git(scratch, init, output, sizeof(output), DL_GIT_TIMEOUT_MS) != 0 ||
        !dl_observer_receiver_same(scratch, locator))
        goto done;
    ok = dl_observation_fetch_check(scratch, locator, row, tip, source);
done:
    if (!zcl_tree_remove(scratch).ok) ok = false;
    dl_beat(row, "fresh_observation", started);
    if (!ok) { tip[0] = '\0'; source[0] = '\0'; }
    if (ok) dl_observation_remember(row, tip, source);
    return ok;
#endif
}

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
static bool dl_publication_receipt_message(const struct dl_row *row,
                                             char *out, size_t cap)
{
    int n;
    if (!dl_publication_shape_ok(row) ||
        !row->publication_signature[0] ||
        !dl_sha_ok(row->remote_tip) || !dl_sha_ok(row->remote_source))
        return false;
    n = snprintf(out, cap,
        "zcl.dev_land.remote_receipt.v1\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n",
        row->publication_target, row->publication_signature,
        row->base, row->local, row->tree, row->remote_tip,
        row->remote_source);
    return n > 0 && (size_t)n < cap;
}
#endif

static bool dl_publication_receipt_seal(struct dl_row *row)
{
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
    char message[1024];
    uint8_t signer[32], signature[64];
    const char *why = NULL;
    if (!dl_publication_receipt_message(row, message, sizeof(message)) ||
        !zcl_dev_proof_signer_sign((const uint8_t *)message, strlen(message),
                                   signer, signature, &why))
        return false;
    zcl_hex_encode(signer, sizeof(signer), row->remote_signer);
    zcl_hex_encode(signature, sizeof(signature), row->remote_signature);
    return true;
#else
    (void)row;
    return false;
#endif
}

static bool dl_publication_receipt_verify(const struct dl_row *row)
{
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
    char message[1024];
    uint8_t signer[32], signature[64];
    const char *why = NULL;
    return dl_remote_receipt_shape_ok(row) &&
        row->remote_signature[0] &&
        dl_publication_receipt_message(row, message, sizeof(message)) &&
        zcl_hex_decode_lower(row->remote_signer, signer, sizeof(signer)) &&
        zcl_hex_decode_lower(row->remote_signature, signature,
                             sizeof(signature)) &&
        zcl_dev_proof_signer_verify((const uint8_t *)message, strlen(message),
                                    signer, signature, &why);
#else
    (void)row;
    return false;
#endif
}

static bool dl_chain_pair_bound(const struct dl_row *r)
{
    char intent[176];
    (void)snprintf(intent, sizeof(intent), "%s@%s", r->local, r->base);
    return dl_hex_ok(r->local, 40) && dl_hex_ok(r->base, 40) &&
        dl_hex_ok(r->tree, 40) && strcmp(intent, r->proof_intent) == 0;
}

static bool dl_chain_git(const struct dl_dirs *d, const char *const *args,
    char *out, size_t cap, int64_t deadline)
{
    int64_t left = deadline - platform_time_monotonic_ms();
    return left > 0 && dl_git(d->wt, args, out, cap,
        left > INT_MAX ? INT_MAX : (int)left) == 0;
}
enum dl_chain_relation {
    DL_CHAIN_CURRENT, DL_CHAIN_PENDING, DL_CHAIN_DIVERGED,
    DL_CHAIN_UNKNOWN, DL_CHAIN_INVALID
};

static bool dl_chain_identity_equal(const struct dl_row *r, const struct dl_row *p)
{
    return r->predecessor_seq == p->seq &&
        strcmp(r->predecessor_local, p->local) == 0 &&
        strcmp(r->predecessor_base, p->base) == 0 &&
        strcmp(r->predecessor_tree, p->tree) == 0 &&
        strcmp(r->predecessor_intent, p->proof_intent) == 0;
}

/* Revalidate queue admission against immutable Git objects, never cache labels. */
static bool dl_chain_prepared(const struct dl_dirs *d, const struct dl_row *p, int64_t deadline)
{
    char signature[64] = {0}, tree[80];
    const char *sig[] = { "--no-replace-objects", "log", "-1", "--format=%G?", p->local, NULL };
    const char *object[] = { "--no-replace-objects", "show", "-s", "--format=%T", p->local, NULL };
    const char *ancestry[] = { "--no-replace-objects", "merge-base", "--is-ancestor", p->base, p->local, NULL };
    if (!dl_chain_pair_bound(p) || p->fence_peer)
        return false;
    return dl_chain_git(d, sig, signature, sizeof(signature), deadline) && signature[0] == 'G' &&
        dl_chain_git(d, object, tree, sizeof(tree), deadline) &&
        (dl_trim(tree), strcmp(tree, p->tree) == 0) &&
        dl_chain_git(d, ancestry, tree, sizeof(tree), deadline);
}

/* Read the existing terminal authority by sequence; duplicate or malformed
 * observations refuse. No state=landed shortcut can replace the signed receipt. */
struct dl_chain_outcome_scan {
    long long seq;
    struct dl_row *out;
    bool *present;
};

static bool dl_collect_chain_outcome(const struct dl_row *row, void *context)
{
    struct dl_chain_outcome_scan *scan = context;
    if (row->seq != scan->seq) return true;
    if (*scan->present) return false;
    *scan->present = true;
    *scan->out = *row;
    return true;
}

/* Read every terminal observation; duplicate matches and malformed history
 * refuse even after the requested row was found. */
static bool dl_chain_outcome(const struct dl_dirs *d, long long seq,
    struct dl_row *out, bool *present)
{
    char path[4192];
    *present = false;
    if (snprintf(path, sizeof(path), "%s/outcomes.jsonl", d->land) >=
        (int)sizeof(path)) return false;
    struct dl_chain_outcome_scan scan = {seq, out, present};
    return dl_history_read(path, dl_collect_chain_outcome, &scan, NULL, 0);
}

static bool dl_chain_find(const struct dl_row *rows, size_t count, long long seq, const struct dl_row **found)
{
    *found = NULL;
    for (size_t i = 0; i < count; ++i) {
        if (rows[i].seq != seq) continue;
        if (*found) return false;
        *found = &rows[i];
    }
    return true;
}

static bool dl_chain_predecessor(const struct dl_dirs *d, const struct dl_row *r,
    const struct dl_row *rows, size_t nrows, struct dl_row *out, int64_t deadline)
{
    const struct dl_row *p = NULL;
    struct dl_row terminal;
    bool present = false;
    if (!dl_chain_shape_ok(r) || !dl_chain_pair_bound(r) || strcmp(r->base, r->predecessor_local) != 0) return false;
    if (!dl_chain_find(rows, nrows, r->predecessor_seq, &p)) return false;
    if (!dl_chain_outcome(d, r->predecessor_seq, &terminal, &present)) return false;
    if (present) {
        if (p && !dl_chain_identity_equal(r, p)) return false;
        p = &terminal;
    }
    if (!p || !dl_chain_identity_equal(r, p) || !dl_chain_prepared(d, p, deadline)) return false;
    *out = *p;
    return strcmp(p->state, "inflight") == 0 || strcmp(p->state, "queued") == 0 ||
        (strcmp(p->state, "landed") == 0 && dl_publication_receipt_verify(p));
}

/* Consume a fresh observation supplied by the caller. Equality is checked only
 * AFTER every pinned dependency qualifies. Exact anchors wait, ancestry does not.
 * B1 has no submit producer or scheduler integration: B2 enables those together. */
[[maybe_unused]] static enum dl_chain_relation dl_chain_relation(const struct dl_dirs *d,
    const struct dl_row *r, const struct dl_row *rows, size_t nrows,
    const char *main, long long *waiting_seq, char *why, size_t why_len)
{
    bool pending = false;
    *waiting_seq = 0;
    if (why_len) why[0] = '\0';
    if (!dl_sha_ok(main)) return DL_CHAIN_UNKNOWN;
    int64_t deadline = platform_time_monotonic_ms() + 5000;
    struct dl_row dependency = *r;
    for (size_t hop = 0; dependency.predecessor_seq; ++hop) {
        struct dl_row predecessor;
        if (hop >= 65536 || !dl_chain_predecessor(d, &dependency, rows, nrows, &predecessor, deadline)) {
            (void)snprintf(why, why_len, "chain_dependency_invalid_seq_%lld", dependency.predecessor_seq);
            fprintf(stderr, "[dev.land] %s\n", why);
            *waiting_seq = 0; return DL_CHAIN_INVALID;
        }
        if (strcmp(predecessor.state, "landed") != 0 && strcmp(main, predecessor.base) == 0) {
            pending = true; *waiting_seq = predecessor.seq;
        }
        if (strcmp(predecessor.state, "landed") == 0) break;
        dependency = predecessor;
    }
    if (strcmp(main, r->base) == 0) { *waiting_seq = 0; return DL_CHAIN_CURRENT; }
    return pending ? DL_CHAIN_PENDING : DL_CHAIN_DIVERGED;
}

#if defined(ZCL_TESTING)
int zcl_native_dev_land_test_chain_relation(const char *line,
    const char *const *lines, size_t count, const char *main, long long *waiting)
{
    struct dl_dirs d;
    struct dl_row row;
    char why[128];
    if (!dl_parse_row(line, &row) || count > 65536 || !dl_dirs_make(&d)) return DL_CHAIN_INVALID;
    struct dl_row *rows = zcl_calloc(count ? count : 1, sizeof(*rows), "dev.land.chain.fixture");
    if (!rows) return DL_CHAIN_INVALID;
    for (size_t i = 0; i < count; ++i) {
        if (!dl_parse_row(lines[i], &rows[i])) { free(rows); return DL_CHAIN_INVALID; }
    }
    (void)snprintf(d.wt, sizeof(d.wt), "%s", count ? rows[0].worktree : row.worktree);
    enum dl_chain_relation relation = dl_chain_relation(&d, &row, rows, count, main, waiting, why, sizeof(why));
    free(rows); return relation;
}
#endif

static bool dl_resume_phase_ready(const char *phase)
{
    return strcmp(phase, "prove") == 0 || strcmp(phase, "push") == 0;
}

/* A changed base invalidates only this exact proof pair. Keep the submitted
 * time and queue position through bounded retries, then yield to other queued
 * work. The old pair stays in the attempt log and proof store, never as
 * authority for the successor. */
static void dl_step_successor(const struct dl_dirs *d, struct dl_row *row,
                              const char *observed_main,
                              struct zcl_command_reply *reply)
{
    char prior[256], stale[176];
    long long head = row->seq;
    /* A superseded train pair can never publish: release its members once
     * the head's successor is durable. Only a formed train has members to
     * release (a plain row reads nothing here). They are released unmarked
     * (solo=false) on purpose, unlike a red train: the pair went stale
     * because main moved, which says nothing about the composition. The
     * re-forming that allows is bounded: this head leaves the fresh pool
     * for good (attempt > 1 here, or a requeued successor with a
     * predecessor), so each release costs a later train one head. */
    (void)snprintf(stale, sizeof(stale), "%s",
                   dl_train_formed(row) ? row->proof_intent : "");
    (void)snprintf(prior, sizeof(prior),
                   "superseded proof local=%.64s base=%.64s tree=%.64s\n",
                   row->local, row->base, row->tree);
    dl_log(row, prior);
    if (row->publication_signature[0]) {
        char signed_prior[512];
        (void)snprintf(signed_prior, sizeof(signed_prior),
            "stale signed intent target=%.64s proof=%.64s bundle=%.64s "
            "signer=%.64s signature=%.128s\n",
            row->publication_target, row->publication_proof,
            row->publication_bundle, row->publication_signer,
            row->publication_signature);
        dl_log(row, signed_prior);
    }
    dl_life_finish(row, "base_moved");
    row->attempt++;
    if (row->publication_signature[0] || row->attempt > DL_ATTEMPT_MAX) {
        long long predecessor = row->seq;
        (void)snprintf(row->detail, sizeof(row->detail),
                       "main moved to %.12s; successor of seq=%lld",
                       observed_main, predecessor);
        if (dl_requeue_successor(d, row, &predecessor)) {
            dl_step_reply(reply, row, "queued");
            (void)json_push_kv_int(&reply->data, "predecessor_seq",
                                   predecessor);
            dl_train_unbind(d, stale, head, false);
        } else {
            dl_step_reply(reply, row, "rebased");
            (void)json_push_kv_str(&reply->data, "persist", "failed");
        }
        return;
    }
    dl_life_next(row);
    (void)snprintf(row->state, sizeof(row->state), "queued");
    (void)snprintf(row->phase, sizeof(row->phase), "rebase");
    row->dimension[0] = '\0';
    row->producer_recovered = 0;
    row->phase_mail = 0;
    row->proof_intent[0] = '\0';
    dl_publication_clear(row);
    (void)snprintf(row->detail, sizeof(row->detail),
                   "origin/main moved to %.64s; successor queued",
                   observed_main);
    dl_log(row, row->detail);
    dl_log(row, "\n");
    if (!dl_commit_or_report(d, row, false, reply, "rebased"))
        return;
    dl_step_reply(reply, row, "rebased");
    dl_train_unbind(d, stale, head, false);
}

static void dl_push_intent_blocked(const struct dl_row *row, bool required,
                                   struct zcl_command_reply *reply);

/* Signed intent gates every production push; only the isolated test
 * fixture may publish unsigned. A refusal names its exact row and pair plus
 * the one command that clears it (dl_push_intent_blocked, near attach),
 * because a driver that cannot tell which row to attach otherwise loops on
 * `attach --seq=` with nothing to target. */
static bool dl_push_intent_ready(const struct dl_dirs *d,
                                 const struct dl_row *row,
                                 struct zcl_command_reply *reply)
{
    const char *allow_unsigned = dl_allow_unsigned();
    bool fixture_unsigned = allow_unsigned && strcmp(allow_unsigned, "1") == 0 &&
                            dl_stub() != NULL;
    if (!fixture_unsigned && !row->publication_signature[0]) {
        dl_push_intent_blocked(row, true, reply);
        return false;
    }
    if (row->publication_signature[0] && !dl_publication_verify(d, row)) {
        dl_push_intent_blocked(row, false, reply);
        return false;
    }
    return true;
}

/* A durable push checkpoint says dispatch MAY have happened. If its reply was
 * lost and an independent fetch does not yet contain the head, the receiver
 * cannot distinguish a rejected mutation from an unsettled one. Keep the
 * exact intent; this step dispatches nothing further. */
static void dl_push_outcome_unknown(const struct dl_dirs *d,
                                    struct dl_row *row,
                                    const char *observed_main,
                                    struct zcl_command_reply *reply)
{
    static const char detail[] =
        "signed push outcome unknown; await independent remote receipt";
    if (strcmp(row->detail, detail) != 0) {
        (void)snprintf(row->detail, sizeof(row->detail), "%s", detail);
        if (!dl_commit_row(d, row, false)) {
            dl_fail(reply, "PUSH_OUTCOME_PERSIST_FAILED", "observe_remote",
                    "cannot retain the unresolved signed push checkpoint", d->land);
            return;
        }
    }
    (void)json_push_kv_str(&reply->data, "leaf", DL_LEAF);
    (void)json_push_kv_str(&reply->data, "expected_base", row->base);
    (void)json_push_kv_str(&reply->data, "head_commit", row->local);
    (void)json_push_kv_str(&reply->data, "publication_target",
                           row->publication_target);
    (void)json_push_kv_str(&reply->data, "observed_remote_tip",
                           observed_main ? observed_main : "");
    (void)json_push_kv_str(&reply->data, "dispatch_state", "unknown");
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_BLOCKED,
                           ZCL_COMMAND_EXIT_BLOCKED,
                           "PUSH_OUTCOME_UNKNOWN", "observe_remote",
                           true, false,
                           "signed push outcome is unresolved; observe the exact remote before a successor",
                           observed_main ? observed_main : "remote observation unavailable");
    (void)snprintf(reply->error.next_action,
                   sizeof(reply->error.next_action), "%s",
                   "z23 dev land step");
}

/* dl_push_proven_pair is a compare-and-swap of refs/heads/main from base to
 * local. Once an independent fetch shows main at another commit that
 * provably does not contain local, that dispatch can never apply: its
 * outcome is settled as refused. Anything short of that proof (same base,
 * missing objects, git failure) leaves the outcome unknown. */
static bool dl_push_settled_refused(const struct dl_dirs *d,
                                    const struct dl_row *row,
                                    const char *observed_main)
{
    char out[512];
    const char *ancestor[] = { "--no-replace-objects", "merge-base",
        "--is-ancestor", row->local, observed_main, NULL };
    if (!observed_main || !dl_sha_ok(observed_main) ||
        !dl_sha_ok(row->base) || !dl_sha_ok(row->local) ||
        strcmp(observed_main, row->base) == 0 ||
        strcmp(observed_main, row->local) == 0)
        return false;
    return dl_git(d->wt, ancestor, out, sizeof(out), DL_GIT_TIMEOUT_MS) == 1;
}

static void dl_push_refused_log(const struct dl_row *row, const char *next,
                                const char *observed_main)
{
    char line[512];
    (void)snprintf(line, sizeof(line),
                   "signed push refused: main moved to %.64s without head; %s "
                   "seq=%lld base=%.64s local=%.64s "
                   "observed_main=%.64s\n",
                   observed_main, next, row->seq, row->base, row->local,
                   observed_main);
    dl_log(row, line);
}

/* Bounded substring search; the text need not be NUL-terminated. */
static const char *dl_has(const char *text, size_t len, const char *needle)
{
    size_t n = strlen(needle);
    for (size_t i = 0; n <= len && i <= len - n; i++)
        if (memcmp(text + i, needle, n) == 0) return text + i;
    return NULL;
}

/* Skip the status marker; returns the text after it, or NULL when the line
 * is neither accepted form. *lease is true for `! [rejected]`. */
static const char *dl_push_status_marker(const char *p, const char *end,
                                         bool *lease)
{
    static const char remote_rej[] = "! [remote rejected]";
    static const char lease_rej[] = "! [rejected]";
    while (p < end && *p == ' ') p++;
    *lease = false;
    if ((size_t)(end - p) > sizeof(remote_rej) - 1 &&
        memcmp(p, remote_rej, sizeof(remote_rej) - 1) == 0)
        p += sizeof(remote_rej) - 1;
    else if ((size_t)(end - p) > sizeof(lease_rej) - 1 &&
             memcmp(p, lease_rej, sizeof(lease_rej) - 1) == 0) {
        p += sizeof(lease_rej) - 1;
        *lease = true;
    } else {
        return NULL;
    }
    while (p < end && *p == ' ') p++;
    return p;
}

/* After the marker: `<local> -> main (<reason>)`, exact commit and ref. */
static bool dl_push_status_pair(const char *p, const char *end,
                                const char *local, bool lease)
{
    size_t ll = strlen(local);
    if ((size_t)(end - p) < ll + 4 || memcmp(p, local, ll) != 0 ||
        memcmp(p + ll, " -> ", 4) != 0)
        return false;
    p += ll + 4;
    if ((size_t)(end - p) >= 16 && memcmp(p, "refs/heads/main ", 16) == 0) p += 16;
    else if ((size_t)(end - p) >= 5 && memcmp(p, "main ", 5) == 0) p += 5;
    else return false;
    if (p >= end || *p != '(' || end[-1] != ')')
        return false;
    if (!lease)
        return end - p > 2;
    return dl_has(p, (size_t)(end - p), "non-fast-forward") != NULL ||
           dl_has(p, (size_t)(end - p), "stale info") != NULL;
}

/* Does one diagnostic status line decline exactly this ref update? Accepted
 * forms only: `! [remote rejected] <local> -> main (<reason>)` and
 * `! [rejected] <local> -> main (non-fast-forward | stale info)`. */
static bool dl_push_status_declines(const char *line, size_t len,
                                    const char *local)
{
    bool lease;
    const char *end = line + len;
    const char *p = dl_push_status_marker(line, end, &lease);
    return p && dl_push_status_pair(p, end, local, lease);
}

/* git exited nonzero, did not time out, and the capture did not overflow:
 * the header line of the diagnostic. Returns the text after that line. */
static const char *dl_push_diagnostic_body(const char *text)
{
    static const char key[] = "exit_observed=1 exit_code=";
    const char *hdr = strstr(text, key);
    if (!hdr) return NULL;
    char *after = NULL;
    long code = strtol(hdr + sizeof(key) - 1, &after, 10);
    const char *nl = strchr(after, '\n');
    if (code == 0 || !nl ||
        !dl_has(after, (size_t)(nl - after), " timed_out=0 ") ||
        !dl_has(after, (size_t)(nl - after), " overflow=0 "))
        return NULL;
    return nl + 1;
}

/* The status line, trimmed of leading spaces and of any URL, as evidence. */
static void dl_push_reason_copy(const char *line, size_t len, char *reason,
                                size_t cap)
{
    const char *url = dl_has(line, len, "://");
    size_t keep = url ? (size_t)(url - line) : len;
    while (keep > 0 && *line == 32) { line++; keep--; }
    (void)snprintf(reason, cap, "%.*s", (int)keep, line);
}

/* Parse the persisted publication diagnostic of this row's attempt. True
 * only when git itself exited nonzero (no timeout, no overflow) and printed
 * a status line declining exactly this ref update; `reason` carries that
 * line with any URL cut off, `private_email` marks a GH007 refusal. A
 * missing or partial file, a timeout, a dropped connection or a status line
 * for anything else proves nothing and stays unknown. */
static bool dl_push_declined_read(const struct dl_dirs *d,
                                  const struct dl_row *row,
                                  char *reason, size_t reason_cap,
                                  bool *private_email)
{
    char path[4096 + 96], text[16384];
    *private_email = false;
    if (reason_cap) reason[0] = '\0';
    if (snprintf(path, sizeof(path), "%s/push-%lld-a%lld.diagnostic",
                 d->logs, row->seq, row->attempt) >= (int)sizeof(path))
        return false;
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    size_t n = fread(text, 1, sizeof(text) - 1, f);
    (void)fclose(f);
    text[n] = '\0';
    const char *body = dl_push_diagnostic_body(text);
    const char *trailer = body ? strstr(body, "\nEND publication diagnostic\n") : NULL;
    if (!trailer) return false;
    bool declined = false;
    for (const char *line = body; line < trailer;) {
        const char *eol = memchr(line, '\n', (size_t)(trailer - line));
        size_t len = eol ? (size_t)(eol - line) : (size_t)(trailer - line);
        if (dl_has(line, len, "GH007") || dl_has(line, len, "email privacy"))
            *private_email = true;
        if (!declined && dl_push_status_declines(line, len, row->local)) {
            declined = true;
            dl_push_reason_copy(line, len, reason, reason_cap);
        }
        line += len + (eol ? 1 : 0);
    }
    return declined;
}

/* The server declined this exact update (see dl_push_declined_read) AND an
 * independent fetch shows main still at the row's base without the head, so
 * the compare-and-swap can never apply as sent: a settled refusal. */
static bool dl_push_declined_proof(const struct dl_dirs *d,
                                   const struct dl_row *row,
                                   const char *observed_main,
                                   char *reason, size_t reason_cap,
                                   bool *private_email)
{
    if (!observed_main || !dl_sha_ok(observed_main) || !dl_sha_ok(row->base) ||
        !dl_sha_ok(row->local) || strcmp(observed_main, row->base) != 0 ||
        strcmp(row->local, row->base) == 0)
        return false;
    return dl_push_declined_read(d, row, reason, reason_cap, private_email);
}

/* Settle a declined push: the row fails with a typed code and the author's
 * next action, the queue moves on, and the drive reports row_failed. */
static bool dl_push_declined_settle(const struct dl_dirs *d, struct dl_row *row,
                                    const char *observed_main,
                                    struct zcl_command_reply *reply)
{
    char reason[256];
    bool priv = false;
    if (!dl_push_declined_proof(d, row, observed_main, reason, sizeof(reason),
                                &priv))
        return false;
    const char *code = priv ? "PUSH_DECLINED_PRIVATE_EMAIL"
                            : "PUSH_DECLINED_BY_REMOTE";
    const char *next = priv
        ? "re-author the commits with the noreply identity (git config "
          "user.email), then submit again"
        : "read the remote reason, correct the candidate, then submit again";
    char line[640];
    (void)snprintf(line, sizeof(line),
                   "signed push declined by the remote: %s seq=%lld base=%.64s "
                   "local=%.64s\n", code, row->seq, row->base, row->local);
    dl_log(row, line);
    (void)snprintf(row->state, sizeof(row->state), "failed");
    (void)snprintf(row->dimension, sizeof(row->dimension), "push");
    (void)snprintf(row->detail, sizeof(row->detail), "%s: %s; %s", code,
                   reason, next);
    row->push_diagnostic_pending = false;
    if (dl_commit_or_report(d, row, true, reply, "failed")) {
        /* Before dl_step_reply: its default failed action must not hide
         * this refusal's own next command. */
        (void)json_push_kv_str(&reply->data, "code", code);
        (void)json_push_kv_str(&reply->data, "next_action", next);
        dl_step_reply(reply, row, "failed");
    }
    return true;
}

/* May a later step send the same signed compare-and-swap again? Only when a
 * fresh independent observation shows main still at the signed base: the
 * head is absent, so the earlier dispatch did not apply, and the push is
 * `--force-with-lease=main:<base> <local>:main`, so sending it again can
 * reach no state the first dispatch could not — it lands this exact signed
 * pair or is refused. Each send consumes one of the row's attempts, so a
 * remote that keeps refusing stops being asked after DL_ATTEMPT_MAX and the
 * row reads as an unresolved checkpoint, exactly as a single lost dispatch
 * did before. Without this a dispatch lost on a quiet main waited for a
 * remote change that nothing was going to make, holding the single-flight
 * queue behind it (observed: nine hours, 2026-10-01). */
static bool dl_push_redispatch_allowed(const struct dl_row *row,
                                       const char *observed_main)
{
    return row->publication_signature[0] && observed_main &&
           !row->push_diagnostic_pending &&
           dl_sha_ok(observed_main) && dl_sha_ok(row->base) &&
           strcmp(observed_main, row->base) == 0 &&
           row->attempt < DL_ATTEMPT_MAX;
}

/* A signed push checkpoint settles as refused (successor, which clears the
 * publication so the new pair needs a new signature) once main has moved
 * without the head. On an unmoved main it stays unknown for this step; see
 * dl_push_redispatch_allowed() for what the next step may do. */
static void dl_push_checkpoint_settle(const struct dl_dirs *d,
                                      struct dl_row *row,
                                      const char *observed_main,
                                      struct zcl_command_reply *reply)
{
    if (dl_push_declined_settle(d, row, observed_main, reply))
        return;
    if (!dl_push_settled_refused(d, row, observed_main)) {
        dl_push_outcome_unknown(d, row, observed_main, reply);
        return;
    }
    dl_push_refused_log(row, "successor", observed_main);
    dl_step_successor(d, row, observed_main, reply);
}

/* Cancel may drop a push checkpoint only once it is settled as refused.
 * Observe outside the queue lock; the caller re-reads the row under the
 * lock and requires the identical signed pair. */
static bool dl_cancel_push_settled(const struct dl_dirs *d, const char *qpath,
                                   long long seq, struct dl_row *settled)
{
    struct dl_row *rows = NULL;
    size_t nrows = 0;
    bool found = false;
    char observed[80];
    int lock = dl_rows_lock(d->land);
    if (lock < 0)
        return false;
    if (dl_load_rows(qpath, &rows, &nrows, NULL, 0)) {
        for (size_t i = 0; i < nrows && !found; i++) {
            if (rows[i].seq == seq && strcmp(rows[i].phase, "push") == 0) {
                *settled = rows[i];
                found = true;
            }
        }
    }
    free(rows);
    dl_unlock(lock);
    if (!found || !dl_wt_ready(d->wt) ||
        !dl_fetch_remote_main(d->wt, observed))
        return false;
    char reason[256];
    bool priv = false;
    if (dl_push_declined_proof(d, settled, observed, reason, sizeof(reason),
                               &priv)) {
        dl_log(settled, "signed push declined by the remote; cancel\n");
        return true;
    }
    if (!dl_push_settled_refused(d, settled, observed))
        return false;
    dl_push_refused_log(settled, "cancel", observed);
    return true;
}

static bool dl_push_pair_same(const struct dl_row *a, const struct dl_row *b)
{
    return strcmp(a->local, b->local) == 0 &&
           strcmp(a->base, b->base) == 0 &&
           strcmp(a->publication_signature, b->publication_signature) == 0;
}

/* Re-read the durable publication_hold for row under the queue lock, so the
 * pre-publish decision never rests on a copy picked before a hold landed.
 * False when the queue cannot be read: no publication on unknown state. */
static bool dl_hold_refresh(const struct dl_dirs *d, struct dl_row *row)
{
    struct dl_row *rows = NULL;
    size_t nrows = 0;
    char qpath[4096 + 32];
    bool ok = false;
    if (snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", d->land) >=
        (int)sizeof(qpath))
        return false;
    int lock = dl_rows_lock(d->land);
    if (lock < 0)
        return false;
    if (dl_load_rows(qpath, &rows, &nrows, NULL, 0)) {
        for (size_t i = 0; i < nrows; i++)
            if (rows[i].seq == row->seq) {
                row->publication_hold = rows[i].publication_hold;
                ok = true;
            }
    }
    free(rows);
    dl_unlock(lock);
    return ok;
}

static bool dl_publication_held(const struct dl_row *row,
                                 struct zcl_command_reply *reply)
{
    if (!row->publication_hold) return false;
    dl_fail(reply, "PUBLICATION_HELD", "publication",
            "candidate may be proven but cannot be sealed or published until released",
            "retained publication hold");
    (void)json_push_kv_int(&reply->data, "seq", row->seq);
    (void)json_push_kv_bool(&reply->data, "publication_hold", true);
    return true;
}

/* Pre-dispatch identity qualification: every commit the push would publish
 * must carry author and committer emails equal to the landing worktree's
 * configured user.email, so a private address never costs a remote round
 * trip (GH007). Nothing is hard-coded: the reference is the repo's own
 * config, and an unconfigured worktree has nothing to compare against. */
bool dl_push_identity_ok(const struct dl_dirs *d, const struct dl_row *row)
{
    char email[256], total[64], match[64], fixed[320], range[200];
    const char *get[] = { "config", "--get", "user.email", NULL };
    if (dl_git(d->wt, get, email, sizeof(email), DL_GIT_TIMEOUT_MS) != 0)
        return true;
    dl_trim(email);
    if (!email[0] || strchr(email, '\n') ||
        snprintf(fixed, sizeof(fixed), "<%s>", email) >= (int)sizeof(fixed) ||
        snprintf(range, sizeof(range), "%s..%s", row->base, row->local) >=
            (int)sizeof(range))
        return false;
    char author[352], committer[352];
    (void)snprintf(author, sizeof(author), "--author=%s", fixed);
    (void)snprintf(committer, sizeof(committer), "--committer=%s", fixed);
    const char *all[] = { "rev-list", "--count", range, NULL };
    const char *own[] = { "rev-list", "--count", "--fixed-strings", author,
                          committer, range, NULL };
    if (dl_git(d->wt, all, total, sizeof(total), DL_GIT_TIMEOUT_MS) != 0 ||
        dl_git(d->wt, own, match, sizeof(match), DL_GIT_TIMEOUT_MS) != 0)
        return false;
    dl_trim(total);
    dl_trim(match);
    return total[0] && strcmp(total, match) == 0;
}

static bool dl_push_identity_refuse(const struct dl_dirs *d, struct dl_row *row,
                                    struct zcl_command_reply *reply)
{
    if (dl_push_identity_ok(d, row))
        return false;
    static const char next[] =
        "re-author the commits with the configured noreply identity, then submit again";
    dl_log(row, "push refused before dispatch: PUSH_IDENTITY_PRIVATE\n");
    (void)snprintf(row->state, sizeof(row->state), "failed");
    (void)snprintf(row->dimension, sizeof(row->dimension), "push");
    (void)snprintf(row->detail, sizeof(row->detail),
                   "PUSH_IDENTITY_PRIVATE: a commit in base..local carries an "
                   "author or committer email other than the configured "
                   "user.email; %s", next);
    (void)dl_commit_row(d, row, true);
    dl_fail(reply, "PUSH_IDENTITY_PRIVATE", "publication",
            "a commit identity differs from the configured user.email; "
            "no push was attempted", row->detail);
    (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action),
                   "%s", next);
    return true;
}

/* The land train member's own landing intent: its own seq and bundle, the
 * head's target and proof digest. An already sealed member is verified
 * again (native_dev_land_train.c). */
bool dl_train_seal_member(const struct dl_dirs *d, const struct dl_row *head,
                          struct dl_row *m)
{
    if (m->publication_signature[0])
        return dl_publication_verify(d, m);
    (void)snprintf(m->publication_target, sizeof(m->publication_target), "%s",
                   head->publication_target);
    return dl_publication_proof_digest(d, m, m->publication_proof) &&
           strcmp(m->publication_proof, head->publication_proof) == 0 &&
           dl_publication_bundle_make(d, m, m->publication_bundle) &&
           dl_publication_sign(m) && dl_publication_verify(d, m);
}

static bool dl_push_allowed(const struct dl_dirs *d, struct dl_row *row,
                              struct zcl_command_reply *reply)
{
    if (!dl_hold_refresh(d, row)) {
        dl_fail(reply, "QUEUE_READ_FAILED", "publication",
                "cannot re-read the publication hold; publication refused",
                "locked queue");
        return false;
    }
    return !dl_publication_held(row, reply) && dl_push_intent_ready(d, row, reply) &&
           dl_train_gate(d, row, reply) && !dl_push_identity_refuse(d, row, reply);
}

/* A hold that landed after the refresh makes the pre-push commit refuse a
 * sealed hold row; report the hold, not a persistence failure. */
static void dl_push_checkpoint_failed(const struct dl_dirs *d, struct dl_row *row,
                                     struct zcl_command_reply *reply)
{
    dl_log(row, "pre-push checkpoint failed; remote untouched\n");
    if (dl_hold_refresh(d, row) && dl_publication_held(row, reply))
        return;
    (void)json_push_kv_str(&reply->data, "leaf", DL_LEAF);
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_BLOCKED,
                           ZCL_COMMAND_EXIT_BLOCKED,
                           "PUSH_INTENT_PERSIST_FAILED", "push_intent",
                           true, false,
                           "cannot persist the exact push pair; retry before dispatch",
                           d->land);
    (void)snprintf(reply->error.next_action,
                   sizeof(reply->error.next_action), "%s",
                   "z23 dev land step");
}

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
#if defined(__linux__)
/* Post-land warm-TU harvest: origin/main now holds the pushed tip and the
 * landing worktree still sits on it. Best effort by contract: a refused or
 * failed harvest logs one warning and never fails or rolls back the push,
 * because the landing is already published. */
static void dl_warm_harvest(const struct dl_dirs *d, struct dl_row *row)
{
    const char *store = getenv("ZCL_DEV_PROOF_WARM_STORE");
    struct zcl_dev_warm_tu_harvest_report report;
    char why[128] = {0}, note[192];
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    unsigned jobs = cpus > 0 && cpus < 8 ? (unsigned)cpus : 8;
    if (!store || !store[0] || !dl_sha_ok(row->local) ||
        !zcl_dev_warm_tu_harvest_main(store, d->wt, d->root, row->local, jobs,
                                      &report, why, sizeof(why))) {
        dl_log(row, "post-land warm-TU harvest unavailable: ");
        dl_log(row, why[0] ? why : "warm_store_not_armed");
        dl_log(row, "\n");
        return;
    }
    int n = snprintf(note, sizeof(note),
        "post-land warm-TU harvest: epochs=%zu retained=%zu compiled=%zu "
        "elapsed_ms=%llu\n",
        report.epochs_harvested, report.tu_retained, report.tu_compiled,
        (unsigned long long)report.elapsed_ms);
    if (n > 0 && (size_t)n < sizeof(note)) dl_log(row, note);
}
#endif
#endif

static void dl_step_push(const struct dl_dirs *d, struct dl_row *row,
                          struct zcl_command_reply *reply)
{
    char buf[DL_GIT_CAP], observed_main[80];
    /* The legacy pair receipt is proof of a build, not publication authority.
     * Keep unsigned landing confined to the existing isolated test fixture;
     * production must wait for a verified, durable canonical intent. */
    if (!dl_push_allowed(d, row, reply))
        return;
    if (!dl_observe_remote_main(d, row, observed_main, false, reply))
        return;
    if (strcmp(observed_main, row->base) != 0) {
        dl_step_successor(d, row, observed_main, reply);
        return;
    }
    /* A restart must be able to distinguish an unattempted proven pair from
     * a push whose result was lost. Commit the exact pair and transition
     * before Git can mutate the remote; failed persistence forbids dispatch. */
    /* Reflush even when a prior attempt left phase=push: a failed directory
     * sync can leave the renamed row visible without proving its durability. */
    (void)snprintf(row->phase, sizeof(row->phase), "push");
    row->push_diagnostic_pending = true;
    if (!dl_commit_row(d, row, false)) {
        dl_push_checkpoint_failed(d, row, reply);
        return;
    }
    {
        /* No --no-verify: this pushes through the installed pre-push hook
         * like everyone else. dl_wt_ensure() already armed d->wt's own
         * hooks, and the exact-receipt admission the hook performs
         * (tools/dev/z23_git_hook.c) finds the very receipt this step just
         * obtained for (local, base) at
         * .cache/zcl-dev-proof/receipts/<local>-<base>.receipt, so the hook
         * admits in seconds instead of re-running the proof. */
        bool recorded = false;
        bool acknowledged = dl_push_proven_pair(d, row, buf, sizeof(buf),
                                                 &recorded);
        if (recorded) {
            row->push_diagnostic_pending = false;
            if (!dl_commit_row(d, row, false)) {
                /* The previous durable checkpoint still forbids redispatch.
                 * Continue independent observation: a real landing must keep
                 * the established landed-with-persist-failed recovery path. */
                (void)json_push_kv_str(&reply->data,
                                       "push_diagnostic_checkpoint", "pending");
            }
        }
        if (!acknowledged) {
            /* A failed client acknowledgement does not prove rejection.
             * Reconcile before consuming the final attempt or discarding
             * the durable request. An unavailable remote leaves it intact. */
            dl_log(row, buf);
            dl_log(row, "\n");
            if (dl_reconcile_landing(d, row, observed_main, true, reply))
                return;
            if (row->publication_signature[0]) {
                dl_push_checkpoint_settle(d, row, observed_main, reply);
                return;
            }
            if (strcmp(observed_main, row->base) != 0) {
                dl_step_successor(d, row, observed_main, reply);
                return;
            }
            dl_push_retry(row);
            (void)snprintf(row->phase, sizeof(row->phase), "rebase");
            (void)snprintf(row->detail, sizeof(row->detail), "%s",
                           "the fast-forward push was refused; rebasing");
            dl_log_path(d, row);
            dl_log(row, row->detail);
            dl_log(row, "\n");
            if (row->attempt > DL_ATTEMPT_MAX) {
                (void)snprintf(row->state, sizeof(row->state), "failed");
                (void)snprintf(row->dimension, sizeof(row->dimension),
                               "push");
                if (dl_commit_or_report(d, row, true, reply, "failed"))
                    dl_step_reply(reply, row, "failed");
                return;
            }
            if (dl_commit_or_report(d, row, false, reply, "rebased"))
                dl_step_reply(reply, row, "rebased");
            return;
        }
    }
    /* A successful push acknowledgement is not a fresh remote observation.
     * Keep the inflight request until the remote independently confirms it. */
    if (!dl_reconcile_landing(d, row, observed_main, true, reply)) {
        dl_log(row, "post-push remote main does not confirm the candidate; "
                    "retaining request for retry\n");
        (void)json_push_kv_str(&reply->data, "leaf", DL_LEAF);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_BLOCKED,
                               ZCL_COMMAND_EXIT_BLOCKED,
                               "REMOTE_RESULT_UNCONFIRMED", "observe_remote",
                               true, true,
                               "remote main does not confirm this candidate; retry observation",
                               observed_main);
        (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action),
                       "%s", "z23 dev land step");
        return;
    }
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
#if defined(__linux__)
    /* The push is acknowledged, so origin/main durably holds row->local and
     * the landing worktree still sits on that exact tip: seed the warm TU
     * store from it now. Best effort: the hook never fails the step. */
    dl_warm_harvest(d, row);
#endif
#endif
}

static bool dl_resume_proof_read(const struct dl_dirs *d, struct dl_row *row,
                                  const char *observed_main,
                                  char dimension[48], char detail[512],
                                  enum dl_proof *p,
                                  struct zcl_command_reply *reply)
{
    if (strcmp(observed_main, row->base) != 0) {
        dl_step_successor(d, row, observed_main, reply);
        return false;
    }
    if ((!dl_sha_ok(row->tree) || !row->proof_intent[0]) &&
        (!dl_proof_intent_bind(d, row) || !dl_commit_row(d, row, false))) {
        dl_fail(reply, "PROOF_INTENT_UNAVAILABLE", "prove",
                "cannot recover the prepared tree and exact proof pair",
                d->land);
        return false;
    }
    int64_t started = platform_time_monotonic_us();
    *p = dl_proof_read(d->wt, row->local, row->base, dimension,
                       48, detail, 512, row);
    dl_beat(row, "proof_status", started);
    if (*p == DL_PROOF_MISSING) {
        dl_log(row, "proof worker missing; requeueing the persisted pair\n");
        *p = dl_proof_request(d->wt, row->local, row->base, detail, 512, row);
    }
    (void)snprintf(row->detail, sizeof(row->detail), "%s", detail);
    return true;
}

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
enum dl_recover {
    DL_RECOVER_OK = 0,
    DL_RECOVER_RETRY_REFUSED = -1,
    DL_RECOVER_UNAVAILABLE = -2,
    DL_RECOVER_CANCELLED = -3,
};
static bool dl_producer_stale(const char *detail);
static int dl_producer_recover(const char *root, const char *local,
                               const char *base, const struct dl_row *row,
                               char *why, size_t why_cap);

/* A producer-stale refusal is a verdict on the proof binary, not on the
 * candidate: do what `dev land drive` does — rebuild the producer in the
 * landing worktree and prove again — once per row until main moves. Returns true when
 * the step is answered; false leaves the failure to settle as before, with
 * the recovery noted in the row detail when one was tried. */
static bool dl_resume_producer_stale(const struct dl_dirs *d,
                                     struct dl_row *row,
                                     const char detail[512],
                                     struct zcl_command_reply *reply)
{
    char why[256];
    int rc;
    if (!dl_producer_stale(detail))
        return false;
    if (row->producer_recovered) {
        (void)snprintf(row->detail, sizeof(row->detail),
                       "%.500s; producer recovery tried once", detail);
        return false;
    }
    row->producer_recovered = 1;
    (void)snprintf(row->detail, sizeof(row->detail),
                   "producer recovery started: %.400s", detail);
    if (!dl_commit_row(d, row, false)) {
        dl_fail(reply, "QUEUE_WRITE_FAILED", "prove",
                "cannot persist the producer recovery mark", d->land);
        return true;
    }
    dl_log(row, "producer source mismatch; rebuilding the producer from the "
                "candidate and proving again\n");
    rc = dl_producer_recover(d->wt, row->local, row->base, row, why, sizeof(why));
    if (rc == DL_RECOVER_CANCELLED) {
        dl_fail(reply, "PROOF_CANCELLED", "prove", "request was cancelled", d->land);
        return true;
    }
    if (rc != DL_RECOVER_OK) {
        (void)snprintf(row->detail, sizeof(row->detail),
                       "%.400s; producer recovery tried once and failed: %.64s",
                       detail, why);
        dl_log(row, row->detail);
        dl_log(row, "\n");
        return false;
    }
    (void)snprintf(row->detail, sizeof(row->detail),
                   "producer rebuilt from the candidate; proof re-run: %.400s",
                   detail);
    if (dl_commit_or_report(d, row, false, reply, "proving"))
        dl_step_reply(reply, row, "proving");
    return true;
}

/* An interrupted run (a requester signal, an outer timeout, the base probe)
 * is not a verdict on the candidate: re-run the same exact pair rather than
 * settle the request as failed, bounded by DL_ATTEMPT_MAX so a candidate
 * that interrupts its own proof still ends. Returns false when the bound is
 * spent and the caller should settle the failure as before. Never PASS. */
static bool dl_resume_interrupted_proof(const struct dl_dirs *d,
                                        struct dl_row *row,
                                        const char detail[512],
                                        struct zcl_command_reply *reply)
{
    if (row->attempt >= DL_ATTEMPT_MAX)
        return false;
    dl_log(row, "interrupted exact proof; re-running the same pair\n");
#ifdef ZCL_DEV_BUILD
    if (!dl_stub()) {
        struct zcl_dev_proof_status status = {0};
        if (!zcl_dev_proof_retry(d->wt, row->local, row->base, &status)) {
            /* Nothing mutated: the row stays in flight for the next step. */
            (void)json_push_kv_str(&reply->data, "leaf", DL_LEAF);
            zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_BLOCKED,
                                   ZCL_COMMAND_EXIT_BLOCKED,
                                   "PROOF_RETRY_REFUSED", "prove", true, false,
                                   "the interrupted pair could not be re-queued yet; retry this step",
                                   status.detail[0] ? status.detail
                                                    : "proof_retry_refused");
            return true;
        }
    }
#endif
    dl_retry(row, "proof_interrupted", true);
    (void)snprintf(row->detail, sizeof(row->detail),
                   "interrupted proof re-queued: %.400s", detail);
    memset(&row->failed_proof, 0, sizeof(row->failed_proof));
    row->terminal_recorded_at = 0;
    if (dl_commit_or_report(d, row, false, reply, "proving"))
        dl_step_reply(reply, row, "proving");
    return true;
}
#endif

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
/* The proof status reader classifies a producer-source refusal as NO_VERDICT,
 * which dl_proof_status_map reads as pending. Left pending, a step that
 * cannot rebuild the producer would hold the row in flight forever, so the
 * step treats it as the failure it is: one bounded recovery, then settled. */
static void dl_resume_stale_no_verdict(enum dl_proof *p, char dimension[48],
                                       const char detail[512])
{
    if (*p != DL_PROOF_PENDING ||
        strcmp(dimension, "proof_no_verdict") != 0 ||
        !dl_producer_stale(detail))
        return;
    *p = DL_PROOF_FAILED;
    (void)snprintf(dimension, 48, "%s", "proof_producer_source_mismatch");
}
#endif

/* The test group a settled failure names first ("test G: FAIL ..."): from
 * the settled detail, else the first line of the attempt's evidence digest.
 * "" when it names none. Read for the red-main breaker only. */
static void dl_red_group(const struct dl_dirs *d, const struct dl_row *row,
                         const char *detail, char group[DLRB_GROUP_MAX])
{
    group[0] = '\0';
    if (dlmr_group_of("test", detail, group, DLRB_GROUP_MAX))
        return;
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
    char evidence[1280];
    struct zcl_dev_proof_failure_identity identity;
    dl_proof_evidence_read(d->wt, row->local, row->base, evidence,
                           sizeof(evidence), &identity);
    (void)dlmr_group_of("test", evidence, group, DLRB_GROUP_MAX);
#else
    (void)d;
    (void)row;
#endif
}

/* Main itself red on the group this failure names: the breaker parks the
 * row (and its train) instead of failing or bisecting it. A host-load
 * failure is never a verdict on main. */
static bool dl_red_park(const struct dl_dirs *d, struct dl_row *row,
                        const char *detail, struct zcl_command_reply *reply)
{
    char group[DLRB_GROUP_MAX];
    if (dl_host_load_failure(detail))
        return false;
    dl_red_group(d, row, detail, group);
    return dlrb_on_failure(d, row, group, detail, reply);
}

static void dl_resume_failed_proof(const struct dl_dirs *d,
                                    struct dl_row *row,
                                    const char dimension[48],
                                    const char detail[512],
                                    struct zcl_command_reply *reply, bool confirmed)
{
    char base_now[80];
    dl_log(row, "failed exact proof: ");
    dl_log(row, detail);
    dl_log(row, "\n");
    if (!dl_observe_remote_main(d, row, base_now, false, reply))
        return;
    if (strcmp(base_now, row->base) != 0) {
        dl_step_successor(d, row, base_now, reply);
        return;
    }
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
    if (dl_resume_producer_stale(d, row, detail, reply))
        return;
    if (zcl_dev_proof_failure_interrupted(detail) &&
        dl_resume_interrupted_proof(d, row, detail, reply))
        return;
#endif
    if (dl_red_park(d, row, detail, reply))
        return;
    if (dl_train_fallback(d, row, detail, reply, confirmed))
        return;
    bool host_load = dl_host_load_failure(detail);
    dl_log(row, detail);
    dl_log(row, "\n");
    if (host_load && row->attempt < DL_ATTEMPT_MAX) {
        dl_retry(row, "host_load", false);
        (void)snprintf(row->phase, sizeof(row->phase), "rebase");
        dl_log_path(d, row);
        if (dl_commit_or_report(d, row, false, reply, "rebased"))
            dl_step_reply(reply, row, "rebased");
        return;
    }
    (void)snprintf(row->state, sizeof(row->state), "failed");
    (void)snprintf(row->dimension, sizeof(row->dimension), "%s",
                   dimension[0] ? dimension : "proof");
    if (!row->detail[0])
        (void)snprintf(row->detail, sizeof(row->detail), "%s", detail);
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
    dl_failed_proof_evidence(d, row, detail);
#endif
    if (dl_commit_or_report(d, row, true, reply, "failed"))
        dl_step_reply(reply, row, "failed");
}
#if defined(ZCL_TESTING)
static void dl_test_die_after_proof(void)
{
    /* Hard death before any landing transition is persisted. */
    if (getenv("ZCL_LAND_TEST_DIE_AFTER_PROOF")) _exit(82);
}
#endif

#ifdef ZCL_DEV_BUILD
/* The resident proof watcher is armed only on explicit request; a pending
 * proof with the arm set but no watcher names its absence instead of
 * waiting quietly. */
static void dl_resume_pending_watcher_kick(const struct dl_dirs *d,
                                           struct dl_row *row)
{
    const char *arm = getenv("ZCL_LAND_START_PROOF_WATCHER");
    if (!dl_stub() && arm && strcmp(arm, "1") == 0 &&
        !zcl_native_dev_loop_proof_queue_ready(d->wt)) {
        (void)snprintf(row->detail, sizeof(row->detail), "%s",
                       "resident_proof_watcher_absent");
        dl_watcher_kick(d->wt, row->detail, sizeof(row->detail));
    }
}
#endif

/* A queued proof request that no worker has claimed past the idle bound
 * (the same documented bound the status note uses: ZCL_LAND_PROOF_IDLE_SEC,
 * default 900 s) is not waiting for anyone: nothing runs `dev proof step`.
 * Step only observes by design (it holds the exclusive step lock and must
 * stay short; a proof builds a producer from the candidate and runs for
 * minutes), so it does not run the proof. It names the exact command that
 * does: PROOF_UNCLAIMED with next = `dev land drive {"prove":true}`, which
 * is the one prove path. A worker that holds the request (running) or a
 * fresh request carries no idle note, so this never starts a second proof. */
static void dl_step_proof_unclaimed(const char *detail, struct zcl_command_reply *reply)
{
    static const char key[] = "proof_request_idle_age_s=";
    const char *at = detail ? strstr(detail, key) : NULL;
    if (!at) return;
    (void)json_push_kv_str(&reply->data, "code", "PROOF_UNCLAIMED");
    (void)json_push_kv_bool(&reply->data, "human_action_required", false);
    (void)json_push_kv_int(&reply->data, "proof_request_idle_age_s",
                           strtoll(at + sizeof(key) - 1, NULL, 10));
    (void)zcl_command_reply_add_next(reply, "dev land drive", "{\"prove\":true}",
                                     "no worker claimed the queued proof request; drive runs it");
}

/* Read the proof's own state for the in-flight request and act once.
 * Windows refuses step before entering this POSIX-only call graph. */
[[maybe_unused]] static void dl_step_resume(const struct dl_dirs *d, struct dl_row *row,
                           struct zcl_command_reply *reply,
                           char observed_main[80])
{
    char detail[512], dimension[48];
    enum dl_proof p;

    /* A prior step can have pushed for real and then failed to persist
     * "landed" (a queue-commit failure after the fact — see
     * dl_commit_or_report). That leaves the row inflight with a STALE
     * phase="prove" pointing at a (local, base) pair that already landed:
     * dl_proof_read would report PASSED again, and the "base moved" check
     * below would misread the row's own successful push as a stranger's
     * commit and spend a whole extra rebase/proof cycle on it. Check
     * first, the same way dl_step_start does before ever starting one. */
    if (dl_reconcile_landing(d, row, observed_main, false, reply))
        return;
    if (strcmp(row->phase, "push") == 0 &&
        row->publication_signature[0]) {
        /* The reconcile above just fetched and found the head absent.  When
         * main has ALSO moved off the signed base, that exact pair can never
         * fast-forward — no in-flight or retried dispatch of it can land
         * later — so awaiting its remote receipt wedges the row (and the
         * single-flight queue behind it) forever.  Take the ordinary
         * successor path: the stale signed intent is logged, the exact pair
         * is never redispatched, and the requeued row re-proves and re-signs
         * a fresh pair on the new base.  Base unmoved sends the same signed
         * compare-and-swap again while the row has attempts left. */
        if (dl_push_declined_settle(d, row, observed_main, reply))
            return;
        if (dl_push_redispatch_allowed(row, observed_main)) {
            dl_retry(row, "push", true);
            dl_log(row, "signed push did not apply and main is unmoved; "
                        "sending the same compare-and-swap again\n");
            dl_step_push(d, row, reply);
            return;
        }
        dl_push_checkpoint_settle(d, row, observed_main, reply);
        return;
    }
    if (!dl_resume_phase_ready(row->phase)) {
        /* A step died between phases. Re-drive from the rebase rather than
         * guessing what the dead step had already done. */
        (void)snprintf(row->phase, sizeof(row->phase), "rebase");
        dl_prepare(d, row, reply, observed_main);
        return;
    }
    if (!dl_resume_proof_read(d, row, observed_main, dimension, detail, &p, reply))
        return;
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
    dl_resume_stale_no_verdict(&p, dimension, detail);
#endif
    if (p == DL_PROOF_PENDING) {
#ifdef ZCL_DEV_BUILD
        dl_resume_pending_watcher_kick(d, row);
#endif
        dl_window_tick(d, row);
        if (dl_commit_or_report(d, row, false, reply, "proving")) {
            dl_step_reply(reply, row, "proving");
            dl_step_proof_unclaimed(detail, reply);
        }
        return;
    }
    if (p != DL_PROOF_PASSED) {
        dl_resume_failed_proof(d, row, dimension, detail, reply, p == DL_PROOF_FAILED);
        return;
    }
#if defined(ZCL_TESTING)
    dl_test_die_after_proof();
#endif
    /* A pass whose test log shows a red group passing clears that group:
     * the rows parked on it go back to the queue for fresh proofs. */
    dlrb_on_pass(d, row);
    /* The proof passed for THIS (local, base) pair. If main moved while it
     * ran, the receipt is about a base nobody is on any more: rebase again
     * and prove again rather than pushing evidence that no longer applies. */
    {
        char base_now[80];
        if (!dl_observe_remote_main(d, row, base_now, false, reply))
            return;
        if (strcmp(base_now, row->base) != 0) {
            dl_step_successor(d, row, base_now, reply);
            return;
        }
    }
    dl_step_push(d, row, reply);
}

/* ── queued-row conflict precheck ─────────────────────────────────────────
 *
 * WHY. One exact proof runs at a time, so a row queued behind it waits the
 * whole proof out and only then, in the first seconds of dl_rebase(),
 * learns that main moved into a conflicting state while it waited (land
 * seqs 102/103: ~69 minutes queued, then conflict/rebase in under 5 s).
 * Every beat that drives the in-flight row already holds a fresh
 * observation of origin main. After that beat, while a row is still in
 * flight, each queued row is replayed onto that observation IN THE OBJECT
 * STORE ONLY, and a row that certainly cannot rebase ends as the same
 * `conflict` outcome dl_rebase() would record — one beat after main moved
 * instead of one proof later.
 *
 * SEMANTICS. The replay is the one dl_rebase() performs: nothing when the
 * observed main is already an ancestor of the tip (the integrated path);
 * otherwise the tip's net change as ONE commit on merge-base(main, tip)
 * when merges lie past that base (dl_linearize_for_rebase()), else the
 * tip's own commits; minus every commit whose patch main already carries
 * (exactly the set `git rebase` drops); each replayed with its parent as
 * the merge base onto the previous result by `git merge-tree
 * --write-tree`, the same ort merge a rebase pick runs.
 *
 * VERDICTS. Only CERTAINTY ends a row. CONFLICT: the first conflicting
 * replay conflicts on any path at all, generated documents included —
 * dl_rebase() stops on that same commit and aborts as a conflict — except a
 * conflict on the core seal files alone of a commit that ran the unseal
 * ritual, which dl_rebase() may re-derive, so it is DEFERRED. CLEAN:
 * every replay merged. DEFERRED: a settled answer that is not a conflict —
 * the replay is longer than DL_PRECHECK_COMMITS, or that seal-only
 * conflict. CLEAN and DEFERRED rows
 * are marked as checked for this main. UNCERTAIN: anything else — git failing, crashing or timing
 * out, a missing object or unresolvable ref, a capture that may be
 * truncated, an empty or unparseable conflict list. The row is left
 * exactly as it was, unmarked, so the next beat asks again; the reason is
 * logged. In every non-CONFLICT case the real rebase, the exact proof and
 * the expected-base publication decide, unchanged. The verdict is about
 * the main observed now; the in-flight row may still change main before
 * the queued row's turn, exactly as for any rebase that ran now.
 *
 * BOUNDS. Rows are taken in the order dl_step_pick_row() will start them
 * (priority, then seq), at most DL_PRECHECK_ROWS per beat, and the whole
 * check stops at a DL_PRECHECK_BUDGET_MS wall-clock deadline that every
 * git spawn inside it is also held to: a row not reached is left exactly
 * as it is, and a replay the deadline cut short is uncertain (one of the
 * row's tries below, so no replay too slow for any beat holds every
 * beat). A row is replayed at most once per observed main once it has a
 * settled verdict, and at most DL_PRECHECK_TRIES times per observed main
 * while it stays uncertain, after which one log line says it is left to
 * its real rebase until main moves: every beat is a fresh process, so
 * both are kept in the row (`prechecked_main`, `precheck_uncertain_main`
 * and `precheck_uncertain`), and precheck.log grows by a bounded number
 * of lines per row per main. MERGE ATTRIBUTES come from the commit each
 * replay merges onto, as they do for the rebase pick (see
 * dl_precheck_merge()), never from the landing checkout. Nothing is
 * fetched, nothing is pushed, and the landing worktree's index and
 * checkout — which a running proof may be reading — are never touched:
 * merge-tree and commit-tree only add objects, and a multi-commit replay
 * leaves its intermediate commits unreferenced for git's own garbage
 * collection. Every git spawn runs with its working directory in a scratch
 * directory under the land state dir (precheck-cwd) and --git-dir at the
 * landing worktree's git dir, so a merge driver's .merge_file_* temp files
 * (left behind when the deadline kills a spawn) never reach the checkout;
 * they are swept from the scratch directory after each beat. The
 * in-flight row is never rewritten by this check and no queued row is
 * reordered. */

#define DL_PRECHECK_ROWS 4
#define DL_PRECHECK_COMMITS 64
/* One beat's whole precheck, every git spawn inside it included, ends by
 * this wall-clock budget, so step.lock is never held for minutes on the
 * check's account. */
#define DL_PRECHECK_BUDGET_MS 20000
/* Uncertain answers a row may give against one observed main before the
 * check leaves it alone until main moves. */
#define DL_PRECHECK_TRIES 3

enum dl_precheck {
    DL_PRECHECK_UNCERTAIN = 0, /* unmarked; the next beat asks again */
    DL_PRECHECK_CLEAN,
    DL_PRECHECK_DEFERRED,      /* settled, not a conflict: real rebase */
    DL_PRECHECK_CONFLICT,
};

/* One beat's check: where it runs, the main it replays onto, the deadline
 * every spawn is held to, the shared git capture and the current row's
 * verdict reason. */
struct dl_pc {
    const struct dl_dirs *d;
    const char *main;
    int64_t deadline;
    bool expired;
    char gitdir[4096];  /* the landing worktree's git dir */
    char cwd[4096 + 32]; /* scratch cwd every spawn runs in, off the worktree */
    char *buf;
    size_t cap;
    char stack_base[80];
    size_t stack_cuts;
    char why[1152];
};

static const char *dl_precheck_word(enum dl_precheck v)
{
    switch (v) {
    case DL_PRECHECK_CLEAN: return "clean";
    case DL_PRECHECK_DEFERRED: return "deferred";
    case DL_PRECHECK_CONFLICT: return "conflict";
    case DL_PRECHECK_UNCERTAIN: break;
    }
    return "uncertain";
}

/* Test-only: make the merge step itself fail the way a crashed or refused
 * git does (a usage error, exit 129), so the uncertain path is exercised
 * through the real spawn rather than a hand-set verdict. Never read
 * outside a test build, the same guard as dl_stub(). */
static bool dl_precheck_tool_fail(void)
{
#if defined(ZCL_TESTING)
    const char *s = getenv("ZCL_LAND_TEST_PRECHECK_TOOL_FAIL");
    return s && s[0];
#else
    return false;
#endif
}

/* The beat's budget. A test build may only shorten it, down to
 * zero, to reach the deadline path without waiting it out. */
static int64_t dl_precheck_budget_ms(void)
{
#if defined(ZCL_TESTING)
    const char *s = getenv("ZCL_LAND_TEST_PRECHECK_BUDGET_MS");
    char *end = NULL;
    long long v = s && s[0] ? strtoll(s, &end, 10) : -1;
    if (end && *end == '\0' && v >= 0 && v < DL_PRECHECK_BUDGET_MS)
        return v;
#endif
    return DL_PRECHECK_BUDGET_MS;
}

static void dl_precheck_log(const struct dl_dirs *d, const char *line)
{
    char path[4096 + 32];
    if (snprintf(path, sizeof(path), "%s/precheck.log", d->logs) >=
        (int)sizeof(path))
        return;
    (void)dl_append_text(path, line);
}

/* One line per replayed row in logs/precheck.log: what was checked,
 * against which main, and what the check concluded or why it could not. */
static void dl_precheck_note(const struct dl_dirs *d, const struct dl_row *row,
                             const char *observed_main, const char *verdict,
                             const char *why)
{
    char line[1536], ts[64];
    dl_now_iso(ts);
    (void)snprintf(line, sizeof(line), "%s seq=%lld tip=%s main=%s %s%s%s\n",
                   ts, row->seq, row->tip, observed_main, verdict,
                   why && why[0] ? ": " : "", why ? why : "");
    dl_precheck_log(d, line);
}

static enum dl_precheck dl_precheck_uncertain(struct dl_pc *pc,
                                              const char *reason)
{
    (void)snprintf(pc->why, sizeof(pc->why), "%s", reason);
    return DL_PRECHECK_UNCERTAIN;
}

static bool dl_pc_expired(struct dl_pc *pc)
{
    if (!pc->expired && platform_time_monotonic_ms() >= pc->deadline)
        pc->expired = true;
    return pc->expired;
}

/* One plumbing git for the precheck: the repository is the landing
 * worktree's (--git-dir), the working directory is the scratch directory
 * under the land state dir. An external merge driver writes its
 * .merge_file_XXXXXX temp files into git's working directory, and a spawn
 * the deadline kills leaves them there: they must never land in the
 * checkout a proof is running in. */
static int dl_pc_spawn(const struct dl_pc *pc, const char *const *args,
                       char *out, size_t cap, int timeout_ms)
{
    const char *argv[96];
    char gd[4096 + 16];
    size_t n = 0;
    char sink[2];
    if (snprintf(gd, sizeof(gd), "--git-dir=%s", pc->gitdir) >=
        (int)sizeof(gd))
        return -1;
    argv[n++] = "git";
    argv[n++] = "-C";
    argv[n++] = pc->cwd;
    argv[n++] = gd;
    for (size_t i = 0; args[i]; i++) {
        if (n + 2 > sizeof(argv) / sizeof(argv[0]))
            return -1;
        argv[n++] = args[i];
    }
    argv[n] = NULL;
    return zcl_spawn_capture(argv, out ? out : sink, out ? cap : sizeof(sink),
                             timeout_ms);
}

/* Remove what a merge driver left in the scratch directory. */
static void dl_pc_sweep(const struct dl_pc *pc)
{
    DIR *dir = opendir(pc->cwd);
    struct dirent *e;
    if (!dir)
        return;
    while ((e = readdir(dir)) != NULL) {
        char path[4096 + 32 + 300];
        if (strncmp(e->d_name, ".merge_file_", 12) != 0)
            continue;
        if (snprintf(path, sizeof(path), "%s/%s", pc->cwd, e->d_name) <
            (int)sizeof(path))
            (void)unlink(path);
    }
    closedir(dir);
}

/* Resolve the worktree's git dir and make the scratch directory. False
 * means the check cannot run without touching the checkout: skipped. */
static bool dl_pc_setup(struct dl_pc *pc)
{
    char scratch[4096 + 32];
    const char *args[] = { "rev-parse", "--absolute-git-dir", NULL };
    if (snprintf(scratch, sizeof(scratch), "%s/precheck-cwd", pc->d->land) >=
            (int)sizeof(scratch) ||
        !dl_mkdir_one(scratch) ||
        snprintf(pc->cwd, sizeof(pc->cwd), "%s", scratch) >=
            (int)sizeof(pc->cwd) ||
        dl_git(pc->d->wt, args, pc->gitdir, sizeof(pc->gitdir),
               DL_GIT_TIMEOUT_MS) != 0)
        return false;
    dl_trim(pc->gitdir);
    return pc->gitdir[0] == '/';
}

/* dl_git() held to the beat's deadline. A spawn that runs into it may have
 * been killed mid-output, so its answer is never read: -1, as for a launch
 * that failed. */
static int dl_pc_git(struct dl_pc *pc, const char *const *args, char *out,
                     size_t cap)
{
    if (out && cap)
        out[0] = '\0';
    if (dl_pc_expired(pc))
        return -1;
    int64_t left = pc->deadline - platform_time_monotonic_ms();
    int rc = dl_pc_spawn(pc, args, out, cap, left > 0 ? (int)left : 1);
    return dl_pc_expired(pc) ? -1 : rc;
}

static int dl_pc_tree_git(void *ctx, const char *const *args, char *out, size_t cap)
{
    return dl_pc_git(ctx, args, out, cap);
}

/* dl_pc_git() as the runner a seal check reads objects through. */
static int dl_pc_seal_run(void *ctx, const char *const *args, char *out,
                          size_t cap)
{
    return dl_pc_git(ctx, args, out, cap);
}

/* dl_rev_parse() held to the beat's deadline. */
static bool dl_pc_rev(struct dl_pc *pc, const char *what, char out[80])
{
    char spec[160], got[96];
    const char *args[] = { "rev-parse", "--verify", "--quiet", spec, NULL };
    if (snprintf(spec, sizeof(spec), "%s^{commit}", what) >=
            (int)sizeof(spec) ||
        dl_pc_git(pc, args, got, sizeof(got)) != 0)
        return false;
    dl_trim(got);
    if (!dl_sha_ok(got))
        return false;
    (void)snprintf(out, 80, "%s", got);
    return true;
}

/* A commit object for `tree` on `parent`, written to the object store and
 * referenced by nothing. Unsigned on purpose: it is never published, only
 * named as the next replay's upstream side. */
static bool dl_precheck_commit(struct dl_pc *pc, const char *tree,
                               const char *parent, char out[80])
{
    const char *args[] = { "--no-replace-objects", "-c", "user.name=dev.land",
                           "-c", "user.email=dev.land@localhost",
                           "commit-tree", "--no-gpg-sign", tree, "-p", parent,
                           "-m", "dev.land queued-row precheck (never published)",
                           NULL };
    if (dl_pc_git(pc, args, out, 80) != 0)
        return false;
    dl_trim(out);
    return dl_sha_ok(out);
}

/* merge-base(main, tip) and whether merges lie past it: the two facts
 * dl_linearize_for_rebase() shapes the replay from. */
static bool dl_precheck_base(struct dl_pc *pc, const char *tip, const char mb[80],
                             bool *merges)
{
    char range[176], found[80];
    const char *merges_args[] = { "rev-list", "--merges", "--max-count=1",
                                  range, NULL };
    (void)snprintf(range, sizeof(range), "%s..%s", mb, tip);
    if (!dl_sha_ok(mb) ||
        dl_pc_git(pc, merges_args, found, sizeof(found)) != 0)
        return false;
    dl_trim(found);
    *merges = found[0] != '\0';
    return true;
}

/* The commit whose replay set `git rebase` would walk, shaped the way
 * dl_tip_checkout() shapes it. CLEAN with `*replay` false when dl_rebase()
 * would replay nothing (main already an ancestor of the tip), CLEAN with
 * `*replay` true and `head` set when there is a replay to run, UNCERTAIN
 * with the reason otherwise. */
static enum dl_precheck dl_precheck_head(struct dl_pc *pc,
                                         const struct dl_row *row,
                                         char head[80], bool *replay)
{
    char tip[80], mb[80], tree[96];
    bool merges = false;
    const char *anc_args[] = { "--no-replace-objects", "merge-base",
                               "--is-ancestor", pc->main, tip, NULL };
    pc->stack_base[0] = '\0'; pc->stack_cuts = 0;
    if (!dl_pc_rev(pc, row->tip, tip))
        return dl_precheck_uncertain(pc, "tip not in the landing object "
                                         "store");
    int rc = dl_pc_git(pc, anc_args, NULL, 0);
    if (rc == 0)
        return DL_PRECHECK_CLEAN;
    if (rc != 1)
        return dl_precheck_uncertain(pc, "cannot establish tip ancestry");
    int equal = dl_equal_tree_ancestor(dl_pc_tree_git, pc, pc->main, tip, mb);
    if (equal < 0) return dl_precheck_uncertain(pc, "cannot verify equivalent-base ancestry");
    if (equal > 0) {
        (void)snprintf(tree, sizeof(tree), "%s^{tree}", tip);
        if (!dl_precheck_commit(pc, tree, pc->main, head))
            return dl_precheck_uncertain(pc, "cannot cut the equivalent-base candidate");
        *replay = true;
        return DL_PRECHECK_CLEAN;
    }
    char decline[256] = "";
    struct dl_stack_writer writer = { dl_pc_tree_git, pc, false, true, NULL };
    (void)dl_stack_origin(dl_pc_tree_git, pc, pc->d->land, mb, tip, &writer,
                          pc->stack_base, &pc->stack_cuts, decline, sizeof(decline));
    if (decline[0]) {
        char note[300];
        (void)snprintf(note, sizeof(note), "stack declined: %s\n", decline);
        dl_precheck_log(pc->d, note);
    }
    const char *origin = pc->stack_base[0] ? pc->stack_base : mb;
    if (!dl_precheck_base(pc, tip, origin, &merges))
        return dl_precheck_uncertain(pc, "no merge base or merge list with "
                                         "main");
    (void)snprintf(head, 80, "%s", tip);
    (void)snprintf(tree, sizeof(tree), "%s^{tree}", tip);
    if (merges && !dl_precheck_commit(pc, tree, origin, head))
        return dl_precheck_uncertain(pc, "cannot cut the linear candidate "
                                         "commit");
    *replay = true;
    return DL_PRECHECK_CLEAN;
}

/* The commits `git rebase <main>` would pick, oldest first: right-side,
 * non-merge, and not patch-equivalent to anything main already carries.
 * Returns their count, or -1 when git fails or the capture may be
 * truncated. */
static int dl_precheck_list(struct dl_pc *pc, const char *head)
{
    char range[176];
    int n = 0;
    const char *args[] = { "--no-replace-objects", "rev-list",
                           "--cherry-pick", "--right-only", "--no-merges",
                           "--topo-order", "--reverse", range, NULL };
    (void)snprintf(range, sizeof(range), "%s...%s",
                   pc->stack_base[0] ? pc->stack_base : pc->main, head);
    if (dl_pc_git(pc, args, pc->buf, pc->cap) != 0 ||
        strlen(pc->buf) + 1 >= pc->cap)
        return -1;
    for (const char *p = pc->buf; *p; p++) {
        if (*p == '\n' && n < INT_MAX)
            n++;
    }
    return n;
}

/* One rebase pick as an in-core merge: `theirs` onto `ours` with `base`
 * (its parent) as the merge base. CLEAN fills `tree`; CONFLICT points
 * `paths` at git's newline-separated conflicted-path list inside the
 * capture. Exit 1 is also how merge-tree reports a refused argument, so a
 * conflict needs a tree id first and at least one path after it.
 *
 * Merge attributes (a `merge=union` driver, say) come from `ours`, never
 * from the landing checkout: a rebase pick runs with the checkout at the
 * commit it picks onto, so that is the .gitattributes it merges under,
 * while this checkout holds whatever row is in flight. `ours` is always a
 * commit already in the store (the observed main or a replay this check
 * wrote), which matters: git 2.43 reads an --attr-source it cannot find
 * as no attributes at all rather than refusing. */
static enum dl_precheck dl_precheck_merge(struct dl_pc *pc, const char *base,
                                          const char *ours,
                                          const char *theirs, char tree[80],
                                          char **paths)
{
    char mb[96], attr[96];
    const char *args[] = { "--no-replace-objects", attr, "merge-tree",
                           "--write-tree", "--name-only", "--no-messages", mb,
                           ours, theirs, NULL };
    (void)snprintf(mb, sizeof(mb), "--merge-base=%s", base);
    (void)snprintf(attr, sizeof(attr), "--attr-source=%s", ours);
    if (dl_precheck_tool_fail())
        args[3] = "--precheck-test-tool-failure";
    int rc = dl_pc_git(pc, args, pc->buf, pc->cap);
    char *nl = strchr(pc->buf, '\n');
    if ((rc != 0 && rc != 1) || strlen(pc->buf) + 1 >= pc->cap || !nl)
        return DL_PRECHECK_UNCERTAIN;
    *nl = '\0';
    if (!dl_sha_ok(pc->buf))
        return DL_PRECHECK_UNCERTAIN;
    (void)snprintf(tree, 80, "%s", pc->buf);
    *paths = nl + 1;
    dl_trim(*paths);
    if (rc == 0)
        return (*paths)[0] ? DL_PRECHECK_UNCERTAIN : DL_PRECHECK_CLEAN;
    return (*paths)[0] ? DL_PRECHECK_CONFLICT : DL_PRECHECK_UNCERTAIN;
}

/* A conflicted-path list is a conflict, named the way dl_rebase() names it
 * (dl_conflict_why(): newlines as spaces, and the make target for any
 * generated document among them). The list is known complete here
 * (dl_precheck_merge() refuses a capture that may be truncated). */
static enum dl_precheck dl_precheck_classify(struct dl_pc *pc, const char *commit,
                                             const char *paths)
{
    /* A ritual commit's seal-only conflict: dl_rebase() decides (_reseal.c).
     * The ritual reads go through dl_pc_git(): the beat's deadline and the
     * scratch directory hold for them as for every merge here. */
    if (dl_seal_paths_only(paths)) {
        const struct dl_seal_git g = { dl_pc_seal_run, pc };
        int ritual = dl_seal_ritual_commit(&g, commit);
        if (ritual == DL_SEAL_ERR)
            return dl_precheck_uncertain(pc, "cannot read the commit's seal "
                                             "files");
        if (ritual == DL_SEAL_YES) {
            (void)snprintf(pc->why, sizeof(pc->why),
                           "only core seal files conflict");
            return DL_PRECHECK_DEFERRED;
        }
    }
    dl_conflict_why(paths, pc->why, sizeof(pc->why));
    return DL_PRECHECK_CONFLICT;
}

/* The upstream side for the replay after `at`, when there is one. dl_git()
 * clears its output before it runs, so the next side is built in its own
 * buffer rather than over the parent it names. */
static bool dl_precheck_advance(struct dl_pc *pc, const char *tree,
                                char ours[80])
{
    char next[80];
    if (!dl_precheck_commit(pc, tree, ours, next))
        return false;
    (void)snprintf(ours, 80, "%s", next);
    return true;
}

/* Replay each listed commit in order; see the SEMANTICS note above. */
static enum dl_precheck dl_precheck_replay(struct dl_pc *pc, char *list,
                                           int count)
{
    char ours[80], parent[80], tree[80], spec[96];
    char *save = NULL, *paths = NULL;
    int at = 0;
    (void)snprintf(ours, sizeof(ours), "%s", pc->main);
    for (char *c = strtok_r(list, "\n", &save); c;
         c = strtok_r(NULL, "\n", &save), at++) {
        (void)snprintf(spec, sizeof(spec), "%s^", c);
        if (!dl_sha_ok(c) || !dl_pc_rev(pc, spec, parent))
            return dl_precheck_uncertain(pc, "a replayed commit's parent is "
                                             "missing");
        enum dl_precheck v = dl_precheck_merge(pc, parent, ours, c, tree,
                                               &paths);
        if (v == DL_PRECHECK_CONFLICT)
            return dl_precheck_classify(pc, c, paths);
        if (v != DL_PRECHECK_CLEAN)
            return dl_precheck_uncertain(pc, "merge-tree failed, timed out "
                                             "or gave no complete verdict");
        if (at + 1 < count && !dl_precheck_advance(pc, tree, ours))
            return dl_precheck_uncertain(pc, "cannot record an intermediate "
                                             "replay");
    }
    return DL_PRECHECK_CLEAN;
}

static enum dl_precheck dl_precheck_row(struct dl_pc *pc,
                                        struct dl_row *row)
{
    char head[80];
    bool replay = false;
    enum dl_precheck shape = dl_precheck_head(pc, row, head, &replay);
    (void)snprintf(row->stack_base, sizeof(row->stack_base), "%s", pc->stack_base);
    row->stack_cuts = (long long)pc->stack_cuts;
    if (shape != DL_PRECHECK_CLEAN || !replay)
        return shape;
    int count = dl_precheck_list(pc, head);
    if (count < 0)
        return dl_precheck_uncertain(pc, "the replay list is unavailable");
    if (count > DL_PRECHECK_COMMITS) {
        (void)snprintf(pc->why, sizeof(pc->why),
                       "%d commits to replay, over the bound", count);
        return DL_PRECHECK_DEFERRED;
    }
    (void)snprintf(pc->why, sizeof(pc->why), "replayed_commits=%d", count);
    if (count == 0)
        return DL_PRECHECK_CLEAN;
    /* The list moves out of the capture, which each merge below reuses. */
    char list[(DL_PRECHECK_COMMITS + 1) * 41];
    (void)snprintf(list, sizeof(list), "%s", pc->buf);
    return dl_precheck_replay(pc, list, count);
}

/* End a queued row the way dl_step_start() ends a rebase conflict: the
 * terminal outcome row and its mail note through dl_commit_row(). */
static bool dl_precheck_end(const struct dl_dirs *d, struct dl_row *row,
                            const char *observed_main, const char *paths)
{
    (void)snprintf(row->state, sizeof(row->state), "conflict");
    (void)snprintf(row->dimension, sizeof(row->dimension), "rebase");
    dl_row_move_base(row, observed_main);
    (void)snprintf(row->detail, sizeof(row->detail),
                   "detected while queued on main %s: %s", observed_main,
                   paths);
    dl_log_path(d, row);
    dl_log(row, "rebase conflict: ");
    dl_log(row, row->detail);
    dl_log(row, "\n");
    return dl_commit_row(d, row, true);
}

/* A row this beat replayed, and whether its verdict settled. */
struct dl_precheck_seen {
    long long seq;
    char tip[80];
    char stack_base[80];
    long long stack_cuts;
    bool settled;
};

/* Fold one verdict into the row as it now stands: a settled verdict marks
 * the row checked for this main; an uncertain one counts against this main
 * only, and the attempt that reaches DL_PRECHECK_TRIES is logged once, as
 * the last word on this row until main moves. */
static void dl_precheck_record(const struct dl_dirs *d, struct dl_row *row,
                               const struct dl_precheck_seen *s,
                               const char *observed_main)
{
    char why[160];
    row->stack_base[0] = '\0'; row->stack_cuts = 0;
    if (s->settled) {
        (void)snprintf(row->stack_base, sizeof(row->stack_base), "%s", s->stack_base);
        row->stack_cuts = s->stack_cuts;
        (void)snprintf(row->prechecked, sizeof(row->prechecked), "%s",
                       observed_main);
        row->uncertain_main[0] = '\0';
        row->uncertain_tries = 0;
        return;
    }
    if (strcmp(row->uncertain_main, observed_main) != 0) {
        (void)snprintf(row->uncertain_main, sizeof(row->uncertain_main), "%s",
                       observed_main);
        row->uncertain_tries = 0;
    }
    if (row->uncertain_tries >= DL_PRECHECK_TRIES)
        return;
    if (++row->uncertain_tries < DL_PRECHECK_TRIES)
        return;
    (void)snprintf(why, sizeof(why),
                   "uncertain %d times on this main; not rechecked until "
                   "main moves, the real rebase decides",
                   DL_PRECHECK_TRIES);
    dl_precheck_note(d, row, observed_main, "left", why);
}

/* Record, under the row lock, what this beat learned about the rows in
 * `seen`. A row cancelled, started or rewritten since it was read is left
 * exactly as it now is. No mail: nothing about the request moved. */
static bool dl_precheck_mark(const struct dl_dirs *d, const char *observed_main,
                             const struct dl_precheck_seen *seen, size_t n)
{
    struct dl_row *rows = NULL;
    size_t nrows = 0;
    char qpath[4096 + 32];
    bool changed = false, ok = true;
    if (n == 0)
        return true;
    if (snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", d->land) >=
        (int)sizeof(qpath))
        return false;
    int lock = dl_rows_lock(d->land);
    if (lock < 0)
        return false;
    if (!dl_load_rows(qpath, &rows, &nrows, NULL, 0)) {
        dl_unlock(lock);
        return false;
    }
    for (size_t i = 0; i < nrows; i++) {
        for (size_t k = 0; k < n; k++) {
            if (rows[i].seq != seen[k].seq ||
                strcmp(rows[i].tip, seen[k].tip) != 0 ||
                strcmp(rows[i].state, "queued") != 0)
                continue;
            dl_precheck_record(d, &rows[i], &seen[k], observed_main);
            changed = true;
        }
    }
    if (changed)
        ok = dl_rewrite_rows(d->land, qpath, rows, nrows);
    free(rows);
    dl_unlock(lock);
    return ok;
}

struct dl_precheck_tally {
    struct dl_precheck_seen seen[DL_PRECHECK_ROWS];
    size_t nseen;
    size_t replayed;
    size_t conflicts;
    size_t uncertain;
    size_t unchecked;
};

/* Queued, not yet settled for this main, and not already left alone on
 * it after DL_PRECHECK_TRIES uncertain answers. A row bound to a train is
 * judged with its train, never replayed alone. */
static bool dl_precheck_due(const struct dl_row *row, const char *observed_main)
{
    if (strcmp(row->state, "queued") != 0 || row->proof_intent[0] ||
        strcmp(row->prechecked, observed_main) == 0)
        return false;
    return strcmp(row->uncertain_main, observed_main) != 0 ||
           row->uncertain_tries < DL_PRECHECK_TRIES;
}

/* Plan the beat once in pick order. Conflict commits can copy a changed live
 * hold into a snapshot row, so recomputing the order could revisit or skip it. */
size_t dl_precheck_plan(struct dl_row *rows, size_t n, const char *observed_main,
                        struct dl_row **order, size_t cap)
{
    size_t count = 0;
    for (size_t i = 0; i < n; i++) {
        if (!dl_precheck_due(&rows[i], observed_main))
            continue;
        size_t pos = 0;
        while (pos < count && !dl_pick_precedes(&rows[i], order[pos]))
            pos++;
        if (pos >= cap)
            continue;
        if (count < cap)
            count++;
        for (size_t j = count - 1; j > pos; j--)
            order[j] = order[j - 1];
        order[pos] = &rows[i];
    }
    return count;
}

static void dl_precheck_see(struct dl_precheck_tally *t,
                            const struct dl_row *row, bool settled)
{
    struct dl_precheck_seen *s = &t->seen[t->nseen++];
    s->seq = row->seq;
    (void)snprintf(s->tip, sizeof(s->tip), "%s", row->tip);
    (void)snprintf(s->stack_base, sizeof(s->stack_base), "%s", row->stack_base);
    s->stack_cuts = row->stack_cuts;
    s->settled = settled;
}

static void dl_precheck_one(struct dl_pc *pc, struct dl_row *row,
                            struct dl_precheck_tally *t)
{
    pc->why[0] = '\0';
    enum dl_precheck v = dl_precheck_row(pc, row);
    if (v == DL_PRECHECK_UNCERTAIN && pc->expired)
        (void)dl_precheck_uncertain(pc, "the beat's precheck deadline "
                                        "passed mid-replay");
    dl_precheck_note(pc->d, row, pc->main, dl_precheck_word(v), pc->why);
    if (v == DL_PRECHECK_UNCERTAIN) {
        t->uncertain++;
        dl_precheck_see(t, row, false);
        return;
    }
    if (v != DL_PRECHECK_CONFLICT) {
        dl_precheck_see(t, row, true);
        return;
    }
    if (dl_precheck_end(pc->d, row, pc->main, pc->why)) {
        t->conflicts++;
        return;
    }
    /* Not durably ended: stay unmarked so the next beat retries. */
    dl_precheck_note(pc->d, row, pc->main, "conflict not recorded",
                     "queue or outcome write failed; retrying next beat");
}

/* Replay due rows in landing order until the per-beat row cap or the
 * deadline; rows not reached stay exactly as they are. */
static void dl_precheck_walk(struct dl_pc *pc, struct dl_row *rows,
                             size_t nrows, struct dl_precheck_tally *t)
{
    struct dl_row *order[DL_PRECHECK_ROWS];
    size_t due = 0;
    char line[256];
    for (size_t i = 0; i < nrows; i++)
        due += dl_precheck_due(&rows[i], pc->main);
    size_t planned = dl_precheck_plan(rows, nrows, pc->main, order, DL_PRECHECK_ROWS);
    for (size_t i = 0; i < planned; i++) {
        if (dl_pc_expired(pc))
            break;
        t->replayed++;
        dl_precheck_one(pc, order[i], t);
    }
    t->unchecked = due - t->replayed;
    if (!pc->expired || t->unchecked == 0)
        return;
    (void)snprintf(line, sizeof(line),
                   "precheck stopped at the beat deadline: %zu due row(s) "
                   "left for the next beat\n", t->unchecked);
    dl_precheck_log(pc->d, line);
}

static bool dl_precheck_inflight(const struct dl_row *rows, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (strcmp(rows[i].state, "inflight") == 0)
            return true;
    return false;
}

static void dl_precheck_reply(struct zcl_command_reply *reply,
                              const struct dl_precheck_tally *t)
{
    (void)json_push_kv_int(&reply->data, "queued_prechecked",
                           (long long)t->replayed);
    (void)json_push_kv_int(&reply->data, "queued_conflicts",
                           (long long)t->conflicts);
    (void)json_push_kv_int(&reply->data, "queued_uncertain",
                           (long long)t->uncertain);
    (void)json_push_kv_int(&reply->data, "queued_unchecked",
                           (long long)t->unchecked);
}

/* The queue, when there is anything to check: a fresh observation of
 * main, a landing object store, and a row in flight. */
static bool dl_precheck_load(const struct dl_dirs *d, const char *observed_main,
                             struct dl_row **rows, size_t *nrows)
{
    char qpath[4096 + 32];
    /* No fresh observation (the beat already replied why) or no landing
     * object store: there is nothing to replay onto. */
    if (!dl_sha_ok(observed_main) || !dl_wt_ready(d->wt))
        return false;
    if (snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", d->land) >=
            (int)sizeof(qpath) ||
        !dl_load_rows(qpath, rows, nrows, NULL, 0)) {
        dl_precheck_log(d, "precheck skipped: cannot read queue.jsonl\n");
        return false;
    }
    if (dl_precheck_inflight(*rows, *nrows))
        return true;
    free(*rows);
    *rows = NULL;
    return false;
}

/* The beat's last act: replay the queued rows due a check onto the main
 * this beat observed, while a row is in flight. Reports what it did in
 * the step reply beside the in-flight row's own state. */
[[maybe_unused]] static void dl_precheck_queued(const struct dl_dirs *d,
                                                const char *observed_main,
                                                struct zcl_command_reply *reply)
{
    struct dl_row *rows = NULL;
    size_t nrows = 0;
    struct dl_precheck_tally t = { .nseen = 0 };
    if (!dl_precheck_load(d, observed_main, &rows, &nrows))
        return;
    struct dl_pc *pc = (struct dl_pc *)zcl_malloc(sizeof(*pc),
                                                  "dev.land.precheck");
    char *buf = (char *)zcl_malloc(DL_GIT_CAP, "dev.land.precheck");
    if (!pc || !buf) {
        dl_precheck_log(d, "precheck skipped: out of memory for the "
                           "git capture\n");
        free(pc);
        free(buf);
        free(rows);
        return;
    }
    *pc = (struct dl_pc){ .d = d, .main = observed_main, .buf = buf,
                          .cap = DL_GIT_CAP,
                          .deadline = platform_time_monotonic_ms() +
                                      dl_precheck_budget_ms() };
    if (!dl_pc_setup(pc)) {
        dl_precheck_log(d, "precheck skipped: cannot resolve the landing "
                           "git dir or make its scratch directory\n");
        free(buf);
        free(pc);
        free(rows);
        return;
    }
    dl_precheck_walk(pc, rows, nrows, &t);
    dl_pc_sweep(pc);
    free(buf);
    free(pc);
    if (!dl_precheck_mark(d, observed_main, t.seen, t.nseen)) {
        for (size_t k = 0; k < t.nseen; k++) {
            char line[320];
            (void)snprintf(line, sizeof(line),
                           "seq=%lld tip=%s main=%s result not recorded: "
                           "queue rewrite failed; rechecking next beat\n",
                           t.seen[k].seq, t.seen[k].tip, observed_main);
            dl_precheck_log(d, line);
        }
    }
    dl_precheck_reply(reply, &t);
    free(rows);
}

/* A decision covers one boundary of a step.  The executor deliberately
 * checks scope both before and after fence/maintenance work; a snapshot
 * observer uses the same boundaries without performing those effects. */
enum dl_dispatch_stage { DL_DISPATCH_SCOPE, DL_DISPATCH_FENCE, DL_DISPATCH_ROW };
enum dl_dispatch_kind {
    DL_DISPATCH_CONTINUE, DL_DISPATCH_SCOPE_BLOCKED, DL_DISPATCH_FENCE_ERROR,
    DL_DISPATCH_FENCE_BLOCKED, DL_DISPATCH_FENCE_DRIVE, DL_DISPATCH_EMPTY,
    DL_DISPATCH_OUTCOME_ERROR, DL_DISPATCH_REPLAY, DL_DISPATCH_PREPARE,
    DL_DISPATCH_RESUME
};

struct dl_dispatch_input {
    enum dl_dispatch_stage stage;
    bool scoped, have, inflight, outcome_ok, terminal;
    long long requested, seq, anchor, replacement;
    int fence_rc, fence_stage;
};

static enum dl_dispatch_kind dl_dispatch_fence(const struct dl_dispatch_input *i)
{
    if (i->fence_rc < 0) return DL_DISPATCH_FENCE_ERROR;
    if (i->fence_rc != 1 || i->fence_stage >= 2) return DL_DISPATCH_CONTINUE;
    if (i->scoped && (i->anchor != i->requested || i->replacement != i->requested))
        return DL_DISPATCH_FENCE_BLOCKED;
    return DL_DISPATCH_FENCE_DRIVE;
}

static enum dl_dispatch_kind dl_dispatch_classify(const struct dl_dispatch_input *i)
{
    if (i->stage == DL_DISPATCH_SCOPE)
        return i->scoped && (!i->requested || !i->have || i->seq != i->requested)
            ? DL_DISPATCH_SCOPE_BLOCKED : DL_DISPATCH_CONTINUE;
    if (i->stage == DL_DISPATCH_FENCE) return dl_dispatch_fence(i);
    if (!i->have) return DL_DISPATCH_EMPTY;
    if (!i->outcome_ok) return DL_DISPATCH_OUTCOME_ERROR;
    if (i->terminal) return DL_DISPATCH_REPLAY;
    return i->inflight ? DL_DISPATCH_RESUME : DL_DISPATCH_PREPARE;
}

/* Return 1 after a durable terminal observation has been replayed, -1 on
 * malformed history, and 0 when this picked row still needs work. */
[[maybe_unused]] static int dl_step_terminal_replay(const struct dl_dirs *d,
                                   const struct dl_row *pick,
                                   struct zcl_command_reply *reply)
{
    struct dl_row prior;
    bool terminal_seen = false;
    long long high_water = 0;
    bool ok = dl_scan_outcomes(d, pick, &prior, &terminal_seen, &high_water);
    struct dl_dispatch_input input = { .stage = DL_DISPATCH_ROW, .have = true,
                                      .outcome_ok = ok, .terminal = terminal_seen };
    enum dl_dispatch_kind kind = dl_dispatch_classify(&input);
    if (kind == DL_DISPATCH_OUTCOME_ERROR) {
        dl_fail(reply, "QUEUE_READ_FAILED", "slot",
                "cannot reconcile a terminal outcome",
                "outcomes.jsonl unreadable or malformed");
        return -1;
    }
    if (kind != DL_DISPATCH_REPLAY) return 0;
    if (dl_commit_or_report(d, &prior, true, reply, prior.state))
        dl_step_reply(reply, &prior, prior.state);
    /* The step that wrote this outcome may have died, or failed to post
     * its close, before it could settle: close this host's window for the
     * row whose terminal state was just replayed (the caller unlocks). */
    dl_window_settle(d, &prior, reply);
    return 1;
}

bool dl_step_pick_row_in_wt(const char *wt, const struct dl_row *rows,
                            size_t nrows, struct dl_row *pick, bool *inflight)
{
    const struct dl_row *best = dl_pick_steer(wt, rows, nrows);
    *inflight = false;
    if (!best)
        return false;
    *pick = *best;
    *inflight = strcmp(best->state, "inflight") == 0;
    return true;
}

bool dl_step_pick_row(const struct dl_row *rows, size_t nrows,
                      struct dl_row *pick, bool *inflight)
{
    struct dl_dirs d;
    const char *wt = dl_dirs_resolve(&d, false) ? d.wt : NULL;
    return dl_step_pick_row_in_wt(wt, rows, nrows, pick, inflight);
}

#if defined(ZCL_TESTING) && !defined(_WIN32)
static int g_dl_pick_ready_fd = -1;
static int g_dl_pick_release_fd = -1;

void zcl_native_dev_land_test_pick_barrier(int ready_fd, int release_fd)
{
    g_dl_pick_ready_fd = ready_fd;
    g_dl_pick_release_fd = release_fd;
}

static bool dl_test_pick_barrier(void)
{
    if (g_dl_pick_ready_fd < 0 || g_dl_pick_release_fd < 0)
        return true;
    char marker = 'R';
    ssize_t n;
    do n = write(g_dl_pick_ready_fd, &marker, 1);
    while (n < 0 && errno == EINTR);
    if (n != 1) return false;
    do n = read(g_dl_pick_release_fd, &marker, 1);
    while (n < 0 && errno == EINTR);
    return n == 1 && marker == 'G';
}
#endif

/* A compound fence owns singleflight until BOTH outcomes are durably sealed.
 * The immutable anchor retains the old attempt history. A fenced disposition
 * says only that future base-CAS sends are disabled; historical acceptance
 * remains unknown. No ordinary refused/cancelled/successor path is involved. */
struct dl_fence {
    struct dl_row anchor, old, next;
    long long stage; /* 0: live, 1: paired settlement, 2: projected */
    bool dispatched;
    char observed[80], policy[65];
};

static bool dl_fence_anchor_same(const struct dl_row *a, const struct dl_row *b);

#define DL_FENCE_CAP (4u * DL_LINE_CAP)

#if !defined(_WIN32) || defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
static bool dl_fence_path(const struct dl_dirs *d, char path[4192])
{
    return snprintf(path, 4192, "%s/fence.jsonl", d->land) < 4192;
}
#endif

[[maybe_unused]] static bool dl_fence_prefix(const struct dl_fence *f, char *text, size_t *len)
{
    int written = snprintf(text, DL_FENCE_CAP,
        "{\"kind\":\"zcl.land.fence.v1\",\"stage\":%lld,\"dispatched\":%d,"
        "\"observed\":\"%s\",\"policy\":\"%s\"}\n",
        f->stage, f->dispatched ? 1 : 0, f->observed, f->policy);
    if (written <= 0 || written >= (int)DL_LINE_CAP) return false;
    *len = (size_t)written;
    const struct dl_row *rows[] = { &f->anchor, &f->old, &f->next };
    for (size_t i = 0; i < 3; ++i) {
        size_t n = 0;
        if (!dl_encode_row(rows[i], text + *len, DL_FENCE_CAP - *len, &n))
            return false;
        *len += n;
    }
    return true;
}

#if !defined(_WIN32)
static bool dl_fence_write(const struct dl_dirs *d, const struct dl_fence *f)
{
#if (defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)) && !defined(_WIN32)
    char path[4192], tmp[4192 + 8], signer_hex[65], signature_hex[129];
    char *text = zcl_malloc(DL_FENCE_CAP, "dev.land.fence");
    uint8_t signer[32], signature[64];
    const char *why = NULL;
    size_t len = 0;
    bool ok = text && dl_fence_path(d, path) &&
        snprintf(tmp, sizeof(tmp), "%s.tmp", path) < (int)sizeof(tmp) &&
        dl_fence_prefix(f, text, &len) &&
        zcl_dev_proof_signer_sign((const uint8_t *)text, len, signer,
                                   signature, &why);
    if (!ok) { free(text); return false; }
    zcl_hex_encode(signer, sizeof(signer), signer_hex);
    zcl_hex_encode(signature, sizeof(signature), signature_hex);
    int n = snprintf(text + len, DL_FENCE_CAP - len,
                      "{\"signer\":\"%s\",\"signature\":\"%s\"}\n",
                      signer_hex, signature_hex);
    if (n <= 0 || (size_t)n >= DL_FENCE_CAP - len) {
        free(text); return false;
    }
    len += (size_t)n;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW,
                   0600);
    FILE *stream = fd < 0 ? NULL : fdopen(fd, "wb");
    if (!stream) { if (fd >= 0) (void)close(fd); free(text); return false; }
    ok = fwrite(text, 1, len, stream) == len && dl_queue_file_flush(stream);
    if (fclose(stream) != 0) ok = false;
    free(text);
    return ok && rename(tmp, path) == 0 && dl_queue_parent_flush(d->land);
#else
    (void)d; (void)f;
    return false;
#endif
}
#endif

[[maybe_unused]] static bool dl_fence_header_decode(const char *line, struct dl_fence *f)
{
    char kind[64]; long long dispatched = 0;
    bool ok = dl_line_string(line, "kind", kind, sizeof(kind)).state == DL_STRING_FOUND &&
        strcmp(kind, "zcl.land.fence.v1") == 0 &&
        dl_line_int(line, "stage", &f->stage) && f->stage >= 0 && f->stage <= 2 &&
        dl_line_int(line, "dispatched", &dispatched) && (dispatched == 0 || dispatched == 1) &&
        dl_line_string(line, "observed", f->observed, sizeof(f->observed)).state == DL_STRING_FOUND && dl_sha_ok(f->observed) &&
        dl_line_string(line, "policy", f->policy, sizeof(f->policy)).state == DL_STRING_FOUND && dl_hex_ok(f->policy, 64);
    f->dispatched = dispatched != 0;
    return ok;
}

[[maybe_unused]] static bool dl_fence_rows_decode(char *const lines[5], struct dl_fence *f,
                                                   char signer[65], char signature[129])
{
    return dl_parse_row(lines[1], &f->anchor) && dl_parse_row(lines[2], &f->old) &&
        dl_parse_row(lines[3], &f->next) && dl_line_string(lines[4], "signer", signer, 65).state == DL_STRING_FOUND &&
        dl_line_string(lines[4], "signature", signature, 129).state == DL_STRING_FOUND;
}

[[maybe_unused]] static bool dl_fence_geometry_ok(const struct dl_fence *f)
{
    return f->old.seq == f->anchor.seq && f->next.seq > f->old.seq &&
        dl_fence_anchor_same(&f->old, &f->anchor) &&
        strcmp(f->anchor.state, "inflight") == 0 && strcmp(f->anchor.phase, "push") == 0 &&
        strcmp(f->old.base, f->next.base) == 0 && strcmp(f->old.tree, f->next.tree) == 0 &&
        strcmp(f->old.local, f->next.local) != 0 &&
        strcmp(f->old.publication_target, f->next.publication_target) == 0 &&
        f->next.fence_peer == f->old.seq;
}

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
static bool dl_fence_seal_ok(const char *text, size_t len,
                              const char *signer_hex, const char *signature_hex)
{
    uint8_t signer[32], signature[64]; const char *why = NULL;
    return zcl_hex_decode_lower(signer_hex, signer, sizeof(signer)) &&
        zcl_hex_decode_lower(signature_hex, signature, sizeof(signature)) &&
        zcl_dev_proof_signer_verify((const uint8_t *)text, len, signer, signature, &why);
}
#endif

/* 0 absent, 1 verified, -1 corrupt/unavailable. A torn record is a block. */
static int dl_fence_read(const struct dl_dirs *d, struct dl_fence *f)
{
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
    char path[4192], signer_hex[65], signature_hex[129];
    char *text = zcl_malloc(DL_FENCE_CAP, "dev.land.fence.read");
    size_t len = 0;
    if (!text || !dl_fence_path(d, path)) { free(text); return -1; }
    if (!dl_read_file(path, text, DL_FENCE_CAP, &len)) {
        int rc = errno == ENOENT ? 0 : -1; free(text); return rc;
    }
    char *lines[5], *cursor = text; size_t signed_len = 0; bool ok = true;
    for (size_t i = 0; i < 5; ++i) {
        lines[i] = cursor;
        char *end = strchr(cursor, '\n');
        if (!end) { ok = false; break; }
        if (i == 4) signed_len = (size_t)(cursor - text);
        *end = '\0'; cursor = end + 1;
    }
    memset(f, 0, sizeof(*f));
    ok = ok && *cursor == '\0' && dl_fence_header_decode(lines[0], f) &&
        dl_fence_rows_decode(lines, f, signer_hex, signature_hex) && dl_fence_geometry_ok(f);
    if (ok) {
        /* Restore the exact sealed bytes, never a re-encoding. */
        for (size_t i = 0; i < 4; ++i) lines[i][strlen(lines[i])] = '\n';
        ok = dl_fence_seal_ok(text, signed_len, signer_hex, signature_hex);
    }
    free(text); return ok ? 1 : -1;
#else
    (void)d; (void)f; return 0;
#endif
}

static bool dl_fence_reserve(const struct dl_dirs *d, long long *seq)
{
    struct dl_fence *f = zcl_malloc(sizeof(*f), "dev.land.fence.reserve");
    if (!f) return false;
    int rc = dl_fence_read(d, f);
    bool ok = rc >= 0 && (rc == 0 || f->next.seq < LLONG_MAX);
    if (ok && rc == 1 && *seq <= f->next.seq) *seq = f->next.seq + 1;
    free(f);
    return ok;
}

bool dl_fence_blocks(const struct dl_dirs *d, long long seq)
{
    struct dl_fence *f = zcl_malloc(sizeof(*f), "dev.land.fence.block");
    if (!f) return true;
    int rc = dl_fence_read(d, f);
    bool blocked = rc < 0 || (rc == 1 && f->stage < 2 &&
        (seq == 0 || seq == f->old.seq || seq == f->next.seq));
    free(f);
    return blocked;
}

#if !defined(_WIN32)
static bool dl_fence_repo_byte(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
}

static bool dl_fence_repo_name_ok(const char *name)
{
    size_t length = strlen(name); unsigned slashes = 0;
    for (size_t i = 0; i < length; ++i) {
        if (name[i] == '/') {
            ++slashes;
            if (i == 0 || i + 1 == length) return false;
        } else if (!dl_fence_repo_byte(name[i])) return false;
    }
    return slashes == 1;
}

static bool dl_fence_origin_repo(const char *origin, char name[256])
{
    const char *repository = NULL;
    if (strncmp(origin, "git@github.com:", 15) == 0) repository = origin + 15;
    if (strncmp(origin, "https://github.com/", 19) == 0) repository = origin + 19;
    if (!repository || strlen(repository) >= 256) return false;
    (void)snprintf(name, 256, "%s", repository);
    size_t length = strlen(name);
    if (length > 4 && strcmp(name + length - 4, ".git") == 0) name[length - 4] = '\0';
    return dl_fence_repo_name_ok(name);
}

static bool dl_fence_policy_json(const char *bytes, size_t len, char digest[65])
{
    struct json_value policy; json_init(&policy);
    bool ok = json_read(&policy, bytes, len) && policy.type == JSON_OBJ;
    const char *keys[] = { "allow_force_pushes", "allow_deletions", "enforce_admins" };
    for (size_t i = 0; ok && i < 3; ++i) {
        const struct json_value *object = json_get(&policy, keys[i]);
        const struct json_value *enabled = object ? json_get(object, "enabled") : NULL;
        ok = enabled && enabled->type == JSON_BOOL && json_get_bool(enabled) == (i == 2);
    }
    if (ok) {
        struct sha256_ctx hash; uint8_t raw[32];
        sha256_init(&hash); sha256_write(&hash, (const uint8_t *)bytes, len);
        sha256_finalize(&hash, raw); zcl_hex_encode(raw, sizeof(raw), digest);
    }
    json_free(&policy); return ok;
}

static bool dl_fence_policy_fetch(const char *endpoint, char digest[65])
{
    char bytes[32768];
    const char *argv[] = { "gh", "api", "--hostname", "github.com", endpoint, NULL };
    struct zcl_spawn_binary_observation o = {0};
    (void)zcl_spawn_capture_binary(argv, bytes, sizeof(bytes), 10000, &o);
    return o.exit_observed && o.exit_code == 0 && o.eof && !o.overflow && !o.timed_out &&
        dl_fence_policy_json(bytes, o.output_len, digest);
}
#endif

/* Current enforced-admin main protection grants prospective fencing only;
 * multiple effective receivers and unsupported servers are refused. */
#if !defined(_WIN32)
static bool dl_fence_policy(const struct dl_dirs *d, char digest[65])
{
#if defined(ZCL_TESTING)
    const char *fixture = getenv("ZCL_LAND_TEST_FENCE_POLICY");
    if (fixture && getenv("ZCL_DEVLOOP_TEST_PROCESS")) {
        if (strcmp(fixture, "monotonic") != 0) return false;
        memset(digest, 'a', 64); digest[64] = '\0'; return true;
    }
#endif
    char origin[4096], name[256], endpoint[512];
    if (!dl_single_origin_url(d->wt, true, origin, sizeof(origin)) ||
        !dl_fence_origin_repo(origin, name) || snprintf(endpoint, sizeof(endpoint),
            "repos/%s/branches/main/protection", name) >= (int)sizeof(endpoint)) return false;
    return dl_fence_policy_fetch(endpoint, digest);
}

static int dl_fence_ancestor(const struct dl_dirs *d, const char *head,
                              const char *remote)
{
    char output[512];
    const char *args[] = { "--no-replace-objects", "merge-base", "--is-ancestor",
                           head, remote, NULL };
    return dl_git(d->wt, args, output, sizeof(output), DL_GIT_TIMEOUT_MS);
}

static bool dl_fence_linear_range(const struct dl_dirs *d, const char *range)
{
    const char *argv[] = { "git", "-C", d->wt, "--no-replace-objects", "rev-list",
                           "--min-parents=2", range, NULL };
    char merges[256]; struct zcl_spawn_binary_observation o = {0};
    (void)zcl_spawn_capture_binary(argv, merges, sizeof(merges), DL_GIT_TIMEOUT_MS, &o);
    return o.exit_observed && o.exit_code == 0 && !o.overflow && o.eof &&
        !o.timed_out && o.output_len == 0;
}

static bool dl_fence_all_signed(const struct dl_dirs *d, const struct dl_row *row)
{
    char range[176], signatures[65536];
    if (snprintf(range, sizeof(range), "%s..%s", row->base, row->local) >=
        (int)sizeof(range)) return false;
    if (!dl_fence_linear_range(d, range)) return false;
    const char *argv[] = { "git", "-C", d->wt, "--no-replace-objects", "log",
                           "--format=%G?", range, NULL };
    struct zcl_spawn_binary_observation o = {0};
    (void)zcl_spawn_capture_binary(argv, signatures, sizeof(signatures),
                                   DL_GIT_TIMEOUT_MS, &o);
    if (!o.exit_observed || o.exit_code != 0 || o.overflow || !o.eof ||
        o.timed_out || !o.output_len || o.output_len % 2) return false;
    for (size_t i = 0; i < o.output_len; i += 2)
        if (signatures[i] != 'G' || signatures[i + 1] != '\n') return false;
    return true;
}
#endif

static bool dl_fence_publication_same(const struct dl_row *a, const struct dl_row *b)
{
    return strcmp(a->publication_target, b->publication_target) == 0 &&
        strcmp(a->publication_proof, b->publication_proof) == 0 &&
        strcmp(a->publication_bundle, b->publication_bundle) == 0 &&
        strcmp(a->publication_signer, b->publication_signer) == 0;
}

static bool dl_fence_anchor_same(const struct dl_row *a, const struct dl_row *b)
{
    return dl_push_pair_same(a, b) && a->attempt == b->attempt &&
        a->seq == b->seq && a->priority_seq == b->priority_seq && a->started == b->started &&
        a->push_diagnostic_pending == b->push_diagnostic_pending &&
        strcmp(a->ts, b->ts) == 0 && strcmp(a->worktree, b->worktree) == 0 &&
        strcmp(a->tip, b->tip) == 0 && strcmp(a->tree, b->tree) == 0 &&
        strcmp(a->note, b->note) == 0 &&
        dl_fence_publication_same(a, b) &&
        strcmp(a->proof_intent, b->proof_intent) == 0;
}

#if !defined(_WIN32)
static bool dl_fence_current_anchor(const struct dl_dirs *d, const struct dl_fence *f)
{
    char path[4192];
    struct dl_row *rows = NULL;
    size_t count = 0;
    if (snprintf(path, sizeof(path), "%s/queue.jsonl", d->land) >= (int)sizeof(path))
        return false;
    int lock = dl_rows_lock(d->land);
    if (lock < 0) return false;
    bool ok = dl_load_rows(path, &rows, &count, NULL, 0), found = false;
    for (size_t i = 0; ok && i < count; ++i) {
        if (rows[i].seq == f->anchor.seq) {
            found = true; ok = dl_fence_anchor_same(&rows[i], &f->anchor);
        }
        if (rows[i].seq == f->next.seq) ok = false;
    }
    if (ok && !found && f->stage == 1) {
        bool old_seen = false, new_seen = false; long long high_water = 0;
        ok = dl_scan_outcomes(d, &f->old, NULL, &old_seen, &high_water) &&
            dl_scan_outcomes(d, &f->next, NULL, &new_seen, &high_water) && old_seen && new_seen;
    } else if (!found) ok = false;
    free(rows); dl_unlock(lock);
    return ok;
}

static void dl_fence_test_crash(const char *point)
{
#if defined(ZCL_TESTING) && !defined(_WIN32)
    const char *wanted = getenv("ZCL_LAND_TEST_FENCE_CRASH");
    if (wanted && getenv("ZCL_DEVLOOP_TEST_PROCESS") && strcmp(wanted, point) == 0)
        _exit(87);
#else
    (void)point;
#endif
}

static bool dl_fence_row_equal(const struct dl_row *a, const struct dl_row *b)
{
    char *left = zcl_malloc(DL_LINE_CAP, "dev.land.fence.equal.left");
    char *right = zcl_malloc(DL_LINE_CAP, "dev.land.fence.equal.right");
    size_t left_len = 0, right_len = 0;
    bool equal = left && right && dl_encode_row(a, left, DL_LINE_CAP, &left_len) &&
        dl_encode_row(b, right, DL_LINE_CAP, &right_len) && left_len == right_len &&
        memcmp(left, right, left_len) == 0;
    free(left); free(right); return equal;
}
#endif

/* Unlike ordinary historical lookup, paired replay must never substitute a
 * loosely matching terminal row for the sealed journal's intended outcome. */
#if !defined(_WIN32)
static bool dl_fence_record_outcome(const struct dl_dirs *d, struct dl_row *row)
{
    struct dl_row prior; bool present = false; long long high_water = 0;
    if (!dl_scan_outcomes(d, row, &prior, &present, &high_water)) return false;
    if (present) {
        struct dl_row expected = *row;
        /* The first projection may observe time after journal sealing. */
        if (!expected.terminal_recorded_at) expected.terminal_recorded_at = prior.terminal_recorded_at;
        expected.train_width = prior.train_width;
        if (!dl_fence_row_equal(&expected, &prior)) return false;
        *row = prior;
        return dl_outbox(d, row, "outcome");
    }
    return dl_record_outcome(d, row);
}

static bool dl_fence_outcomes_project(const struct dl_dirs *d, struct dl_fence *f)
{
    struct dl_row *winner = strcmp(f->old.state, "landed") == 0 ? &f->old : &f->next;
    struct dl_row *loser = winner == &f->old ? &f->next : &f->old;
    if (strcmp(winner->state, "landed") || strcmp(loser->state, "fenced") ||
        !dl_publication_receipt_verify(winner) || !dl_fence_record_outcome(d, &f->old))
        return false;
    dl_fence_test_crash("old_projection");
    return dl_fence_record_outcome(d, &f->next);
}
#endif

/* Paired sealed journal precedes any terminal projection. Both outcome appends
 * and the single whole-queue rewrite are replayable while step.lock stays held.
 * A failed/one-sided projection cannot release singleflight. */
#if !defined(_WIN32)
static bool dl_fence_project(const struct dl_dirs *d, struct dl_fence *f)
{
    char qpath[4192];
    struct dl_row *rows = NULL;
    size_t count = 0, kept = 0;
    if (f->stage != 1 || snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", d->land) >=
        (int)sizeof(qpath)) return false;
    int lock = dl_rows_lock(d->land);
    if (lock < 0) return false;
    bool ok = dl_load_rows(qpath, &rows, &count, NULL, 0);
    for (size_t i = 0; ok && i < count; ++i) {
        if (rows[i].seq == f->anchor.seq) {
            ok = dl_fence_anchor_same(&rows[i], &f->anchor);
            continue;
        }
        if (rows[i].seq == f->next.seq) { ok = false; break; }
        rows[kept++] = rows[i];
    }
    ok = ok && dl_fence_outcomes_project(d, f) &&
        dl_rewrite_rows(d->land, qpath, rows, kept);
    free(rows);
    if (ok) { f->stage = 2; ok = dl_fence_write(d, f); }
    dl_unlock(lock);
    return ok;
}

static void dl_fence_blocked(struct zcl_command_reply *reply, const char *code,
                              const struct dl_fence *f)
{
    dl_fail(reply, code, "fence_replace",
             "paired fence retained; no ordinary settlement or queue advancement",
             f ? f->observed : "fence.jsonl unavailable");
    if (f) {
        (void)json_push_kv_int(&reply->data, "old_seq", f->anchor.seq);
        (void)json_push_kv_int(&reply->data, "replacement_seq", f->next.seq);
        (void)json_push_kv_str(&reply->data, "historical_git_acceptance", "unknown");
    }
}

static bool dl_fence_hooks_admitted(const char *wt)
{
    if (!dl_wt_hooks_ready(wt) || !dl_wt_hooks_fresh(wt)) return false;
#if defined(ZCL_TESTING)
    const char *fixture = dl_hooks_stub_dir();
    if (fixture && getenv("ZCL_DEVLOOP_TEST_PROCESS") && dl_stub()) {
        char configured[4096];
        const char *get[] = { "config", "--worktree", "--get", "core.hooksPath", NULL };
        if (dl_git(wt, get, configured, sizeof(configured), 10000) != 0) return false;
        dl_trim(configured);
        return strcmp(configured, fixture) == 0;
    }
#endif
    /* The normal canonical gate validates hook identity, scripts and freshness.
     * No installation/repair is authorized by this check-only fence route. */
    const char *argv[] = { "make", "-C", wt, "check-git-hooks-installed", NULL };
    char output[8192]; bool timeout = false;
    return zcl_spawn_capture_merged_observed(argv, output, sizeof(output),
                                             DL_GIT_TIMEOUT_MS, &timeout) == 0 && !timeout;
}

static bool dl_fence_identity_ok(const struct dl_dirs *d,
                                  const struct dl_dirs *next_dirs, const struct dl_fence *f)
{
    return dl_fence_current_anchor(d, f) && dl_publication_verify(d, &f->anchor) &&
        dl_publication_verify(next_dirs, &f->next) && dl_fence_all_signed(next_dirs, &f->next) &&
        dl_fence_hooks_admitted(next_dirs->wt);
}

static bool dl_fence_observation_ok(const struct dl_dirs *next_dirs, const struct dl_fence *f,
                                     const char *observed, int old_contains, int new_contains)
{
    return (old_contains == 0 || old_contains == 1) &&
        (new_contains == 0 || new_contains == 1) &&
        !(old_contains == 0 && new_contains == 0) &&
        dl_fence_ancestor(next_dirs, f->observed, observed) == 0;
}

static void dl_fence_replay(const struct dl_dirs *d, struct dl_fence *f,
                             int old_contains, int new_contains, struct zcl_command_reply *reply)
{
    bool matches = (old_contains == 0 && strcmp(f->old.state, "landed") == 0) ||
        (new_contains == 0 && strcmp(f->next.state, "landed") == 0);
    if (!matches) dl_fence_blocked(reply, "FENCE_OBSERVATION_INCONSISTENT", f);
    else if (!dl_fence_project(d, f)) dl_fence_blocked(reply, "FENCE_PROJECT_PENDING", f);
    else dl_step_reply(reply, &f->next, f->next.state);
}

static void dl_fence_settle(const struct dl_dirs *d, const struct dl_dirs *next_dirs,
                             struct dl_fence *f, int old_contains, struct zcl_command_reply *reply)
{
    char policy[65];
        struct dl_row *winner = old_contains == 0 ? &f->old : &f->next;
        struct dl_row *loser = old_contains == 0 ? &f->next : &f->old;
        const struct dl_dirs *winner_dirs = old_contains == 0 ? d : next_dirs;
        if (!dl_publication_remote_observe(winner_dirs, winner,
                winner->remote_tip, winner->remote_source) ||
            strcmp(winner->remote_tip, f->observed) != 0 ||
            !dl_publication_receipt_seal(winner) ||
            !dl_publication_receipt_verify(winner) ||
            !dl_fence_policy(next_dirs, policy)) {
            dl_fence_blocked(reply, "FENCE_WINNER_RECEIPT_UNAVAILABLE", f); return;
        }
        (void)snprintf(winner->state, sizeof(winner->state), "landed");
        (void)snprintf(winner->pushed, sizeof(winner->pushed), "%s", winner->local);
        winner->phase[0] = '\0';
        (void)snprintf(loser->state, sizeof(loser->state), "fenced");
        /* Retain phase, attempts, pair and intent on the losing checkpoint. */
        loser->fence_peer = winner->seq;
        winner->fence_peer = loser->seq;
        /* Project exactly the sealed observations, including after a crash. */
        dl_life_finish(winner, NULL);
        dl_life_finish(loser, NULL);
        f->stage = 1;
        if (!dl_fence_write(d, f)) {
            dl_fence_blocked(reply, "FENCE_PROJECT_PENDING", f); return;
        }
        dl_fence_test_crash("paired");
        if (!dl_fence_project(d, f)) {
            dl_fence_blocked(reply, "FENCE_PROJECT_PENDING", f); return;
        }
        dl_step_reply(reply, &f->next, f->next.state);
        return;
}

static bool dl_fence_checkout_send_ok(const struct dl_dirs *d, const struct dl_dirs *next_dirs,
                                      struct dl_fence *f, struct zcl_command_reply *reply)
{
    char current[80], output[1024];
    const char *clean[] = { "status", "--porcelain", "--untracked-files=no", NULL };
    if (dl_submit_tip_resolve(next_dirs->wt, "HEAD", current, reply) &&
        strcmp(current, f->next.local) == 0 &&
        dl_git(next_dirs->wt, clean, output, sizeof(output), 10000) == 0 && !output[0] &&
        dl_fence_hooks_admitted(next_dirs->wt)) return true;
    /* No Git send occurred. Retain the fence for independent reconciliation. */
    f->next.push_diagnostic_pending = false;
    if (!dl_fence_write(d, f)) {
        dl_fence_blocked(reply, "FENCE_DISPATCH_PERSIST_FAILED", f); return false;
    }
    dl_fence_blocked(reply, "FENCE_WORKTREE_INVALID", f);
    return false;
}

static void dl_fence_send(const struct dl_dirs *d, const struct dl_dirs *next_dirs,
                           struct dl_fence *f, struct zcl_command_reply *reply)
{
    if (f->next.push_diagnostic_pending ||
        (f->dispatched && f->next.attempt >= DL_ATTEMPT_MAX)) {
        dl_fence_blocked(reply, "FENCE_PUSH_OUTCOME_UNKNOWN", f); return;
    }
    if (f->dispatched) dl_retry(&f->next, "push", true);
    f->dispatched = true;
    f->next.push_diagnostic_pending = true;
    if (!dl_fence_write(d, f)) {
        dl_fence_blocked(reply, "FENCE_DISPATCH_PERSIST_FAILED", f); return;
    }
    dl_fence_test_crash("before_dispatch");
#if defined(ZCL_TESTING) && !defined(_WIN32)
    if (!dl_test_pick_barrier()) {
        dl_fence_blocked(reply, "FENCE_PUSH_OUTCOME_UNKNOWN", f); return;
    }
#endif
    if (!dl_fence_checkout_send_ok(d, next_dirs, f, reply)) return;
    char *output = zcl_malloc(DL_GIT_CAP, "dev.land.fence.push");
    if (!output) { dl_fence_blocked(reply, "FENCE_PUSH_OUTCOME_UNKNOWN", f); return; }
    bool recorded = false;
    (void)dl_push_proven_pair(next_dirs, &f->next, output, DL_GIT_CAP, &recorded);
    free(output);
    dl_fence_test_crash("after_dispatch");
    if (recorded) {
        f->next.push_diagnostic_pending = false;
        if (!dl_fence_write(d, f)) {
            dl_fence_blocked(reply, "FENCE_DIAGNOSTIC_PERSIST_FAILED", f); return;
        }
    }
    /* One send per call, even with missing diagnostics. Next beat observes. */
    dl_fence_blocked(reply, "FENCE_PUSH_OUTCOME_UNKNOWN", f);
}
#endif

#if !defined(_WIN32)
/* One ancestry probe's verdict: git answers 0 (ancestor) or 1 (not); any
 * other result is an error, e.g. an object missing from the checkout. */
static const char *dl_fence_probe_word(int rc, char buf[24])
{
    if (rc == 0) return "ancestor";
    if (rc == 1) return "not_ancestor";
    (void)snprintf(buf, 24, "error_rc_%d", rc);
    return buf;
}

/* FENCE_OBSERVATION_INCONSISTENT with the evidence naming which probe
 * errored or disagreed, not only the observed sha. */
static void dl_fence_inconsistent(const struct dl_dirs *next_dirs, const struct dl_fence *f,
                                   const char *observed, int old_contains, int new_contains,
                                   struct zcl_command_reply *reply)
{
    char a[24], b[24], c[24], evidence[256];
    int chain = dl_fence_ancestor(next_dirs, f->observed, observed);
    dl_fence_blocked(reply, "FENCE_OBSERVATION_INCONSISTENT", f);
    (void)snprintf(evidence, sizeof(evidence),
                   "observed=%.12s old_head=%.12s probe=%s new_tip=%.12s probe=%s "
                   "prior_observed=%.12s probe=%s",
                   observed, f->anchor.local, dl_fence_probe_word(old_contains, a),
                   f->next.local, dl_fence_probe_word(new_contains, b),
                   f->observed, dl_fence_probe_word(chain, c));
    (void)snprintf(reply->error.evidence, sizeof(reply->error.evidence), "%s", evidence);
}

/* Caller holds step.lock. Definitive answers for both heads precede settlement. */
static void dl_fence_drive(const struct dl_dirs *d, struct dl_fence *f,
                            struct zcl_command_reply *reply)
{
    struct dl_dirs next_dirs = *d;
    (void)snprintf(next_dirs.wt, sizeof(next_dirs.wt), "%s", f->next.worktree);
    char policy[65], observed[80];
    if (!dl_fence_identity_ok(d, &next_dirs, f)) {
        dl_fence_blocked(reply, "FENCE_IDENTITY_INVALID", f); return;
    }
    if (!dl_fence_policy(&next_dirs, policy) || !dl_fetch_remote_main(next_dirs.wt, observed)) {
        dl_fence_blocked(reply, "FENCE_EVIDENCE_UNAVAILABLE", f); return;
    }
    int old_contains = dl_fence_ancestor(&next_dirs, f->anchor.local, observed);
    int new_contains = dl_fence_ancestor(&next_dirs, f->next.local, observed);
    if (!dl_fence_observation_ok(&next_dirs, f, observed, old_contains, new_contains)) {
        dl_fence_inconsistent(&next_dirs, f, observed, old_contains, new_contains, reply);
        return;
    }
    if (f->stage == 1) {
        dl_fence_replay(d, f, old_contains, new_contains, reply); return;
    }
    (void)snprintf(f->observed, sizeof(f->observed), "%s", observed);
    (void)snprintf(f->policy, sizeof(f->policy), "%s", policy);
    if (old_contains == 0 || new_contains == 0) {
        dl_fence_settle(d, &next_dirs, f, old_contains, reply); return;
    }
    if (strcmp(observed, f->anchor.base) != 0) {
        (void)dl_fence_write(d, f);
        dl_fence_blocked(reply, "FENCE_NO_VERIFIED_WINNER", f); return;
    }
    dl_fence_send(d, &next_dirs, f, reply);
}

static bool dl_drive_scope_blocked(struct zcl_command_reply *reply,
                                    long long requested, long long blocking)
{
    char evidence[128];
    (void)snprintf(evidence, sizeof(evidence),
                   "requested_seq=%lld blocking_seq=%lld", requested, blocking);
    dl_fail(reply, "DRIVE_ROW_BLOCKED", "drive",
            "the named row cannot be driven by this queue step",
            evidence);
    return false;
}

static bool dl_step_scope_pick(const struct zcl_command_request *req,
                                struct zcl_command_reply *reply,
                                bool have, const struct dl_row *pick)
{
    long long seq = 0;
    bool scoped = json_get(req->input, "seq") != NULL;
    if (scoped && !dl_seq_in(req, &seq))
        return dl_drive_scope_blocked(reply, 0, 0);
    struct dl_dispatch_input input = { .stage = DL_DISPATCH_SCOPE,
        .scoped = scoped, .requested = seq, .have = have,
        .seq = have ? pick->seq : 0 };
    return dl_dispatch_classify(&input) == DL_DISPATCH_CONTINUE ? true :
           dl_drive_scope_blocked(reply, seq, have ? pick->seq : 0);
}

[[maybe_unused]] static bool dl_step_scope(const struct zcl_command_request *req,
                                            struct zcl_command_reply *reply,
                                            const char *qpath)
{
    if (!json_get(req->input, "seq"))
        return true;
    struct dl_row *rows = NULL, pick = {0};
    size_t count = 0;
    bool inflight = false;
    char why[128] = {0};
    if (!dl_load_rows(qpath, &rows, &count, why, sizeof(why))) {
        dl_fail(reply, "QUEUE_READ_FAILED", "drive", "cannot read the queue file",
                dl_reason_or_path(why, qpath));
        return false;
    }
    dlrb_preview_tend(rows, count);
    bool have = dl_step_pick_row(rows, count, &pick, &inflight);
    free(rows);
    return dl_step_scope_pick(req, reply, have, &pick);
}

static bool dl_fence_step(const struct dl_dirs *d, struct zcl_command_reply *reply,
                           long long requested)
{
    struct dl_fence *f = zcl_malloc(sizeof(*f), "dev.land.fence.step");
    if (!f) { dl_fence_blocked(reply, "FENCE_READ_FAILED", NULL); return true; }
    int rc = dl_fence_read(d, f);
    struct dl_dispatch_input input = { .stage = DL_DISPATCH_FENCE,
        .scoped = requested > 0, .requested = requested, .fence_rc = rc,
        .fence_stage = rc == 1 ? (int)f->stage : 0,
        .anchor = rc == 1 ? f->anchor.seq : 0,
        .replacement = rc == 1 ? f->next.seq : 0 };
    enum dl_dispatch_kind kind = dl_dispatch_classify(&input);
    bool handled = kind != DL_DISPATCH_CONTINUE;
    if (kind == DL_DISPATCH_FENCE_ERROR)
        dl_fence_blocked(reply, "FENCE_READ_FAILED", NULL);
    else if (kind == DL_DISPATCH_FENCE_BLOCKED)
        (void)dl_drive_scope_blocked(reply, requested,
            f->anchor.seq != requested ? f->anchor.seq : f->next.seq);
    else if (kind == DL_DISPATCH_FENCE_DRIVE) dl_fence_drive(d, f, reply);
    free(f);
    return handled;
}
#endif

#if !defined(_WIN32)
static bool dl_row_identity(const struct dl_row *pick, char hex[65]);
#if defined(__linux__) && (defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING))

/* Called under step.lock, before fence execution or any row transition.
 * Subsequent steps may evolve the row through the existing state machine. */
static bool dl_su_step_identity(const struct zcl_command_request *req,
    struct zcl_command_reply *reply, const char *qpath)
{
    if (!g_dl_su_expected_row[0]) return true;
    struct dl_row *rows = NULL, pick = {0};
    size_t count = 0;
    bool inflight = false;
    char hex[65];
    long long seq = 0;
    bool matches = dl_seq_in(req, &seq) &&
        dl_load_rows(qpath, &rows, &count, NULL, 0) &&
        dl_step_pick_row(rows, count, &pick, &inflight) && pick.seq == seq &&
        dl_row_identity(&pick, hex) && !strcmp(hex, g_dl_su_expected_row);
    free(rows);
    if (!matches) {
        dl_fail(reply, "SELFUPGRADE_TRIAL_REFUSED", "drive",
            "trial row changed before its first locked transition", qpath);
        return false;
    }
    g_dl_su_row_checked = true;
    return true;
}
#endif

static bool dl_step_enter(const struct zcl_command_request *req,
                           struct zcl_command_reply *reply,
                           const struct dl_dirs *d, const char *qpath)
{
#if defined(__linux__) && (defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING))
    if (!dl_su_step_identity(req, reply, qpath)) return false;
#endif
    if (!dl_step_scope(req, reply, qpath))
        return false;
    if (!dl_spec_width_store(d->land, dl_train_width())) {
        dl_fail(reply, "LAND_CONFIG_WRITE_FAILED", "slot",
                "cannot persist active train width", "land/config.json");
        return false;
    }
    if (dl_fence_step(d, reply, json_get_int(json_get(req->input, "seq"))))
        return false;
    if (!json_get(req->input, "seq"))
        dl_pool_sweep_and_log(d);
    /* Release cleared or expired parked rows before picking the next row. */
    return dlrb_tend_report(d, reply);
}

static void dl_step_queue_precheck(const struct zcl_command_request *req,
                                    const struct dl_dirs *d,
                                    const char *main,
                                    struct zcl_command_reply *reply)
{
    if (!json_get(req->input, "seq"))
        dl_precheck_queued(d, main, reply);
}

#endif

static void dl_step(const struct zcl_command_request *req,
                    struct zcl_command_reply *reply)
{
    (void)req;
#if defined(_WIN32)
    dl_fail(reply, "STEP_WINDOWS_UNAVAILABLE", "slot",
            "dev land step needs POSIX advisory locks",
            "run the landing loop on a POSIX host");
    return;
#else
    struct dl_dirs d;
    struct dl_row *rows = NULL;
    struct dl_row pick;
    size_t nrows = 0;
    char qpath[4096 + 32];
    bool have_inflight = false, have_row = false;
    int slot;
    if (!dl_dirs_make(&d)) {
        dl_state_dir_fail(reply, "slot", &d);
        return;
    }
    if (snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", d.land) >=
        (int)sizeof(qpath)) {
        dl_fail(reply, "QUEUE_READ_FAILED", "slot",
                "the queue path does not fit its buffer",
                "platform_state_root too long");
        return;
    }
    /* The queue's step lock, taken without blocking, before anything else
     * is read or touched, and held for the whole step below (rebase, lint,
     * proof request, status read, push) — never just the request. Released
     * on every exit path via dl_unlock(), including every early return
     * this function takes. */
    /* Every git checkout and rebase below fires the landing worktree's
     * armed post-* hooks. Their proof scheduling is for developer
     * checkouts whose HEAD is a person's commit; this step's transient
     * HEAD would enqueue doomed pairs (see notify_proof's comment), so
     * this one-shot process quiets them for its whole lifetime. The env
     * dies with the process; a developer's own hooks are unaffected. */
    (void)setenv("ZCL_LAND_HOOK_QUIET", "1", 1);
    slot = dl_step_lock(d.land);
    if (slot < 0) {
        dl_step_busy(reply, d.land);
        return;
    }
    if (!dl_step_enter(req, reply, &d, qpath)) {
        dl_unlock(slot);
        return;
    }
    char queue_why[128] = {0};
    if (!dl_load_rows(qpath, &rows, &nrows, queue_why,
                      sizeof(queue_why))) {
        dl_unlock(slot);
        dl_fail(reply, "QUEUE_READ_FAILED", "slot",
                "cannot read the queue file",
                dl_reason_or_path(queue_why, qpath));
        return;
    }
    memset(&pick, 0, sizeof(pick));
    have_row = dl_step_pick_row(rows, nrows, &pick, &have_inflight);
    free(rows);
    if (!dl_step_scope_pick(req, reply, have_row, &pick)) {
        dl_unlock(slot);
        return;
    }
    if (!have_row) {
        dl_step_reply(reply, NULL, "empty");
        dl_window_settle(&d, NULL, reply);
        dl_unlock(slot);
        return;
    }
    if (dl_step_terminal_replay(&d, &pick, reply) != 0) {
        dl_unlock(slot);
        return;
    }
#if defined(ZCL_TESTING)
    /* Test-only: a fixed, tiny window between picking a row here and
     * driving it below, so a test can race a concurrent cancel (which
     * takes the row lock, not this step lock) against this exact gap
     * deterministically instead of depending on process-scheduling luck.
     * Never read outside a test process. */
    {
        const char *ms = getenv("ZCL_LAND_TEST_PICK_DELAY_MS");
        if (ms && ms[0]) {
            long v = strtol(ms, NULL, 10);
            if (v > 0 && v < 5000) {
                struct timespec ts;
                ts.tv_sec = v / 1000;
                ts.tv_nsec = (v % 1000) * 1000000L;
                (void)nanosleep(&ts, NULL);
            }
        }
    }
#endif
#if defined(ZCL_TESTING) && !defined(_WIN32)
    if (!dl_test_pick_barrier()) {
        dl_unlock(slot);
        dl_fail(reply, "TEST_PICK_BARRIER_FAILED", "step",
                "the test integrator barrier did not complete", d.land);
        return;
    }
#endif
    char observed_main[80] = { 0 };
    struct dl_dispatch_input dispatch = { .stage = DL_DISPATCH_ROW,
        .have = true, .outcome_ok = true, .inflight = have_inflight };
    if (dl_dispatch_classify(&dispatch) == DL_DISPATCH_RESUME)
        dl_step_resume(&d, &pick, reply, observed_main);
    else
        dl_prepare(&d, &pick, reply, observed_main);
    dl_window_settle(&d, &pick, reply);
    /* Still under step.lock, after the driven row's own work: rows queued
     * behind a row in flight learn now whether this main left them
     * mergeable, not when they reach the head of the queue. */
    dl_step_queue_precheck(req, &d, observed_main, reply);
    dl_unlock(slot);
#endif
}

/* A read snapshot uses existing lock files only.  It never takes the
 * executor's exclusive ownership, and refuses a busy or missing lock. */
#if !defined(_WIN32)
static bool dl_snapshot_lock_same(int fd, const char *land, const char *name)
{
    char path[4192];
    struct stat fd_st, path_st;
    if (snprintf(path, sizeof(path), "%s/%s", land, name) >= (int)sizeof(path))
        return false;
    return fstat(fd, &fd_st) == 0 && S_ISREG(fd_st.st_mode) &&
        fd_st.st_uid == geteuid() && lstat(path, &path_st) == 0 &&
        fd_st.st_dev == path_st.st_dev && fd_st.st_ino == path_st.st_ino;
}

static int dl_snapshot_lock(const char *land, const char *name)
{
    char path[4192];
    if (snprintf(path, sizeof(path), "%s/%s", land, name) >= (int)sizeof(path))
        return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    if (flock(fd, LOCK_SH | LOCK_NB) != 0 ||
        !dl_snapshot_lock_same(fd, land, name)) {
        (void)close(fd);
        return -1;
    }
    return fd;
}

static const char *dl_dispatch_name(enum dl_dispatch_kind kind)
{
    switch (kind) {
    case DL_DISPATCH_SCOPE_BLOCKED: return "scope_blocked";
    case DL_DISPATCH_FENCE_BLOCKED: return "fence_scope_blocked";
    case DL_DISPATCH_FENCE_DRIVE: return "fence";
    case DL_DISPATCH_EMPTY: return "empty";
    case DL_DISPATCH_REPLAY: return "terminal_replay";
    case DL_DISPATCH_PREPARE: return "prepare";
    case DL_DISPATCH_RESUME: return "resume";
    default: return NULL;
    }
}

static bool dl_decision_pick(const struct dl_dirs *d, struct dl_row *pick,
                             bool *have, bool *inflight)
{
    char path[4192];
    struct dl_row *rows = NULL;
    size_t count = 0;
    if (snprintf(path, sizeof(path), "%s/queue.jsonl", d->land) >= (int)sizeof(path) ||
        !dl_load_rows(path, &rows, &count, NULL, 0)) return false;
    *have = dl_step_pick_row_in_wt(d->wt, rows, count, pick, inflight);
    free(rows);
    return true;
}

static enum dl_dispatch_kind dl_decision_snapshot(const struct dl_dirs *d,
    const struct zcl_command_request *req, struct dl_row *pick, bool *have)
{
    struct dl_row prior;
    struct dl_fence *f = NULL;
    bool inflight = false, terminal = false;
    long long requested = 0, high = 0;
    enum dl_dispatch_kind kind = DL_DISPATCH_OUTCOME_ERROR;
    bool scoped = json_get(req->input, "seq") != NULL;
    if (scoped && !dl_seq_in(req, &requested)) return DL_DISPATCH_SCOPE_BLOCKED;
    if (scoped && !dl_decision_pick(d, pick, have, &inflight)) return kind;
    struct dl_dispatch_input input = { .stage = DL_DISPATCH_SCOPE,
        .scoped = scoped, .requested = requested, .have = *have,
        .seq = *have ? pick->seq : 0 };
    kind = dl_dispatch_classify(&input);
    if (kind != DL_DISPATCH_CONTINUE) return kind;
    f = zcl_malloc(sizeof(*f), "dev.land.decision.fence");
    if (!f) return DL_DISPATCH_FENCE_ERROR;
    int rc = dl_fence_read(d, f);
    input = (struct dl_dispatch_input){ .stage = DL_DISPATCH_FENCE,
        .scoped = scoped, .requested = requested, .fence_rc = rc,
        .fence_stage = rc == 1 ? (int)f->stage : 0,
        .anchor = rc == 1 ? f->anchor.seq : 0,
        .replacement = rc == 1 ? f->next.seq : 0 };
    kind = dl_dispatch_classify(&input);
    free(f);
    if (kind != DL_DISPATCH_CONTINUE) return kind;
    if (!scoped && !dl_decision_pick(d, pick, have, &inflight))
        return DL_DISPATCH_OUTCOME_ERROR;
    bool ok = !*have || dl_scan_outcomes(d, pick, &prior, &terminal, &high);
    input = (struct dl_dispatch_input){ .stage = DL_DISPATCH_ROW,
        .have = *have, .inflight = inflight, .outcome_ok = ok, .terminal = terminal };
    return dl_dispatch_classify(&input);
}
#endif

/* Bind only the selected row, not the queue or a future execution plan.
 * Version the existing durable serialization rather than hashing padding or
 * introducing another row format. The final newline is part of the digest. */
static bool dl_row_identity(const struct dl_row *pick, char hex[65])
{
    static const char domain[] = "zcl.land.decision.row.v1\n";
    char wire[DL_LINE_CAP];
    unsigned char digest[32];
    size_t len = 0;
    struct sha3_256_ctx hash;
    if (!dl_encode_row(pick, wire, sizeof(wire), &len)) return false;
    sha3_256_init(&hash);
    sha3_256_write(&hash, (const unsigned char *)domain, sizeof(domain) - 1);
    sha3_256_write(&hash, (const unsigned char *)wire, len);
    sha3_256_finalize(&hash, digest);
    zcl_hex_encode(digest, sizeof(digest), hex);
    return true;
}

static bool dl_decision_row_identity(struct zcl_command_reply *reply,
                                     const struct dl_row *pick)
{
    char hex[65];
    if (!dl_row_identity(pick, hex)) return false;
    return json_push_kv_str(&reply->data, "row_schema", "zcl.land.decision.row.v1") &&
           json_push_kv_str(&reply->data, "row_sha3", hex);
}

[[maybe_unused]] static bool dl_decision_encode(struct zcl_command_reply *reply, const char *name,
                                const struct dl_row *pick, bool have)
{
    if (!json_push_kv_str(&reply->data, "dispatch", name) ||
        !json_push_kv_str(&reply->data, "scope", "observed_next_dispatch_only"))
        return false;
    if (!have) return true;
    return dl_decision_row_identity(reply, pick) &&
        json_push_kv_int(&reply->data, "seq", pick->seq) &&
        json_push_kv_int(&reply->data, "priority_seq", pick->priority_seq) &&
        json_push_kv_str(&reply->data, "state", pick->state) &&
        json_push_kv_str(&reply->data, "phase", pick->phase) &&
        json_push_kv_str(&reply->data, "tip", pick->tip) &&
        json_push_kv_str(&reply->data, "base", pick->base) &&
        json_push_kv_str(&reply->data, "local", pick->local);
}

/* The speculative pair is the `dev land speculate` leaf's alone, never the
 * read-only decision's: it writes git objects into the landing repository,
 * registers a temporary worktree there and, with bundle_out, creates a file,
 * and the self-upgrade comparison runs the decision under a 22 s budget. */
struct dl_decision_spec {
    bool want;
    struct dl_spec_args args;
    struct dl_row *rows;
    size_t nrows;
};

#if !defined(_WIN32)
static bool dl_decision_int_in(const struct zcl_command_request *req,
                               const char *key, long long lo, long long hi,
                               long long *out, bool *given)
{
    const struct json_value *v = json_get(req->input, key);
    *given = v != NULL;
    if (!v)
        return true;
    if (v->type != JSON_INT || json_get_int(v) < lo || json_get_int(v) > hi)
        return false;
    *out = json_get_int(v);
    return true;
}

/* bundle_out is refused before any work if it cannot be written: the same
 * refusals, with the same codes, as `dev land send --bundle_out`. */
static bool dl_decision_bundle_in(const struct zcl_command_request *req,
                                  struct dl_decision_spec *spec,
                                  struct zcl_command_reply *reply)
{
    struct zcl_command_reply *chk;
    bool ok;
    spec->args.bundle_out = dl_str(req, "bundle_out");
    if (!spec->args.bundle_out)
        return true;
    chk = zcl_calloc(1, sizeof(*chk), "dev.land.decision.bundle_out");
    if (!chk) {
        dl_fail(reply, "DECISION_UNAVAILABLE", "decision", "out of memory",
                "input.bundle_out");
        return false;
    }
    zcl_command_reply_init(chk, "zcl.land.v1");
    ok = zcl_dlr_bundle_out_free(spec->args.bundle_out, chk);
    if (!ok)
        dl_fail(reply, chk->error.code, "speculate", chk->error.message,
                chk->error.evidence);
    zcl_command_reply_free(chk);
    free(chk);
    spec->want = true;
    return ok;
}

static bool dl_decision_tip_in(const struct zcl_command_request *req,
                               struct dl_decision_spec *spec,
                               struct zcl_command_reply *reply)
{
    const struct json_value *tip = json_get(req->input, "tip");
    if (tip) {
        const char *value = tip->type == JSON_STR ? json_get_str(tip) : NULL;
        if (!dl_sha_ok(value)) {
            dl_fail(reply, "BAD_INPUT", "speculate", "tip must be a full commit object ID", "input.tip");
            return false;
        }
        for (const char *p = value; *p; p++)
            if (*p >= 'A' && *p <= 'F') {
                dl_fail(reply, "BAD_INPUT", "speculate", "tip must use lowercase hex", "input.tip");
                return false;
            }
        spec->args.tip = value;
    }
    return true;
}

static bool dl_forecast_cursor_valid(const struct json_value *cursor,
                                     const struct json_value *snapshot,
                                     const char *snap)
{
    if (!cursor) return !snapshot;
    return cursor->type == JSON_INT && json_get_int(cursor) > 0 &&
           snap && strlen(snap) == 64;
}

static bool dl_forecast_target_valid(const struct json_value *forecast,
                                     const char *base)
{
    return forecast && forecast->type == JSON_INT &&
           json_get_int(forecast) > 0 && dl_sha_ok(base);
}

static bool dl_decision_forecast_in(const struct zcl_command_request *req,
                                    struct dl_decision_spec *spec,
                                    struct zcl_command_reply *reply)
{
    const struct json_value *forecast = json_get(req->input, "forecast_seq");
    const struct json_value *cursor = json_get(req->input, "forecast_cursor");
    const struct json_value *base = json_get(req->input, "forecast_base");
    const struct json_value *snapshot = json_get(req->input, "forecast_snapshot");
    if (!forecast && !cursor && !base && !snapshot) return true;
    const char *value = base && base->type == JSON_STR ? json_get_str(base) : NULL;
    const char *snap = snapshot && snapshot->type == JSON_STR ? json_get_str(snapshot) : NULL;
    if (!dl_forecast_target_valid(forecast, value) ||
        !dl_forecast_cursor_valid(cursor, snapshot, snap)) {
        dl_fail(reply, "BAD_INPUT", "speculate", "forecast requires a positive forecast_seq and full forecast_base; forecast_cursor requires its snapshot", "input.forecast_seq or input.forecast_base");
        return false;
    }
    spec->args.forecast_seq = json_get_int(forecast);
    spec->args.forecast_cursor = cursor ? json_get_int(cursor) : 0;
    spec->args.forecast_base = value;
    spec->args.forecast_snapshot = snap;
    if (json_get(req->input, "tip") || json_get(req->input, "seq")) {
        dl_fail(reply, "BAD_INPUT", "speculate", "forecast cannot be combined with pair prediction inputs", "input.forecast_seq");
        return false;
    }
    return true;
}

static bool dl_decision_spec_in(const struct zcl_command_request *req,
                                struct dl_decision_spec *spec,
                                struct zcl_command_reply *reply)
{
    long long width = 0, budget = 0;
    bool given_width, given_budget;
    spec->want = true;
    if (!dl_decision_tip_in(req, spec, reply) ||
        !dl_decision_forecast_in(req, spec, reply)) return false;
    if (!dl_decision_int_in(req, "train_width", 1, DL_TRAIN_MAX, &width, &given_width) ||
        !dl_decision_int_in(req, "budget_ms", 1000, 600000, &budget,
                            &given_budget)) {
        dl_fail(reply, "BAD_INPUT", "speculate",
                "train_width must be 1.." DL_STR(DL_TRAIN_MAX) " and budget_ms 1000..600000",
                "input.train_width or input.budget_ms");
        return false;
    }
    spec->args.width = (size_t)width;
    spec->args.budget_ms = budget;
    if (!dl_decision_bundle_in(req, spec, reply)) return false;
    if (!dl_spec_dispatch_input(&spec->args, json_get(req->input, "remote_pins"), reply))
        return false;
    if (spec->args.forecast_seq && (spec->args.bundle_out || spec->args.width)) {
        dl_fail(reply, "BAD_INPUT", "speculate", "forecast cannot be combined with pair prediction inputs", "input.forecast_seq");
        return false;
    }
    return true;
}

static bool dl_decision_rows(const struct dl_dirs *d,
                             struct dl_decision_spec *spec)
{
    char path[4192];
    return snprintf(path, sizeof(path), "%s/queue.jsonl", d->land) <
               (int)sizeof(path) &&
           dl_load_rows(path, &spec->rows, &spec->nrows, NULL, 0);
}

/* After the locks are released: the pair, or why there is none. */
static void dl_decision_speculate(const struct dl_dirs *d,
                                  enum dl_dispatch_kind kind,
                                  const struct dl_decision_spec *spec,
                                  struct zcl_command_reply *reply)
{
    struct json_value out;
    json_init(&out);
    json_set_object(&out);
    if (kind == DL_DISPATCH_RESUME || spec->args.forecast_seq) {
        dl_train_speculate(d, spec->rows, spec->nrows, &spec->args, &out);
    } else {
        bool idle = kind == DL_DISPATCH_EMPTY || kind == DL_DISPATCH_PREPARE;
        (void)json_push_kv_str(&out, "schema", "zcl.land.speculative_pair.v1");
        (void)json_push_kv_str(&out, "status", "none");
        (void)json_push_kv_str(&out, "reason", idle ? "nothing_in_flight"
                                                    : "dispatch_not_resume");
        (void)json_push_kv_str(&out, "detail", idle
            ? "no row is in flight, so no landing is about to move main"
            : "the next dispatch is not a resume of the in-flight row");
    }
    (void)json_push_kv(&reply->data, "speculative_pair", &out);
    json_free(&out);
}

/* The decision's inputs, refused before any lock is taken. A request with no
 * input object is the snapshot's to report unavailable, as it always was. */
static bool dl_decision_input(const struct zcl_command_request *req,
                              struct zcl_command_reply *reply)
{
    long long requested = 0;
    if (!req || !req->input)
        return true;
    if (json_get(req->input, "seq") && !dl_seq_in(req, &requested)) {
        dl_fail(reply, "BAD_INPUT", "decision", "seq must be a positive integer", "input.seq");
        return false;
    }
    return true;
}

/* One coherent snapshot under the shared locks, which are released before it
 * returns, with the queue rows copied under them when a pair was asked for. */
static bool dl_decision_observe(const struct zcl_command_request *req,
                                struct dl_dirs *d,
                                struct dl_decision_spec *spec,
                                struct zcl_command_reply *reply,
                                enum dl_dispatch_kind *kind)
{
    struct dl_row pick = {0};
    bool have = false, ok = false;
    int step = -1, queue = -1;
    if (!req || !req->input || !dl_dirs_resolve(d, false) ||
        (step = dl_snapshot_lock(d->land, "step.lock")) < 0 ||
        (queue = dl_snapshot_lock(d->land, "queue.lock")) < 0) goto out;
    *kind = dl_decision_snapshot(d, req, &pick, &have);
#if defined(ZCL_TESTING)
    if (!dl_test_pick_barrier()) goto out;
#endif
    const char *name = dl_dispatch_name(*kind);
    ok = name && dl_snapshot_lock_same(step, d->land, "step.lock") &&
         dl_snapshot_lock_same(queue, d->land, "queue.lock") &&
         dl_decision_encode(reply, name, &pick, have) &&
         (!spec->want || dl_decision_rows(d, spec));
out:
    dl_unlock(queue); dl_unlock(step);
    return ok;
}
#endif

/* `speculate` is the dev.land.speculate leaf: the same snapshot, then the
 * advisory pair. The read-only decision leaf never asks for it. */
static void dl_decision(const struct zcl_command_request *req, struct dl_decision_spec *spec,
                        struct zcl_command_reply *reply)
{
#if defined(_WIN32)
    (void)req;
    (void)spec;
    dl_fail(reply, "DECISION_UNAVAILABLE", "decision", "snapshot requires POSIX locks", "step.lock");
#else
    struct dl_dirs d;
    enum dl_dispatch_kind kind = DL_DISPATCH_OUTCOME_ERROR;
    if (!dl_decision_input(req, reply))
        return;
    if (dl_decision_observe(req, &d, spec, reply, &kind)) {
        reply->status = ZCL_COMMAND_STATUS_PASSED;
        reply->exit_code = 0;
        /* The snapshot is complete and the locks are gone: the driver's beats
         * are not held up by the prediction, which reads only the rows copied
         * under them. */
        if (spec->want)
            dl_decision_speculate(&d, kind, spec, reply);
    } else {
        json_free(&reply->data);
        json_set_object(&reply->data);
        dl_fail(reply, "DECISION_UNAVAILABLE", "decision",
                "cannot obtain a coherent landing snapshot", "state, lock, fence or outcome unavailable");
    }
    free(spec->rows);
#endif
}

/* Read the durable pair after a step has released step.lock. No process
 * owns this intent: another authorized integrator can read the same row. */
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
static bool dl_drive_pair(long long seq, char local[80], char base[80],
                           char root[4096], struct dl_row *captured)
{
    struct dl_dirs d;
    struct dl_row *rows = NULL;
    size_t count = 0;
    char path[4096 + 32];
    bool found = false;
    if (!dl_dirs_make(&d) ||
        snprintf(path, sizeof(path), "%s/queue.jsonl", d.land) >=
            (int)sizeof(path) ||
        !dl_load_rows(path, &rows, &count, NULL, 0))
        return false;
    for (size_t i = 0; i < count; i++) {
        if (seq > 0 && rows[i].seq != seq)
            continue;
        if (strcmp(rows[i].state, "inflight") != 0 ||
            strcmp(rows[i].phase, "prove") != 0)
            continue;
        if (dl_sha_ok(rows[i].local) && dl_sha_ok(rows[i].base)) {
            if (captured) *captured = rows[i];
            (void)snprintf(local, 80, "%s", rows[i].local);
            (void)snprintf(base, 80, "%s", rows[i].base);
            (void)snprintf(root, 4096, "%s", d.wt);
            found = true;
        }
        break;
    }
    free(rows);
    return found;
}
#endif

/* A cancellation is settled only after its terminal record and queue removal
 * are both visible under the same lock. Any ambiguity leaves work running. */
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
static bool dl_boundary_cancelled(const struct dl_row *captured)
{
    struct dl_dirs d;
    struct dl_row want, outcome, *rows = NULL;
    size_t n = 0;
    bool present = false, live = false, ok = false;
    long long high = 0;
    char path[4096 + 32];
    if (!captured || !dl_dirs_make(&d) ||
        snprintf(path, sizeof(path), "%s/queue.jsonl", d.land) >= (int)sizeof(path))
        return false;
    int lock = dl_rows_lock(d.land);
    if (lock < 0) return false;
    want = *captured;
    want.base[0] = want.local[0] = '\0';
    if (dl_load_rows(path, &rows, &n, NULL, 0) &&
        dl_scan_outcomes(&d, &want, &outcome, &present, &high)) {
        for (size_t i = 0; i < n; i++)
            if (rows[i].seq == captured->seq) live = true;
        ok = !live && present && outcome.attempt == captured->attempt &&
             strcmp(outcome.state, "cancelled") == 0;
    }
    free(rows);
    dl_unlock(lock);
    return ok;
}

static void dl_cancel_hash_field(struct sha256_ctx *hash, const char *s)
{
    char length[32];
    size_t n = strlen(s);
    int k = snprintf(length, sizeof(length), "%zu:", n);
    sha256_write(hash, (const uint8_t *)length, (size_t)k);
    sha256_write(hash, (const uint8_t *)s, n);
}

static bool dl_cancel_binding(const struct dl_row *row, char out[96])
{
    if (!row || row->seq <= 0 || row->attempt <= 0 ||
        !dl_sha_ok(row->local) || !dl_sha_ok(row->base)) return false;
    struct sha256_ctx h; uint8_t digest[32]; char hex[65], seq[32], attempt[32], pred[32];
    sha256_init(&h);
    dl_cancel_hash_field(&h, "z23.land.cancel.binding.v1");
    (void)snprintf(seq, sizeof(seq), "%lld", row->seq);
    (void)snprintf(attempt, sizeof(attempt), "%lld", row->attempt);
    (void)snprintf(pred, sizeof(pred), "%lld", row->predecessor_seq);
    const char *fields[] = {seq, row->tip, row->ts, row->worktree, row->note,
        pred, row->predecessor_local, row->predecessor_base, row->predecessor_tree,
        row->predecessor_intent, attempt, row->local, row->base};
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
        dl_cancel_hash_field(&h, fields[i]);
    sha256_finalize(&h, digest); zcl_hex_encode(digest, sizeof(digest), hex);
    int n = snprintf(out, 96, "v1:%s:%s", seq, hex);
    return n > 0 && n < 96;
}

struct dl_cancel_scan { long long seq; unsigned count; struct dl_row row; };
static bool dl_cancel_scan_row(const struct dl_row *row, void *opaque)
{
    struct dl_cancel_scan *scan = opaque;
    if (row->seq == scan->seq) { scan->count++; scan->row = *row; }
    return scan->count <= 1;
}

static bool dl_cancel_parse_binding(const char *binding, const char *local,
                                    const char *base, long long *seq)
{
    if (!binding || strncmp(binding, "v1:", 3) || !dl_sha_ok(local) || !dl_sha_ok(base)) return false;
    char *end = NULL; errno = 0; *seq = strtoll(binding + 3, &end, 10);
    return !errno && *seq > 0 && end && *end == ':' && strlen(end + 1) == 64;
}

static bool dl_cancel_row_matches(const struct dl_row *row, const char *binding,
                                  const char *local, const char *base)
{
    char actual[96];
    return row && !strcmp(row->local, local) && !strcmp(row->base, base) &&
           dl_cancel_binding(row, actual) && !strcmp(actual, binding);
}

static enum zcl_land_cancel_observation dl_cancel_resolve(
    const struct dl_row *rows, size_t n, const struct dl_cancel_scan *scan,
    const char *binding, const char *local, const char *base)
{
    unsigned live = 0; const struct dl_row *current = NULL;
    for (size_t i = 0; i < n; i++) if (rows[i].seq == scan->seq) { live++; current = &rows[i]; }
    const struct dl_row *r = live == 1 && scan->count == 0 ? current :
                             live == 0 && scan->count == 1 ? &scan->row : NULL;
    if (!dl_cancel_row_matches(r, binding, local, base)) return ZCL_LAND_CANCEL_UNKNOWN;
    if (live == 1 && !strcmp(r->state, "inflight") && !strcmp(r->phase, "prove"))
        return ZCL_LAND_CANCEL_CURRENT;
    if (!live && !strcmp(r->state, "cancelled")) return ZCL_LAND_CANCEL_SETTLED;
    return ZCL_LAND_CANCEL_UNKNOWN;
}

enum zcl_land_cancel_observation zcl_dev_land_cancel_observe(
    const char *binding, const char *root, const char *local, const char *base)
{
    struct dl_dirs d; struct dl_row *rows = NULL; size_t n = 0;
    struct dl_cancel_scan scan = {0}; char path[4096 + 32], outcome[4096 + 32];
    char canonical[4096], expected[4096];
    if (!dl_cancel_parse_binding(binding, local, base, &scan.seq) || !dl_dirs_make(&d) ||
        !root || !platform_directory_canonical_real(root, canonical, sizeof(canonical)) ||
        !platform_directory_canonical_real(d.wt, expected, sizeof(expected)) || strcmp(canonical, expected) ||
        snprintf(path, sizeof(path), "%s/queue.jsonl", d.land) >= (int)sizeof(path) ||
        snprintf(outcome, sizeof(outcome), "%s/outcomes.jsonl", d.land) >= (int)sizeof(outcome))
        return ZCL_LAND_CANCEL_UNKNOWN;
    int lock = dl_rows_lock(d.land); if (lock < 0) return ZCL_LAND_CANCEL_UNKNOWN;
    enum zcl_land_cancel_observation result = ZCL_LAND_CANCEL_UNKNOWN;
    if (dl_load_rows(path, &rows, &n, NULL, 0) &&
        dl_history_read(outcome, dl_cancel_scan_row, &scan, NULL, 0)) {
        result = dl_cancel_resolve(rows, n, &scan, binding, local, base);
    }
    free(rows); dl_unlock(lock); return result;
}
#endif

/* The probe a proving drive runs every ZCL_DEV_PROOF_BASE_PROBE_MS: one
 * bounded, read-only `ls-remote` of origin main from the landing worktree.
 * Only a well-formed answer naming a different commit says SUPERSEDED; a
 * timeout, a launch failure or unreadable output says UNKNOWN, which never
 * cancels. Publication does not trust this answer either way: attach and
 * push still take their own fresh fetch of the remote tip. */
#define DL_BASE_PROBE_TIMEOUT_MS (10 * 1000)
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
struct dl_base_probe_ctx {
    const char *wt;
    const char *base;
};

static enum zcl_dev_proof_base_observation dl_base_observe(void *opaque)
{
    const struct dl_base_probe_ctx *ctx = opaque;
    const char *args[] = { "ls-remote", "--quiet", "origin",
                           "refs/heads/main", NULL };
    char out[512], tip[80];
    struct dl_dirs dirs;
    /* The proof's only periodic beat: re-announce an overrun window. */
    if (dl_dirs_resolve(&dirs, false))
        dl_window_tick(&dirs, NULL);
    if (!ctx || !ctx->wt || !ctx->base ||
        dl_git(ctx->wt, args, out, sizeof(out), DL_BASE_PROBE_TIMEOUT_MS) != 0)
        return ZCL_DEV_PROOF_BASE_UNKNOWN;
    size_t n = strcspn(out, " \t\r\n");
    if (n >= sizeof(tip) || strcmp(out + n, "\trefs/heads/main\n") != 0)
        return ZCL_DEV_PROOF_BASE_UNKNOWN;
    memcpy(tip, out, n);
    tip[n] = '\0';
    if (!dl_sha_ok(tip))
        return ZCL_DEV_PROOF_BASE_UNKNOWN;
    return strcmp(tip, ctx->base) == 0 ? ZCL_DEV_PROOF_BASE_CURRENT
                                       : ZCL_DEV_PROOF_BASE_SUPERSEDED;
}
#endif

#if defined(ZCL_TESTING)
int zcl_native_dev_land_test_base_observe(const char *wt, const char *base)
{
    struct dl_base_probe_ctx ctx = { .wt = wt, .base = base };
    return (int)dl_base_observe(&ctx);
}
#endif

/* The watched wait a proving drive hands the proof step: this leaf's own
 * observer over `wt`'s origin, asked every `interval_ms` (<= 0 selects
 * ZCL_DEV_PROOF_BASE_PROBE_MS). One constructor, so the test seam below
 * watches a worker exactly the way dl_drive_proof() does. */
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
[[maybe_unused]] static struct zcl_dev_proof_base_probe dl_base_probe(
    struct dl_base_probe_ctx *ctx, const char *wt, const char *base,
    int interval_ms)
{
    ctx->wt = wt;
    ctx->base = base;
    return (struct zcl_dev_proof_base_probe){
        .observe = dl_base_observe, .ctx = ctx, .interval_ms = interval_ms };
}
#endif

#if defined(ZCL_TESTING) && !defined(_WIN32)
/* The drive's watch over an already-forked proof worker: dl_base_probe()
 * against `wt`'s origin, through the proof's own requester wait loop.
 * Returns what that loop returns; `*superseded` says the probe cancelled. */
int zcl_native_dev_land_test_watch_worker(const char *wt, const char *base,
                                          int worker_pid, int interval_ms,
                                          bool *superseded)
{
    struct dl_base_probe_ctx ctx;
    const struct zcl_dev_proof_base_probe probe =
        dl_base_probe(&ctx, wt, base, interval_ms);
    return zcl_dev_proof_test_foreground_wait(worker_pid, &probe, superseded);
}
#endif

/* The exact proof refuses a producer whose own source identity is not the
 * candidate's: the binary that selects tests and applies impact policy must
 * be built from the bytes it proves. A drive runs the proof in its own
 * process, and its binary is whatever was last built where it was started —
 * almost never the candidate the queue just checked out, and never one the
 * lander rebased. That refusal used to fail the row; every landing then
 * needed someone to build the producer and run the step by hand. */
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
#define DL_PRODUCER_BUILD_TIMEOUT_MS (30 * 60 * 1000)
#define DL_PRODUCER_PROOF_TIMEOUT_MS (2 * 60 * 60 * 1000)

[[maybe_unused]] static bool dl_producer_stale(const char *detail)
{
    return detail &&
        (strstr(detail, "proof_producer_source_mismatch") != NULL ||
         strstr(detail, "proof_producer_source_id_unavailable") != NULL);
}

/* Build the development binary in the landing worktree — the candidate's
 * own Makefile target, in the tree whose lint recipes the
 * landing already runs — and prove the pair with that binary as a child.
 * Returns 1 once the child proof has exited (its verdict is the pair's
 * settled proof state, read by the step that follows), -1 with `why` when
 * no candidate-built producer could be run. */
static void dl_producer_log_write(const char *log_path, const char *stage,
                                  const char *text)
{
    FILE *f = log_path && log_path[0] ? fopen(log_path, "ab") : NULL;
    if (!f)
        return;
    (void)fprintf(f, "== %s ==\n%s\n", stage, text ? text : "");
    (void)fclose(f);
}

/* The children below build and prove the candidate; they must not inherit
 * what steers this process. The lander's own control variables (the
 * ZCL_LAND_ family, which holds test stubs and the unsigned bypass, and the
 * dev-loop test switch) are removed by running the child under `env -u`;
 * PATH, HOME, the build scheduler's job variables and ZCC_* pass through. */
#if !defined(_WIN32)
extern char **environ;
#define DL_SCRUB_MAX 48
struct dl_scrub {
    char name[DL_SCRUB_MAX][64];
    const char *argv[DL_SCRUB_MAX * 2 + 16];
};

static bool dl_scrub_name(const char *entry)
{
    return strncmp(entry, "ZCL_LAND_", 9) == 0 ||
           strncmp(entry, "ZCL_DEVLOOP_TEST_PROCESS=", 25) == 0;
}

static bool dl_scrubbed_argv(struct dl_scrub *s, const char *const *argv)
{
    size_t n = 0, a = 0, k;
    s->argv[a++] = "env";
    for (char **e = environ; e && *e; e++) {
        const char *eq;
        size_t len;
        if (!dl_scrub_name(*e))
            continue;
        eq = strchr(*e, '=');
        len = eq ? (size_t)(eq - *e) : strlen(*e);
        if (n >= DL_SCRUB_MAX || len == 0 || len >= sizeof(s->name[0]))
            return false;
        memcpy(s->name[n], *e, len);
        s->name[n][len] = '\0';
        s->argv[a++] = "-u";
        s->argv[a++] = s->name[n++];
    }
    for (k = 0; argv[k]; k++) {
        if (a + 2 > sizeof(s->argv) / sizeof(s->argv[0]))
            return false;
        s->argv[a++] = argv[k];
    }
    s->argv[a] = NULL;
    return true;
}
#endif

static int dl_spawn_scrubbed(const char *const *argv, char *buf, size_t cap,
                             int timeout_ms, bool *timed_out)
{
#if !defined(_WIN32)
    struct dl_scrub scrub;
    if (!dl_scrubbed_argv(&scrub, argv))
        return -1;
    return zcl_spawn_capture_observed(scrub.argv, buf, cap, timeout_ms, timed_out);
#else
    return zcl_spawn_capture_observed(argv, buf, cap, timeout_ms, timed_out);
#endif
}

static struct zcl_result dl_spawn_scrubbed_exact(const char *const *argv,
    char *buf, size_t cap, int timeout, struct zcl_spawn_binary_observation *observation)
{
#if !defined(_WIN32)
    struct dl_scrub scrub;
    if (!dl_scrubbed_argv(&scrub, argv)) return ZCL_ERR(-1, "producer environment unavailable");
    return zcl_spawn_capture_binary(scrub.argv, buf, cap, timeout, observation);
#else
    return zcl_spawn_capture_binary(argv, buf, cap, timeout, observation);
#endif
}

static int dl_spawn_scrubbed_evidence(const char *const *argv, char *buf,
    size_t cap, int timeout, struct zcl_spawn_evidence *evidence)
{
#if !defined(_WIN32)
    struct dl_scrub scrub;
    if (!dl_scrubbed_argv(&scrub, argv)) return -1;
    return zcl_spawn_capture_evidence(scrub.argv, buf, cap, timeout, evidence);
#else
    return zcl_spawn_capture_evidence(argv, buf, cap, timeout, evidence);
#endif
}

static int dl_cancel_schema_keys(const struct json_value *keys)
{
    if (!keys || keys->type != JSON_ARR) return -1;
    int supported = 0; unsigned required = 0;
    for (size_t i = 0; i < keys->num_children; i++) {
        if (keys->children[i].type != JSON_STR) return -1;
        const char *key = json_get_str(&keys->children[i]);
        for (size_t j = 0; j < i; j++)
            if (!strcmp(key, json_get_str(&keys->children[j]))) return -1;
        if (!strcmp(key, "root")) required |= 1;
        if (!strcmp(key, "local_commit")) required |= 2;
        if (!strcmp(key, "remote_base")) required |= 4;
        if (!strcmp(key, "land_cancel_binding")) supported = 1;
    }
    return required == 7 ? supported : -1;
}

static int dl_cancel_schema_parse(const char *buf, size_t length)
{
    struct json_value doc = {0}; int supported = -1;
    if (memchr(buf, '\0', length) || !json_read(&doc, buf, length)) goto done;
    const struct json_value *schema = json_get(&doc, "input_schema");
    const struct json_value *keys = json_get(schema, "allowed_keys");
    const struct json_value *path = json_get(&doc, "path");
    const struct json_value *id = json_get(schema, "id");
    if (doc.type == JSON_OBJ && path && path->type == JSON_STR &&
        !strcmp(json_get_str(path), "dev.proof.step") && id && id->type == JSON_STR &&
        !strcmp(json_get_str(id), "zcl.dev_proof_step_input.v1"))
        supported = dl_cancel_schema_keys(keys);
done:
    json_free(&doc); return supported;
}

/* Probe the candidate before executing its proof; absence is old capability,
 * while incomplete or malformed answers are never treated as absence. */
static int dl_producer_cancel_capability(const char *bin, char *buf, size_t cap)
{
    const char *argv[] = {bin, "discover", "describe", "--input={\"path\":\"dev.proof.step\"}", NULL};
    struct zcl_spawn_binary_observation observation = {0};
    struct zcl_result capture = dl_spawn_scrubbed_exact(argv, buf, cap - 1, 30000, &observation);
    if (capture.ok && observation.eof && observation.exit_observed &&
        observation.exit_code == 0 && !observation.overflow && !observation.timed_out &&
        observation.output_len < cap)
        return dl_cancel_schema_parse(buf, observation.output_len);
    return -1;
}

static bool dl_json_text_is(const struct json_value *object, const char *key, const char *expected)
{
    const struct json_value *value = json_get(object, key);
    return value && value->type == JSON_STR && !strcmp(json_get_str(value), expected);
}

static bool dl_cancel_capture_complete(const char *buf, size_t length,
                                       const struct zcl_spawn_evidence *o)
{
    return o && o->stdout_complete && o->exit_observed &&
           o->exit_code == ZCL_COMMAND_EXIT_FAILED && !o->stdout_truncated &&
           !o->timed_out && o->stdout_observed == length && !memchr(buf, '\0', length);
}

static bool dl_producer_cancel_response(const char *buf, size_t length,
                                         const struct zcl_spawn_evidence *o)
{
    struct json_value doc = {0}; bool ok = false;
    if (!dl_cancel_capture_complete(buf, length, o)) return false;
    if (json_read(&doc, buf, length) && doc.type == JSON_OBJ) {
        const struct json_value *error = json_get(&doc, "error");
        const struct json_value *passed = json_get(&doc, "ok");
        ok = dl_json_text_is(&doc, "schema", "zcl.result.v1") &&
             dl_json_text_is(&doc, "command", "dev.proof.step") &&
             dl_json_text_is(&doc, "status", "failed") &&
             passed && passed->type == JSON_BOOL && !json_get_bool(passed) &&
             dl_json_text_is(error, "code", "PROOF_CANCELLED");
    }
    json_free(&doc); return ok;
}

static int dl_producer_request(const char *bin, const char *root_arg,
    const char *local_arg, const char *base_arg, const struct dl_row *row,
    const char *log_path, char *buf, char *why, size_t why_cap)
{
    char binding[96], binding_arg[128]; int capability = 0;
    if (row) {
        capability = dl_producer_cancel_capability(bin, buf, DL_LOG_CAP);
        if (capability < 0 || (capability && (!dl_cancel_binding(row, binding) ||
            snprintf(binding_arg, sizeof(binding_arg), "--land_cancel_binding=%s", binding) >= (int)sizeof(binding_arg)))) {
            (void)snprintf(why, why_cap, "producer_cancel_capability_unknown"); return -1;
        }
    }
    if (dl_boundary_cancelled(row)) return DL_RECOVER_CANCELLED;
    const char *prove[] = { bin, "dev", "proof", "step", root_arg, local_arg,
                            base_arg, capability ? binding_arg : NULL, NULL };
    int rc; bool confirmed = false;
    if (capability) {
        struct zcl_spawn_evidence observation = {0};
        rc = dl_spawn_scrubbed_evidence(prove, buf, DL_LOG_CAP,
                                        DL_PRODUCER_PROOF_TIMEOUT_MS, &observation);
        size_t length = strlen(buf);
        confirmed = rc == ZCL_COMMAND_EXIT_FAILED &&
                    dl_producer_cancel_response(buf, length, &observation) &&
                    dl_boundary_cancelled(row);
    } else {
        rc = dl_spawn_scrubbed(prove, buf, DL_LOG_CAP, DL_PRODUCER_PROOF_TIMEOUT_MS, NULL);
    }
    dl_producer_log_write(log_path, "proof step", buf);
    if (confirmed) return DL_RECOVER_CANCELLED;
    if (rc < 0) { (void)snprintf(why, why_cap, "%s", "producer_launch_failed"); return -1; }
    return 1;
}

static int dl_producer_reproof_log(const char *root, const char *local,
                                   const char *base, const char *make_program,
                                   const char *log_path, const struct dl_row *row, char *why,
                                   size_t why_cap)
{
    char jobs[16], bin[4096], root_arg[4200], local_arg[128], base_arg[128];
    char *buf;
    int rc;
    if (!platform_build_jobs_arg(jobs)) {
        (void)snprintf(why, why_cap, "%s", "build_jobs_invalid_ZCL_BUILD_MAX_JOBS");
        return -1;
    }
    if (snprintf(bin, sizeof(bin), "%s/build/bin/z23-dev", root) >=
            (int)sizeof(bin) ||
        snprintf(root_arg, sizeof(root_arg), "--root=%s", root) >=
            (int)sizeof(root_arg) ||
        snprintf(local_arg, sizeof(local_arg), "--local_commit=%s", local) >=
            (int)sizeof(local_arg) ||
        snprintf(base_arg, sizeof(base_arg), "--remote_base=%s", base) >=
            (int)sizeof(base_arg)) {
        (void)snprintf(why, why_cap, "%s", "producer_arguments_invalid");
        return -1;
    }
    buf = (char *)zcl_malloc(DL_LOG_CAP, "dev.land.producer");
    if (!buf) {
        (void)snprintf(why, why_cap, "%s", "producer_log_unavailable");
        return -1;
    }
    if (dl_boundary_cancelled(row)) { free(buf); return DL_RECOVER_CANCELLED; }
    const char *build[] = { make_program, jobs, "-C", root, "dev-proof-producer", NULL };
    rc = dl_spawn_scrubbed(build, buf, DL_LOG_CAP,
                           DL_PRODUCER_BUILD_TIMEOUT_MS, NULL);
    dl_producer_log_write(log_path, "producer build", buf);
    if (rc != 0 || access(bin, X_OK) != 0) {
        dl_first_actionable(buf, why, why_cap);
        if (!why[0])
            (void)snprintf(why, why_cap, "%s", "producer_build_failed");
        free(buf);
        return -1;
    }
    if (dl_boundary_cancelled(row)) { free(buf); return DL_RECOVER_CANCELLED; }
    rc = dl_producer_request(bin, root_arg, local_arg, base_arg, row, log_path, buf, why, why_cap);
    free(buf);
    return rc;
}

[[maybe_unused]] static int dl_producer_reproof(const char *root,
                                                const char *local,
                                                const char *base,
                                                const char *make_program,
                                                char *why, size_t why_cap)
{
    return dl_producer_reproof_log(root, local, base, make_program, NULL, NULL, why,
                                   why_cap);
}

/* The one recovery both `dev land drive` and `dev land step` run for a
 * producer-stale refusal: clear the sticky verdict so the pair queues again,
 * then build the producer in `root` and prove with it (dl_producer_reproof,
 * unchanged). Returns DL_RECOVER_OK once the child proof has exited,
 * DL_RECOVER_RETRY_REFUSED when the pair could not be queued again, and
 * DL_RECOVER_UNAVAILABLE when no candidate-built producer could be run; `why`
 * carries the reason for either failure. Only the testing-only producer stubs
 * skip the rebuild: a test build then only counts the call. */
static int dl_producer_recover(const char *root, const char *local,
                               const char *base, const struct dl_row *row, char *why, size_t why_cap)
{
    why[0] = '\0';
    if (dl_boundary_cancelled(row)) return DL_RECOVER_CANCELLED;
#if defined(ZCL_TESTING)
    if (dl_producer_stub_active()) {
        if (dl_producer_stub_record())
            return DL_RECOVER_OK;
        (void)snprintf(why, why_cap, "%s", "producer_stub_unrecorded");
        return DL_RECOVER_UNAVAILABLE;
    }
#endif
#ifdef ZCL_DEV_BUILD
    struct zcl_dev_proof_status again = {0};
    if (!zcl_dev_proof_retry(root, local, base, &again)) {
        (void)snprintf(why, why_cap, "%s", again.detail);
        return DL_RECOVER_RETRY_REFUSED;
    }
    int reproof = dl_producer_reproof_log(root, local, base, "make", NULL, row, why, why_cap);
    if (reproof == DL_RECOVER_CANCELLED) return DL_RECOVER_CANCELLED;
    if (reproof < 0)
        return DL_RECOVER_UNAVAILABLE;
    return DL_RECOVER_OK;
#else
    (void)root;
    (void)local;
    (void)base;
    (void)snprintf(why, why_cap, "%s", "producer recovery needs the dev binary");
    return DL_RECOVER_UNAVAILABLE;
#endif
}
#endif

#if defined(ZCL_TESTING)
int zcl_native_dev_land_test_cancel_schema(const char *bytes, size_t length)
{ return dl_cancel_schema_parse(bytes, length); }

bool zcl_native_dev_land_test_cancel_response(const char *bytes, size_t length,
                                               bool eof, bool overflow, bool timed_out)
{
    const struct zcl_spawn_evidence observation = { .stdout_observed = length,
        .stdout_complete = eof, .stdout_truncated = overflow, .timed_out = timed_out,
        .exit_observed = true, .exit_code = ZCL_COMMAND_EXIT_FAILED };
    return dl_producer_cancel_response(bytes, length, &observation);
}

bool zcl_native_dev_land_test_cancel_binding(const char *line, char out[96])
{
    struct dl_row row;
    return line && dl_parse_row(line, &row) && dl_cancel_binding(&row, out);
}

int zcl_native_dev_land_test_boundary_reproof(const char *line, const char *root,
                                              const char *make_program)
{
    struct dl_row row;
    char why[256] = "";
    if (!line || !dl_parse_row(line, &row)) return -1;
    int rc = dl_producer_reproof_log(root, row.local, row.base, make_program,
                                     NULL, &row, why, sizeof(why));
    if (rc < 0 && rc != DL_RECOVER_CANCELLED)
        fprintf(stderr, "boundary fixture reproof rc=%d why=%s\n", rc, why);
    return rc;
}

bool zcl_native_dev_land_test_producer_stale(const char *detail)
{
    return dl_producer_stale(detail);
}

int zcl_native_dev_land_test_producer_reproof(const char *root,
                                              const char *local,
                                              const char *base,
                                              const char *make_program,
                                              char *why, size_t why_cap)
{
    return dl_producer_reproof(root, local, base, make_program, why, why_cap);
}
#endif

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
/* ── drive prove:true: the manual proof recipe, bounded ───────────────────
 * The queue only records the pair to prove (`in_flight.proof_step`); nothing
 * claims it unless a resident watcher was armed. A proving drive runs the
 * recipe itself: build the producer from the landing worktree's own source
 * (the proof refuses any other producer), queue a failed pair again, run
 * `dev proof step` with that binary, and require the signed receipt before
 * the drive may continue to publication. The proof cannot run in this
 * process: its producer would be this binary, not the candidate's. */
struct dl_prove_run {
    bool ran;       /* a producer was built and run for this pair */
    bool unknown;   /* a trial child did not return valid timing evidence */
    long long ms;   /* build plus proof, milliseconds */
    char local[80]; /* the pair this step saw, for the per-row report */
    char base[80];
};

static struct dl_prove_run g_dl_prove;
static bool g_dl_prove_mode;

/* The pair's signed receipt exists and its proof reads PASS. Under the test
 * build's proof stub the receipt file alone is the evidence: a stub has no
 * signer to verify, but a drive must still not continue without the file. */
static bool dl_prove_receipt_ok(const char *root, const char *local,
                                const char *base)
{
    struct zcl_dev_proof_status st = {0};
#if defined(ZCL_TESTING)
    if (dl_stub()) {
        char path[4096 + 256];
        (void)snprintf(path, sizeof(path),
                       "%s/.cache/zcl-dev-proof/receipts/%s-%s.receipt", root,
                       local, base);
        return access(path, R_OK) == 0;
    }
#endif
    return zcl_dev_proof_status_read(root, local, base, &st) &&
           st.state == ZCL_DEV_PROOF_STATE_PASSED && st.receipt_path[0] &&
           access(st.receipt_path, R_OK) == 0;
}

static const char *dl_prove_make_program(void)
{
#if defined(ZCL_TESTING)
    const char *forced = getenv("ZCL_LAND_MAKE");
    if (forced && forced[0])
        return forced;
#endif
    return "make";
}

/* Returns 1 with the pair's receipt in hand, -1 with a typed refusal that
 * names the failing gate and the log. */
static int dl_prove_pair(struct zcl_command_reply *reply)
{
    char local[80], base[80], root[4096], log[4096 + 128], why[256] = "";
    char evidence[4096 + 512], failed[4096] = "";
    struct dl_dirs d;
    struct dl_row captured;
    int64_t started;
    int rc;
    if (!dl_drive_pair(0, local, base, root, &captured) || !dl_dirs_make(&d)) {
        dl_fail(reply, "PROOF_INTENT_UNAVAILABLE", "drive",
                "the exact in-flight proof pair is unavailable",
                "retry dev land drive after inspecting dev land status");
        return -1;
    }
    (void)snprintf(g_dl_prove.local, sizeof(g_dl_prove.local), "%s", local);
    (void)snprintf(g_dl_prove.base, sizeof(g_dl_prove.base), "%s", base);
    if (dl_prove_receipt_ok(root, local, base))
        return 1; /* resumed: the proof already finished */
    if (dl_boundary_cancelled(&captured)) {
        dl_fail(reply, "PROOF_CANCELLED", "drive", "request was cancelled", d.land);
        return -1;
    }
#ifdef ZCL_DEV_BUILD
    struct zcl_dev_proof_status prior = {0};
    if (zcl_dev_proof_status_read(root, local, base, &prior) &&
        prior.state == ZCL_DEV_PROOF_STATE_FAILED &&
        !zcl_dev_proof_retry(root, local, base, &prior)) {
        dl_fail(reply, "PROOF_PRODUCER_RETRY_REFUSED", "drive",
                "cannot queue the failed pair again", prior.detail);
        return -1;
    }
#endif
    (void)snprintf(log, sizeof(log), "%s/prove-%.12s-%.12s.log", d.logs, local,
                   base);
    (void)unlink(log);
    started = platform_time_monotonic_us();
    rc = dl_producer_reproof_log(root, local, base, dl_prove_make_program(),
                                 log, &captured, why, sizeof(why));
    g_dl_prove.ran = true;
    g_dl_prove.ms += (platform_time_monotonic_us() - started) / 1000;
    if (rc == DL_RECOVER_CANCELLED) {
        dl_fail(reply, "PROOF_CANCELLED", "drive", "request was cancelled", d.land);
        return -1;
    }
    if (rc < 0) {
        (void)snprintf(evidence, sizeof(evidence),
                       "gate=producer_build: %s; log=%s", why, log);
        dl_fail(reply, "PROOF_PRODUCER_UNAVAILABLE", "drive",
                "cannot build and run a producer from the candidate",
                evidence);
        return -1;
    }
    if (!dl_prove_receipt_ok(root, local, base)) {
        (void)zcl_dev_proof_failure_path(root, local, base, failed,
                                         sizeof(failed));
        (void)snprintf(evidence, sizeof(evidence),
                       "gate=proof_receipt: no signed PASS receipt for %.12s on "
                       "%.12s; log=%s%s%s",
                       local, base, log, failed[0] ? " failed_record=" : "",
                       failed);
        dl_fail(reply, "PROOF_RECEIPT_MISSING", "drive",
                "the exact proof left no receipt; nothing is published",
                evidence);
        return -1;
    }
    return 1;
}

#endif

/* Return 1 after this pair settles, 0 when a worker owns it, -1 on refusal. */
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
static int dl_drive_proof(long long seq, struct zcl_command_reply *reply)
{
    (void)seq;
    if (g_dl_prove_mode)
        return dl_prove_pair(reply);
#ifdef ZCL_DEV_BUILD
    char local[80], base[80], root[4096];
    struct dl_row captured;
    struct zcl_dev_proof_status proof = {0};
    int result;
    if (dl_stub())
        return 1;
    if (!dl_drive_pair(seq, local, base, root, &captured)) {
        dl_fail(reply, "PROOF_INTENT_UNAVAILABLE", "drive",
                "the exact in-flight proof pair is unavailable",
                "retry dev land drive after inspecting dev land status");
        return -1;
    }
    struct dl_base_probe_ctx probe_ctx;
    const struct zcl_dev_proof_base_probe probe =
        dl_base_probe(&probe_ctx, root, base, 0);
    bool superseded = false;
    result = zcl_dev_proof_step_watched(root, local, base, &probe, &proof,
                                        &superseded);
    /* A superseded run settles as a cancelled failure; the step that
     * follows re-observes main and cuts the successor. */
    if (superseded)
        (void)json_push_kv_bool(&reply->data, "proof_superseded", true);
    if (result < 0) {
        dl_fail(reply, "PROOF_STEP_REFUSED", "drive",
                "the exact proof worker refused this pair", proof.detail);
        return -1;
    }
    if (result == 0)
        (void)json_push_kv_str(&reply->data, "proof_worker", proof.detail);
    if (result == 1 && dl_producer_stale(proof.detail)) {
        /* Settled as a refusal of this binary, not of the candidate. Queue
         * the pair again and prove it with a producer built from it. */
        char why[256] = "";
        int recovered = dl_producer_recover(root, local, base, &captured, why,
                                            sizeof(why));
        if (recovered == DL_RECOVER_CANCELLED) {
            dl_fail(reply, "PROOF_CANCELLED", "drive", "request was cancelled", root);
            return -1;
        }
        if (recovered == DL_RECOVER_RETRY_REFUSED) {
            dl_fail(reply, "PROOF_PRODUCER_RETRY_REFUSED", "drive",
                    "cannot queue the pair again for a candidate-built producer",
                    why);
            return -1;
        }
        if (recovered != DL_RECOVER_OK) {
            dl_fail(reply, "PROOF_PRODUCER_UNAVAILABLE", "drive",
                    "cannot build and run a producer from the candidate",
                    why);
            return -1;
        }
    }
    return result;
#else
    if (!dl_stub()) {
        dl_fail(reply, "DEV_BUILD_REQUIRED", "drive",
                "exact proof driving requires the development binary",
                "make dev-bin");
        return -1;
    }
    return 1;
#endif
}
#endif

/* The dispatcher owns an initialized reply. Between drive cycles, release
 * its prior data before writing the next step's result. */
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
static void dl_drive_reply_reset(struct zcl_command_reply *reply)
{
    zcl_command_reply_free(reply);
    zcl_command_reply_init(reply, "zcl.land.v1");
}
#endif

/* One bounded integrator session. Proof holds the shared step guard rather
 * than the exclusive preparation slot. A PASS is followed immediately by a
 * step that checks the remote base before publication. A lost CAS leaves the
 * same aged row queued for this or any later driver. */
static void dl_drive_session(const struct zcl_command_request *req,
                              struct zcl_command_reply *reply)
{
#if !defined(ZCL_DEV_BUILD) && !defined(ZCL_TESTING)
    (void)req;
    dl_fail(reply, "DEV_BUILD_REQUIRED", "drive",
            "exact proof driving requires the development binary",
            "make dev-bin");
#else
    for (int cycle = 0; cycle < 4; cycle++) {
        const char *state;
        dl_step(req, reply);
        if (reply->status != ZCL_COMMAND_STATUS_PASSED)
            return;
        state = json_get_str(json_get(&reply->data, "state"));
        if (state && strcmp(state, "rebased") == 0) {
            dl_drive_reply_reset(reply);
            continue;
        }
        if (!state || (strcmp(state, "started") != 0 &&
                       strcmp(state, "proving") != 0))
            return;
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
        if (dl_drive_proof(json_get_int(json_get(req->input, "seq")), reply) <= 0)
            return;
#endif
        dl_drive_reply_reset(reply);
        dl_step(req, reply);
        if (reply->status != ZCL_COMMAND_STATUS_PASSED)
            return;
        state = json_get_str(json_get(&reply->data, "state"));
        if (!state || strcmp(state, "rebased") != 0)
            return;
        dl_drive_reply_reset(reply);
    }
    dl_fail(reply, "DRIVE_BUDGET_EXHAUSTED", "drive",
            "four proof cycles ended with a newer main tip; the aged row remains queued",
            "run dev land drive again from a current authorized checkout");
#endif
}

/* ── drive --seq: one row to a terminal outcome ───────────────────────────
 * A seq-targeted drive repeats bounded sessions, sealing the signed intent
 * a proven pair asks for between them, until the named row reaches a
 * terminal state or the round budget ends. The reply says which: `landed`,
 * `proof_failed` (the pair's .failed record), `refused` (a typed reason) or
 * `stopped` (rounds spent, row still live). The proof child inherits the
 * caller's environment, so the public fixture locators the exact proof
 * reads (ZCL_TEST_PUBLIC_GUEST_IMAGE_KERNEL, ZCL_TEST_FREEBSD_PORT_FIXTURE_KERNEL,
 * ZCL_TEST_GELI_FIXTURE_PACKET) are whatever the operator exported. */
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
#define DL_DRIVE_ROUNDS 6

enum dl_drive_kind {
    DL_DRIVE_CONTINUE,
    DL_DRIVE_ATTACH,
    DL_DRIVE_LANDED,
    DL_DRIVE_PROOF_FAILED,
    DL_DRIVE_REFUSED,
    DL_DRIVE_PARKED
};

struct dl_drive_verdict {
    enum dl_drive_kind kind;
    bool recovery_required; /* Landing and driver recovery are separate facts. */
    char detail[4352];
    struct dl_row row; /* the row the verdict was read from */
};

static void dl_attach(const struct zcl_command_request *req,
                      struct zcl_command_reply *reply, bool publish);

/* The row `seq` names: live in queue.jsonl, or settled in outcomes.jsonl. */
static bool dl_drive_row(long long seq, struct dl_row *out, char wt[4096])
{
    struct dl_dirs d;
    struct dl_row *rows = NULL;
    size_t count = 0;
    char path[4096 + 32];
    bool found = false;
    if (!dl_dirs_make(&d) ||
        snprintf(path, sizeof(path), "%s/queue.jsonl", d.land) >=
            (int)sizeof(path) ||
        !dl_load_rows(path, &rows, &count, NULL, 0))
        return false;
    for (size_t i = 0; i < count && !found; i++) {
        if (rows[i].seq != seq)
            continue;
        *out = rows[i];
        found = true;
    }
    free(rows);
    if (!found && !dl_chain_outcome(&d, seq, out, &found))
        return false;
    (void)snprintf(wt, 4096, "%s", d.wt);
    return found;
}

static void dl_drive_judge_row(const struct dl_row *row, const char *wt,
                               struct dl_drive_verdict *v)
{
    char failed[4096];
    v->row = *row;
    if (strcmp(row->state, "landed") == 0) {
        v->kind = DL_DRIVE_LANDED;
    } else if (dlhg_is_parked(row)) {
        v->kind = DL_DRIVE_PARKED;
    } else if (strcmp(row->state, "queued") == 0 ||
               strcmp(row->state, "inflight") == 0) {
        v->kind = DL_DRIVE_CONTINUE;
    } else if (strcmp(row->state, "failed") == 0 && dl_sha_ok(row->local) &&
               dl_sha_ok(row->base) &&
               zcl_dev_proof_failure_path(wt, row->local, row->base, failed,
                                          sizeof(failed))) {
        v->kind = DL_DRIVE_PROOF_FAILED;
        (void)snprintf(v->detail, sizeof(v->detail), "%s", failed);
    } else {
        v->kind = DL_DRIVE_REFUSED;
        (void)snprintf(v->detail, sizeof(v->detail), "row_%s: %s", row->state,
                       row->detail[0] ? row->detail : "no detail recorded");
    }
}

/* A session that ended in a typed refusal. A stale or unbuildable producer
 * carries the operator command that clears it. */
static void dl_drive_judge_reply(const struct zcl_command_reply *reply,
                                 struct dl_drive_verdict *v)
{
    const char *code;
    if (!reply) {
        v->kind = DL_DRIVE_REFUSED;
        (void)snprintf(v->detail, sizeof(v->detail), "no_reply");
        return;
    }
    code = reply->error.code;
    if (reply->status == ZCL_COMMAND_STATUS_PASSED) {
        v->kind = DL_DRIVE_CONTINUE;
    } else if (strcmp(code, "PUBLICATION_INTENT_REQUIRED") == 0) {
        v->kind = DL_DRIVE_ATTACH;
    } else {
        v->kind = DL_DRIVE_REFUSED;
        (void)snprintf(v->detail, sizeof(v->detail), "%s: %s%s", code,
                       reply->error.evidence,
                       strncmp(code, "PROOF_PRODUCER_", 15) == 0
                           ? " (rebuild with make dev-bin, then drive again)"
                           : "");
    }
}

/* One round: a session, then the intent it may ask for, then the row. */
static void dl_drive_round(const struct zcl_command_request *req,
                           struct zcl_command_reply *reply, long long seq,
                           struct dl_drive_verdict *v)
{
    struct dl_row row;
    char wt[4096];
    if (!dl_drive_row(seq, &row, wt)) {
        v->kind = DL_DRIVE_REFUSED;
        (void)snprintf(v->detail, sizeof(v->detail), "unknown_seq_%lld", seq);
        return;
    }
    dl_drive_judge_row(&row, wt, v);
    if (v->kind != DL_DRIVE_CONTINUE)
        return;
    dl_drive_session(req, reply);
    dl_drive_judge_reply(reply, v);
    if (v->kind == DL_DRIVE_ATTACH ||
        strcmp(reply->error.code, "PUBLICATION_HELD") == 0) {
        struct dl_dirs d;
        char proof[65];
        if (dl_drive_row(seq, &row, wt) && dl_dirs_make(&d) &&
            dl_publication_proof_digest(&d, &row, proof) &&
            dlhg_park(&d, seq, row.local, row.base, &v->row)) {
            v->kind = DL_DRIVE_PARKED;
            return;
        }
        dl_drive_reply_reset(reply);
        dl_attach(req, reply, false);
        dl_drive_judge_reply(reply, v);
        if (v->kind == DL_DRIVE_ATTACH)
            v->kind = DL_DRIVE_REFUSED;
    }
    if (v->kind != DL_DRIVE_CONTINUE)
        return;
    if (!dl_drive_row(seq, &row, wt)) {
        v->kind = DL_DRIVE_REFUSED;
        (void)snprintf(v->detail, sizeof(v->detail), "unknown_seq_%lld", seq);
        return;
    }
    dl_drive_judge_row(&row, wt, v);
}

static void dl_drive_fail(struct zcl_command_reply *reply, long long seq,
                          const struct dl_drive_verdict *v)
{
    char cmd[96];
    const char *code = "DRIVE_STOPPED", *evidence = cmd;
    const char *msg = "the round budget ended with the row still live";
    (void)snprintf(cmd, sizeof(cmd), "z23 dev land drive --seq=%lld", seq);
    if (v->kind == DL_DRIVE_PROOF_FAILED) {
        code = "DRIVE_PROOF_FAILED";
        msg = "the exact proof of this pair failed";
        evidence = v->detail;
    } else if (v->kind == DL_DRIVE_REFUSED) {
        code = "DRIVE_REFUSED";
        msg = "the drive cannot continue this row";
        evidence = v->detail;
    }
    dl_fail(reply, code, "drive", msg, evidence);
    reply->error.retryable = v->kind == DL_DRIVE_CONTINUE;
    (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action),
                   "%s%s", strstr(v->detail, "PROOF_PRODUCER_")
                               ? "make dev-bin && " : "",
                   v->kind == DL_DRIVE_CONTINUE ? cmd : "z23 dev land status");
}

static bool dl_drive_recovery_facts_ok(const struct json_value *data,
    long long seq, int landed, bool last_landed)
{
    const struct json_value *facts = json_get(data, "failure_facts");
    const struct json_value *s = json_get(facts, "seq"), *n = json_get(facts, "rows_landed");
    const struct json_value *last = json_get(facts, "last_row_landed");
    const struct json_value *recovery = json_get(facts, "recovery_required");
    return s && s->type == JSON_INT && s->val.i == seq &&
        n && n->type == JSON_INT && n->val.i == landed &&
        last && last->type == JSON_BOOL && last->val.b == last_landed &&
        recovery && recovery->type == JSON_BOOL && recovery->val.b;
}

static void dl_drive_recovery_reply(struct zcl_command_reply *reply,
    long long seq, int landed, bool last_landed)
{
    (void)json_push_kv_bool(&reply->data, "recovery_required", true);
    /* Failure envelopes export only opted-in facts, not partial data. Keep
     * a fixed-size summary, independent of batch size and row strings. */
    struct json_value facts = {0};
    json_set_object(&facts);
    bool captured = json_push_kv_int(&facts, "seq", seq) &&
        json_push_kv_int(&facts, "rows_landed", landed) &&
        json_push_kv_bool(&facts, "last_row_landed", last_landed) &&
        json_push_kv_bool(&facts, "recovery_required", true) &&
        json_push_kv(&reply->data, "failure_facts", &facts) &&
        dl_drive_recovery_facts_ok(&reply->data, seq, landed, last_landed);
    json_free(&facts);
    if (!captured) {
        /* Do not export a partially copied facts object. The fixed error
         * evidence below retains the observed counts without allocation. */
        json_free(&reply->data);
        json_set_object(&reply->data);
    }
    char evidence[240];
    (void)snprintf(evidence, sizeof(evidence),
        "seq=%lld rows_landed=%d last_row_landed=%d facts=%s; no further row dispatched; inspect dev land status",
        seq, landed, last_landed, captured ? "captured" : "allocation_failed");
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_BLOCKED,
        ZCL_COMMAND_EXIT_FAILED, "SELFUPGRADE_RECOVERY_REQUIRED", "drive", false,
        true, "driver state requires recovery; recorded landings remain valid",
        evidence);
}

static void dl_drive_outcome(struct zcl_command_reply *reply, long long seq,
                             int rounds, const struct dl_drive_verdict *v)
{
    static const char *const names[] = { "stopped", "stopped", "landed",
                                         "proof_failed", "refused", "parked" };
    dl_drive_reply_reset(reply);
    (void)json_push_kv_str(&reply->data, "outcome", names[v->kind]);
    (void)json_push_kv_int(&reply->data, "rounds", rounds);
    if (v->kind == DL_DRIVE_LANDED) {
        /* The verdict carries the row it was judged from: a landed reply
         * never depends on a second read of the queue. */
        dl_step_reply(reply, &v->row, "landed");
        if (v->recovery_required) dl_drive_recovery_reply(reply, seq, 1, true);
        return;
    }
    (void)json_push_kv_int(&reply->data, "seq", seq);
    if (v->kind == DL_DRIVE_PARKED) {
        reply->status = ZCL_COMMAND_STATUS_PASSED;
        reply->exit_code = 0;
        return;
    }
    if (v->kind == DL_DRIVE_PROOF_FAILED)
        (void)json_push_kv_str(&reply->data, "failed_path", v->detail);
    if (v->kind == DL_DRIVE_REFUSED)
        (void)json_push_kv_str(&reply->data, "reason", v->detail);
    dl_drive_fail(reply, seq, v);
}

#if defined(ZCL_TESTING)
static void (*g_dl_judged_hook)(void);
static void (*g_dl_trial_entry_hook)(void);

void zcl_native_dev_land_test_trial_entry_hook(void (*hook)(void))
{
    g_dl_trial_entry_hook = hook;
}

void zcl_native_dev_land_test_judged_hook(void (*hook)(void))
{
    g_dl_judged_hook = hook;
}
#endif

/* Between a drive's last judgement and its reply; a test uses it to break
 * the queue files and prove the reply never reads them again. */
static void dl_drive_judged(void)
{
#if defined(ZCL_TESTING)
    if (g_dl_judged_hook)
        g_dl_judged_hook();
#endif
}

#if defined(__linux__)
/* Only the process that holds drive.lock may cross this boundary. The child
 * receives that same open file description, never a claim based on an env var. */
static _Thread_local int g_dl_su_fd = -1;
static _Thread_local bool g_dl_su_trial_child;
#define DL_SU_LOCK_ENV "ZCL_LAND_SU_LOCK_FD"
#define DL_SU_SEQ_ENV "ZCL_LAND_SU_TRIAL_SEQ"
#define DL_SU_ROW_ENV "ZCL_LAND_SU_TRIAL_ROW"
#define DL_SU_PROVE_ENV "ZCL_LAND_SU_PROVE"

struct dl_su_args {
    char input[16384], view[40], budget[64], items[64], cursor[280];
    char lock[80], seq[80], row[100], prove[48], source[4160];
    const char *argv[16];
    const char **env;
};

static bool dl_su_input(const struct zcl_command_request *req, long long seq,
                         char *out, size_t cap)
{
    struct json_value input = {0};
    json_set_object(&input);
    bool ok = req->input && req->input->type == JSON_OBJ;
    for (size_t i = 0; ok && i < req->input->num_children; ++i) {
        const char *key = req->input->keys[i];
        if (seq && (!strcmp(key, "seq") || !strcmp(key, "prove") ||
                    !strcmp(key, "max_rows"))) continue;
        ok = json_push_kv(&input, key, &req->input->children[i]);
    }
    if (ok && seq) ok = json_push_kv_int(&input, "seq", seq);
    size_t n = ok && cap > 8 ? json_write(&input, out + 8, cap - 8) : 0;
    if (n && n < cap - 8) memcpy(out, "--input=", 8);
    json_free(&input);
    return n > 0 && n < cap - 8;
}

static bool dl_su_environment(struct dl_su_args *a, const char *source,
                              long long seq, const char *row)
{
    extern char **environ;
    size_t count = 0, used = 0;
    while (environ && environ[count]) {
        if (++count > 4096) return false;
    }
    a->env = zcl_calloc(count + 7, sizeof(*a->env), "land selfupgrade child env");
    if (!a->env) return false;
    for (size_t i = 0; i < count; ++i) {
        /* Z23_OUTPUT=compact would drop the next-hint reasons dl_su_next
         * requires from the child driver's reply: the trial always reads the
         * default envelope. */
        if (!strncmp(environ[i], "ZCL_LAND_SU_", 12) ||
            !strncmp(environ[i], "Z23_OUTPUT=", 11) ||
            !strncmp(environ[i], "ZCL_DEV_SOURCE_ROOT=", 20)) continue;
        a->env[used++] = environ[i];
    }
    (void)snprintf(a->lock, sizeof(a->lock), DL_SU_LOCK_ENV "=%d", g_dl_su_fd);
    if (snprintf(a->source, sizeof(a->source), "ZCL_DEV_SOURCE_ROOT=%s", source) >=
        (int)sizeof(a->source)) return false;
    a->env[used++] = a->lock;
    a->env[used++] = a->source;
    if (seq) {
        (void)snprintf(a->seq, sizeof(a->seq), DL_SU_SEQ_ENV "=%lld", seq);
        (void)snprintf(a->row, sizeof(a->row), DL_SU_ROW_ENV "=%s", row);
        (void)snprintf(a->prove, sizeof(a->prove), DL_SU_PROVE_ENV "=%d", g_dl_prove_mode);
        a->env[used++] = a->seq; a->env[used++] = a->row; a->env[used++] = a->prove;
    }
    a->env[used] = NULL;
    return true;
}

#if defined(ZCL_TESTING)
/* Whether the self-upgrade trial child environment holds an entry starting
 * with `prefix`. */
bool zcl_native_dev_land_test_su_env_has(const char *prefix);
bool zcl_native_dev_land_test_su_env_has(const char *prefix)
{
    struct dl_su_args *a = zcl_calloc(1, sizeof(*a), "land selfupgrade test args");
    bool has = false;
    if (!a) return false;
    if (dl_su_environment(a, "/src", 0, NULL))
        for (size_t i = 0; a->env[i]; ++i)
            has = has || !strncmp(a->env[i], prefix, strlen(prefix));
    free(a->env);
    free(a);
    return has;
}
#endif

static bool dl_su_arguments(struct dl_su_args *a,
    const struct zcl_command_request *req, long long seq, const char *row)
{
    const char *source = zcl_native_source_root(req);
    if (!source || !source[0] || !dl_su_input(req, seq, a->input, sizeof(a->input)) ||
        !dl_su_environment(a, source, seq, row)) return false;
    size_t n = 0;
    a->argv[n++] = "z23-dev"; a->argv[n++] = "dev"; a->argv[n++] = "land";
    a->argv[n++] = "drive"; a->argv[n++] = a->input; a->argv[n++] = "--json";
    (void)snprintf(a->view, sizeof(a->view), "--view=%s", req->view ? req->view : "full");
    a->argv[n++] = a->view;
    if (req->budget_bytes) {
        (void)snprintf(a->budget, sizeof(a->budget), "--budget-bytes=%zu", req->budget_bytes);
        a->argv[n++] = a->budget;
    }
    if (req->max_items) {
        (void)snprintf(a->items, sizeof(a->items), "--max-items=%zu", req->max_items);
        a->argv[n++] = a->items;
    }
    if (req->cursor) {
        if (snprintf(a->cursor, sizeof(a->cursor), "--cursor=%s", req->cursor) >=
            (int)sizeof(a->cursor)) return false;
        a->argv[n++] = a->cursor;
    }
    a->argv[n] = NULL;
    return true;
}

static bool dl_su_cancel(void *opaque)
{
    const struct zcl_command_request *req = opaque;
    const struct zcl_command_invocation_runtime *run = req->context->invocation;
    return run && run->cancelled && run->cancelled(run->cancel_context);
}

static bool dl_su_run(const struct zcl_command_request *req, int image,
    long long seq, const char *row, struct zcl_devloop_process_result *result)
{
    struct dl_su_args *a = zcl_calloc(1, sizeof(*a), "land selfupgrade child args");
    if (!a) return false;
    /* Preserve the existing maximum per-round producer budgets. A delegated
     * whole drive may contain up to sixteen rows; it must not inherit the
     * twenty-second read-only decision timeout. Cancellation remains active. */
    int rows = 1;
    const struct json_value *limit = json_get(req->input, "max_rows");
    if (!seq && limit && limit->type == JSON_INT && limit->val.i > 0 && limit->val.i <= 16)
        rows = (int)limit->val.i;
    int budget = rows * DL_DRIVE_ROUNDS *
        (DL_PRODUCER_BUILD_TIMEOUT_MS + DL_PRODUCER_PROOF_TIMEOUT_MS + DL_LINT_TIMEOUT_MS);
    bool ok = dl_su_arguments(a, req, seq, row) &&
        zcl_devloop_process_run_fd_inherit(zcl_native_source_root(req), image,
            a->argv, a->env, g_dl_su_fd, budget, dl_su_cancel, (void *)req, result);
    free(a->env); free(a);
    return ok;
}

static int dl_su_image(const char *root, bool pending,
    struct zcl_land_selfupgrade_binding *binding, char *why, size_t cap)
{
    int fd = -1;
    uint8_t digest[32];
    char path[ZCL_LAND_SELFUPGRADE_PATH_MAX];
    if (!zcl_land_selfupgrade_binding_read(root, pending, binding) ||
        !zcl_land_selfupgrade_slot_path(root, binding->commit, path, sizeof(path))) {
        (void)snprintf(why, cap, "%s", "driver_binding_unavailable");
        return -1;
    }
    if (!zcl_dev_proof_open_reused_executable(binding->proof_root, binding->commit,
        binding->base, path, &fd, digest, why, cap)) return -1;
    return fd;
}

static bool dl_su_running_image(int admitted)
{
    FILE *self = os_proc_open_self_exe();
    if (!self) return false;
    struct stat a, b;
    bool same = fstat(admitted, &a) == 0 && fstat(fileno(self), &b) == 0 &&
        a.st_size > 0 && a.st_size == b.st_size;
    char x[8192], y[8192];
    for (off_t at = 0; same && at < a.st_size;) {
        ssize_t n, m;
        do { n = pread(admitted, x, sizeof(x), at); } while (n < 0 && errno == EINTR);
        if (n <= 0) { same = false; break; }
        do { m = pread(fileno(self), y, (size_t)n, at); } while (m < 0 && errno == EINTR);
        same = m == n && memcmp(x, y, (size_t)n) == 0;
        at += n;
    }
    fclose(self);
    return same;
}

/* The runner retains diagnostic stderr as well as stdout. Admit exactly one
 * complete command envelope, never a substring or a truncated last reply. */
static bool dl_su_envelope(const struct zcl_devloop_process_result *p,
                            const char *command, struct json_value *out)
{
    if (p->output_truncated || memchr(p->output, '\0', p->output_len)) return false;
    size_t at = 0;
    unsigned found = 0;
    while (at < p->output_len) {
        size_t end = at;
        while (end < p->output_len && p->output[end] != '\n') ++end;
        struct json_value line = {0};
        if (p->output[at] == '{' && json_read(&line, p->output + at, end - at)) {
            const char *schema = json_get_str(json_get(&line, "schema"));
            const char *leaf = json_get_str(json_get(&line, "command"));
            if (schema && leaf && !strcmp(schema, "zcl.result.v1") && !strcmp(leaf, command)) {
                if (++found != 1 || !json_copy_checked(out, &line)) {
                    json_free(&line); return false;
                }
            }
        }
        json_free(&line);
        at = end + 1;
    }
    return found == 1;
}

static bool dl_su_string(const struct json_value *j, const char *key,
                          char *out, size_t cap)
{
    const struct json_value *v = json_get(j, key);
    if (!v) { out[0] = '\0'; return true; }
    const char *s = json_get_str(v);
    if (!s || strlen(s) >= cap) return false;
    memcpy(out, s, strlen(s) + 1);
    return true;
}

static bool dl_su_error(const struct json_value *j, struct zcl_command_error *e)
{
    struct { const char *key; char *out; size_t cap; } fields[] = {
        {"code", e->code, sizeof(e->code)}, {"message", e->message, sizeof(e->message)},
        {"phase", e->phase, sizeof(e->phase)}, {"current_state", e->current_state, sizeof(e->current_state)},
        {"next_action", e->next_action, sizeof(e->next_action)}, {"evidence", e->evidence, sizeof(e->evidence)},
        {"failure_id", e->failure_id, sizeof(e->failure_id)},
    };
    if (!j || j->type != JSON_OBJ) return false;
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i)
        if (!dl_su_string(j, fields[i].key, fields[i].out, fields[i].cap)) return false;
    struct { const char *key; bool *out; } flags[] = {
        {"retryable", &e->retryable}, {"human_action_required", &e->human_action_required},
        {"mutated", &e->mutated},
    };
    for (size_t i = 0; i < sizeof(flags) / sizeof(flags[0]); ++i) {
        const struct json_value *v = json_get(j, flags[i].key);
        if (v && v->type != JSON_BOOL) return false;
        *flags[i].out = v && v->val.b;
    }
    return e->code[0] && e->message[0];
}

static bool dl_su_next(const struct json_value *j, struct zcl_command_reply *reply)
{
    if (!j) return true;
    if (j->type != JSON_ARR || j->num_children > ZCL_COMMAND_MAX_NEXT) return false;
    for (size_t i = 0; i < j->num_children; ++i) {
        const struct json_value *item = &j->children[i];
        struct zcl_command_next *next = &reply->next[i];
        const struct json_value *input = json_get(item, "input");
        if (!dl_su_string(item, "command", next->command, sizeof(next->command)) ||
            !next->command[0] || !dl_su_string(item, "reason", next->reason, sizeof(next->reason)))
            return false;
        size_t n = input ? json_write(input, next->input_json, sizeof(next->input_json)) : 0;
        if (!n || n >= sizeof(next->input_json)) return false;
        ++reply->next_count;
    }
    return true;
}

static bool dl_su_reply_body(const struct json_value *j, bool successful,
                              struct zcl_command_reply *reply)
{
    const char *schema = json_get_str(json_get(j, "data_schema"));
    const struct json_value *data = json_get(j, "data");
    if (successful)
        return schema && !strcmp(schema, "zcl.land.v1") &&
            data && data->type == JSON_OBJ && json_copy_checked(&reply->data, data);
    const struct json_value *error = json_get(j, "error");
    const struct json_value *facts = json_get(error, "facts");
    return dl_su_error(error, &reply->error) &&
        (!facts || (facts->type == JSON_OBJ &&
                    json_push_kv(&reply->data, "failure_facts", facts)));
}

static bool dl_su_reply_value(const struct json_value *j,
    const struct zcl_devloop_process_result *p, struct zcl_command_reply *reply)
{
    const char *status = json_get_str(json_get(j, "status"));
    const struct json_value *ok = json_get(j, "ok");
    if (!status || !ok || ok->type != JSON_BOOL ||
        p->exit_code < 0 || p->exit_code > ZCL_COMMAND_EXIT_INTERNAL)
        return false;
    int selected = -1;
    for (int i = ZCL_COMMAND_STATUS_PASSED; i <= ZCL_COMMAND_STATUS_FAILED; ++i)
        if (!strcmp(status, zcl_command_status_name((enum zcl_command_status)i))) selected = i;
    if (selected < 0 || ok->val.b != (selected <= ZCL_COMMAND_STATUS_ACCEPTED) ||
        ok->val.b != (p->exit_code == 0)) return false;
    reply->status = (enum zcl_command_status)selected;
    reply->exit_code = (enum zcl_command_exit)p->exit_code;
    return dl_su_reply_body(j, ok->val.b, reply) &&
        dl_su_next(json_get(j, "next"), reply);
}

static bool dl_su_reply(const struct zcl_command_request *req,
    const struct zcl_devloop_process_result *p, struct zcl_command_reply *reply)
{
    struct json_value wire = {0};
    dl_drive_reply_reset(reply);
    bool ok = !p->timed_out && !p->cancelled && !p->term_signal &&
        dl_su_envelope(p, req->spec->path, &wire) && dl_su_reply_value(&wire, p, reply);
    json_free(&wire);
    if (!ok) {
        dl_drive_reply_reset(reply);
        dl_fail(reply, "SELFUPGRADE_CHILD_UNCERTAIN", "drive",
                "the adopted driver left no complete bound reply", "inspect dev land status before resuming");
        reply->error.mutated = true;
        (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action), "z23 dev land status");
    }
    return ok;
}

static bool dl_su_row_snapshot(const struct zcl_command_request *req,
                               long long seq, char row[65])
{
    struct json_value input = {0};
    struct zcl_command_reply observed;
    struct dl_decision_spec spec = {0};
    struct zcl_command_request scoped = *req;
    json_set_object(&input);
    if (!json_push_kv_int(&input, "seq", seq)) { json_free(&input); return false; }
    scoped.input = &input;
    zcl_command_reply_init(&observed, "zcl.land.v1");
    dl_decision(&scoped, &spec, &observed);
    const char *sha = json_get_str(json_get(&observed.data, "row_sha3"));
    bool ok = observed.status == ZCL_COMMAND_STATUS_PASSED && dl_hex_ok(sha, 64);
    if (ok) memcpy(row, sha, 65);
    zcl_command_reply_free(&observed); json_free(&input);
    return ok;
}

static bool dl_su_shadow(const struct zcl_command_request *req, int image,
                          long long seq, char wire[8192])
{
    struct dl_su_args *a = zcl_calloc(1, sizeof(*a), "land decision child args");
    struct zcl_devloop_process_result *p = zcl_calloc(1, sizeof(*p), "land decision result");
    struct json_value reply = {0};
    if (!a || !p) { free(a); free(p); return false; }
    char selector[64];
    (void)snprintf(selector, sizeof(selector), "--seq=%lld", seq);
    const char *args[] = {"z23-dev", "dev", "land", "decision", selector, "--json", NULL};
    const char *source = zcl_native_source_root(req);
    bool environment = source && dl_su_environment(a, source, 0, NULL);
    bool ran = environment && zcl_devloop_process_run_fd_inherit(
        source, image, args, a->env, g_dl_su_fd, 20000, dl_su_cancel, (void *)req, p);
#if defined(ZCL_TESTING)
    int run_errno = environment && !ran ? errno : 0;
#endif
    bool exited = ran && p->exit_code == 0 && !p->timed_out && !p->cancelled && !p->term_signal;
    bool envelope = exited && dl_su_envelope(p, "dev.land.decision", &reply);
    bool ok = envelope;
#if defined(ZCL_TESTING)
    if (!ok)
        fprintf(stderr, "[test selfupgrade shadow] source=%d environment=%d ran=%d errno=%d exit=%d signal=%d timeout=%d cancelled=%d bytes=%zu truncated=%d envelope=%d\n",
                source != NULL, environment, ran, run_errno, p->exit_code, p->term_signal,
                p->timed_out, p->cancelled, p->output_len, p->output_truncated, envelope);
#endif
    size_t n = ok ? json_write(&reply, wire, 8192) : 0;
    json_free(&reply); free(a->env); free(a); free(p);
    return n > 0 && n < 8192;
}

static bool dl_su_shadow_binding(const char *wire, const char *row)
{
    struct json_value j = {0};
    bool ok = json_read(&j, wire, strlen(wire));
    const struct json_value *data = ok ? json_get(&j, "data") : NULL;
    const char *sha = json_get_str(json_get(data, "row_sha3"));
    ok = sha && !strcmp(sha, row);
    json_free(&j);
    return ok;
}

static enum zcl_land_selfupgrade_verdict dl_su_observe(
    const struct zcl_command_request *req, const struct dl_dirs *d,
    const struct zcl_land_selfupgrade_binding *candidate, int image,
    long long seq, char row[65])
{
    FILE *self = os_proc_open_self_exe();
    char current[8192] = "", proposed[8192] = "", after[65];
    bool before = self && dl_su_row_snapshot(req, seq, row);
    bool current_ok = before && dl_su_shadow(req, fileno(self), seq, current);
    bool proposed_ok = current_ok && dl_su_shadow(req, image, seq, proposed);
    bool current_bound = proposed_ok && dl_su_shadow_binding(current, row);
    bool proposed_bound = current_bound && dl_su_shadow_binding(proposed, row);
    bool after_ok = proposed_bound && dl_su_row_snapshot(req, seq, after);
    bool coherent = after_ok && !strcmp(row, after);
#if defined(ZCL_TESTING)
    if (!coherent)
        fprintf(stderr, "[test selfupgrade observe] seq=%lld self=%d before=%d current=%d proposed=%d current_bound=%d proposed_bound=%d after=%d same=%d\n",
                seq, self != NULL, before, current_ok, proposed_ok, current_bound,
                proposed_bound, after_ok, coherent);
#endif
    if (self) fclose(self);
    /* A changed observation resets the streak. Neither comparison executes a
     * queue transition, and no exclusive step lock is held across either. */
    return zcl_land_selfupgrade_observe_captured(d->land, candidate->commit, seq,
        coherent ? current : "", coherent ? proposed : "", ZCL_LAND_SELFUPGRADE_AGREE_ROWS);
}

static bool dl_su_driver_checkout(const struct dl_dirs *d, const struct dl_row *row)
{
    char head[80], changed[8192], dirty[64];
    const char *head_args[] = {"rev-parse", "--verify", "--quiet", "HEAD^{commit}", NULL};
    const char *dirty_args[] = {"status", "--porcelain", "--untracked-files=no", NULL};
    const char *diff_args[] = {"diff", "--name-only", row->base, row->local, "--",
        "tools/command/native_dev_land*", "tools/dev/dev_land*", NULL};
    if (dl_git(d->wt, head_args, head, sizeof(head), 10000) != 0) return false;
    dl_trim(head);
    return dl_sha_ok(head) && !strcmp(head, row->local) &&
        dl_git(d->wt, dirty_args, dirty, sizeof(dirty), 10000) == 0 && !dirty[0] &&
        dl_git(d->wt, diff_args, changed, sizeof(changed), 10000) == 0 &&
        zcl_land_selfupgrade_touches_driver(changed);
}

static void dl_su_prepare(const struct dl_row *row)
{
    struct dl_dirs d;
    if (g_dl_su_trial_child || !zcl_land_selfupgrade_enabled() ||
        strcmp(row->state, "landed") || !dl_chain_pair_bound(row) ||
        !dl_publication_receipt_verify(row) || !dl_dirs_make(&d) ||
        !dl_su_driver_checkout(&d, row)) return;
    char why[160];
    struct zcl_land_selfupgrade_binding binding = {0};
    char artifact[4352];
    if (strlen(d.wt) >= sizeof(binding.proof_root) ||
        snprintf(artifact, sizeof(artifact), "%s/build/bin/z23-dev", d.wt) >= (int)sizeof(artifact)) return;
    memcpy(binding.commit, row->local, 41); memcpy(binding.base, row->base, 41);
    (void)snprintf(binding.proof_root, sizeof(binding.proof_root), "%s", d.wt);
    int fd = -1;
    uint8_t digest[32];
    if (!zcl_dev_proof_open_reused_executable(d.wt, row->local, row->base,
            artifact, &fd, digest, why, sizeof(why))) {
        dl_log(row, why);
        return; /* The already-verified landing remains successful. */
    }
    if (!zcl_land_selfupgrade_prepare(d.land, &binding, fd))
        dl_log(row, "selfupgrade_prepare_uncertain: recover state/pointer before adoption");
    close(fd);
}

/* Child timing is diagnostic, never proof or publication authority. */
static void dl_su_proof_read(const struct zcl_command_reply *reply)
{
    const struct json_value *p = json_get(&reply->data, "trial_proof");
    const struct json_value *ran = json_get(p, "ran"), *ms = json_get(p, "ms");
    const char *local = json_get_str(json_get(p, "local"));
    const char *base = json_get_str(json_get(p, "base"));
    g_dl_prove = (struct dl_prove_run){ .unknown = true };
    if (!ran || ran->type != JSON_BOOL || !ms || ms->type != JSON_INT ||
        json_get_int(ms) < 0 || !local || !base ||
        (local[0] && !dl_sha_ok(local)) || (base[0] && !dl_sha_ok(base))) return;
    g_dl_prove.unknown = false;
    g_dl_prove.ran = json_get_bool(ran);
    g_dl_prove.ms = json_get_int(ms);
    (void)snprintf(g_dl_prove.local, sizeof(g_dl_prove.local), "%s", local);
    (void)snprintf(g_dl_prove.base, sizeof(g_dl_prove.base), "%s", base);
}

static void dl_su_proof_write(struct zcl_command_reply *reply)
{
    struct json_value p = {0};
    json_set_object(&p);
    (void)(json_push_kv_bool(&p, "ran", g_dl_prove.ran) &&
        json_push_kv_int(&p, "ms", g_dl_prove.ms) &&
        json_push_kv_str(&p, "local", g_dl_prove.local) &&
        json_push_kv_str(&p, "base", g_dl_prove.base) &&
        json_push_kv(&reply->data, "trial_proof", &p));
    json_free(&p);
}

struct dl_su_trial {
    struct dl_dirs dirs;
    struct zcl_land_selfupgrade_binding candidate;
    struct dl_row before;
    long long seq;
    char identity[65];
};

struct dl_su_trial_evidence {
    bool bound, ran, replied, same, landed, confirmed, finished;
    struct dl_row settled;
    char wt[4096];
};

static bool dl_su_shadow_stopped(const struct zcl_command_request *req,
    const struct dl_dirs *d, enum zcl_land_selfupgrade_verdict observed,
    struct dl_drive_verdict *v)
{
    if (dl_su_cancel((void *)req) || zcl_devloop_process_cancel_requested()) {
        v->kind = DL_DRIVE_REFUSED;
        (void)snprintf(v->detail, sizeof(v->detail), "selfupgrade_shadow_cancelled");
        return true;
    }
    if (observed == ZCL_LAND_SU_ERROR && !zcl_land_selfupgrade_recover(d->land)) {
        v->kind = DL_DRIVE_REFUSED;
        (void)snprintf(v->detail, sizeof(v->detail), "selfupgrade_recovery_required");
        return true;
    }
    return false;
}

static bool dl_su_bind_row(const struct zcl_command_request *req,
                           const struct dl_su_trial *trial)
{
    char after[65];
    return !dl_su_cancel((void *)req) &&
        !zcl_devloop_process_cancel_requested() &&
        dl_su_row_snapshot(req, trial->seq, after) && !strcmp(trial->identity, after) &&
        zcl_land_selfupgrade_bind_trial(trial->dirs.land, trial->candidate.commit,
                                       trial->seq, trial->identity);
}

/* Native state and its signed publication receipt remain the authority.
 * The child's reply can confirm execution, never invent a landing. */
static void dl_su_trial_reconcile(const struct zcl_command_request *req,
    const struct dl_su_trial *trial, const struct zcl_devloop_process_result *p,
    struct zcl_command_reply *reply, struct dl_su_trial_evidence *e)
{
    e->replied = e->ran && dl_su_reply(req, p, reply);
    g_dl_prove = (struct dl_prove_run){ .unknown = true };
    if (e->replied) dl_su_proof_read(reply);
    e->same = dl_drive_row(trial->seq, &e->settled, e->wt) &&
        !strcmp(trial->before.tip, e->settled.tip);
    e->landed = e->same && !strcmp(e->settled.state, "landed") &&
        dl_publication_receipt_verify(&e->settled);
    e->confirmed = e->landed && e->replied && p->exit_code == 0 &&
        reply->status == ZCL_COMMAND_STATUS_PASSED &&
        json_get_bool(json_get(&reply->data, "trial_row_transitioned"));
    e->finished = e->bound ? zcl_land_selfupgrade_finish(trial->dirs.land,
        trial->candidate.commit, trial->seq, trial->identity, e->confirmed)
        : zcl_land_selfupgrade_recover(trial->dirs.land);
}

#if defined(ZCL_TESTING)
static void dl_su_trial_diagnostic(long long seq,
    const struct zcl_devloop_process_result *p, const struct zcl_command_reply *reply,
    const struct dl_su_trial_evidence *e)
{
    if (!e->confirmed || !e->finished)
        fprintf(stderr, "[test selfupgrade trial] seq=%lld bound=%d ran=%d result=%d exit=%d signal=%d timeout=%d cancelled=%d bytes=%zu truncated=%d reply_status=%d code=%.80s evidence=%.200s checked=%d transitioned=%d same=%d landed=%d confirmed=%d finished=%d\n",
                seq, e->bound, e->ran, e->replied, p ? p->exit_code : -1, p ? p->term_signal : 0,
                p ? p->timed_out : 0, p ? p->cancelled : 0, p ? p->output_len : 0,
                p ? p->output_truncated : 0, (int)reply->status, reply->error.code,
                reply->error.evidence, json_get_bool(json_get(&reply->data, "trial_row_checked")),
                json_get_bool(json_get(&reply->data, "trial_row_transitioned")),
                e->same, e->landed, e->confirmed, e->finished);
}
#endif

static void dl_su_trial_outcome(const struct dl_su_trial_evidence *e,
                                struct dl_drive_verdict *v)
{
    v->recovery_required = !e->finished;
    if (e->landed) {
        dl_drive_judge_row(&e->settled, e->wt, v);
        if (!e->finished) dl_log(&e->settled, "selfupgrade_finish_uncertain: landing retained; recovery required");
    } else if (e->finished && e->same && dlhg_is_parked(&e->settled)) {
        dl_drive_judge_row(&e->settled, e->wt, v);
    } else {
        v->kind = DL_DRIVE_REFUSED;
        (void)snprintf(v->detail, sizeof(v->detail), "%s",
            e->finished ? "selfupgrade_trial_refused: inspect native outcome before resuming" :
                       "selfupgrade_recovery_required: no row replay authorized");
    }
}

static void dl_su_trial_run(const struct zcl_command_request *req,
    const struct dl_su_trial *trial, int fd, struct zcl_command_reply *reply,
    struct dl_drive_verdict *v)
{
    struct zcl_devloop_process_result *p = zcl_calloc(1, sizeof(*p), "land trial result");
    struct dl_su_trial_evidence e = {0};
    e.bound = p && dl_su_bind_row(req, trial);
    e.ran = e.bound && dl_su_run(req, fd, trial->seq, trial->identity, p);
    close(fd);
    dl_su_trial_reconcile(req, trial, p, reply, &e);
#if defined(ZCL_TESTING)
    dl_su_trial_diagnostic(trial->seq, p, reply, &e);
#endif
    free(p);
    dl_su_trial_outcome(&e, v);
}

static bool dl_su_trial(const struct zcl_command_request *req,
    struct zcl_command_reply *reply, long long seq, struct dl_drive_verdict *v)
{
    struct dl_su_trial trial = {.seq = seq};
    char why[160], wt[4096];
    if (g_dl_su_trial_child || !zcl_land_selfupgrade_enabled() ||
        !dl_dirs_make(&trial.dirs) || !dl_drive_row(seq, &trial.before, wt) ||
        (strcmp(trial.before.state, "queued") && strcmp(trial.before.state, "inflight"))) return false;
    int fd = dl_su_image(trial.dirs.land, true, &trial.candidate, why, sizeof(why));
    if (fd < 0) return false; /* No admitted pending candidate: keep current driver. */
    enum zcl_land_selfupgrade_verdict observed = dl_su_observe(req, &trial.dirs,
        &trial.candidate, fd, seq, trial.identity);
    if (observed != ZCL_LAND_SU_SWITCHED) {
        close(fd);
        return dl_su_shadow_stopped(req, &trial.dirs, observed, v);
    }
    dl_su_trial_run(req, &trial, fd, reply, v);
    return true;
}
#endif

static int dl_drive_run_row(const struct zcl_command_request *req,
                            struct zcl_command_reply *reply, long long seq,
                            struct dl_drive_verdict *v)
{
    int rounds = 0;
#if defined(__linux__)
    if (dl_su_trial(req, reply, seq, v)) {
        if (v->kind == DL_DRIVE_LANDED && !v->recovery_required) dl_su_prepare(&v->row);
        return rounds;
    }
#endif
    while (rounds < DL_DRIVE_ROUNDS && v->kind == DL_DRIVE_CONTINUE) {
        rounds++;
        dl_drive_reply_reset(reply);
        dl_drive_round(req, reply, seq, v);
    }
#if defined(__linux__)
    if (v->kind == DL_DRIVE_LANDED) dl_su_prepare(&v->row);
#endif
    return rounds;
}

static void dl_drive_seq(const struct zcl_command_request *req,
                         struct zcl_command_reply *reply)
{
    struct dl_drive_verdict v = { .kind = DL_DRIVE_CONTINUE };
    long long seq = 0;
    int rounds;
    if (!dl_seq_in(req, &seq)) {
        dl_fail(reply, "BAD_INPUT", "drive",
                "drive --seq names one row by a positive sequence",
                "input.seq");
        return;
    }
    rounds = dl_drive_run_row(req, reply, seq, &v);
    dl_drive_judged();
    dl_drive_outcome(reply, seq, rounds, &v);
#if defined(__linux__)
    if (g_dl_su_trial_child) {
        dl_su_proof_write(reply);
        (void)json_push_kv_bool(&reply->data, "trial_row_checked", g_dl_su_row_checked);
        (void)json_push_kv_bool(&reply->data, "trial_row_transitioned", g_dl_su_row_transitioned);
    }
#endif
}

/* ── drive prove:true max_rows:N ───────────────────────────────────────────
 * Up to N rows, oldest first, each taken to a terminal outcome with its
 * proof run by this drive. One drive at a time: a non-blocking lock in the
 * land directory (the same flock helper the queue and step locks use; the
 * step lock itself is released between steps, so it cannot span a drive).
 * The first row that does not land stops the drive; ZCL_LAND_DRIVE_BUDGET_S
 * stops it starting a row once that many seconds passed. A killed drive loses
 * nothing: the lock dies with it, the row stays in flight, and the next
 * drive resumes it, skipping a proof whose receipt already exists. */

static int dl_drive_lock(struct zcl_command_reply *reply)
{
    struct dl_dirs d;
    char path[4096 + 32], evidence[128] = "another drive is running";
    int fd, pid = 0;
    if (!dl_dirs_make(&d) ||
        snprintf(path, sizeof(path), "%s/drive.lock", d.land) >=
            (int)sizeof(path)) {
        dl_fail(reply, "DRIVE_LOCK_UNAVAILABLE", "drive",
                "the drive lock path is unavailable", "land directory");
        return -1;
    }
    fd = dl_lock_path(path, true);
    if (fd >= 0)
        return fd;
    if (dl_lock_holder_pid(path, &pid, false))
        (void)snprintf(evidence, sizeof(evidence),
                       "another drive holds drive.lock (pid %d)", pid);
    dl_fail(reply, "DRIVE_BUSY", "drive",
            "another drive already holds the lander drive lock", evidence);
    reply->error.retryable = true;
    (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action),
                   "%s", "z23 dev land status");
    return -1;
}

#if defined(__linux__)
static bool dl_su_context(const struct zcl_command_request *req,
                           struct zcl_command_reply *reply)
{
    if (req && req->spec && req->context && req->context->one_shot_process &&
        req->context->dev_build &&
        (!req->context->agent_session || !req->context->agent_session[0])) return true;
    dl_fail(reply, "SELFUPGRADE_CONTEXT_UNSUPPORTED", "drive",
            "driver adoption requires a local one-shot developer invocation",
            "a long-lived or delegated session keeps its existing authority boundary");
    return false;
}

static bool dl_su_decimal(const char *text, long long *value)
{
    if (!text || !*text) return false;
    for (const char *p = text; *p; ++p) if (*p < '0' || *p > '9') return false;
    char *end;
    errno = 0;
    long long n = strtoll(text, &end, 10);
    if (errno || *end || n <= 0) return false;
    *value = n;
    return true;
}

static int dl_su_borrow_lock(struct zcl_command_reply *reply)
{
    const char *locator = getenv("ZCL_LAND_SU_LOCK_FD");
    long long number;
    struct dl_dirs d;
    struct stat st;
    if (!locator) return -2;
    if (!dl_su_decimal(locator, &number) || number < 3 || number > INT_MAX ||
        !dl_dirs_make(&d) || !dl_snapshot_lock_same((int)number, d.land, "drive.lock") ||
        fstat((int)number, &st) != 0 || st.st_nlink != 1 || (st.st_mode & 077) ||
        flock((int)number, LOCK_EX | LOCK_NB) != 0) goto refused;
    int fd = fcntl((int)number, F_DUPFD_CLOEXEC, 3);
    if (fd < 0) goto refused;
    /* FD_CLOEXEC is per descriptor, not per open file description. Close the
     * inherited original, retaining one private CLOEXEC reference. Never
     * LOCK_UN here or on return: that would unlock the parent's descriptor. */
    if (!dl_snapshot_lock_same(fd, d.land, "drive.lock")) { close(fd); goto refused; }
    close((int)number);
    return fd;
refused:
    dl_fail(reply, "SELFUPGRADE_LOCK_REFUSED", "drive",
            "inherited descriptor does not establish exclusive drive ownership", "drive.lock");
    return -1;
}

static bool dl_su_trial_request(const struct zcl_command_request *req,
    const char *selector, const char *row, const char *prove, long long *seq)
{
    long long requested = 0;
    return getenv("ZCL_LAND_SU_LOCK_FD") && dl_su_decimal(selector, seq) &&
        dl_hex_ok(row, 64) && prove && (!strcmp(prove, "0") || !strcmp(prove, "1")) &&
        dl_seq_in(req, &requested) && requested == *seq &&
        !json_get(req->input, "prove") && !json_get(req->input, "max_rows");
}

static bool dl_su_enter_trial(const struct zcl_command_request *req,
                               struct zcl_command_reply *reply)
{
    const char *selector = getenv("ZCL_LAND_SU_TRIAL_SEQ"), *row = getenv("ZCL_LAND_SU_TRIAL_ROW");
    const char *prove = getenv("ZCL_LAND_SU_PROVE");
    if (!selector && !row && !prove) return true;
    long long seq = 0;
    struct dl_dirs d;
    struct zcl_land_selfupgrade_binding binding;
    char why[160], observed[65];
    if (!dl_su_trial_request(req, selector, row, prove, &seq) ||
        !dl_dirs_make(&d)) goto refused;
    int image = dl_su_image(d.land, false, &binding, why, sizeof(why));
    if (image < 0) goto refused;
    bool matches = dl_su_running_image(image) &&
        zcl_land_selfupgrade_trial_matches(d.land, binding.commit, seq, row) &&
        dl_su_row_snapshot(req, seq, observed) && !strcmp(row, observed);
    close(image);
    if (!matches) goto refused;
    g_dl_su_trial_child = true;
    (void)snprintf(g_dl_su_expected_row, sizeof(g_dl_su_expected_row), "%s", row);
    g_dl_prove_mode = strcmp(prove, "1") == 0;
    return true;
refused:
    dl_fail(reply, "SELFUPGRADE_TRIAL_REFUSED", "drive",
            "trial image, row or inherited execution context changed", "no trial transition executed");
    return false;
}

static bool dl_su_forward(const struct zcl_command_request *req,
                           struct zcl_command_reply *reply)
{
    struct dl_dirs d;
    struct zcl_land_selfupgrade_binding binding;
    char path[4192], why[160];
    struct stat st;
    if (!dl_dirs_make(&d)) goto refused;
    if (!zcl_land_selfupgrade_recover(d.land)) goto refused;
    if (snprintf(path, sizeof(path), "%s/current", d.land) >= (int)sizeof(path)) goto refused;
    if (lstat(path, &st) != 0 && errno == ENOENT) return false;
    int image = dl_su_image(d.land, false, &binding, why, sizeof(why));
    if (image < 0) goto refused;
    if (dl_su_running_image(image)) { close(image); return false; }
    struct zcl_devloop_process_result *p = zcl_calloc(1, sizeof(*p), "land adopted result");
    if (!p) { close(image); goto refused; }
    bool ran = dl_su_run(req, image, 0, NULL, p);
    close(image);
    if (ran) (void)dl_su_reply(req, p, reply);
    else {
        dl_fail(reply, "SELFUPGRADE_LAUNCH_REFUSED", "drive",
                "admitted driver did not produce an observed invocation", "inspect native outcomes before resuming");
        reply->error.mutated = true;
    }
    free(p);
    return true;
refused:
    dl_fail(reply, "SELFUPGRADE_RECOVERY_REQUIRED", "drive",
            "current driver state or proof cannot be reconciled", "no unverified driver was executed");
    return true;
}

/* Bare drive runs one session rather than the row loop. Qualify only the
 * landed row that this session returned, under the same drive ownership. */
static void dl_su_prepare_session(const struct zcl_command_request *req,
                                  const struct zcl_command_reply *reply)
{
    if (json_get(req->input, "seq") || json_get(req->input, "max_rows") ||
        json_get(req->input, "prove")) return;
    const char *state = json_get_str(json_get(&reply->data, "state"));
    long long seq = json_get_int(json_get(&reply->data, "seq"));
    struct dl_row row;
    char wt[4096];
    if (state && !strcmp(state, "landed") && seq > 0 && dl_drive_row(seq, &row, wt))
        dl_su_prepare(&row);
}
#endif

static void dl_drive_row_report(struct json_value *out, long long seq,
                                int rounds, const struct dl_drive_verdict *v)
{
    static const char *const names[] = { "stopped", "stopped", "landed",
                                         "proof_failed", "refused", "parked" };
    struct json_value item;
    const char *head = dl_sha_ok(g_dl_prove.local) ? g_dl_prove.local
                                                   : v->row.local;
    const char *base = dl_sha_ok(g_dl_prove.base) ? g_dl_prove.base
                                                  : v->row.base;
    json_init(&item);
    json_set_object(&item);
    (void)(json_push_kv_int(&item, "seq", seq) &&
           json_push_kv_str(&item, "base", base) &&
           json_push_kv_str(&item, "head", head) &&
           (g_dl_prove.unknown || json_push_kv_int(&item, "proof_ms", g_dl_prove.ms)) &&
           json_push_kv_str(&item, "proof", g_dl_prove.unknown ? "unknown" : g_dl_prove.ran ? "ran"
                                            : v->kind == DL_DRIVE_LANDED
                                                ? "receipt_present" : "none") &&
           json_push_kv_str(&item, "outcome", names[v->kind]) &&
           json_push_kv_int(&item, "rounds", rounds) &&
           json_push_back(out, &item));
    json_free(&item);
}

static bool dl_drive_next(long long *seq)
{
    struct dl_dirs d;
    struct dl_row *rows = NULL;
    size_t count = 0;
    char path[4096 + 32];
    bool loaded = dl_dirs_make(&d) &&
        snprintf(path, sizeof(path), "%s/queue.jsonl", d.land) < (int)sizeof(path) &&
        dl_load_rows(path, &rows, &count, NULL, 0);
    const struct dl_row *pick = loaded ? dl_pick_steer(d.wt, rows, count) : NULL;
    *seq = pick ? pick->seq : 0;
    free(rows);
    return loaded;
}

static void dl_drive_rows(const struct zcl_command_request *req,
                          struct zcl_command_reply *reply, int max_rows,
                          bool prove)
{
    struct json_value report;
    struct dl_drive_verdict v = { .kind = DL_DRIVE_LANDED };
    int done = 0, landed = 0, parked = 0;
    bool idle = false;
    int64_t deadline = dl_drain_deadline_ms();
    long long last_seq = 0;
    json_init(&report);
    json_set_array(&report);
    g_dl_prove_mode = prove;
    while (dl_drain_more(done, max_rows, deadline)) {
        struct dl_drive_verdict row_v = { .kind = DL_DRIVE_CONTINUE };
        long long seq = 0;
        int rounds;
        if (!dl_drive_next(&seq)) {
            row_v.kind = DL_DRIVE_REFUSED;
            (void)snprintf(row_v.detail, sizeof(row_v.detail), "%s",
                           "queue_unreadable");
            v = row_v;
            break;
        }
        if (!seq) {
            idle = true;
            break;
        }
        g_dl_prove = (struct dl_prove_run){0};
        rounds = dl_drive_run_row(req, reply, seq, &row_v);
        dl_drive_row_report(&report, seq, rounds, &row_v);
        v = row_v;
        last_seq = seq;
        done++;
        if (row_v.kind == DL_DRIVE_LANDED) landed++;
        if (row_v.kind == DL_DRIVE_PARKED) parked++;
        if ((row_v.kind != DL_DRIVE_LANDED && row_v.kind != DL_DRIVE_PARKED) ||
            row_v.recovery_required)
            break;
    }
    g_dl_prove_mode = false;
    dl_drive_judged();
    if (v.kind == DL_DRIVE_LANDED || v.kind == DL_DRIVE_PARKED) {
        dl_drive_reply_reset(reply);
        (void)json_push_kv_str(&reply->data, "leaf", DL_LEAF);
        (void)json_push_kv_str(&reply->data, "outcome",
                               dlhg_batch_outcome(done, landed, parked, idle));
        (void)json_push_kv_int(&reply->data, "rows_landed", landed);
        (void)json_push_kv_int(&reply->data, "rows_parked", parked);
        reply->status = ZCL_COMMAND_STATUS_PASSED;
        reply->exit_code = 0;
    } else {
        dl_drive_outcome(reply, last_seq, 0, &v);
    }
    (void)json_push_kv(&reply->data, "rows", &report);
    if (v.recovery_required)
        dl_drive_recovery_reply(reply, last_seq, landed, v.kind == DL_DRIVE_LANDED);
    json_free(&report);
}
#endif

/* A drive that names a row (`--seq`) runs to that row's outcome; with
 * `prove` or `max_rows` it drives that many rows in a row, proofs included;
 * otherwise it is a single bounded session over the queue head. */
static void dl_drive_dispatch(const struct zcl_command_request *req,
                              struct zcl_command_reply *reply)
{
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
    if (json_get(req->input, "seq")) {
        if (json_get(req->input, "max_rows") || json_get(req->input, "prove")) {
            dl_fail(reply, "BAD_INPUT", "drive",
                    "seq names one row; max_rows and prove drive the queue",
                    "input.seq with input.max_rows or input.prove");
            return;
        }
        dl_drive_seq(req, reply);
        return;
    }
    if (json_get(req->input, "max_rows") || json_get(req->input, "prove")) {
        int max_rows;
        bool prove;
        if (!dl_drain_rows_in(req, &max_rows, &prove)) {
            dl_fail(reply, "BAD_INPUT", "drive",
                    "max_rows is an integer from 1 to 16; prove is a boolean",
                    "input.max_rows");
            return;
        }
        dl_drive_rows(req, reply, max_rows, prove);
        return;
    }
#endif
    dl_drive_session(req, reply);
}

#if defined(__linux__) && (defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING))
static bool dl_su_drive_admitted(const struct zcl_command_request *req,
                                  struct zcl_command_reply *reply)
{
    if (!dl_su_context(req, reply)) return false;
    if (!req->budget_bytes || req->budget_bytes >= ZCL_COMMAND_ERROR_BUDGET) return true;
    dl_fail(reply, "SELFUPGRADE_REPLY_BUDGET_REQUIRED", "drive",
        "selfupgrade requires at least the standard error reply budget",
        "use budget_bytes >= 3072 to preserve partial landing facts");
    return false;
}

static void dl_su_context_reset(int fd)
{
    g_dl_su_fd = fd;
    g_dl_su_trial_child = false;
    g_dl_su_expected_row[0] = '\0';
    g_dl_su_row_checked = false;
    g_dl_su_row_transitioned = false;
}

/* All trial state is scoped to one invocation that already owns drive.lock. */
static void dl_su_drive_owned(const struct zcl_command_request *req,
    struct zcl_command_reply *reply, int fd, bool upgrade)
{
    dl_su_context_reset(fd);
    bool prior_prove = g_dl_prove_mode;
    g_dl_prove = (struct dl_prove_run){0};
    bool handled = upgrade && (!dl_su_enter_trial(req, reply) ||
        (!g_dl_su_trial_child && dl_su_forward(req, reply)));
#if defined(ZCL_TESTING)
    if (!handled && g_dl_su_trial_child && g_dl_trial_entry_hook)
        g_dl_trial_entry_hook();
#endif
    if (!handled) {
        dl_drive_dispatch(req, reply);
        if (upgrade) dl_su_prepare_session(req, reply);
    }
    g_dl_prove_mode = prior_prove;
    dl_su_context_reset(-1);
}
#endif

/* Every drive, proving or not, holds drive.lock for its whole run: two
 * drives would race each other's rows and proofs. */
static void dl_drive(const struct zcl_command_request *req,
                     struct zcl_command_reply *reply)
{
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
    bool borrowed = false;
    int fd = -2;
#if defined(__linux__)
    bool upgrade = zcl_land_selfupgrade_enabled();
    if (upgrade && !dl_su_drive_admitted(req, reply)) return;
    if (upgrade) {
        fd = dl_su_borrow_lock(reply);
        borrowed = fd >= 0;
        if (fd == -1) return;
    }
#endif
    if (fd == -2) fd = dl_drive_lock(reply);
    if (fd < 0)
        return;
#if defined(__linux__)
    dl_su_drive_owned(req, reply, fd, upgrade);
#else
    dl_drive_dispatch(req, reply);
#endif
    if (borrowed) close(fd);
    else dl_unlock(fd);
#else
    dl_drive_dispatch(req, reply);
#endif
}

/* Dedicated self observation: no control helper is reachable from this path. */
static const char dl_attest_head[] = "db648476e77c14308d77501ad85655e2444043b3";
static const char dl_attest_base[] = "3a93e60ebf922af3d119b9facc1d95803f42844b";
static const char dl_attest_tree[] = "4514cfd63acc408be3d37023656a8e88bc1be2c6";

static bool dl_attest_string(const struct json_value *j, const char *key,
                            const char *expected)
{
    const char *s = json_get_str(json_get(j, key));
    return s && expected && strcmp(s, expected) == 0;
}

static bool dl_attest_binding(const struct json_value *j,
                             const char *image, const char *source)
{
    return j->type == JSON_OBJ && j->num_children == 13 &&
        dl_attest_string(j, "schema", ZCL_LAND_ATTEST_SCHEMA) &&
        dl_attest_string(j, "candidate", dl_attest_head) &&
        dl_attest_string(j, "base", dl_attest_base) &&
        dl_attest_string(j, "tree", dl_attest_tree) &&
        dl_attest_string(j, "executable_sha256", image) &&
        dl_attest_string(j, "compiled_source_sha256", source) &&
        dl_attest_string(j, "service_origin", "UNKNOWN");
}

static bool dl_attest_clock(const struct json_value *j, int64_t now)
{
    const struct json_value *seq = json_get(j, "seq");
    const struct json_value *clock = json_get(j, "observed_at_ms");
    return seq && seq->type == JSON_INT && seq->val.i == 410 &&
        clock && clock->type == JSON_INT && clock->val.i > 0 &&
        now >= clock->val.i && now - clock->val.i <= 5000;
}

static bool dl_attest_flags(const struct json_value *j, bool *enabled)
{
    const struct json_value *unsealed = json_get(j, "unsealed");
    const struct json_value *a = json_get(j, "allow_unsigned_is_one");
    const struct json_value *b = json_get(j, "proof_stub_nonempty");
    const struct json_value *both = json_get(j, "fixture_exception_enabled");
    bool ok = unsealed && unsealed->type == JSON_BOOL && unsealed->val.b &&
        a && a->type == JSON_BOOL && b && b->type == JSON_BOOL &&
        both && both->type == JSON_BOOL && both->val.b == (a->val.b && b->val.b);
    if (ok) *enabled = both->val.b;
    return ok;
}

/* Exact producer record: refuse alternate encodings and embedded-NUL loss. */
static bool dl_attest_wire(const struct json_value *j, const char *wire, size_t length)
{
    char canonical[ZCL_LAND_ATTEST_CAP];
    size_t n = json_write(j, canonical, sizeof(canonical));
    return n == length && n < sizeof(canonical) && memcmp(canonical, wire, n) == 0;
}

/* Canonical fields contain printable ASCII without escapes. Check only the
 * declared span before the legacy reader can advance over Unicode escapes. */
static bool dl_attest_plain_wire(const char *wire, size_t length)
{
    for (size_t i = 0; i < length; ++i) {
        unsigned char c = (unsigned char)wire[i];
        if (c < 0x20 || c > 0x7e || c == '\\') return false;
    }
    return true;
}

bool zcl_dev_land_attestation_decode(const char *wire, size_t length,
    const char *image, const char *source, int64_t now, bool *fixture_enabled)
{
    struct json_value j = {0};
    if (fixture_enabled) *fixture_enabled = false;
    if (!wire || !length || length >= ZCL_LAND_ATTEST_CAP || !fixture_enabled ||
        !dl_hex_ok(image, 64) || !dl_hex_ok(source, 64) || now <= 0) {
        fprintf(stderr, "land attestation: invalid consumer binding\n");
        return false;
    }
    if (!dl_attest_plain_wire(wire, length)) {
        fprintf(stderr, "land attestation: noncanonical wire byte\n");
        return false;
    }
    bool ok = json_read(&j, wire, length) && dl_attest_binding(&j, image, source) &&
        dl_attest_clock(&j, now) && dl_attest_wire(&j, wire, length) &&
        dl_attest_flags(&j, fixture_enabled);
    if (!ok) fprintf(stderr, "land attestation: malformed, stale or foreign self observation\n");
    json_free(&j);
    return ok;
}
static bool dl_join_age(int64_t observed, int64_t now)
{
    return observed > 0 && now >= observed && now - observed <= 5000;
}

static bool dl_join_equal(const char *a, const char *b)
{
    return a && b && *a && strcmp(a, b) == 0;
}

static bool dl_join_identity(const struct zcl_land_launcher_identity *a,
                             const struct zcl_land_launcher_identity *b)
{
    return dl_join_equal(a->unit, b->unit) &&
        dl_join_equal(a->descriptor_sha256, b->descriptor_sha256) &&
        dl_join_equal(a->invocation_id, b->invocation_id) &&
        dl_join_equal(a->boot_id, b->boot_id) &&
        a->manager_uid == b->manager_uid && a->pid == b->pid;
}

static bool dl_join_expected(const struct zcl_land_launcher_identity *expected)
{
    return expected && expected->pid && expected->unit && *expected->unit &&
        dl_hex_ok(expected->descriptor_sha256, 64) &&
        dl_hex_ok(expected->invocation_id, 32) && dl_hex_ok(expected->boot_id, 32);
}

static bool dl_join_matches(const struct zcl_land_launcher_identity *expected,
                            const struct zcl_land_launcher_capture *capture)
{
    const struct zcl_land_launcher_frame *frame = capture->frames;
    return dl_join_identity(expected, &capture->before) &&
        dl_join_identity(expected, &capture->after) &&
        dl_join_identity(expected, &frame->identity) &&
        frame->uid == expected->manager_uid &&
        dl_join_equal(frame->transport, "stdout") && frame->cursor && *frame->cursor;
}

static bool dl_join_fresh(const struct zcl_land_launcher_capture *capture, int64_t now)
{
    const struct zcl_land_launcher_frame *frame = capture->frames;
    return dl_join_age(capture->before.captured_at_ms, now) &&
        dl_join_age(capture->after.captured_at_ms, now) &&
        dl_join_age(frame->identity.captured_at_ms, now) &&
        dl_join_age(frame->journal_at_ms, now) &&
        capture->before.captured_at_ms <= frame->identity.captured_at_ms &&
        frame->journal_at_ms <= frame->identity.captured_at_ms &&
        frame->identity.captured_at_ms <= capture->after.captured_at_ms;
}

bool zcl_dev_land_launcher_join(
    const struct zcl_land_launcher_identity *expected,
    const struct zcl_land_launcher_capture *capture, int64_t now,
    bool *fixture_enabled)
{
    static const char image[] = "d6810cf72e0c0ea08c05e89cb5cd20f37c9d8ecb6f069fc3c38f909bf26af564";
    static const char source[] = "6f0feb89be24e387e3b9cc67074c95172ddb78d9af093dda11dcf3e135bb5248";
    if (fixture_enabled) *fixture_enabled = false;
    if (!dl_join_expected(expected) || !capture || !fixture_enabled ||
        !capture->complete || !capture->frames || capture->frame_count != 1) {
        fprintf(stderr, "land launcher join: missing or ambiguous capture\n");
        return false;
    }
    const struct zcl_land_launcher_frame *frame = capture->frames;
    if (!dl_join_matches(expected, capture) || !dl_join_fresh(capture, now)) {
        fprintf(stderr, "land launcher join: stale or mismatched invocation\n");
        return false;
    }
    if (!zcl_dev_land_attestation_decode(frame->wire, frame->length,
        image, source, now, fixture_enabled)) return false;
    /* The producer's timestamp cannot postdate the journal receipt. Keep the
     * receiver-now check too: an older journal clock must not relax freshness. */
    return zcl_dev_land_attestation_decode(frame->wire, frame->length,
        image, source, frame->journal_at_ms, fixture_enabled);
}

static bool dl_attest_image(char out[65])
{
    if (os_proc_self_exe_identity() != OS_PROC_IMAGE_IDENTITY_RUNNING_IMAGE)
        return false;
    FILE *file = os_proc_open_self_exe();
    if (!file) return false;
    struct sha256_ctx hash;
    uint8_t bytes[8192], digest[32];
    size_t total = 0, n;
    sha256_init(&hash);
    while ((n = fread(bytes, 1, sizeof(bytes), file)) != 0) {
        total += n;
        if (total > 512u * 1024u * 1024u) break;
        sha256_write(&hash, bytes, n);
    }
    bool ok = total > 0 && total <= 512u * 1024u * 1024u &&
        !ferror(file) && feof(file);
    if (fclose(file) != 0) ok = false;
    if (!ok) return false;
    sha256_finalize(&hash, digest);
    zcl_hex_encode(digest, sizeof(digest), out);
    return true;
}

static bool dl_attest_row(const struct dl_row *row)
{
    return row && strcmp(row->state, "inflight") == 0 &&
        strcmp(row->local, dl_attest_head) == 0 &&
        strcmp(row->tip, dl_attest_head) == 0 &&
        strcmp(row->base, dl_attest_base) == 0 &&
        strcmp(row->tree, dl_attest_tree) == 0 &&
        strcmp(row->phase, "prove") == 0 && !row->publication_signature[0] &&
        !row->publication_target[0] && !row->publication_proof[0] &&
        !row->publication_bundle[0] && !row->publication_signer[0];
}

static bool dl_attest_load(struct dl_row *out)
{
    struct dl_dirs d;
    struct dl_row *rows = NULL;
    size_t count = 0, found = 0;
    char path[4096 + 32];
    if (!dl_dirs_resolve(&d, false)) return false;
    int n = snprintf(path, sizeof(path), "%s/queue.jsonl", d.land);
    bool ok = n > 0 && (size_t)n < sizeof(path) &&
        dl_load_rows(path, &rows, &count, NULL, 0);
    for (size_t i = 0; ok && i < count; ++i) {
        if (rows[i].seq != 410) continue;
        *out = rows[i];
        ++found;
    }
    ok = ok && found == 1 && dl_attest_row(out);
    free(rows);
    return ok;
}

static bool dl_attest_encode_flags(struct json_value *j)
{
    const char *allow = dl_allow_unsigned();
    bool a = allow && strcmp(allow, "1") == 0;
    bool b = dl_stub() != NULL;
    return json_push_kv_bool(j, "allow_unsigned_is_one", a) &&
        json_push_kv_bool(j, "proof_stub_nonempty", b) &&
        json_push_kv_bool(j, "fixture_exception_enabled", a && b) &&
        json_push_kv_str(j, "service_origin", "UNKNOWN");
}

static bool dl_attest_encode(struct json_value *j, const struct dl_row *row,
                            const char *image, const char *source, int64_t now)
{
    json_set_object(j);
    return json_push_kv_str(j, "schema", ZCL_LAND_ATTEST_SCHEMA) &&
        json_push_kv_int(j, "seq", 410) &&
        json_push_kv_str(j, "candidate", row->local) &&
        json_push_kv_str(j, "base", row->base) &&
        json_push_kv_str(j, "tree", row->tree) &&
        json_push_kv_bool(j, "unsealed", true) &&
        json_push_kv_str(j, "executable_sha256", image) &&
        json_push_kv_str(j, "compiled_source_sha256", source) &&
        json_push_kv_int(j, "observed_at_ms", now) && dl_attest_encode_flags(j);
}

static void dl_attest_only(struct zcl_command_reply *reply)
{
    struct dl_row row = {0};
    char image[65], wire[ZCL_LAND_ATTEST_CAP];
    const char *source = zcl_build_source_id_sha256();
    int64_t now = (int64_t)platform_time_wall_unix() * 1000;
    struct json_value j = {0};
    bool ok = now > 0 && dl_hex_ok(source, 64) && dl_attest_image(image) &&
        dl_attest_load(&row) && dl_attest_encode(&j, &row, image, source, now);
    size_t length = ok ? json_write(&j, wire, sizeof(wire)) : 0;
    bool enabled;
    ok = length && length < sizeof(wire) &&
        zcl_dev_land_attestation_decode(wire, length, image, source, now, &enabled);
    if (!ok) {
        json_free(&j);
        dl_fail(reply, "ATTESTATION_UNKNOWN", "attest_only",
            "self image/source, clock or exact unsealed row unavailable",
            "no service-origin or publication authority inferred");
        return;
    }
    json_free(&reply->data);
    reply->data = j;
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
}

/* ── dispatcher ────────────────────────────────────────────────────────── */

/* A publication beat blocked on the operator's signed intent. A failed
 * envelope carries no data on the wire, so the exact row, pair and next
 * command also ride in error.evidence and error.next_action; next[] repeats
 * the command in its reason because a leaf may not name itself there. A
 * stored intent that stopped verifying cannot be re-attached (attach
 * refuses it), so that case points at status and names the cancel. */
static void dl_push_intent_blocked(const struct dl_row *row, bool required,
                                   struct zcl_command_reply *reply)
{
    char evidence[256], command[96], reason[160];
    (void)snprintf(evidence, sizeof(evidence),
                   "seq=%lld tip=%.40s base=%.40s head=%.40s",
                   row->seq, row->tip, row->base, row->local);
    if (required) {
        (void)snprintf(command, sizeof(command),
                       "z23 dev land attach --seq=%lld", row->seq);
        (void)snprintf(reason, sizeof(reason),
                       "sign the proven pair, then step: %s", command);
    } else {
        (void)snprintf(command, sizeof(command), "z23 dev land status");
        (void)snprintf(reason, sizeof(reason),
                       "stored intent for seq=%lld no longer verifies; if it "
                       "persists: z23 dev land cancel --seq=%lld",
                       row->seq, row->seq);
    }
    (void)json_push_kv_str(&reply->data, "leaf", DL_LEAF);
    (void)json_push_kv_int(&reply->data, "seq", row->seq);
    (void)json_push_kv_str(&reply->data, "tip", row->tip);
    (void)json_push_kv_str(&reply->data, "base", row->base);
    (void)json_push_kv_str(&reply->data, "head_commit", row->local);
    (void)json_push_kv_str(&reply->data, "next_command", command);
    if (required) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_BLOCKED,
                               ZCL_COMMAND_EXIT_BLOCKED,
                               "PUBLICATION_INTENT_REQUIRED", "push_intent",
                               true, false,
                               "canonical signed publication intent is required before push",
                               evidence);
    } else {
        dl_fail(reply, "PUBLICATION_INTENT_INVALID", "push_intent",
                "signed Git landing intent or attached bundle changed",
                evidence);
    }
    (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action),
                   "%s", command);
    (void)zcl_command_reply_add_next(reply, "discover.describe",
                                     "{\"path\":\"dev.land\"}", reason);
}

/* attach's one target shape: a live row at a resumable phase holding an
 * exact pair, a PASS proof for that pair, and no signed intent yet. */
static bool dl_attach_candidate(const struct dl_dirs *d,
                                const struct dl_row *row)
{
    char proof[65];
    return strcmp(row->state, "inflight") == 0 &&
           dl_resume_phase_ready(row->phase) &&
           dl_sha_ok(row->base) && dl_sha_ok(row->local) &&
           !row->publication_signature[0] &&
           dl_publication_proof_digest(d, row, proof);
}

static void dl_attach_append(char *out, size_t cap, const char *sep,
                             const char *text)
{
    size_t used = strlen(out);
    if (used + 1 < cap)
        (void)snprintf(out + used, cap - used, "%s%s", used ? sep : "", text);
}

/* attach without seq never guesses: exactly one candidate is the target;
 * none or several refuse by name, listing the candidates and live rows. */
static bool dl_attach_resolve(const struct dl_dirs *d,
                              const struct dl_row *rows, size_t count,
                              long long *seq, struct zcl_command_reply *reply)
{
    struct json_value list, item;
    char named[160] = "", live[160] = "", one[96], evidence[256];
    size_t found = 0;
    json_init(&list);
    json_set_array(&list);
    for (size_t i = 0; i < count; i++) {
        (void)snprintf(one, sizeof(one), "seq=%lld:%s/%s", rows[i].seq,
                       rows[i].state, rows[i].phase);
        dl_attach_append(live, sizeof(live), " ", one);
        if (!dl_attach_candidate(d, &rows[i]))
            continue;
        (void)snprintf(one, sizeof(one), "%lld", rows[i].seq);
        dl_attach_append(named, sizeof(named), ",", one);
        json_init(&item);
        if (json_read(&item, one, strlen(one)))
            (void)json_push_back(&list, &item);
        json_free(&item);
        *seq = rows[i].seq;
        found++;
    }
    if (found == 1) {
        json_free(&list);
        return true;
    }
    (void)snprintf(evidence, sizeof(evidence), "candidates=%s live=%s",
                   found ? named : "none", live[0] ? live : "none");
    if (found == 0)
        dl_fail(reply, "ATTACH_TARGET_NONE", "attach",
                "no live row holds a PASS exact proof without a signed intent",
                evidence);
    else
        dl_fail(reply, "ATTACH_TARGET_AMBIGUOUS", "attach",
                "several proven rows lack a signed intent; name one with --seq",
                evidence);
    (void)json_push_kv(&reply->data, "candidates", &list);
    json_free(&list);
    if (found == 0)
        (void)snprintf(reply->error.next_action,
                       sizeof(reply->error.next_action), "%s",
                       "z23 dev land status");
    else
        (void)snprintf(reply->error.next_action,
                       sizeof(reply->error.next_action),
                       "z23 dev land attach --seq=<one of %s>", named);
    return false;
}

/* An explicit seq is validated, never widened: a row that is not a live
 * exact pair refuses with its own state. */
static bool dl_attach_pick(const struct dl_row *rows, size_t count,
                           long long seq, bool publish, struct dl_row *row,
                           struct zcl_command_reply *reply)
{
    const struct dl_row *hit = NULL;
    char evidence[160];
    for (size_t i = 0; i < count && !hit; i++)
        if (rows[i].seq == seq) hit = &rows[i];
    if (hit && strcmp(hit->state, "inflight") == 0 &&
        dl_resume_phase_ready(hit->phase) &&
        dl_sha_ok(hit->base) && dl_sha_ok(hit->local)) {
        /* A prior push may have reached the remote despite a lost reply.
         * Only the ordinary step may reconcile that durable checkpoint. */
        if (publish && strcmp(hit->phase, "push") == 0) {
            dl_fail(reply, "PUSH_OUTCOME_UNKNOWN", "attach_publish",
                    "a prior push checkpoint needs independent reconciliation",
                    hit->proof_intent);
            return false;
        }
        *row = *hit;
        return true;
    }
    if (hit)
        (void)snprintf(evidence, sizeof(evidence), "seq=%lld state=%s phase=%s",
                       seq, hit->state, hit->phase);
    else
        (void)snprintf(evidence, sizeof(evidence),
                       "seq=%lld not in the live queue", seq);
    dl_fail(reply, "PUBLICATION_PAIR_UNAVAILABLE", "attach",
            "attach requires one live exact proven pair", evidence);
    (void)json_push_kv_int(&reply->data, "seq", seq);
    if (hit) {
        (void)json_push_kv_str(&reply->data, "state", hit->state);
        (void)json_push_kv_str(&reply->data, "phase", hit->phase);
    }
    (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action),
                   "%s", "z23 dev land status");
    return false;
}

static void dl_attach_proof_missing(const struct dl_dirs *d,
                                    const struct dl_row *row,
                                    struct zcl_command_reply *reply,
                                    bool waiting)
{
    if (waiting) {
        char dimension[48], detail[512];
        int64_t started = platform_time_monotonic_us();
        enum dl_proof proof = dl_proof_read(d->wt, row->local, row->base,
                                            dimension, sizeof(dimension),
                                            detail, sizeof(detail), NULL);
        dl_beat(row, "proof_status", started);
        if (proof == DL_PROOF_PENDING) {
            dl_fail(reply, "PUBLICATION_PROOF_PENDING", "attach",
                    "the reviewed pair is still proving", detail);
            return;
        }
        if (proof == DL_PROOF_FAILED) {
            dl_fail(reply, "PUBLICATION_PROOF_FAILED", "attach",
                    "the reviewed pair's proof failed", detail);
            return;
        }
    }
    dl_fail(reply, "PUBLICATION_PROOF_REQUIRED", "attach",
            "exact signed proof receipt is not PASS", row->proof_intent);
}

static void dl_attach_seal_unheld(const struct dl_dirs *d, struct dl_row *row,
                            const char *qpath,
                            struct zcl_command_reply *reply, bool publish,
                            bool waiting)
{
    char observed[80], output[512], message[1024];
    if (row->publication_signature[0]) {
        if (!dl_publication_verify(d, row))
            dl_fail(reply, "PUBLICATION_INTENT_INVALID", "attach",
                    "stored signed intent or attachment is invalid", qpath);
        else if (publish)
            dl_step_push(d, row, reply);
        else
            dl_step_reply(reply, row, "attached");
        return;
    }
    if (!dl_publication_proof_digest(d, row, row->publication_proof)) {
        dl_attach_proof_missing(d, row, reply, waiting);
        return;
    }
    if (!dl_observe_remote_main(d, row, observed, false, reply))
        return;
    if (strcmp(observed, row->base) != 0) {
        dl_fail(reply, "EXPECTED_BASE_MISMATCH", "attach",
                "remote main moved; preserve this pair and cut a successor",
                observed);
        return;
    }
    const char *ancestry[] = { "--no-replace-objects", "merge-base",
        "--is-ancestor", row->base, row->local, NULL };
    if (dl_git(d->wt, ancestry, output, sizeof(output), DL_GIT_TIMEOUT_MS) != 0 ||
        !dl_publication_target(d, row->publication_target) ||
        !dl_publication_bundle_make(d, row, row->publication_bundle) ||
        !dl_publication_sign(row) ||
        !dl_publication_message(row, message, sizeof(message)) ||
        !dl_publication_verify(d, row)) {
        dl_fail(reply, "PUBLICATION_INTENT_INVALID", "attach",
                "cannot seal exact target, proof, base, head and bundle",
                d->land);
        return;
    }
    if (!dl_commit_row(d, row, false)) {
        dl_fail(reply, "PUBLICATION_INTENT_PERSIST_FAILED", "attach",
                "signed landing intent was not durable; push remains blocked",
                qpath);
        return;
    }
    if (publish)
        dl_step_push(d, row, reply);
    else
        dl_step_reply(reply, row, "attached");
}

static void dl_attach_seal(const struct dl_dirs *d, struct dl_row *row,
                            const char *qpath, struct zcl_command_reply *reply,
                            bool publish, bool waiting)
{
    if (!dl_publication_held(row, reply))
        dl_attach_seal_unheld(d, row, qpath, reply, publish, waiting);
}

struct dl_attach_target {
    long long seq;
    bool explicit_seq;
    const char *base;
    const char *head;
};

static bool dl_attach_target_parse(const struct zcl_command_request *req,
                                   struct dl_attach_target *target,
                                   struct zcl_command_reply *reply)
{
    target->explicit_seq = req && req->input && json_get(req->input, "seq");
    bool base_present = req && req->input && json_get(req->input, "base");
    bool head_present = req && req->input && json_get(req->input, "head");
    target->base = dl_str(req, "base");
    target->head = dl_str(req, "head");
    if ((base_present || head_present) &&
        (!target->base || !target->head || !dl_sha_ok(target->base) ||
         !dl_sha_ok(target->head))) {
        dl_fail(reply, "BAD_INPUT", "attach",
                "base and head must be supplied together as exact commit IDs",
                "input.base/input.head");
        return false;
    }
    if (target->explicit_seq && !dl_seq_in(req, &target->seq)) {
        dl_fail(reply, "BAD_INPUT", "attach",
                "seq must be a live request sequence (1 or more); omit it to "
                "attach the one proven row", "input.seq");
        return false;
    }
    return true;
}

static bool dl_attach_target_pick(const struct dl_dirs *d,
                                  const struct dl_row *rows, size_t count,
                                  struct dl_attach_target *target,
                                  bool publish, struct dl_row *row,
                                  struct zcl_command_reply *reply)
{
    if (!target->explicit_seq &&
        !dl_attach_resolve(d, rows, count, &target->seq, reply))
        return false;
    if (!dl_attach_pick(rows, count, target->seq, publish, row, reply))
        return false;
    if (target->base && (strcmp(row->base, target->base) != 0 ||
                         strcmp(row->local, target->head) != 0)) {
        char evidence[256];
        (void)snprintf(evidence, sizeof(evidence),
                       "seq=%lld expected_base=%s expected_head=%s actual_base=%s actual_head=%s",
                       target->seq, target->base, target->head,
                       row->base, row->local);
        dl_fail(reply, "PUBLICATION_PAIR_CHANGED", "attach",
                "reviewed exact base/head no longer names this row", evidence);
        return false;
    }
    return true;
}

static void dl_attach_once(const struct zcl_command_request *req,
                           struct zcl_command_reply *reply, bool publish,
                           bool waiting)
{
    struct dl_dirs d;
    struct dl_row *rows = NULL, row = {0};
    struct dl_attach_target target = {0};
    size_t count = 0;
    char qpath[4096 + 32];
    int slot;
    /* A present seq is the operator's explicit target and wins; an absent
     * one resolves under the step lock to the single proven row. */
    if (!dl_attach_target_parse(req, &target, reply))
        return;
    if (!dl_dirs_make(&d) ||
        snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", d.land) >=
            (int)sizeof(qpath)) {
        dl_fail(reply, "STATE_DIR_FAILED", "attach",
                "cannot resolve the existing landing queue", "platform_state_root");
        return;
    }
    slot = dl_step_lock(d.land);
    if (slot < 0) { dl_step_busy(reply, d.land); return; }
    if (dl_fence_blocks(&d, target.explicit_seq ? target.seq : 0)) {
        dl_fail(reply, "FENCE_ACTIVE", "attach",
                "paired fence owns publication until paired settlement", d.land);
        goto done;
    }
    if (!dl_load_rows(qpath, &rows, &count, NULL, 0)) {
        dl_fail(reply, "QUEUE_READ_FAILED", "attach",
                "cannot read the existing landing queue", qpath);
        goto done;
    }
    if (!dl_attach_target_pick(&d, rows, count, &target, publish, &row, reply))
        goto done;
    dl_attach_seal(&d, &row, qpath, reply, publish, waiting);
    if (reply->status == ZCL_COMMAND_STATUS_PASSED)
        (void)json_push_kv_str(&reply->data, "target",
                               target.explicit_seq ? "explicit" : "resolved");
done:
    free(rows);
    dl_unlock(slot);
}

/* Explicit review may start while an exact proof is still running. Poll its
 * immutable pair, dropping step.lock after every read; a new row, successor,
 * failure, or absent signed PASS returns by name. Only the final successful
 * poll seals and pushes under the lock. */
static bool dl_attach_wait_input(const struct zcl_command_request *req,
                                 bool publish, int64_t *wait_ms,
                                 struct zcl_command_reply *reply)
{
    const struct json_value *value = req && req->input
        ? json_get(req->input, "wait_ms") : NULL;
    *wait_ms = value ? json_get_int(value) : 0;
    if (value && (!publish || value->type != JSON_INT ||
                  *wait_ms < 1 || *wait_ms > 900000 ||
                  !json_get(req->input, "seq") || !dl_str(req, "base") ||
                  !dl_str(req, "head"))) {
        dl_fail(reply, "BAD_INPUT", "attach",
                "wait_ms needs attach_publish, seq, base and head; maximum 900000 ms",
                "input.wait_ms");
        return false;
    }
    return true;
}

static void dl_attach_reply_reset(struct zcl_command_reply *reply)
{
    zcl_command_reply_free(reply);
    zcl_command_reply_init(reply, "zcl.land.v1");
}

static void dl_attach_wait_expired(const struct zcl_command_request *req,
                                   struct zcl_command_reply *reply,
                                   int64_t wait_ms, bool step_busy)
{
    char evidence[192];
    (void)snprintf(evidence, sizeof(evidence),
                   "seq=%lld base=%s head=%s wait_ms=%lld",
                   (long long)json_get_int(json_get(req->input, "seq")),
                   dl_str(req, "base"), dl_str(req, "head"),
                   (long long)wait_ms);
    dl_attach_reply_reset(reply);
    dl_fail(reply, step_busy ? "PUBLICATION_STEP_WAIT_EXPIRED"
                             : "PUBLICATION_PROOF_WAIT_EXPIRED",
            "attach",
            step_busy ? "landing step lock stayed busy through the wait budget"
                      : "reviewed exact proof stayed pending through the wait budget",
            evidence);
}

static void dl_attach(const struct zcl_command_request *req,
                      struct zcl_command_reply *reply, bool publish)
{
    int64_t wait_ms = 0;
    if (!dl_attach_wait_input(req, publish, &wait_ms, reply))
        return;
    int64_t deadline = platform_time_monotonic_ms() + wait_ms;
    for (;;) {
        dl_attach_once(req, reply, publish, wait_ms > 0);
        bool proof_pending = strcmp(reply->error.code,
                                    "PUBLICATION_PROOF_PENDING") == 0;
        bool step_busy = strcmp(reply->error.code, "STEP_BUSY") == 0;
        if (wait_ms == 0 || (!proof_pending && !step_busy))
            return;
        if (platform_time_monotonic_ms() >= deadline) {
            dl_attach_wait_expired(req, reply, wait_ms, step_busy);
            return;
        }
        dl_attach_reply_reset(reply);
        struct timespec pause = { .tv_sec = 0, .tv_nsec = 100000000L };
        (void)nanosleep(&pause, NULL);
    }
}

static bool dl_fence_status_fields(struct json_value *info, const struct dl_fence *f)
{
    return json_push_kv_int(info, "old_seq", f->anchor.seq) &&
           json_push_kv_int(info, "replacement_seq", f->next.seq) &&
           json_push_kv_str(info, "old_head", f->anchor.local) &&
           json_push_kv_str(info, "replacement_head", f->next.local) &&
           json_push_kv_str(info, "historical_git_acceptance",
                            strcmp(f->old.state, "landed") == 0 ? "verified" : "unknown") &&
           json_push_kv_str(info, "future_dispatch",
                            strcmp(f->old.state, "fenced") == 0 ? "fenced" : "unknown") &&
           json_push_kv_str(info, "observed_main", f->observed) &&
           json_push_kv_str(info, "policy_digest", f->policy);
}

static bool dl_fence_status(const struct dl_dirs *d, struct zcl_command_reply *reply)
{
    struct dl_fence *f = zcl_reply_alloc(reply, sizeof(*f), "dev.land.fence.status");
    if (!f) return false;
    int rc = dl_fence_read(d, f);
    if (rc == 0) return true;
    struct json_value info = {0};
    json_set_object(&info);
    bool ok = json_push_kv_str(&info, "state", rc < 0 ? "unavailable" :
        f->stage == 2 ? "projected" : f->stage == 1 ? "settlement_pending" : "unknown") &&
        (rc != 1 || dl_fence_status_fields(&info, f)) &&
        json_push_kv(&reply->data, "fence", &info);
    json_free(&info);
    return ok;
}

#if !defined(_WIN32)
static bool dl_fence_archive(const struct dl_dirs *d, const struct dl_fence *f, struct zcl_command_reply *reply)
{
    {
        char path[4192], archive[4192];
        if (!dl_fence_path(d, path) || snprintf(archive, sizeof(archive),
                "%s/fence-%lld.jsonl", d->land, f->anchor.seq) >= (int)sizeof(archive)) {
            dl_fence_blocked(reply, "FENCE_ARCHIVE_FAILED", f); return false;
        }
        bool archived = link(path, archive) == 0;
        if (!archived && errno == EEXIST) {
            char current_hash[65], archive_hash[65];
            archived = dl_publication_file_sha256(path, DL_FENCE_CAP, current_hash) &&
                dl_publication_file_sha256(archive, DL_FENCE_CAP, archive_hash) &&
                strcmp(current_hash, archive_hash) == 0;
        }
        if (!archived || !dl_queue_parent_flush(d->land)) {
            dl_fence_blocked(reply, "FENCE_ARCHIVE_FAILED", f); return false;
        }
    }
    return true;
}

static bool dl_fence_workspace(const struct dl_dirs *d, struct dl_dirs *next_dirs, const char *worktree, const char *tip, struct zcl_command_reply *reply)
{
    char current[80];
    char land_real[sizeof(d->land)];
    *next_dirs = *d;
    /* The pre-push hook admits main pushes only from checkouts strictly
     * inside the land directory, so a replacement elsewhere could never push. */
    if (!realpath(d->land, land_real) || !realpath(worktree, next_dirs->wt) ||
        strncmp(next_dirs->wt, land_real, strlen(land_real)) != 0 ||
        next_dirs->wt[strlen(land_real)] != '/' || next_dirs->wt[strlen(land_real) + 1] == 0) {
        char rule[4400];
        (void)snprintf(rule, sizeof(rule),
                       "replacement checkout must live under %s/ (git worktree add %s/fence-<seq> <tip>)",
                       d->land, d->land);
        dl_fail(reply, "FENCE_WORKTREE_INVALID", "fence_replace", rule, worktree);
        return false;
    }
    if (strcmp(next_dirs->wt, d->wt) == 0 ||
        !dl_submit_tip_resolve(next_dirs->wt, tip, current, reply) ||
        strcmp(current, tip) != 0 || !dl_rev_parse(next_dirs->wt, "HEAD", current) ||
        strcmp(current, tip) != 0 || !dl_fence_hooks_admitted(next_dirs->wt)) {
        dl_fail(reply, "FENCE_WORKTREE_INVALID", "fence_replace",
                 "replacement must be an isolated prepared checkout at its exact tip",
                 worktree); return false;
    }
    return true;
}

static bool dl_fence_old_load(const struct dl_dirs *d, struct dl_row *rows, size_t count, long long seq, const char *base, const char *head, struct dl_row **found, struct zcl_command_reply *reply)
{
    struct dl_row *old = NULL;
    for (size_t i = 0; i < count; ++i) {
        if (rows[i].seq == seq) old = &rows[i];
        else if (strcmp(rows[i].state, "inflight") == 0) return false;
    }
    if (!old || old->publication_hold || strcmp(old->state, "inflight") || strcmp(old->phase, "push") ||
        strcmp(old->base, base) || strcmp(old->local, head) ||
        !dl_publication_verify(d, old)) {
        dl_fail(reply, "FENCE_OLD_INTENT_CHANGED", "fence_replace",
                 "old sequence, pair and signed intent must match under native locks",
                 "locked queue identity");
        return false;
    }
    *found = old;
    return true;
}

/* The ancestry probes that drive every beat run in the replacement checkout,
 * so the old head and the base must exist there as commits. A head that
 * lives only in the landing worktree arms a fence no beat can ever settle
 * (the probe errors, FENCE_OBSERVATION_INCONSISTENT forever). Fetch what is
 * missing from the landing worktree, verify again, else refuse by name. */
static bool dl_fence_have_commit(const struct dl_dirs *next_dirs, const char *sha)
{
    char spec[96], out[256];
    if (snprintf(spec, sizeof(spec), "%s^{commit}", sha) >= (int)sizeof(spec)) return false;
    const char *args[] = { "--no-replace-objects", "rev-parse", "--verify", "--quiet", spec, NULL };
    return dl_git(next_dirs->wt, args, out, sizeof(out), DL_GIT_TIMEOUT_MS) == 0;
}

static bool dl_fence_reachable(const struct dl_dirs *d, const struct dl_dirs *next_dirs,
                                const char *head, const char *base, struct zcl_command_reply *reply)
{
    const char *need[] = { head, base };
    for (size_t i = 0; i < 2; ++i) {
        if (dl_fence_have_commit(next_dirs, need[i])) continue;
        char sink[512];
        const char *fetch[] = { "-c", "uploadpack.allowAnySHA1InWant=true", "fetch", "--quiet",
                                "--no-tags", "--no-write-fetch-head", d->wt, need[i], NULL };
        (void)dl_git(next_dirs->wt, fetch, sink, sizeof(sink), DL_GIT_TIMEOUT_MS);
        if (dl_fence_have_commit(next_dirs, need[i])) continue;
        dl_fail(reply, "FENCE_OLD_HEAD_UNREACHABLE", "fence_replace",
                 i == 0 ? "the old head is not a commit in the replacement checkout and "
                          "could not be fetched from the landing worktree"
                        : "the base is not a commit in the replacement checkout and "
                          "could not be fetched from the landing worktree",
                 need[i]);
        (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action),
                       "make %.40s a commit in the replacement checkout (git fetch from the repo that has it), then retry fence_replace",
                       need[i]);
        return false;
    }
    return true;
}

/* The old row, then proof that its head can be probed in the replacement. */
static bool dl_fence_old_ready(const struct dl_dirs *d, const struct dl_dirs *next_dirs, struct dl_row *rows, size_t count, long long seq, const char *base, const char *head, struct dl_row **found, struct zcl_command_reply *reply)
{
    return dl_fence_old_load(d, rows, count, seq, base, head, found, reply) &&
        dl_fence_reachable(d, next_dirs, head, base, reply);
}

static bool dl_fence_new_qualify(const struct dl_dirs *next_dirs, struct dl_row *next, const struct dl_row *old, const char *base, const char *tip, struct zcl_command_reply *reply)
{
    if (!dl_proof_intent_bind(next_dirs, next) || strcmp(next->tree, old->tree) ||
        dl_fence_ancestor(next_dirs, base, tip) != 0 ||
        !dl_fence_all_signed(next_dirs, next) ||
        !dl_publication_proof_digest(next_dirs, next, next->publication_proof) ||
        !dl_publication_target(next_dirs, next->publication_target) ||
        strcmp(next->publication_target, old->publication_target) ||
        !dl_publication_bundle_make(next_dirs, next, next->publication_bundle) ||
        !dl_publication_sign(next) || !dl_publication_verify(next_dirs, next)) {
        dl_fail(reply, "FENCE_NEW_PAIR_UNQUALIFIED", "fence_replace",
                 "same tree still requires all-signed range and its own exact proof/intent",
                 tip); return false;
    }
    return true;
}

static bool dl_fence_contract(const struct dl_dirs *next_dirs, struct dl_fence *f, const char *base, const char *tip, struct zcl_command_reply *reply)
{
    char output[1024];
    const char *clean[] = { "status", "--porcelain", "--untracked-files=no", NULL };
    if (dl_git(next_dirs->wt, clean, output, sizeof(output), 10000) != 0 || output[0] ||
        !dl_fence_policy(next_dirs, f->policy) ||
        !dl_fetch_remote_main(next_dirs->wt, f->observed) ||
        strcmp(f->observed, base)) {
        dl_fail(reply, "FENCE_CONTRACT_UNAVAILABLE", "fence_replace",
                 "clean exact checkout, current enforced no-rewind policy and unchanged base required",
                 tip); return false;
    }
    return true;
}

static bool dl_fence_input(const struct zcl_command_request *req, long long *seq,
                            const char *base, const char *head, const char *tip,
                            const char *worktree, struct zcl_command_reply *reply)
{
    if (!dl_seq_in(req, seq) || !dl_sha_ok(base) || !dl_sha_ok(head) ||
        !dl_sha_ok(tip) || strcmp(head, tip) == 0 || !worktree ||
        !dl_worktree_shape_ok(worktree)) {
        dl_fail(reply, "BAD_INPUT", "fence_replace",
                 "seq/base/head pins, distinct exact tip and isolated worktree required",
                 "input.seq/base/head/tip/worktree"); return false;
    }
    return true;
}

static bool dl_fence_existing(int existing, const struct dl_fence *f, long long seq,
                               const char *base, const char *head, const char *tip,
                               const char *worktree, struct zcl_command_reply *reply)
{
    if (existing < 0) { dl_fence_blocked(reply, "FENCE_READ_FAILED", NULL); return true; }
    if (existing == 1 && f->anchor.seq == seq) {
        if (strcmp(f->anchor.base, base) || strcmp(f->anchor.local, head) ||
            strcmp(f->next.local, tip) || strcmp(f->next.worktree, worktree)) {
            dl_fence_blocked(reply, "FENCE_IDENTITY_FROZEN", f); return true;
        }
        (void)json_push_kv_int(&reply->data, "replacement_seq", f->next.seq);
        dl_step_reply(reply, &f->next, f->stage == 2 ? f->next.state : "fence_armed");
        return true; /* Idempotent attachment is never an implicit dispatch. */
    }
    if (existing == 1 && f->stage != 2) {
        dl_fence_blocked(reply, "FENCE_ACTIVE", f); return true;
    }
    return false;
}

static bool dl_fence_locked_queue(const struct dl_dirs *d, char qpath[4192],
                                   int *lock, struct dl_row **rows, size_t *count)
{
    if (snprintf(qpath, 4192, "%s/queue.jsonl", d->land) >= 4192) return false;
    *lock = dl_rows_lock(d->land);
    return *lock >= 0 && dl_load_rows(qpath, rows, count, NULL, 0);
}

static bool dl_fence_initialize(const struct dl_dirs *d, const struct dl_dirs *next_dirs,
                                  struct dl_fence *f, const struct dl_row *old,
                                  struct dl_row *rows, size_t count, const char *base, const char *tip)
{
    f->anchor = *old;
    f->old = *old;
    struct dl_row *next = &f->next;
    next->seq = 1;
    const char *why = NULL;
    if (!dl_submit_next_seq(d, rows, count, &next->seq, &why, NULL)) return false;
    next->priority_seq = next->seq; next->attempt = 1;
    next->fence_peer = old->seq;
    dl_now_iso(next->ts);
    (void)snprintf(next->state, sizeof(next->state), "inflight");
    (void)snprintf(next->phase, sizeof(next->phase), "push");
    (void)snprintf(next->base, sizeof(next->base), "%s", base);
    (void)snprintf(next->tip, sizeof(next->tip), "%s", tip);
    (void)snprintf(next->local, sizeof(next->local), "%s", tip);
    (void)snprintf(next->worktree, sizeof(next->worktree), "%s", next_dirs->wt);
    return true;
}

#endif

static void dl_fence_replace(const struct zcl_command_request *req,
                              struct zcl_command_reply *reply)
{
#if defined(_WIN32)
    (void)req;
    dl_fail(reply, "FENCE_WINDOWS_UNAVAILABLE", "fence_replace",
             "paired fencing requires POSIX native locks", "step.lock");
#else
    long long seq = 0;
    const char *base = dl_str(req, "base"), *head = dl_str(req, "head");
    const char *tip = dl_str(req, "tip"), *worktree = dl_str(req, "worktree");
    if (!dl_fence_input(req, &seq, base, head, tip, worktree, reply)) return;
    struct dl_dirs d, next_dirs;
    if (!dl_dirs_make(&d)) {
        dl_fail(reply, "STATE_DIR_FAILED", "fence_replace",
                 "private landing root unavailable", "platform_state_root"); return;
    }
    int slot = dl_step_lock(d.land);
    if (slot < 0) { dl_step_busy(reply, d.land); return; }
    struct dl_fence *f = zcl_malloc(sizeof(*f), "dev.land.fence.create");
    struct dl_row *rows = NULL;
    size_t count = 0;
    int lock = -1;
    char qpath[4192];
    if (!f) { dl_fence_blocked(reply, "FENCE_READ_FAILED", NULL); goto done; }
    int existing = dl_fence_read(&d, f);
    if (dl_fence_existing(existing, f, seq, base, head, tip, worktree, reply)) goto done;
    if (existing == 1 && !dl_fence_archive(&d, f, reply)) goto done;
    memset(f, 0, sizeof(*f));
    if (!dl_fence_workspace(&d, &next_dirs, worktree, tip, reply)) goto done;
    if (!dl_fence_locked_queue(&d, qpath, &lock, &rows, &count)) goto unavailable;
    struct dl_row *old = NULL;
    if (!dl_fence_old_ready(&d, &next_dirs, rows, count, seq, base, head, &old, reply)) goto done;
    if (!dl_fence_initialize(&d, &next_dirs, f, old, rows, count, base, tip)) goto unavailable;
    struct dl_row *next = &f->next;
    if (!dl_fence_new_qualify(&next_dirs, next, old, base, tip, reply)) goto done;
    if (!dl_fence_contract(&next_dirs, f, base, tip, reply)) goto done;
    dl_log_path(&next_dirs, next);
    if (!dl_fence_write(&d, f)) goto unavailable;
    dl_fence_test_crash("after_record");
    (void)json_push_kv_int(&reply->data, "replacement_seq", next->seq);
    dl_step_reply(reply, next, "fence_armed");
    goto done;
unavailable:
    dl_fence_blocked(reply, "FENCE_PERSIST_FAILED", NULL);
done:
    free(rows); free(f); dl_unlock(lock); dl_unlock(slot);
#endif
}

[[maybe_unused]] static struct dl_row *dl_hold_pick(const struct dl_dirs *d,
                                   struct dl_row *rows, size_t count,
                                   long long seq, struct zcl_command_reply *reply)
{
    struct dl_row *hit = NULL;
    for (size_t i = 0; i < count; i++) {
        if (rows[i].seq != seq) continue;
        if (hit) {
            dl_fail(reply, "QUEUE_READ_FAILED", "hold", "duplicate sequence", "locked queue");
            return NULL;
        }
        hit = &rows[i];
    }
    if (!hit) {
        dl_fail(reply, "UNKNOWN_SEQUENCE", "hold", "sequence is not in the active queue", "input.seq");
        return NULL;
    }
    if (hit->publication_signature[0] || hit->publication_bundle[0] ||
        hit->pushed[0] || hit->push_diagnostic_pending || hit->fence_peer ||
        strcmp(hit->phase, "push") == 0) {
        dl_fail(reply, "PUBLICATION_ALREADY_SEALED", "hold",
                "hold and release refuse sealed or dispatch-checkpoint rows", "locked queue");
        return NULL;
    }
    if (dl_train_refuse_bound(d, rows, count, hit, "hold", reply))
        return NULL;
    return hit;
}

[[maybe_unused]] static void dl_hold_locked(const struct dl_dirs *d, long long seq, bool hold,
                            struct zcl_command_reply *reply)
{
    char path[4192], why[128] = {0};
    struct dl_row *rows = NULL;
    size_t count = 0;
    if (snprintf(path, sizeof(path), "%s/queue.jsonl", d->land) >= (int)sizeof(path)) {
        dl_fail(reply, "QUEUE_READ_FAILED", "hold", "queue path exceeds capacity", "state root");
        return;
    }
    int lock = dl_rows_lock(d->land);
    if (lock < 0) {
        dl_fail(reply, "QUEUE_LOCK_FAILED", "hold", "cannot lock queue", path);
        return;
    }
    if (dl_fence_blocks(d, seq)) {
        dl_fail(reply, "PUBLICATION_FENCED", "hold", "sequence is owned by a retained fence", "input.seq");
        dl_unlock(lock);
        return;
    }
    if (!dl_load_rows(path, &rows, &count, why, sizeof(why))) {
        dl_fail(reply, "QUEUE_READ_FAILED", "hold", "cannot read queue", why);
        goto done;
    }
    struct dl_row *hit = dl_hold_pick(d, rows, count, seq, reply);
    if (!hit) goto done;
    if (hold && dlhg_is_parked(hit)) {
        dl_step_reply(reply, hit, "held");
        goto done;
    }
    if (hold) dl_train_forget_group(rows, count, hit);
    if (!hold && dlhg_is_parked(hit)) dlhg_release(hit);
    hit->publication_hold = hold;
    if (!dl_rewrite_rows(d->land, path, rows, count)) {
        dl_fail(reply, "QUEUE_WRITE_FAILED", "hold", "cannot durably retain publication hold", path);
        goto done;
    }
    dl_step_reply(reply, hit, hold ? "held" : "released");
done:
    free(rows);
    dl_unlock(lock);
}

static void dl_hold(const struct zcl_command_request *request,
                     struct zcl_command_reply *reply, bool hold)
{
#if defined(_WIN32)
    (void)request; (void)hold;
    dl_fail(reply, "UNAVAILABLE", "hold", "native queue locks unavailable on this platform", "POSIX flock required");
#else
    struct dl_dirs d;
    long long seq = 0;
    if (!dl_seq_in(request, &seq)) {
        dl_fail(reply, "BAD_INPUT", "hold", "hold/release requires a positive sequence", "input.seq");
        return;
    }
    if (!dl_dirs_make(&d)) {
        dl_fail(reply, "STATE_DIR_FAILED", "hold", "private state root unavailable", "state root");
        return;
    }
    /* No step.lock: a hold is one atomic rewrite under queue.lock, so it is
     * admissible while a step runs. A step merges the on-disk hold in
     * dl_commit_row and re-reads it before its push checkpoint. */
    dl_hold_locked(&d, seq, hold, reply);
#endif
}

static void dl_prioritize(const struct zcl_command_request *request,
                          struct zcl_command_reply *reply)
{
#if defined(_WIN32)
    (void)request;
    dl_fail(reply, "UNAVAILABLE", "prioritize", "native queue locks unavailable on this platform", "POSIX flock required");
#else
    struct dl_dirs d;
    long long seq = 0, priority = 0;
    if (!dl_seq_in(request, &seq) || !dl_prioritize_in(request, seq, &priority)) {
        dl_fail(reply, "BAD_INPUT", "prioritize", "prioritize requires positive seq and priority in 1..seq", "input.seq,input.priority");
        return;
    }
    if (!dl_dirs_make(&d)) {
        dl_fail(reply, "STATE_DIR_FAILED", "prioritize", "private state root unavailable", "state root");
        return;
    }
    dl_prioritize_row(&d, seq, priority, reply);
#endif
}

static bool dl_hold_action(const char *action,
                            const struct zcl_command_request *request,
                            struct zcl_command_reply *reply)
{
    if (strcmp(action, "hold") == 0) { dl_hold(request, reply, true); return true; }
    if (strcmp(action, "release") == 0) { dl_hold(request, reply, false); return true; }
    if (strcmp(action, "prioritize") == 0) { dl_prioritize(request, reply); return true; }
    return false;
}

/* The verb is the registry leaf that was resolved (dev.land.<verb>); the
 * `action` input selects one for in-process callers that hold no leaf. */
static const char *dl_action(const struct zcl_command_request *request)
{
    static const char prefix[] = "dev.land.";
    const char *explicit_action = dl_str(request, "action");
    const char *path = request->spec ? request->spec->path : NULL;
    if (explicit_action) return explicit_action;
    if (path && strcmp(path, "dev.loop.land_prioritize") == 0) return "prioritize";
    if (path && strncmp(path, prefix, sizeof(prefix) - 1) == 0 &&
        !strchr(path + sizeof(prefix) - 1, '.'))
        return path + sizeof(prefix) - 1;
    return NULL;
}

/* ── a next step on every refusal ─────────────────────────────────────────
 * Every refusal of a land verb names one actionable next step in the
 * envelope's error.next_action: the exact command to run, or the file to
 * read. Sites that know better set their own text first (drive --prove,
 * attach, fence); this table fills the rest by error code so a refusal can
 * never end at a bare code. "@A" is the verb that refused, "@S" the row's
 * seq when the reply carries one (else the placeholder <seq>). */
struct dl_next_entry {
    const char *code;
    const char *step;
};

static const struct dl_next_entry k_dl_next[] = {
    {"BAD_INPUT", "z23 dev land @A --help"},
    {"UNKNOWN_ACTION", "z23 dev land --help"},
    {"SEQ_UNKNOWN", "z23 dev land status (lists the live seq numbers), then rerun with --seq=<seq>"},
    {"UNKNOWN_SEQUENCE", "z23 dev land status (lists the live seq numbers), then rerun with --seq=<seq>"},
    {"ROW_NOT_QUEUED", "z23 dev land status (only queued rows can be reprioritized)"},
    {"TIP_UNKNOWN", "git rev-parse HEAD in your worktree, then z23 dev land submit --tip=<sha>"},
    {"TIP_UNRELATED", "git fetch origin main and rebase the tip onto origin/main, then z23 dev land submit --tip=<new sha>"},
    {"TIP_UNSIGNED", "git commit --amend -S --no-edit, then z23 dev land submit --tip=<new sha>"},
    {"TIP_SIGNER_UNTRUSTED", "ask the queue operator to verify the signer on the queue host with git verify-commit <tip>, then retry once signer trust is established"},
    {"NO_CHECKOUT", "run from inside a Z23 checkout or pass --worktree=<path>, then z23 dev land @A"},
    {"DEV_BUILD_REQUIRED", "devbuild --wait make -j28 dev-bin, then rerun with build/bin/z23-dev dev land @A"},
    {"ATTESTATION_UNKNOWN", "devbuild --wait make -j28 dev-bin, then rerun with build/bin/z23-dev dev land @A"},
    {"UNAVAILABLE", "run dev land on a POSIX host; z23 dev land status reads the queue anywhere"},
    {"STEP_WINDOWS_UNAVAILABLE", "run dev land on a POSIX host; z23 dev land status reads the queue anywhere"},
    {"FENCE_WINDOWS_UNAVAILABLE", "run dev land on a POSIX host; z23 dev land status reads the queue anywhere"},
    {"STATE_DIR_FAILED", "check permissions and free space of the land state directory named in error.evidence, then retry z23 dev land @A"},
    {"QUEUE_LOCK_FAILED", "check permissions and free space of the land state directory named in error.evidence, then retry z23 dev land @A"},
    {"QUEUE_READ_FAILED", "check that the land state path and queue file have the expected types and read permissions; if the local queue is intentionally disabled, query the host that owns the queue"},
    {"QUEUE_WRITE_FAILED", "check permissions and free space of the land state directory named in error.evidence, then retry z23 dev land @A"},
    {"OUTCOME_WRITE_FAILED", "check permissions and free space of the land state directory named in error.evidence, then retry z23 dev land @A"},
    {"WORKTREE_STATE_UNAVAILABLE", "read the path named in error.evidence, repair it, then retry z23 dev land @A"},
    {"WORKTREE_UNAVAILABLE", "use a persistent worktree under HOME and retry z23 dev land @A --worktree=<path>"},
    {"STEP_BUSY", "wait for the holder named in error.evidence to finish, then retry z23 dev land @A"},
    {"DRIVE_BUSY", "wait for the holder named in error.evidence to finish, then retry z23 dev land @A"},
    {"DRIVE_LOCK_UNAVAILABLE", "wait for the holder named in error.evidence to finish, then retry z23 dev land @A"},
    {"WORKTREE_BUSY", "wait for the holder named in error.evidence to finish, then retry z23 dev land @A"},
    {"DRIVE_BUDGET_EXHAUSTED", "z23 dev land drive --seq=@S"},
    {"DRIVE_ROW_BLOCKED", "z23 dev land status (names the row's blocker), then z23 dev land cancel --seq=@S if it cannot proceed"},
    {"PROOF_INTENT_UNAVAILABLE", "z23 dev land status, then z23 dev land drive --seq=@S"},
    {"PROOF_PRODUCER_RETRY_REFUSED", "read the failed record named in error.evidence, fix its cause, then z23 dev land drive --seq=@S --prove"},
    {"PROOF_PRODUCER_UNAVAILABLE", "read the log named in error.evidence, fix the build, then z23 dev land drive --seq=@S --prove"},
    {"PROOF_RECEIPT_MISSING", "read the log named in error.evidence, fix the failing gate, then z23 dev land drive --seq=@S --prove"},
    {"PROOF_RETRY_REFUSED", "z23 dev land step (retries the re-queue), or z23 dev land status to read the pair's state"},
    {"PROOF_STEP_REFUSED", "read the refusal in error.evidence, then z23 dev land drive --seq=@S --prove"},
    {"EXPECTED_BASE_MISMATCH", "z23 dev land step (cuts the successor pair on the new origin/main)"},
    {"ATTACH_TARGET_NONE", "z23 dev land status (attach needs a live proven row), then z23 dev land attach --seq=<seq>"},
    {"FENCE_ACTIVE", "z23 dev land status (its fence section names the blocker)"},
    {"FENCE_CONTRACT_UNAVAILABLE", "z23 dev land status (its fence section names the blocker)"},
    {"FENCE_NEW_PAIR_UNQUALIFIED", "z23 dev land status (its fence section names the blocker)"},
    {"FENCE_OLD_INTENT_CHANGED", "z23 dev land status (its fence section names the blocker)"},
    {"FENCE_WORKTREE_INVALID", "z23 dev land status (its fence section names the blocker)"},
    {"PUBLICATION_ALREADY_SEALED", "z23 dev land step"},
    {"PUBLICATION_FENCED", "z23 dev land status, then z23 dev land fence_replace --seq=@S"},
    {"PUBLICATION_HELD", "z23 dev land release --seq=@S"},
    {"PUBLICATION_INTENT_INVALID", "z23 dev land status, then z23 dev land cancel --seq=@S and resubmit"},
    {"PUBLICATION_INTENT_PERSIST_FAILED", "check the queue path in error.evidence, then z23 dev land attach --seq=@S"},
    {"PUBLICATION_INTENT_REQUIRED", "z23 dev land attach --seq=@S"},
    {"PUBLICATION_PAIR_CHANGED", "z23 dev land status, then z23 dev land cancel --seq=@S and resubmit"},
    {"PUBLICATION_PROOF_FAILED", "z23 dev land status (names the failed record), fix the cause, then z23 dev land submit"},
    {"PUBLICATION_PROOF_PENDING", "z23 dev land drive --seq=@S"},
    {"PUBLICATION_PROOF_REQUIRED", "z23 dev land drive --seq=@S"},
    {"PUBLICATION_STEP_WAIT_EXPIRED", "z23 dev land step"},
    {"PUSH_OUTCOME_PERSIST_FAILED", "z23 dev land status, then z23 dev land step to reconcile against origin/main"},
    {"PUSH_OUTCOME_UNKNOWN", "z23 dev land step (reconciles against origin/main)"},
    {"REMOTE_RECEIPT_INVALID", "z23 dev land step (re-observes origin/main)"},
    {"REMOTE_RECEIPT_UNAVAILABLE", "z23 dev land step (re-observes origin/main)"},
    {"TERMINAL_REPLAY_PENDING", "z23 dev land step"},
    {"TEST_PICK_BARRIER_FAILED", "z23 dev land step"},
};

/* Copy `src` into `out` with @A and @S expanded. */
static void dl_next_expand(const char *src, const char *action,
                           const char *seq, char *out, size_t cap)
{
    size_t used = 0;
    for (const char *p = src; *p && used + 1 < cap; p++) {
        const char *with = NULL;
        if (p[0] == '@' && p[1] == 'A')
            with = action;
        else if (p[0] == '@' && p[1] == 'S')
            with = seq;
        if (with) {
            for (const char *w = with; *w && used + 1 < cap; w++)
                out[used++] = *w;
            p++;
        } else {
            out[used++] = *p;
        }
    }
    out[used] = '\0';
}

/* The next step for `code`, expanded. Unlisted codes read the queue. */
static void dl_next_step(const char *code, const char *action,
                         long long seq, char *out, size_t cap)
{
    char seqtxt[24];
    const char *step = "z23 dev land status";
    for (size_t i = 0; i < sizeof(k_dl_next) / sizeof(k_dl_next[0]); i++)
        if (strcmp(k_dl_next[i].code, code) == 0) {
            step = k_dl_next[i].step;
            break;
        }
    if (seq > 0)
        (void)snprintf(seqtxt, sizeof(seqtxt), "%lld", seq);
    else
        (void)snprintf(seqtxt, sizeof(seqtxt), "<seq>");
    dl_next_expand(step, action && action[0] ? action : "status", seqtxt, out,
                   cap);
}

/* QUEUE_READ_FAILED from a record this binary cannot parse: say so, and say
 * not to edit the file. Returns false for any other code or evidence. */
static bool dl_unreadable_record_next(const struct zcl_command_reply *reply,
                                      char *out, size_t cap)
{
    static const char prefix[] = "malformed_queue_record_";
    const char *num = reply->error.evidence + sizeof(prefix) - 1;
    if (strcmp(reply->error.code, "QUEUE_READ_FAILED") != 0 ||
        strncmp(reply->error.evidence, prefix, sizeof(prefix) - 1) != 0 ||
        *num < '0' || *num > '9')
        return false;
    (void)snprintf(out, cap, "record %.12s of the land queue file is not "
                   "readable by this z23-dev; rebuild it (devbuild --wait "
                   "make -j28 dev-bin) and retry; if it persists do not edit "
                   "the file, ask the queue host owner", num);
    return true;
}

/* Fill error.next_action on a refusal that set none. Runs once, after the
 * verb returned, so no refusal path can skip it. */
static void dl_reply_name_next(const struct zcl_command_request *request,
                               const char *action,
                               struct zcl_command_reply *reply)
{
    char step[sizeof(reply->error.next_action)];
    const struct json_value *seq_v;
    long long seq = 0;
    if (reply->exit_code == ZCL_COMMAND_EXIT_OK || !reply->error.code[0] ||
        reply->error.next_action[0])
        return;
    if (!dl_seq_in(request, &seq))
        seq = 0;
    seq_v = seq > 0 ? NULL : json_get(&reply->data, "seq");
    if (seq_v && seq_v->type == JSON_INT)
        seq = (long long)json_get_int(seq_v);
    if (!dl_unreadable_record_next(reply, step, sizeof(step)))
        dl_next_step(reply->error.code, action, seq, step, sizeof(step));
    (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action),
                   "%s", step);
}

#if defined(ZCL_TESTING)
/* Test seam: the expanded step for one code, for the table-wide pin. */
void zcl_native_dev_land_test_next_step(const char *code, const char *action,
                                        long long seq, char *out, size_t cap)
{
    dl_next_step(code, action, seq, out, cap);
}
#endif

static void dl_handle(const struct zcl_command_request *request,
                                struct zcl_command_reply *reply)
{
    const char *action;
    if (!reply)
        return;
    if (!request || !request->input) {
        dl_fail(reply, "BAD_INPUT", "route",
                "dev land needs a verb: submit|attach|attach_publish|status|step|drive|hold|release|prioritize|cancel|fence_replace",
                "request.input was missing");
        return;
    }
    action = dl_action(request);
    if (!action) {
        dl_fail(reply, "BAD_INPUT", "route",
                "dev land needs a verb: submit|attach|attach_publish|status|step|drive|hold|release|prioritize|cancel|fence_replace",
                "leaf and input.action both missing");
        return;
    }
    if (strcmp(action, "attest_only") == 0) {
        dl_attest_only(reply);
        return;
    }
    if (dl_hold_action(action, request, reply)) return;
    if (strcmp(action, "submit") == 0) { dl_submit(request, false, NULL, NULL, reply); return; }
    if (strcmp(action, "fence_replace") == 0) { dl_fence_replace(request, reply); return; }
    if (strcmp(action, "attach") == 0) { dl_attach(request, reply, false); return; }
    if (strcmp(action, "attach_publish") == 0) { dl_attach(request, reply, true); return; }
    if (strcmp(action, "status") == 0) { dl_status(request, reply); return; }
    if (strcmp(action, "step") == 0) { dl_step(request, reply); return; }
    if (strcmp(action, "drive") == 0) { dl_drive(request, reply); return; }
    if (strcmp(action, "cancel") == 0) { dl_cancel(request, reply); return; }
    dl_fail(reply, "UNKNOWN_ACTION", "route",
            "action is one of submit|attach|attach_publish|status|step|drive|hold|release|prioritize|cancel|fence_replace",
            "input.action unknown");
}

void zcl_native_handle_dev_land(const struct zcl_command_request *request,
                                struct zcl_command_reply *reply)
{
    if (!reply)
        return;
    dl_handle(request, reply);
    dl_reply_name_next(request, request ? dl_action(request) : NULL, reply);
}

/* The read-only status leaf, executable in the release binary (and so over
 * MCP). It pins the verb to status: the shared handler would honor an
 * `action` input, which would let this read leaf reach a mutating verb. */
void zcl_native_handle_dev_land_status(const struct zcl_command_request *request,
                                       struct zcl_command_reply *reply)
{
    const char *action;
    if (!reply)
        return;
    action = request && request->input ? dl_str(request, "action") : NULL;
    if (action && strcmp(action, "status") != 0) {
        dl_fail(reply, "BAD_INPUT", "route",
                "dev.land.status only reads the queue",
                "input.action must be absent or status");
        return;
    }
    dl_status(request, reply);
}

/* A read leaf must not let an action override reach the mutating handler. */
void zcl_native_handle_dev_land_decision(const struct zcl_command_request *request,
                                         struct zcl_command_reply *reply)
{
    const char *action = request && request->input ? dl_str(request, "action") : NULL;
    if (!reply) return;
    if (action && strcmp(action, "decision") != 0) {
        dl_fail(reply, "BAD_INPUT", "decision", "decision is read-only", "input.action");
        return;
    }
    struct dl_decision_spec spec = {0};
    dl_decision(request, &spec, reply);
}

/* The advisory speculative pair: the decision's snapshot, then the pair the
 * queue will prove after the in-flight row lands. It writes git objects into
 * the landing repository, registers a temporary worktree there and, with
 * bundle_out, creates a file; it never writes queue state. */
void zcl_native_handle_dev_land_speculate(const struct zcl_command_request *request,
                                          struct zcl_command_reply *reply)
{
    const char *action = request && request->input ? dl_str(request, "action") : NULL;
    if (!reply) return;
    if (action && strcmp(action, "speculate") != 0) {
        dl_fail(reply, "BAD_INPUT", "speculate", "speculate only predicts the next pair", "input.action");
        return;
    }
    struct dl_decision_spec spec = {0};
#if !defined(_WIN32)
    if (request && request->input && !dl_decision_spec_in(request, &spec, reply))
        return;
#endif
    dl_decision(request, &spec, reply);
}

/* Narrow in-process entries for tools/command/native_dev_land_remote.c: the
 * receive leaf prepares a worktree at a fetched tip and then queues it through
 * exactly the submit handler above, so none of submit's checks is duplicated.
 * The git runner is the same no-shell dl_git every other step uses. */
void zcl_native_dev_land_submit_received(const struct zcl_command_request *request,
                                const char *checkout, struct zcl_command_reply *reply)
{
    if (!reply)
        return;
    if (!request || !request->input) {
        dl_fail(reply, "BAD_INPUT", "submit", "submit needs an input object",
                "request.input was missing");
        return;
    }
    dl_submit(request, true, NULL, checkout, reply);
}

/* The CLI-equivalent submit for tools/command/native_dev_land_plan.c: the same
 * checks and the same precheck as `dev land submit`, with the next step named
 * on a refusal, reached without the verb dispatch of the shared handler. */
void zcl_native_dev_land_submit_local(const struct zcl_command_request *request,
                                      const char *refs, struct zcl_command_reply *reply)
{
    if (!reply)
        return;
    dl_submit(request, false, refs, NULL, reply);
    if (reply->exit_code != ZCL_COMMAND_EXIT_OK && reply->error.code[0] &&
        !reply->error.next_action[0]) {
        char step[sizeof(reply->error.next_action)];
        dl_next_step(reply->error.code, "submit", 0, step, sizeof(step));
        (void)snprintf(reply->error.next_action,
                       sizeof(reply->error.next_action), "%s", step);
    }
}

int zcl_native_dev_land_git(const char *dir, const char *const *args,
                            char *out, size_t cap, int timeout_ms)
{
    return dl_git(dir, args, out, cap, timeout_ms);
}
