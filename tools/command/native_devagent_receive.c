/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: dev.agent.receive — the resident RECEIVER loop that turns a
 *          directive arriving in this box's agent mail into real work
 *          without a human typing anything. It composes the EXISTING
 *          leaves only: dev.agent.mail carries directives in and answers
 *          out, dev.agent.queue is the one work ledger, fleet.steer's
 *          owner-minted grant store is the one permission system, and
 *          dev.agent.worker (a separate resident) executes and posts the
 *          result. This file adds no scheduler, no credential, no ledger
 *          and no executor.
 *
 * ── CONTRACT (this file is the whole implementation) ──────────────────────
 *
 * WHY. Cross-box work still needed a human to read a message and then run
 * a command. One beat of this loop closes that gap: intake, admission,
 * to-work, answer. The receiver never executes anything, so a long model
 * turn can never block intake, status, or delivery.
 *
 * ONE BEAT.
 *   0. CARRY IN. Rows a paired box posted to the signed FLEET board for
 *      this receiver (or answering a row this box sent) are appended to
 *      inbox.<box>.jsonl with board_post and board_signer, before intake
 *      (native_devagent_boardmail.c). After step 5, CARRY OUT posts this
 *      box's remote-bound rows and its answers to carried directives.
 *   1. INTAKE. dev.agent.mail is called in-process (the same shape
 *      fleet.steer uses) with action=pull, kind=directive, and `since` set
 *      to the durable INTAKE CURSOR: the pull's raw next_since, stored in
 *      <state>/receive/intake.state, or the integer 0 when there is none
 *      yet. Ack and read store only the prefix of rows that page returned,
 *      so a filtered row ahead of them stays uncovered and a later page is
 *      still reached. Mail answers in bounded pages, so a beat drains at most
 *      RCV_PAGES_PER_BEAT pages and the next beat continues from the
 *      cursor; no row is ever dropped because the history is long. The
 *      cursor is advanced only AFTER every row of a page was handled, so a
 *      crash mid-page replays that page, and the answer markers below make
 *      the replay idempotent. A missing or unreadable cursor starts from
 *      the beginning for the same reason. A failed pull is never silent:
 *      it is logged with its code, counted in intake_failed, and recorded
 *      (intake_failures, intake_last_error) for the status action; a
 *      cursor the mail leaf rejects as stale or malformed is dropped so the
 *      next beat replays instead of failing forever. Pulled rows are never
 *      echoed into this leaf's own reply.
 *   2. ADMISSION, fail-closed, re-derived every beat so a revocation takes
 *      effect on the next one. A row is admitted only when ALL hold:
 *        - `to` names this receiver or is the broadcast "*";
 *        - `ref` is non-empty and matches [A-Za-z0-9_.-]{1,64}. An empty
 *          ref is invalid for coordinated work: one ref names one exact
 *          piece of work, and nothing can be reconciled or answered under
 *          a name that does not exist;
 *        - a row carrying board_post/board_signer is admitted on its board
          instead: this box's node must show that exact unexpired post,
          signed by that signer, whose text is this row; the signer must be
          an enrolled box other than this one; and a live peer grant must
          carry `from` for that box (RECEIVE_PEER_UNSIGNED, _POST_GONE,
          _POST_MISMATCH, _UNENROLLED, _UNGRANTED). A node that does not
          answer (RECEIVE_PEER_POST_MISSING) leaves the row undecided: no
          marker, and the intake cursor stays before it until it is decided;
        - any other row carries a sender binding, and that binding is the stamp
 *          of a LIVE grant in <state>/steer/grants.jsonl that carries the
 *          claimed `from` label with the "send" scope, read through the one
 *          shared helper zcl_fleet_steer_grant_binding_live() so this file
 *          cannot drift from the store's own semantics. `from` alone is a
 *          claim and was believed once: any holder of any send-capable
 *          grant could name any sender and have work dispatched under it.
 *          A row with no binding is unattributable and refused.
 *          BE HONEST ABOUT WHAT THE BINDING BUYS. It is a value the sender
 *          could only have produced by holding its own credential, and it
 *          is therefore unforgeable by someone who has never seen a row
 *          that carries it. It is NOT a signature over this row: it is
 *          fixed per (grant, label), it rides in the clear, and mail rows
 *          are readable by everyone who can read this box's maildir. So
 *          anyone who can both READ one stamped row and WRITE the maildir
 *          can lift that stamp onto a directive of their own and speak as
 *          that label until the grant is revoked. That is a narrower hole
 *          than "any grant may name any sender" and it is still a hole;
 *          closing it needs a per-row signature, which is what routing
 *          directives over the already-signed board is for;
 *        - the body parses as a well-formed Muse task direction (below).
 *      Anything else is refused with a typed reason and executes nothing.
 *   3. TO WORK. The directive body is written verbatim to
 *      <state>/receive/brief/<ref>.received; its workspace-resolved .brief
 *      is posted through dev.agent.queue with name=<ref>, so the QUEUE ROW
 *      is the record. The queue requires
 *      `brief` to be an existing file for kind=doc|file, which is why the
 *      file is written first.
 *      Receiver files are staged privately, flushed and closed before
 *      replacement; a failed file or parent barrier prevents queue posting.
 *   4. IDEMPOTENCE AND CONFLICT, with no work ledger of its own. A ref is
 *      "known" when a queue row, a run directory, or an outcome names it.
 *      For a known ref the stored brief bytes decide: byte-identical body
 *      reconciles (nothing is queued again, nothing executes again, and
 *      no second disposition is posted); a different body is refused as a
 *      CONFLICT, because one ref names one exact piece of work.
 *   5. ANSWER. Only after the queue actually accepted the row does one
 *      accept go back to the sender under the SAME ref, carrying the queue
 *      seq and the brief digest. A replay posts that accept when the first
 *      post never landed, and does not post a second ACCEPTED, DEFERRED,
 *      or BLOCKED body. An accept is never posted
 *      because bytes arrived. A refusal answers under the same ref too,
 *      with its reason, and a row still waiting on the board posts none
 *      until that decision.
 *   6. EXECUTION belongs to dev.agent.worker's own resident loop, which
 *      already gates the run and posts the result mail row under the same
 *      ref through the closed pass predicate. Nothing here reimplements
 *      execution, gating, receipts, retry, or the result mail.
 *
 * DIRECTION FORMAT. The Muse executor's machine header at the top of the
 * body, then a blank line, then the prompt:
 *
 *   muse-workspace: receiver | . | /abs/path  (a selector, or a local path)
 *   muse-scope: src/[,tests/x.c]              (1-4 prefixes, no "..")
 *   muse-gate: group_name                     (a test group name)
 *   muse-model: model-id                      (optional)
 *   muse-engine: engine-id                    (optional, a registered engine)
 *   muse-kind: file|doc                       (optional, default file)
 *   muse-sha: <7..40 hex>                      (optional HEAD pin)
 *   muse-priority: 0|1|2|3                     (optional, default 3)
 *   muse-depends-on: <ref>                     (optional dependency)
 *
 *   <prompt>
 *
 * A malformed direction is refused here, before any row is queued, so
 * nothing is ever spawned for it. muse-scope becomes the queue row's
 * `path` and muse-gate its `group`.
 *
 * THE WIRE CARRIES A SELECTOR; THE RECEIVER OWNS RESOLUTION. A remote
 * sender cannot name this box's filesystem: it does not know it, and
 * dev.agent.mail refuses a body mentioning an absolute path outside the
 * caller's own checkout — correctly, and that rule is NOT weakened here. So
 * `muse-workspace` carries a LOGICAL selector, the literal word `receiver`
 * (`.` is accepted as the same thing), and this receiver resolves it to the
 * ONE workspace the OPERATOR named when starting the loop. The resolved
 * ABSOLUTE path is written into the brief the queue hands the worker, so
 * the worker and the Muse executor need no change at all, and muse-scope
 * stays relative to that workspace. An absolute `muse-workspace` still
 * works exactly as before for the same-box case.
 *
 * WHAT IS HONOURED FROM THE WIRE, AND NOTHING ELSE. One known selector.
 * Anything else — a path-shaped word, a selector this box does not know, a
 * traversal — is refused with a typed reason, so no sender can steer this
 * receiver at a directory the operator did not configure. With no workspace
 * configured a selector directive is refused, never resolved against a cwd,
 * a $HOME or a discovered checkout. The configured workspace ROOT is
 * canonicalized with realpath and the canonical path is what is recorded,
 * pinned and written into the brief: ".." collapses and every symlinked
 * component is followed, so a workspace below a symlink (a Mac's /tmp is
 * /private/tmp) resolves to the one real directory instead of being
 * refused, and a spelling that would climb out has already become
 * wherever it actually points. A configured path carrying a ".." segment
 * never reaches here: the operator flag refuses it as bad input. A root
 * that will not resolve at all fails closed. It must exist, be a
 * directory, and be a git checkout whose
 * HEAD resolves. An optional `muse-sha` must name that HEAD (full or
 * prefix) or the directive is refused — that is what lets a client pin the
 * exact image it is certifying. And the resolved workspace's pre-state must
 * be clean: tracked paths diverging from its index refuse EARLY, here,
 * before a queue row exists, while muse_run's own `git status` stays the
 * authoritative gate immediately before a turn.
 *
 * EVERY RESOLUTION IS A FILE READ. .git (directory or gitfile), HEAD, the
 * loose ref or packed-refs, and the DIRC index. No git, no spawn, no shell:
 * a beat can never block on a subprocess, which is the whole reason this
 * loop can promise intake never stalls.
 *
 * RECEIVED IS NOT BRIEF. Because the brief is rewritten with a resolved
 * path, the received bytes are stored beside it (<ref>.received) and the
 * duplicate-versus-conflict decision is taken against THOSE. Comparing a
 * replay against the rewritten brief would report a false conflict for a
 * byte-identical retry, which would break at-most-once by refusing honest
 * work. A ref that is already known is answered from its stored record
 * WITHOUT being resolved again, so a receiver restarted against a different
 * workspace can never move decided work into it.
 *
 * SINGLE INSTANCE. <state>/receive/receive.lock (flock, non-blocking, held
 * for the whole drive), the same precedent as the worker's worker.lock. A
 * second drive refuses immediately with RECEIVE_BUSY and never waits.
 *
 * RESTART SAFETY. Nothing is remembered in memory between beats: every
 * decision is re-derived from files — the intake cursor, the mail dir, the
 * grant store, the
 * queue, the run dirs, the outcomes, and the stored brief. A crash between
 * the brief write and the queue post leaves a brief with no row, and the
 * next beat writes the identical brief and posts once. A crash between the
 * queue post and the answer leaves a known ref whose stored brief matches,
 * and the next beat reconciles and answers. Work is therefore executed at
 * most once per ref; an answer may be posted more than once if this process
 * dies mid-answer, which is the honest side to fail on.
 *
 * ANSWER MARKERS. <state>/receive/answered/<row digest> is a zero-length
 * marker meaning "this receiver has already answered this exact directive
 * row". It is de-duplication for MAIL only: it holds no work state, no
 * verdict and no lifecycle, and every idempotence/conflict decision above
 * is taken from the queue, the run dirs, the outcomes and the stored brief
 * rather than from it. It lives under the owner-private state root and not
 * in the mail dir precisely so that a peer able to write an inbox file
 * cannot forge one and suppress an answer.
 *
 * BOUNDED IDLE AND WAKE. The loop waits on <state>/mail through
 * platform_directory_watcher_open/_wait/_close, so a delivered inbox file
 * wakes it immediately, and a wait that times out beats anyway. There is no
 * busy poll, no sleep loop and no timer: the wait is the only place this
 * leaf blocks, and its ceiling is `wait_ms`. The mail directory is created
 * before the watch is armed so a box that has never had mail can still be
 * watched. A watcher that cannot be opened refuses the run, and a watch
 * whose ERROR is observed ends the drive: there is deliberately no fallback
 * path, because any fallback that returned without waiting would be a busy
 * poll. A mailbox directory that is renamed, deleted or recreated reports
 * as CHANGED while the watch keeps pointing at the old inode, so the drive
 * notices the path's (device, inode) identity change after each wait and
 * re-arms by closing and reopening the watch on the configured path,
 * recreating the directory first when it is gone; the durable intake
 * cursor, the queue and the answer markers continue untouched.
 *
 * SIGTERM. The handler sets one flag. The loop stops taking new work at the
 * next check, the watcher wait is interrupted within its 50 ms stop-sample
 * slice, and the drive returns after finishing the beat it is in. A ref's
 * record cannot be corrupted by that: the brief is installed by rename and
 * the queue row is the queue's own single append.
 *
 * WHAT THIS AUTHORITY DOES NOT PROVE — read this before trusting it.
 * An UNSIGNED row's provenance is its FILENAME plus whatever wrote the
 * file, so its admission means exactly "an owner-minted grant names this
 * sender", and NOT "this peer was cryptographically authenticated".
 * Anyone who can write a file into this box's mail directory can claim
 * any `from`. The narrowing that makes that bounded is the grant store —
 * the owner has to have minted a grant under that label with the send
 * scope — plus the queue's own path, name and brief containment rules,
 * plus the worker's gate. A BOARD-CARRIED row is different: its admission
 * binds the grant to the node key that signed the post carrying it, as
 * verified by this box's own node, and to the enrolled box that key
 * belongs to. That authenticates the sending BOX, not the person or agent
 * behind the label there, which is that box's own steer grant check.
 *
 * PROCESS RULE. No spawn, no shell, no popen()/system(), no sleep, no busy
 * poll, no network. Only in-process sibling calls, local filesystem
 * operations, one flock, and one directory watcher wait. Execution is
 * dev.agent.worker's business and happens in its own resident process.
 */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "command/native_command.h"
#include "command/native_devagent.h"
#include "command/native_fleet.h"
#include "command/native_fleet_presence.h"
#include "dev/test_group_catalog.h"

#include "base/frame.h"
#include "base/hex.h"
#include "base/serialize_le.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "platform/directory_compat.h"
#include "platform/directory_transaction.h"
#if defined(_WIN32)
#include "platform/file_stream.h"
#endif
#include "platform/directory_watcher.h"
#include "platform/file_metadata.h"
#include "platform/file_sync.h"
#include "platform/private_file.h"
#include "platform/process_lock.h"
#include "platform/positioned_file.h"
#include "platform/rng.h"
#include "platform/os_proc.h"
#include "platform/path_compat.h"
#include "platform/private_directory.h"
#include "platform/state_root.h"
#include "platform/time_compat.h"
#include "sha3/sha3.h"
#include "services/muse_run_audit.h"
#include "util/log_macros.h"
#include "util/signal_handler.h"
#include "zutf8/zutf8.h"
#include "util/path_util.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

#define RCV_LEAF "dev.agent.receive"
#define RCV_LOG "dev.agent.receive"
#define RCV_LOCK_FILE "receive.lock"
#define RCV_SCOPE "send"
/* Intake pages one beat drains before it lets the loop wait again, and the
 * ceiling a read-only survey walks from the beginning. A backlog larger than
 * one beat continues on the next beat from the persisted intake cursor. */
#define RCV_PAGES_PER_BEAT 4u
#define RCV_SURVEY_PAGES 4096u
#define RCV_POS_MAX 4096u
#define RCV_INTAKE_FILE "intake.state"
#define RCV_RESIDENT_FILE "resident.state"
#define RCV_BODY_MAX 4097u
/* The resolved brief is the received body with the workspace selector
 * replaced by an absolute path, so it is bounded by the mail body cap plus
 * one path. */
#define RCV_BRIEF_MAX (RCV_BODY_MAX + ZCL_DEVAGENT_WS_PATH_MAX + 32u)
#define RCV_NAME_MAX 48u
#define RCV_INPUT_CAP 16384u

/* ── failure (every error return logs context) ─────────────────────────── */

static void rcv_fail(struct zcl_command_reply *reply, const char *code,
                     const char *phase, const char *msg, const char *evidence)
{
    LOG_ERROR(RCV_LOG, "%s: %s (%s)", code, msg,
              evidence ? evidence : RCV_LEAF);
    (void)json_push_kv_str(&reply->data, "leaf", RCV_LEAF);
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_FAILED, code, phase, false,
                           false, msg, evidence ? evidence : RCV_LEAF);
}

/* ── input getters ─────────────────────────────────────────────────────── */

static const char *rcv_in_str(const struct zcl_command_request *req,
                              const char *key)
{
    const struct json_value *v;
    if (!req || !req->input || !key)
        return "";
    v = json_get(req->input, key);
    return (v && v->type == JSON_STR && json_get_str(v)) ? json_get_str(v)
                                                         : "";
}

static long long rcv_in_int(const struct zcl_command_request *req,
                            const char *key, long long dflt, long long lo,
                            long long hi)
{
    const struct json_value *v;
    long long n;
    if (!req || !req->input || !key)
        return dflt;
    v = json_get(req->input, key);
    if (!v || v->type != JSON_INT)
        return dflt;
    n = (long long)json_get_int(v);
    if (n < lo)
        return lo;
    return n > hi ? hi : n;
}

/* ── alphabets ─────────────────────────────────────────────────────────── */

/* The queue's own name alphabet, which is also the fleet ref alphabet:
 * [A-Za-z0-9_.-]{1,64}, never "." or "..". An empty ref never passes.
 *
 * The grammar itself is zcl_devagent_name_ok, the one dev.agent.queue
 * judges names by. A second copy here could drift into accepting a ref
 * this receiver would file work under and the queue would then refuse,
 * or into naming a per-ref file outside the run directory. */
static bool rcv_ref_ok(const char *s)
{
    return zcl_devagent_name_ok(s);
}

/* A receiver or agent name: the mail leaf's cursor alphabet, bounded. */
static bool rcv_name_ok(const char *s)
{
    size_t i, n;
    if (!s || !s[0])
        return false;
    n = strlen(s);
    if (n > RCV_NAME_MAX)
        return false;
    for (i = 0; i < n; i++) {
        char c = s[i];
        if (!isalnum((unsigned char)c) && c != '.' && c != '_' && c != '-')
            return false;
    }
    return true;
}

/* A test group name, the queue's own group alphabet. */
static bool rcv_group_ok(const char *s)
{
    size_t i, n;
    if (!s || !s[0])
        return false;
    n = strlen(s);
    if (n >= 64)
        return false;
    for (i = 0; i < n; i++) {
        char c = s[i];
        if (!isalnum((unsigned char)c) && c != '_' && c != '-')
            return false;
    }
    return true;
}

/* A repo-relative scope: never absolute, never carrying a ".." segment. */
/* muse-scope is the executor's own scope grammar: one to four relative
 * prefixes joined by ','. One validator, so intake cannot drift from the
 * run that audits the change set against it. */
static bool rcv_scope_ok(const char *s)
{
    return muse_scope_valid(s);
}

/* ── one pulled directive row ──────────────────────────────────────────── */

/* String members borrow the sibling reply and are valid until the sub call
 * ends; nothing here outlives one beat. */
struct rcv_row {
    long long seq;
    long long row_offset;
    const char *stream;
    const char *row_sha3;
    const char *ts;
    const char *from;
    const char *to;
    const char *kind;
    const char *body;
    const char *ref;
    /* The stamp of the credential that sent the row, "" when unstamped.
     * `from` is only a claim — this is what the claim is checked against. */
    const char *sender_binding;
    /* The board post that carried the row and its signer, "" unless a
     * board carrier imported it (native_devagent_boardmail.c). */
    const char *board_post;
    const char *board_signer;
};

/* ── digests ───────────────────────────────────────────────────────────── */

/* Row identity for the answer marker: FNV-1a/64 over
 * ts|seq|from|to|kind|ref|body with NUL separators, printed as 16 hex. The
 * stamp and sequence are IN the identity on purpose. Without them a
 * genuine retry — the sender asking again because the first answer never
 * reached it — would look like the row this receiver already answered and
 * would get silence. With them, re-reading one row every beat answers once
 * and a new row always gets an answer. An equality check for
 * de-duplication, never a security boundary: a forged row is refused by
 * admission, not by this digest. */
static void rcv_row_digest(const struct rcv_row *v, char out[17])
{
    uint64_t h = 1469598103934665603ULL;
    char seq[32];
    const char *parts[7];
    size_t i;
    (void)snprintf(seq, sizeof(seq), "%lld", v->seq);
    parts[0] = v->ts;
    parts[1] = seq;
    parts[2] = v->from;
    parts[3] = v->to;
    parts[4] = v->kind;
    parts[5] = v->ref;
    parts[6] = v->body;
    for (i = 0; i < 7; i++) {
        const unsigned char *p = (const unsigned char *)parts[i];
        while (*p) {
            h ^= (uint64_t)*p++;
            h *= 1099511628211ULL;
        }
        h ^= 0ULL;
        h *= 1099511628211ULL;
    }
    /* A board-carried row is a different row from any unsigned twin: a
     * refused forgery written first must not mark the genuine post as
     * already answered. Rows without the field keep their old identity. */
    for (const unsigned char *p = (const unsigned char *)v->board_post;
         p && *p; p++) {
        h ^= (uint64_t)*p;
        h *= 1099511628211ULL;
    }
    (void)snprintf(out, 17, "%016llx", (unsigned long long)h);
}

/* The brief digest carried in an accept: SHA3-256 of the exact body bytes,
 * so a sender can prove which text this box briefed. */
static void rcv_brief_digest(const char *body, char out[65])
{
    struct sha3_256_ctx ctx;
    unsigned char sum[SHA3_256_OUTPUT_SIZE];
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const unsigned char *)(body ? body : ""),
                   body ? strlen(body) : 0u);
    sha3_256_finalize(&ctx, sum);
    zcl_hex_encode(sum, sizeof(sum), out);
}

/* ── state paths ───────────────────────────────────────────────────────── */

struct rcv_paths {
    char root[3072];      /* <state> */
    char dir[3200];       /* <state>/receive */
    char briefdir[3264];  /* <state>/receive/brief */
    char ansdir[3264];    /* <state>/receive/answered */
    char maildir[3200];   /* <state>/mail */
    char enginedir[3200]; /* <state>/engine */
    char outcomes[3264];  /* <state>/queue/outcomes.jsonl */
    char intake[3264];    /* <state>/receive/intake.state */
    char resident[3264];  /* <state>/receive/resident.state */
};

/* Resolve every path this leaf reads or writes. Creates nothing: the
 * writing paths call rcv_dirs_ensure() afterwards, and the read-only
 * status action deliberately never does. */
static bool rcv_paths_resolve(struct rcv_paths *p)
{
    if (!p)
        return false;
    memset(p, 0, sizeof(*p));
    if (!platform_state_root(p->root, sizeof(p->root)))
        return false;
    if (snprintf(p->dir, sizeof(p->dir), "%s/receive", p->root) <= 0)
        return false;
    if (snprintf(p->briefdir, sizeof(p->briefdir), "%s/brief", p->dir) <= 0)
        return false;
    if (snprintf(p->ansdir, sizeof(p->ansdir), "%s/answered", p->dir) <= 0)
        return false;
    if (snprintf(p->maildir, sizeof(p->maildir), "%s/mail", p->root) <= 0)
        return false;
    if (snprintf(p->enginedir, sizeof(p->enginedir), "%s/engine", p->root) <=
        0)
        return false;
    if (snprintf(p->outcomes, sizeof(p->outcomes), "%s/queue/outcomes.jsonl",
                 p->root) <= 0)
        return false;
    if (snprintf(p->intake, sizeof(p->intake), "%s/%s", p->dir,
                 RCV_INTAKE_FILE) <= 0 ||
        snprintf(p->resident, sizeof(p->resident), "%s/%s", p->dir,
                 RCV_RESIDENT_FILE) <= 0)
        return false;
    return true;
}

/* The mail directory is ensured here as well, with the same owner-only mode
 * the mail leaf uses: a watcher cannot be armed on a directory that does not
 * exist, and this loop refuses to run without a watcher rather than poll. */
static bool rcv_dirs_ensure(const struct rcv_paths *p)
{
    return platform_private_directory_ensure(p->dir) &&
           platform_private_directory_ensure(p->briefdir) &&
           platform_private_directory_ensure(p->ansdir) &&
           platform_private_directory_ensure(p->maildir);
}

static bool rcv_exists(const char *path)
{
    struct stat st;
    return path && path[0] && stat(path, &st) == 0;
}

/* Read a whole small file. False when absent, unreadable, or larger than
 * cap — a truncated brief must never compare equal to a body. */
static bool rcv_read_file(const char *path, char *out, size_t cap)
{
    FILE *f;
    size_t n;
    if (!path || !out || cap == 0)
        return false;
    out[0] = '\0';
    f = fopen(path, "rb");
    if (!f)
        return false;
    n = fread(out, 1, cap - 1, f);
    if (ferror(f) || !feof(f)) {
        (void)fclose(f);
        out[0] = '\0';
        return false;
    }
    out[n] = '\0';
    (void)fclose(f);
    return true;
}

#ifdef ZCL_TESTING
static int (*g_rcv_test_io)(const char *, int);
void zcl_devagent_receive_test_io(int (*hook)(const char *, int))
{
    g_rcv_test_io = hook;
}
#endif

/* Test phases: 0 = file sync, 1 = close, 2 = parent sync. */
static int rcv_io_fault(const char *path, int phase)
{
    (void)path;
    (void)phase;
#ifdef ZCL_TESTING
    if (g_rcv_test_io)
        return g_rcv_test_io(path, phase);
#endif
    return 0;
}

#if defined(_WIN32)
static const char *rcv_win_leaf(const char *resolved)
{
    const char *slash = strrchr(resolved, '/');
    const char *bslash = strrchr(resolved, '\\');
    const char *sep = (!slash || (bslash && bslash > slash)) ? bslash : slash;
    return (sep && sep[1]) ? sep + 1 : NULL;
}

static bool rcv_write_atomic_impl(const char *path, const char *resolved,
                                  const char *parent, uint64_t nonce,
                                  const char *text, size_t len)
{
    const char *dest_leaf = rcv_win_leaf(resolved);
    char stage_leaf[256];
    struct platform_private_staging st;
    int n;
    if (!dest_leaf)
        return false;
    n = snprintf(stage_leaf, sizeof(stage_leaf), "%s.tmp-%016llx",
                 dest_leaf, (unsigned long long)nonce);
    if (n < 0 || (size_t)n >= sizeof(stage_leaf))
        return false;
    platform_private_staging_init(&st);
    if (!platform_private_staging_create(&st, parent, stage_leaf))
        return false;
    bool ok = (len == 0 || platform_private_file_write_at(&st.file, text, len, 0)) &&
              rcv_io_fault(path, 0) == 0 && rcv_io_fault(path, 1) == 0 &&
              platform_private_staging_replace(&st, dest_leaf);
    if (!ok)
        (void)platform_private_staging_retire(&st);
    platform_private_staging_close(&st);
    return ok && rcv_io_fault(path, 2) == 0;
}
#else
static bool rcv_stream_finish(FILE *f, const char *path)
{
    bool ok = fflush(f) == 0 && rcv_io_fault(path, 0) == 0 &&
              platform_file_sync(fileno(f)) == 0;
    int closed = fclose(f);
    int fault = rcv_io_fault(path, 1);
    return ok && closed == 0 && fault == 0;
}

static FILE *rcv_stage_open(const char *tmp)
{
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0)
        return NULL;
    FILE *f = fdopen(fd, "wb");
    if (!f) {
        (void)close(fd);
        (void)remove(tmp);
    }
    return f;
}

static bool rcv_write_atomic_impl(const char *path, const char *resolved,
                                  const char *parent, uint64_t nonce,
                                  const char *text, size_t len)
{
    char tmp[4096];
    FILE *f;
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp-%016llx", resolved,
                     (unsigned long long)nonce);
    if (n < 0 || (size_t)n >= sizeof(tmp))
        return false;
    f = rcv_stage_open(tmp);
    if (!f)
        return false;
    if (len > 0 && fwrite(text, 1, len, f) != len) {
        (void)fclose(f);
        (void)remove(tmp);
        return false;
    }
    if (!rcv_stream_finish(f, path) || rename(tmp, resolved) != 0) {
        (void)remove(tmp);
        return false;
    }
    return rcv_io_fault(path, 2) == 0 && platform_private_parent_flush(parent);
}
#endif /* defined(_WIN32) */

/* Publish whole flushed bytes, then acknowledge the parent-directory barrier.
 * Report the destination on refusal, including a failed post-rename barrier. */
static bool rcv_write_atomic(const char *path, const char *text, size_t len)
{
    char resolved[4096], parent[4096];
    uint64_t nonce = 0;
    if (!path || !text || !rng_fill((uint8_t *)&nonce, sizeof(nonce)) ||
        !platform_private_destination_resolve(path, resolved, sizeof(resolved),
                                              parent, sizeof(parent)) ||
        !rcv_write_atomic_impl(path, resolved, parent, nonce, text, len)) {
        LOG_ERROR(RCV_LOG, "receiver file persistence refused: %s",
                  path ? path : "(null)");
        return false;
    }
    return true;
}

/* JSON string escape for the small sibling inputs this leaf builds. */
static bool rcv_escape(const char *in, char *out, size_t cap)
{
    size_t used = 0;
    if (!in || !out || cap == 0)
        return false;
    if (!zutf8_validate_n(in, strlen(in)))
        return false;
    for (; *in; in++) {
        unsigned char c = (unsigned char)*in;
        const char *rep = NULL;
        char tmp[8];
        size_t n;
        if (c == '"')
            rep = "\\\"";
        else if (c == '\\')
            rep = "\\\\";
        else if (c == '\n')
            rep = "\\n";
        else if (c == '\t')
            rep = "\\t";
        else if (c < 0x20) {
            (void)snprintf(tmp, sizeof(tmp), "\\u%04x", c);
            rep = tmp;
        }
        if (!rep) {
            if (used + 1 >= cap)
                return false;
            out[used++] = (char)c;
            continue;
        }
        n = strlen(rep);
        if (used + n >= cap)
            return false;
        memcpy(out + used, rep, n);
        used += n;
    }
    if (used >= cap)
        return false;
    out[used] = '\0';
    return true;
}

/* ── in-process sibling calls (the shape fleet.steer uses) ─────────────── */

struct rcv_sub {
    struct json_value input;
    struct zcl_command_request request;
    struct zcl_command_reply reply;
    bool ran;
    bool valid;
};

static void rcv_sub_begin(struct rcv_sub *s, const char *schema,
                          const char *sib_path)
{
    json_init(&s->input);
    json_set_object(&s->input);
    memset(&s->request, 0, sizeof(s->request));
    s->request.input = &s->input;
    s->request.spec =
        zcl_command_registry_find(zcl_command_catalog(), sib_path, NULL);
    s->request.view = "normal";
    zcl_command_reply_init(&s->reply, schema);
    s->ran = false;
    s->valid = s->request.spec != NULL;
}

static void rcv_sub_end(struct rcv_sub *s)
{
    zcl_command_reply_free(&s->reply);
    json_free(&s->input);
    s->ran = false;
}

static bool rcv_sub_input(struct rcv_sub *s, const char *text)
{
    struct json_value tmp;
    if (!s || !text)
        return false;
    json_init(&tmp);
    if (!json_read(&tmp, text, strlen(text))) {
        json_free(&tmp);
        return false;
    }
    json_free(&s->input);
    s->input = tmp;
    s->request.input = &s->input;
    return true;
}

static bool rcv_sub_ok(const struct rcv_sub *s)
{
    return s && s->ran && s->reply.status == ZCL_COMMAND_STATUS_PASSED;
}

static long long rcv_sub_int(const struct rcv_sub *s, const char *key,
                             long long dflt)
{
    const struct json_value *v;
    if (!s || !key)
        return dflt;
    v = json_get(&s->reply.data, key);
    if (!v || v->type != JSON_INT)
        return dflt;
    return (long long)json_get_int(v);
}

/* ── one workspace, observed from files alone ──────────────────────────────
 * A REMOTE sender never carries a foreign absolute path, so the receiver has
 * to answer three questions about the workspace IT chose: is this really a
 * git checkout, which commit is it on, and was it clean before the turn.
 * All three are answered by reading files — .git (directory or gitfile),
 * HEAD, the loose ref or packed-refs, and the DIRC index — because this leaf
 * spawns nothing and a beat must never wait on a subprocess.
 */

#define RCV_PATH_MAX ZCL_DEVAGENT_WS_PATH_MAX
#define RCV_DIRTY_NAMED 3        /* offending paths carried in the record */
#define RCV_INDEX_BYTES_MAX (64u * 1024u * 1024u)
#define RCV_INDEX_ENTRIES_MAX 1000000u

static bool rcv_copy(char *out, size_t cap, const char *s)
{
    int n = snprintf(out, cap, "%s", s ? s : "");
    return n > 0 && (size_t)n < cap;
}

static bool rcv_ws_flag_ok(const char *s);

#if defined(_WIN32)

/* Git writes UTF-8 pathnames. Observe one regular file, from size through
 * the last byte, without reopening its path or following a reparse leaf. */
static unsigned char *rcv_git_read(const char *path, size_t limit, size_t *n,
                                   struct zcl_frame *scratch)
{
    struct platform_positioned_file f;
    struct platform_positioned_file_snapshot a, b;
    struct platform_directory_path_pin pin = {0};
    *n = 0;
    if (!platform_directory_path_pin_observe_file(path, &pin))
        return NULL;
    platform_positioned_file_init(&f);
    unsigned char *buf = NULL;
    if (platform_positioned_file_open(&f, path) &&
        platform_positioned_file_snapshot(&f, &a) && a.size && a.size <= limit)
        buf = zcl_frame_alloc(scratch, (size_t)a.size, "devagent_receive.git_metadata");
    bool ok = buf && platform_positioned_file_read(&f, buf, (size_t)a.size, 0) == (int64_t)a.size &&
              platform_positioned_file_snapshot(&f, &b) &&
              platform_positioned_file_snapshot_equal(&a, &b);
    platform_positioned_file_close(&f);
    platform_directory_path_pin_close(&pin);
    if (!ok)
        return NULL;
    *n = (size_t)a.size;
    return buf;
}

static bool rcv_git_admin(const char *base, const char *value, char *out, size_t cap)
{
    char joined[RCV_PATH_MAX + 64];
    if (platform_path_drive_absolute(value))
        return rcv_ws_flag_ok(value) && platform_directory_canonical_real(value, out, cap);
    /* Git's commondir commonly contains "../..". Resolve it against the
     * worktree admin directory, never against the process drive or cwd. */
    return !platform_path_separator(value[0]) && !strchr(value, ':') &&
           zcl_path_join(joined, sizeof(joined), base, value) &&
           platform_directory_canonical_real(joined, out, cap);
}
static bool rcv_win_read_line(const char *path, char *out, size_t cap)
{
    struct zcl_frame scratch = {0};
    size_t n;
    unsigned char *text = rcv_git_read(path, cap - 1, &n, &scratch);
    if (text && n && text[n - 1] == '\n') --n;
    if (text && n && text[n - 1] == '\r') --n;
    bool ok = n && !memchr(text, 0, n) && !memchr(text, '\n', n) &&
              !memchr(text, '\r', n) && text[n - 1] != ' ' && text[n - 1] != '\t';
    if (ok) {
        memcpy(out, text, n);
        out[n] = '\0';
    }
    zcl_frame_free(&scratch);
    return ok;
}
#endif

/* The first line of a small text file, trailing blanks and CR/LF trimmed.
 * False when the file is absent, unreadable, or empty. */
static bool rcv_first_line(const char *path, char *out, size_t cap)
{
    if (!path || !out || cap < 2 || cap > (size_t)INT_MAX)
        return false;
    out[0] = '\0';
#if defined(_WIN32)
    return rcv_win_read_line(path, out, cap);
#else
    FILE *f = fopen(path, "rb");
    if (!f)
        return false;
    if (!fgets(out, (int)cap, f)) {
        (void)fclose(f);
        out[0] = '\0';
        return false;
    }
    (void)fclose(f);
    size_t n = strlen(out);
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r' ||
                     out[n - 1] == ' ' || out[n - 1] == '\t'))
        out[--n] = '\0';
    return out[0] != '\0';
#endif
}

/* `want` lowercase hex digits at s. Uppercase is deliberately NOT accepted:
 * git writes object ids lowercase, and accepting both spellings would make
 * two different strings name one commit. */
static bool rcv_hex_n(const char *s, size_t want)
{
    size_t i;
    if (!s)
        return false;
    for (i = 0; i < want; i++) {
        char c = s[i];
        if ((c < '0' || c > '9') && (c < 'a' || c > 'f'))
            return false;
    }
    return true;
}

static bool rcv_hex40(const char *s)
{
    return rcv_hex_n(s, 40) && s[40] == '\0';
}

/* <ws>/.git is either the git directory itself or a "gitdir: <path>" file a
 * linked worktree leaves behind. This answers with the git directory of
 * THIS worktree, never a guess about a sibling. */
static bool rcv_git_dir(const char *ws, char *out, size_t cap)
{
    char dot[RCV_PATH_MAX + 8];
    char line[RCV_PATH_MAX + 16];
#if defined(_WIN32)
    char root[RCV_PATH_MAX];
    if (!platform_directory_canonical_real(ws, root, sizeof(root)))
        return false;
    ws = root;
#endif
    if (!zcl_path_join(dot, sizeof(dot), ws, ".git"))
        return false;
#if defined(_WIN32)
    if (platform_directory_canonical_real(dot, out, cap))
        return true;
#else
    if (zcl_path_is_dir(dot))
        return rcv_copy(out, cap, dot);
#endif
    if (!rcv_first_line(dot, line, sizeof(line)) ||
        strncmp(line, "gitdir: ", 8) != 0 || !line[8])
        return false;
#if defined(_WIN32)
    return rcv_git_admin(ws, line + 8, out, cap);
#else
    if (line[8] == '/')
        return rcv_copy(out, cap, line + 8);
    return zcl_path_join(out, cap, ws, line + 8);
#endif
}

/* A linked worktree keeps its own HEAD in its admin directory and shares the
 * repository's refs through the common directory that <admin>/commondir
 * names. A main worktree has no commondir file and is its own common dir. */
static bool rcv_common_dir(const char *gitdir, char *out, size_t cap)
{
    char path[RCV_PATH_MAX + 32];
    char line[RCV_PATH_MAX + 16];
#if defined(_WIN32)
    if (!zcl_path_join(path, sizeof(path), gitdir, "commondir"))
        return false;
    if (platform_file_shape_read(path) == PLATFORM_FILE_SHAPE_MISSING)
        return rcv_copy(out, cap, gitdir);
    return rcv_first_line(path, line, sizeof(line)) && rcv_git_admin(gitdir, line, out, cap);
#else
    if (!zcl_path_join(path, sizeof(path), gitdir, "commondir") ||
        !rcv_first_line(path, line, sizeof(line)))
        return rcv_copy(out, cap, gitdir);
    if (line[0] == '/')
        return rcv_copy(out, cap, line);
    return zcl_path_join(out, cap, gitdir, line);
#endif
}

/* "<40 hex> <refname>" rows. A peeled "^<hex>" row names a tag's target,
 * not the ref, so it never matches the refname test above it. */
static bool rcv_packed_head(const char *common, const char *ref, char *out,
                            size_t cap)
{
    char path[RCV_PATH_MAX + 32];
    char line[1024];
    FILE *f;
    bool found = false;
    if (!zcl_path_join(path, sizeof(path), common, "packed-refs"))
        return false;
#if defined(_WIN32)
    struct platform_directory_path_pin pin = {0};
    if (!platform_directory_path_pin_observe_file(path, &pin))
        return false;
    f = platform_file_stream_open_read(path);
    if (!f) {
        platform_directory_path_pin_close(&pin);
        return false;
    }
#else
    f = fopen(path, "rb");
    if (!f)
        return false;
#endif
    while (!found && fgets(line, sizeof(line), f)) {
        char *nl = strchr(line, '\n');
#if defined(_WIN32)
        if (!nl) break;
        if (nl > line && nl[-1] == '\r') --nl;
#endif
        if (nl)
            *nl = '\0';
        if (!rcv_hex_n(line, 40) || line[40] != ' ')
            continue;
        if (strcmp(line + 41, ref) != 0)
            continue;
        line[40] = '\0';
        found = rcv_copy(out, cap, line);
    }
#if defined(_WIN32)
    bool failed = ferror(f) != 0;
    failed |= fclose(f) != 0;
    platform_directory_path_pin_close(&pin);
    return found && !failed;
#else
    (void)fclose(f);
    return found;
#endif
}

/* One ref, from the worktree's own git dir first (a per-worktree ref lives
 * there), then the shared loose ref, then packed-refs. */
static bool rcv_ref_head(const char *gitdir, const char *common,
                         const char *ref, char *out, size_t cap)
{
    char path[RCV_PATH_MAX + 256];
    char line[256];
#if defined(_WIN32)
    /* Never turn an unreadable loose ref into a stale packed HEAD. */
    const char *dirs[] = {gitdir, common};
    if (strncmp(ref, "refs/", 5) || strchr(ref, '\\'))
        return false;
    for (size_t i = 0; i < 2; i++) {
        if (!zcl_path_join(path, sizeof(path), dirs[i], ref) || !rcv_ws_flag_ok(path))
            return false;
        if (platform_file_shape_read(path) != PLATFORM_FILE_SHAPE_MISSING)
            return rcv_first_line(path, line, sizeof(line)) &&
                   rcv_hex40(line) && rcv_copy(out, cap, line);
    }
#else
    if (zcl_path_join(path, sizeof(path), gitdir, ref) &&
        rcv_first_line(path, line, sizeof(line)) && rcv_hex40(line))
        return rcv_copy(out, cap, line);
    if (zcl_path_join(path, sizeof(path), common, ref) &&
        rcv_first_line(path, line, sizeof(line)) && rcv_hex40(line))
        return rcv_copy(out, cap, line);
#endif
    return rcv_packed_head(common, ref, out, cap);
}

/* The workspace's HEAD commit: a detached HEAD is the 40 hex itself, and a
 * symbolic one is followed into its ref. No spawn, no git, no guess. */
static bool rcv_head_of(const char *gitdir, char *out, size_t cap)
{
    char path[RCV_PATH_MAX + 32];
    char common[RCV_PATH_MAX + 32];
    char line[1024];
    if (!zcl_path_join(path, sizeof(path), gitdir, "HEAD") ||
        !rcv_first_line(path, line, sizeof(line)))
        return false;
    if (rcv_hex40(line))
        return rcv_copy(out, cap, line);
    if (strncmp(line, "ref: ", 5) != 0 || !line[5])
        return false;
    if (!rcv_common_dir(gitdir, common, sizeof(common)))
        return false;
    return rcv_ref_head(gitdir, common, line + 5, out, cap);
}

/* HEAD of the checkout at `ws`, read from files alone (see above). The one
 * reader code.packet shares so a packet's BASE and a workspace record's head
 * can never be derived two ways. */
bool zcl_native_workspace_head(const char *ws, char *out, size_t cap)
{
    char gitdir[RCV_PATH_MAX + 8];
    return rcv_git_dir(ws, gitdir, sizeof(gitdir)) &&
           rcv_head_of(gitdir, out, cap);
}

/* ── the DIRC index: the tree id and the tracked-path pre-state ────────── */

/* One index entry's fields, already bounds-checked. The index is
 * big-endian throughout and goes through base's one codec. */
struct rcv_idx_row {
    uint32_t mode;
    uint32_t size;
    uint32_t mtime;
    int stage;
    const unsigned char *oid; /* 20 bytes, borrowed from the mapping */
    char name[4096];
    size_t bytes; /* this entry's on-disk size, padded */
};

static int rcv_be16(const unsigned char *p)
{
    return (int)p[0] * 256 + (int)p[1];
}

/* Decode one v2/v3 entry at p with `avail` bytes left. v4's
 * prefix-compressed names are NOT decoded here; the caller refuses that
 * version outright rather than guessing at a partial file list. */
static bool rcv_idx_row(const unsigned char *p, size_t avail, uint32_t ver,
                        struct rcv_idx_row *row)
{
    size_t nlen, fixed;
    int flags, ext;
    if (avail < 64u)
        return false;
    flags = rcv_be16(p + 60);
    ext = (ver >= 3u && (flags & 0x4000) != 0) ? 2 : 0;
    fixed = 62u + (size_t)ext;
    nlen = (size_t)(flags & 0xFFF);
    if (nlen == 0xFFFu) {
        const unsigned char *nul;
        if (avail <= fixed)
            return false;
        nul = memchr(p + fixed, 0, avail - fixed);
        if (!nul)
            return false;
        nlen = (size_t)(nul - (p + fixed));
    }
    if (nlen == 0 || nlen >= sizeof(row->name) || fixed + nlen + 1u > avail)
        return false;
    memcpy(row->name, p + fixed, nlen);
    row->name[nlen] = '\0';
    row->mode = zcl_read_u32_be(p + 24);
    row->size = zcl_read_u32_be(p + 36);
    row->mtime = zcl_read_u32_be(p + 8);
    row->stage = (flags >> 12) & 3;
    row->oid = p + 40;
    row->bytes = (fixed + nlen + 8u) & ~(size_t)7u;
    return row->bytes <= avail;
}

/* True when the worktree file still matches what the index recorded. This is
 * git's own stat shortcut — type, size, exec bit, mtime seconds — and its
 * limits are stated in the struct rcv_workspace contract. */
static bool rcv_entry_clean(const char *ws, const struct rcv_idx_row *row)
{
    char path[RCV_PATH_MAX + sizeof(row->name) + 2u];
    uint32_t kind = row->mode & 0170000u;
    if (row->stage != 0)
        return false; /* an unmerged path is never a clean pre-state */
    if (kind == 0160000u)
        return true; /* a gitlink has no worktree file of its own here */
    if (!zcl_path_join(path, sizeof(path), ws, row->name))
        return false;
#if defined(_WIN32)
    struct platform_file_metadata metadata;
    /* NTFS has no POSIX executable mode. Reparse points remain unverified;
     * a regular file is compared using handle-observed size and time. */
    return kind == 0100000u &&
           platform_file_metadata_read(path, &metadata) ==
               PLATFORM_FILE_METADATA_OK &&
           metadata.size == row->size &&
           metadata.modified_seconds == row->mtime;
#else
    struct stat st;
    if (lstat(path, &st) != 0)
        return false;
    if (kind == 0120000u)
        return S_ISLNK(st.st_mode) && (uint32_t)st.st_size == row->size;
    if (!S_ISREG(st.st_mode) || (uint32_t)st.st_size != row->size)
        return false;
    if (((st.st_mode & 0111u) != 0u) != ((row->mode & 0111u) != 0u))
        return false;
    return (uint32_t)st.st_mtime == (uint32_t)row->mtime;
#endif
}

/* Fold one entry into the staged tree id: mode, path and object id only, so
 * two boxes holding the same staged content answer the same digest. The
 * index's stat data is deliberately NOT folded in — it differs per box. */
static void rcv_idx_fold(struct sha3_256_ctx *tree,
                         const struct rcv_idx_row *row)
{
    char head[24];
    int n = snprintf(head, sizeof(head), "%06o ", (unsigned)(row->mode &
                                                             0177777u));
    if (n <= 0)
        return;
    sha3_256_write(tree, (const unsigned char *)head, (size_t)n);
    sha3_256_write(tree, (const unsigned char *)row->name,
                   strlen(row->name) + 1u);
    sha3_256_write(tree, row->oid, 20u);
}

/* Record an offending path. Every divergence is counted; the first few are
 * named, because a refusal that says only "dirty" cannot be acted on. */
static void rcv_dirty_name(struct rcv_workspace *w, const char *name)
{
    size_t used = strlen(w->dirty_names);
    size_t room = sizeof(w->dirty_names) - used;
    w->dirty++;
    if (w->dirty > RCV_DIRTY_NAMED || strlen(name) + 2u >= room)
        return;
    (void)snprintf(w->dirty_names + used, room, "%s%s", used ? "," : "",
                   name);
}

/* Walk every entry: fold the tree id and compare the pre-state. False when
 * the file desyncs at any point, which fails closed rather than reporting a
 * clean tree off a partial read. */
static bool rcv_idx_walk(const unsigned char *buf, size_t n, uint32_t ver,
                         const char *ws, struct rcv_workspace *w)
{
    struct sha3_256_ctx tree;
    unsigned char sum[SHA3_256_OUTPUT_SIZE];
    uint32_t count = zcl_read_u32_be(buf + 8), i;
    size_t off = 12u;
    if (count > RCV_INDEX_ENTRIES_MAX)
        return false;
    sha3_256_init(&tree);
    w->dirty = 0;
    for (i = 0; i < count; i++) {
        struct rcv_idx_row row;
        if (off >= n || !rcv_idx_row(buf + off, n - off, ver, &row))
            return false;
        rcv_idx_fold(&tree, &row);
        if (!rcv_entry_clean(ws, &row))
            rcv_dirty_name(w, row.name);
        off += row.bytes;
    }
    sha3_256_finalize(&tree, sum);
    zcl_hex_encode(sum, sizeof(sum), w->tree);
    w->tracked = (long long)count;
    return true;
}

/* Read the whole index once. A v4 index is refused rather than misread: its
 * names are prefix-compressed, and a reader that guessed would report a
 * short file list, which here would mean calling a dirty tree clean. */
static unsigned char *rcv_idx_load(const char *path, size_t *out_n,
                                   struct zcl_frame *scratch)
{
#if defined(_WIN32)
    return rcv_git_read(path, RCV_INDEX_BYTES_MAX, out_n, scratch);
#else
    unsigned char *buf;
    struct stat st;
    FILE *f;
    *out_n = 0;
    if (stat(path, &st) != 0 || st.st_size <= 0 ||
        (unsigned long long)st.st_size > RCV_INDEX_BYTES_MAX)
        return NULL;
    buf = zcl_frame_alloc(scratch, (size_t)st.st_size, "devagent_receive.git_index");
    if (!buf)
        return NULL;
    f = fopen(path, "rb");
    if (!f)
        return NULL;
    *out_n = fread(buf, 1, (size_t)st.st_size, f);
    (void)fclose(f);
    return buf;
#endif
}

static void rcv_idx_scan(const char *gitdir, const char *ws,
                         struct rcv_workspace *w)
{
    char path[RCV_PATH_MAX + 32];
    unsigned char *buf;
    size_t n = 0;
    uint32_t ver;
    if (!zcl_path_join(path, sizeof(path), gitdir, "index"))
        return;
    struct zcl_frame scratch = {0};
    buf = rcv_idx_load(path, &n, &scratch);
    ver = (buf && n >= 32u && memcmp(buf, "DIRC", 4) == 0)
              ? zcl_read_u32_be(buf + 4) : 0u;
    if ((ver == 2u || ver == 3u) && !rcv_idx_walk(buf, n - 20u, ver, ws, w)) {
        w->dirty = -1;
        w->tree[0] = '\0';
    }
    zcl_frame_free(&scratch);
}

bool zcl_devagent_workspace_observe(const char *dir, bool scan_tracked,
                                    struct rcv_workspace *out)
{
    char gitdir[RCV_PATH_MAX + 64];
#if defined(_WIN32)
    char real[RCV_PATH_MAX];
#else
    char real[PATH_MAX];
#endif
    if (!out)
        return false;
    memset(out, 0, sizeof(*out));
    out->dirty = -1;
    if (!platform_path_is_absolute(dir) || strlen(dir) >= sizeof(out->root))
        return false;
#if defined(_WIN32)
    out->resolved = platform_directory_canonical_real(dir, real, sizeof(real));
    out->directory = out->resolved;
#else
    out->directory = zcl_path_is_dir(dir);
    /* Canonicalize the ROOT ITSELF and then use the canonical path for
     * everything after this line. Demanding realpath(dir) == dir instead
     * refuses every legitimate workspace that merely sits below a symlinked
     * component — /tmp is /private/tmp on a Mac, and a lane directory can
     * hang off a symlinked home — which is an availability bug, not a
     * safety property. Resolving it keeps the safety: realpath collapses
     * ".." and follows every link, so what is recorded, compared and
     * written into the brief is the one real directory, and a path that
     * would climb out has already become wherever it actually points. */
    out->resolved = out->directory && realpath(dir, real) != NULL;
#endif
    if (!rcv_copy(out->root, sizeof(out->root),
                  out->resolved ? real : dir))
        return false;
    if (!out->resolved)
        return true;
    out->checkout = rcv_git_dir(out->root, gitdir, sizeof(gitdir)) &&
                    rcv_head_of(gitdir, out->head, sizeof(out->head));
    if (out->checkout && scan_tracked)
        rcv_idx_scan(gitdir, out->root, out);
    return true;
}

/* ── the Muse task direction ───────────────────────────────────────────── */

/* The one logical selector a remote sender may put on the wire. "receiver"
 * is the spelling to write; "." is accepted as the same thing, because a
 * sender that means "wherever you are" already spells that "." everywhere
 * else in this tree. Neither names a path, so neither can name a path on
 * this box. */
static bool rcv_ws_selector(const char *v)
{
    return v && (strcmp(v, "receiver") == 0 || strcmp(v, ".") == 0);
}

struct rcv_direction {
    char workspace[1024]; /* exactly what the wire carried */
    char scope[512];
    char gate[64];
    char model[160];
    char engine[64];      /* optional muse-engine id, "" = legacy glm */
    char kind[8];
    char sha[65];         /* optional muse-sha pin, 7..40 lowercase hex */
    char priority[4];     /* optional queue priority digit, "" = 3 */
    char depends_on[80];  /* optional ref this work waits for */
    bool selector;        /* the workspace value is a logical selector */
    const char *prompt;   /* borrows the pulled row's body */
    char why[64];         /* refusal detail: a bare token, never a path */
    char code[48];        /* the typed refusal code for that detail */
};

/* Copy one header value, trimming trailing blanks and a CR. */
static bool rcv_dir_value(const char *v, size_t len, char *out, size_t cap)
{
    while (len > 0 && (v[0] == ' ' || v[0] == '\t')) {
        v++;
        len--;
    }
    while (len > 0 && (v[len - 1] == ' ' || v[len - 1] == '\t' ||
                       v[len - 1] == '\r'))
        len--;
    if (len == 0 || len >= cap)
        return false;
    memcpy(out, v, len);
    out[len] = '\0';
    return true;
}

/* One "muse-<key>: <value>" header line. False (with d->why set) when the
 * line is not a known header in that exact shape. */
static bool rcv_dir_header(const char *line, size_t len,
                           struct rcv_direction *d)
{
    static const char pre[] = "muse-";
    const char *colon;
    size_t klen;
    if (len <= sizeof(pre) - 1 || memcmp(line, pre, sizeof(pre) - 1) != 0) {
        (void)snprintf(d->why, sizeof(d->why), "not-a-muse-header");
        return false;
    }
    colon = memchr(line, ':', len);
    if (!colon) {
        (void)snprintf(d->why, sizeof(d->why), "header-has-no-colon");
        return false;
    }
    klen = (size_t)(colon - line) - (sizeof(pre) - 1);
    {
        const char *k = line + sizeof(pre) - 1;
        const char *v = colon + 1;
        size_t vlen = len - (size_t)(v - line);
        struct {
            const char *name;
            char *out;
            size_t cap;
        } rows[] = {
            {"workspace", d->workspace, sizeof(d->workspace)},
            {"scope", d->scope, sizeof(d->scope)},
            {"gate", d->gate, sizeof(d->gate)},
            {"model", d->model, sizeof(d->model)},
            {"engine", d->engine, sizeof(d->engine)},
            {"kind", d->kind, sizeof(d->kind)},
            {"sha", d->sha, sizeof(d->sha)},
            {"priority", d->priority, sizeof(d->priority)},
            {"depends-on", d->depends_on, sizeof(d->depends_on)},
        };
        size_t i;
        for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
            if (strlen(rows[i].name) != klen ||
                memcmp(k, rows[i].name, klen) != 0)
                continue;
            if (rcv_dir_value(v, vlen, rows[i].out, rows[i].cap))
                return true;
            (void)snprintf(d->why, sizeof(d->why), "empty-or-long-%s",
                           rows[i].name);
            return false;
        }
    }
    (void)snprintf(d->why, sizeof(d->why), "unknown-muse-header");
    return false;
}

/* The workspace field's SHAPE only. Two spellings reach here and nothing
 * else does: a logical selector, which this receiver resolves for itself
 * once the ref is known to be new work, and an absolute path, which is the
 * same-box case and keeps exactly the rule it always had. Resolution is
 * deliberately NOT done here, so that a ref this receiver has already
 * decided is never re-resolved against a changed configuration. */
static bool rcv_dir_workspace_ok(struct rcv_direction *d, bool at_receiver)
{
    if (rcv_ws_selector(d->workspace)) {
        d->selector = true;
        return true;
    }
    /* The sender has no authority over the destination filesystem. */
    if (d->workspace[0] == '/' && (!at_receiver || zcl_path_is_dir(d->workspace)))
        return true;
    (void)snprintf(d->code, sizeof(d->code),
                   "RECEIVE_WORKSPACE_SELECTOR_UNKNOWN");
    (void)snprintf(d->why, sizeof(d->why),
                   "muse-workspace-is-not-a-known-selector");
    return false;
}

/* The optional queue order: one priority digit 0..3 and a dependency ref
 * in the queue's own name grammar. The queue re-checks both. */
static bool rcv_dir_order_ok(struct rcv_direction *d)
{
    if (d->priority[0] && !(d->priority[1] == '\0' &&
                            d->priority[0] >= '0' && d->priority[0] <= '3')) {
        (void)snprintf(d->why, sizeof(d->why), "muse-priority");
        return false;
    }
    if (d->depends_on[0] && !zcl_devagent_name_ok(d->depends_on)) {
        (void)snprintf(d->why, sizeof(d->why), "muse-depends-on");
        return false;
    }
    return true;
}

/* The optional engine: a registered engine id, and a model of that engine's
 * family when a model is also named. The queue's own rule decides both, so a
 * pair the queue would refuse is refused here with the queue's code. */
static bool rcv_dir_engine_ok(struct rcv_direction *d)
{
    const char *code = NULL;
    if (!d->engine[0])
        return true;
    if (zcl_devagent_engine_model_ok(d->engine,
                                     d->model[0] ? d->model : NULL, &code))
        return true;
    (void)snprintf(d->code, sizeof(d->code), "%s", code);
    (void)snprintf(d->why, sizeof(d->why), "muse-engine");
    return false;
}

static bool rcv_dir_gate_ok(struct rcv_direction *d)
{
    if (!rcv_group_ok(d->gate)) {
        (void)snprintf(d->why, sizeof(d->why), "muse-gate");
        return false;
    }
    char canonical[ZCL_TEST_GROUP_FULL_MAX];
    if (!zcl_test_group_resolve_exact(d->gate, canonical)) {
        (void)snprintf(d->code, sizeof(d->code), "RECEIVE_GATE_UNKNOWN");
        (void)snprintf(d->why, sizeof(d->why), "muse-gate");
        return false;
    }
    return true;
}

/* The three required fields plus the optional ones. */
static bool rcv_dir_fields_ok(struct rcv_direction *d, bool at_receiver)
{
    if (!d->workspace[0]) {
        (void)snprintf(d->why, sizeof(d->why), "muse-workspace");
        return false;
    }
    if (!rcv_dir_workspace_ok(d, at_receiver))
        return false;
    if (d->sha[0] && !(strlen(d->sha) >= 7 && strlen(d->sha) <= 40 &&
                       rcv_hex_n(d->sha, strlen(d->sha)))) {
        (void)snprintf(d->why, sizeof(d->why), "muse-sha");
        return false;
    }
    if (!rcv_scope_ok(d->scope)) {
        (void)snprintf(d->why, sizeof(d->why), "muse-scope");
        return false;
    }
    if (!rcv_dir_gate_ok(d))
        return false;
    if (d->model[0] && strlen(d->model) > 128) {
        (void)snprintf(d->why, sizeof(d->why), "muse-model");
        return false;
    }
    if (!rcv_dir_order_ok(d))
        return false;
    if (!d->kind[0])
        (void)snprintf(d->kind, sizeof(d->kind), "file");
    if (strcmp(d->kind, "file") != 0 && strcmp(d->kind, "doc") != 0) {
        (void)snprintf(d->why, sizeof(d->why), "muse-kind");
        return false;
    }
    return true;
}

static const char *rcv_skip_blank(const char *p)
{
    while (*p == '\n' || *p == '\r' || *p == ' ' || *p == '\t')
        p++;
    return p;
}

/* Parse the machine header, the blank line, and the prompt. False (with
 * d->why naming the field) refuses the directive before anything is
 * written, queued, or spawned. */
static bool rcv_direction_parse(const char *body, struct rcv_direction *d, bool at_receiver)
{
    const char *p = body;
    if (!d)
        return false;
    memset(d, 0, sizeof(*d));
    (void)snprintf(d->code, sizeof(d->code), "RECEIVE_DIRECTION_MALFORMED");
    (void)snprintf(d->why, sizeof(d->why), "empty-body");
    if (!body || !body[0])
        return false;
    for (;;) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if (len > 0 && p[len - 1] == '\r')
            len--;
        if (len == 0) {
            p = nl ? nl + 1 : p + strlen(p);
            break;
        }
        if (!rcv_dir_header(p, len, d))
            return false;
        if (!nl) {
            (void)snprintf(d->why, sizeof(d->why), "no-prompt-after-header");
            return false;
        }
        p = nl + 1;
    }
    d->prompt = rcv_skip_blank(p);
    if (!d->prompt[0]) {
        (void)snprintf(d->why, sizeof(d->why), "no-prompt-after-header");
        return false;
    }
    if (!rcv_dir_fields_ok(d, at_receiver))
        return false;
    return rcv_dir_engine_ok(d);
}

bool zcl_devagent_receive_direction_check(const char *body,
                                          struct zcl_direction_error *error)
{
    struct rcv_direction d;
    if (rcv_direction_parse(body, &d, false)) return true;
    if (error) {
        (void)snprintf(error->code, sizeof(error->code), "%s", d.code);
        (void)snprintf(error->why, sizeof(error->why), "%s", d.why);
    }
    return false;
}

/* ── reading one pulled directive row ──────────────────────────────────── */

static const char *rcv_field(const struct json_value *r, const char *key)
{
    const struct json_value *v = json_get(r, key);
    if (!v || v->type != JSON_STR || !json_get_str(v))
        return "";
    return json_get_str(v);
}

static bool rcv_row_parse(const struct json_value *r, struct rcv_row *v)
{
    const struct json_value *s;
    if (!r || r->type != JSON_OBJ || !v)
        return false;
    s = json_get(r, "seq");
    if (!s || s->type != JSON_INT)
        return false;
    v->seq = (long long)json_get_int(s);
    s = json_get(r, "row_offset");
    v->row_offset = s && s->type == JSON_INT ? json_get_int(s) : -1;
    v->stream = rcv_field(r, "stream");
    v->row_sha3 = rcv_field(r, "row_sha3");
    v->ts = rcv_field(r, "ts");
    v->from = rcv_field(r, "from");
    v->to = rcv_field(r, "to");
    v->kind = rcv_field(r, "kind");
    v->body = rcv_field(r, "body");
    v->ref = rcv_field(r, "ref");
    v->sender_binding = rcv_field(r, "sender_binding");
    v->board_post = rcv_field(r, "board_post");
    v->board_signer = rcv_field(r, "board_signer");
    return true;
}

/* ── known-ref derivation (the queue is the only work ledger) ──────────── */

struct rcv_known {
    bool known;
    long long seq;
    char stage[16]; /* queued | running | engine | outcome */
};

static void rcv_known_from_array(const struct json_value *arr, const char *ref,
                                 const char *stage, struct rcv_known *k)
{
    size_t n, i;
    if (k->known || !arr || arr->type != JSON_ARR)
        return;
    n = json_size(arr);
    for (i = 0; i < n; i++) {
        const struct json_value *r = json_at(arr, i);
        const struct json_value *v;
        if (!r || r->type != JSON_OBJ)
            continue;
        if (strcmp(rcv_field(r, "name"), ref) != 0)
            continue;
        k->known = true;
        (void)snprintf(k->stage, sizeof(k->stage), "%s", stage);
        v = json_get(r, "seq");
        k->seq = (v && v->type == JSON_INT) ? (long long)json_get_int(v) : -1;
        return;
    }
}

/* True when any outcome row names ref. Read straight from the queue's own
 * outcomes file because the status projection keeps only the newest rows. */
static bool rcv_outcome_names(const char *path, const char *ref)
{
    FILE *f;
    char line[8192];
    char pat[96];
    bool found = false;
    if (snprintf(pat, sizeof(pat), "\"name\":\"%s\"", ref) >= (int)sizeof(pat))
        return false;
    f = fopen(path, "rb");
    if (!f)
        return false;
    while (!found && fgets(line, sizeof(line), f))
        found = strstr(line, pat) != NULL;
    (void)fclose(f);
    return found;
}

/* ── the beat ──────────────────────────────────────────────────────────── */

/* The durable intake cursor and the intake failure record, one small file
 * under this receiver's own state dir. `pos` is the mail leaf's next_since
 * token for the directive stream, "" meaning "from the beginning". */
struct rcv_intake {
    char pos[RCV_POS_MAX];
    long long failures;
    char error[64];
};

struct rcv_ctx {
    struct rcv_paths p;
    char receiver[RCV_NAME_MAX + 1];
    /* The ONE workspace this receiver was started against, named by the
     * operator. Empty means unconfigured, and a selector directive is then
     * refused rather than resolved against a guess. */
    char workspace[ZCL_DEVAGENT_WS_PATH_MAX];
    bool dry; /* status: decide and count, write and post nothing */
    struct rcv_beat_stats *st;
    struct rcv_intake intake;
    struct zcl_boardmail_retry export_retry;
    struct zcl_boardmail_checkpoint published_cursor;
    /* Any undecided row or failed answer/marker keeps the page cursor. */
    bool deferred;
    bool answer_ok;       /* current row posted an answer */
    bool page_had_marker; /* replay observed an existing marker */
};

/* Ask the queue whether it already holds this ref, then the run dirs, then
 * the outcomes. Every source is existing state; nothing is cached. */
static void rcv_ref_known(struct rcv_ctx *c, const char *ref,
                          struct rcv_known *k)
{
    struct rcv_sub sub;
    char dir[4096];
    memset(k, 0, sizeof(*k));
    k->seq = -1;
    rcv_sub_begin(&sub, "zcl.agent_queue.v1", "dev.agent.queue");
    if (sub.valid && rcv_sub_input(&sub, "{\"action\":\"status\","
                                         "\"json\":true}")) {
        zcl_native_handle_dev_agent_queue(&sub.request, &sub.reply);
        sub.ran = true;
        if (rcv_sub_ok(&sub)) {
            rcv_known_from_array(json_get(&sub.reply.data, "queued"), ref,
                                 "queued", k);
            rcv_known_from_array(json_get(&sub.reply.data, "running"), ref,
                                 "running", k);
        }
    }
    rcv_sub_end(&sub);
    if (k->known)
        return;
    if (snprintf(dir, sizeof(dir), "%s/%s", c->p.enginedir, ref) <
            (int)sizeof(dir) &&
        zcl_path_is_dir(dir)) {
        k->known = true;
        (void)snprintf(k->stage, sizeof(k->stage), "engine");
        return;
    }
    if (rcv_outcome_names(c->p.outcomes, ref)) {
        k->known = true;
        (void)snprintf(k->stage, sizeof(k->stage), "outcome");
    }
}

/* Post one answer row to the sender under the SAME ref. Flat scanner-safe
 * key=value lines with no path and no slash of any kind: the mail leaf
 * refuses a body carrying a filesystem path, and the brief lives outside
 * the checkout by design. Failed answers keep the intake page for replay. */
/* Checked composer; false leaves no usable document. No dispatch here. */
bool zcl_devagent_receive_answer_input(const char *to, const char *ref,
    const char *kind, const char *body, const char *receiver, char *input, size_t cap);
bool zcl_devagent_receive_answer_input(const char *to, const char *ref,
    const char *kind, const char *body, const char *receiver, char *input, size_t cap)
{
    char ebody[8192], eref[256], eto[128], ekind[128], ereceiver[256];
    int n;
    if (!input || !cap) return false;
    input[0] = '\0';
    if (!rcv_escape(body, ebody, sizeof(ebody)) ||
        !rcv_escape(rcv_ref_ok(ref) ? ref : "", eref, sizeof(eref)) ||
        !rcv_escape(to && to[0] ? to : "*", eto, sizeof(eto)) ||
        !rcv_escape(kind, ekind, sizeof(ekind)) ||
        !rcv_escape(receiver, ereceiver, sizeof(ereceiver)))
        return false;
    n = snprintf(input, cap,
                 "{\"action\":\"post\",\"to\":\"%s\",\"kind\":\"%s\","
                 "\"body\":\"%s\",\"ref\":\"%s\",\"from\":\"%s\"}",
                 eto, ekind, ebody, eref, ereceiver);
    if (n < 0 || (size_t)n >= cap) {
        input[0] = '\0';
        return false;
    }
    return true;
}

static bool rcv_answer(struct rcv_ctx *c, const struct rcv_row *v,
                       const char *kind, const char *body)
{
    struct rcv_sub sub;
    char input[RCV_INPUT_CAP];
    bool ok = false;
    if (c->dry)
        return true;
    if (!zcl_devagent_receive_answer_input(v->from, v->ref, kind, body,
                                          c->receiver, input, sizeof(input))) {
        LOG_WARN(RCV_LOG, "answer refused: invalid encoding or capacity");
        return false;
    }
    rcv_sub_begin(&sub, "zcl.agent_mail.v1", "dev.agent.mail");
    if (sub.valid && rcv_sub_input(&sub, input)) {
        zcl_native_handle_dev_agent_mail(&sub.request, &sub.reply);
        sub.ran = true;
        ok = rcv_sub_ok(&sub);
        c->answer_ok = ok;
    }
    if (!c->answer_ok)
        LOG_WARN(RCV_LOG, "answer refused by dev.agent.mail for ref %s",
                 rcv_ref_ok(v->ref) ? v->ref : "(invalid)");
    rcv_sub_end(&sub);
    return ok;
}

static void rcv_answer_refuse(struct rcv_ctx *c, const struct rcv_row *v,
                              const char *src, const char *reason,
                              const char *detail)
{
    char body[1024];
    c->st->refused++;
    LOG_WARN(RCV_LOG, "%s directive src=%s: %s (%s)",
             c->dry ? "survey would refuse" : "refused", src, reason, detail);
    if (snprintf(body, sizeof(body),
                 "disposition=BLOCKED\n"
                 "receiver=%s\nstate=refused\nsrc=%s\nreason=%s\n"
                 "detail=%s\n",
                 c->receiver, src, reason, detail) >= (int)sizeof(body))
        return;
    rcv_answer(c, v, "problem", body);
}

/* `evidence` is the scanner-safe workspace record (selector, path digest,
 * HEAD, tree id) — empty for a ref decided before this receiver resolved
 * workspaces. The resolved absolute path itself is deliberately absent: the
 * mail leaf refuses a body naming a filesystem path, that rule is not
 * weakened here, and a peer that never learns this box's paths is the whole
 * point of receiver-side resolution. The digest is what lets a sender prove
 * which workspace answered it. */
static void rcv_answer_accept(struct rcv_ctx *c, const struct rcv_row *v,
                              const char *src, const struct rcv_direction *d,
                              long long seq, const char *stage,
                              const char *evidence)
{
    char body[2048];
    char sha[65];
    rcv_brief_digest(v->body, sha);
    if (snprintf(body, sizeof(body),
                 "disposition=ACCEPTED\n"
                 "receiver=%s\nstate=accepted\nsrc=%s\nqueue_seq=%lld\n"
                 "stage=%s\nkind=%s\ngate=%s\nbrief_sha3=%s\n%s",
                 c->receiver, src, seq, stage, d->kind, d->gate, sha,
                 evidence ? evidence : "") >= (int)sizeof(body))
        return;
    rcv_answer(c, v, "claim", body);
}

/* Post the brief through the EXISTING queue. Returns the accepted seq, or
 * -1 when the queue refused (its own name, path, group, brief containment
 * and model rules all still apply, unchanged). */
static long long rcv_queue_post(const char *ref, const struct rcv_direction *d,
                                const char *briefpath)
{
    struct rcv_sub sub;
    char ebrief[8192];
    char input[RCV_INPUT_CAP];
    char efrag[96];
    long long seq = -1;
    if (!rcv_escape(briefpath, ebrief, sizeof(ebrief)))
        return -1;
    efrag[0] = '\0';
    if (d->engine[0])
        (void)snprintf(efrag, sizeof(efrag), ",\"engine\":\"%s\"", d->engine);
    if (snprintf(input, sizeof(input),
                 "{\"action\":\"post\",\"kind\":\"%s\",\"name\":\"%s\","
                 "\"group\":\"%s\",\"path\":\"%s\",\"brief\":\"%s\","
                 "\"model\":\"%s\"%s,\"priority\":%c,\"depends_on\":\"%s\"}",
                 d->kind, ref, d->gate, d->scope, ebrief,
                 d->model[0] ? d->model : "", efrag,
                 d->priority[0] ? d->priority[0] : '3', d->depends_on) >=
        (int)sizeof(input))
        return -1;
    rcv_sub_begin(&sub, "zcl.agent_queue.v1", "dev.agent.queue");
    if (sub.valid && rcv_sub_input(&sub, input)) {
        zcl_native_handle_dev_agent_queue(&sub.request, &sub.reply);
        sub.ran = true;
        if (rcv_sub_ok(&sub))
            seq = rcv_sub_int(&sub, "seq", -1);
    }
    rcv_sub_end(&sub);
    return seq;
}

/* ── resolution: the wire carries a selector, this box owns the path ────── */

/* The optional muse-sha pin. A client that is certifying one exact image
 * says so, and a workspace that is not on that commit is refused rather
 * than quietly worked in. A prefix is admitted only when it actually names
 * the resolved HEAD, which for one workspace is exactly "is a prefix". */
static const char *rcv_ws_pin(const struct rcv_direction *d,
                              const struct rcv_workspace *w, char *detail,
                              size_t cap)
{
    if (!d->sha[0])
        return NULL;
    if (!w->head[0]) {
        (void)snprintf(detail, cap, "workspace-head-unresolvable");
        return "RECEIVE_WORKSPACE_SHA_MISMATCH";
    }
    if (strncmp(w->head, d->sha, strlen(d->sha)) != 0) {
        (void)snprintf(detail, cap, "muse-sha-is-not-the-resolved-head");
        return "RECEIVE_WORKSPACE_SHA_MISMATCH";
    }
    return NULL;
}

/* The pre-state requirement, on the RESOLVED workspace. muse_run runs the
 * authoritative `git status` before it starts a turn; this is the cheap,
 * spawn-free, EARLY refusal so a dirty box never gets as far as a queue row.
 * An unreadable pre-state fails closed. The offending paths are named in
 * the log and in the workspace record, never in the answer: a mail body
 * carrying a path is refused by dev.agent.mail, so an answer naming them
 * would be dropped and the sender would hear nothing at all. */
static const char *rcv_ws_prestate(const struct rcv_workspace *w,
                                   char *detail, size_t cap)
{
    if (w->dirty < 0) {
        (void)snprintf(detail, cap, "workspace-pre-state-unreadable");
        return "RECEIVE_WORKSPACE_DIRTY";
    }
    if (w->dirty == 0)
        return NULL;
    LOG_WARN(RCV_LOG,
             "workspace pre-state is not clean: %lld tracked path(s) "
             "diverge from the index (%s) under %s",
             w->dirty, w->dirty_names, w->root);
    (void)snprintf(detail, cap, "dirty-tracked-paths-%lld", w->dirty);
    return "RECEIVE_WORKSPACE_DIRTY";
}

/* Turn the direction's workspace field into one real absolute path. NULL
 * means admitted and `w` carries the evidence; anything else is the typed
 * refusal code, with `detail` naming the reason in one bare token.
 *
 * This is the ONLY place a selector becomes a path, and it runs ONLY for a
 * ref this receiver has not already decided — which is what keeps a
 * configuration change from re-resolving, or re-running, settled work. */
static const char *rcv_ws_resolve(struct rcv_ctx *c,
                                  const struct rcv_direction *d,
                                  struct rcv_workspace *w, char *detail,
                                  size_t cap)
{
    if (!d->selector) {
        /* The same-box case, unchanged: the sender named the path, so this
         * receiver vouches for nothing it did not already vouch for. HEAD
         * is read anyway — three file reads, no index walk — so that an
         * explicit muse-sha pin still binds. */
        (void)zcl_devagent_workspace_observe(d->workspace, false, w);
        if (!rcv_copy(w->root, sizeof(w->root), d->workspace))
            return "RECEIVE_WORKSPACE_INVALID";
        return rcv_ws_pin(d, w, detail, cap);
    }
    if (!c->workspace[0]) {
        (void)snprintf(detail, cap, "no-workspace-configured");
        return "RECEIVE_WORKSPACE_UNCONFIGURED";
    }
    if (!zcl_devagent_workspace_observe(c->workspace, true, w)) {
        (void)snprintf(detail, cap, "configured-workspace-unusable");
        return "RECEIVE_WORKSPACE_INVALID";
    }
    if (!w->directory) {
        (void)snprintf(detail, cap, "configured-workspace-absent");
        return "RECEIVE_WORKSPACE_MISSING";
    }
    if (!w->resolved) {
        /* The directory stats but realpath() will not resolve it: a symlink
         * loop, or a component this receiver may not traverse. Fail closed
         * rather than working from an unresolved spelling. */
        (void)snprintf(detail, cap, "configured-workspace-unresolvable");
        return "RECEIVE_WORKSPACE_ESCAPE";
    }
    if (!w->checkout) {
        (void)snprintf(detail, cap, "configured-workspace-not-a-checkout");
        return "RECEIVE_WORKSPACE_NOT_A_CHECKOUT";
    }
    {
        const char *why = rcv_ws_pin(d, w, detail, cap);
        return why ? why : rcv_ws_prestate(w, detail, cap);
    }
}

/* The brief the queue hands the worker: the received text with the
 * workspace header replaced by the RESOLVED absolute path and every other
 * byte untouched. The worker, the executor and muse-scope therefore keep
 * seeing exactly what they always saw. */
static bool rcv_brief_render(const char *body, const char *resolved,
                             char *out, size_t cap)
{
    static const char key[] = "muse-workspace:";
    const char *line = body, *tail;
    int n;
    while (strncmp(line, key, sizeof(key) - 1) != 0) {
        const char *nl = strchr(line, '\n');
        if (!nl || nl == line)
            return false; /* no workspace header in the header block */
        line = nl + 1;
    }
    tail = strchr(line, '\n');
    tail = tail ? tail + 1 : line + strlen(line);
    n = snprintf(out, cap, "%.*smuse-workspace: %s\n%s",
                 (int)(line - body), body, resolved, tail);
    return n > 0 && (size_t)n < cap;
}

/* ── the receiver's per-ref record ─────────────────────────────────────── */

/* The three files one ref owns. Splitting RECEIVED from BRIEF is what keeps
 * at-most-once honest: the brief is rewritten with a real absolute path for
 * the executor, so a replay of the SAME row has to be compared against the
 * received bytes or every replay would read as a conflict. */
struct rcv_ref_files {
    char brief[4096];
    char received[4104];
    char evidence[4104];
};

static bool rcv_ref_files_of(const struct rcv_ctx *c, const char *ref,
                             struct rcv_ref_files *f)
{
    int a = snprintf(f->brief, sizeof(f->brief), "%s/%s.brief",
                     c->p.briefdir, ref);
    int b = snprintf(f->received, sizeof(f->received), "%s/%s.received",
                     c->p.briefdir, ref);
    int e = snprintf(f->evidence, sizeof(f->evidence), "%s/%s.evidence",
                     c->p.briefdir, ref);
    return a > 0 && (size_t)a < sizeof(f->brief) && b > 0 &&
           (size_t)b < sizeof(f->received) && e > 0 &&
           (size_t)e < sizeof(f->evidence);
}

/* What this receiver resolved, in its own words. Every line but the last is
 * scanner-safe and is replayed verbatim into the answer; the final
 * `workspace=` line holds the resolved absolute path and stays on this box.
 * The tree id is the index-projected staged tree, NOT
 * tools/dev/source-identity.sh's source_id_sha256 — that one hashes the
 * built source set and cannot be had without a heavy call, and a beat never
 * waits on one.
 *
 * The sender lines are the worker's pre-spend record: the label the row
 * was admitted under, the binding stamp that tied it to the granting
 * credential, and the grant expiry read at install time (or the literal
 * `peer` with the board signer for a board-carried row, whose authority is
 * the peer grant, never a local one). The worker re-verifies all of this
 * against the live store after claim and before forking, so a revoke or
 * expiry that lands between admission and execution spends nothing. Every
 * value is a bare token (label alphabet, lowercase hex, integer, or the
 * `peer` literal), validated below so no row bytes can forge a line. */
static bool rcv_label_token(const char *s, size_t max)
{
    size_t i, n;
    if (!s || s[0] == '\0' || (n = strlen(s)) > max)
        return false;
    for (i = 0; i < n; i++) {
        char c = s[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')
            continue;
        return false;
    }
    return true;
}

static bool rcv_hex_token(const char *s, size_t want)
{
    size_t i;
    if (!s || strlen(s) != want)
        return false;
    for (i = 0; i < want; i++) {
        char c = s[i];
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))
            continue;
        return false;
    }
    return true;
}

static bool rcv_source_render(const struct rcv_row *row, char *out, size_t cap)
{
    out[0] = 0;
    if (!row || row->row_offset < 0 || !rcv_label_token(row->to, 64) ||
        !rcv_label_token(row->stream, 128) || !rcv_hex_token(row->row_sha3, 64))
        return true;
    int n = snprintf(out, cap,
        "source_to=%s\nsource_stream=%s\nsource_offset=%lld\nsource_sha3=%s\n",
        row->to, row->stream, row->row_offset, row->row_sha3);
    return n > 0 && (size_t)n < cap;
}

static bool rcv_evidence_identity(const char *sender, const char *binding,
                                  const char *expiry, const char *signer,
                                  char sigline[128])
{
    if (!rcv_label_token(sender, 64))
        return false;
    if (strcmp(expiry, "peer") == 0) {
        if ((binding[0] && !rcv_hex_token(binding, ZCL_FLEET_STEER_BINDING_HEX)) ||
            !rcv_label_token(signer, 64))
            return false;
        return snprintf(sigline, 128, "board_signer=%s\n", signer) < 128;
    }
    char *end = NULL;
    (void)strtoll(expiry, &end, 10);
    if (!rcv_hex_token(binding, ZCL_FLEET_STEER_BINDING_HEX) ||
        !expiry[0] || !end || *end != '\0')
        return false;
    sigline[0] = '\0';
    return true;
}

static bool rcv_evidence_render(const struct rcv_direction *d,
                                const struct rcv_workspace *w,
                                const char *brief, const char *sender,
                                const char *binding, const char *expiry,
                                const char *signer, const struct rcv_row *row,
                                char *out, size_t cap)
{
    char wsd[65], bd[65];
    char sigline[128];
    char source[512] = "";
    int n;
    if (!rcv_evidence_identity(sender, binding, expiry, signer, sigline))
        return false;
    if (!rcv_source_render(row, source, sizeof(source))) return false;
    rcv_brief_digest(w->root, wsd);
    rcv_brief_digest(brief, bd);
    n = snprintf(out, cap,
                 "sender=%s\nsender_binding=%s\ngrant_expiry=%s\n%s"
                 "workspace_selector=%s\nworkspace_sha3=%s\n"
                 "workspace_head=%s\nworkspace_tree_sha3=%s\n"
                 "resolved_sha3=%s\n%sworkspace=%s\n",
                 sender, binding, expiry, sigline,
                 d->selector ? d->workspace : "absolute", wsd,
                 w->head[0] ? w->head : "none", w->tree[0] ? w->tree : "none",
                 bd, source, w->root);
    return n > 0 && (size_t)n < cap;
}

/* The scanner-safe prefix of that record: every line above `workspace=`.
 * The fresh answer and a replay's answer are both built from it, so a
 * reconciled ref answers the evidence it was actually decided with. */
static void rcv_evidence_fragment(const char *record, char *out, size_t cap)
{
    const char *cut = strstr(record, "\nworkspace=");
    size_t n = cut ? (size_t)(cut - record) + 1u : strlen(record);
    out[0] = '\0';
    if (n >= cap)
        return;
    memcpy(out, record, n);
    out[n] = '\0';
}

static void rcv_evidence_replay(const char *path, char *out, size_t cap)
{
    char record[1024];
    out[0] = '\0';
    if (rcv_read_file(path, record, sizeof(record)))
        rcv_evidence_fragment(record, out, cap);
}

/* A claim or a problem is a disposition. A note may carry the letters
 * disposition= and is not that post. Kind is written before the body, so
 * a body that quotes a kind field does not count. problems_only selects
 * the conflict answer: an earlier accept does not stand in for a BLOCKED. */
static bool rcv_disposition_line(const char *line, const char *from_pat,
                                 const char *ref_pat, bool problems_only)
{
    const char *kind;
    const char *body;
    bool claim;
    bool problem;
    if (!line || !strstr(line, from_pat) || !strstr(line, ref_pat))
        return false;
    kind = strstr(line, "\"kind\":\"");
    body = strstr(line, "\"body\":");
    if (!kind || !body || kind > body)
        return false;
    claim = strncmp(kind, "\"kind\":\"claim\"", 14) == 0;
    problem = strncmp(kind, "\"kind\":\"problem\"", 16) == 0;
    if (!(problems_only ? problem : (claim || problem)))
        return false;
    return strstr(body, "disposition=") != NULL;
}

/* True when this receiver already appended a disposition for `ref`.
 * The marker is per source row. The disposition is per ref: a source whose
 * accept never landed still posts it, and a second source of the same ref
 * does not add another. problems_only is the conflict replay: a BLOCKED
 * already in the outbox is not posted again, and an accept is not one. */
static bool rcv_outbox_has(const struct rcv_ctx *c, const char *ref,
                           bool problems_only)
{
    char path[3400];
    char from_pat[160], ref_pat[160];
    FILE *f;
    char line[8200];
    bool found = false;
    if (!c || !ref || !ref[0])
        return true;
    if (snprintf(path, sizeof(path), "%s/outbox.jsonl", c->p.maildir) >=
            (int)sizeof(path) ||
        snprintf(from_pat, sizeof(from_pat), "\"from\":\"%s\"",
                 c->receiver) >= (int)sizeof(from_pat) ||
        snprintf(ref_pat, sizeof(ref_pat), "\"ref\":\"%s\"", ref) >=
            (int)sizeof(ref_pat))
        return true;
    f = fopen(path, "rb");
    if (!f)
        return false;
    while (!found && fgets(line, sizeof(line), f))
        found = rcv_disposition_line(line, from_pat, ref_pat, problems_only);
    (void)fclose(f);
    return found;
}

/* The disposition is already in the outbox. The source marker may still
 * be missing, so the caller treats the answer as published and does not
 * post a second one. */
static bool rcv_mark_settled(struct rcv_ctx *c, const char *ref,
                             bool problems_only)
{
    if (!rcv_outbox_has(c, ref, problems_only))
        return false;
    c->answer_ok = true;
    return true;
}

/* ── idempotence and conflict ──────────────────────────────────────────── */

/* The ref is already known to the queue, a run dir, or an outcome. The
 * byte-identical RECEIVED body reconciles against the existing record and
 * queues nothing. It posts the one accept only when that post never
 * landed, and it does not post a second disposition. A different body is
 * a conflict and executes nothing. Nothing here re-resolves a selector
 * and nothing here rewrites a brief, so a receiver restarted against a
 * DIFFERENT workspace cannot move settled work into it.
 *
 * A ref briefed before this receiver kept the received bytes has no
 * .received file; it is compared against the brief, exactly as it always
 * was, so an upgrade mid-flight turns no replay into a false conflict.
 * When the accept is already in the outbox, answer_ok stays set so the
 * source marker can still be published. */
static void rcv_reconcile(struct rcv_ctx *c, const struct rcv_row *v,
                          const char *src, const struct rcv_direction *d,
                          const struct rcv_known *k,
                          const struct rcv_ref_files *f)
{
    char stored[RCV_BRIEF_MAX];
    char evidence[1024];
    const char *path = rcv_exists(f->received) ? f->received : f->brief;
    if (!rcv_read_file(path, stored, sizeof(stored))) {
        if (!rcv_mark_settled(c, v->ref, true))
            rcv_answer_refuse(c, v, src, "RECEIVE_REF_CONFLICT",
                              "ref-claimed-without-a-brief-from-this-receiver");
        return;
    }
    if (strcmp(stored, v->body) != 0) {
        if (!rcv_mark_settled(c, v->ref, true))
            rcv_answer_refuse(c, v, src, "RECEIVE_REF_CONFLICT",
                              "received-body-differs");
        return;
    }
    c->st->reconciled++;
    if (rcv_mark_settled(c, v->ref, false))
        return;
    rcv_evidence_replay(f->evidence, evidence, sizeof(evidence));
    rcv_answer_accept(c, v, src, d, k->seq, k->stage, evidence);
}

/* Write the received bytes, the resolved brief and the record, post the
 * queue row, then answer — in that order, so an accept can never be posted
 * before the queue actually holds the work, and no half state can be
 * mistaken for a decided ref: until the queue row exists the ref is still
 * unknown, and the next beat rewrites all three files identically. */
/* The authority the worker will spend on, read at install rather than
 * trusted from admission: a revoke landing between the two reads refuses
 * instead of queueing. True with the expiry token filled (the integer the
 * store reports, or the `peer` literal for a board-carried row, whose
 * authority is the peer grant the board admission already checked). False
 * answers the refusal, which names the SAME typed reason the worker would
 * refuse with at spend time. */
static bool rcv_install_authority(struct rcv_ctx *c, const struct rcv_row *v,
                                  const char *src, char *expiry, size_t cap,
                                  bool *board)
{
    long long exp = 0;
    *board = (v->board_post && v->board_post[0]) ||
             (v->board_signer && v->board_signer[0]);
    if (*board) {
        (void)snprintf(expiry, cap, "%s", "peer");
        return true;
    }
    if (!zcl_fleet_steer_grant_expiry(v->from, RCV_SCOPE, &exp)) {
        rcv_answer_refuse(c, v, src, "RECEIVE_SENDER_UNGRANTED",
                          "grant-expiry-unreadable");
        return false;
    }
    if (snprintf(expiry, cap, "%lld", exp) >= (int)cap) {
        rcv_answer_refuse(c, v, src, "RECEIVE_STATE_UNWRITABLE",
                          "brief-store");
        return false;
    }
    return true;
}

static void rcv_install(struct rcv_ctx *c, const struct rcv_row *v,
                        const char *src, const struct rcv_direction *d,
                        const struct rcv_workspace *w,
                        const struct rcv_ref_files *f)
{
    char brief[RCV_BRIEF_MAX];
    char record[2048], evidence[1024];
    char expiry[32];
    bool board = false;
    long long seq;
    if (!rcv_install_authority(c, v, src, expiry, sizeof(expiry), &board))
        return;
    if (!rcv_brief_render(v->body, w->root, brief, sizeof(brief)) ||
        !rcv_evidence_render(d, w, brief, v->from, v->sender_binding, expiry,
                             board ? v->board_signer : "", v, record,
                             sizeof(record))) {
        rcv_answer_refuse(c, v, src, "RECEIVE_WORKSPACE_INVALID",
                          "resolved-brief-too-long");
        return;
    }
    if (!rcv_write_atomic(f->received, v->body, strlen(v->body)) ||
        !rcv_write_atomic(f->brief, brief, strlen(brief)) ||
        !rcv_write_atomic(f->evidence, record, strlen(record))) {
        rcv_answer_refuse(c, v, src, "RECEIVE_STATE_UNWRITABLE",
                          "brief-store");
        return;
    }
    seq = rcv_queue_post(v->ref, d, f->brief);
    if (seq < 0) {
        rcv_answer_refuse(c, v, src, "RECEIVE_QUEUE_REFUSED",
                          "queue-post-refused");
        return;
    }
    c->st->admitted++;
    rcv_evidence_fragment(record, evidence, sizeof(evidence));
    LOG_INFO(RCV_LOG, "ref %s admitted: selector %s resolved to %s at %s",
             v->ref, d->selector ? d->workspace : "absolute", w->root,
             w->head[0] ? w->head : "an unresolved head");
    rcv_answer_accept(c, v, src, d, seq, "queued", evidence);
}

/* Known-ref first, resolution second. That order is the at-most-once
 * guarantee: a settled ref is answered from its stored record without the
 * workspace being looked at, let alone resolved again. */
static void rcv_to_work(struct rcv_ctx *c, const struct rcv_row *v,
                        const char *src, const struct rcv_direction *d)
{
    struct rcv_ref_files f;
    struct rcv_workspace w;
    struct rcv_known k;
    char detail[64];
    const char *why;
    memset(&w, 0, sizeof(w));
    if (!rcv_ref_files_of(c, v->ref, &f)) {
        rcv_answer_refuse(c, v, src, "RECEIVE_STATE_UNWRITABLE",
                          "brief-path-too-long");
        return;
    }
    rcv_ref_known(c, v->ref, &k);
    if (k.known) {
        rcv_reconcile(c, v, src, d, &k, &f);
        return;
    }
    detail[0] = '\0';
    why = rcv_ws_resolve(c, d, &w, detail, sizeof(detail));
    if (why) {
        rcv_answer_refuse(c, v, src, why, detail);
        return;
    }
    if (c->dry) {
        c->st->admitted++;
        return;
    }
    rcv_install(c, v, src, d, &w, &f);
}

/* The sender gate for a row that crossed hosts on the signed fleet board:
 * this box's node must vouch for the exact post and signer, and the owner
 * must have granted the sender's label to that enrolled box. Returns false
 * only when the node did not answer, so the row is left unmarked and is
 * decided on a later beat instead of being refused for an outage. */
static bool rcv_admit_board(struct rcv_ctx *c, const struct rcv_row *v,
                            const char *src, bool *admitted)
{
    struct zcl_boardmail_row row = {
        .seq = v->seq, .ts = v->ts, .from = v->from, .to = v->to,
        .kind = v->kind, .body = v->body, .ref = v->ref,
        .sender_binding = v->sender_binding, .board_post = v->board_post,
        .board_signer = v->board_signer,
    };
    struct zcl_boardmail_decision d;
    *admitted = false;
    zcl_devagent_boardmail_admit(&row, c->receiver, &d);
    if (d.verdict == ZCL_BOARDMAIL_DEFER) {
        c->st->board_deferred++;
        c->deferred = true;
        LOG_WARN(RCV_LOG, "board row src=%s waits: %s (%s)", src, d.code,
                 d.detail);
        /* No disposition yet. The answered marker stays unwritten so a
         * later beat posts the one ACCEPTED or BLOCKED. A DEFERRED body
         * here would be a second disposition under the same ref. */
        return false;
    }
    if (d.verdict == ZCL_BOARDMAIL_REFUSE) {
        rcv_answer_refuse(c, v, src, d.code, d.detail);
        return true;
    }
    *admitted = true;
    return true;
}

/* The sender gate for a row written on this box: the stamp of a live local
 * grant carrying the claimed name. */
static bool rcv_admit_local(struct rcv_ctx *c, const struct rcv_row *v,
                            const char *src)
{
    const char *why;
    /* A row that stamps no credential cannot be attributed to anyone, and
     * work is dispatched on the strength of who asked. Refused, not
     * admitted: this is the fail-closed direction. */
    if (!v->sender_binding || !v->sender_binding[0]) {
        rcv_answer_refuse(c, v, src, "RECEIVE_SENDER_UNBOUND",
                          "row-carries-no-sender-binding");
        return false;
    }
    /* Ask the store whether the grant that stamped this row is the one
     * carrying the name it claims. Asking only whether SOME live grant
     * carried the name admitted any send-capable holder as any sender. */
    why = zcl_fleet_steer_grant_binding_live(v->from, v->sender_binding,
                                             RCV_SCOPE);
    if (why) {
        rcv_answer_refuse(c, v, src, "RECEIVE_SENDER_UNGRANTED", why);
        return false;
    }
    return true;
}

/* The admission tests, in the order that refuses earliest — and all of
 * them before any queue row exists, so nothing this refuses was ever
 * dispatched. Returns false only when the row must stay undecided (its
 * board post could not be checked yet); every other outcome, admitted or
 * refused, is final for this exact row. */
static bool rcv_admit(struct rcv_ctx *c, const struct rcv_row *v,
                      const char *src)
{
    struct rcv_direction d;
    bool board = v->board_post[0] || v->board_signer[0];
    bool sender_ok = false;
    if (!rcv_ref_ok(v->ref)) {
        rcv_answer_refuse(c, v, src, "RECEIVE_REF_INVALID",
                          "ref-must-match-64-name-alphabet");
        return true;
    }
    if (board && !rcv_admit_board(c, v, src, &sender_ok))
        return false;
    if (!board)
        sender_ok = rcv_admit_local(c, v, src);
    if (!sender_ok)
        return true;
    if (!rcv_direction_parse(v->body, &d, true)) {
        rcv_answer_refuse(c, v, src, d.code, d.why);
        return true;
    }
    rcv_to_work(c, v, src, &d);
    return true;
}

/* Has this receiver already answered this exact row? */
static bool rcv_answered(const struct rcv_ctx *c, const char *src, char *path,
                         size_t cap)
{
    if (snprintf(path, cap, "%s/%s", c->p.ansdir, src) >= (int)cap)
        return true; /* cannot be recorded, so never answer it twice */
    return rcv_exists(path);
}

static void rcv_row_handle(struct rcv_ctx *c, const struct json_value *r)
{
    struct rcv_row v;
    char src[17];
    char marker[4096];
    if (!rcv_row_parse(r, &v))
        return;
    if (strcmp(v.to, c->receiver) != 0 && strcmp(v.to, "*") != 0)
        return;
    c->st->seen++;
    rcv_row_digest(&v, src);
    if (rcv_answered(c, src, marker, sizeof(marker))) {
        c->page_had_marker = true;
        c->st->already++;
        return;
    }
    /* The marker is written AFTER the answer: a crash in between costs one
     * duplicate answer on the next beat, never a duplicate queue row. An
     * undecided board row gets no marker, so a later beat decides it. */
    c->answer_ok = false;
    if (rcv_admit(c, &v, src) && !c->dry) {
        if (!c->answer_ok || !rcv_write_atomic(marker, "", 0))
            c->deferred = true;
    }
}

/* ── the intake cursor ─────────────────────────────────────────────────── */

/* A token is the mail leaf's own spelling: digits, a bar, and
 * "<stream>:<offset>" entries. Anything else in the file is not a token
 * this receiver wrote, and is treated as no cursor (replay from the
 * beginning, which the answer markers make idempotent). */
static bool rcv_pos_ok(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n >= RCV_POS_MAX || !strchr(s, '|'))
        return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (!isalnum(ch) && !strchr("._-:|,", ch))
            return false;
    }
    return true;
}

/* One "key=value" line of the intake file into *in. */
static void rcv_intake_line(const char *line, struct rcv_intake *in)
{
    if (strncmp(line, "position=", 9) == 0 && rcv_pos_ok(line + 9))
        (void)snprintf(in->pos, sizeof(in->pos), "%s", line + 9);
    else if (strncmp(line, "failures=", 9) == 0)
        in->failures = strtoll(line + 9, NULL, 10);
    else if (strncmp(line, "last_error=", 11) == 0)
        (void)snprintf(in->error, sizeof(in->error), "%.63s", line + 11);
}

/* Read the intake file. Absent or unreadable is the empty record. */
static void rcv_intake_load(const struct rcv_paths *p, struct rcv_intake *in)
{
    char text[RCV_POS_MAX + 256];
    char *line, *nl;
    memset(in, 0, sizeof(*in));
    if (!rcv_read_file(p->intake, text, sizeof(text)))
        return;
    for (line = text; line && *line; line = nl ? nl + 1 : NULL) {
        nl = strchr(line, '\n');
        if (nl)
            *nl = '\0';
        rcv_intake_line(line, in);
    }
    if (in->failures < 0)
        in->failures = 0;
}

static void rcv_intake_save(const struct rcv_ctx *c)
{
    char text[RCV_POS_MAX + 256];
    int n;
    if (c->dry)
        return;
    n = snprintf(text, sizeof(text),
                 "position=%s\nfailures=%lld\nlast_error=%s\n",
                 c->intake.pos, c->intake.failures, c->intake.error);
    if (n <= 0 || (size_t)n >= sizeof(text) ||
        !rcv_write_atomic(c->p.intake, text, (size_t)n))
        LOG_WARN(RCV_LOG, "cannot record the intake cursor in %s",
                 c->p.intake);
}

/* Never silent: every failed pull is logged with its code, counted in this
 * drive's stats, and recorded for the status action. A cursor the mail
 * leaf rejects (a stream replaced or truncated under it) is dropped, so the
 * next beat replays from the beginning instead of failing forever. */
static void rcv_intake_failed(struct rcv_ctx *c, const char *code,
                              const char *since)
{
    bool reset = since[0] && (strcmp(code, "MAIL_CURSOR_STALE") == 0 ||
                              strcmp(code, "BAD_INPUT") == 0);
    c->st->intake_failed++;
    LOG_WARN(RCV_LOG, "intake pull failed: %s (%s)%s", code,
             since[0] ? "resuming from the intake cursor"
                      : "from the beginning",
             reset ? "; dropping the cursor, next beat replays" : "");
    if (c->dry)
        return;
    c->intake.failures++;
    (void)snprintf(c->intake.error, sizeof(c->intake.error), "%s", code);
    if (reset)
        c->intake.pos[0] = '\0';
    rcv_intake_save(c);
}

/* The page's resume token and whether more rows wait behind it. False
 * when the reply does not carry a token this receiver can store. */
static bool rcv_page_tail(const struct rcv_sub *sub, char *next, size_t cap,
                          bool *more)
{
    const struct json_value *tok = json_get(&sub->reply.data, "next_since");
    const struct json_value *tr = json_get(&sub->reply.data, "truncated");
    const char *s = (tok && tok->type == JSON_STR) ? json_get_str(tok) : NULL;
    if (!s || !rcv_pos_ok(s) || strlen(s) >= cap)
        return false;
    (void)snprintf(next, cap, "%s", s);
    *more = tr && tr->type == JSON_BOOL && json_get_bool(tr);
    return true;
}

static void rcv_note_read(const struct rcv_ctx *c, const char *token)
{
    if (!c->dry && token && token[0])
        (void)zcl_devagent_mail_record_read(c->receiver, token);
}

/* Coverage base: the ack file, not the intake cursor. Absent, unreadable,
 * or not a token means start at 0, which covers no real row. The newline
 * an ack writes is not part of the token. */
static void rcv_cover_load(const struct rcv_ctx *c, char *out, size_t cap)
{
    char path[3400];
    size_t n;
    if (!out || cap == 0)
        return;
    out[0] = '\0';
    if (c->dry)
        return;
    if (snprintf(path, sizeof(path), "%s/cursor.%s", c->p.maildir,
                 c->receiver) <= 0 ||
        !rcv_read_file(path, out, cap)) {
        out[0] = '\0';
        return;
    }
    n = strlen(out);
    if (n > 0 && out[n - 1] == '\n')
        out[--n] = '\0';
    if (!rcv_pos_ok(out))
        out[0] = '\0';
}

/* Persist the intake token as this receiver's ack. The token already
 * passed rcv_pos_ok, and the receiver name is a cursor name, so neither
 * can smuggle a quote into the mail request. */
static void rcv_ack_token(const struct rcv_ctx *c, const char *token)
{
    struct rcv_sub sub;
    char input[RCV_POS_MAX + 96];
    int n;
    if (c->dry || !token || !rcv_pos_ok(token))
        return;
    n = snprintf(input, sizeof(input),
                 "{\"action\":\"ack\",\"agent\":\"%s\",\"cursor\":\"%s\"}",
                 c->receiver, token);
    if (n <= 0 || (size_t)n >= sizeof(input))
        return;
    rcv_sub_begin(&sub, "zcl.agent_mail.v1", "dev.agent.mail");
    if (sub.valid && rcv_sub_input(&sub, input)) {
        zcl_native_handle_dev_agent_mail(&sub.request, &sub.reply);
        sub.ran = true;
    }
    rcv_sub_end(&sub);
}

/* The cursor passed rcv_pos_ok (no quote, no backslash), so it is spliced
 * into the fixed pull object verbatim. The caller ends `sub`. */
static void rcv_intake_open(struct rcv_sub *sub, const char *since, bool dry)
{
    char input[RCV_POS_MAX + 96];
    int w = since[0] ? snprintf(input, sizeof(input),
                                "{\"action\":\"pull\",\"since\":\"%s\","
                                "\"kind\":\"directive\"}", since)
                     : snprintf(input, sizeof(input), "%s",
                                "{\"action\":\"pull\",\"since\":0,"
                                "\"kind\":\"directive\"}");
    rcv_sub_begin(sub, "zcl.agent_mail.v1", "dev.agent.mail");
    if (!sub->valid || w <= 0 || (size_t)w >= sizeof(input))
        return;
    if (!rcv_sub_input(sub, input))
        return;
    if (dry)
        zcl_native_handle_dev_agent_mail_brief_drain(&sub->request, &sub->reply);
    else
        zcl_native_handle_dev_agent_mail(&sub->request, &sub->reply);
    sub->ran = true;
}

static void rcv_intake_code(const struct rcv_sub *sub, char *code, size_t ccap)
{
    const char *s = "MAIL_REPLY_UNREADABLE";
    if (!sub->valid)
        s = "MAIL_LEAF_UNAVAILABLE";
    else if (sub->reply.error.code[0])
        s = sub->reply.error.code;
    (void)snprintf(code, ccap, "%s", s);
}

/* Advance `cover` to the prefix of rows this page returned. A gap leaves
 * it where it was, so a leading result stays uncovered. The projection's
 * stream set is scratch from fr, the page's own reply frame. */
static void rcv_cover_take(struct zcl_frame *fr, char *cover, size_t cover_cap,
                           const char *raw, const struct json_value *rows)
{
    char covered[RCV_POS_MAX];
    const char *base = (cover && cover[0]) ? cover : "0";
    size_t n = (rows && rows->type == JSON_ARR) ? json_size(rows) : 0u;
    if (n == 0 || !cover || cover_cap == 0)
        return;
    if (!zcl_devagent_mail_cursor_prefix(fr, base, raw, rows, covered,
                                         sizeof(covered)))
        return;
    if (!rcv_pos_ok(covered) || strlen(covered) >= cover_cap)
        return;
    (void)snprintf(cover, cover_cap, "%s", covered);
}

/* Pull and handle one page of directives after `since` ("" = from the
 * beginning). `next` receives the pull's raw next_since: that is the next
 * intake resume, including bytes the kind filter walked past. `cover` is
 * the ack base on the way in and, when this page has a prefix, the prefix
 * of rows actually returned on the way out. A gap does not move it, so a
 * leading result stays uncovered while intake still resumes after the
 * directives this page returned. False with *code set on intake failure. */
static bool rcv_intake_page(struct rcv_ctx *c, const char *since, char *next,
                            size_t cap, bool *more, char *code, size_t ccap,
                            char *cover, size_t cover_cap)
{
    struct rcv_sub sub;
    const struct json_value *rows;
    char raw[RCV_POS_MAX];
    size_t n, i;
    rcv_intake_open(&sub, since, c->dry);
    if (!rcv_sub_ok(&sub) || !rcv_page_tail(&sub, raw, sizeof(raw), more) ||
        strlen(raw) >= cap) {
        rcv_intake_code(&sub, code, ccap);
        rcv_sub_end(&sub);
        return false;
    }
    (void)snprintf(next, cap, "%s", raw);
    rows = json_get(&sub.reply.data, "rows");
    rcv_cover_take(&sub.reply.scratch, cover, cover_cap, raw, rows);
    n = (rows && rows->type == JSON_ARR) ? json_size(rows) : 0u;
    for (i = 0; i < n; i++)
        rcv_row_handle(c, json_at(rows, i));
    rcv_sub_end(&sub);
    return true;
}

/* The carriage view of this receiver's own paths. */
static struct zcl_boardmail_ctx rcv_board_ctx(const struct rcv_ctx *c)
{
    struct zcl_boardmail_ctx b = {
        .receiver = c->receiver, .recvdir = c->p.dir,
        .maildir = c->p.maildir, .dry = c->dry,
    };
    return b;
}

static void rcv_presence(const struct rcv_ctx *c, long long wait_ms)
{
    struct zcl_command_request req;
    struct zcl_command_reply reply;
    struct json_value input;
    memset(&req, 0, sizeof(req));
    json_init(&input);
    json_set_object(&input);
    req.input = &input;
    zcl_command_reply_init(&reply, "zcl.fleet_steer_presence.v1");
    zcl_presence_emit_receiver(&req, &reply, c->receiver, wait_ms);
    if (reply.status != ZCL_COMMAND_STATUS_PASSED)
        LOG_WARN(RCV_LOG, "presence post refused for receiver %s: %s",
                 c->receiver, reply.error.code);
    zcl_command_reply_free(&reply);
    json_free(&input);
}

/* Drain up to `cap` intake pages from `since`. Intake stores the pull's
 * raw next_since. Ack and read store only the prefix of returned rows, so
 * a leading result stays uncovered while a later page is still reached.
 * An undecided row or a failed answer-directory sync holds that resume.
 * Existing markers make the replay idempotent. */
static void rcv_intake_drain(struct rcv_ctx *c, char *since, unsigned cap)
{
    char next[RCV_POS_MAX], code[64], cover[RCV_POS_MAX], was[RCV_POS_MAX];
    unsigned pages = 0;
    bool more = true;
    rcv_cover_load(c, cover, sizeof(cover));
    while (more && pages++ < cap) {
        c->page_had_marker = false;
        (void)snprintf(was, sizeof(was), "%s", cover);
        if (!rcv_intake_page(c, since, next, RCV_POS_MAX, &more, code,
                             sizeof(code), cover, sizeof(cover))) {
            rcv_intake_failed(c, code, since);
            return;
        }
        (void)snprintf(since, RCV_POS_MAX, "%s", next);
        if (c->dry || c->deferred)
            continue;
        if (strcmp(since, c->intake.pos) != 0) {
            if (c->page_had_marker &&
                (rcv_io_fault(c->p.ansdir, 3) != 0 ||
                 !platform_private_parent_flush(c->p.ansdir))) {
                LOG_WARN(RCV_LOG, "cannot sync answered directory %s",
                         c->p.ansdir);
                c->deferred = true;
                continue;
            }
            (void)snprintf(c->intake.pos, sizeof(c->intake.pos), "%s",
                           since);
            rcv_intake_save(c);
        }
        if (strcmp(cover, was) != 0) {
            rcv_note_read(c, cover);
            rcv_ack_token(c, cover);
        }
    }
}

/* One beat: carry rows in from the fleet board, drain up to
 * RCV_PAGES_PER_BEAT pages from the intake cursor, persisting the cursor
 * after each handled page, deciding each row from files alone, then carry
 * this box's answers and remote-bound rows out. An active beat emits its
 * receiver presence immediately before export. A survey walks from the
 * beginning instead, emits and carries nothing and persists nothing. */
static void rcv_beat(struct rcv_ctx *c, long long wait_ms)
{
    char since[RCV_POS_MAX];
    struct zcl_boardmail_ctx board = rcv_board_ctx(c);
    board.retry = &c->export_retry;
    board.published = &c->published_cursor;
    c->st->beats++;
    c->deferred = false;
    if (c->dry && !zcl_path_is_dir(c->p.maildir))
        return;
    bool import_durable = zcl_devagent_boardmail_import(&board, c->st);
    (void)snprintf(since, sizeof(since), "%s", c->dry ? "" : c->intake.pos);
    if (import_durable)
        rcv_intake_drain(c, since, c->dry ? RCV_SURVEY_PAGES : RCV_PAGES_PER_BEAT);
    if (!c->dry)
        rcv_presence(c, wait_ms);
    zcl_devagent_boardmail_export(&board, c->st);
}

/* ── the resident drive ────────────────────────────────────────────────── */

/* SIGTERM (and Windows console termination events) asks for shutdown. The flag
 * is checked between beats and sampled by the watcher wait, so a stop is
 * honoured within one wait slice. */
static volatile sig_atomic_t g_rcv_term;

static void rcv_on_term(int sig)
{
    (void)sig;
    g_rcv_term = 1;
}

static bool rcv_stop(void *opaque)
{
    (void)opaque;
    return g_rcv_term != 0;
}

/* True when the loop should keep going. */
static bool rcv_loop_live(const struct rcv_drive_opts *opts,
                          const struct rcv_beat_stats *st, long long t0)
{
    if (g_rcv_term)
        return false;
    if (opts->max_beats > 0 && st->beats >= opts->max_beats)
        return false;
    return platform_time_wall_unix() - t0 < opts->deadline_s;
}

#ifdef ZCL_TESTING
static bool g_rcv_test_watch_loss;
static void (*g_rcv_test_before_wait)(void *);
static void *g_rcv_test_wait_arg;
void zcl_devagent_receive_test_before_wait(void (*hook)(void *), void *arg);
void zcl_devagent_receive_test_before_wait(void (*hook)(void *), void *arg)
{
    g_rcv_test_before_wait = hook;
    g_rcv_test_wait_arg = arg;
}
void zcl_devagent_receive_test_watch_loss(bool enabled);
void zcl_devagent_receive_test_watch_loss(bool enabled)
{
    g_rcv_test_watch_loss = enabled;
}
#endif

/* The mailbox pathname identity, sampled on both sides of opening a watch.
 * This detects ordinary replacement, not adversarial pathname ABA changes.
 * A renamed or deleted mailbox can keep a stale watch pointing at the old
 * directory object while the path names a new one. Comparing the retained
 * directory identity after every wait notices the replacement without polling.
 * The durable intake cursor, the queue and the answer markers are files and
 * survive a re-arm untouched. */
struct rcv_mail_id {
    struct platform_directory_identity id;
    bool valid;
};

static void rcv_mail_snapshot(const char *maildir, struct rcv_mail_id *id)
{
    struct platform_directory_transaction d;
    if (!id)
        return;
    id->valid = false;
    if (!maildir || !maildir[0])
        return;
    platform_directory_transaction_init(&d);
    if (!platform_directory_transaction_open(&d, maildir))
        return;
    id->valid = platform_directory_transaction_identity(&d, &id->id);
    platform_directory_transaction_close(&d);
}

static bool rcv_mail_same(const char *maildir, const struct rcv_mail_id *was)
{
    struct rcv_mail_id now;
    if (!was || !was->valid || !maildir)
        return false;
    rcv_mail_snapshot(maildir, &now);
    return now.valid &&
           now.id.volume == was->id.volume &&
           now.id.file_low == was->id.file_low &&
           now.id.file_high == was->id.file_high;
}

/* Close the stale watch, recreate the mailbox when it was deleted, and open
 * a fresh watch on the configured path. False when the path cannot be
 * watched, which ends the drive rather than polling. */
static bool rcv_watch_rearm(struct platform_directory_watcher *w,
                            const struct rcv_ctx *c, struct rcv_mail_id *id)
{
    platform_directory_watcher_close(w);
    platform_directory_watcher_init(w);
    if (!rcv_dirs_ensure(&c->p))
        return false;
    rcv_mail_snapshot(c->p.maildir, id);
    if (!id->valid || !platform_directory_watcher_open(w, c->p.maildir))
        return false;
    if (rcv_mail_same(c->p.maildir, id))
        return true;
    LOG_WARN(RCV_LOG, "mail directory changed while opening watch");
    platform_directory_watcher_close(w);
    return false;
}

#define RCV_WAIT_HOT_SLICE_MS 250
#define RCV_WAIT_HOT_MS 2000
#define RCV_WAIT_WARM_SLICE_MS 1000

/* Each wait follows a beat, so its opening is the latest activity. */
static uint32_t rcv_wait_slice(int64_t now, int64_t hot_until, int64_t deadline)
{
    int64_t left = deadline - now;
    int64_t slice = RCV_WAIT_WARM_SLICE_MS;
    if (now < hot_until) {
        slice = hot_until - now;
        if (slice > RCV_WAIT_HOT_SLICE_MS)
            slice = RCV_WAIT_HOT_SLICE_MS;
    }
    return (uint32_t)(left < slice ? left : slice);
}

/* Observe a watch result once, not once per quiet slice. */
static bool rcv_wait_watch_result(enum platform_directory_watch_result r,
                                  bool *watch_lost, struct rcv_beat_stats *st)
{
    if (r == PLATFORM_DIRECTORY_WATCH_STOPPED)
        return false;
    if (st && r == PLATFORM_DIRECTORY_WATCH_TIMEOUT)
        st->wakes_by_timeout++;
    else if (st && (r == PLATFORM_DIRECTORY_WATCH_CHANGED ||
                    r == PLATFORM_DIRECTORY_WATCH_OVERFLOW))
        st->wakes_by_event++;
    if (r == PLATFORM_DIRECTORY_WATCH_ERROR)
        *watch_lost = true;
    return !g_rcv_term;
}

/* Poll local mail before each bounded board wait. Only a complete quiet
 * window schedules the next idle beat; individual slices never do. */
static bool rcv_wait(struct platform_directory_watcher *w,
                     uint32_t wait_ms, bool *watch_lost,
                     struct rcv_ctx *c)
{
    struct rcv_beat_stats *st = c->st;
#ifdef ZCL_TESTING
    if (g_rcv_test_before_wait)
        g_rcv_test_before_wait(g_rcv_test_wait_arg);
    if (g_rcv_test_watch_loss)
        return rcv_wait_watch_result(PLATFORM_DIRECTORY_WATCH_ERROR, watch_lost, st);
#endif
    int64_t start = platform_time_monotonic_ms();
    int64_t deadline = start + wait_ms;
    int64_t hot_until = start + RCV_WAIT_HOT_MS;
    struct zcl_boardmail_ctx board = rcv_board_ctx(c);
    struct zcl_boardmail_wait_position cursor = {0};
    for (;;) {
        enum platform_directory_watch_result r =
            platform_directory_watcher_wait(w, 0, rcv_stop, NULL);
        if (r != PLATFORM_DIRECTORY_WATCH_TIMEOUT)
            return rcv_wait_watch_result(r, watch_lost, st);
        int64_t now = platform_time_monotonic_ms();
        int64_t left = deadline - now;
        if (left <= 0)
            return rcv_wait_watch_result(PLATFORM_DIRECTORY_WATCH_TIMEOUT, watch_lost, st);
        uint32_t slice = rcv_wait_slice(now, hot_until, deadline);
        enum zcl_boardmail_wait b = zcl_devagent_boardmail_wait(&board, &cursor, slice);
        /* The drive supplies a local stats object even when its caller has none. */
        if (b == ZCL_BOARDMAIL_BLOCKED)
            st->board_wait_blocked++;
        if (g_rcv_term)
            return false;
        if (b == ZCL_BOARDMAIL_NO_PEER || b == ZCL_BOARDMAIL_BLOCKED) {
            left = deadline - platform_time_monotonic_ms();
            r = platform_directory_watcher_wait(w, left > 0 ? (uint32_t)left : 0,
                                                rcv_stop, NULL);
            return rcv_wait_watch_result(r, watch_lost, st);
        }
        if (b == ZCL_BOARDMAIL_ARRIVAL) {
            if (st) st->wakes_by_arrival++;
            return true;
        }
        if (b != ZCL_BOARDMAIL_QUIET)
            return true;
    }
}

static bool rcv_resident_record(const struct rcv_paths *p,
                                const char *receiver, const char *workspace)
{
    char text[RCV_NAME_MAX + ZCL_DEVAGENT_WS_PATH_MAX + 32];
    int n = snprintf(text, sizeof(text), "receiver=%s\nworkspace=%s\n",
                     receiver, workspace);
    return n > 0 && (size_t)n < sizeof(text) &&
           rcv_write_atomic(p->resident, text, (size_t)n);
}

static long long rcv_drive_loop(const struct rcv_drive_opts *opts,
                                struct rcv_ctx *c,
                                struct platform_directory_watcher *watcher,
                                struct rcv_mail_id *mid, long long t0)
{
    bool watch_lost = false;
    bool watch_dead = false;
    rcv_beat(c, opts->wait_ms);
    while (rcv_loop_live(opts, c->st, t0)) {
        watch_lost = false;
        if (!rcv_wait(watcher, (uint32_t)opts->wait_ms, &watch_lost, c))
            break;
        /* A renamed, deleted or recreated mailbox may report CHANGED (leaving
         * the watch on the old directory object) OR ERROR (on Windows when the
         * watched directory handle is invalidated). Check directory identity
         * first: re-arm onto the configured path if replaced; only fail with
         * watch loss (-3) when the mailbox is unchanged or re-arm fails. */
        if (!rcv_mail_same(c->p.maildir, mid)) {
            LOG_WARN(RCV_LOG, "mail dir replaced; re-arming the mail watch");
            if (!rcv_watch_rearm(watcher, c, mid)) {
                LOG_WARN(RCV_LOG, "cannot re-arm the mail watch; refusing "
                                  "to run rather than poll for mail");
                if (!watch_lost)
                    watch_dead = true;
                break;
            }
            watch_lost = false;
        } else if (watch_lost) {
            /* Losing the watch removes the only bounded wait this loop has,
             * so the drive ends here with every ref's record intact; the
             * service unit's Restart=on-failure brings it back. */
            LOG_WARN(RCV_LOG, "mail watch lost; failing this drive for recovery");
            break;
        }
        if (!rcv_loop_live(opts, c->st, t0))
            break;
        rcv_beat(c, opts->wait_ms);
    }
    if (watch_dead)
        return -2;
    return watch_lost ? -3 : c->st->beats;
}

static long long rcv_drive(const struct rcv_drive_opts *opts,
                           struct rcv_beat_stats *st)
{
    struct rcv_ctx c;
    struct platform_directory_watcher watcher;
    struct platform_process_lock lock;
    struct signal_handler_termination_guard term_guard;
    struct rcv_mail_id mid;
    char lockpath[4096];
    long long t0, result;
    memset(&c, 0, sizeof(c));
    platform_process_lock_init(&lock);
    if (!rcv_paths_resolve(&c.p) || !rcv_dirs_ensure(&c.p))
        return -1;
    if (snprintf(lockpath, sizeof(lockpath), "%s/%s", c.p.dir,
                 RCV_LOCK_FILE) >= (int)sizeof(lockpath))
        return -1;
    if (!platform_process_lock_try_acquire(&lock, lockpath, true))
        return -1;
    (void)snprintf(c.receiver, sizeof(c.receiver), "%s", opts->receiver);
    (void)snprintf(c.workspace, sizeof(c.workspace), "%s", opts->workspace);
    if (!rcv_resident_record(&c.p, c.receiver, c.workspace)) {
        platform_process_lock_release(&lock);
        return -1;
    }
    c.st = st;
    /* Resume where the last drive stopped: the cursor file is the only
     * intake memory that survives a restart. */
    rcv_intake_load(&c.p, &c.intake);
    g_rcv_term = 0;
    if (signal_handler_termination_enter(rcv_on_term, &term_guard) != 0) {
        platform_process_lock_release(&lock);
        return -1;
    }
    t0 = platform_time_wall_unix();
    /* The watcher is armed before the first beat, so a directive that lands
     * while that beat runs still wakes the next wait instead of being missed
     * until the ceiling expires. */
    platform_directory_watcher_init(&watcher);
    if (!rcv_watch_rearm(&watcher, &c, &mid)) {
        LOG_WARN(RCV_LOG, "cannot watch the mail dir; refusing to run rather "
                          "than poll for mail");
        signal_handler_termination_leave(&term_guard);
        platform_process_lock_release(&lock);
        return -2;
    }
    result = rcv_drive_loop(opts, &c, &watcher, &mid, t0);
    platform_directory_watcher_close(&watcher);
    signal_handler_termination_leave(&term_guard);
    platform_process_lock_release(&lock);
    return result;
}

/* Lock state without creating anything: observe an existing regular file
 * non-blockingly so the read-only status action never creates receive.lock. */
static const char *rcv_lock_state(const struct rcv_paths *p)
{
    char path[4096];
    struct platform_private_file probe;
    if (snprintf(path, sizeof(path), "%s/%s", p->dir, RCV_LOCK_FILE) >=
        (int)sizeof(path))
        return "unknown";
    platform_private_file_init(&probe);
    enum platform_observation_result obs =
        platform_private_file_observe(path, &probe);
    if (obs == PLATFORM_OBSERVATION_OK) {
        platform_private_file_close(&probe);
        return "free";
    }
    if (obs == PLATFORM_OBSERVATION_BUSY)
        return "held";
    return platform_file_shape_read(path) == PLATFORM_FILE_SHAPE_MISSING
        ? "never-run" : "unknown";
}

const char *zcl_devagent_receive_resident_observe(const char *path, char *receiver,
                                        size_t receiver_cap, char *workspace,
                                        size_t workspace_cap)
{
    char text[RCV_NAME_MAX + ZCL_DEVAGENT_WS_PATH_MAX + 32], *save = NULL;
    unsigned mask = 0;
    if (!rcv_read_file(path, text, sizeof(text)))
        return platform_file_shape_read(path) == PLATFORM_FILE_SHAPE_MISSING ?
            "absent" : "malformed";
    receiver[0] = '\0';
    workspace[0] = '\0';
    for (char *line = strtok_r(text, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        if (!strncmp(line, "receiver=", 9) && !(mask & 1)) {
            (void)snprintf(receiver, receiver_cap, "%s", line + 9);
            mask |= 1;
        } else if (!strncmp(line, "workspace=", 10) && !(mask & 2)) {
            (void)snprintf(workspace, workspace_cap, "%s", line + 10);
            mask |= 2;
        } else {
            return "malformed";
        }
    }
    if (mask != 3 || !zcl_devagent_name_ok(receiver) ||
        (workspace[0] && !rcv_ws_flag_ok(workspace)))
        return "malformed";
    return workspace[0] ? "configured" : "unconfigured";
}

#if defined(_WIN32)
static bool rcv_win_workspace_path(const char *s, size_t n)
{
    /* Only the operator supplies the local drive. The wire selector, sender
     * checks and subsequent canonical workspace observation stay separate. */
    if (!platform_path_drive_absolute(s) || !zutf8_validate_n(s, n))
        return false;
    const char *part = s + 3;
    for (;;) {
        char leaf[PLATFORM_DIRECTORY_CHILD_LEAF_MAX + 1];
        size_t len = strcspn(part, "/\\");
        if (!len || len >= sizeof(leaf))
            return false;
        for (size_t i = 0; i < len; ++i) {
            unsigned char c = (unsigned char)part[i];
            if (c < 32 || c == 127 || strchr("<>\"|?*", c))
                return false;
        }
        memcpy(leaf, part, len);
        leaf[len] = '\0';
        if (!platform_directory_valid_leaf(leaf))
            return false;
        if (!part[len])
            return true;
        part += len + 1;
    }
}
#endif

/* ONE definition of the public entry point, above the platform split: the
 * arms differ only in how the singleton and the watch are held, and two
 * non-static bodies for one name is what check-arm-symbol-single refuses. */
/* The operator's workspace flag, checked for SHAPE at the door so a typo is
 * loud at start instead of quietly refusing every selector directive later:
 * absolute, bounded, no ".." segment, no trailing slash. Existence,
 * resolvability and checkout-ness are re-derived per directive instead,
 * because a workspace can be moved out from under a resident. Empty is a
 * legitimate state: a receiver with no workspace refuses selectors.
 *
 * A ".." SEGMENT is refused — ".." bounded by slashes or by the path's own
 * ends — while a directory whose name merely contains dots ("/srv/a..b")
 * is one segment of its own and stays legal. */
static bool rcv_ws_flag_ok(const char *s)
{
    if (!s || !s[0])
        return true;
    size_t n = strlen(s);
    if (n >= ZCL_DEVAGENT_WS_PATH_MAX)
        return false;
#if defined(_WIN32)
    return rcv_win_workspace_path(s, n);
#else
    if (s[0] != '/' || s[n - 1] == '/')
        return false;
    for (size_t i = 0; i + 1 < n; i++) {
        if (s[i] != '.' || s[i + 1] != '.')
            continue;
        if ((i == 0 || s[i - 1] == '/') &&
            (s[i + 2] == '\0' || s[i + 2] == '/'))
            return false;
    }
    return true;
#endif
}

long long zcl_devagent_receive_drive(const struct rcv_drive_opts *opts,
                                     struct rcv_beat_stats *st)
{
    struct rcv_beat_stats local;
    if (!opts || !rcv_name_ok(opts->receiver) ||
        !rcv_ws_flag_ok(opts->workspace))
        return -1;
    if (!st) {
        memset(&local, 0, sizeof(local));
        st = &local;
    }
    return rcv_drive(opts, st);
}


/* Verify one live queue row against stable receiver-owned admission files. */
static bool rcv_proof_read(const char *path, char *out, size_t cap)
{
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    size_t n = fread(out, 1, cap - 1, f);
    bool ok = !ferror(f) && feof(f) && !memchr(out, 0, n);
    if (fclose(f) != 0) ok = false;
    out[ok ? n : 0] = 0;
    return ok;
}

static size_t rcv_admission_matches(const struct json_value *rows,
    const char *ref, long long seq, long long attempt, const char *brief)
{
    size_t matches = 0;
    if (!rows || rows->type != JSON_ARR) return 0;
    for (size_t i = 0; i < json_size(rows); i++) {
        const struct json_value *row = json_at(rows, i);
        const struct json_value *sv = json_get(row, "seq");
        const struct json_value *av = json_get(row, "attempt");
        if (!sv || sv->type != JSON_INT || json_get_int(sv) != seq ||
            !av || av->type != JSON_INT || json_get_int(av) != attempt ||
            strcmp(rcv_field(row, "name"), ref) ||
            strcmp(rcv_field(row, "brief"), brief)) continue;
        matches++;
    }
    return matches;
}

static bool rcv_admission_queue(const char *ref, long long seq,
                                long long attempt, const char *brief)
{
    struct rcv_sub sub;
    rcv_sub_begin(&sub, "zcl.agent_queue.v1", "dev.agent.queue");
    bool ok = sub.valid && rcv_sub_input(&sub, "{\"action\":\"status\",\"json\":true}");
    if (ok) { zcl_native_handle_dev_agent_queue(&sub.request, &sub.reply); sub.ran = true; }
    size_t count = 0;
    if (ok && rcv_sub_ok(&sub)) {
        count += rcv_admission_matches(json_get(&sub.reply.data, "queued"), ref, seq, attempt, brief);
        count += rcv_admission_matches(json_get(&sub.reply.data, "running"), ref, seq, attempt, brief);
    }
    rcv_sub_end(&sub);
    return count == 1;
}

static bool rcv_admission_field(const char *record, const char *key,
                                const char *expected)
{
    size_t keylen = strlen(key), want = strlen(expected), count = 0;
    bool same = false;
    for (const char *p = record; *p;) {
        const char *end = strchr(p, '\n');
        if (!end) return false;
        if ((size_t)(end - p) > keylen && !memcmp(p, key, keylen) && p[keylen] == '=') {
            count++;
            same = (size_t)(end - p - keylen - 1) == want &&
                   !memcmp(p + keylen + 1, expected, want);
        }
        p = end + 1;
    }
    return count == 1 && same;
}

static bool rcv_admission_files(const struct rcv_ref_files *f, const char *body,
    const char *resolved_hash, const char *source_to, const char *stream,
    long long offset, const char *source_sha3)
{
    char received[RCV_BRIEF_MAX], brief[RCV_BRIEF_MAX], evidence[2048], digest[65], offset_text[32];
    if (!rcv_proof_read(f->received, received, sizeof(received)) || strcmp(received, body) ||
        !rcv_proof_read(f->brief, brief, sizeof(brief)) ||
        !rcv_proof_read(f->evidence, evidence, sizeof(evidence))) return false;
    rcv_brief_digest(brief, digest);
    if (strcmp(digest, resolved_hash)) return false;
    int n = snprintf(offset_text, sizeof(offset_text), "%lld", offset);
    return n > 0 && (size_t)n < sizeof(offset_text) &&
        rcv_admission_field(evidence, "resolved_sha3", digest) &&
        rcv_admission_field(evidence, "source_to", source_to) &&
        rcv_admission_field(evidence, "source_stream", stream) &&
        rcv_admission_field(evidence, "source_offset", offset_text) &&
        rcv_admission_field(evidence, "source_sha3", source_sha3);
}

bool zcl_devagent_receive_admission(const char *ref, const char *body,
                                    long long seq, long long attempt,
                                    const char *resolved_hash, const char *source_to,
                                    const char *stream, long long offset,
                                    const char *source_sha3)
{
    struct rcv_ctx c = {0};
    struct rcv_ref_files files;
    if (!rcv_ref_ok(ref) || !body || seq <= 0 || attempt < 0 || !resolved_hash ||
        !rcv_hex_token(resolved_hash, 64) || !rcv_label_token(source_to, 64) ||
        !rcv_label_token(stream, 128) || offset < 0 || !rcv_hex_token(source_sha3, 64) ||
        !rcv_paths_resolve(&c.p) || !rcv_ref_files_of(&c, ref, &files)) return false;
    return rcv_admission_files(&files, body, resolved_hash, source_to, stream, offset, source_sha3) &&
           rcv_admission_queue(ref, seq, attempt, files.brief) &&
           rcv_admission_files(&files, body, resolved_hash, source_to, stream, offset, source_sha3);
}

/* ── status: facts only, writes nothing ────────────────────────────────── */

long long zcl_devagent_receive_survey(const char *receiver,
                                      const char *workspace,
                                      struct rcv_beat_stats *st)
{
    struct rcv_ctx c;
    memset(&c, 0, sizeof(c));
    if (!receiver || !rcv_name_ok(receiver) || !st ||
        !rcv_ws_flag_ok(workspace))
        return -1;
    memset(st, 0, sizeof(*st));
    if (!rcv_paths_resolve(&c.p))
        return -1;
    (void)snprintf(c.receiver, sizeof(c.receiver), "%s", receiver);
    (void)snprintf(c.workspace, sizeof(c.workspace), "%s",
                   workspace ? workspace : "");
    c.dry = true;
    c.st = st;
    rcv_beat(&c, 0);
    return st->beats;
}

/* ── preflight: one directive's admission, decided, never written ──────
 *
 * The run beat's admission pipeline (ref, addressing, sender, direction,
 * known-ref, workspace, queue) with every writing step removed: no mail,
 * no queue row, no brief/received/evidence file, no answer, no marker, no
 * cursor, and rcv_queue_post is never reached, so nothing can be spawned
 * for it. Every check reuses the live path's own predicate, in the live
 * order, so a PREPARED verdict means the next beat would admit this exact
 * row — subject to the one honest gap, stated in the receipt: the executor
 * is wired at worker-run time by the operator, so executor is reported as
 * operator-determined, never as preflight-verified. queue_shape_ok means
 * every queue shape gate this leaf parses (name, kind, group, scope,
 * model, order) passed; it is not a live post verdict, because posting
 * would write. claim_path_clear means the ref is unknown and the queue is
 * not full.
 *
 * The receipt is one typed object in reply->data, PASSED in every case:
 * state PREPARED (admission would succeed), decided (the ref is already
 * known and the bytes match: known, stage, seq), or refused (code and
 * detail name the SAME typed refusal the live beat would have answered
 * with). Refusals are logged like every other error return. */

/* The rung os_proc_open_self_exe() reaches on this build, as a bare
 * token. Never widened here: the label travels from the one ladder in
 * platform/os_proc.h, so it cannot drift from the mechanism. */
static const char *rcv_image_identity_label(void)
{
    switch (os_proc_self_exe_identity()) {
    case OS_PROC_IMAGE_IDENTITY_RUNNING_IMAGE:
        return "running-image";
    case OS_PROC_IMAGE_IDENTITY_RESOLVED_PATH:
        return "resolved-path";
    case OS_PROC_IMAGE_IDENTITY_UNAVAILABLE:
        break;
    }
    return "unavailable";
}

/* SHA3-256 over the running executable image, streamed straight from
 * os_proc_open_self_exe() the way rcv_brief_digest streams the directive
 * bytes. "" when the platform offers no running-image read: no evidence,
 * never a match. */
static void rcv_image_digest(char out[65])
{
    FILE *f = os_proc_open_self_exe();
    struct sha3_256_ctx ctx;
    unsigned char sum[SHA3_256_OUTPUT_SIZE], buf[8192];
    size_t n;
    out[0] = '\0';
    if (!f)
        return;
    sha3_256_init(&ctx);
    for (;;) {
        n = fread(buf, 1, sizeof(buf), f);
        if (n > 0)
            sha3_256_write(&ctx, buf, n);
        if (n < sizeof(buf))
            break;
    }
    if (ferror(f)) {
        (void)fclose(f);
        out[0] = '\0';
        return;
    }
    (void)fclose(f);
    sha3_256_finalize(&ctx, sum);
    zcl_hex_encode(sum, sizeof(sum), out);
}

/* The queue's own numbers without writing: next_seq is one past the
 * highest seq still held (queued or running), depth counts the queued
 * rows, full is the QUEUE_FULL refusal waiting to happen. */
struct rcv_queue_view {
    bool ok;
    long long next_seq;
    long long depth;
    bool full;
};

static void rcv_queue_view_seq(const struct json_value *arr, long long *max)
{
    size_t i, n;
    if (!arr || arr->type != JSON_ARR)
        return;
    n = json_size(arr);
    for (i = 0; i < n; i++) {
        const struct json_value *r = json_at(arr, i);
        const struct json_value *v = r ? json_get(r, "seq") : NULL;
        if (v && v->type == JSON_INT && (long long)json_get_int(v) > *max)
            *max = (long long)json_get_int(v);
    }
}

static void rcv_queue_view(struct rcv_queue_view *q)
{
    struct rcv_sub sub;
    const struct json_value *arr;
    long long max = 0;
    memset(q, 0, sizeof(*q));
    q->next_seq = 1;
    rcv_sub_begin(&sub, "zcl.agent_queue.v1", "dev.agent.queue");
    if (sub.valid && rcv_sub_input(&sub, "{\"action\":\"status\","
                                         "\"json\":true}")) {
        zcl_native_handle_dev_agent_queue(&sub.request, &sub.reply);
        sub.ran = true;
    }
    if (!rcv_sub_ok(&sub)) {
        rcv_sub_end(&sub);
        return;
    }
    arr = json_get(&sub.reply.data, "queued");
    q->depth = (arr && arr->type == JSON_ARR) ? (long long)json_size(arr) : 0;
    rcv_queue_view_seq(arr, &max);
    rcv_queue_view_seq(json_get(&sub.reply.data, "running"), &max);
    rcv_sub_end(&sub);
    q->next_seq = max + 1;
    q->full = q->depth >= (long long)zcl_devagent_queue_queued_max();
    q->ok = true;
}

/* A refused preflight is still a successful call: the receipt carries the
 * SAME typed code the live beat would have answered with, and the log
 * carries the context every error return owes. */
static void rcv_preflight_refuse(struct zcl_command_reply *reply,
                                 const char *receiver, const char *ref,
                                 const char *code, const char *detail)
{
    LOG_WARN(RCV_LOG, "preflight refused ref %s: %s (%s)",
             rcv_ref_ok(ref) ? ref : "(invalid)", code,
             detail ? detail : "");
    (void)json_push_kv_str(&reply->data, "leaf", RCV_LEAF);
    (void)json_push_kv_str(&reply->data, "state", "refused");
    (void)json_push_kv_str(&reply->data, "receiver", receiver);
    (void)json_push_kv_str(&reply->data, "ref",
                           rcv_ref_ok(ref) ? ref : "");
    (void)json_push_kv_str(&reply->data, "code", code);
    (void)json_push_kv_str(&reply->data, "detail", detail ? detail : "");
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
}

static void rcv_preflight_decided(struct zcl_command_reply *reply,
                                  const char *receiver, const char *ref,
                                  const char *root,
                                  const struct rcv_known *k)
{
    (void)json_push_kv_str(&reply->data, "leaf", RCV_LEAF);
    (void)json_push_kv_str(&reply->data, "state", "decided");
    (void)json_push_kv_str(&reply->data, "receiver", receiver);
    (void)json_push_kv_str(&reply->data, "ref", ref);
    (void)json_push_kv_str(&reply->data, "directive_root", root);
    (void)json_push_kv_bool(&reply->data, "known", true);
    (void)json_push_kv_str(&reply->data, "stage", k->stage);
    (void)json_push_kv_int(&reply->data, "seq", k->seq);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
}

/* One refusal, copied into the caller's struct: codes and details are
 * short static or member strings, so the copy outlives every stage. */
struct rcv_pre_refusal {
    const char *code;
    char detail[64];
};

/* The live beat's first half — ref, addressing, sender, direction — with
 * no write in it. False with *r naming the SAME typed refusal the beat
 * would have answered with. */
static bool rcv_pre_admit(const struct zcl_command_request *request,
                          const char *receiver, const char *ref,
                          struct rcv_direction *d, long long *expiry,
                          struct rcv_pre_refusal *r)
{
    const char *from = rcv_in_str(request, "from");
    const char *binding = rcv_in_str(request, "sender_binding");
    const char *body = rcv_in_str(request, "body");
    const struct json_value *to_v =
        request && request->input ? json_get(request->input, "to") : NULL;
    const char *to = (to_v && to_v->type == JSON_STR && json_get_str(to_v))
                         ? json_get_str(to_v)
                         : "";
    const char *why;
    r->code = "RECEIVE_REF_INVALID";
    (void)snprintf(r->detail, sizeof(r->detail),
                   "ref-must-match-64-name-alphabet");
    if (!rcv_ref_ok(ref))
        return false;
    /* `to` is implicitly this receiver: naming anyone else is not this
     * box's work. */
    r->code = "RECEIVE_NOT_ADDRESSED";
    (void)snprintf(r->detail, sizeof(r->detail),
                   "to-is-not-this-receiver");
    if (to[0] != '\0' && strcmp(to, receiver) != 0)
        return false;
    r->code = "RECEIVE_SENDER_UNBOUND";
    (void)snprintf(r->detail, sizeof(r->detail),
                   "row-carries-no-sender-binding");
    if (!binding[0])
        return false;
    why = zcl_fleet_steer_grant_binding_live(from, binding, RCV_SCOPE);
    r->code = "RECEIVE_SENDER_UNGRANTED";
    (void)snprintf(r->detail, sizeof(r->detail), "%s",
                   why ? why : "grant-expiry-unreadable");
    if (why || !zcl_fleet_steer_grant_expiry(from, RCV_SCOPE, expiry))
        return false;
    if (!rcv_direction_parse(body, d, true)) {
        r->code = d->code;
        (void)snprintf(r->detail, sizeof(r->detail), "%s", d->why);
        return false;
    }
    return true;
}

/* The live beat's at-most-once order — known-ref first, resolution
 * second — with no write in it. The stored RECEIVED bytes decide, exactly
 * as rcv_reconcile reads them. */
enum rcv_pre_known_out {
    RCV_PRE_NEW,
    RCV_PRE_DECIDED,
    RCV_PRE_REFUSED,
};

static enum rcv_pre_known_out rcv_pre_known(struct rcv_ctx *c,
                                            const char *ref, const char *body,
                                            char root[65],
                                            struct rcv_known *k,
                                            struct rcv_pre_refusal *r)
{
    struct rcv_ref_files f;
    char stored[RCV_BRIEF_MAX];
    const char *path;
    rcv_ref_known(c, ref, k);
    if (!k->known)
        return RCV_PRE_NEW;
    rcv_brief_digest(body, root);
    r->code = "RECEIVE_STATE_UNWRITABLE";
    (void)snprintf(r->detail, sizeof(r->detail), "brief-path-too-long");
    if (!rcv_ref_files_of(c, ref, &f))
        return RCV_PRE_REFUSED;
    path = rcv_exists(f.received) ? f.received : f.brief;
    r->code = "RECEIVE_REF_CONFLICT";
    (void)snprintf(r->detail, sizeof(r->detail),
                   "ref-claimed-without-a-brief-from-this-receiver");
    if (!rcv_read_file(path, stored, sizeof(stored)))
        return RCV_PRE_REFUSED;
    (void)snprintf(r->detail, sizeof(r->detail), "received-body-differs");
    if (strcmp(stored, body) != 0)
        return RCV_PRE_REFUSED;
    return RCV_PRE_DECIDED;
}

static void rcv_preflight(const struct zcl_command_request *request,
                          const char *receiver, const char *workspace,
                          struct zcl_command_reply *reply)
{
    const char *ref = rcv_in_str(request, "ref");
    const char *from = rcv_in_str(request, "from");
    const char *binding = rcv_in_str(request, "sender_binding");
    struct rcv_direction d;
    struct rcv_ctx c;
    struct rcv_workspace w;
    struct rcv_known k;
    struct rcv_queue_view q;
    struct rcv_pre_refusal r;
    char root[65], img[65], imgid[32], detail[64];
    const char *why;
    long long expiry = 0;
    memset(&d, 0, sizeof(d));
    memset(&r, 0, sizeof(r));
    if (!rcv_pre_admit(request, receiver, ref, &d, &expiry, &r)) {
        rcv_preflight_refuse(reply, receiver, ref, r.code, r.detail);
        return;
    }
    memset(&c, 0, sizeof(c));
    if (!rcv_paths_resolve(&c.p)) {
        rcv_preflight_refuse(reply, receiver, ref, "RECEIVE_STATE_UNWRITABLE",
                             "state-root-unresolvable");
        return;
    }
    (void)snprintf(c.workspace, sizeof(c.workspace), "%s", workspace);
    switch (rcv_pre_known(&c, ref, rcv_in_str(request, "body"), root, &k,
                          &r)) {
    case RCV_PRE_DECIDED:
        rcv_preflight_decided(reply, receiver, ref, root, &k);
        return;
    case RCV_PRE_REFUSED:
        rcv_preflight_refuse(reply, receiver, ref, r.code, r.detail);
        return;
    case RCV_PRE_NEW:
        break;
    }
    memset(&w, 0, sizeof(w));
    detail[0] = '\0';
    why = rcv_ws_resolve(&c, &d, &w, detail, sizeof(detail));
    if (why) {
        rcv_preflight_refuse(reply, receiver, ref, why, detail);
        return;
    }
    rcv_queue_view(&q);
    if (!q.ok) {
        rcv_preflight_refuse(reply, receiver, ref, "RECEIVE_QUEUE_REFUSED",
                             "queue-status-unreadable");
        return;
    }
    rcv_brief_digest(rcv_in_str(request, "body"), root);
    rcv_image_digest(img);
    (void)snprintf(imgid, sizeof(imgid), "%s", rcv_image_identity_label());
    (void)json_push_kv_str(&reply->data, "leaf", RCV_LEAF);
    (void)json_push_kv_str(&reply->data, "state", "PREPARED");
    (void)json_push_kv_str(&reply->data, "receiver", receiver);
    (void)json_push_kv_str(&reply->data, "ref", ref);
    (void)json_push_kv_str(&reply->data, "directive_root", root);
    (void)json_push_kv_str(&reply->data, "sender", from);
    (void)json_push_kv_str(&reply->data, "binding", binding);
    (void)json_push_kv_int(&reply->data, "grant_expiry", expiry);
    (void)json_push_kv_str(&reply->data, "workspace_realpath", w.root);
    (void)json_push_kv_str(&reply->data, "workspace_head", w.head);
    (void)json_push_kv_bool(&reply->data, "workspace_clean", w.dirty == 0);
    (void)json_push_kv_str(&reply->data, "gate", d.gate);
    (void)json_push_kv_str(&reply->data, "kind", d.kind);
    (void)json_push_kv_int(&reply->data, "queue_next_seq", q.next_seq);
    (void)json_push_kv_int(&reply->data, "queue_depth", q.depth);
    (void)json_push_kv_bool(&reply->data, "queue_full", q.full);
    (void)json_push_kv_bool(&reply->data, "queue_shape_ok", true);
    (void)json_push_kv_bool(&reply->data, "claim_path_clear", !q.full);
    (void)json_push_kv_str(&reply->data, "executor", "operator-determined");
    (void)json_push_kv_str(&reply->data, "image_sha3", img);
    (void)json_push_kv_str(&reply->data, "image_identity", imgid);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
}

/* ── leaf ──────────────────────────────────────────────────────────────── */

static void rcv_push_stats(struct zcl_command_reply *reply,
                           const struct rcv_beat_stats *st)
{
    (void)json_push_kv_int(&reply->data, "beats", st->beats);
    (void)json_push_kv_int(&reply->data, "seen", st->seen);
    (void)json_push_kv_int(&reply->data, "admitted", st->admitted);
    (void)json_push_kv_int(&reply->data, "reconciled", st->reconciled);
    (void)json_push_kv_int(&reply->data, "refused", st->refused);
    (void)json_push_kv_int(&reply->data, "already_answered", st->already);
    (void)json_push_kv_int(&reply->data, "intake_failed", st->intake_failed);
    (void)json_push_kv_int(&reply->data, "board_in", st->board_in);
    (void)json_push_kv_int(&reply->data, "board_out", st->board_out);
    (void)json_push_kv_int(&reply->data, "board_deferred", st->board_deferred);
}

/* The resident's durable intake record, read-only: where its cursor
 * stands, how many pulls have failed across its drives, and the last
 * failure code. A survey cannot see these, because it pulls on its own. */
static bool rcv_intake_observation_parse(char *text, struct rcv_intake *in)
{
    unsigned mask = 0;
    char *save = NULL;
    for (char *line = strtok_r(text, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        if (!strncmp(line, "position=", 9) && !(mask & 1) &&
            (!line[9] || zcl_devagent_mail_cursor_valid(line + 9))) mask |= 1;
        else if (!strncmp(line, "failures=", 9) && !(mask & 2)) {
            char *end = NULL;
            errno = 0;
            long long value = strtoll(line + 9, &end, 10);
            if (errno || end == line + 9 || *end || value < 0) return false;
            mask |= 2;
        } else if (!strncmp(line, "last_error=", 11) && !(mask & 4) &&
                   strlen(line + 11) < sizeof in->error) mask |= 4;
        else return false;
        rcv_intake_line(line, in);
    }
    return mask == 7;
}

static const char *rcv_intake_observe(const char *path, struct rcv_intake *in)
{
    struct platform_positioned_file f;
    struct platform_positioned_file_snapshot a, b;
    char text[RCV_POS_MAX + 256];
    memset(in, 0, sizeof(*in));
    platform_positioned_file_init(&f);
    if (!platform_positioned_file_open(&f, path))
        return platform_file_shape_read(path) == PLATFORM_FILE_SHAPE_MISSING ?
            "absent" : "unreadable";
    bool ok = platform_positioned_file_snapshot(&f, &a) && a.size < sizeof(text) &&
        platform_positioned_file_read(&f, text, (size_t)a.size, 0) == (int64_t)a.size &&
        platform_positioned_file_snapshot(&f, &b) && platform_positioned_file_snapshot_equal(&a, &b);
    platform_positioned_file_close(&f);
    if (!ok) return "unreadable";
    text[a.size] = '\0';
    if (memchr(text, '\0', (size_t)a.size) || !rcv_intake_observation_parse(text, in))
        return "malformed";
    return "valid";
}

static void rcv_push_intake(struct zcl_command_reply *reply,
                            const struct rcv_paths *p)
{
    struct rcv_intake in;
    const char *state = rcv_intake_observe(p->intake, &in);
    (void)json_push_kv_str(&reply->data, "intake_record_state", state);
    if (strcmp(state, "unreadable") == 0 || strcmp(state, "malformed") == 0) {
        (void)json_push_kv_str(&reply->data, "intake_cursor_state", "unknown");
        return;
    }
    (void)json_push_kv_str(&reply->data, "intake_cursor",
                           in.pos[0] ? in.pos : "");
    (void)json_push_kv_str(&reply->data, "intake_cursor_state",
                           in.pos[0] ? "resuming" : "from-start");
    (void)json_push_kv_int(&reply->data, "intake_failures", in.failures);
    (void)json_push_kv_str(&reply->data, "intake_last_error", in.error);
}

static void rcv_status(const char *receiver, const char *workspace,
                       struct zcl_command_reply *reply)
{
    struct rcv_beat_stats st;
    struct rcv_paths p;
    if (!rcv_paths_resolve(&p)) {
        rcv_fail(reply, "STATE_DIR_FAILED", "status",
                 "cannot resolve the owner-private state root",
                 "platform_state_root");
        return;
    }
    if (zcl_devagent_receive_survey(receiver, workspace, &st) < 0) {
        rcv_fail(reply, "RECEIVE_SURVEY_FAILED", "status",
                 "cannot survey the receiver state", p.dir);
        return;
    }
    (void)json_push_kv_str(&reply->data, "leaf", RCV_LEAF);
    (void)json_push_kv_str(&reply->data, "state", "surveyed");
    (void)json_push_kv_str(&reply->data, "counters_basis", "dry-survey");
    zcl_devagent_boardmail_observe_transport(&reply->data);
    (void)json_push_kv_str(&reply->data, "workspace_basis", "request-argument");
    (void)json_push_kv_str(&reply->data, "receiver", receiver);
    (void)json_push_kv_str(&reply->data, "workspace",
                           workspace && workspace[0] ? workspace : "");
    (void)json_push_kv_str(&reply->data, "workspace_state",
                           workspace && workspace[0] ? "configured"
                                                     : "unconfigured");
    (void)json_push_kv_str(&reply->data, "lock", rcv_lock_state(&p));
    (void)json_push_kv_str(&reply->data, "mail",
                           zcl_path_is_dir(p.maildir) ? "present" : "absent");
    (void)json_push_kv_str(&reply->data, "scope", RCV_SCOPE);
    rcv_push_stats(reply, &st);
    rcv_push_intake(reply, &p);
    char resident_receiver[64], resident_workspace[4096];
    const char *resident_state = zcl_devagent_receive_resident_observe(
        p.resident, resident_receiver, sizeof(resident_receiver),
        resident_workspace, sizeof(resident_workspace));
    (void)json_push_kv_str(&reply->data, "resident_receiver",
                           strcmp(resident_state, "malformed") == 0 ||
                           strcmp(resident_state, "absent") == 0 ?
                           "" : resident_receiver);
    (void)json_push_kv_str(&reply->data, "resident_workspace",
                           strcmp(resident_state, "malformed") == 0 ||
                           strcmp(resident_state, "absent") == 0 ?
                           "" : resident_workspace);
    (void)json_push_kv_str(&reply->data, "resident_workspace_state",
                           resident_state);
    zcl_devagent_boardmail_observe_export(p.dir, p.maildir, &reply->data);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
}

static void rcv_run(const struct zcl_command_request *request,
                    const char *receiver, const char *workspace,
                    struct zcl_command_reply *reply)
{
    struct rcv_drive_opts opts;
    struct rcv_beat_stats st;
    long long beats;
    memset(&opts, 0, sizeof(opts));
    memset(&st, 0, sizeof(st));
    (void)snprintf(opts.receiver, sizeof(opts.receiver), "%s", receiver);
    (void)snprintf(opts.workspace, sizeof(opts.workspace), "%s", workspace);
    opts.deadline_s = rcv_in_int(request, "deadline_s", 300, 1, 86400);
    opts.wait_ms = rcv_in_int(request, "wait_ms", 1000, 50, 60000);
    opts.max_beats = rcv_in_int(request, "max_beats", 0, 0, 1000000);
    beats = zcl_devagent_receive_drive(&opts, &st);
    if (beats == -3) {
        rcv_fail(reply, "RECEIVE_WATCH_LOST", "run",
                 "mail watch failed; restart the receiver to resume its "
                 "durable intake cursor",
                 "platform_directory_watcher_wait lost the mail watch");
        return;
    }
    if (beats == -2) {
        rcv_fail(reply, "RECEIVE_WATCH_UNAVAILABLE", "run",
                 "this box cannot watch its mail directory, and this loop "
                 "waits on that watch instead of polling",
                 "platform_directory_watcher_open refused the mail dir");
        return;
    }
    if (beats < 0) {
        rcv_fail(reply, "RECEIVE_BUSY", "run",
                 "another receiver holds this loop, or the state root refuses",
                 "receive.lock exclusive");
        return;
    }
    (void)json_push_kv_str(&reply->data, "leaf", RCV_LEAF);
    (void)json_push_kv_str(&reply->data, "state", "done");
    (void)json_push_kv_str(&reply->data, "receiver", opts.receiver);
    (void)json_push_kv_str(&reply->data, "workspace", opts.workspace);
    rcv_push_stats(reply, &st);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
}

void zcl_native_handle_dev_agent_receive(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    const char *action, *receiver, *workspace;
    struct zcl_native_rpc_target target;
    if (!reply)
        return;
    if (!request || !request->input) {
        rcv_fail(reply, "BAD_INPUT", "run",
                 "dev.agent.receive needs an action and a receiver identity",
                 "request.input was missing");
        return;
    }
    action = rcv_in_str(request, "action");
    receiver = rcv_in_str(request, "receiver");
    if (!rcv_name_ok(receiver)) {
        rcv_fail(reply, "BAD_INPUT", "run",
                 "receiver names this box's mail identity, 1-48 of "
                 "[A-Za-z0-9_.-]",
                 "input.receiver missing or misspelled");
        return;
    }
    workspace = rcv_in_str(request, "workspace");
    if (!rcv_ws_flag_ok(workspace)) {
        rcv_fail(reply, "BAD_INPUT", "run",
                 "workspace names the ONE workspace this receiver resolves "
                 "a directive's `muse-workspace: receiver` selector to: an "
                 "absolute path with no \"..\" segment and no trailing slash",
                 "input.workspace is not an absolute canonical-shaped path");
        return;
    }
    /* The board is carried by the release node (native_command.h). This
     * leaf carries rows, so a process with nothing bound is left alone. */
    zcl_native_rpc_target_enter(&target, ZCL_NATIVE_RPC_CARRY);
    if (strcmp(action, "status") == 0) {
        rcv_status(receiver, workspace, reply);
    } else if (strcmp(action, "preflight") == 0) {
        rcv_preflight(request, receiver, workspace, reply);
    } else if (strcmp(action, "run") != 0) {
        rcv_fail(reply, "BAD_INPUT", "run",
                 "action is one of run|status|preflight",
                 "input.action missing or unknown");
    } else {
        rcv_run(request, receiver, workspace, reply);
    }
    zcl_native_rpc_target_leave(&target);
}
