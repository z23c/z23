/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: dev.agent.queue — post, dispatch, reap, and inspect async
 *          flash-unit runs as one durable, non-blocking queue, so unit
 *          dispatch is a typed API instead of shell scripts.
 *
 * ── CONTRACT (this file is the whole implementation) ──────────────────────
 *
 * WHY. The interim fleet dispatch is four shell scripts that pop lines,
 * flock pool entries, compose task files, and launch the harness through
 * bash -c. Shell cannot be typed, validated, or discovered; this leaf keeps
 * the behavior (post/next/reap/status) and drops the shell.
 *
 * INPUT (zcl.agent_queue_input.v1)
 *   action   string, required: post | next | claim | reap | status | cancel.
 *            Also the first positional, so `z23 dev agent queue post ...`
 *            works.
 *   worker   claim only, required 1-48 [A-Za-z0-9_.-]: the resident worker.
 *   session  claim only, required 1-48 [A-Za-z0-9_.-]: this worker run.
 *   kind     post only: leaf | doc | file | fix-gate.
 *   name     post and cancel: [A-Za-z0-9_.-]{1,64}, never "." or ".." (a
 *            name is one path segment under engine/). Cancel drops queued
 *            rows with the name and refuses running names; terminal
 *            outcomes are never rewritten.
 *   group    post only, required for kind=file: a test group name.
 *   path     post only, required for kind=doc|file: a repo-relative path
 *            (never absolute, never containing ..).
 *   brief    post only, required for kind=doc|file: an existing file inside
 *            the repo or the state dir; stored as its absolute path.
 *   model    post only, optional model id, default picks flash until
 *            attempt 3, then the stronger model.
 *   engine   post only, optional registered engine id (glm, glm-cli,
 *            claude-haiku, claude-sonnet, gpt-luna, gpt-sol, gpt-astra,
 *            ...). Absent means glm. With an
 *            engine, next passes --engine and --model only if model is set;
 *            a model outside the engine's family is refused at post.
 *   attempt  post only, optional integer >= 1, default 1.
 *   priority post only, optional integer 0..3 (P0 correctness/custody,
 *            P1 node, P2 apps, P3 infrastructure), default 3.
 *   depends_on post only, optional name: this row is READY only once
 *            the CURRENT attempt of that name (the newest one any live row
 *            or outcome carries) ends in a closed pass. An unknown,
 *            unfinished, retrying or failed dependency never unlocks it,
 *            and a late PASS for an older attempt never does either.
 *            The three names owner, trust, and proof are not queue rows.
 *            They name an external party. claim parks every queued row
 *            that depends on one of them as state WAITING_EXTERNAL, writes
 *            queue/wait/<name>.json, and claims the next runnable row in
 *            the same call. WAITING_EXTERNAL is a worker-task wait. It is
 *            not a fleet.steer delivery state, it does not occupy the
 *            worker, and name-only cancel drops it like a queued row;
 *            exact cancel refuses it with CANCEL_NOT_QUEUED.
 *   json     status only, optional bool: with true the reply carries the
 *            structured shape only; otherwise screen carries the human
 *            rendering too.
 *   cwd      optional string: checkout root override for path checks.
 *
 * READY ORDER. claim and next take the READY queued row with the lowest
 * (priority, seq): its depends_on dependency passed on its current attempt,
 * no other row with its name already running, and (claim only) the row's
 * own name not already completed. status reports the same gates per queued
 * row (ready, blocker) and never runs or cancels a held row. Nothing else
 * reorders work.
 *
 * The separate dev.fleet.queue-reprioritize leaf uses
 * zcl.agent_queue_reprioritize_input.v1 and requires name, seq, attempt and
 * priority. It holds the same scheduler lock, preserves the exact row's
 * other codec fields, refuses running and WAITING_EXTERNAL rows, and returns
 * changed:false without rewriting when the priority already matches.
 *
 * ONE LIVE ROW PER NAME. A name is one run directory, so post refuses
 * NAME_IN_FLIGHT while a row with that name is queued or running, and the
 * existing row keeps its seq and attempt. Cancel or a terminal outcome
 * frees the name; resume re-posts it then.
 *
 * BACKPRESSURE. post refuses QUEUE_FULL while DVQ_QUEUED_MAX rows are
 * already queued, so an intake burst can never grow the ledger unbounded.
 *
 * STATE. <platform_state_root>/queue (0700): queue.jsonl (one JSON object
 * per line, O_APPEND single write, 0600), queue.lock (the short scheduler
 * flock), pool.txt (operator-listed warm worktree directories, one per
 * line), outcomes.jsonl, and .reap_stamp. Runs live in
 * <platform_state_root>/engine/<name>/a<attempt>/. No verb blocks on a
 * model, a build, or another process; a long-lived loop is the caller's
 * business.
 *
 * LAUNCH. next runs the harness detached with the interim shell's argv
 * (systemd-run with a unit-local flock when available, else double-fork
 * plus setsid with the worktree lock fd inherited). The harness's stdout
 * lands in the run's run.out in both branches (a truncated unit stream
 * under systemd, the spawn log otherwise). The dev binary the harness
 * gates through arrives as ZCL_Z23_BIN: an operator override wins,
 * otherwise the primed build/bin/z23-dev inside the running worktree;
 * unset means inherit. The harness binary itself is ZCL_ENGINE_UNIT_BIN
 * or z23-engine-unit on PATH.
 *
 * OUTPUT (zcl.agent_queue.v1) on ok=true: leaf is always "dev.agent.queue",
 * plus per action: post {seq, name, state:"queued"}; next {seq, name,
 * worktree, pid_or_unit, state:"running"} or {state:"no_free_worktree"} or
 * {state:"empty"}; claim {seq, name, attempt, rundir, worker, session,
 * state:"running"} or {state:"empty"}; reap {state:"reaped",
 * outcomes:[...], requeued, reclaimed}; status {queued (each with ready
 * and blocker: null, or {ref, state, attempt, verdict} naming what holds
 * it, plus persisted metadata group, path, brief, model — null when
 * empty — and priority), queued_total, queued_ready, running (each with
 * the same persisted metadata and depends_on, plus owner_liveness
 * running|dead|unknown bound to PID and kernel birth), outcomes,
 * pool} plus screen unless json=true; cancel {state:"cancelled", name,
 * cancelled:N} or CANCEL_RUNNING/CANCEL_NOT_FOUND. claim refuses
 * CLAIM_COMPLETED when the closed predicate already finished the name.
 * reap's reclaimed counts running rows returned to queued because their
 * claimant died before the run's first artifact (see orphan reclaim).
 * The separate reprioritize leaf identifies itself as
 * "dev.fleet.queue-reprioritize" and returns {state:"queued", name, seq,
 * attempt, previous_priority, priority, changed} or
 * PRIORITY_IDENTITY_MISMATCH/PRIORITY_RUNNING/PRIORITY_NOT_QUEUED.
 * The separate dev.fleet.queue-cancel leaf requires the same exact identity
 * without priority or terminate, removes only a queued row, and identifies
 * itself as "dev.fleet.queue-cancel" with the removed seq and attempt.
 *
 * PROCESS RULE. Spawn only through zcl_spawn_detached() from util/spawn.h.
 * popen(), system() and a shell command string are forbidden and gated.
 *
 * Implement this file only; the test
 * tests/harness/src/test_devagent_queue.c is the acceptance bar and must
 * not be edited.
 */

/* realpath() is declared by glibc only through the fortify inline unless a
 * feature-test macro asks for it; without this the file compiles today by
 * accident of -O2 and is a hard C23 error at -O0 or on another libc. Must
 * precede the first #include, which is where <features.h> is read. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "command/native_command.h"
#include "command/native_devagent.h"
#include "command/native_devagent_queue_read.h"
#include "command/native_dev_land_remote_shared.h"

#include "base/frame.h"
#include "base/safe_alloc.h"
#include "base/hex.h"
#include "crypto/sha256.h"
#include "engine/engine.h"
#include "json/json.h"
#include "platform/os_proc.h"
#include "platform/positioned_file.h"
#include "platform/state_root.h"
#include "platform/time_compat.h"
#include "util/spawn.h"
#include "zutf8/zutf8.h"

#include <ctype.h>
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
#include <sys/file.h>
#endif

/* mingw's <fcntl.h> has no O_CLOEXEC: descriptors on Windows are not
 * inherited unless the handle is explicitly marked inheritable, so the
 * flag is a no-op there rather than a missing guarantee. */
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

#define DVQ_LEAF "dev.agent.queue"
#define DVQ_PRIORITY_LEAF "dev.fleet.queue-reprioritize"
#define DVQ_CANCEL_LEAF "dev.fleet.queue-cancel"

/* Bounded budgets: every file this leaf reads or writes is capped, so a
 * hostile state dir cannot grow the process without bound. */
#define DVQ_LINE_CAP 8192
#define DVQ_POOL_CAP (64u * 1024u)
#define DVQ_FILE_CAP (1024u * 1024u)
#define DVQ_TASK_CAP (128u * 1024u)
#define DVQ_SNIPPET_CAP (32u * 1024u)
#define DVQ_HARNESS_NAME "z23-engine-unit"
#define DVQ_QUEUED_MAX 64
#define DVQ_PRIORITY_DEFAULT 3

/* ── failure ───────────────────────────────────────────────────────────── */

static void dvq_fail(struct zcl_command_reply *reply, const char *code,
                     const char *phase, const char *msg, const char *evidence)
{
    zcl_dlr_fail(reply, DVQ_LEAF, code, phase, msg, evidence);
}

/* ── input accessors ───────────────────────────────────────────────────── */

static const char *dvq_str(const struct zcl_command_request *req,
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

static bool dvq_attempt(const struct zcl_command_request *req,
                        long long *out)
{
    const struct json_value *v;
    if (!req || !req->input || !out)
        return false;
    v = json_get(req->input, "attempt");
    if (!v)
        return false;
    if (v->type == JSON_INT && json_get_int(v) >= 1) {
        *out = json_get_int(v);
        return true;
    }
    return false;
}

/* ── validators ────────────────────────────────────────────────────────── */

/* A name is exactly one path segment under engine/<name>/: it must match
 * [A-Za-z0-9_.-]{1,64} and, like every segment dvq_path_ok accepts, it must
 * never be "." or ".." — a name of ".." would resolve the run directory one
 * level above the intended engine/ subtree. Dots inside a name stay legal.
 *
 * The grammar itself lives in zcl_devagent_name_ok so that whatever names
 * queue work — a directive ref included — is judged by this exact rule and
 * cannot accept work this queue would refuse. */
static bool dvq_name_ok(const char *s)
{
    return zcl_devagent_name_ok(s);
}

static bool dvq_kind_ok(const char *s)
{
    return s && (strcmp(s, "leaf") == 0 || strcmp(s, "doc") == 0 ||
                 strcmp(s, "file") == 0 || strcmp(s, "fix-gate") == 0);
}

static bool dvq_group_ok(const char *s)
{
    size_t n;
    if (!s || !s[0])
        return false;
    n = strlen(s);
    if (n > 64)
        return false;
    for (const char *p = s; *p; p++) {
        bool ok = (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
                  (*p >= '0' && *p <= '9') || *p == '_' || *p == '-';
        if (!ok)
            return false;
    }
    return true;
}

static bool dvq_model_char_ok(char c)
{
    static const char punct[] = "_.-:+";
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9'))
        return true;
    return c != '\0' && strchr(punct, c) != NULL;
}

static bool dvq_model_ok(const char *s)
{
    size_t n;
    if (!s || !s[0])
        return false;
    n = strlen(s);
    if (n > 128)
        return false;
    for (const char *p = s; *p; p++) {
        if (!dvq_model_char_ok(*p))
            return false;
    }
    return true;
}

static bool dvq_path_char_ok(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '.' ||
           c == '-' || c == '+';
}

static bool dvq_segment_ok(const char *seg, const char *end)
{
    size_t len = (size_t)(end - seg);
    if (len == 0 || (len == 1 && seg[0] == '.') ||
        (len == 2 && seg[0] == '.' && seg[1] == '.'))
        return false;
    for (const char *q = seg; q < end; q++)
        if (!dvq_path_char_ok(*q))
            return false;
    return true;
}

static bool dvq_drive_prefix(const char *s)
{
    return s[1] == ':' && ((s[0] >= 'a' && s[0] <= 'z') ||
                           (s[0] >= 'A' && s[0] <= 'Z'));
}

/* A unit relpath is anchored at the worktree root: relative, no drive or
 * root prefix, no parent escape, no empty segments. */
static bool dvq_path_ok(const char *s)
{
    size_t n;
    if (!s || !s[0])
        return false;
    n = strlen(s);
    if (n > 256 || s[0] == '/' || s[0] == '\\' || s[0] == '~')
        return false;
    if (dvq_drive_prefix(s))
        return false;
    for (const char *p = s; *p;) {
        const char *seg = p;
        while (*p && *p != '/' && *p != '\\')
            p++;
        if (!dvq_segment_ok(seg, p))
            return false;
        if (*p)
            p++;
    }
    return true;
}

/* ── state dirs ────────────────────────────────────────────────────────── */

struct dvq_dirs {
    char root[4096];
    char queue[4096];
    char engine[4096];
};

static bool dvq_mkdir_one(const char *path)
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

static bool dvq_dirs_resolve(struct dvq_dirs *d, bool create)
{
    int n;
    if (!d || !(create ? platform_state_root(d->root, sizeof(d->root))
                       : platform_state_root_existing(d->root, sizeof(d->root))))
        return false;
    n = snprintf(d->queue, sizeof(d->queue), "%s/queue", d->root);
    if (n <= 0 || (size_t)n >= sizeof(d->queue))
        return false;
    n = snprintf(d->engine, sizeof(d->engine), "%s/engine", d->root);
    if (n <= 0 || (size_t)n >= sizeof(d->engine))
        return false;
    return !create || (dvq_mkdir_one(d->queue) && dvq_mkdir_one(d->engine));
}

/* ── time ──────────────────────────────────────────────────────────────── */

static void dvq_now_iso(char out[64])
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

static bool dvq_escape(const char *in, char *out, size_t cap)
{
    size_t used = 0;
    if (!out || cap == 0)
        return false;
    out[0] = '\0';
    if (!in || !zutf8_validate_n(in, strlen(in)))
        return false;
    for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
        static const char specials[] = "\"\\\n\r\t";
        const char *special = strchr(specials, *p);
        char tmp[8];
        if (special) {
            if (cap - used <= 2)
                return false;
            out[used++] = '\\';
            out[used++] = "\"\\nrt"[special - specials];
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
    if (used >= cap)
        return false;
    out[used] = '\0';
    return true;
}

/* ── legacy per-line field extraction ─ */

static bool dvq_line_int(const char *line, const char *key, long long *out)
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

static bool dvq_line_str(const char *line, const char *key, char *out,
                         size_t cap)
{
    char pat[64];
    const char *p;
    size_t used = 0;
    (void)snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    p = strstr(line, pat);
    if (!p || !out || cap == 0)
        return false;
    p += strlen(pat);
    while (*p && *p != '"') {
        if (used + 2 > cap)
            return false;
        if (*p == '\\' && p[1]) {
            if (p[1] == 'u' && isxdigit((unsigned char)p[2]) &&
                isxdigit((unsigned char)p[3]) &&
                isxdigit((unsigned char)p[4]) &&
                isxdigit((unsigned char)p[5])) {
                out[used++] = '?';
                p += 6;
            } else {
                out[used++] = p[1];
                p += 2;
            }
        } else {
            out[used++] = *p++;
        }
    }
    if (*p != '"')
        return false;
    out[used] = '\0';
    return true;
}

/* ── bounded file IO ───────────────────────────────────────────────────── */

static bool dvq_read_file(const char *path, char *out, size_t cap,
                          size_t *len_out)
{
    FILE *f;
    size_t n;
    if (!path || !out || cap == 0)
        return false;
    f = fopen(path, "rb");
    if (!f)
        return false;
    n = fread(out, 1, cap - 1, f);
    if (ferror(f)) {
        (void)fclose(f);
        return false;
    }
    /* A file that does not fit the budget is refused, never truncated. */
    if (!feof(f)) {
        (void)fclose(f);
        return false;
    }
    out[n] = '\0';
    (void)fclose(f);
    if (len_out)
        *len_out = n;
    return true;
}

/* Hash bytes from one stable, regular file handle. A changed file yields no
 * root, so an outcome cannot bind a mixture of two artifact versions. */
static bool dvq_hash_open_file(struct platform_positioned_file *file,
                               const struct platform_positioned_file_snapshot *before,
                               struct sha256_ctx *hash, char *text)
{
    uint8_t block[8192];
    uint64_t offset = 0;
    while (offset < before->size) {
        size_t want = before->size - offset > sizeof(block) ? sizeof(block) :
                      (size_t)(before->size - offset);
        int64_t got = platform_positioned_file_read(file, block, want, offset);
        if (got <= 0)
            return false;
        sha256_write(hash, block, (size_t)got);
        if (text)
            memcpy(text + offset, block, (size_t)got);
        offset += (uint64_t)got;
    }
    if (text) {
        if (memchr(text, '\0', (size_t)offset) != NULL)
            return false;
        text[offset] = '\0';
    }
    return true;
}

static bool dvq_file_sha256(const char *root, const char *relative,
                            uint64_t max_bytes,
                            char out[65], char *text, size_t text_cap)
{
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot before, after;
    struct sha256_ctx hash;
    uint8_t digest[SHA256_OUTPUT_SIZE];
    bool ok;
    if (!root || !relative || !out || (text && text_cap == 0))
        return false;
    out[0] = '\0';
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open_beneath(&file, root, relative))
        return false;
    ok = platform_positioned_file_snapshot(&file, &before) &&
         before.size <= max_bytes &&
         (!text || before.size < text_cap);
    sha256_init(&hash);
    if (ok)
        ok = dvq_hash_open_file(&file, &before, &hash, text);
    ok = ok && platform_positioned_file_snapshot(&file, &after) &&
         platform_positioned_file_snapshot_equal(&before, &after);
    platform_positioned_file_close(&file);
    if (!ok)
        return false;
    sha256_finalize(&hash, digest);
    zcl_hex_encode(digest, sizeof(digest), out);
    return true;
}

/* One write() per row: with O_APPEND each row lands atomically, so two
 * concurrent posters never interleave bytes. */
static bool dvq_append_row(const char *path, const char *line, size_t len)
{
    int fd;
    ssize_t w;
    if (!path || !line || len == 0)
        return false;
    fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0)
        return false;
    w = write(fd, line, len);
    (void)close(fd);
    return w == (ssize_t)len;
}

static bool dvq_write_file(const char *path, const char *text, size_t len)
{
    FILE *f;
    if (!path || !text)
        return false;
    f = fopen(path, "wb");
    if (!f)
        return false;
    if (len > 0 && fwrite(text, 1, len, f) != len) {
        (void)fclose(f);
        return false;
    }
    return fclose(f) == 0;
}

/* ── queue rows ────────────────────────────────────────────────────────── */

struct dvq_row {
    long long seq;
    char ts[64];
    char kind[16];
    char name[80];
    char group[80];
    char path[512];
    char brief[4096];
    char model[160];
    char engine[40]; /* registry id, "" for a pre-engine row (glm) */
    long long attempt;
    char state[24]; /* WAITING_EXTERNAL is 17 characters */
    char worktree[4096];
    char pid_or_unit[128];
    long long started;
    long long priority; /* 0..3, P0 first */
    char depends_on[80]; /* dependency name, "" for none */
    long long owner_pid;   /* process that marked the row running, 0 unknown */
    long long owner_start; /* its kernel start token, 0 unknown */
};

/* Stamp the process marking the row running, so reap can tell a live
 * claimant from one that died before the run's first artifact. */
static void dvq_stamp_owner(struct dvq_row *r)
{
    uint64_t token = 0;
    uint64_t pid = os_proc_current_pid();
    r->owner_pid = pid <= (uint64_t)LLONG_MAX ? (long long)pid : 0;
    r->owner_start = os_proc_pid_start_token(pid, &token) &&
                             token <= (uint64_t)LLONG_MAX
                         ? (long long)token
                         : 0;
}

static void dvq_clear_owner(struct dvq_row *r)
{
    r->owner_pid = 0;
    r->owner_start = 0;
}

/* A running row is not proof that its claimant still exists. Bind the PID
 * to the kernel birth token so reuse cannot turn an orphan into a live job. */
static const char *dvq_owner_liveness(const struct dvq_row *r)
{
    uint64_t token = 0;
    enum os_proc_liveness live;
    if (r->owner_pid <= 0 || r->owner_start <= 0)
        return "unknown";
    live = os_proc_pid_liveness((uint64_t)r->owner_pid);
    if (live == OS_PROC_LIVENESS_DEAD)
        return "dead";
    if (live != OS_PROC_LIVENESS_RUNNING ||
        !os_proc_pid_start_token((uint64_t)r->owner_pid, &token))
        return "unknown";
    return token == (uint64_t)r->owner_start ? "running" : "dead";
}

static bool dvq_encode_row(const struct dvq_row *r, char *out, size_t cap,
                           size_t *len_out)
{
    char esc_kind[32], esc_name[160], esc_group[160], esc_path[1024];
    char esc_brief[8192], esc_model[320], esc_ts[128], esc_state[32];
    char esc_engine[96];
    char esc_wt[8192], esc_unit[256], esc_dep[512];
    int w;
    if (!r || !out || cap == 0)
        return false;
    const struct {
        const char *input;
        char *output;
        size_t capacity;
    } fields[] = {
        {r->kind, esc_kind, sizeof(esc_kind)},
        {r->name, esc_name, sizeof(esc_name)},
        {r->group, esc_group, sizeof(esc_group)},
        {r->path, esc_path, sizeof(esc_path)},
        {r->brief, esc_brief, sizeof(esc_brief)},
        {r->model, esc_model, sizeof(esc_model)},
        {r->engine, esc_engine, sizeof(esc_engine)},
        {r->ts, esc_ts, sizeof(esc_ts)},
        {r->state, esc_state, sizeof(esc_state)},
        {r->worktree, esc_wt, sizeof(esc_wt)},
        {r->pid_or_unit, esc_unit, sizeof(esc_unit)},
        {r->depends_on, esc_dep, sizeof(esc_dep)}
    };
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        if (!dvq_escape(fields[i].input, fields[i].output,
                        fields[i].capacity))
            return false;
    }
    w = snprintf(out, cap,
                 "{\"seq\":%lld,\"ts\":\"%s\",\"kind\":\"%s\",\"name\":\"%s\","
                 "\"group\":\"%s\",\"path\":\"%s\",\"brief\":\"%s\","
                 "\"model\":\"%s\",\"engine\":\"%s\",\"attempt\":%lld,"
                 "\"state\":\"%s\","
                 "\"worktree\":\"%s\",\"pid_or_unit\":\"%s\","
                 "\"started\":%lld,\"priority\":%lld,\"depends_on\":\"%s\","
                 "\"owner_pid\":%lld,\"owner_start\":%lld}\n",
                 r->seq, esc_ts, esc_kind, esc_name, esc_group, esc_path,
                 esc_brief, esc_model, esc_engine, r->attempt, esc_state, esc_wt,
                 esc_unit, r->started, r->priority, esc_dep, r->owner_pid,
                 r->owner_start);
    if (w <= 0 || (size_t)w >= cap)
        return false;
    if (len_out)
        *len_out = (size_t)w;
    return true;
}

static bool dvq_snapshot_flat(const struct json_value *doc)
{
    for (size_t i = 0; i < doc->num_children; i++) {
        const struct json_value *v = &doc->children[i];
        if (v->type == JSON_OBJ || v->type == JSON_ARR) return false;
        for (size_t j = 0; j < i; j++)
            if (strcmp(doc->keys[i], doc->keys[j]) == 0) return false;
    }
    return true;
}

static bool dvq_snapshot_strings(const struct json_value *doc, struct dvq_row *r)
{
    const struct { const char *key; size_t offset, cap; } strings[] = {
#define DVQ_STRING(field) {#field, offsetof(struct dvq_row, field), sizeof(r->field)}
        DVQ_STRING(ts), DVQ_STRING(kind), DVQ_STRING(name), DVQ_STRING(group),
        DVQ_STRING(path), DVQ_STRING(brief), DVQ_STRING(model), DVQ_STRING(engine),
        DVQ_STRING(state),
        DVQ_STRING(worktree), DVQ_STRING(pid_or_unit), DVQ_STRING(depends_on)
#undef DVQ_STRING
    };
    for (size_t i = 0; i < sizeof(strings) / sizeof(strings[0]); i++) {
        const struct json_value *v = json_get(doc, strings[i].key);
        if (!v) continue;
        const char *s = json_get_str(v);
        if (v->type != JSON_STR || !s || strlen(s) >= strings[i].cap) return false;
        memcpy((char *)r + strings[i].offset, s, strlen(s) + 1);
    }
    return dvq_kind_ok(r->kind) && dvq_name_ok(r->name) &&
           json_get(doc, "state") != NULL;
}

static bool dvq_snapshot_integers(const struct json_value *doc, struct dvq_row *r)
{
    const struct { const char *key; size_t offset; } integers[] = {
#define DVQ_INTEGER(field) {#field, offsetof(struct dvq_row, field)}
        DVQ_INTEGER(seq), DVQ_INTEGER(attempt), DVQ_INTEGER(started),
        DVQ_INTEGER(priority), DVQ_INTEGER(owner_pid), DVQ_INTEGER(owner_start)
#undef DVQ_INTEGER
    };
    r->priority = DVQ_PRIORITY_DEFAULT;
    for (size_t i = 0; i < sizeof(integers) / sizeof(integers[0]); i++) {
        const struct json_value *v = json_get(doc, integers[i].key);
        if (!v) continue;
        if (v->type != JSON_INT) return false;
        long long n = (long long)v->val.i;
        memcpy((char *)r + integers[i].offset, &n, sizeof(n));
    }
    return r->seq >= 1 && r->attempt >= 1 && r->priority >= 0 && r->priority <= 3;
}

/* Admit the complete object, then project only bounded known fields. */
static bool dvq_snapshot_row(const char *line, struct dvq_row *r)
{
    struct json_value doc = {0};
    memset(r, 0, sizeof(*r));
    bool ok = zutf8_validate_n(line, strlen(line)) &&
              json_read(&doc, line, strlen(line)) && doc.type == JSON_OBJ &&
              dvq_snapshot_flat(&doc) && dvq_snapshot_strings(&doc, r) &&
              dvq_snapshot_integers(&doc, r);
    json_free(&doc);
    return ok;
}

/* Missing files are empty; all other snapshots must be admitted in full.
 * The rows and the text they came from are scratch of fr. */
static bool dvq_load_rows(struct zcl_frame *fr, const char *qpath,
                          struct dvq_row **rows_out, size_t *n_out)
{
    char *text;
    struct dvq_row *rows = NULL;
    size_t n = 0, cap = 0, length = 0;
    char *line;
    int read_errno = 0;
    if (!qpath || !rows_out || !n_out)
        return false;
    *rows_out = NULL;
    *n_out = 0;
    text = (char *)zcl_frame_alloc(fr, DVQ_FILE_CAP, "devagent.queue.file");
    if (!text)
        return false;
    errno = 0;
    if (!dvq_read_file(qpath, text, DVQ_FILE_CAP, &length)) {
        read_errno = errno;
        return read_errno == ENOENT;
    }
    if (memchr(text, 0, length) != NULL) goto refused;
    for (line = text; line < text + length;) {
        char *end = memchr(line, '\n', (size_t)(text + length - line));
        char *next = end ? end + 1 : text + length;
        if (end) *end = '\0';
        struct dvq_row r;
        struct dvq_row *grow;
        if (!dvq_snapshot_row(line, &r))
            goto refused;
        if (n == cap) {
            size_t ncap = cap == 0 ? 16 : cap * 2;
            if (ncap > 65536)
                goto refused;
            grow = (struct dvq_row *)zcl_frame_grow(
                fr, rows, n * sizeof(*rows), ncap * sizeof(*rows), "devagent.queue.rows");
            if (!grow)
                goto refused;
            rows = grow;
            cap = ncap;
        }
        rows[n++] = r;
        line = next;
    }
    *rows_out = rows;
    *n_out = n;
    return true;
refused:
    return false;
}

/* ── read-only view for projections (native_devagent_queue_read.h) ─────── */

static bool dvq_view_push(struct zcl_frame *fr, struct zcl_dvq_row_view **rows,
                          size_t *n, size_t *cap, const struct dvq_row *r)
{
    struct zcl_dvq_row_view *v;
    if (*n == *cap) {
        size_t ncap = *cap ? *cap * 2 : 32;
        struct zcl_dvq_row_view *grow;
        if (ncap > 65536)
            return false;
        grow = (struct zcl_dvq_row_view *)zcl_frame_grow(
            fr, *rows, *n * sizeof(*grow), ncap * sizeof(*grow), "devagent.queue.view");
        if (!grow)
            return false;
        *rows = grow;
        *cap = ncap;
    }
    v = &(*rows)[(*n)++];
    memset(v, 0, sizeof(*v));
    v->seq = r->seq;
    v->attempt = r->attempt;
    v->started = r->started;
    (void)snprintf(v->ts, sizeof(v->ts), "%s", r->ts);
    (void)snprintf(v->name, sizeof(v->name), "%s", r->name);
    (void)snprintf(v->kind, sizeof(v->kind), "%s", r->kind);
    (void)snprintf(v->engine, sizeof(v->engine), "%s", r->engine);
    (void)snprintf(v->state, sizeof(v->state), "%s", r->state);
    return true;
}

static bool dvq_view_lines(struct zcl_frame *fr, char *text, size_t length,
                           struct zcl_dvq_row_view **rows, size_t *n,
                           size_t *skipped)
{
    size_t cap = 0;
    struct dvq_row *r = (struct dvq_row *)zcl_frame_alloc(fr, sizeof(*r), "devagent.queue.viewrow");
    bool ok = r != NULL;
    for (char *line = text; ok && line < text + length;) {
        char *end = memchr(line, '\n', (size_t)(text + length - line));
        char *next = end ? end + 1 : text + length;
        if (end)
            *end = '\0';
        if (line[0] && memchr(line, 0, strlen(line)) == NULL) {
            if (!dvq_snapshot_row(line, r))
                (*skipped)++;
            else
                ok = dvq_view_push(fr, rows, n, &cap, r);
        }
        line = next;
    }
    return ok;
}

bool zcl_devagent_queue_rows_read(struct zcl_frame *fr,
                                  struct zcl_dvq_row_view **rows, size_t *n,
                                  size_t *skipped)
{
    struct dvq_dirs *d;
    char qpath[4096 + 32];
    char *text;
    size_t length = 0, skip = 0;
    bool ok;
    if (!rows || !n)
        return false;
    *rows = NULL;
    *n = 0;
    if (skipped)
        *skipped = 0;
    d = (struct dvq_dirs *)zcl_frame_alloc(fr, sizeof(*d), "devagent.queue.viewdirs");
    if (!d)
        return false;
    ok = dvq_dirs_resolve(d, false) &&
         snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", d->queue) <
             (int)sizeof(qpath);
    if (!ok)
        return true; /* no state root yet: an empty queue */
    text = (char *)zcl_frame_alloc(fr, DVQ_FILE_CAP, "devagent.queue.viewfile");
    if (!text)
        return false;
    errno = 0;
    if (!dvq_read_file(qpath, text, DVQ_FILE_CAP, &length))
        return errno == ENOENT;
    if (!dvq_view_lines(fr, text, length, rows, n, &skip)) {
        *rows = NULL;
        *n = 0;
        return false;
    }
    if (skipped)
        *skipped = skip;
    return true;
}

/* ── the short scheduler flock ─────────────────────────────────────────── */

static int dvq_lock(const char *queuedir)
{
    char path[4096 + 32];
    int fd;
    if (!queuedir ||
        snprintf(path, sizeof(path), "%s/queue.lock", queuedir) >=
            (int)sizeof(path))
        return -1;
    fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
#if !defined(_WIN32)
    if (flock(fd, LOCK_EX) != 0) {
        (void)close(fd);
        return -1;
    }
#endif
    return fd;
}

static void dvq_unlock(int fd)
{
    if (fd < 0)
        return;
#if !defined(_WIN32)
    (void)flock(fd, LOCK_UN);
#endif
    (void)close(fd);
}

/* ── brief containment ─────────────────────────────────────────────────── */

static bool dvq_abs_path(const char *in, char *out, size_t cap)
{
    if (!in || !out || cap == 0)
        return false;
#if defined(_WIN32)
    if (!_fullpath(out, in, cap))
        return false;
#else
    if (!realpath(in, out))
        return false;
#endif
    return out[0] != '\0';
}

static bool dvq_under(const char *path, const char *dir)
{
    size_t n;
    if (!path || !dir || !dir[0])
        return false;
    n = strlen(dir);
    if (strncmp(path, dir, n) != 0)
        return false;
    return path[n] == '/' || path[n] == '\\' || path[n] == '\0';
}

/* A file unit's path is its write scope: one to four repo-relative
 * prefixes joined by ',', each held to dvq_path_ok. */
static bool dvq_scope_path_ok(const char *s)
{
    char one[260];
    size_t count = 0;
    const char *at = s;
    if (!s || !s[0] || strlen(s) >= 512)
        return false;
    for (;;) {
        const char *end = strchr(at, ',');
        size_t n = end ? (size_t)(end - at) : strlen(at);
        if (++count > 4 || n == 0 || n >= sizeof(one))
            return false;
        memcpy(one, at, n);
        one[n] = '\0';
        if (!dvq_path_ok(one))
            return false;
        if (!end)
            return true;
        at = end + 1;
    }
}

/* Resolve a post-time brief file to its absolute path, refusing anything
 * outside the checkout and the state root. */
static bool dvq_resolve_brief(const struct zcl_command_request *req,
                              const char *brief, const char *statert,
                              char *out, size_t cap)
{
    char abs[4096];
    char root[4096];
    const char *cwd;
    if (!brief || !statert || !out || cap == 0)
        return false;
    if (!dvq_abs_path(brief, abs, sizeof(abs)))
        return false;
    cwd = dvq_str(req, "cwd");
    root[0] = '\0';
    (void)zcl_devagent_checkout_root(cwd && cwd[0] ? cwd : ".", root,
                                     sizeof(root));
    if ((root[0] && dvq_under(abs, root)) || dvq_under(abs, statert)) {
        if (strlen(abs) >= cap)
            return false;
        memcpy(out, abs, strlen(abs) + 1);
        return true;
    }
    return false;
}

/* ── post ──────────────────────────────────────────────────────────────── */

/* The optional READY-order inputs. Absent keeps the P3/no-dependency
 * default; a present value of the wrong shape is refused, never coerced. */
static bool dvq_post_order(const struct zcl_command_request *req,
                           const char *name, struct dvq_row *r,
                           const char **why)
{
    const struct json_value *v = json_get(req->input, "priority");
    const char *dep = dvq_str(req, "depends_on");
    r->priority = DVQ_PRIORITY_DEFAULT;
    if (v) {
        if (v->type != JSON_INT || json_get_int(v) < 0 ||
            json_get_int(v) > 3) {
            *why = "input.priority is not an integer 0..3";
            return false;
        }
        r->priority = json_get_int(v);
    }
    if (dep && dep[0]) {
        if (!dvq_name_ok(dep) || strcmp(dep, name) == 0) {
            *why = "input.depends_on is not another queue name";
            return false;
        }
        (void)snprintf(r->depends_on, sizeof(r->depends_on), "%s", dep);
    }
    return true;
}

/* A row with no engine is a pre-engine row: glm plus the row model or the
 * attempt-tiered default, byte-for-byte as before. A row naming an engine
 * passes a model only when it sets one. */
static void dvq_select_model(const struct dvq_row *pick, char *model,
                             size_t cap)
{
    const char *m = pick->model;
    if (!m[0] && !pick->engine[0])
        m = pick->attempt >= 3 ? "glm-5.3" : "glm-5.3-flash";
    (void)snprintf(model, cap, "%s", m);
}

/* Harness --engine [--model] arguments; returns the new argv length. */
static int dvq_engine_args(const struct dvq_row *pick, const char *model,
                           const char **hargv, int n)
{
    hargv[n++] = "--engine";
    hargv[n++] = pick->engine[0] ? pick->engine : "glm";
    if (model[0]) {
        hargv[n++] = "--model";
        hargv[n++] = model;
    }
    return n;
}

static bool dvq_engine_ok(const char *s)
{
    size_t n = s ? strlen(s) : 0;
    if (n == 0 || n > 32)
        return false;
    for (const char *p = s; *p; p++)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') ||
              *p == '-'))
            return false;
    return true;
}

/* The model belongs to the vendor's family: its default model up to the first
 * "-<digit>". A gpt-6 row (gpt-luna, gpt-sol, gpt-astra) takes only the
 * gpt-6 generation, so a gpt-4 model is refused on it. */
static bool dvq_model_in_family(const struct engine_vendor *v, const char *model)
{
    if (v->cli_no_model_arg)
        return false;
    char family[64];
    size_t n = 0;
    while (v->default_model[n] && n + 1 < sizeof(family) &&
           !(v->default_model[n] == '-' && v->default_model[n + 1] >= '0' &&
             v->default_model[n + 1] <= '9')) {
        family[n] = v->default_model[n];
        n++;
    }
    family[n] = '\0';
    if (strncmp(v->default_model, "gpt-6", 5) == 0 &&
        strncmp(model, "gpt-6", 5) != 0)
        return false;
    return strncmp(model, family, n) == 0 &&
           (model[n] == '\0' || model[n] == '-');
}

/* A posted engine must be a registered vendor id; a posted model must be one
 * of that vendor's family (its default model up to the first "-<digit>"), so
 * a claude engine can never be handed a glm model id. Rows without an engine
 * keep the legacy glm dispatch and are not checked. */
static bool dvq_engine_model_ok(const char *engine, const char *model,
                                const char **msg, const char **why,
                                const char **code)
{
    const struct engine_vendor *v;
    if (!engine)
        return true;
    v = dvq_engine_ok(engine) ? engine_by_id(engine) : NULL;
    if (!v) {
        *code = "UNKNOWN_ENGINE";
        *msg = "engine is a registered engine id (glm, glm-cli, claude-haiku, "
               "claude-sonnet, gpt-luna, gpt-sol, gpt-astra, ...)";
        *why = "input.engine not in the engine registry";
        return false;
    }
    if (!model || !model[0] || !v->default_model)
        return true;
    if (dvq_model_in_family(v, model))
        return true;
    *code = "ENGINE_MODEL_MISMATCH";
    *msg = "model does not belong to the named engine";
    *why = "input.model is another engine's model family";
    return false;
}

/* The engine and engine/model pair rules, exposed so the receiver refuses a
 * directive with the queue's own code before anything is queued. */
bool zcl_devagent_engine_model_ok(const char *engine, const char *model,
                                  const char **code)
{
    const char *msg = NULL;
    const char *why = NULL;
    return dvq_engine_model_ok(engine, model, &msg, &why, code);
}

/* attempt, model and the READY-order inputs: each wrong shape refuses with
 * its own message, and nothing is stored. */
static bool dvq_post_scalars(const struct zcl_command_request *req,
                             const char *name, const char *model,
                             const char *engine, long long *attempt,
                             struct dvq_row *r, const char **msg,
                             const char **why, const char **code)
{
    if (json_get(req->input, "attempt") && !dvq_attempt(req, attempt)) {
        *msg = "attempt is an integer attempt number, 1 or more";
        *why = "input.attempt has the wrong shape";
        return false;
    }
    if (model && !dvq_model_ok(model)) {
        *msg = "model is at most 128 model-id characters";
        *why = "input.model misspelled";
        return false;
    }
    if (json_get(req->input, "engine") && !engine) {
        *code = "UNKNOWN_ENGINE";
        *msg = "engine is a registered engine id";
        *why = "input.engine is not a string";
        return false;
    }
    if (!dvq_engine_model_ok(engine, model, msg, why, code))
        return false;
    if (engine)
        (void)snprintf(r->engine, sizeof(r->engine), "%s", engine);
    *msg = "priority is 0..3 and depends_on names another queue row";
    return dvq_post_order(req, name, r, why);
}

static size_t dvq_count_queued(const struct dvq_row *rows, size_t n)
{
    size_t queued = 0;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(rows[i].state, "queued") == 0)
            queued++;
    }
    return queued;
}

/* The live row (queued or running) carrying name, or -1. A name is one
 * run directory, so at most one live row may carry it. */
static long dvq_live_row(const struct dvq_row *rows, size_t n,
                         const char *name, const char *state)
{
    for (size_t i = 0; i < n; i++) {
        if (strcmp(rows[i].name, name) != 0)
            continue;
        if (state ? strcmp(rows[i].state, state) == 0
                  : (strcmp(rows[i].state, "queued") == 0 ||
                     strcmp(rows[i].state, "running") == 0 ||
                     strcmp(rows[i].state, "WAITING_EXTERNAL") == 0))
            return (long)i;
    }
    return -1;
}

/* post admission under the lock: one live row per name, then the queued
 * bound. On refusal code/msg/evidence name why; the ledger is untouched,
 * so the live row keeps its seq and attempt. */
static bool dvq_post_admit(const struct dvq_row *rows, size_t n,
                           const char *name, const char **code,
                           const char **msg, char *evidence, size_t cap)
{
    long at = dvq_live_row(rows, n, name, NULL);
    if (at >= 0) {
        *code = "NAME_IN_FLIGHT";
        *msg = "that name is already queued or running; cancel it or wait "
               "for its outcome before posting it again";
        (void)snprintf(evidence, cap, "seq %lld is %s", rows[at].seq,
                       rows[at].state);
        return false;
    }
    if (dvq_count_queued(rows, n) >= DVQ_QUEUED_MAX) {
        *code = "QUEUE_FULL";
        *msg = "the queue already holds its bound of queued rows; retry "
               "after the worker drains it";
        (void)snprintf(evidence, cap, "%d queued", DVQ_QUEUED_MAX);
        return false;
    }
    return true;
}

static bool dvq_post_check_kind_name(struct zcl_command_reply *reply,
                                     const char *kind, const char *name)
{
    if (!kind || !dvq_kind_ok(kind)) {
        dvq_fail(reply, "BAD_INPUT", "post",
                 "kind is one of leaf|doc|file|fix-gate",
                 "input.kind missing or unknown");
        return false;
    }
    if (!name || !dvq_name_ok(name)) {
        dvq_fail(reply, "BAD_INPUT", "post",
                 "name matches [A-Za-z0-9_.-]{1,64} and is never . or ..",
                 "input.name missing, misspelled, or escaping");
        return false;
    }
    return true;
}

static bool dvq_post_check_group(struct zcl_command_reply *reply,
                                 const char *kind, const char *group)
{
    if (strcmp(kind, "file") == 0 && (!group || !dvq_group_ok(group))) {
        dvq_fail(reply, "BAD_INPUT", "post",
                 "a file unit needs the test group that judges it",
                 "input.group missing or misspelled");
        return false;
    }
    if (group && group[0] && !dvq_group_ok(group)) {
        dvq_fail(reply, "BAD_INPUT", "post",
                 "group is a test group name ([A-Za-z0-9_-], under 64)",
                 "input.group misspelled");
        return false;
    }
    return true;
}

static bool dvq_post_record_unit(const struct zcl_command_request *req,
                                 struct zcl_command_reply *reply,
                                 const struct dvq_dirs *d, const char *kind,
                                 const char *path, const char *brief,
                                 char *brief_abs, size_t brief_cap,
                                 struct dvq_row *r)
{
    if (strcmp(kind, "doc") == 0 || strcmp(kind, "file") == 0) {
        if (!path || !dvq_scope_path_ok(path)) {
            dvq_fail(reply, "BAD_INPUT", "post",
                     "a doc/file unit needs a repo-relative path",
                     "input.path missing, absolute, or escaping");
            return false;
        }
        if (!brief || !dvq_resolve_brief(req, brief, d->root, brief_abs,
                                         brief_cap)) {
            dvq_fail(reply, "BAD_INPUT", "post",
                     "brief is an existing file inside the repo or state dir",
                     "input.brief missing or outside both roots");
            return false;
        }
        if (strlen(brief_abs) >= sizeof(r->brief)) {
            dvq_fail(reply, "BAD_INPUT", "post",
                     "brief path is too long to record",
                     "input.brief over the row budget");
            return false;
        }
        (void)snprintf(r->path, sizeof(r->path), "%s", path);
        (void)snprintf(r->brief, sizeof(r->brief), "%s", brief_abs);
    }
    return true;
}

static void dvq_post_fill_row(struct dvq_row *r, const char *group,
                              const char *model, const char *kind,
                              const char *name, long long attempt)
{
    char ts[64];
    if (group && group[0])
        (void)snprintf(r->group, sizeof(r->group), "%s", group);
    if (model && model[0])
        (void)snprintf(r->model, sizeof(r->model), "%s", model);
    (void)snprintf(r->kind, sizeof(r->kind), "%s", kind);
    (void)snprintf(r->name, sizeof(r->name), "%s", name);
    r->attempt = attempt;
    (void)snprintf(r->state, sizeof(r->state), "queued");
    dvq_now_iso(ts);
    (void)snprintf(r->ts, sizeof(r->ts), "%s", ts);
}

static long long dvq_post_next_seq(const struct dvq_row *rows, size_t nrows)
{
    long long seq = 1;
    for (size_t i = 0; i < nrows; i++) {
        if (rows[i].seq >= seq)
            seq = rows[i].seq + 1;
    }
    return seq;
}

static bool dvq_post_check_admit(struct dvq_row *rows, size_t nrows,
                                 const char *name, int lock,
                                 struct zcl_command_reply *reply)
{
    const char *code = NULL, *msg = NULL;
    char evidence[128];
    if (!dvq_post_admit(rows, nrows, name, &code, &msg, evidence,
                        sizeof(evidence))) {
        dvq_unlock(lock);
        dvq_fail(reply, code, "post", msg, evidence);
        return false;
    }
    return true;
}

static bool dvq_post_append_row(struct zcl_command_reply *reply, int lock,
                                const struct dvq_row *r, const char *qpath,
                                char *line, size_t cap, size_t *len)
{
    if (!dvq_encode_row(r, line, cap, len) ||
        !dvq_append_row(qpath, line, *len)) {
        dvq_unlock(lock);
        dvq_fail(reply, "QUEUE_WRITE_FAILED", "post",
                 "cannot append the queue row", qpath);
        return false;
    }
    return true;
}

static void dvq_post(const struct zcl_command_request *req,
                     struct zcl_command_reply *reply)
{
    struct dvq_dirs d;
    struct dvq_row r;
    struct dvq_row *rows = NULL;
    size_t nrows = 0;
    char qpath[4096 + 32];
    char line[DVQ_LINE_CAP];
    char brief_abs[4096];
    const char *kind, *name, *group, *path, *brief, *model, *engine;
    long long attempt = 1;
    size_t len = 0;
    int lock = -1;
    long long seq = 1;
    if (!req || !req->input) {
        dvq_fail(reply, "BAD_INPUT", "post",
                 "dev.agent.queue post needs kind and name",
                 "request.input was missing");
        return;
    }
    kind = dvq_str(req, "kind");
    name = dvq_str(req, "name");
    if (!dvq_post_check_kind_name(reply, kind, name))
        return;
    if (!dvq_dirs_resolve(&d, true)) {
        dvq_fail(reply, "STATE_DIR_FAILED", "post",
                 "cannot resolve the owner-private state root",
                 "platform_state_root");
        return;
    }
    group = dvq_str(req, "group");
    path = dvq_str(req, "path");
    brief = dvq_str(req, "brief");
    model = dvq_str(req, "model");
    engine = dvq_str(req, "engine");
    memset(&r, 0, sizeof(r));
    {
        const char *msg = NULL, *why = NULL, *code = "BAD_INPUT";
        if (!dvq_post_scalars(req, name, model, engine, &attempt, &r, &msg,
                              &why, &code)) {
            dvq_fail(reply, code, "post", msg, why);
            return;
        }
    }
    if (!dvq_post_check_group(reply, kind, group))
        return;
    if (!dvq_post_record_unit(req, reply, &d, kind, path, brief, brief_abs,
                              sizeof(brief_abs), &r))
        return;
    dvq_post_fill_row(&r, group, model, kind, name, attempt);
    if (snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", d.queue) >=
        (int)sizeof(qpath)) {
        dvq_fail(reply, "QUEUE_WRITE_FAILED", "post",
                 "the queue path does not fit its buffer",
                 "platform_state_root too long");
        return;
    }
    /* The lock covers seq assignment plus the append, so a next rewriting
     * the file cannot drop this row; the critical section is local file
     * IO only, never a run. */
    lock = dvq_lock(d.queue);
    if (lock < 0) {
        dvq_fail(reply, "QUEUE_WRITE_FAILED", "post",
                 "cannot take the queue lock", qpath);
        return;
    }
    if (!dvq_load_rows(&reply->scratch, qpath, &rows, &nrows)) {
        dvq_unlock(lock);
        dvq_fail(reply, "QUEUE_READ_FAILED", "post",
                 "cannot admit the complete queue snapshot", qpath);
        return;
    }
    seq = dvq_post_next_seq(rows, nrows);
    if (!dvq_post_check_admit(rows, nrows, name, lock, reply))
        return;
    r.seq = seq;
    if (!dvq_post_append_row(reply, lock, &r, qpath, line, sizeof(line),
                             &len))
        return;
    dvq_unlock(lock);
    (void)json_push_kv_str(&reply->data, "leaf", DVQ_LEAF);
    (void)json_push_kv_int(&reply->data, "seq", seq);
    (void)json_push_kv_str(&reply->data, "name", name);
    (void)json_push_kv_str(&reply->data, "state", "queued");
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
}

/* ── next: the scheduler step ──────────────────────────────────────────── */

static void dvq_trim(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' ||
                     s[n - 1] == ' ' || s[n - 1] == '\t'))
        s[--n] = '\0';
}

/* Resolve the harness binary: an explicit env override wins, otherwise the
 * standard name is searched on PATH exactly the way execvp would find it.
 * The fake in the acceptance test arrives through PATH. */
static bool dvq_find_harness(char *out, size_t cap)
{
    const char *env = getenv("ZCL_ENGINE_UNIT_BIN");
    const char *path;
    char *save = NULL, *dir;
    char dirs[8192];
    if (env && env[0]) {
        if (strlen(env) >= cap)
            return false;
        memcpy(out, env, strlen(env) + 1);
        return true;
    }
    if (strchr(DVQ_HARNESS_NAME, '/')) {
        if (strlen(DVQ_HARNESS_NAME) >= cap)
            return false;
        memcpy(out, DVQ_HARNESS_NAME, sizeof(DVQ_HARNESS_NAME));
        return true;
    }
    path = getenv("PATH");
    if (!path || !path[0])
        return false;
    if (strlen(path) >= sizeof(dirs))
        return false;
    memcpy(dirs, path, strlen(path) + 1);
    for (dir = strtok_r(dirs, ":", &save); dir;
         dir = strtok_r(NULL, ":", &save)) {
        char cand[4096];
        FILE *probe;
        if (!dir[0] || snprintf(cand, sizeof(cand), "%s/%s", dir,
                                DVQ_HARNESS_NAME) >= (int)sizeof(cand))
            continue;
        probe = fopen(cand, "rb");
        if (!probe)
            continue;
        (void)fclose(probe);
        if (strlen(cand) >= cap)
            return false;
        memcpy(out, cand, strlen(cand) + 1);
        return true;
    }
    return false;
}

static bool dvq_have_systemd(void)
{
    const char *force = getenv("ZCL_QUEUE_DIRECT");
    const char *path;
    char dirs[8192];
    char *save = NULL, *dir;
    if (force && force[0] && strcmp(force, "0") != 0)
        return false;
    path = getenv("PATH");
    if (!path || !path[0])
        return false;
    if (strlen(path) >= sizeof(dirs))
        return false;
    memcpy(dirs, path, strlen(path) + 1);
    for (dir = strtok_r(dirs, ":", &save); dir;
         dir = strtok_r(NULL, ":", &save)) {
        char cand[4096];
        FILE *probe;
        if (!dir[0] || snprintf(cand, sizeof(cand), "%s/systemd-run",
                                dir) >= (int)sizeof(cand))
            continue;
        probe = fopen(cand, "rb");
        if (!probe)
            continue;
        (void)fclose(probe);
        return true;
    }
    return false;
}

/* Warm means <wt>/.eu-warm exists; free means the NB worktree lock holds.
 * On success the lock fd stays open for the caller: the detached child
 * inherits it, so the lock dies with the run, never with this process. */
static bool dvq_try_worktree(const char *wt, int *fd_out)
{
    char warm[4096 + 16], lockp[4096 + 16];
    FILE *probe;
    int fd;
    if (!wt || !wt[0] || !fd_out)
        return false;
    *fd_out = -1;
    if (snprintf(warm, sizeof(warm), "%s/.eu-warm", wt) >= (int)sizeof(warm))
        return false;
    probe = fopen(warm, "rb");
    if (!probe)
        return false;
    (void)fclose(probe);
    if (snprintf(lockp, sizeof(lockp), "%s/.eu-lock", wt) >=
        (int)sizeof(lockp))
        return false;
    fd = open(lockp, O_RDWR | O_CREAT, 0600);
    if (fd < 0)
        return false;
#if !defined(_WIN32)
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        (void)close(fd);
        return false;
    }
#else
    (void)close(fd);
    return false;
#endif
    *fd_out = fd;
    return true;
}

static void dvq_close_wt(int fd)
{
    if (fd >= 0)
        (void)close(fd);
}

/* Whole-file rewrite under the scheduler lock: temp file plus rename, so a
 * concurrent reader never sees a half-written queue. */
static bool dvq_rewrite_rows(const char *queuedir, const char *qpath,
                             const struct dvq_row *rows, size_t n)
{
    char tmp[4096 + 32];
    FILE *f;
    char line[DVQ_LINE_CAP];
    size_t len = 0;
    if (!queuedir || !qpath || (!rows && n > 0))
        return false;
    if (snprintf(tmp, sizeof(tmp), "%s/queue.jsonl.tmp", queuedir) >=
        (int)sizeof(tmp))
        return false;
    f = fopen(tmp, "wb");
    if (!f)
        return false;
    for (size_t i = 0; i < n; i++) {
        if (!dvq_encode_row(&rows[i], line, sizeof(line), &len) ||
            (len > 0 && fwrite(line, 1, len, f) != len)) {
            (void)fclose(f);
            return false;
        }
    }
    if (fclose(f) != 0)
        return false;
    return rename(tmp, qpath) == 0;
}

static bool dvq_snippet(const char *path, char *out, size_t cap)
{
    size_t n = 0;
    if (!path || !out || cap == 0)
        return false;
    out[0] = '\0';
    if (!dvq_read_file(path, out, cap < DVQ_SNIPPET_CAP ? cap : DVQ_SNIPPET_CAP,
                       &n))
        return false;
    out[n] = '\0';
    return true;
}

/* Append one bounded source file to the task, skipping it when absent: the
 * pool worktrees in tests are fixtures without real sources. */
static bool dvq_task_cat(struct zcl_frame *fr, char *task, size_t cap, size_t *used,
                         const char *title, const char *path)
{
    char *snippet;
    int w;
    size_t room;
    if (!task || !used || !title || !path)
        return false;
    snippet = (char *)zcl_frame_alloc(fr, DVQ_SNIPPET_CAP, "devagent.queue.snippet");
    if (!snippet)
        return false;
    if (!dvq_snippet(path, snippet, DVQ_SNIPPET_CAP))
        return true;
    room = cap > *used ? cap - *used : 0;
    w = snprintf(task + *used, room, "\n=== %s: %s ===\n%s", title, path,
                 snippet);
    if (w <= 0 || (size_t)w >= room)
        return false;
    *used += (size_t)w;
    return true;
}

/* Compose the task file the harness will execute, mirroring the interim
 * dispatch scripts: the contract stub plus pinned test for leaf-shaped
 * units, the brief for doc/file units, and the previous gate tail on a
 * retry. Missing sources are skipped, never fatal. */
static bool dvq_task_prev(struct zcl_frame *fr, char *task, size_t cap, size_t *used,
                          const char *prevdir);

static int dvq_compose_header(const struct dvq_row *r, char *task, size_t cap)
{
    bool doc;
    int w;
    doc = strcmp(r->kind, "doc") == 0;
    if (doc)
        w = snprintf(task, cap, "kind: doc-claim\n\nONE FILE. Emit exactly "
                                "one envelope: the COMPLETE contents of %s. "
                                "No other file.\n",
                     r->path);
    else if (strcmp(r->kind, "file") == 0)
        w = snprintf(task, cap, "kind: fix-gate\n\nONE FILE. Emit exactly "
                                "one envelope: the COMPLETE new contents of "
                                "%s. Do not emit any other file.\n",
                     r->path);
    else
        w = snprintf(task, cap, "kind: fix-gate\n\nONE FILE. Emit exactly "
                                "one envelope: the COMPLETE new contents of "
                                "tools/command/native_devagent_%s.c. Do not "
                                "emit any other file. The test "
                                "tests/harness/src/test_devagent_%s.c is "
                                "the acceptance bar and is read-only.\n",
                     r->name, r->name);
    return w;
}

static bool dvq_compose_leaf(struct zcl_frame *fr, const struct dvq_row *r, const char *wt,
                             const char *enginedir, char *task, size_t cap,
                             size_t *used)
{
    char cur[4096 + 64], tst[4096 + 64], prev[4096 + 64];
    (void)snprintf(cur, sizeof(cur),
                   "%s/tools/command/native_devagent_%s.c", wt, r->name);
    (void)snprintf(tst, sizeof(tst),
                   "%s/tests/harness/src/test_devagent_%s.c", wt, r->name);
    if (!dvq_task_cat(fr, task, cap, used, "CURRENT", cur))
        return false;
    if (!dvq_task_cat(fr, task, cap, used, "ACCEPTANCE TEST (read-only)", tst))
        return false;
    if (r->attempt > 1) {
        (void)snprintf(prev, sizeof(prev), "%s/%s/a%lld", enginedir,
                       r->name, r->attempt - 1);
        if (!dvq_task_prev(fr, task, cap, used, prev))
            return false;
    }
    return true;
}

static bool dvq_compose_brief(struct zcl_frame *fr, const struct dvq_row *r, char *task,
                              size_t cap, size_t *used)
{
    char line[512];
    if (r->group[0]) {
        (void)snprintf(line, sizeof(line), "group: %s\n", r->group);
        if (*used + strlen(line) >= cap)
            return false;
        memcpy(task + *used, line, strlen(line) + 1);
        *used += strlen(line);
    }
    if (!dvq_task_cat(fr, task, cap, used, "BRIEF", r->brief))
        return false;
    return true;
}

static bool dvq_compose_task(struct zcl_frame *fr, const struct dvq_row *r, const char *wt,
                             const char *st, const char *enginedir,
                             char *task, size_t cap, size_t *used_out)
{
    size_t used = 0;
    int w;
    if (!r || !wt || !st || !enginedir || !task || cap == 0 || !used_out)
        return false;
    (void)st;
    w = dvq_compose_header(r, task, cap);
    if (w <= 0 || (size_t)w >= cap)
        return false;
    used = (size_t)w;
    if (strcmp(r->kind, "leaf") == 0 || strcmp(r->kind, "fix-gate") == 0) {
        if (!dvq_compose_leaf(fr, r, wt, enginedir, task, cap, &used))
            return false;
    } else {
        if (!dvq_compose_brief(fr, r, task, cap, &used))
            return false;
    }
    *used_out = used;
    return true;
}

static bool dvq_task_line_hit(const char *line, const char *const *needles,
                              size_t count)
{
    char lower[512];
    size_t k;
    for (k = 0; k < sizeof(lower) - 1 && line[k]; k++)
        lower[k] = (char)tolower((unsigned char)line[k]);
    lower[k] = '\0';
    for (size_t i = 0; i < count; i++) {
        if (strstr(lower, needles[i]))
            return true;
    }
    return false;
}

static void dvq_task_emit_prev(char *task, size_t cap, size_t *used,
                               char **kept, size_t nkept)
{
    size_t room;
    int w;
    room = cap > *used ? cap - *used : 0;
    w = snprintf(task + *used, room,
                 "\n=== PREVIOUS ATTEMPT: GATE OUTPUT "
                 "(fix exactly these) ===\n");
    if (w > 0 && (size_t)w < room) {
        *used += (size_t)w;
        for (size_t i = 0; i < nkept; i++) {
            room = cap > *used ? cap - *used : 0;
            w = snprintf(task + *used, room, "%s\n", kept[i]);
            if (w <= 0 || (size_t)w >= room)
                break;
            *used += (size_t)w;
        }
    }
}

/* Previous-attempt gate tail, the way the interim shell greps it: lines
 * naming an error, failure, or verdict, newest last, at most 30. */
static bool dvq_task_prev(struct zcl_frame *fr, char *task, size_t cap, size_t *used,
                          const char *prevdir)
{
    static const char *const needles[] = {
        "error", "fail", "assert", "warning", "undefined", "suite verdict",
    };
    char runout[4096 + 16], gates[4096 + 16];
    char *text;
    const char *src = NULL;
    char *kept[30];
    size_t nkept = 0;
    if (!task || !used || !prevdir)
        return false;
    (void)snprintf(runout, sizeof(runout), "%s/run.out", prevdir);
    (void)snprintf(gates, sizeof(gates), "%s/gates.log", prevdir);
    text = (char *)zcl_frame_alloc(fr, DVQ_SNIPPET_CAP, "devagent.queue.snippet");
    if (!text)
        return false;
    if (dvq_read_file(gates, text, DVQ_SNIPPET_CAP, NULL))
        src = text;
    else if (dvq_read_file(runout, text, DVQ_SNIPPET_CAP, NULL))
        src = text;
    if (src) {
        char *save = NULL, *line;
        char *copy = text;
        for (line = strtok_r(copy, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
            if (!dvq_task_line_hit(line, needles,
                                   sizeof(needles) / sizeof(needles[0])))
                continue;
            if (nkept == sizeof(kept) / sizeof(kept[0])) {
                for (size_t i = 1; i < nkept; i++)
                    kept[i - 1] = kept[i];
                nkept--;
            }
            kept[nkept++] = line;
        }
        dvq_task_emit_prev(task, cap, used, kept, nkept);
    }
    return true;
}

/* Pool census for the no_free_worktree detail: entries listed, entries
 * warm. All local stats, never a launch. */
/* One count that may not exist. `why` non-NULL means the measurement was
 * never taken, and the key is pushed as null rather than as the zero the
 * out-param still holds. */
static bool dvq_push_count(struct json_value *obj, const char *key,
                           long long value, const char *why)
{
    struct json_value nv;
    bool ok;
    if (!why)
        return json_push_kv_int(obj, key, value);
    json_init(&nv);
    json_set_null(&nv);
    ok = json_push_kv(obj, key, &nv);
    json_free(&nv);
    return ok;
}

/* ── the pool is measured, or it is UNMEASURED: never a zero ──────────────
 *
 * pool.txt is the operator's list of warm worktree directories. A host that
 * has never been given one has an UNMEASURED pool, which is a different fact
 * from a pool measured to be empty, and reporting 0 for it is how a caller
 * concludes "no capacity" about a number nobody ever took.
 *
 * These reasons say which it is. NULL means the file was read and the counts
 * below it are real. fleet.steer.brief used to re-derive this by stat()ing
 * pool.txt itself, because this leaf's zero could not be trusted; it now
 * reads the answer from here, so the decision lives once, in the leaf that
 * owns the queue's state. */
#define DVQ_POOL_ABSENT \
    "no pool.txt on this host: the worktree pool is not listed here, so its " \
    "size is unknown, which is not the same as empty"
#define DVQ_POOL_UNREADABLE \
    "pool.txt exists but could not be read within its 64 KiB bound"
#define DVQ_POOL_NOMEM "the pool buffer could not be allocated"

/* NULL when `poolpath` was read into `text` (caller frees it), else the
 * reason it could not be, with `text` already freed and set to NULL. */
static const char *dvq_pool_text(struct zcl_frame *fr, const char *poolpath, char **text)
{
    struct stat st;
    *text = (char *)zcl_frame_alloc(fr, DVQ_POOL_CAP, "devagent.queue.pool");
    if (!*text)
        return DVQ_POOL_NOMEM;
    if (!poolpath || stat(poolpath, &st) != 0 || !S_ISREG(st.st_mode)) {
        *text = NULL;
        return DVQ_POOL_ABSENT;
    }
    if (!dvq_read_file(poolpath, *text, DVQ_POOL_CAP, NULL)) {
        *text = NULL;
        return DVQ_POOL_UNREADABLE;
    }
    return NULL;
}

/* ── the five states a worktree pool can be in ─────────────────────────────
 *
 * "no free worktree" is not one fact, it is five, and an operator who cannot
 * tell them apart cannot act on any of them:
 *
 *   inventory missing      nobody listed a pool here            UNMEASURED
 *   inventory empty        the list was read and holds nothing  measured 0
 *   entry missing          listed, but the directory is gone    stale list
 *   entry not warm         directory present, no .eu-warm       not prepared
 *   entry claimed          warm, but its lock is held now       in use
 *
 * Every count below is reported, and `blocked` names the ONE reason dispatch
 * is impossible, from a closed vocabulary, so "idle" can never stand in for
 * "cannot dispatch". warm == free + claimed always holds, which is what lets
 * a caller check the census against itself. */
struct dvq_pool_census {
    long long total;    /* non-blank lines in pool.txt */
    long long warm;     /* of those, carrying .eu-warm */
    long long free;     /* of the warm, lock acquirable right now */
    long long claimed;  /* of the warm, unavailable right now */
    long long missing;  /* listed, but no such directory */
    long long not_warm; /* directory present, no .eu-warm marker */
    const char *reason;  /* why unmeasured; NULL when the counts are real */
    const char *blocked; /* why dispatch is impossible; "" when it is not */
};

/* Dispatch is impossible for exactly one reason at a time; this is it. */
#define DVQ_BLOCK_UNMEASURED "pool-unmeasured"
#define DVQ_BLOCK_EMPTY "pool-empty"
#define DVQ_BLOCK_NO_WARM "pool-no-warm-entry"
#define DVQ_BLOCK_ALL_CLAIMED "pool-all-claimed"

/* Classify ONE listed entry into the census. Split out so the loop stays
 * flat and each state is decided in one place. */
static void dvq_pool_entry(const char *dir, struct dvq_pool_census *c)
{
    char probe[4096 + 16], lockp[4096 + 16];
    struct stat st;
    FILE *f;
    int fd;
    c->total++;
    if (snprintf(probe, sizeof(probe), "%s/.eu-warm", dir) >=
            (int)sizeof(probe) ||
        snprintf(lockp, sizeof(lockp), "%s/.eu-lock", dir) >=
            (int)sizeof(lockp)) {
        c->missing++; /* a path this box cannot even name is not usable */
        return;
    }
    /* A listed directory that is gone is a STALE LIST, not an unprepared
     * worktree: the operator's inventory names something that no longer
     * exists, and saying "not warm" about it would hide that. */
    if (stat(dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        c->missing++;
        return;
    }
    f = fopen(probe, "rb");
    if (!f) {
        c->not_warm++;
        return;
    }
    (void)fclose(f);
    c->warm++;
    fd = open(lockp, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        c->reason = "pool-lock-unreadable";
        return;
    }
#if !defined(_WIN32)
    if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
        (void)flock(fd, LOCK_UN);
        c->free++;
    } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
        c->claimed++;
    } else {
        c->reason = "pool-lock-unreadable";
    }
#else
    c->free++;
#endif
    (void)close(fd);
}

/* The one blocked reason, decided after the counts are in. */
static const char *dvq_pool_blocked(const struct dvq_pool_census *c)
{
    if (c->reason)
        return DVQ_BLOCK_UNMEASURED;
    if (c->total == 0)
        return DVQ_BLOCK_EMPTY;
    if (c->warm == 0)
        return DVQ_BLOCK_NO_WARM;
    if (c->free == 0)
        return DVQ_BLOCK_ALL_CLAIMED;
    return "";
}

/* Read pool.txt once and classify every entry. Never fabricates a zero: an
 * unreadable inventory sets reason and leaves every count at 0 with
 * known:false carrying that distinction to the caller. */
static void dvq_pool_take(struct zcl_frame *fr, const char *poolpath,
                          struct dvq_pool_census *c)
{
    char *text;
    char *save = NULL, *line;
    memset(c, 0, sizeof(*c));
    c->reason = dvq_pool_text(fr, poolpath, &text);
    if (c->reason) {
        c->blocked = dvq_pool_blocked(c);
        return;
    }
    for (line = strtok_r(text, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        dvq_trim(line);
        if (line[0])
            dvq_pool_entry(line, c);
    }
    c->blocked = dvq_pool_blocked(c);
}

/* Resolve the dev binary the harness gates through, the way the interim
 * dispatch scripts always set ZCL_Z23_BIN: an operator override wins,
 * otherwise the primed binary inside the worktree that will run the unit.
 * Unset means inherit and let the harness fall back on its own rules. */
static bool dvq_z23_bin(const char *wt, char *out, size_t cap)
{
    const char *env = getenv("ZCL_Z23_BIN");
    char cand[4096 + 32];
    if (env && env[0]) {
        if (strlen(env) >= cap)
            return false;
        memcpy(out, env, strlen(env) + 1);
        return true;
    }
    if (!wt || !wt[0])
        return false;
    if (snprintf(cand, sizeof(cand), "%s/build/bin/z23-dev", wt) >=
        (int)sizeof(cand))
        return false;
#if defined(_WIN32)
    {
        FILE *probe = fopen(cand, "rb");
        if (!probe)
            return false;
        (void)fclose(probe);
    }
#else
    if (access(cand, X_OK) != 0)
        return false;
#endif
    if (strlen(cand) >= cap)
        return false;
    memcpy(out, cand, strlen(cand) + 1);
    return true;
}

/* Sanitize a queue name into a systemd unit fragment. */
static void dvq_unit_frag(const char *in, char *out, size_t cap)
{
    size_t used = 0;
    if (!in || !out || cap == 0)
        return;
    for (const char *p = in; *p && used + 1 < cap; p++) {
        bool ok = (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
                  (*p >= '0' && *p <= '9') || *p == '_' || *p == '-';
        out[used++] = ok ? *p : '_';
    }
    out[used] = '\0';
}

/* Roll a failed launch back to queued: the row was marked running before
 * the spawn, and a row for a run that never started must not read busy.
 * A complete action on scratch: it takes a mark, and the whole queue it
 * read is handed back before it returns. */
static void dvq_unmark(struct zcl_frame *fr, const char *queuedir,
                       const char *qpath, long long seq)
{
    struct zcl_frame_mark m;
    struct dvq_row *rows = NULL;
    size_t n = 0;
    int lock;
    if (!queuedir || !qpath)
        return;
    lock = dvq_lock(queuedir);
    if (lock < 0)
        return;
    m = zcl_frame_mark(fr);
    if (dvq_load_rows(fr, qpath, &rows, &n)) {
        for (size_t i = 0; i < n; i++) {
            if (rows[i].seq == seq &&
                strcmp(rows[i].state, "running") == 0) {
                (void)snprintf(rows[i].state, sizeof(rows[i].state),
                               "queued");
                rows[i].worktree[0] = '\0';
                rows[i].pid_or_unit[0] = '\0';
                rows[i].started = 0;
                dvq_clear_owner(&rows[i]);
            }
        }
        (void)dvq_rewrite_rows(queuedir, qpath, rows, n);
    }
    zcl_frame_release_to(fr, m);
    dvq_unlock(lock);
}

/* ── model-worker claim ──────────────────────────────────────────────────
 * next dispatches to the flash-unit harness (worktree pool, detached
 * spawn). A resident model worker is the other dispatch arm on the same
 * ledger: claim takes the oldest queued row, marks it running WITHOUT a
 * worktree or a spawn, and persists claim.json in the run dir BEFORE
 * returning, so no model submission can precede the persisted claim. A
 * name the closed predicate already completed is refused with
 * CLAIM_COMPLETED: a restarted worker inspects outcomes first and never
 * duplicates finished work. Queued cancel still prevents claim (the row
 * is gone); running rows stay their worker's business. */

/* One outcome line completes name when it names it with a pass verdict
 * and a clean exit. Malformed lines never complete. */
static bool dvq_outcome_line_completed(const char *line, const char *name)
{
    char lname[80];
    char verdict[128];
    long long rc = -1;
    if (!line || !name)
        return false;
    if (!dvq_line_str(line, "name", lname, sizeof(lname)))
        return false;
    if (strcmp(lname, name) != 0)
        return false;
    if (!dvq_line_str(line, "verdict", verdict, sizeof(verdict)))
        return false;
    if (!dvq_line_int(line, "rc", &rc))
        return false;
    return zcl_devagent_closed_pass(verdict, rc);
}

/* True when any outcome row completes name. A missing outcomes file
 * completes nothing. The outcomes are read into scratch the function
 * owns: the answer is a bool, so the 1 MiB closes with the call and a
 * queue of any size is gated on one buffer. */
static bool dvq_name_completed(struct zcl_frame *fr, const char *opath,
                               const char *name)
{
    struct zcl_frame_mark m;
    char *text;
    char *save = NULL, *line;
    bool done = false;
    if (!opath || !name)
        return false;
    m = zcl_frame_mark(fr);
    text = (char *)zcl_frame_alloc(fr, DVQ_FILE_CAP, "devagent.queue.claim");
    if (text && dvq_read_file(opath, text, DVQ_FILE_CAP, NULL)) {
        for (line = strtok_r(text, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
            if (dvq_outcome_line_completed(line, name)) {
                done = true;
                break;
            }
        }
    }
    zcl_frame_release_to(fr, m);
    return done;
}

/* ── the current dependency attempt ──────────────────────────────────────
 * A prerequisite may own several attempts: a failed run, a retry queued
 * behind it, a late result for an older attempt. Only the CURRENT attempt
 * decides, derived from the ledger and outcomes alone: the highest attempt
 * any live row or outcome row carries, where a live row at or above the
 * newest outcome means that attempt is still pending. The dependency is
 * met only when the newest outcome is a closed pass and no newer attempt
 * is live, so an older or out-of-order PASS never unlocks a dependent. */
struct dvq_dep {
    const char *state; /* passed | terminal | queued | running | absent */
    long long attempt; /* 0 when absent */
    char verdict[128]; /* the current attempt's verdict, "" when none */
};

/* The newest outcome for name: its highest attempt, and the last line at
 * that attempt. attempt stays 0 when no outcome names it. The outcomes
 * are read into scratch the function owns; the answer is copied into the
 * caller's storage, so the 1 MiB closes with the call. */
static void dvq_dep_outcome(struct zcl_frame *fr, const char *opath,
                            const char *name, long long *attempt,
                            char *verdict, size_t cap, long long *rc)
{
    struct zcl_frame_mark m;
    char *text;
    char *save = NULL, *line;
    m = zcl_frame_mark(fr);
    text = (char *)zcl_frame_alloc(fr, DVQ_FILE_CAP, "devagent.queue.dep");
    if (!text) {
        zcl_frame_release_to(fr, m);
        return;
    }
    if (!dvq_read_file(opath, text, DVQ_FILE_CAP, NULL))
        text[0] = '\0';
    for (line = strtok_r(text, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char lname[80];
        long long at = 0, lrc = -1;
        if (!dvq_line_str(line, "name", lname, sizeof(lname)) ||
            strcmp(lname, name) != 0 ||
            !dvq_line_int(line, "attempt", &at) || at < *attempt)
            continue;
        *attempt = at;
        verdict[0] = '\0';
        (void)dvq_line_str(line, "verdict", verdict, cap);
        *rc = dvq_line_int(line, "rc", &lrc) ? lrc : -1;
    }
    zcl_frame_release_to(fr, m);
}

/* The live row (queued or running) with the highest attempt for name. */
static long dvq_live_newest(const struct dvq_row *rows, size_t n,
                            const char *name)
{
    long best = -1;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(rows[i].name, name) != 0 ||
            (strcmp(rows[i].state, "queued") != 0 &&
             strcmp(rows[i].state, "running") != 0))
            continue;
        if (best < 0 || rows[i].attempt > rows[best].attempt)
            best = (long)i;
    }
    return best;
}

static void dvq_dep_eval(struct zcl_frame *fr, const struct dvq_row *rows,
                         size_t n, const char *opath, const char *dep,
                         struct dvq_dep *out)
{
    long long rc = -1;
    long live = dvq_live_newest(rows, n, dep);
    out->attempt = 0;
    out->verdict[0] = '\0';
    dvq_dep_outcome(fr, opath, dep, &out->attempt, out->verdict,
                    sizeof(out->verdict), &rc);
    if (live >= 0 && rows[live].attempt >= out->attempt) {
        out->state = strcmp(rows[live].state, "running") == 0 ? "running"
                                                              : "queued";
        out->attempt = rows[live].attempt;
        out->verdict[0] = '\0';
        return;
    }
    if (out->attempt == 0) {
        out->state = "absent";
        return;
    }
    out->state = zcl_devagent_closed_pass(out->verdict, rc) ? "passed"
                                                            : "terminal";
}

/* The gates a queued row must clear to be READY, shared by the picker and
 * status so the two can never disagree: its dependency's current attempt
 * passed, and no row with its own name is already running (a ledger
 * written before post refused duplicates can still carry one). On false,
 * *ref names what holds it and dep says in what state. */
static bool dvq_row_gate(struct zcl_frame *fr, const struct dvq_row *rows,
                         size_t n, size_t i, const char *opath,
                         struct dvq_dep *dep, const char **ref)
{
    const struct dvq_row *r = &rows[i];
    long run;
    *ref = NULL;
    if (r->depends_on[0]) {
        dvq_dep_eval(fr, rows, n, opath, r->depends_on, dep);
        if (strcmp(dep->state, "passed") != 0) {
            *ref = r->depends_on;
            return false;
        }
    }
    run = dvq_live_row(rows, n, r->name, "running");
    if (run < 0)
        return true;
    dep->state = "running";
    dep->attempt = rows[run].attempt;
    dep->verdict[0] = '\0';
    *ref = r->name;
    return false;
}

/* THE READY PICK, shared by claim and next: the queued row with the
 * lowest (priority, seq) that clears dvq_row_gate. With
 * skip_done, a row whose own name already completed is passed over and
 * named in done_name. Returns the row index, or -1 when nothing is READY. */
static long dvq_pick_ready(struct zcl_frame *fr, const struct dvq_row *rows,
                           size_t n, const char *opath, bool skip_done,
                           char *done_name)
{
    long best = -1;
    struct dvq_dep dep;
    const char *ref;
    for (size_t i = 0; i < n; i++) {
        const struct dvq_row *r = &rows[i];
        if (strcmp(r->state, "queued") != 0)
            continue;
        if (best >= 0 && (r->priority > rows[best].priority ||
                          (r->priority == rows[best].priority &&
                           r->seq > rows[best].seq)))
            continue;
        if (skip_done && dvq_name_completed(fr, opath, r->name)) {
            (void)snprintf(done_name, 80, "%s", r->name);
            continue;
        }
        /* Dependency met on its current attempt, and a name already
         * running is never handed out twice. */
        if (!dvq_row_gate(fr, rows, n, i, opath, &dep, &ref))
            continue;
        best = (long)i;
    }
    return best;
}

/* rundir ends "/<name>/a<attempt>": create the name dir, then the run. */
static bool dvq_claim_mkdir(const char *rundir)
{
    char namedir[4096 + 80];
    char *slash;
    if (!rundir)
        return false;
    if (snprintf(namedir, sizeof(namedir), "%s", rundir) >=
        (int)sizeof(namedir))
        return false;
    slash = strrchr(namedir, '/');
    if (!slash)
        return false;
    *slash = '\0';
    return dvq_mkdir_one(namedir) && dvq_mkdir_one(rundir);
}

/* All four claim.json strings escaped for the row. */
static bool dvq_claim_escape(const char *worker, const char *session,
                             const char *model, const char *name,
                             char *eworker, char *esession, char *emodel,
                             char *ename)
{
    if (!dvq_escape(worker, eworker, 128) ||
        !dvq_escape(session, esession, 128) ||
        !dvq_escape(name, ename, 160))
        return false;
    if (model && model[0])
        return dvq_escape(model, emodel, 320);
    emodel[0] = '\0';
    return true;
}

/* Claim identity persisted before any model submission may happen: the
 * run dir plus claim.json naming the exact row, worker, and session with
 * submitted:false. False when the disk refuses. */
static bool dvq_claim_write(const char *rundir, const struct dvq_row *pick,
                            const char *worker, const char *session,
                            const char *model, const char *ts)
{
    char cpath[4096 + 96], line[2048];
    char eworker[128], esession[128], emodel[320], ename[160];
    int w;
    if (!rundir || !pick || !worker || !session || !ts)
        return false;
    if (!dvq_claim_mkdir(rundir))
        return false;
    if (!dvq_claim_escape(worker, session, model, pick->name, eworker,
                          esession, emodel, ename))
        return false;
    if (snprintf(cpath, sizeof(cpath), "%s/claim.json", rundir) >=
        (int)sizeof(cpath))
        return false;
    w = snprintf(line, sizeof(line),
                 "{\"name\":\"%s\",\"attempt\":%lld,\"seq\":%lld,"
                 "\"worker\":\"%s\",\"session\":\"%s\",\"model\":\"%s\","
                 "\"ts\":\"%s\",\"submitted\":false}\n",
                 ename, pick->attempt, pick->seq, eworker, esession,
                 emodel, ts);
    if (w <= 0 || (size_t)w >= sizeof(line))
        return false;
    return dvq_write_file(cpath, line, (size_t)w);
}

/* One short claimant name: 1-48 of [A-Za-z0-9_.-], never . or .. . */
static bool dvq_claim_name(const char *value, const char *which,
                           const char *missing_evidence,
                           struct zcl_command_reply *reply)
{
    char msg[96];
    if (!value || strlen(value) == 0 || strlen(value) > 48 ||
        !dvq_name_ok(value)) {
        (void)snprintf(msg, sizeof(msg),
                       "%s is 1-48 of [A-Za-z0-9_.-]", which);
        dvq_fail(reply, "BAD_INPUT", "claim", msg, missing_evidence);
        return false;
    }
    return true;
}

/* Claim inputs: the resident worker and this run, both short names so
 * pid_or_unit ("worker:<worker>/<session>") stays inside 128 bytes. */
static bool dvq_claim_args(const struct zcl_command_request *req,
                           struct zcl_command_reply *reply,
                           const char **worker, const char **session,
                           const char **model)
{
    if (!req || !req->input || !worker || !session || !model) {
        dvq_fail(reply, "BAD_INPUT", "claim",
                 "dev.agent.queue claim needs worker and session",
                 "request.input was missing");
        return false;
    }
    *worker = dvq_str(req, "worker");
    *session = dvq_str(req, "session");
    if (!dvq_claim_name(*worker, "worker",
                        "input.worker missing, misspelled, or too long",
                        reply))
        return false;
    if (!dvq_claim_name(*session, "session",
                        "input.session missing, misspelled, or too long",
                        reply))
        return false;
    *model = dvq_str(req, "model");
    if (*model && (*model)[0] && !dvq_model_ok(*model)) {
        dvq_fail(reply, "BAD_INPUT", "claim",
                 "model is at most 128 model-id characters",
                 "input.model misspelled");
        return false;
    }
    if (!*model)
        *model = "";
    return true;
}

/* owner, trust, and proof are parties outside this queue. A row that
 * names one is not runnable work and must not become the active job. */
static bool dvq_external_dependency(const char *dep)
{
    return dep && (strcmp(dep, "owner") == 0 || strcmp(dep, "trust") == 0 ||
                   strcmp(dep, "proof") == 0);
}

/* Durable dependency packet beside the ledger. The row's own state is
 * WAITING_EXTERNAL; this file is the packet a later beat can name. */
static bool dvq_park_external(const char *queuedir, struct dvq_row *r)
{
    char dir[4096 + 8];
    char path[4096 + 96];
    char body[256];
    int n;
    if (!queuedir || !r || !dvq_external_dependency(r->depends_on))
        return false;
    if (snprintf(dir, sizeof(dir), "%s/wait", queuedir) >= (int)sizeof(dir))
        return false;
    if (!dvq_mkdir_one(dir))
        return false;
    if (snprintf(path, sizeof(path), "%s/%s.json", dir, r->name) >=
        (int)sizeof(path))
        return false;
    n = snprintf(body, sizeof(body),
                 "{\"name\":\"%s\",\"wait\":\"%s\",\"state\":\"WAITING_EXTERNAL\","
                 "\"seq\":%lld}\n",
                 r->name, r->depends_on, r->seq);
    if (n <= 0 || (size_t)n >= sizeof(body))
        return false;
    if (!dvq_write_file(path, body, (size_t)n))
        return false;
    (void)snprintf(r->state, sizeof(r->state), "WAITING_EXTERNAL");
    r->pid_or_unit[0] = '\0';
    dvq_clear_owner(r);
    return true;
}

/* Park every queued external wait before the ready pick. Returns the
 * number parked, or -1 when a packet could not be written. */
static int dvq_park_waiting(const char *queuedir, struct dvq_row *rows,
                            size_t n)
{
    int parked = 0;
    size_t i;
    for (i = 0; i < n; i++) {
        if (strcmp(rows[i].state, "queued") != 0)
            continue;
        if (!dvq_external_dependency(rows[i].depends_on))
            continue;
        if (!dvq_park_external(queuedir, &rows[i]))
            return -1;
        parked++;
    }
    return parked;
}

/* Oldest unfinished row, skipping names the closed predicate already
 * completed. An owner/trust/proof wait is parked as WAITING_EXTERNAL
 * first, so the pick is a different runnable row. Marks that pick
 * running under the lock. Returns 1 with the pick, 0 with done_name
 * when only finished work waits, -1 refused. */
static int dvq_claim_take(const struct dvq_dirs *d, const char *qpath,
                          const char *opath, const char *worker,
                          const char *session, struct dvq_row *pick,
                          char *done_name,
                          struct zcl_command_reply *reply)
{
    struct dvq_row *rows = NULL;
    size_t nrows = 0;
    bool have_pick = false;
    int lock = -1;
    int rc = -1;
    lock = dvq_lock(d->queue);
    if (lock < 0) {
        dvq_fail(reply, "QUEUE_READ_FAILED", "claim",
                 "cannot take the queue lock", qpath);
        return -1;
    }
    if (!dvq_load_rows(&reply->scratch, qpath, &rows, &nrows)) {
        dvq_unlock(lock);
        dvq_fail(reply, "QUEUE_READ_FAILED", "claim",
                 "cannot read the queue file", qpath);
        return -1;
    }
    {
        int parked = dvq_park_waiting(d->queue, rows, nrows);
        if (parked < 0) {
            dvq_unlock(lock);
            dvq_fail(reply, "QUEUE_WRITE_FAILED", "claim",
                     "cannot persist an external wait", qpath);
            return -1;
        }
        if (parked > 0 && !dvq_rewrite_rows(d->queue, qpath, rows, nrows)) {
            dvq_unlock(lock);
            dvq_fail(reply, "QUEUE_WRITE_FAILED", "claim",
                     "cannot record WAITING_EXTERNAL", qpath);
            return -1;
        }
    }
    {
        long at = dvq_pick_ready(&reply->scratch, rows, nrows, opath, true,
                                 done_name);
        if (at >= 0) {
            *pick = rows[at];
            have_pick = true;
        }
    }
    if (!have_pick) {
        dvq_unlock(lock);
        if (done_name[0]) {
            dvq_fail(reply, "CLAIM_COMPLETED", "claim",
                     "that name already completed under the closed predicate",
                     done_name);
            return -1;
        }
        (void)json_push_kv_str(&reply->data, "leaf", DVQ_LEAF);
        (void)json_push_kv_str(&reply->data, "state", "empty");
        reply->status = ZCL_COMMAND_STATUS_PASSED;
        reply->exit_code = 0;
        return 0;
    }
    pick->worktree[0] = '\0';
    (void)snprintf(pick->pid_or_unit, sizeof(pick->pid_or_unit),
                   "worker:%s/%s", worker, session);
    pick->started = (long long)platform_time_wall_unix();
    dvq_stamp_owner(pick);
    (void)snprintf(pick->state, sizeof(pick->state), "running");
    for (size_t i = 0; i < nrows; i++) {
        if (rows[i].seq == pick->seq) {
            rows[i] = *pick;
            break;
        }
    }
    rc = dvq_rewrite_rows(d->queue, qpath, rows, nrows) ? 1 : -1;
    dvq_unlock(lock);
    if (rc < 0) {
        dvq_fail(reply, "QUEUE_WRITE_FAILED", "claim",
                 "cannot mark the row running", qpath);
        return -1;
    }
    return 1;
}

static void dvq_claim(const struct zcl_command_request *req,
                      struct zcl_command_reply *reply)
{
    struct dvq_dirs d;
    struct dvq_row pick;
    char qpath[4096 + 32], opath[4096 + 32], rundir[4096 + 128];
    char done_name[80];
    char ts[64];
    const char *worker, *session, *model;
    int taken;
    done_name[0] = '\0';
    if (!dvq_claim_args(req, reply, &worker, &session, &model))
        return;
    if (!dvq_dirs_resolve(&d, true)) {
        dvq_fail(reply, "STATE_DIR_FAILED", "claim",
                 "cannot resolve the owner-private state root",
                 "platform_state_root");
        return;
    }
    if (snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", d.queue) >=
        (int)sizeof(qpath) ||
        snprintf(opath, sizeof(opath), "%s/outcomes.jsonl", d.queue) >=
        (int)sizeof(opath)) {
        dvq_fail(reply, "QUEUE_READ_FAILED", "claim",
                 "the queue paths do not fit their buffers",
                 "platform_state_root too long");
        return;
    }
    /* Finished work is never duplicated: outcomes first, before the pick. */
    taken = dvq_claim_take(&d, qpath, opath, worker, session, &pick,
                           done_name, reply);
    if (taken != 1)
        return;
    /* The row is durable now; everything below can fail back to queued. */
    if (snprintf(rundir, sizeof(rundir), "%s/%s/a%lld", d.engine,
                 pick.name, pick.attempt) >= (int)sizeof(rundir)) {
        dvq_unmark(&reply->scratch, d.queue, qpath, pick.seq);
        dvq_fail(reply, "DISPATCH_FAILED", "claim",
                 "the run path does not fit its buffer",
                 "platform_state_root too long");
        return;
    }
    dvq_now_iso(ts);
    if (!dvq_claim_write(rundir, &pick, worker, session, model, ts)) {
        dvq_unmark(&reply->scratch, d.queue, qpath, pick.seq);
        dvq_fail(reply, "STATE_DIR_FAILED", "claim",
                 "cannot persist the claim identity", rundir);
        return;
    }
    (void)json_push_kv_str(&reply->data, "leaf", DVQ_LEAF);
    (void)json_push_kv_str(&reply->data, "state", "running");
    (void)json_push_kv_str(&reply->data, "name", pick.name);
    (void)json_push_kv_int(&reply->data, "seq", pick.seq);
    (void)json_push_kv_int(&reply->data, "attempt", pick.attempt);
    (void)json_push_kv_str(&reply->data, "kind", pick.kind);
    (void)json_push_kv_str(&reply->data, "brief", pick.brief);
    (void)json_push_kv_str(&reply->data, "group", pick.group);
    (void)json_push_kv_str(&reply->data, "path", pick.path);
    (void)json_push_kv_str(&reply->data, "model", pick.model);
    (void)json_push_kv_str(&reply->data, "rundir", rundir);
    (void)json_push_kv_str(&reply->data, "worker", worker);
    (void)json_push_kv_str(&reply->data, "session", session);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
}

static bool dvq_identity_numbers(const struct zcl_command_request *req,
    long long *seq, long long *attempt)
{
    const struct json_value *s = json_get(req->input, "seq");
    const struct json_value *a = json_get(req->input, "attempt");
    if (!s || s->type != JSON_INT || !a || a->type != JSON_INT)
        return false;
    *seq = json_get_int(s);
    *attempt = json_get_int(a);
    return *seq > 0 && *attempt > 0;
}

static bool dvq_identity_input(const struct zcl_command_request *req,
    const char **name, long long *seq, long long *attempt)
{
    *name = dvq_str(req, "name");
    return *name && dvq_name_ok(*name) &&
           dvq_identity_numbers(req, seq, attempt);
}

static bool dvq_priority_input(const struct zcl_command_request *req,
                               long long *priority)
{
    const struct json_value *p = json_get(req->input, "priority");
    if (!p || p->type != JSON_INT)
        return false;
    *priority = json_get_int(p);
    return *priority >= 0 && *priority <= 3;
}

static void dvq_exact_missing(size_t matches, bool cancelling,
    const char **code, const char **message, const char **evidence,
    const char *qpath)
{
    *code = matches ? "QUEUE_READ_FAILED" :
        cancelling ? "CANCEL_NOT_FOUND" : "PRIORITY_IDENTITY_MISMATCH";
    *message = matches ? "queue contains duplicate exact task identities" :
        "no queue row matches the exact name, seq and attempt";
    *evidence = matches ? qpath : "exact task identity";
}

static void dvq_exact_state(bool cancelling, bool running,
    const char **code, const char **message, const char **evidence)
{
    if (running) {
        *code = cancelling ? "CANCEL_RUNNING" : "PRIORITY_RUNNING";
        *message = cancelling ?
            "a running row belongs to its worker; exact cancel never terminates it" :
            "a running row belongs to its worker; only queued rows reprioritize";
        *evidence = "exact row is running";
        return;
    }
    *code = cancelling ? "CANCEL_NOT_QUEUED" : "PRIORITY_NOT_QUEUED";
    *message = cancelling ? "only queued rows cancel exactly" :
        "only queued rows reprioritize";
    *evidence = "exact row is not queued";
}

static bool dvq_exact_select(struct dvq_row *rows, size_t nrows,
    const char *name, long long seq, long long attempt, size_t *at,
    const char **code, const char **message, const char **evidence,
    const char *qpath, bool cancelling)
{
    size_t matches = 0;
    for (size_t i = 0; i < nrows; i++) {
        if (strcmp(rows[i].name, name) == 0 && rows[i].seq == seq &&
            rows[i].attempt == attempt) {
            *at = i;
            matches++;
        }
    }
    if (matches != 1) {
        dvq_exact_missing(matches, cancelling, code, message, evidence, qpath);
        return false;
    }
    if (strcmp(rows[*at].state, "queued") != 0) {
        dvq_exact_state(cancelling, strcmp(rows[*at].state, "running") == 0,
            code, message, evidence);
        return false;
    }
    return true;
}

static void dvq_reprioritize(const struct zcl_command_request *req,
                             struct zcl_command_reply *reply)
{
    struct dvq_dirs d;
    struct dvq_row *rows = NULL;
    size_t nrows = 0, at = 0;
    const char *name, *code = NULL, *message = NULL, *evidence = NULL;
    long long seq, attempt, priority, previous;
    char qpath[4096];
    int lock = -1;
    bool changed;
    if (!req || !req->input ||
        !dvq_identity_input(req, &name, &seq, &attempt) ||
        !dvq_priority_input(req, &priority)) {
        zcl_dlr_fail(reply, DVQ_PRIORITY_LEAF, "BAD_INPUT", "reprioritize",
            "name, seq, attempt and priority 0..3 select one queued row",
            "input identity or priority missing, misspelled, or out of range");
        return;
    }
    if (!dvq_dirs_resolve(&d, true)) {
        zcl_dlr_fail(reply, DVQ_PRIORITY_LEAF, "STATE_DIR_FAILED", "reprioritize",
            "cannot resolve the owner-private state root", "platform_state_root");
        return;
    }
    if (snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", d.queue) >=
        (int)sizeof(qpath)) {
        zcl_dlr_fail(reply, DVQ_PRIORITY_LEAF, "QUEUE_READ_FAILED", "reprioritize",
            "the queue path does not fit its buffer", "platform_state_root too long");
        return;
    }
    lock = dvq_lock(d.queue);
    if (lock < 0) {
        zcl_dlr_fail(reply, DVQ_PRIORITY_LEAF, "QUEUE_READ_FAILED", "reprioritize",
            "cannot take the queue lock", qpath);
        return;
    }
    if (!dvq_load_rows(&reply->scratch, qpath, &rows, &nrows)) {
        code = "QUEUE_READ_FAILED";
        message = "cannot read the queue file";
        evidence = qpath;
        goto fail;
    }
    if (!dvq_exact_select(rows, nrows, name, seq, attempt, &at,
        &code, &message, &evidence, qpath, false))
        goto fail;
    previous = rows[at].priority;
    changed = previous != priority;
    if (changed) {
        rows[at].priority = priority;
        if (!dvq_rewrite_rows(d.queue, qpath, rows, nrows)) {
            code = "QUEUE_WRITE_FAILED";
            message = "cannot rewrite the queue file";
            evidence = qpath;
            goto fail;
        }
    }
    dvq_unlock(lock);
    (void)json_push_kv_str(&reply->data, "leaf", DVQ_PRIORITY_LEAF);
    (void)json_push_kv_str(&reply->data, "state", "queued");
    (void)json_push_kv_str(&reply->data, "name", name);
    (void)json_push_kv_int(&reply->data, "seq", seq);
    (void)json_push_kv_int(&reply->data, "attempt", attempt);
    (void)json_push_kv_int(&reply->data, "previous_priority", previous);
    (void)json_push_kv_int(&reply->data, "priority", priority);
    (void)json_push_kv_bool(&reply->data, "changed", changed);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
    return;
fail:
    dvq_unlock(lock);
    zcl_dlr_fail(reply, DVQ_PRIORITY_LEAF, code, "reprioritize", message, evidence);
}

/* Bounded cancel: drop queued (unclaimed) rows naming name, so a later
 * next never launches them. The separate exact leaf selects one queued row
 * by seq+attempt and has no terminate input. Running rows belong to their
 * worker — stopping one is the worker's own
 * responsibility, never this action's. Terminal outcomes are history and
 * are never rewritten. Grant revoke reaches here through the steer adapter,
 * which cancels each queued row its grant sent; direct cancel still refuses
 * running rows. Lock, temp+rename rewrite, typed refuses; no new state
 * system appears. */
static bool dvq_cancel_terminate(const struct zcl_command_request *req)
{
    const struct json_value *v = json_get(req->input, "terminate");
    return v && v->type == JSON_BOOL && json_get_bool(v);
}

/* Drop the cancelled rows from rows in place: the kept rows are the first
 * *nkept. Each kept row moves at most once, to an index never past the
 * row being read, so no row is read after it has been overwritten. */
static void dvq_cancel_filter(struct dvq_row *rows, size_t nrows,
                              const char *name, long long seq,
                              long long attempt, bool exact, bool terminate,
                              size_t *nkept, size_t *dropped,
                              size_t *terminated, bool *live)
{
    size_t i;
    *nkept = 0;
    *dropped = 0;
    *terminated = 0;
    *live = false;
    for (i = 0; i < nrows; i++) {
        if (strcmp(rows[i].name, name) == 0 &&
            (!exact || (rows[i].seq == seq && rows[i].attempt == attempt))) {
            if (strcmp(rows[i].state, "queued") == 0 ||
                strcmp(rows[i].state, "WAITING_EXTERNAL") == 0) {
                (*dropped)++;
                continue;
            }
            /* A grant that names terminate ends the running row's claim
             * on later stages. Without it the service keeps the row. */
            if (terminate && strcmp(rows[i].state, "running") == 0) {
                (*dropped)++;
                (*terminated)++;
                continue;
            }
            *live = true;
        }
        if (*nkept != i)
            rows[*nkept] = rows[i];
        (*nkept)++;
    }
}

static void dvq_cancel_locked(const struct dvq_dirs *d, const char *qpath,
    const char *leaf, struct zcl_command_reply *reply, const char *name, long long seq,
    long long attempt, bool exact, bool terminate, int lock)
{
    struct dvq_row *rows = NULL;
    size_t nrows = 0, nkept = 0, dropped = 0, terminated = 0, at = 0;
    bool live = false;
    const char *code = NULL, *message = NULL, *evidence = NULL;
    if (!dvq_load_rows(&reply->scratch, qpath, &rows, &nrows)) {
        dvq_unlock(lock);
        zcl_dlr_fail(reply, leaf, "QUEUE_READ_FAILED", "cancel",
                     "cannot read the queue file", qpath);
        return;
    }
    if (exact && !dvq_exact_select(rows, nrows, name, seq, attempt, &at,
        &code, &message, &evidence, qpath, true)) {
        dvq_unlock(lock);
        zcl_dlr_fail(reply, leaf, code, "cancel", message, evidence);
        return;
    }
    dvq_cancel_filter(rows, nrows, name, seq, attempt, exact, terminate,
                      &nkept, &dropped, &terminated, &live);
    if (dropped > 0 &&
        !dvq_rewrite_rows(d->queue, qpath, rows, nkept)) {
        dvq_unlock(lock);
        zcl_dlr_fail(reply, leaf, "QUEUE_WRITE_FAILED", "cancel",
                     "cannot rewrite the queue file", qpath);
        return;
    }
    dvq_unlock(lock);
    if (dropped > 0) {
        (void)json_push_kv_str(&reply->data, "leaf", leaf);
        (void)json_push_kv_str(&reply->data, "state", "cancelled");
        (void)json_push_kv_str(&reply->data, "name", name);
        if (exact) {
            (void)json_push_kv_int(&reply->data, "seq", seq);
            (void)json_push_kv_int(&reply->data, "attempt", attempt);
        }
        (void)json_push_kv_int(&reply->data, "cancelled",
                               (long long)(dropped - terminated));
        (void)json_push_kv_int(&reply->data, "terminated",
                               (long long)terminated);
        (void)json_push_kv_bool(&reply->data, "running_continues", live);
        reply->status = ZCL_COMMAND_STATUS_PASSED;
        reply->exit_code = 0;
        return;
    }
    if (live) {
        zcl_dlr_fail(reply, leaf, "CANCEL_RUNNING", "cancel",
                     "a running row with that name belongs to its worker",
                     "only queued rows cancel");
        return;
    }
    zcl_dlr_fail(reply, leaf, "CANCEL_NOT_FOUND", "cancel",
                 "no queued row carries that name", "nothing to stop");
}

static void dvq_cancel_run(const char *leaf, struct zcl_command_reply *reply,
    const char *name, long long seq, long long attempt, bool exact,
    bool terminate)
{
    struct dvq_dirs d;
    char qpath[4096];
    int lock;
    if (!dvq_dirs_resolve(&d, true)) {
        zcl_dlr_fail(reply, leaf, "STATE_DIR_FAILED", "cancel",
                     "cannot resolve the owner-private state root",
                     "platform_state_root");
        return;
    }
    if (snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", d.queue) >=
        (int)sizeof(qpath)) {
        zcl_dlr_fail(reply, leaf, "QUEUE_READ_FAILED", "cancel",
                     "the queue path does not fit its buffer",
                     "platform_state_root too long");
        return;
    }
    lock = dvq_lock(d.queue);
    if (lock < 0) {
        zcl_dlr_fail(reply, leaf, "QUEUE_READ_FAILED", "cancel",
                     "cannot take the queue lock", qpath);
        return;
    }
    dvq_cancel_locked(&d, qpath, leaf, reply, name, seq, attempt, exact,
                      terminate, lock);
}

static void dvq_cancel(const struct zcl_command_request *req,
                       struct zcl_command_reply *reply)
{
    const char *name;
    if (!req || !req->input) {
        dvq_fail(reply, "BAD_INPUT", "cancel",
                 "dev.agent.queue cancel needs a name",
                 "request.input was missing");
        return;
    }
    name = dvq_str(req, "name");
    if (!name || !dvq_name_ok(name)) {
        dvq_fail(reply, "BAD_INPUT", "cancel",
                 "name matches [A-Za-z0-9_.-]{1,64} and is never . or ..",
                 "input.name missing, misspelled, or escaping");
        return;
    }
    dvq_cancel_run(DVQ_LEAF, reply, name, 0, 0, false,
                   dvq_cancel_terminate(req));
}

static void dvq_cancel_exact(const struct zcl_command_request *req,
                             struct zcl_command_reply *reply)
{
    const char *name;
    long long seq, attempt;
    if (!req || !req->input ||
        !dvq_identity_input(req, &name, &seq, &attempt)) {
        zcl_dlr_fail(reply, DVQ_CANCEL_LEAF, "BAD_INPUT", "cancel",
                     "exact cancel needs a valid name, seq and attempt",
                     "input identity missing, misspelled, escaping, or invalid");
        return;
    }
    dvq_cancel_run(DVQ_CANCEL_LEAF, reply, name, seq, attempt, true, false);
}

/* The `pool` object of a status reply. Every count is null — never 0 — when
 * the pool was not measured, so a consumer reading only the numbers cannot
 * mistake "nobody listed a pool here" for "the pool is empty". `blocked`
 * names the ONE reason dispatch is impossible, so no caller infers it from a
 * set of zeroes and "idle" can never stand in for "cannot dispatch". Split
 * out of dvq_status for the complexity gate; it owns the shape alone. */
static bool dvq_status_pool(struct json_value *pool,
                            const struct dvq_pool_census *c)
{
    const char *why = c->reason;
    return json_push_kv_bool(pool, "known", why == NULL) &&
           dvq_push_count(pool, "total", c->total, why) &&
           dvq_push_count(pool, "warm", c->warm, why) &&
           dvq_push_count(pool, "free", c->free, why) &&
           dvq_push_count(pool, "claimed", c->claimed, why) &&
           dvq_push_count(pool, "missing", c->missing, why) &&
           dvq_push_count(pool, "not_warm", c->not_warm, why) &&
           json_push_kv_str(pool, "reason", why ? why : "") &&
           json_push_kv_str(pool, "blocked", c->blocked);
}

/* The same census as one human line. An unmeasured pool says so instead of
 * printing zeroes that would read as an empty one. */
static void dvq_pool_line(char *out, size_t cap,
                          const struct dvq_pool_census *c)
{
    if (c->reason) {
        (void)snprintf(out, cap, "pool UNMEASURED: %s", c->blocked);
        return;
    }
    (void)snprintf(out, cap,
                   "pool %lld free / %lld claimed / %lld warm / %lld total "
                   "(%lld missing, %lld not warm)%s%s",
                   c->free, c->claimed, c->warm, c->total, c->missing,
                   c->not_warm, c->blocked[0] ? " BLOCKED: " : "",
                   c->blocked);
}

/* The whole `no_free_worktree` answer, including WHICH of the five census
 * states blocked it. Split out of dvq_next so that walker stays under the
 * complexity gate: this is pure emission and owns every pool field, so the
 * shape can never drift between here and `status`. */
static void dvq_emit_no_worktree(struct zcl_command_reply *reply,
                                 const char *poolpath)
{
    struct dvq_pool_census census;
    const char *why;
    dvq_pool_take(&reply->scratch, poolpath, &census);
    why = census.reason;
    (void)json_push_kv_str(&reply->data, "leaf", DVQ_LEAF);
    (void)json_push_kv_str(&reply->data, "state", "no_free_worktree");
    /* The five states the census separates all used to arrive here as one
     * word; `pool_blocked` names the one that applies, and the counts say
     * how the inventory got that way. */
    (void)json_push_kv_bool(&reply->data, "pool_known", why == NULL);
    (void)dvq_push_count(&reply->data, "pool_total", census.total, why);
    (void)dvq_push_count(&reply->data, "pool_warm", census.warm, why);
    (void)dvq_push_count(&reply->data, "pool_free", census.free, why);
    (void)dvq_push_count(&reply->data, "pool_claimed", census.claimed, why);
    (void)dvq_push_count(&reply->data, "pool_missing", census.missing, why);
    (void)dvq_push_count(&reply->data, "pool_not_warm", census.not_warm, why);
    (void)json_push_kv_str(&reply->data, "pool_reason", why ? why : "");
    (void)json_push_kv_str(&reply->data, "pool_blocked", census.blocked);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
}

/* The unit's PATH as one --setenv argument: the caller's PATH with only its
 * absolute entries, in their order. A relative or empty entry is never handed
 * to the unit. An empty result leaves buf empty, so no setenv is passed.
 * Returns false when the value does not fit buf. */
static bool dvq_unit_path(char *buf, size_t cap)
{
    static const char prefix[] = "--setenv=PATH=";
    const size_t plen = sizeof(prefix) - 1;
    const char *p = getenv("PATH");
    size_t vlen = 0;
    buf[0] = '\0';
    while (p && *p) {
        const char *end = strchr(p, ':');
        size_t len = end ? (size_t)(end - p) : strlen(p);
        if (len > 0 && p[0] == '/') {
            size_t sep = vlen > 0 ? 1 : 0;
            if (plen + vlen + sep + len + 1 > cap)
                return false;
            if (vlen == 0)
                memcpy(buf, prefix, plen);
            if (sep)
                buf[plen + vlen++] = ':';
            memcpy(buf + plen + vlen, p, len);
            vlen += len;
            buf[plen + vlen] = '\0';
        }
        if (!end)
            break;
        p = end + 1;
    }
    return true;
}

/* The unit environment: systemd-run starts a unit from the user manager's
 * environment, which lacks ~/.local/bin where the claude and codex CLIs live
 * (the harness then exits 127 and the verdict is REFUSED). The caller's PATH
 * is passed with --setenv rather than resolving each CLI's program to an
 * absolute path here: the harness, its gate and every CLI row already
 * resolve programs through PATH, so one inherited value fixes all of them
 * and no per-row knowledge leaks into the queue. HOME is set by the user
 * manager itself. Returns the new sargv length. */
static int dvq_unit_env_args(const char **sargv, int m, const char *zbenv,
                             bool have_zbin, char *zsetenv, size_t zcap,
                             const char *psetenv)
{
    if (have_zbin) {
        (void)snprintf(zsetenv, zcap, "--setenv=%s", zbenv);
        sargv[m++] = zsetenv;
    }
    if (psetenv[0])
        sargv[m++] = psetenv;
    return m;
}

/* The one refusal point of a pick before any state change: no free worktree,
 * or a unit PATH too long to pass. Each refusal replies here, releases the
 * queue lock, and leaves the row queued. Returns false after replying. */
static bool dvq_next_ready(struct zcl_command_reply *reply, int lock,
                           const char *poolpath, bool have_wt, int wtfd,
                           char *psetenv, size_t pcap)
{
    if (!have_wt) {
        dvq_unlock(lock);
        dvq_emit_no_worktree(reply, poolpath);
        return false;
    }
    if (!dvq_unit_path(psetenv, pcap)) {
        dvq_unlock(lock);
        dvq_close_wt(wtfd);
        dvq_fail(reply, "QUEUE_PATH_TOO_LONG", "select",
                 "the caller's PATH is too long for the unit; nothing was "
                 "dispatched", "PATH");
        return false;
    }
    return true;
}

static bool dvq_next_open_queue(struct zcl_command_reply *reply,
                                struct dvq_dirs *d, char *qpath, size_t qcap,
                                char *poolpath, size_t pcap)
{
    if (!dvq_dirs_resolve(d, true)) {
        dvq_fail(reply, "STATE_DIR_FAILED", "select",
                 "cannot resolve the owner-private state root",
                 "platform_state_root");
        return false;
    }
    if (snprintf(qpath, qcap, "%s/queue.jsonl", d->queue) >= (int)qcap ||
        snprintf(poolpath, pcap, "%s/pool.txt", d->queue) >= (int)pcap) {
        dvq_fail(reply, "QUEUE_READ_FAILED", "select",
                 "the queue paths do not fit their buffers",
                 "platform_state_root too long");
        return false;
    }
    return true;
}

static bool dvq_next_lock_rows(struct zcl_command_reply *reply,
                               const struct dvq_dirs *d, const char *qpath,
                               int *lock, struct dvq_row **rows, size_t *nrows)
{
    *lock = dvq_lock(d->queue);
    if (*lock < 0) {
        dvq_fail(reply, "QUEUE_READ_FAILED", "select",
                 "cannot take the queue lock", qpath);
        return false;
    }
    if (!dvq_load_rows(&reply->scratch, qpath, rows, nrows)) {
        dvq_unlock(*lock);
        dvq_fail(reply, "QUEUE_READ_FAILED", "select",
                 "cannot read the queue file", qpath);
        return false;
    }
    return true;
}

static bool dvq_next_select_row(struct zcl_frame *fr, const struct dvq_dirs *d,
                                const struct dvq_row *rows, size_t nrows,
                                struct dvq_row *pick)
{
    char opath[4096 + 32], unused[80] = {0};
    long at = -1;
    if (snprintf(opath, sizeof(opath), "%s/outcomes.jsonl", d->queue) <
        (int)sizeof(opath))
        at = dvq_pick_ready(fr, rows, nrows, opath, false, unused);
    if (at < 0)
        return false;
    *pick = rows[at];
    return true;
}

/* The first warm pool entry that takes a lock, copied into wt. The pool
 * text is scratch the function owns: the scope closes before it returns. */
static bool dvq_next_pick_worktree(struct zcl_command_reply *reply,
                                   int lock, const char *poolpath, char *wt,
                                   size_t wtcap, int *wtfd)
{
    struct zcl_frame_mark m;
    char *text;
    char *save = NULL, *line;
    m = zcl_frame_mark(&reply->scratch);
    text = (char *)zcl_frame_alloc(&reply->scratch, DVQ_POOL_CAP,
                                   "devagent.queue.pool");
    if (!text) {
        zcl_frame_release_to(&reply->scratch, m);
        dvq_close_wt(*wtfd);
        dvq_unlock(lock);
        dvq_fail(reply, "QUEUE_READ_FAILED", "select",
                 "cannot allocate the pool buffer", poolpath);
        return false;
    }
    if (dvq_read_file(poolpath, text, DVQ_POOL_CAP, NULL)) {
        for (line = strtok_r(text, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
            int fd = -1;
            dvq_trim(line);
            if (!line[0] || wt[0])
                continue;
            if (strlen(line) >= wtcap)
                continue;
            if (dvq_try_worktree(line, &fd)) {
                memcpy(wt, line, strlen(line) + 1);
                *wtfd = fd;
            }
        }
    }
    zcl_frame_release_to(&reply->scratch, m);
    return true;
}

static void dvq_next_timeouts(bool doc, const char *kind, const char **tmo,
                              const char **gtmo)
{
    if (!doc && strcmp(kind, "file") != 0) {
        *tmo = "1200";
        *gtmo = "2400";
    } else {
        *tmo = "900";
        *gtmo = NULL;
    }
}

static void dvq_next_mark_running(struct dvq_row *pick, const char *wt,
                                  struct dvq_row *rows, size_t nrows,
                                  char *unit, size_t unitcap)
{
    (void)snprintf(pick->worktree, sizeof(pick->worktree), "%s", wt);
    pick->started = (long long)platform_time_wall_unix();
    dvq_stamp_owner(pick);
    if (dvq_have_systemd()) {
        char frag[96];
        dvq_unit_frag(pick->name, frag, sizeof(frag));
        (void)snprintf(unit, unitcap, "eu-%s-a%lld-s%lld", frag,
                       pick->attempt, pick->seq);
        (void)snprintf(pick->pid_or_unit, sizeof(pick->pid_or_unit), "%s",
                       unit);
    } else {
        (void)snprintf(pick->pid_or_unit, sizeof(pick->pid_or_unit),
                       "direct");
    }
    (void)snprintf(pick->state, sizeof(pick->state), "running");
    for (size_t i = 0; i < nrows; i++) {
        if (rows[i].seq == pick->seq) {
            rows[i] = *pick;
            break;
        }
    }
}

static bool dvq_next_persist_running(struct zcl_command_reply *reply,
                                     const char *queue, const char *qpath,
                                     struct dvq_row *rows, size_t nrows,
                                     int lock, int wtfd)
{
    if (!dvq_rewrite_rows(queue, qpath, rows, nrows)) {
        dvq_close_wt(wtfd);
        dvq_unlock(lock);
        dvq_fail(reply, "QUEUE_WRITE_FAILED", "dispatch",
                 "cannot mark the row running", qpath);
        return false;
    }
    return true;
}

/* Stage the run and write its task file. The task text is scratch the
 * function owns: the scope closes before it returns. */
static bool dvq_next_stage_run(struct zcl_command_reply *reply,
                               const struct dvq_dirs *d, const char *qpath,
                               const struct dvq_row *pick, const char *wt,
                               const char *st, const char *taskpath,
                               int wtfd)
{
    struct zcl_frame_mark m;
    char *task;
    size_t task_used = 0;
    {
        char namedir[4096 + 80];
        (void)snprintf(namedir, sizeof(namedir), "%s/%s", d->engine,
                       pick->name);
        if (!dvq_mkdir_one(namedir) || !dvq_mkdir_one(st)) {
            dvq_close_wt(wtfd);
            dvq_unmark(&reply->scratch, d->queue, qpath, pick->seq);
            dvq_fail(reply, "STATE_DIR_FAILED", "dispatch",
                     "cannot create the run state dir", st);
            return false;
        }
    }
    m = zcl_frame_mark(&reply->scratch);
    task = (char *)zcl_frame_alloc(&reply->scratch, DVQ_TASK_CAP,
                                   "devagent.queue.task");
    if (!task) {
        zcl_frame_release_to(&reply->scratch, m);
        dvq_close_wt(wtfd);
        dvq_unmark(&reply->scratch, d->queue, qpath, pick->seq);
        dvq_fail(reply, "DISPATCH_FAILED", "dispatch",
                 "cannot allocate the task buffer",
                 "the reply's scratch could not grow");
        return false;
    }
    if (!dvq_compose_task(&reply->scratch, pick, wt, st, d->engine, task,
                          DVQ_TASK_CAP, &task_used) ||
        !dvq_write_file(taskpath, task, task_used)) {
        zcl_frame_release_to(&reply->scratch, m);
        dvq_close_wt(wtfd);
        dvq_unmark(&reply->scratch, d->queue, qpath, pick->seq);
        dvq_fail(reply, "DISPATCH_FAILED", "dispatch",
                 "cannot compose the task file", taskpath);
        return false;
    }
    zcl_frame_release_to(&reply->scratch, m);
    return true;
}

static bool dvq_next_find_harness(struct zcl_command_reply *reply,
                                  const struct dvq_dirs *d, const char *qpath,
                                  const struct dvq_row *pick, int wtfd,
                                  char *harness, size_t cap)
{
    if (dvq_find_harness(harness, cap))
        return true;
    dvq_close_wt(wtfd);
    dvq_unmark(&reply->scratch, d->queue, qpath, pick->seq);
    dvq_fail(reply, "DISPATCH_NO_HARNESS", "dispatch",
             "z23-engine-unit is not on PATH and "
             "ZCL_ENGINE_UNIT_BIN is unset",
             "install the harness or set ZCL_ENGINE_UNIT_BIN");
    return false;
}

static void dvq_next_harness_argv(const struct dvq_row *pick,
                                  const char *model, bool doc,
                                  const char *harness, const char *taskpath,
                                  const char *wt, const char *st,
                                  const char *tmo, const char *gtmo,
                                  char *group, size_t gcap,
                                  const char **hargv)
{
    int n = 0;
    hargv[n++] = harness;
    n = dvq_engine_args(pick, model, hargv, n);
    hargv[n++] = "--task";
    hargv[n++] = taskpath;
    if (doc) {
        hargv[n++] = "--no-group";
    } else {
        if (pick->group[0])
            (void)snprintf(group, gcap, "%s", pick->group);
        else
            (void)snprintf(group, gcap, "devagent_%s", pick->name);
        hargv[n++] = "--group";
        hargv[n++] = group;
    }
    hargv[n++] = "--territory";
    hargv[n++] = "engine/modules/engine";
    hargv[n++] = "--worktree";
    hargv[n++] = wt;
    hargv[n++] = "--state-dir";
    hargv[n++] = st;
    hargv[n++] = "--timeout";
    hargv[n++] = tmo;
    if (gtmo) {
        hargv[n++] = "--gate-timeout";
        hargv[n++] = gtmo;
    }
    hargv[n++] = "--turns";
    hargv[n++] = "3";
    hargv[n++] = "--yes-dispatch";
    hargv[n++] = NULL;
}

static bool dvq_next_zbin_env(const char *wt, char *zbenv, size_t cap)
{
    char zbind[4096 + 64];
    bool have_zbin = dvq_z23_bin(wt, zbind, sizeof(zbind));
    if (have_zbin) {
        if (snprintf(zbenv, cap, "ZCL_Z23_BIN=%s", zbind) >= (int)cap)
            have_zbin = false;
    }
    return have_zbin;
}

static struct zcl_result dvq_next_spawn_systemd(
    const char **hargv, bool have_zbin, const char *zbenv, const char *unit,
    const char *wt, const char *runout, const char *lockpath, char *psetenv,
    int *wtfd)
{
    const char *sargv[56];
    char unitarg[192], wdirarg[4096 + 32], outarg[4096 + 64];
    char errarg[4096 + 64], zsetenv[4096 + 64];
    int m = 0;
    (void)snprintf(unitarg, sizeof(unitarg), "--unit=%s", unit);
    (void)snprintf(wdirarg, sizeof(wdirarg), "--working-directory=%s", wt);
    (void)snprintf(outarg, sizeof(outarg), "StandardOutput=truncate:%s",
                   runout);
    (void)snprintf(errarg, sizeof(errarg), "StandardError=truncate:%s",
                   runout);
    sargv[m++] = "systemd-run";
    sargv[m++] = "--user";
    sargv[m++] = "--quiet";
    sargv[m++] = "--collect";
    sargv[m++] = "-p";
    sargv[m++] = "CPUQuota=600%";
    sargv[m++] = "-p";
    sargv[m++] = "Nice=12";
    sargv[m++] = "-p";
    sargv[m++] = outarg;
    sargv[m++] = "-p";
    sargv[m++] = errarg;
    sargv[m++] = unitarg;
    sargv[m++] = wdirarg;
    m = dvq_unit_env_args(sargv, m, zbenv, have_zbin, zsetenv,
                          sizeof(zsetenv), psetenv);
    sargv[m++] = "flock";
    sargv[m++] = "-n";
    sargv[m++] = lockpath;
    for (int i = 0; hargv[i] && m < (int)(sizeof(sargv) / sizeof(sargv[0])) - 1;
         i++)
        sargv[m++] = hargv[i];
    sargv[m] = NULL;
    /* The unit takes its own flock; ours guarded it until launch. */
    dvq_close_wt(*wtfd);
    *wtfd = -1;
    return zcl_spawn_detached(sargv, runout);
}

static struct zcl_result dvq_next_spawn_env(const char **hargv,
                                            const char *zbenv,
                                            const char *runout, int *wtfd)
{
    const char *sargv[56];
    struct zcl_result zr;
    int m = 0;
    /* No shell anywhere: env(1) carries the one variable and
     * execs the harness with the same argv. */
    sargv[m++] = "env";
    sargv[m++] = zbenv;
    for (int i = 0; hargv[i] && m < (int)(sizeof(sargv) / sizeof(sargv[0])) - 1;
         i++)
        sargv[m++] = hargv[i];
    sargv[m] = NULL;
    zr = zcl_spawn_detached(sargv, runout);
    /* The child inherited the worktree lock; ours can close. */
    dvq_close_wt(*wtfd);
    *wtfd = -1;
    return zr;
}

static struct zcl_result dvq_next_spawn(const char **hargv, bool have_zbin,
                                        const char *zbenv, const char *unit,
                                        const char *wt, const char *runout,
                                        const char *lockpath, char *psetenv,
                                        int *wtfd)
{
    struct zcl_result zr;
    if (dvq_have_systemd())
        return dvq_next_spawn_systemd(hargv, have_zbin, zbenv, unit, wt,
                                      runout, lockpath, psetenv, wtfd);
    if (have_zbin)
        return dvq_next_spawn_env(hargv, zbenv, runout, wtfd);
    zr = zcl_spawn_detached(hargv, runout);
    /* The child inherited the worktree lock; ours can close. */
    dvq_close_wt(*wtfd);
    *wtfd = -1;
    return zr;
}

static void dvq_next(const struct zcl_command_request *req,
                     struct zcl_command_reply *reply)
{
    struct dvq_dirs d;
    struct dvq_row *rows = NULL;
    struct dvq_row pick;
    size_t nrows = 0;
    bool have_pick = false;
    char qpath[4096 + 32], poolpath[4096 + 32];
    char wt[4096], st[4096 + 64], taskpath[4096 + 64];
    char runout[4096 + 64], lockpath[4096 + 16];
    char harness[4096], model[160], group[96], unit[160];
    char zbenv[4096 + 64];
    char psetenv[8192 + 32];
    const char *tmo = "1200", *gtmo = "2400";
    const char *hargv[26];
    bool have_zbin;
    int lock = -1, wtfd = -1;
    struct zcl_result zr;
    bool doc;
    struct zcl_frame_mark rows_scope;
    (void)req;
#if defined(_WIN32)
    dvq_fail(reply, "NEXT_WINDOWS_UNAVAILABLE", "select",
             "dev.agent.queue next needs POSIX worktree locks",
             "run next on a POSIX host");
    return;
#endif
    if (!dvq_next_open_queue(reply, &d, qpath, sizeof(qpath), poolpath,
                             sizeof(poolpath)))
        return;
    /* The queue snapshot is scoped: it is handed back once the row is
     * durable, so the steps below, which may read the whole queue again
     * to roll a launch back, take its memory. A refusal before then
     * returns from the handler, and the kernel collects the frame. */
    rows_scope = zcl_frame_mark(&reply->scratch);
    if (!dvq_next_lock_rows(reply, &d, qpath, &lock, &rows, &nrows))
        return;
    have_pick = dvq_next_select_row(&reply->scratch, &d, rows, nrows, &pick);
    if (!have_pick) {
        dvq_unlock(lock);
        (void)json_push_kv_str(&reply->data, "leaf", DVQ_LEAF);
        (void)json_push_kv_str(&reply->data, "state", "empty");
        reply->status = ZCL_COMMAND_STATUS_PASSED;
        reply->exit_code = 0;
        return;
    }
    /* READY row held under the lock; now find it a free warm
     * worktree. Every probe below is a non-blocking local file op. */
    wt[0] = '\0';
    if (!dvq_next_pick_worktree(reply, lock, poolpath, wt, sizeof(wt), &wtfd))
        return;
    if (!dvq_next_ready(reply, lock, poolpath, wt[0] != '\0', wtfd,
                        psetenv, sizeof(psetenv)))
        return;
    /* Mark running before releasing the lock; the worktree fd stays open
     * across the spawn so the child inherits the lock. */
    dvq_select_model(&pick, model, sizeof(model));
    doc = strcmp(pick.kind, "doc") == 0;
    dvq_next_timeouts(doc, pick.kind, &tmo, &gtmo);
    dvq_next_mark_running(&pick, wt, rows, nrows, unit, sizeof(unit));
    if (!dvq_next_persist_running(reply, d.queue, qpath, rows, nrows, lock,
                                  wtfd))
        return;
    zcl_frame_release_to(&reply->scratch, rows_scope);
    rows = NULL;
    dvq_unlock(lock);
    /* The row is durable now; everything below can fail back to queued. */
    if (snprintf(st, sizeof(st), "%s/%s/a%lld", d.engine, pick.name,
                 pick.attempt) >= (int)sizeof(st) ||
        snprintf(taskpath, sizeof(taskpath), "%s/task.txt", st) >=
            (int)sizeof(taskpath) ||
        snprintf(runout, sizeof(runout), "%s/run.out", st) >=
            (int)sizeof(runout) ||
        snprintf(lockpath, sizeof(lockpath), "%s/.eu-lock", wt) >=
            (int)sizeof(lockpath)) {
        dvq_close_wt(wtfd);
        dvq_unmark(&reply->scratch, d.queue, qpath, pick.seq);
        dvq_fail(reply, "DISPATCH_FAILED", "dispatch",
                 "the run paths do not fit their buffers",
                 "platform_state_root too long");
        return;
    }
    if (!dvq_next_stage_run(reply, &d, qpath, &pick, wt, st, taskpath, wtfd))
        return;
    if (!dvq_next_find_harness(reply, &d, qpath, &pick, wtfd, harness,
                               sizeof(harness)))
        return;
    dvq_next_harness_argv(&pick, model, doc, harness, taskpath, wt, st, tmo,
                          gtmo, group, sizeof(group), hargv);
    have_zbin = dvq_next_zbin_env(wt, zbenv, sizeof(zbenv));
    zr = dvq_next_spawn(hargv, have_zbin, zbenv, unit, wt, runout, lockpath,
                        psetenv, &wtfd);
    if (!zr.ok) {
        dvq_unmark(&reply->scratch, d.queue, qpath, pick.seq);
        dvq_fail(reply, "DISPATCH_FAILED", "dispatch",
                 "the detached launch failed before handoff",
                 zr.message[0] ? zr.message : harness);
        return;
    }
    (void)json_push_kv_str(&reply->data, "leaf", DVQ_LEAF);
    (void)json_push_kv_int(&reply->data, "seq", pick.seq);
    (void)json_push_kv_str(&reply->data, "name", pick.name);
    (void)json_push_kv_str(&reply->data, "worktree", wt);
    (void)json_push_kv_str(&reply->data, "pid_or_unit", pick.pid_or_unit);
    (void)json_push_kv_str(&reply->data, "state", "running");
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
}

/* ── reap ──────────────────────────────────────────────────────────────── */

/* The run's numeric result: a trailing ^rc=N line (the interim shell's own
 * mark) or the harness's own trailing ^exit N line; -1 when neither fired.
 * The copy strtok_r walks is scratch the call owns: its scope closes
 * before it returns. */
static long long dvq_runout_rc(struct zcl_frame *fr, const char *text)
{
    long long rc = -1, n;
    char *save = NULL, *line;
    struct zcl_frame_mark m;
    char *copy;
    size_t len;
    if (!text)
        return -1;
    len = strlen(text) + 1;
    m = zcl_frame_mark(fr);
    copy = (char *)zcl_frame_alloc(fr, len, "devagent.queue.runout");
    if (copy) {
        memcpy(copy, text, len);
        for (line = strtok_r(copy, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
            char *end = NULL;
            if (strncmp(line, "rc=", 3) == 0)
                n = strtoll(line + 3, &end, 10);
            else if (strncmp(line, "exit ", 5) == 0)
                n = strtoll(line + 5, &end, 10);
            else
                continue;
            if (end && end != line + 3 && n >= 0)
                rc = n;
        }
    }
    zcl_frame_release_to(fr, m);
    return rc;
}

static bool dvq_rate_limited(const char *text)
{
    static const char *const marks[] = {
        "circuit", "rate_limited", "response_refused", "refusing an empty",
    };
    size_t i;
    if (!text)
        return false;
    for (i = 0; i < sizeof(marks) / sizeof(marks[0]); i++) {
        if (strstr(text, marks[i]))
            return true;
    }
    return false;
}

/* USAGE CONTRACT. Every outcome (reap reply, outcomes.jsonl row, status)
 * carries tokens_used and wall_ms copied from the run's receipt.json
 * ("tokens" or "tokens_used", and "wall_ms"). A run with no receipt, or a
 * receipt that does not state the field, reports JSON null (-1 in the
 * jsonl row) — never 0: a run with no receipt did not cost nothing, it
 * cost an amount nobody recorded. Each running status row names its
 * claimant as `worker` from the run's claim.json, or null when nothing
 * claimed it through claim. */
struct dvq_usage {
    long long tokens;
    long long wall_ms;
};

struct dvq_outcome_timing {
    long long seq;
    char queued_ts[64];
    long long started_unix;
};

struct dvq_artifact_roots {
    char receipt_sha256[65];
    char candidate_sha256[65];
};

static bool dvq_sha256_text_ok(const char *text)
{
    size_t i;
    if (!text || strlen(text) != 64)
        return false;
    for (i = 0; i < 64; i++) {
        if (!((text[i] >= '0' && text[i] <= '9') ||
              (text[i] >= 'a' && text[i] <= 'f')))
            return false;
    }
    return true;
}

static void dvq_usage_unknown(struct dvq_usage *u)
{
    u->tokens = -1;
    u->wall_ms = -1;
}

static void dvq_usage_from_text(const char *text, struct dvq_usage *u)
{
    long long v = -1;
    dvq_usage_unknown(u);
    if (!text)
        return;
    if ((dvq_line_int(text, "tokens", &v) ||
         dvq_line_int(text, "tokens_used", &v)) &&
        v >= 0)
        u->tokens = v;
    v = -1;
    if (dvq_line_int(text, "wall_ms", &v) && v >= 0)
        u->wall_ms = v;
}

static bool dvq_digit(char c)
{
    return c >= '0' && c <= '9';
}

static bool dvq_receipt_digits(const char *s, size_t len, size_t *p)
{
    if (*p >= len || !dvq_digit(s[*p]))
        return false;
    do { (*p)++; } while (*p < len && dvq_digit(s[*p]));
    return true;
}

static bool dvq_receipt_number_suffix(const char *s, size_t len, size_t *p)
{
    if (*p < len && s[*p] == '.') {
        (*p)++;
        if (!dvq_receipt_digits(s, len, p)) return false;
    }
    if (*p < len && (s[*p] == 'e' || s[*p] == 'E')) {
        (*p)++;
        if (*p < len && (s[*p] == '+' || s[*p] == '-')) (*p)++;
        if (!dvq_receipt_digits(s, len, p)) return false;
    }
    return *p >= len || !dvq_digit(s[*p]);
}

static bool dvq_receipt_number(const char *s, size_t len, size_t *position)
{
    size_t p = *position;
    if (s[p] == '-') p++;
    if (p >= len) return false;
    if (s[p] == '0') {
        p++;
    } else {
        if (s[p] < '1' || s[p] > '9') return false;
        (void)dvq_receipt_digits(s, len, &p);
    }
    if (!dvq_receipt_number_suffix(s, len, &p)) return false;
    *position = p - 1;
    return true;
}

/* The shared parser accepts a few non-JSON spellings. Reject them before
 * parsing a cross-verifier receipt; json_read checks the remaining grammar. */
struct dvq_receipt_scan {
    bool in_string, escaped, unicode_escape, verdict_value;
    bool candidate_value, candidate_inexact;
    size_t string_start;
};

static bool dvq_receipt_string_end(const char *text, size_t len, size_t i,
                                   struct dvq_receipt_scan *scan)
{
    size_t next = i + 1;
    while (next < len && (text[next] == ' ' || text[next] == '\t' ||
           text[next] == '\n' || text[next] == '\r')) next++;
    if (next < len && text[next] == ':') {
        size_t raw_len = i - scan->string_start - 1;
        if (scan->unicode_escape) return false;
        scan->verdict_value = raw_len == 7 &&
            memcmp(text + scan->string_start + 1, "verdict", 7) == 0;
        scan->candidate_value = raw_len == 9 &&
            memcmp(text + scan->string_start + 1, "candidate", 9) == 0;
    } else {
        if (scan->unicode_escape && scan->verdict_value) return false;
        if (scan->unicode_escape && scan->candidate_value)
            scan->candidate_inexact = true;
        scan->verdict_value = false;
        scan->candidate_value = false;
    }
    scan->in_string = false;
    return true;
}

static bool dvq_receipt_string_char(const char *text, size_t len, size_t *i,
                                    struct dvq_receipt_scan *scan)
{
    unsigned char c = (unsigned char)text[*i];
    if (scan->escaped) {
        scan->escaped = false;
        if (c != 'u') return true;
        if (*i + 4 >= len) return false;
        for (size_t j = 1; j <= 4; j++)
            if (!isxdigit((unsigned char)text[*i + j])) return false;
        scan->unicode_escape = true;
        *i += 4;
        return true;
    }
    if (c == '\\') { scan->escaped = true; return true; }
    if (c == '"') return dvq_receipt_string_end(text, len, *i, scan);
    return c >= 0x20;
}

static bool dvq_receipt_scan_finish(const struct dvq_receipt_scan *scan,
                                    bool *candidate_inexact)
{
    if (!scan || !candidate_inexact || scan->in_string || scan->escaped)
        return false;
    *candidate_inexact = scan->candidate_inexact;
    return true;
}

static bool dvq_receipt_lexically_strict(const char *text,
                                         bool *candidate_inexact)
{
    struct dvq_receipt_scan scan = {0};
    size_t len = strlen(text);
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)text[i];
        if (scan.in_string) {
            if (!dvq_receipt_string_char(text, len, &i, &scan)) return false;
        } else if (c == '"') {
            scan.in_string = true;
            scan.unicode_escape = false;
            scan.string_start = i;
        } else if (c == '-' || (c >= '0' && c <= '9')) {
            if (!dvq_receipt_number(text, len, &i)) return false;
        } else if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') {
            return false;
        }
    }
    return dvq_receipt_scan_finish(&scan, candidate_inexact);
}

struct dvq_receipt_values {
    const struct json_value *verdict, *candidate, *tokens, *tokens_used, *wall;
};

static bool dvq_receipt_collect(const struct json_value *doc,
                                struct dvq_receipt_values *fields)
{
    for (size_t i = 0; i < doc->num_children; i++) {
        const char *key = doc->keys[i];
        const struct json_value *item = &doc->children[i];
        if (!key) return false;
        if (strcmp(key, "verdict") == 0) {
            if (fields->verdict) return false;
            fields->verdict = item;
        }
        if (strcmp(key, "candidate") == 0) {
            if (fields->candidate) return false;
            fields->candidate = item;
        }
        if (strcmp(key, "tokens") == 0) {
            if (fields->tokens) return false;
            fields->tokens = item;
        }
        if (strcmp(key, "tokens_used") == 0) {
            if (fields->tokens_used) return false;
            fields->tokens_used = item;
        }
        if (strcmp(key, "wall_ms") == 0) {
            if (fields->wall) return false;
            fields->wall = item;
        }
    }
    return true;
}

static bool dvq_receipt_saturated(const struct json_value *value)
{
    return value && value->type == JSON_INT &&
           (value->val.i == LLONG_MAX || value->val.i == LLONG_MIN);
}

static bool dvq_receipt_binding_valid(const struct dvq_receipt_values *f,
                                      size_t cap)
{
    if (!f->verdict || f->verdict->type != JSON_STR || !f->verdict->val.s ||
        !f->verdict->val.s[0] || strlen(f->verdict->val.s) >= cap)
        return false;
    if (f->candidate && (f->candidate->type != JSON_STR ||
                         !f->candidate->val.s))
        return false;
    return true;
}

static bool dvq_receipt_usage_valid(const struct dvq_receipt_values *f)
{
    if (f->tokens && f->tokens_used &&
        (f->tokens->type != JSON_INT || f->tokens_used->type != JSON_INT ||
         f->tokens->val.i != f->tokens_used->val.i))
        return false;
    return !dvq_receipt_saturated(f->tokens) &&
           !dvq_receipt_saturated(f->tokens_used) &&
           !dvq_receipt_saturated(f->wall);
}

static void dvq_receipt_usage(const struct dvq_receipt_values *f,
                              struct dvq_usage *usage)
{
    if (!usage) return;
    dvq_usage_unknown(usage);
    if (f->tokens && f->tokens->type == JSON_INT && f->tokens->val.i >= 0)
        usage->tokens = f->tokens->val.i;
    else if (f->tokens_used && f->tokens_used->type == JSON_INT &&
             f->tokens_used->val.i >= 0)
        usage->tokens = f->tokens_used->val.i;
    if (f->wall && f->wall->type == JSON_INT && f->wall->val.i >= 0)
        usage->wall_ms = f->wall->val.i;
}

static bool dvq_receipt_fields(const char *text, char *verdict, size_t cap,
                               char candidate[80], struct dvq_usage *usage)
{
    struct json_value doc;
    struct dvq_receipt_values fields = {0};
    bool ok = false, candidate_inexact = false;
    json_init(&doc);
    candidate[0] = '\0';
    /* This parser does not decode Unicode escapes to their JSON key bytes.
     * Reject them so another verifier cannot see a different field name. */
    if (!dvq_receipt_lexically_strict(text, &candidate_inexact)) goto done;
    if (!json_read(&doc, text, strlen(text)) || doc.type != JSON_OBJ)
        goto done;
    if (!dvq_receipt_collect(&doc, &fields) ||
        !dvq_receipt_binding_valid(&fields, cap) ||
        !dvq_receipt_usage_valid(&fields)) goto done;
    (void)snprintf(verdict, cap, "%s", fields.verdict->val.s);
    /* The shared JSON parser substitutes '?' for Unicode escapes. Preserve
     * the receipt's verdict, but never hash a path with substituted bytes. */
    if (fields.candidate && !candidate_inexact &&
        dvq_name_ok(fields.candidate->val.s) &&
        strlen(fields.candidate->val.s) < 80)
        (void)snprintf(candidate, 80, "%s", fields.candidate->val.s);
    if (usage) {
        dvq_receipt_usage(&fields, usage);
    }
    ok = true;
done:
    json_free(&doc);
    return ok;
}

static void dvq_candidate_root(const char *engine, const char *name,
                               long long attempt, const char *candidate,
                               char root[65])
{
    char relative[256];
    int written;
    if (!candidate[0]) return;
    written = snprintf(relative, sizeof(relative), "%s/a%lld/%s",
                       name, attempt, candidate);
    if (written > 0 && (size_t)written < sizeof(relative))
        (void)dvq_file_sha256(engine, relative, DVQ_FILE_CAP, root, NULL, 0);
}

static bool dvq_receipt_verdict(const char *engine, const char *name,
                                long long attempt, char *out, size_t cap,
                                struct dvq_usage *usage,
                                struct dvq_artifact_roots *roots)
{
    char text[DVQ_LINE_CAP], candidate[80], relative[256];
    int written;
    if (usage) dvq_usage_unknown(usage);
    if (roots) memset(roots, 0, sizeof(*roots));
    if (!engine || !dvq_name_ok(name) || attempt <= 0 || !out ||
        cap == 0 || !roots)
        return false;
    written = snprintf(relative, sizeof(relative), "%s/a%lld/receipt.json",
                       name, attempt);
    if (written <= 0 || (size_t)written >= sizeof(relative) ||
        !dvq_file_sha256(engine, relative, sizeof(text) - 1,
                         roots->receipt_sha256, text, sizeof(text)))
        return false;
    if (!dvq_receipt_fields(text, out, cap, candidate, usage)) {
        roots->receipt_sha256[0] = '\0';
        return false;
    }
    dvq_candidate_root(engine, name, attempt, candidate,
                       roots->candidate_sha256);
    return true;
}

/* A usage field into an outcome item: the number when stated, JSON null
 * when unknown. */
static bool dvq_push_usage_field(struct json_value *item, const char *key,
                                 long long v)
{
    struct json_value nv;
    bool ok;
    if (v >= 0)
        return json_push_kv_int(item, key, v);
    json_init(&nv);
    json_set_null(&nv);
    ok = json_push_kv(item, key, &nv);
    json_free(&nv);
    return ok;
}

static bool dvq_push_sha256_field(struct json_value *item, const char *key,
                                   const char *value)
{
    struct json_value empty;
    bool ok;
    if (dvq_sha256_text_ok(value))
        return json_push_kv_str(item, key, value);
    json_init(&empty);
    json_set_null(&empty);
    ok = json_push_kv(item, key, &empty);
    json_free(&empty);
    return ok;
}

static bool dvq_push_optional_text(struct json_value *item, const char *key,
                                   const char *value)
{
    struct json_value empty;
    bool ok;
    if (value && value[0])
        return json_push_kv_str(item, key, value);
    json_init(&empty);
    json_set_null(&empty);
    ok = json_push_kv(item, key, &empty);
    json_free(&empty);
    return ok;
}

static bool dvq_push_outcome_identity(struct json_value *item,
                                      const char *name, long long attempt,
                                      const char *verdict, long long rc,
                                      const char *ts)
{
    return json_push_kv_str(item, "name", name) &&
           json_push_kv_int(item, "attempt", attempt) &&
           json_push_kv_str(item, "verdict", verdict) &&
           json_push_kv_int(item, "rc", rc) &&
           json_push_kv_str(item, "ts", ts ? ts : "");
}

static bool dvq_push_outcome_measure(
    struct json_value *item, const struct dvq_usage *usage,
    const struct dvq_artifact_roots *roots,
    const struct dvq_outcome_timing *timing)
{
    return dvq_push_usage_field(item, "seq", timing && timing->seq > 0 ?
                                timing->seq : -1) &&
           dvq_push_optional_text(item, "queued_ts",
                                  timing ? timing->queued_ts : NULL) &&
           dvq_push_usage_field(item, "started_unix",
                                timing && timing->started_unix > 0 ?
                                timing->started_unix : -1) &&
           dvq_push_usage_field(item, "tokens_used", usage->tokens) &&
           dvq_push_usage_field(item, "wall_ms", usage->wall_ms) &&
           dvq_push_sha256_field(item, "receipt_sha256",
                                 roots ? roots->receipt_sha256 : NULL) &&
           dvq_push_sha256_field(item, "candidate_sha256",
                                 roots ? roots->candidate_sha256 : NULL);
}

static bool dvq_push_outcome(struct json_value *arr, const char *name,
                             long long attempt, const char *verdict,
                             long long rc, const char *ts,
                             const struct dvq_usage *usage,
                             const struct dvq_artifact_roots *roots,
                             const struct dvq_outcome_timing *timing)
{
    struct json_value item;
    struct dvq_usage none;
    bool ok;
    if (!usage) {
        dvq_usage_unknown(&none);
        usage = &none;
    }
    json_init(&item);
    json_set_object(&item);
    ok = dvq_push_outcome_identity(&item, name, attempt, verdict, rc, ts) &&
         dvq_push_outcome_measure(&item, usage, roots, timing) &&
         json_push_back(arr, &item);
    json_free(&item);
    return ok;
}

/* ── orphan reclaim ──────────────────────────────────────────────────────
 * A claimant that dies between "mark running" and the run's first
 * artifact leaves a running row reap would skip forever (no receipt, no
 * rc line) and cancel refuses. Reap returns such a row to queued, and
 * only when BOTH hold: the run dir carries no artifact at all (so nothing
 * was ever submitted or launched), and the stamped claimant is provably
 * gone — the pid is dead, or a live pid carries a different kernel start
 * token (the pid was reused). An unknown claimant (a row from before the
 * stamp) and an undecidable liveness both count as alive. */

static const char *const dvq_run_artifacts[] = {
    "claim.json", "task.txt", "run.out", "receipt.json",
};

static bool dvq_run_artifact_free(const char *engine, const struct dvq_row *r)
{
    char path[4096 + 160];
    struct stat st;
    size_t i;
    for (i = 0; i < sizeof(dvq_run_artifacts) / sizeof(dvq_run_artifacts[0]);
         i++) {
        if (snprintf(path, sizeof(path), "%s/%s/a%lld/%s", engine, r->name,
                     r->attempt, dvq_run_artifacts[i]) >= (int)sizeof(path))
            return false;
        if (stat(path, &st) == 0 || errno != ENOENT)
            return false;
    }
    return true;
}

static bool dvq_owner_gone(const struct dvq_row *r)
{
    uint64_t token = 0;
    enum os_proc_liveness live;
    if (r->owner_pid <= 0)
        return false;
    live = os_proc_pid_liveness((uint64_t)r->owner_pid);
    if (live == OS_PROC_LIVENESS_DEAD)
        return true;
    if (live != OS_PROC_LIVENESS_RUNNING || r->owner_start <= 0)
        return false;
    if (!os_proc_pid_start_token((uint64_t)r->owner_pid, &token))
        return false;
    return token != (uint64_t)r->owner_start;
}

/* Requeue every orphan in rows (under the caller's queue lock). */
static long long dvq_reclaim_orphans(const char *engine, struct dvq_row *rows,
                                     size_t nrows)
{
    long long reclaimed = 0;
    size_t i;
    for (i = 0; i < nrows; i++) {
        struct dvq_row *r = &rows[i];
        if (strcmp(r->state, "running") != 0 || !dvq_owner_gone(r) ||
            !dvq_run_artifact_free(engine, r))
            continue;
        (void)snprintf(r->state, sizeof(r->state), "queued");
        r->worktree[0] = '\0';
        r->pid_or_unit[0] = '\0';
        r->started = 0;
        dvq_clear_owner(r);
        reclaimed++;
    }
    return reclaimed;
}

static bool dvq_receipt_since(const char *path, time_t stamp)
{
    struct stat st;
    return stat(path, &st) == 0 &&
           (stamp == 0 || st.st_mtime >= stamp);
}

/* Check every retained field before outcomes, .seen, or retries are written. */
static bool dvq_rows_encodable(const struct dvq_row *rows, size_t n)
{
    char line[DVQ_LINE_CAP];
    for (size_t i = 0; i < n; i++) {
        if (!dvq_encode_row(&rows[i], line, sizeof(line), NULL))
            return false;
    }
    return true;
}

struct dvq_reap_scan {
    struct dvq_dirs dirs;
    struct zcl_frame *fr; /* the reply's scratch: rows, the file buffers */
    struct dvq_row *rows;
    size_t nrows, caprows;
    char qpath[4096 + 32], opath[4096 + 32], stampp[4096 + 32];
    struct json_value outcomes;
    long long requeued, reclaimed, maxseq;
    time_t stamp;
    const char *error, *error_path;
};

struct dvq_reap_result {
    char verdict[128], ots[64];
    long long rc;
    struct dvq_usage usage;
    struct dvq_artifact_roots roots;
    struct dvq_outcome_timing timing;
};

static bool dvq_reap_append(struct dvq_reap_scan *s,
                            const struct dvq_row *r,
                            const struct dvq_reap_result *x)
{
    char line[DVQ_LINE_CAP], esc_verdict[256], esc_queued_ts[128];
    char receipt_field[70], candidate_field[70];
    int w;
    if (!dvq_escape(x->verdict, esc_verdict, sizeof(esc_verdict)) ||
        !dvq_escape(r->ts, esc_queued_ts, sizeof(esc_queued_ts))) {
        s->error = "cannot encode the outcome row";
        return false;
    }
    if (x->roots.receipt_sha256[0])
        (void)snprintf(receipt_field, sizeof(receipt_field),
                       "\"%s\"", x->roots.receipt_sha256);
    else
        (void)snprintf(receipt_field, sizeof(receipt_field), "null");
    if (x->roots.candidate_sha256[0])
        (void)snprintf(candidate_field, sizeof(candidate_field),
                       "\"%s\"", x->roots.candidate_sha256);
    else
        (void)snprintf(candidate_field, sizeof(candidate_field), "null");
    w = snprintf(line, sizeof(line),
                 "{\"ts\":\"%s\",\"name\":\"%s\",\"attempt\":"
                 "%lld,\"verdict\":\"%s\",\"rc\":%lld,"
                 "\"seq\":%lld,\"queued_ts\":\"%s\","
                 "\"started_unix\":%lld,"
                 "\"tokens_used\":%lld,\"wall_ms\":%lld,"
                 "\"receipt_sha256\":%s,\"candidate_sha256\":%s}\n",
                 x->ots, r->name, r->attempt, esc_verdict, x->rc,
                 r->seq, esc_queued_ts, r->started,
                 x->usage.tokens, x->usage.wall_ms,
                 receipt_field, candidate_field);
    if (w <= 0 || (size_t)w >= sizeof(line) ||
        !dvq_append_row(s->opath, line, (size_t)w)) {
        s->error = "cannot append the outcome row";
        return false;
    }
    return true;
}

static void dvq_reap_retry(struct dvq_reap_scan *s,
                           const struct dvq_row *r)
{
    /* Copy before growth: r points into rows and can dangle after it. */
    struct dvq_row back = *r;
    char line[DVQ_LINE_CAP], nts[64];
    struct dvq_row *grow;
    if (s->nrows == s->caprows) {
        size_t ncap = s->caprows == 0 ? 16 : s->caprows * 2;
        if (ncap > 65536)
            return;
        grow = (struct dvq_row *)zcl_frame_grow(
            s->fr, s->rows, s->nrows * sizeof(*s->rows),
            ncap * sizeof(*s->rows), "devagent.queue.rows");
        if (!grow)
            return;
        s->rows = grow;
        s->caprows = ncap;
    }
    dvq_now_iso(nts);
    back.seq = ++s->maxseq;
    back.attempt++;
    back.state[0] = '\0';
    (void)snprintf(back.state, sizeof(back.state), "queued");
    back.worktree[0] = '\0';
    back.pid_or_unit[0] = '\0';
    back.started = 0;
    dvq_clear_owner(&back);
    (void)snprintf(back.ts, sizeof(back.ts), "%s", nts);
    if (dvq_encode_row(&back, line, sizeof(line), NULL)) {
        s->rows[s->nrows++] = back;
        s->requeued++;
    } else {
        s->maxseq--;
    }
}

/* Record one finished run. *retry says the row earns a queued retry; the
 * caller appends it, because that grows rows, which lives as long as the
 * scan and so cannot be allocated inside the run's scope. */
static bool dvq_reap_record(struct dvq_reap_scan *s, struct dvq_row *r,
                            struct dvq_reap_result *x, bool have_receipt,
                            const char *seen, const char *runtext,
                            size_t runlen, bool *retry)
{
    char now[32];
    if (have_receipt) {
        if (!dvq_receipt_verdict(s->dirs.engine, r->name, r->attempt,
                                 x->verdict, sizeof(x->verdict),
                                 &x->usage, &x->roots))
            (void)snprintf(x->verdict, sizeof(x->verdict), "unknown");
    } else {
        (void)snprintf(x->verdict, sizeof(x->verdict), "no-receipt");
    }
    dvq_now_iso(x->ots);
    if (!dvq_push_outcome(&s->outcomes, r->name, r->attempt, x->verdict,
                          x->rc, x->ots, &x->usage, &x->roots, &x->timing)) {
        s->error = "cannot encode the outcome reply";
        return false;
    }
    if (!dvq_reap_append(s, r, x))
        return false;
    /* Mark seen before retrying, so a retry never double-records. */
    (void)snprintf(now, sizeof(now), "%lld", (long long)platform_time_wall_unix());
    (void)dvq_write_file(seen, now, strlen(now));
    *retry = runlen > 0 && dvq_rate_limited(runtext) && r->attempt < 3;
    return true;
}

/* Read and record one completed run; unfinished or already-seen runs skip.
 * The run's output is read into scratch the call owns: the scope closes
 * before it returns, so a beat over any number of finished runs holds one
 * 1 MiB buffer, not one per run. Only values leave the scope: *retry is
 * the caller's to act on once the scope has closed. */
static bool dvq_reap_run(struct dvq_reap_scan *s, size_t i, bool *retry)
{
    struct zcl_frame_mark m;
    struct dvq_row *r = &s->rows[i];
    char dir[4096 + 128], receipt[4096 + 160], runout[4096 + 160];
    char seen[4096 + 160];
    char *runtext;
    size_t runlen = 0;
    FILE *probe;
    bool have_receipt, ok = true;
    struct dvq_reap_result x = {.rc = -1,
        .timing = {.seq = r->seq, .started_unix = r->started}};
    *retry = false;
    dvq_usage_unknown(&x.usage);
    (void)snprintf(x.timing.queued_ts, sizeof(x.timing.queued_ts), "%s", r->ts);
    if (snprintf(dir, sizeof(dir), "%s/%s/a%lld", s->dirs.engine, r->name,
                 r->attempt) >= (int)sizeof(dir) ||
        snprintf(receipt, sizeof(receipt), "%s/receipt.json", dir) >=
            (int)sizeof(receipt) ||
        snprintf(runout, sizeof(runout), "%s/run.out", dir) >=
            (int)sizeof(runout) ||
        snprintf(seen, sizeof(seen), "%s/.seen", dir) >= (int)sizeof(seen))
        return true;
    probe = fopen(seen, "rb");
    if (probe) {
        (void)fclose(probe);
        return true;
    }
    /* >= includes a receipt written in the stamp's second. .seen excludes
     * already-recorded receipts, so this cannot double-record a run. */
    have_receipt = dvq_receipt_since(receipt, s->stamp);
    m = zcl_frame_mark(s->fr);
    runtext = (char *)zcl_frame_alloc(s->fr, DVQ_FILE_CAP,
                                      "devagent.queue.runout");
    if (!runtext) {
        zcl_frame_release_to(s->fr, m);
        return true;
    }
    if (dvq_read_file(runout, runtext, DVQ_FILE_CAP, &runlen))
        x.rc = dvq_runout_rc(s->fr, runtext);
    else
        runlen = 0;
    if (have_receipt || x.rc >= 0)
        ok = dvq_reap_record(s, r, &x, have_receipt, seen, runtext, runlen,
                             retry);
    zcl_frame_release_to(s->fr, m);
    return ok;
}

static bool dvq_reap_seen(const struct dvq_reap_scan *s,
                          const struct dvq_row *r)
{
    char dir[4096 + 128], seen[4096 + 160];
    FILE *probe;
    if (strcmp(r->state, "running") != 0)
        return false;
    if (snprintf(dir, sizeof(dir), "%s/%s/a%lld", s->dirs.engine,
                 r->name, r->attempt) >= (int)sizeof(dir) ||
        snprintf(seen, sizeof(seen), "%s/.seen", dir) >= (int)sizeof(seen))
        return false;
    probe = fopen(seen, "rb");
    if (!probe)
        return false;
    (void)fclose(probe);
    return true;
}

static bool dvq_reap_rows(struct dvq_reap_scan *s)
{
    size_t kept = 0;
    s->caprows = s->nrows;
    s->reclaimed = dvq_reclaim_orphans(s->dirs.engine, s->rows, s->nrows);
    for (size_t i = 0; i < s->nrows; i++) {
        if (s->rows[i].seq > s->maxseq)
            s->maxseq = s->rows[i].seq;
    }
    for (size_t i = 0; i < s->nrows; i++) {
        bool retry;
        if (strcmp(s->rows[i].state, "running") != 0)
            continue;
        /* The run's scope closes inside dvq_reap_run. The retry grows
         * rows, which lives as long as the scan, so it is appended here,
         * outside that scope: nothing allocated inside a scope may
         * outlive it. */
        if (!dvq_reap_run(s, i, &retry))
            return false;
        if (retry)
            dvq_reap_retry(s, &s->rows[i]);
    }
    /* Drop seen running rows; queued retries survive. */
    for (size_t i = 0; i < s->nrows; i++) {
        if (!dvq_reap_seen(s, &s->rows[i]))
            s->rows[kept++] = s->rows[i];
    }
    s->nrows = kept;
    if (!dvq_rewrite_rows(s->dirs.queue, s->qpath, s->rows, s->nrows)) {
        s->error = "cannot rewrite the queue file";
        s->error_path = s->qpath;
        return false;
    }
    return true;
}

static void dvq_reap(const struct zcl_command_request *req,
                     struct zcl_command_reply *reply)
{
    struct dvq_reap_scan s = {0};
    struct stat st;
    int lock;
    bool ok;
    (void)req;
    s.fr = &reply->scratch;
    if (!dvq_dirs_resolve(&s.dirs, true)) {
        dvq_fail(reply, "STATE_DIR_FAILED", "reap",
                 "cannot resolve the owner-private state root",
                 "platform_state_root");
        return;
    }
    if (snprintf(s.qpath, sizeof(s.qpath), "%s/queue.jsonl", s.dirs.queue) >=
            (int)sizeof(s.qpath) ||
        snprintf(s.opath, sizeof(s.opath), "%s/outcomes.jsonl", s.dirs.queue) >=
            (int)sizeof(s.opath) ||
        snprintf(s.stampp, sizeof(s.stampp), "%s/.reap_stamp", s.dirs.queue) >=
            (int)sizeof(s.stampp)) {
        dvq_fail(reply, "QUEUE_READ_FAILED", "reap",
                 "the queue paths do not fit their buffers",
                 "platform_state_root too long");
        return;
    }
    if (stat(s.stampp, &st) == 0)
        s.stamp = st.st_mtime;
    lock = dvq_lock(s.dirs.queue);
    if (lock < 0) {
        dvq_fail(reply, "QUEUE_READ_FAILED", "reap",
                 "cannot take the queue lock", s.qpath);
        return;
    }
    if (!dvq_load_rows(s.fr, s.qpath, &s.rows, &s.nrows)) {
        dvq_unlock(lock);
        dvq_fail(reply, "QUEUE_READ_FAILED", "reap",
                 "cannot read the queue file", s.qpath);
        return;
    }
    json_init(&s.outcomes);
    json_set_array(&s.outcomes);
    s.error_path = s.opath;
    ok = dvq_rows_encodable(s.rows, s.nrows);
    if (!ok) {
        s.error = "cannot encode the queue rows";
        s.error_path = s.qpath;
    } else
        ok = dvq_reap_rows(&s);
    if (ok) {
        char now[32];
        (void)snprintf(now, sizeof(now), "%lld", (long long)platform_time_wall_unix());
        (void)dvq_write_file(s.stampp, now, strlen(now));
    }
    dvq_unlock(lock);
    if (!ok) {
        json_free(&s.outcomes);
        dvq_fail(reply, "QUEUE_WRITE_FAILED", "reap", s.error, s.error_path);
        return;
    }
    (void)json_push_kv_str(&reply->data, "leaf", DVQ_LEAF);
    (void)json_push_kv_str(&reply->data, "state", "reaped");
    (void)json_push_kv(&reply->data, "outcomes", &s.outcomes);
    json_free(&s.outcomes);
    (void)json_push_kv_int(&reply->data, "requeued", s.requeued);
    (void)json_push_kv_int(&reply->data, "reclaimed", s.reclaimed);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
}

/* ── status ────────────────────────────────────────────────────────────── */

/* A string, or JSON null when empty: an absent value is never "". Returns
 * false when a nonempty source did not come out a string: json_set_str
 * degrades to JSON_NULL when its strdup fails, and reporting that would
 * mark present metadata absent. */
static bool dvq_str_or_null(struct json_value *v, const char *s)
{
    json_init(v);
    if (!s || !s[0]) {
        json_set_null(v);
        return true;
    }
    json_set_str(v, s);
    return v->type == JSON_STR;
}

/* What holds a queued row back, or JSON null when it is READY: the ref,
 * that ref's state (terminal, queued, running, absent), its current
 * attempt, and the verdict that attempt ended with (null while pending). */
static void dvq_blocker_json(struct json_value *out, const char *ref,
                             const struct dvq_dep *dep)
{
    struct json_value verdict, attempt;
    json_init(out);
    if (!ref) {
        json_set_null(out);
        return;
    }
    json_set_object(out);
    /* The blocker verdict is diagnostic: a duplication failure there reads
     * as a pending verdict, and this object's pushes are already ignored. */
    (void)dvq_str_or_null(&verdict, dep->verdict);
    json_init(&attempt);
    if (dep->attempt > 0)
        json_set_int(&attempt, dep->attempt);
    else
        json_set_null(&attempt);
    (void)(json_push_kv_str(out, "ref", ref) &&
           json_push_kv_str(out, "state", dep->state) &&
           json_push_kv(out, "attempt", &attempt) &&
           json_push_kv(out, "verdict", &verdict));
    json_free(&verdict);
    json_free(&attempt);
}

/* Push one prepared metadata value under key, then confirm the landed deep
 * copy kept its type: json_push_kv refuses an incomplete copy, and the
 * landed-type check independently pins what the row reports. */
static bool dvq_push_checked(struct json_value *item, const char *key,
                             const struct json_value *v)
{
    const struct json_value *landed;
    size_t at = json_size(item);
    enum json_type want = v->type;
    if (!json_push_kv(item, key, v))
        return false;
    landed = json_at(item, at);
    return landed && landed->type == want;
}

/* After the whole-row deep copy into arr, every top-level field must keep
 * its built type: json_push_back refuses an incomplete copy, and this
 * independent check pins the landed types either way. */
static bool dvq_landed_types_ok(const struct json_value *arr,
                                const struct json_value *item)
{
    const struct json_value *landed;
    size_t i;
    if (!json_size(arr))
        return false;
    landed = json_at(arr, json_size(arr) - 1);
    if (!landed || landed->num_children != item->num_children)
        return false;
    for (i = 0; i < item->num_children; i++) {
        if (landed->children[i].type != item->children[i].type)
            return false;
    }
    return true;
}

/* The persisted metadata every row reports: each absent field is an
 * explicit JSON null, never "" or 0. With full set (running rows),
 * priority and depends_on ride along. An allocation failure on any
 * nonempty source refuses the row: present metadata is never reported
 * absent. */
/* The engine a row dispatches on: a pre-engine row is a glm row. */
static const char *dvq_engine_label(const struct dvq_row *r)
{
    return r->engine[0] ? r->engine : "glm";
}

static bool dvq_push_row_metadata(struct json_value *item,
                                  const struct dvq_row *r, bool full)
{
    struct json_value gv, pv, bv, mv, dv, ev;
    bool ok;
    /* Every value prepares unconditionally so all four stay safe to free. */
    ok = dvq_str_or_null(&gv, r->group);
    ok = dvq_str_or_null(&pv, r->path) && ok;
    ok = dvq_str_or_null(&bv, r->brief) && ok;
    ok = dvq_str_or_null(&mv, r->model) && ok;
    ok = dvq_str_or_null(&ev, dvq_engine_label(r)) && ok;
    if (ok)
        ok = dvq_push_checked(item, "group", &gv) &&
             dvq_push_checked(item, "path", &pv) &&
             dvq_push_checked(item, "brief", &bv) &&
             dvq_push_checked(item, "model", &mv) &&
             dvq_push_checked(item, "engine", &ev);
    json_free(&gv);
    json_free(&pv);
    json_free(&bv);
    json_free(&mv);
    json_free(&ev);
    if (!ok || !full)
        return ok;
    ok = dvq_str_or_null(&dv, r->depends_on);
    if (ok)
        ok = json_push_kv_int(item, "priority", r->priority) &&
             dvq_push_checked(item, "depends_on", &dv);
    json_free(&dv);
    return ok;
}

/* One queued row with its READY verdict from the picker's own gates; a
 * READY row counts into *nready. */
static bool dvq_push_queued(struct json_value *arr, struct zcl_frame *fr,
                            const struct dvq_row *rows, size_t n, size_t i,
                            const char *opath, long long *nready)
{
    const struct dvq_row *r = &rows[i];
    struct json_value item, blocker;
    struct dvq_dep dep;
    const char *ref = NULL;
    bool ready = dvq_row_gate(fr, rows, n, i, opath, &dep, &ref);
    bool ok;
    *nready += ready ? 1 : 0;
    dvq_blocker_json(&blocker, ref, &dep);
    json_init(&item);
    json_set_object(&item);
    ok = json_push_kv_int(&item, "seq", r->seq) &&
         json_push_kv_str(&item, "name", r->name) &&
         json_push_kv_str(&item, "kind", r->kind) &&
         json_push_kv_int(&item, "attempt", r->attempt) &&
         dvq_push_row_metadata(&item, r, false) &&
         json_push_kv_str(&item, "ts", r->ts) &&
         json_push_kv_int(&item, "priority", r->priority) &&
         json_push_kv_str(&item, "depends_on", r->depends_on) &&
         json_push_kv_bool(&item, "ready", ready) &&
         json_push_kv(&item, "blocker", &blocker) &&
         json_push_back(arr, &item) &&
         dvq_landed_types_ok(arr, &item);
    json_free(&item);
    json_free(&blocker);
    return ok;
}

/* The human line for one queued row: READY rows plain, held rows say
 * which ref holds them — blocked by a terminal or absent ref, waiting on
 * a pending one. Returns snprintf's count. */
static int dvq_screen_queued(struct zcl_frame *fr, char *out, size_t cap,
                             const struct dvq_row *rows, size_t n, size_t i,
                             const char *opath)
{
    const struct dvq_row *r = &rows[i];
    struct dvq_dep dep;
    const char *ref = NULL;
    bool pending;
    if (dvq_row_gate(fr, rows, n, i, opath, &dep, &ref))
        return snprintf(out, cap, "  #%lld queued  %-12s %-13s a%-3lld\n", r->seq,
                        r->name, dvq_engine_label(r), r->attempt);
    if (dep.attempt <= 0)
        return snprintf(out, cap,
                        "  #%lld queued  %-12s %-13s a%-3lld blocked by %s "
                        "(absent)\n", r->seq, r->name, dvq_engine_label(r), r->attempt,
                        ref);
    pending = strcmp(dep.state, "terminal") != 0;
    return snprintf(out, cap, "  #%lld queued  %-12s %-13s a%-3lld %s %s a%lld %s\n",
                    r->seq, r->name, dvq_engine_label(r), r->attempt,
                    pending ? "waiting on" : "blocked by", ref, dep.attempt,
                    pending ? dep.state : dep.verdict);
}

/* The claimant a resident worker persisted in the run's claim.json, so a
 * running row names who claimed it. Empty when the row was launched by
 * `next` (no claim file) or the file does not read: the caller reports
 * that as JSON null, never as a guessed name. */
static void dvq_claim_worker(const char *engine, const struct dvq_row *r,
                             char *out, size_t cap)
{
    char path[4096 + 256], text[DVQ_LINE_CAP];
    out[0] = '\0';
    if (!engine || snprintf(path, sizeof(path), "%s/%s/a%lld/claim.json",
                            engine, r->name,
                            r->attempt) >= (int)sizeof(path))
        return;
    if (!dvq_read_file(path, text, sizeof(text), NULL) ||
        !dvq_line_str(text, "worker", out, cap))
        out[0] = '\0';
}

/* started <= 0 is the never-started sentinel, not the Unix epoch.
 * Negative asks the status row to emit null instead of a duration. */
static long long dvq_run_age(long long now, long long started)
{
    long long age;
    if (started <= 0)
        return -1;
    age = now - started;
    if (age < 0)
        return 0;
    return age;
}

static bool dvq_push_running(struct json_value *arr, const struct dvq_row *r,
                             long long now, const char *engine)
{
    struct json_value item, nv;
    char worker[64];
    long long age = dvq_run_age(now, r->started);
    bool ok;
    dvq_claim_worker(engine, r, worker, sizeof(worker));
    json_init(&nv);
    if (worker[0])
        json_set_str(&nv, worker);
    else
        json_set_null(&nv);
    json_init(&item);
    json_set_object(&item);
    ok = json_push_kv_int(&item, "seq", r->seq) &&
         json_push_kv_str(&item, "name", r->name) &&
         json_push_kv_str(&item, "kind", r->kind) &&
         json_push_kv_int(&item, "attempt", r->attempt) &&
         dvq_push_row_metadata(&item, r, true) &&
         json_push_kv_str(&item, "worktree", r->worktree) &&
         json_push_kv_str(&item, "pid_or_unit", r->pid_or_unit) &&
         dvq_push_usage_field(&item, "age_s", age) &&
         json_push_kv_str(&item, "owner_liveness", dvq_owner_liveness(r)) &&
         json_push_kv(&item, "worker", &nv) &&
         json_push_back(arr, &item) &&
         dvq_landed_types_ok(arr, &item);
    json_free(&item);
    json_free(&nv);
    return ok;
}

/* A warm entry whose NB lock holds right now counts as free. The probe
 * never holds the lock past this call. */
/* One status screen row. 0 means this state is not shown. */
static int dvq_screen_row(struct zcl_frame *fr, char *out, size_t cap,
                          const struct dvq_row *rows, size_t nrows, size_t i,
                          const char *opath, long long now)
{
    const struct dvq_row *r = &rows[i];
    long long age;
    if (strcmp(r->state, "running") == 0) {
        age = dvq_run_age(now, r->started);
        if (age < 0)
            return snprintf(out, cap,
                            "  #%lld %-7s %-12s %-13s a%-3lld %s age unknown\n",
                            r->seq, "running", r->name, dvq_engine_label(r),
                            r->attempt, r->worktree);
        return snprintf(out, cap, "  #%lld %-7s %-12s %-13s a%-3lld %s age %llds\n",
                        r->seq, "running", r->name, dvq_engine_label(r), r->attempt, r->worktree,
                        age);
    }
    if (strcmp(r->state, "WAITING_EXTERNAL") == 0)
        return snprintf(out, cap, "  #%lld WAITING_EXTERNAL %-12s %-13s a%-3lld %s\n",
                        r->seq, r->name, dvq_engine_label(r), r->attempt, r->depends_on);
    if (strcmp(r->state, "queued") == 0)
        return dvq_screen_queued(fr, out, cap, rows, nrows, i, opath);
    return 0;
}

/* Human screen. False only when the header itself does not fit. */
static bool dvq_status_screen(struct zcl_frame *fr, char *screen, size_t cap,
                              const struct dvq_row *rows, size_t nrows,
                              const char *opath, long long queued_ready,
                              size_t nqueued, size_t nrunning,
                              const struct dvq_pool_census *census,
                              long long now)
{
    char poolline[220];
    size_t used, i;
    int w;
    dvq_pool_line(poolline, sizeof(poolline), census);
    w = snprintf(screen, cap, "queue: %llu queued (%lld ready), %llu running (%s)\n",
                 (unsigned long long)nqueued, queued_ready,
                 (unsigned long long)nrunning, poolline);
    if (w <= 0 || (size_t)w >= cap)
        return false;
    used = (size_t)w;
    for (i = 0; i < nrows; i++) {
        if (i >= 40) {
            w = snprintf(screen + used, cap - used, "  ... and %llu more\n",
                         (unsigned long long)(nrows - i));
            if (w > 0 && (size_t)w < cap - used)
                used += (size_t)w;
            break;
        }
        w = dvq_screen_row(fr, screen + used, cap - used, rows, nrows, i, opath,
                           now);
        if (w < 0 || (size_t)w >= cap - used)
            break;
        used += (size_t)w;
    }
    return true;
}

/* The final status emission is checked end to end: json_push_kv's deep
 * copy can degrade under allocation failure while reporting success, so
 * every push goes through dvq_push_checked, which requires the landed
 * child to keep the intended type; the whole status refuses rather than
 * shipping nulls or half-copied arrays. */
static bool dvq_status_emit(struct zcl_command_reply *reply,
                            const struct json_value *queued,
                            const struct json_value *running,
                            const struct json_value *outcomes,
                            const struct json_value *pool,
                            long long queued_ready, bool want_json,
                            const char *screen)
{
    struct json_value lv, qt, qr;
    bool ok = dvq_str_or_null(&lv, DVQ_LEAF);
    json_init(&qt);
    json_set_int(&qt, (long long)queued->num_children);
    json_init(&qr);
    json_set_int(&qr, queued_ready);
    if (ok) ok = dvq_push_checked(&reply->data, "leaf", &lv);
    if (ok) ok = dvq_push_checked(&reply->data, "queued", queued);
    if (ok) ok = dvq_push_checked(&reply->data, "queued_total", &qt);
    if (ok) ok = dvq_push_checked(&reply->data, "queued_ready", &qr);
    if (ok) ok = dvq_push_checked(&reply->data, "running", running);
    if (ok) ok = dvq_push_checked(&reply->data, "outcomes", outcomes);
    if (ok) ok = dvq_push_checked(&reply->data, "pool", pool);
    if (ok && !want_json) {
        struct json_value sv;
        ok = dvq_str_or_null(&sv, screen) &&
             dvq_push_checked(&reply->data, "screen", &sv);
        json_free(&sv);
    }
    json_free(&lv);
    json_free(&qt);
    json_free(&qr);
    return ok;
}

static bool dvq_status_want_json(const struct zcl_command_request *req)
{
    const struct json_value *jv;
    if (req && req->input) {
        jv = json_get(req->input, "json");
        return jv && json_get_bool(jv);
    }
    return false;
}

static bool dvq_status_push_rows(struct zcl_frame *fr,
                                 const struct dvq_row *rows, size_t nrows,
                                 const char *opath, long long now,
                                 const char *engine, struct json_value *queued,
                                 struct json_value *running,
                                 long long *queued_ready)
{
    for (size_t i = 0; i < nrows; i++) {
        if (strcmp(rows[i].state, "queued") == 0) {
            if (!dvq_push_queued(queued, fr, rows, nrows, i, opath,
                                 queued_ready))
                return false;
        } else if (strcmp(rows[i].state, "running") == 0) {
            if (!dvq_push_running(running, &rows[i], now, engine))
                return false;
        }
    }
    return true;
}

/* Last 10 outcome rows into the outcomes array. The outcomes file is read
 * into scratch the function owns: the scope closes before it returns. */
static bool dvq_status_push_outcomes(struct zcl_frame *fr,
                                     const char *opath,
                                     struct json_value *outcomes)
{
    struct zcl_frame_mark m;
    char *text;
    m = zcl_frame_mark(fr);
    text = (char *)zcl_frame_alloc(fr, DVQ_FILE_CAP, "devagent.queue.outcomes");
    if (!text) {
        zcl_frame_release_to(fr, m);
        return false;
    }
    if (dvq_read_file(opath, text, DVQ_FILE_CAP, NULL)) {
        struct {
            char name[80];
            long long attempt;
            char verdict[128];
            long long rc;
            char ts[64];
            struct dvq_usage usage;
            struct dvq_artifact_roots roots;
            struct dvq_outcome_timing timing;
        } last[10];
        size_t kept = 0;
        char *save = NULL, *line;
        for (line = strtok_r(text, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
            char name[80], verdict[128], ts[64];
            long long attempt = 0, rc = -1;
            if (!dvq_line_str(line, "name", name, sizeof(name)) ||
                !dvq_line_int(line, "attempt", &attempt))
                continue;
            (void)dvq_line_str(line, "verdict", verdict, sizeof(verdict));
            (void)dvq_line_int(line, "rc", &rc);
            (void)dvq_line_str(line, "ts", ts, sizeof(ts));
            if (kept == sizeof(last) / sizeof(last[0])) {
                for (size_t k = 1; k < kept; k++)
                    last[k - 1] = last[k];
                kept--;
            }
            memset(&last[kept], 0, sizeof(last[kept]));
            (void)snprintf(last[kept].name, sizeof(last[kept].name), "%s",
                           name);
            last[kept].attempt = attempt;
            (void)snprintf(last[kept].verdict, sizeof(last[kept].verdict),
                           "%s", verdict);
            last[kept].rc = rc;
            (void)snprintf(last[kept].ts, sizeof(last[kept].ts), "%s", ts);
            (void)dvq_line_int(line, "seq", &last[kept].timing.seq);
            (void)dvq_line_str(line, "queued_ts",
                               last[kept].timing.queued_ts,
                               sizeof(last[kept].timing.queued_ts));
            (void)dvq_line_int(line, "started_unix",
                               &last[kept].timing.started_unix);
            dvq_usage_from_text(line, &last[kept].usage);
            memset(&last[kept].roots, 0, sizeof(last[kept].roots));
            (void)dvq_line_str(line, "receipt_sha256",
                               last[kept].roots.receipt_sha256,
                               sizeof(last[kept].roots.receipt_sha256));
            (void)dvq_line_str(line, "candidate_sha256",
                               last[kept].roots.candidate_sha256,
                               sizeof(last[kept].roots.candidate_sha256));
            kept++;
        }
        for (size_t k = 0; k < kept; k++) {
            if (!dvq_push_outcome(outcomes, last[k].name, last[k].attempt,
                                  last[k].verdict, last[k].rc, last[k].ts,
                                  &last[k].usage, &last[k].roots,
                                  &last[k].timing))
                break;
        }
    }
    zcl_frame_release_to(fr, m);
    return true;
}

static void dvq_status(const struct zcl_command_request *req,
                       struct zcl_command_reply *reply)
{
    struct dvq_dirs d;
    struct dvq_row *rows = NULL;
    size_t nrows = 0;
    char qpath[4096 + 32], opath[4096 + 32], poolpath[4096 + 32];
    struct json_value queued, running, outcomes, pool;
    long long queued_ready = 0;
    struct dvq_pool_census census;
    long long now = (long long)platform_time_wall_unix();
    bool want_json = false;
    char screen[16384];
    want_json = dvq_status_want_json(req);
    if (!dvq_dirs_resolve(&d, false)) {
        dvq_fail(reply, "STATE_DIR_FAILED", "status",
                 "cannot resolve the owner-private state root",
                 "platform_state_root");
        return;
    }
    if (snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", d.queue) >=
            (int)sizeof(qpath) ||
        snprintf(opath, sizeof(opath), "%s/outcomes.jsonl", d.queue) >=
            (int)sizeof(opath) ||
        snprintf(poolpath, sizeof(poolpath), "%s/pool.txt", d.queue) >=
            (int)sizeof(poolpath)) {
        dvq_fail(reply, "QUEUE_READ_FAILED", "status",
                 "the queue paths do not fit their buffers",
                 "platform_state_root too long");
        return;
    }
    if (!dvq_load_rows(&reply->scratch, qpath, &rows, &nrows)) {
        dvq_fail(reply, "QUEUE_READ_FAILED", "status",
                 "cannot read the queue file", qpath);
        return;
    }
    json_init(&queued);
    json_set_array(&queued);
    json_init(&running);
    json_set_array(&running);
    json_init(&outcomes);
    json_set_array(&outcomes);
    json_init(&pool);
    json_set_object(&pool);
    if (!dvq_status_push_rows(&reply->scratch, rows, nrows, opath, now,
                              d.engine, &queued, &running, &queued_ready))
        goto fail;
    /* Last 10 outcome rows, oldest first. */
    if (!dvq_status_push_outcomes(&reply->scratch, opath, &outcomes))
        goto fail;
    dvq_pool_take(&reply->scratch, poolpath, &census);
    /* known FIRST, then every count, which are null — never 0 — when the pool
     * was not measured, so a consumer reading only the numbers cannot mistake
     * "nobody listed a pool here" for "the pool is empty". `blocked` names the
     * ONE reason dispatch is impossible, so no caller has to infer it from a
     * set of zeroes, and "idle" can never stand in for "cannot dispatch". */
    if (!dvq_status_pool(&pool, &census))
        goto fail;
    if (!want_json &&
        !dvq_status_screen(&reply->scratch, screen, sizeof(screen), rows,
                           nrows, opath, queued_ready, queued.num_children,
                           running.num_children, &census, now))
        goto fail;
    if (!dvq_status_emit(reply, &queued, &running, &outcomes, &pool,
                         queued_ready, want_json, screen))
        goto fail;
    json_free(&queued);
    json_free(&running);
    json_free(&outcomes);
    json_free(&pool);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
    return;
fail:
    json_free(&queued);
    json_free(&running);
    json_free(&outcomes);
    json_free(&pool);
    /* A failed status must not carry the partial projection an encode
     * failure leaves behind, and dvq_fail pushes its own leaf: reset the
     * reply body before the failure envelope. */
    json_free(&reply->data);
    json_init(&reply->data);
    json_set_object(&reply->data);
    dvq_fail(reply, "QUEUE_READ_FAILED", "status",
             "cannot encode the status reply", qpath);
}

/* ── dispatcher ────────────────────────────────────────────────────────── */

/* The backpressure bound a preflight reports queue_full against: post
 * refuses QUEUE_FULL while this many rows are already queued. One
 * accessor rather than a second copy of the constant, so the report and
 * the refusal cannot drift apart. */
int zcl_devagent_queue_queued_max(void)
{
    return DVQ_QUEUED_MAX;
}

void zcl_native_handle_dev_agent_queue(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    const char *action;
    if (!reply)
        return;
    if (!request || !request->input) {
        dvq_fail(reply, "BAD_INPUT", "route",
                 "dev.agent.queue needs an action: post|next|claim|reap|status|cancel",
                 "request.input was missing");
        return;
    }
    action = dvq_str(request, "action");
    if (!action) {
        dvq_fail(reply, "BAD_INPUT", "route",
                 "dev.agent.queue needs an action: post|next|claim|reap|status|cancel",
                 "input.action missing or empty");
        return;
    }
    if (strcmp(action, "post") == 0) {
        dvq_post(request, reply);
        return;
    }
    if (strcmp(action, "next") == 0) {
        dvq_next(request, reply);
        return;
    }
    if (strcmp(action, "claim") == 0) {
        dvq_claim(request, reply);
        return;
    }
    if (strcmp(action, "reap") == 0) {
        dvq_reap(request, reply);
        return;
    }
    if (strcmp(action, "cancel") == 0) {
        dvq_cancel(request, reply);
        return;
    }
    if (strcmp(action, "status") == 0) {
        dvq_status(request, reply);
        return;
    }
    dvq_fail(reply, "UNKNOWN_ACTION", "route",
             "action is one of post|next|claim|reap|status|cancel",
             "input.action unknown");
}

void zcl_native_handle_dev_agent_queue_reprioritize(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    if (!reply) return;
    dvq_reprioritize(request, reply);
}

void zcl_native_handle_dev_agent_queue_cancel_exact(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    if (!reply) return;
    dvq_cancel_exact(request, reply);
}
