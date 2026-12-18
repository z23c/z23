/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * dev.land.reverify_offer --check=verify and --check=gate: the general
 * re-verification of ANY offered commit (native_dev_land_offer.c keeps the
 * complexity-split mode,
 * --check=cx, byte-identical and calls in here for the rest).
 *
 * In the scratch worktree reverify_offer already made (a detached worktree at
 * the offered base, under a private temp directory), the offered commit is
 * cherry-picked as a REAL commit (so `ONLY=@changed` sees it). An offer is
 * exactly one commit: dev.land.send refuses anything but one commit beyond
 * origin/main (SEND_NOT_SINGLE), so this mode takes that and refuses the rest
 * with a typed refusal, REVERIFY_MERGE (a merge commit) or REVERIFY_NOT_SINGLE
 * (any count but one); a conflict is REVERIFY_APPLY. The focused proof the
 * land queue uses then runs
 * as one child: `devbuild --wait --project z23 make -jN agent-verify
 * ONLY=@changed`, which already includes the fast lint step. -jN is
 * platform_build_jobs_arg()'s count (CPUs and memory budget, capped by
 * ZCL_BUILD_MAX_JOBS), as for the land qualify build: without it the
 * top-level make built serially, one or two compiles at a time, and a peer
 * re-verify took 38+ minutes beside a -j28 gate on the same host. The admission
 * rail is mandatory: with no devbuild installed the run refuses
 * REVERIFY_NO_RAIL before anything is applied or built; there is no direct
 * make. Tests reach it only through the zcl_dlr_verify_seam_set() seam.
 * The child runs in the scratch worktree and nowhere else, with stdout and
 * stderr merged. Its wall time is bounded by --timeout_s (default 3600,
 * 1..86400); on timeout its whole process group is killed.
 *
 * Evidence is read from agent-verify's own verdict file in the scratch
 * worktree (build/scratch/agent-verify.rc, truncated at its start, ending in
 * `agent-verify: OK` or `FAILED (...)`), not from a head-truncated capture:
 * a pass needs that last line, and a failure's evidence is that file's tail.
 * The offered base pins selection and changed-file compilation. The verdict
 * selection line must show at least one group and the offered base; otherwise
 * REVERIFY_EMPTY_SELECTION or REVERIFY_SELECTION_BASE refuses the run.
 *
 * --check=gate (additive; verify and cx are untouched) makes the proof the one
 * the land queue's gate runs: after the cherry-pick, through the same rail and
 * in the same scratch worktree, (1) the lint preparation land qualify uses,
 * its make goals taken from native_dev_land_qualify.c (docs-capability-
 * inventory, dev-bin, install-hooks, lint-ready), each as
 * `devbuild --wait --project z23 make -jN GOAL`; (2) full lint as
 * `devbuild --wait --project z23 env ZCL_LINT_TU_CACHE=0 make -jN lint`, as
 * the land proof runs it, passing only on exit 0 plus "LINT: all checks
 * passed" (qualify's own test); (3) the agent-verify child above. Qualify's
 * fetch, rebase and signed-tip steps are not run: the offered commit is a
 * synthesized one. The default --timeout_s is 7200 (verify keeps 3600) and
 * the one bound covers all three steps together. Added refusals:
 * REVERIFY_LINT_FAILED (the first FAIL line, else the tail, as evidence;
 * agent-verify then does not run), REVERIFY_PREPARE_FAILED (a preparation
 * step's exit; REVERIFY_SETUP when it could not start), and a step past the
 * bound is REVERIFY_VERIFY_TIMEOUT. A gate pass is signed with checks
 * "bundle_sha256,bundle_verify,head,base,lint,agent_verify".
 *
 * Trust: fetched code executes only inside this bounded build/test child,
 * under this box's local policy (the host rail, the time bound, the scratch
 * worktree that is always removed). Offers come only from allowlisted
 * authors, as for every other reverify_offer mode. This is not a sandbox.
 *
 * Refusals: REVERIFY_NO_RAIL, REVERIFY_MERGE, REVERIFY_NOT_SINGLE,
 * REVERIFY_APPLY, REVERIFY_VERIFY_FAILED (the child's exit and the tail of
 * the verdict file as evidence), REVERIFY_VERIFY_TIMEOUT (the bound that was
 * hit), REVERIFY_EMPTY_SELECTION, REVERIFY_SELECTION_BASE, REVERIFY_SETUP
 * (the child could not be started), and for gate REVERIFY_LINT_FAILED and
 * REVERIFY_PREPARE_FAILED. A bad --check (cx, verify or gate) or --timeout_s is
 * OFFER_BAD_ARGUMENT (reverify_offer) or QUALIFY_BAD_ARGUMENT
 * (qualify_offer). A pass is signed with checks
 * "bundle_sha256,bundle_verify,head,base,agent_verify" (gate: see above).
 */

#include "command/native_dev_land_remote_shared.h"

#include "base/safe_alloc.h"
#include "command/native_dev_land_qualify.h"
#include "platform/clock.h"
#include "platform/logical_cpu.h"
#include "util/spawn.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DLRV_OUT_MAX (256u * 1024u)
#define DLRV_RC "build/scratch/agent-verify.rc"
#define DLRV_RC_MAX (64u * 1024u)
/* with the "exit=N tail=" prefix this fits the 256-byte evidence field */
#define DLRV_TAIL 200u
#define DLRV_TIMEOUT_DEFAULT_S 3600
#define DLRV_GATE_TIMEOUT_DEFAULT_S 7200
#define DLRV_LINT_OUT_MAX (32u * 1024u * 1024u)
#define DLRV_TIMEOUT_MAX_S 86400
#define DLRV_GIT_MS (10 * 60 * 1000)

enum fproof_result dev_land_offer_verify_fproof_quorum(
    const struct fproof_policy *expected, struct fproof_wire candidate,
    const struct fproof_wire *evidence, size_t count)
{
    static const uint8_t zero[FPROOF_HASH] = {0};
    if (!expected || !memcmp(expected->candidate_root, zero, sizeof(zero)) ||
        !memcmp(expected->base_commit, zero, sizeof(zero)) ||
        !memcmp(expected->exact_blob_merkle, zero, sizeof(zero)))
        return FPROOF_POLICY;
    struct fproof_policy policy = *expected;
    policy.distinct_audit_family = true;
    return fproof_admit(&policy, candidate, evidence, count);
}

/* --check: absent or "cx" is the split mode, "verify" the agent-verify one,
 * "gate" full lint plus agent-verify; anything else, a non-string or empty
 * value included, refuses with `code` naming input.check. */
bool zcl_dlr_check_arg(const struct zcl_command_request *req, const char *leaf,
                       const char *code, enum zcl_dlr_check *check,
                       struct zcl_command_reply *reply)
{
    const struct json_value *v =
        req->input ? json_get(req->input, "check") : NULL;
    const char *c = zcl_dlr_str(req, "check");
    *check = ZCL_DLR_CHECK_CX;
    if (!v || (c && strcmp(c, "cx") == 0))
        return true;
    if (c && strcmp(c, "verify") == 0)
        *check = ZCL_DLR_CHECK_VERIFY;
    else if (c && strcmp(c, "gate") == 0)
        *check = ZCL_DLR_CHECK_GATE;
    else {
        zcl_dlr_fail(reply, leaf, code, "input",
                     "check is cx, verify or gate", "input.check");
        return false;
    }
    return true;
}

/* --timeout_s: an integer 1..86400, default 3600 (7200 for gate). */
bool zcl_dlr_timeout_arg(const struct zcl_command_request *req,
                         const char *leaf, enum zcl_dlr_check check, int *secs,
                         struct zcl_command_reply *reply)
{
    const struct json_value *t = req->input ? json_get(req->input, "timeout_s")
                                            : NULL;
    *secs = check == ZCL_DLR_CHECK_GATE ? DLRV_GATE_TIMEOUT_DEFAULT_S
                                        : DLRV_TIMEOUT_DEFAULT_S;
    if (!t)
        return true;
    if (t->type == JSON_INT && json_get_int(t) >= 1 &&
        json_get_int(t) <= DLRV_TIMEOUT_MAX_S) {
        *secs = (int)json_get_int(t);
        return true;
    }
    zcl_dlr_fail(reply, leaf, "OFFER_BAD_ARGUMENT", "input",
                 "timeout_s is an integer 1..86400", "input.timeout_s");
    return false;
}

/* The test seam: the child's spawn and the admission rail's name. NULL
 * members are the real ones (zcl_spawn_capture_merged_in_dir_observed and
 * "devbuild"). Only tests set it; the rail is still looked up and refused
 * when absent, so no seam skips the admission check. */
static struct zcl_dlr_verify_seam g_seam;

void zcl_dlr_verify_seam_set(const struct zcl_dlr_verify_seam *seam)
{
    memset(&g_seam, 0, sizeof(g_seam));
    if (seam)
        g_seam = *seam;
}

/* One git call in the scratch worktree: fixed identity, no hooks, so nothing
 * of the host's leaks in. `out` gets the output (NULL: discarded). */
static int dlrv_git(const char *wt, const char *a, const char *b, char *out,
                    size_t cap)
{
    const char *av[] = {"-c",
                        "user.name=z23-reverify",
                        "-c",
                        "user.email=reverify@invalid",
                        "-c",
                        "commit.gpgsign=false",
                        "-c",
                        "core.hooksPath=/dev/null",
                        a,
                        b,
                        NULL,
                        NULL};
    char sink[1024];
    if (!out) {
        out = sink;
        cap = sizeof(sink);
    }
    return zcl_native_dev_land_git(wt, av, out, cap, DLRV_GIT_MS);
}

static long dlrv_count(const char *wt, bool merges_only, const char *range)
{
    const char *av[] = {"rev-list", "--count", range, NULL, NULL};
    char out[64];
    if (merges_only) {
        av[1] = "--merges";
        av[2] = "--count";
        av[3] = range;
    }
    if (zcl_native_dev_land_git(wt, av, out, sizeof(out), DLRV_GIT_MS) != 0)
        return -1;
    return strtol(out, NULL, 10);
}

static bool dlrv_sha40(const char *s)
{
    size_t len = 0;
    return zcl_dlr_sha_ok(s, &len) && len == 40 && s[40] == '\0';
}

/* The offered commit as a real commit on the scratch worktree's detached
 * base. Offers carry exactly one commit (dev.land.send refuses anything but
 * one commit beyond origin/main, SEND_NOT_SINGLE), so this refuses what is
 * not one: a merge commit anywhere in base..commit (REVERIFY_MERGE) and any
 * count but one (REVERIFY_NOT_SINGLE). `base` receives the worktree's HEAD,
 * the offered base. */
static bool dlrv_apply(const char *wt, const char *commit, char *base,
                       size_t basecap, const char *leaf,
                       struct zcl_command_reply *reply)
{
    char range[200];
    int n;
    if (!dlrv_sha40(commit)) {
        zcl_dlr_fail(reply, leaf, "REVERIFY_NOT_SINGLE", "apply",
                     "the offered commit is not a strict 40-hex commit ID",
                     "commit");
        return false;
    }
    if (dlrv_git(wt, "rev-parse", "HEAD", base, basecap) != 0) {
        zcl_dlr_fail(reply, leaf, "REVERIFY_SETUP", "apply",
                     "could not read the scratch worktree's base",
                     "rev-parse HEAD");
        return false;
    }
    base[strcspn(base, "\n")] = '\0';
    if (!dlrv_sha40(base)) {
        zcl_dlr_fail(reply, leaf, "REVERIFY_SETUP", "apply",
                     "the scratch worktree's base is not 40-hex", "HEAD");
        return false;
    }
    n = snprintf(range, sizeof(range), "%s..%s", base, commit);
    if (n < 0 || (size_t)n >= sizeof(range)) {
        zcl_dlr_fail(reply, leaf, "REVERIFY_SETUP", "apply",
                     "could not format the offered revision range", "range");
        return false;
    }
    if (dlrv_count(wt, true, range) != 0) {
        zcl_dlr_fail(reply, leaf, "REVERIFY_MERGE", "apply",
                     "the offered change contains a merge commit; only a "
                     "single non-merge commit is re-verified",
                     range);
        return false;
    }
    if (dlrv_count(wt, false, range) != 1) {
        zcl_dlr_fail(reply, leaf, "REVERIFY_NOT_SINGLE", "apply",
                     "the offered change is not exactly one commit beyond "
                     "its base; only a single non-merge commit is "
                     "re-verified",
                     range);
        return false;
    }
    if (dlrv_git(wt, "cherry-pick", commit, NULL, 0) == 0)
        return true;
    zcl_dlr_fail(reply, leaf, "REVERIFY_APPLY", "apply",
                 "the offered commit does not apply cleanly on its base",
                 commit);
    return false;
}

/* Whether `name` (a path when it holds a slash) is an executable file in a
 * PATH directory. */
static bool dlrv_on_path(const char *name)
{
    const char *path = getenv("PATH");
    char dir[1024], file[1100];
    if (strchr(name, '/'))
        return access(name, X_OK) == 0;
    while (path && *path) {
        size_t n = strcspn(path, ":");
        int dn, fn;
        if (n > 0 && n < sizeof(dir)) {
            dn = snprintf(dir, sizeof(dir), "%.*s", (int)n, path);
            fn = dn < 0 || (size_t)dn >= sizeof(dir)
                     ? -1
                     : snprintf(file, sizeof(file), "%s/%s", dir, name);
            if (fn >= 0 && (size_t)fn < sizeof(file) && access(file, X_OK) == 0)
                return true;
        }
        path += n + (path[n] ? 1 : 0);
    }
    return false;
}

/* The admission rail program, or a typed refusal: an offered commit is never
 * built outside the rail, so there is no direct-make fallback. */
static const char *dlrv_rail(const char *leaf, struct zcl_command_reply *reply)
{
    const char *rail = g_seam.rail ? g_seam.rail : "devbuild";
    if (dlrv_on_path(rail))
        return rail;
    zcl_dlr_fail(reply, leaf, "REVERIFY_NO_RAIL", "agent_verify",
                 "the admission rail (devbuild) is not installed; an offered "
                 "commit is never built outside it",
                 "devbuild");
    return NULL;
}

/* The last DLRV_TAIL bytes of `text`, control bytes to spaces, so the
 * evidence is one printable line. */
static void dlrv_tail(const char *text, char *out, size_t cap)
{
    size_t n = strlen(text), from = n > DLRV_TAIL ? n - DLRV_TAIL : 0, i;
    for (i = 0; from + i < n && i + 1 < cap; i++) {
        unsigned char c = (unsigned char)text[from + i];
        out[i] = c < 0x20 || c == 0x7f ? ' ' : (char)c;
    }
    out[i] = '\0';
}

/* agent-verify's own verdict file in the scratch worktree: it truncates it at
 * the start and appends the selection line, every step's rc and the final
 * `agent-verify: OK` / `FAILED (...)` line, so its end IS the run's end however
 * long the run was. Missing or unreadable: an empty string. */
static bool dlrv_rc_path(const char *wt, char *path, size_t cap)
{
    int n = snprintf(path, cap, "%s/%s", wt, DLRV_RC);
    return n >= 0 && (size_t)n < cap;
}

static bool dlrv_verdict_finish(int fd, char *out, size_t total)
{
    char extra;
    if (read(fd, &extra, 1) != 0 || memchr(out, '\0', total) != NULL)
        return false;
    out[total] = '\0';
    return true;
}

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#ifndef O_NONBLOCK
#define O_NONBLOCK 0
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
static bool dlrv_verdict(const char *wt, char *out, size_t cap)
{
    char path[1100];
    struct stat st;
    size_t want, total = 0;
    int fd;
    bool ok = false;
    out[0] = '\0';
    if (cap < 2 || !dlrv_rc_path(wt, path, sizeof(path)))
        return false;
    fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return false;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (uintmax_t)st.st_size >= cap)
        goto done;
    want = (size_t)st.st_size;
    while (total < want) {
        ssize_t n = read(fd, out + total, want - total);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            goto done;
        total += (size_t)n;
    }
    if (!dlrv_verdict_finish(fd, out, total))
        goto done;
    ok = true;
done:
    if (close(fd) != 0)
        ok = false;
    if (!ok)
        out[0] = '\0';
    return ok;
}

static bool dlrv_last_line_ok(const char *text)
{
    size_t n = strlen(text);
    const char *ok = "agent-verify: OK", *p;
    while (n > 0 && (text[n - 1] == '\n' || text[n - 1] == ' '))
        n--;
    p = text + n;
    while (p > text && p[-1] != '\n')
        p--;
    return (size_t)(text + n - p) == strlen(ok) && memcmp(p, ok, strlen(ok)) == 0;
}

static bool dlrv_report(int rc, bool timed_out, const char *verdict,
                        const char *out, int secs, const char *leaf,
                        struct zcl_command_reply *reply)
{
    char ev[DLRV_TAIL + 64], tail[DLRV_TAIL + 8];
    int n;
    /* the verdict file's end when there is one, else the captured output */
    dlrv_tail(verdict[0] ? verdict : out, tail, sizeof(tail));
    if (timed_out) {
        n = snprintf(ev, sizeof(ev), "timeout_s=%d tail=%s", secs, tail);
        if (n < 0 || (size_t)n >= sizeof(ev))
            memcpy(ev, "timeout", sizeof("timeout"));
        zcl_dlr_fail(reply, leaf, "REVERIFY_VERIFY_TIMEOUT", "agent_verify",
                     "make agent-verify ONLY=@changed hit the time bound and "
                     "was killed",
                     ev);
    } else if (rc < 0) {
        zcl_dlr_fail(reply, leaf, "REVERIFY_SETUP", "agent_verify",
                     "could not start the verification child", "spawn");
    } else {
        n = snprintf(ev, sizeof(ev), "exit=%d tail=%s", rc, tail);
        if (n < 0 || (size_t)n >= sizeof(ev))
            memcpy(ev, "exit=unknown", sizeof("exit=unknown"));
        zcl_dlr_fail(reply, leaf, "REVERIFY_VERIFY_FAILED", "agent_verify",
                     "make agent-verify ONLY=@changed did not pass on the "
                     "offered commit in a scratch worktree",
                     ev);
    }
    return false;
}

static bool dlrv_hash_equal(const char *a, const char *b)
{
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < 40; i++)
        diff |= (uint8_t)a[i] ^ (uint8_t)b[i];
    return diff == 0;
}

/* The selection line agent-verify printed: groups selected and the base it
 * selected against. A pass that selected no group, or against another base
 * than the offered one (it uses the merge-base with origin/main), proved
 * nothing about the offered change. */
static bool dlrv_selection(const char *verdict, const char *base,
                           const char *leaf, struct zcl_command_reply *reply)
{
    const char *line = strstr(verdict, "agent-verify: selection ");
    const char *g = line ? strstr(line, " groups=") : NULL;
    const char *b = line ? strstr(line, " base=") : NULL;
    const char *eol = line ? line + strcspn(line, "\n") : NULL;
    char got[64];
    size_t n;
    int sn;
    if (!g || g > eol || !b || b > eol || strtol(g + 8, NULL, 10) < 1) {
        zcl_dlr_fail(reply, leaf, "REVERIFY_EMPTY_SELECTION", "agent_verify",
                     "agent-verify ONLY=@changed selected no test group for "
                     "the offered change, so a pass proves nothing",
                     line ? "groups=0 or unparsable" : "no selection line");
        return false;
    }
    n = strcspn(b + 6, " \n");
    sn = snprintf(got, sizeof(got), "%.*s", (int)n, b + 6);
    if (sn < 0 || (size_t)sn >= sizeof(got) || !dlrv_sha40(got) ||
        !dlrv_hash_equal(got, base)) {
        zcl_dlr_fail(reply, leaf, "REVERIFY_SELECTION_BASE", "agent_verify",
                     "agent-verify selected against a base other than the "
                     "offered base, so its groups are not the offered "
                     "change's",
                     got);
        return false;
    }
    return true;
}

/* One run's context: the scratch worktree, the rail, the derived -jN and one
 * monotonic deadline shared by lint preparation, full lint and agent-verify. */
struct dlrv_run {
    const char *wt, *rail, *leaf;
    char jobs[16];
    int secs;
    bool gate, deadline_armed;
    int64_t deadline_ms;
    struct zcl_command_reply *reply;
};

static int64_t dlrv_now_ms(void)
{
    return clock_now_monotonic_ns() / 1000000;
}

/* Arm the shared monotonic deadline at the first step launch so setup
 * allocations (zcl_calloc/unlink) before step 0 never shave a tick off the
 * initial timeout bound. */
static int dlrv_left_ms(struct dlrv_run *r)
{
    if (!r->deadline_armed) {
        r->deadline_armed = true;
        r->deadline_ms = dlrv_now_ms() + (int64_t)r->secs * 1000;
        return r->secs * 1000;
    }
    int64_t left = r->deadline_ms - dlrv_now_ms();
    return left > 0 ? (int)left : 0;
}

static int dlrv_spawn(const char *const argv[], const char *wt, char *buf,
                      size_t cap, int timeout_ms, bool *timed_out)
{
    if (!argv || !wt || !buf || cap == 0 || !timed_out || timeout_ms < 1 ||
        timeout_ms > DLRV_TIMEOUT_MAX_S * 1000)
        return -1;
    buf[0] = '\0';
    *timed_out = false;
    return (g_seam.spawn ? g_seam.spawn
                         : zcl_spawn_capture_merged_in_dir_observed)(
        argv, wt, buf, cap, timeout_ms, timed_out);
}

/* The child argv: the rail, then `make -jN goal [extra]`, optionally under
 * ZCL_LINT_TU_CACHE=0 (the land proof's cold per-TU lint cache). `av` holds
 * DLRV_ARGV_MAX entries. */
#define DLRV_ARGV_MAX 14u
static size_t dlrv_argv(const struct dlrv_run *r, bool cold_lint,
                      const char *goal, const char *extra, const char **av)
{
    size_t n = 0;
    av[n++] = r->rail;
    av[n++] = "--wait";
    av[n++] = "--project";
    av[n++] = "z23";
    if (cold_lint) {
        av[n++] = "env";
        av[n++] = "ZCL_LINT_TU_CACHE=0";
    }
    av[n++] = "make";
    av[n++] = r->jobs;
    av[n++] = goal;
    if (extra)
        av[n++] = extra;
    av[n] = NULL;
    return n;
}

/* A gate step that hit the shared time bound. */
static bool dlrv_gate_timeout(const struct dlrv_run *r, const char *stage,
                              const char *text)
{
    char ev[DLRV_TAIL + 64], tail[DLRV_TAIL + 8];
    int n;
    dlrv_tail(text, tail, sizeof(tail));
    n = snprintf(ev, sizeof(ev), "timeout_s=%d tail=%s", r->secs, tail);
    if (n < 0 || (size_t)n >= sizeof(ev))
        memcpy(ev, "timeout", sizeof("timeout"));
    zcl_dlr_fail(r->reply, r->leaf, "REVERIFY_VERIFY_TIMEOUT", stage,
                 "a gate step (lint preparation or full lint) hit the time "
                 "bound, which covers lint plus agent-verify, and was killed",
                 ev);
    return false;
}

/* One bounded gate step; false with the refusal in reply when it timed out,
 * could not start or had no time left. On true `*rc` is its exit. */
static bool dlrv_gate_step(struct dlrv_run *r, const char *stage,
                           const char **av, char *text, size_t cap, int *rc)
{
    bool timed_out = false;
    int left_ms = dlrv_left_ms(r);
    if (left_ms < 1)
        return dlrv_gate_timeout(r, stage, "");
    *rc = dlrv_spawn(av, r->wt, text, cap, left_ms, &timed_out);
    if (timed_out)
        return dlrv_gate_timeout(r, stage, text);
    if (*rc < 0) {
        zcl_dlr_fail(r->reply, r->leaf, "REVERIFY_SETUP", stage,
                     "could not start the gate's verification child", "spawn");
        return false;
    }
    return true;
}

/* The lint preparation land qualify runs, each goal behind the rail. */
static bool dlrv_gate_prepare(struct dlrv_run *r)
{
    const char *av[DLRV_ARGV_MAX];
    char *text = zcl_calloc(1, DLRV_OUT_MAX, "dev_land_verify.prepare");
    bool ok = text != NULL;
    if (!ok)
        zcl_dlr_fail(r->reply, r->leaf, "REVERIFY_SETUP", "prepare",
                     "could not allocate the preparation buffer", "calloc");
    for (size_t i = 0; ok && i < zcl_dev_land_qualify_prepare_count(); i++) {
        const char *goal = zcl_dev_land_qualify_prepare_goal(i);
        char ev[DLRV_TAIL + 96], tail[DLRV_TAIL + 8];
        int n, rc = 0;
        dlrv_argv(r, false, goal, NULL, av);
        text[0] = '\0';
        ok = dlrv_gate_step(r, "prepare", av, text, DLRV_OUT_MAX, &rc);
        if (!ok || rc == 0)
            continue;
        dlrv_tail(text, tail, sizeof(tail));
        n = snprintf(ev, sizeof(ev), "step=%s exit=%d tail=%s", goal, rc, tail);
        if (n < 0 || (size_t)n >= sizeof(ev))
            memcpy(ev, "prepare failed", sizeof("prepare failed"));
        zcl_dlr_fail(r->reply, r->leaf, "REVERIFY_PREPARE_FAILED", "prepare",
                     "a lint preparation step failed on the offered commit in "
                     "a scratch worktree",
                     ev);
        ok = false;
    }
    free(text);
    return ok;
}

/* Full lint with the land proof's cold cache; a pass is exit 0 plus lint's
 * closing line, anything else REVERIFY_LINT_FAILED with the first FAIL line
 * (else the tail) as evidence. */
static bool dlrv_gate_lint(struct dlrv_run *r)
{
    const char *av[DLRV_ARGV_MAX];
    char fail[DLRV_TAIL + 8], ev[DLRV_TAIL + 96], tail[DLRV_TAIL + 8];
    char *text = zcl_calloc(1, DLRV_LINT_OUT_MAX, "dev_land_verify.lint");
    int n, rc = 0;
    bool ok;
    if (!text) {
        zcl_dlr_fail(r->reply, r->leaf, "REVERIFY_SETUP", "lint",
                     "could not allocate the lint buffer", "calloc");
        return false;
    }
    dlrv_argv(r, true, "lint", NULL, av);
    ok = dlrv_gate_step(r, "lint", av, text, DLRV_LINT_OUT_MAX, &rc);
    if (ok && !zcl_dev_land_qualify_lint_passed(rc, text)) {
        zcl_dev_land_qualify_first_fail(text, fail, sizeof(fail));
        dlrv_tail(text, tail, sizeof(tail));
        n = snprintf(ev, sizeof(ev), "exit=%d %s=%s", rc,
                     fail[0] ? "fail" : "tail", fail[0] ? fail : tail);
        if (n < 0 || (size_t)n >= sizeof(ev))
            memcpy(ev, "lint failed", sizeof("lint failed"));
        zcl_dlr_fail(r->reply, r->leaf, "REVERIFY_LINT_FAILED", "lint",
                     "full lint did not pass on the offered commit in a "
                     "scratch worktree",
                     ev);
        ok = false;
    }
    free(text);
    return ok;
}

static bool dlrv_child_exec(struct dlrv_run *r, const char *base,
                            char *text, int *rc, bool *timed_out)
{
    const char *argv[DLRV_ARGV_MAX];
    char selection_base[128], compile_base[128];
    size_t argc = dlrv_argv(r, false, "agent-verify", "ONLY=@changed", argv);
    int selection_len = snprintf(selection_base, sizeof(selection_base),
                                 "AGENT_VERIFY_BASE=%s", base);
    int compile_len = snprintf(compile_base, sizeof(compile_base),
                               "PROOF_COMPILE_BASE=%s", base);
    int left_ms;
    if (selection_len < 0 || (size_t)selection_len >= sizeof(selection_base) ||
        compile_len < 0 || (size_t)compile_len >= sizeof(compile_base)) {
        zcl_dlr_fail(r->reply, r->leaf, "REVERIFY_SETUP", "agent_verify",
                     "could not bind the offered base for verification", "base");
        return false;
    }
    argv[argc++] = selection_base;
    argv[argc++] = compile_base;
    argv[argc] = NULL;
    left_ms = dlrv_left_ms(r);
    if (left_ms < 1) {
        *timed_out = true;
        *rc = -1;
    } else {
        *rc = dlrv_spawn(argv, r->wt, text, DLRV_OUT_MAX, left_ms, timed_out);
    }
    return true;
}

/* The focused proof as a bounded child in the scratch worktree. */
static bool dlrv_child(struct dlrv_run *r, const char *base)
{
    bool timed_out = false, pass;
    int rc = -1;
    char path[1100];
    char *text, *verdict;
    if (!dlrv_rc_path(r->wt, path, sizeof(path)) ||
        (unlink(path) != 0 && errno != ENOENT)) {
        zcl_dlr_fail(r->reply, r->leaf, "REVERIFY_SETUP", "agent_verify",
                     "could not remove the previous agent-verify verdict",
                     DLRV_RC);
        return false;
    }
    text = zcl_calloc(1, DLRV_OUT_MAX, "dev_land_verify.out");
    verdict = zcl_calloc(1, DLRV_RC_MAX, "dev_land_verify.rc");
    if (!text || !verdict) {
        free(verdict);
        free(text);
        zcl_dlr_fail(r->reply, r->leaf, "REVERIFY_SETUP", "agent_verify",
                     "could not allocate the verification buffers", "calloc");
        return false;
    }
    if (!dlrv_child_exec(r, base, text, &rc, &timed_out)) {
        free(verdict);
        free(text);
        return false;
    }
    (void)dlrv_verdict(r->wt, verdict, DLRV_RC_MAX);
    pass = rc == 0 && !timed_out && dlrv_last_line_ok(verdict);
    if (!pass)
        (void)dlrv_report(rc, timed_out, verdict, text, r->secs, r->leaf,
                          r->reply);
    else
        pass = dlrv_selection(verdict, base, r->leaf, r->reply);
    free(verdict);
    free(text);
    return pass;
}

/* Apply, then (gate) the lint preparation and full lint, then the proof;
 * false with the refusal in reply. */
bool zcl_dlr_verify_run(const char *wt, const char *commit, int secs,
                        enum zcl_dlr_check check, const char *leaf,
                        struct zcl_command_reply *reply)
{
    char base[96];
    struct dlrv_run r = {.wt = wt, .leaf = leaf, .jobs = "-j1", .secs = secs,
                         .gate = check == ZCL_DLR_CHECK_GATE, .reply = reply};
    if (secs < 1 || secs > DLRV_TIMEOUT_MAX_S) {
        zcl_dlr_fail(reply, leaf, "OFFER_BAD_ARGUMENT", "input",
                     "timeout_s is an integer 1..86400", "input.timeout_s");
        return false;
    }
    r.rail = dlrv_rail(leaf, reply); /* refused before any apply */
    if (!r.rail || !dlrv_apply(wt, commit, base, sizeof(base), leaf, reply))
        return false;
    (void)platform_build_jobs_arg(r.jobs); /* -j1 kept when unknown */
    if (r.gate && !(dlrv_gate_prepare(&r) && dlrv_gate_lint(&r)))
        return false;
    return dlrv_child(&r, base);
}
