/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * dev.land.receive / dev.land.send: submit from another machine.
 *
 * A host that cannot reach the queue host's single land queue sends its
 * unlanded commits as a git bundle and asks the queue host to queue them.
 *
 * send     (sending machine) refuses a dirty tracked tree (SEND_DIRTY_TREE),
 *          fetches origin/main, refuses when nothing is ahead
 *          (SEND_NOTHING_AHEAD), bundles HEAD ^origin/main, copies it to
 *          <host>:<inbox>/<lane>-<sha12>.bundle with scp, then runs
 *          `dev land receive` over ssh and relays the remote JSON reply as
 *          data.remote on success or bounded error.facts on refusal.
 *          ssh joins argv into a remote shell string, so every
 *          note, lane, path and host is checked against a closed character
 *          set (SEND_BAD_ARGUMENT) and each remote argument is single-quoted.
 *          --commit=<sha or ref> sends exactly that commit instead of HEAD:
 *          origin/main..<commit> must be that one commit (else
 *          SEND_NOT_SINGLE, whose message gives the command that makes it
 *          single). The bundle is built from the object store, so a dirty
 *          working tree is allowed with --commit: its changes cannot leak
 *          into the bundle. git bundle takes refs, not bare ids, so the
 *          commit is pinned under refs/z23-send/ for the bundle and that ref
 *          is removed again. --bundle_out=<absolute path> writes the bundle
 *          there instead (SEND_BUNDLE_EXISTS when the path exists), runs no
 *          ssh or scp and needs no --host: data.bundle, data.bundle_sha256,
 *          data.commit and data.lane, plus a READY line naming the commit and
 *          sha256, are the handoff to a queue host reached another way.
 *          It also writes <bundle_out>.offer.json (SEND_OFFER_EXISTS when
 *          that exists; reported as data.offer), a flat manifest
 *          {schema "zcl.dev_land_offer.v1", commit, base (the bundle's
 *          prerequisite from the bundle), bundle_sha256, lane} that the
 *          receiver checks with check_offer before it trusts the bundle.
 * check_offer, attest_offer, verify_offer_receipt: see
 *          native_dev_land_offer.c (their handler is reached from here).
 * receive (queue host) verifies the bundle in the checkout that owns the
 *          queue (RECEIVE_BAD_BUNDLE), fetches its single head into
 *          refs/heads/remote/<lane>, readies the detached worktree
 *          <state root>/land-remote/<lane> (never under land/, which the
 *          pre-push hook trusts; RECEIVE_WORKTREE_DIRTY when it holds tracked
 *          changes, which are never reset) and queues the tip through the
 *          in-process submit path, returning submit's reply unchanged.
 *          Admission: the host's file land/receive-policy under the dev
 *          state root ($XDG_STATE_HOME/z23/dev/land/receive-policy, beside
 *          queue.jsonl) holds one line `require_receipts=N`. Absent
 *          or N=0 changes nothing. With N>0 receive needs --offer and
 *          --receipts (RECEIVE_RECEIPTS_REQUIRED), runs check_offer's checks
 *          on the bundle (its OFFER_* codes), then qualify_offer's count
 *          with require=N (RECEIVE_NOT_QUALIFIED, evidence = qualify's code
 *          and counts), and only then verifies, fetches and queues. A
 *          malformed or unreadable policy refuses RECEIVE_BAD_POLICY. The
 *          caller has no input that lowers N.
 *
 * No shell anywhere: every child is an argv through the spawn seam. Tests
 * (ZCL_TESTING builds only) put one program in front of ssh and scp with
 * ZCL_LAND_REMOTE_XPORT, so no network is touched.
 */

#include "command/native_command.h"
#include "command/native_dev_land_precheck.h"
#include "command/native_dev_land_remote_shared.h"
#include "command/native_devagent.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "platform/path_compat.h"
#include "platform/private_directory.h"
#include "platform/state_root.h"
#include "platform/temp_directory.h"
#include "util/spawn.h"
#include "crypto/sha256.h"
#include "dev_proof_signer.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#if defined(_WIN32)
#include <direct.h>
#define dlr_getcwd _getcwd
#else
#include <unistd.h>
#define dlr_getcwd getcwd
#endif

#define DLR_MS (10 * 60 * 1000)
#define DLR_NOTE_MAX 512u
#define DLR_OUT_CAP (64u * 1024u)
#define DLR_DEFAULT_CMD "z23-dev"
#define DLR_DEFAULT_INBOX ".cache/development-scratch/z23/land-inbox"

const char *zcl_dlr_str(const struct zcl_command_request *req,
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

void zcl_dlr_fail(struct zcl_command_reply *reply, const char *leaf,
                     const char *code, const char *phase, const char *msg,
                     const char *evidence)
{
    (void)json_push_kv_str(&reply->data, "leaf", leaf);
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_FAILED, code, phase, false,
                           false, msg, evidence);
    reply->error.human_action_required = true;
}

static bool dlr_alnum(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9');
}

/* [a-z0-9][a-z0-9-]{0,47} */
bool zcl_dlr_lane_ok(const char *s)
{
    size_t n = s ? strlen(s) : 0;
    if (n < 1 || n > 48)
        return false;
    for (size_t i = 0; i < n; i++) {
        bool digit = s[i] >= '0' && s[i] <= '9';
        bool lower = s[i] >= 'a' && s[i] <= 'z';
        if (!digit && !lower && !(i > 0 && s[i] == '-'))
            return false;
    }
    return true;
}

/* The closed set a remote shell string may carry inside single quotes.
 * `bare` words (the remote command, the host) lose the parentheses and may
 * not start with '-'; a set with no quote, `$`, backtick, `;`, `&`, `|`,
 * `<`, `>`, `*`, `?`, `!`, `~`, `\`, newline or '#' cannot escape quoting. */
bool zcl_dlr_arg_ok(const char *s, bool bare)
{
    if (!s || (bare && s[0] == '-'))
        return false;
    for (const char *p = s; *p; p++) {
        bool paren = *p == '(' || *p == ')';
        if (!dlr_alnum(*p) && !strchr(" ._,:/+=-", *p) && !(paren && !bare))
            return false;
    }
    return true;
}

/* ssh_alias or user@alias: no ':' (scp would read it as a path split). */
static bool dlr_host_ok(const char *s)
{
    if (!s || !s[0] || s[0] == '-' || strlen(s) > 128)
        return false;
    for (const char *p = s; *p; p++)
        if (!dlr_alnum(*p) && !strchr("._@-", *p))
            return false;
    return true;
}

static int dlr_git(const char *dir, const char *const *args, char *out,
                   size_t cap)
{
    return zcl_native_dev_land_git(dir, args, out, cap, DLR_MS);
}

static void dlr_trim(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' ||
                     s[n - 1] == ' ' || s[n - 1] == '\t'))
        s[--n] = '\0';
}

bool zcl_dlr_sha_ok(const char *s, size_t *len)
{
    size_t n = 0;
    while ((s[n] >= '0' && s[n] <= '9') || (s[n] >= 'a' && s[n] <= 'f'))
        n++;
    if (len)
        *len = n;
    return n == 40 || n == 64;
}

/* ── receive ───────────────────────────────────────────────────────────── */


static void dlr_recv_fail(struct zcl_command_reply *reply, const char *code,
                          const char *phase, const char *msg,
                          const char *evidence)
{
    zcl_dlr_fail(reply, "dev.land.receive", code, phase, msg, evidence);
}

bool zcl_dlr_bundle_abs(const char *in, char *out, size_t cap)
{
    char cwd[DLR_PATH];
    if (in[0] == '-')
        return false;
    if (platform_path_is_absolute(in))
        return snprintf(out, cap, "%s", in) < (int)cap;
    if (!dlr_getcwd(cwd, sizeof(cwd)))
        return false;
    return snprintf(out, cap, "%s/%s", cwd, in) < (int)cap;
}

/* git bundle verify of r->bundle in r->root. */
bool zcl_dlr_bundle_verify_ok(const struct dlr_recv *r)
{
    const char *args[] = {"bundle", "verify", r->bundle, NULL};
    char sink[512];
    return dlr_git(r->root, args, sink, sizeof(sink)) == 0;
}

static bool dlr_recv_bundle_verify(struct dlr_recv *r, const char *in,
                                   struct zcl_command_reply *reply)
{
    if (!zcl_dlr_bundle_abs(in, r->bundle, sizeof(r->bundle)) ||
        !zcl_dlr_bundle_verify_ok(r)) {
        dlr_recv_fail(reply, "RECEIVE_BAD_BUNDLE", "verify",
                      "git bundle verify refused the bundle; it is not a "
                      "complete bundle on top of this checkout's history",
                      in);
        return false;
    }
    return true;
}

/* A bundle must carry exactly one head: "<sha> <ref>\n". */
bool zcl_dlr_head_parse(struct dlr_recv *r)
{
    const char *args[] = {"bundle", "list-heads", r->bundle, NULL};
    char out[2048], *nl;
    size_t n = 0;
    out[0] = '\0';
    if (dlr_git(r->root, args, out, sizeof(out)) != 0)
        return false;
    dlr_trim(out);
    nl = strchr(out, '\n');
    if (nl || !zcl_dlr_sha_ok(out, &n) || out[n] != ' ' || !out[n + 1] ||
        out[n + 1] == '-' ||
        snprintf(r->ref, sizeof(r->ref), "%s", out + n + 1) >=
            (int)sizeof(r->ref))
        return false;
    out[n] = '\0';
    (void)snprintf(r->sha, sizeof(r->sha), "%s", out);
    return true;
}

static bool dlr_recv_head(struct dlr_recv *r, struct zcl_command_reply *reply)
{
    if (zcl_dlr_head_parse(r))
        return true;
    dlr_recv_fail(reply, "RECEIVE_BAD_BUNDLE", "heads",
                  "a bundle must carry exactly one head (HEAD ^origin/main "
                  "makes one)",
                  r->bundle);
    return false;
}

/* Read only the ref after a failed operation. A failed read is not evidence
 * that the ref is absent. Never include child output unless it is a full ID. */
static void dlr_recv_fetch_facts(struct dlr_recv *r, struct zcl_command_reply *reply,
                                 const char *command, int rc, const char *value)
{
    char observed[512] = {0};
    const char *rp[] = {"rev-parse", "--verify", "--quiet", r->branch, NULL};
    if (!value && dlr_git(r->root, rp, observed, sizeof(observed)) == 0) {
        dlr_trim(observed);
        value = observed;
    }
    size_t n = 0;
    bool known = value && zcl_dlr_sha_ok(value, &n) && value[n] == '\0';
    struct json_value facts = {0};
    json_set_object(&facts);
    bool ok = json_push_kv_str(&facts, "command", command) &&
              json_push_kv_str(&facts, "ref_readback", known ? "observed" : "unobserved");
    /* The spawn wrapper can return zero when wait status was not observed. */
    if (rc > 0) ok = ok && json_push_kv_int(&facts, "exit_code", rc);
    if (known) ok = ok && json_push_kv_str(&facts, "ref_sha", value);
    if (ok) (void)json_push_kv(&reply->data, "failure_facts", &facts);
    json_free(&facts);
}

static bool dlr_recv_fetch(struct dlr_recv *r, const char *lane,
                           struct zcl_command_reply *reply)
{
    char spec[512], sink[512];
    const char *args[] = {"fetch", "--quiet", r->bundle, spec, NULL};
    const char *rp[] = {"rev-parse", "--verify", "--quiet", r->branch, NULL};
    (void)snprintf(r->branch, sizeof(r->branch), "refs/heads/remote/%s", lane);
    (void)snprintf(spec, sizeof(spec), "+%s:%s", r->ref, r->branch);
    int rc = dlr_git(r->root, args, sink, sizeof(sink));
    const char *command = "fetch";
    if (rc == 0) {
        command = "rev-parse";
        rc = dlr_git(r->root, rp, sink, sizeof(sink));
    }
    if (rc != 0) {
        dlr_recv_fail(reply, "RECEIVE_FETCH_FAILED", "fetch",
                      "could not fetch the bundle head into the lane ref",
                      r->branch);
        dlr_recv_fetch_facts(r, reply, command, rc, NULL);
        return false;
    }
    dlr_trim(sink);
    if (strcmp(sink, r->sha) != 0) {
        dlr_recv_fail(reply, "RECEIVE_FETCH_FAILED", "fetch",
                      "fetched ref does not match the bundle head", r->branch);
        dlr_recv_fetch_facts(r, reply, "rev-parse", 0, sink);
        return false;
    }
    return true;
}

bool zcl_dlr_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

static bool dlr_wt_path(struct dlr_recv *r, const char *lane,
                        struct zcl_command_reply *reply)
{
    char state[DLR_PATH];
    if (platform_state_root(state, sizeof(state)) &&
        snprintf(r->wt, sizeof(r->wt), "%s/land-remote/%s", state, lane) <
            (int)sizeof(r->wt))
        return true;
    dlr_recv_fail(reply, "RECEIVE_STATE_FAILED", "worktree",
                  "cannot resolve the owner-private state root",
                  "platform_state_root");
    return false;
}

/* Create, or move a clean one, detached at the tip; never reset a dirty one. */
static bool dlr_recv_worktree(struct dlr_recv *r, const char *lane,
                              struct zcl_command_reply *reply)
{
    char gitdir[DLR_PATH + 80], sink[2048];
    const char *st[] = {"status", "--porcelain", "--untracked-files=no", NULL};
    const char *co[] = {"checkout", "--quiet", "--detach", r->sha, NULL};
    const char *add[] = {"worktree", "add", "--quiet", "--detach", r->wt,
                         r->sha, NULL};
    if (!dlr_wt_path(r, lane, reply))
        return false;
    (void)snprintf(gitdir, sizeof(gitdir), "%s/.git", r->wt);
    if (!zcl_dlr_exists(gitdir)) {
        if (dlr_git(r->root, add, sink, sizeof(sink)) == 0)
            return true;
    } else if (dlr_git(r->wt, st, sink, sizeof(sink)) != 0) {
        dlr_recv_fail(reply, "RECEIVE_WORKTREE_FAILED", "worktree",
                      "cannot inspect the lane worktree", r->wt);
        return false;
    } else if (sink[0]) {
        dlr_recv_fail(reply, "RECEIVE_WORKTREE_DIRTY", "worktree",
                      "the lane worktree has tracked changes; it is left "
                      "untouched, clean or remove it and send again",
                      r->wt);
        return false;
    } else if (dlr_git(r->wt, co, sink, sizeof(sink)) == 0) {
        return true;
    }
    dlr_recv_fail(reply, "RECEIVE_WORKTREE_FAILED", "worktree",
                  "could not place the lane worktree at the tip", r->wt);
    return false;
}

static void dlr_recv_forecast_next(const char *root,
                                   struct zcl_command_reply *reply)
{
    const struct json_value *value = json_get(&reply->data, "seq");
    const char *state = json_get_str(json_get(&reply->data, "state"));
    int64_t seq = value ? json_get_int(value) : 0;
    const char *args[] = {"rev-parse", "--verify",
                          "refs/remotes/origin/main^{commit}", NULL};
    char base[96] = {0}, input[192];
    size_t n = 0;
    if (reply->status != ZCL_COMMAND_STATUS_PASSED || seq <= 0 ||
        !state || strcmp(state, "queued") != 0 ||
        zcl_native_dev_land_git(root, args, base, sizeof(base), 1000) != 0)
        return;
    dlr_trim(base);
    if (!zcl_dlr_sha_ok(base, &n) || n != 40 || base[n] != 0) return;
    (void)snprintf(input, sizeof(input),
                   "{\"forecast_seq\":%lld,\"forecast_base\":\"%s\"}",
                   (long long)seq, base);
    (void)zcl_command_reply_add_next(
        reply, "dev.land.speculate", input,
        "On the receiver: advisory forecast against its cached origin/main; recheck if it changes");
}

#if defined(ZCL_TESTING)
void zcl_dlr_test_forecast_next(const char *root, struct zcl_command_reply *reply)
{
    dlr_recv_forecast_next(root, reply);
}
#endif

static void dlr_recv_submit(const struct dlr_recv *r,
                            const struct zcl_command_request *req,
                            struct zcl_command_reply *reply)
{
    struct zcl_command_request sub = *req;
    struct json_value in;
    const char *note = zcl_dlr_str(req, "note");
    json_init(&in);
    json_set_object(&in);
    (void)json_push_kv_str(&in, "tip", r->sha);
    /* No precheck key: the sender ran it, and the received entry below
     * skips it by an internal flag no input value can set. A skip the
     * sender chose is already in the note it sent. */
    (void)json_push_kv_str(&in, "worktree", r->wt);
    if (note)
        (void)json_push_kv_str(&in, "note", note);
    sub.input = &in;
    zcl_native_dev_land_submit_received(&sub, r->root, reply);
    dlr_recv_forecast_next(r->root, reply);
    json_free(&in);
}

/* The queue checkout: an explicit absolute --checkout=DIR (the marker check
 * still applies), else the walk up from the current directory. */
static bool dlr_recv_root(const struct zcl_command_request *req,
                         struct dlr_recv *r, struct zcl_command_reply *reply)
{
    const char *dir = zcl_dlr_str(req, "checkout");
    if (!dir) {
        if (zcl_devagent_checkout_root(NULL, r->root, sizeof(r->root)))
            return true;
        dlr_recv_fail(reply, "RECEIVE_NO_CHECKOUT", "checkout",
                      "run this inside the checkout that owns the land "
                      "queue, or pass --checkout=DIR",
                      "no checkout root above the current directory");
        return false;
    }
    if (dir[0] == '/' && zcl_dlr_arg_ok(dir, true) &&
        zcl_devagent_checkout_root(dir, r->root, sizeof(r->root)))
        return true;
    dlr_recv_fail(reply, "RECEIVE_BAD_CHECKOUT", "checkout",
                  "--checkout must be an absolute path inside the checkout "
                  "that owns the land queue",
                  dir);
    return false;
}

/* The queue host's admission policy: the file receive-policy beside
 * queue.jsonl holds exactly `require_receipts=N` (N 0..16, one optional
 * newline). Absent means 0. Anything else, or a file that cannot be read,
 * refuses RECEIVE_BAD_POLICY: the caller can never lower N. */
#define DLR_POLICY_KEY "require_receipts="

static bool dlr_policy_parse(const char *text, int *need)
{
    const char *p = text + strlen(DLR_POLICY_KEY);
    int n = 0, digits = 0;
    if (strncmp(text, DLR_POLICY_KEY, strlen(DLR_POLICY_KEY)) != 0)
        return false;
    for (; *p >= '0' && *p <= '9' && digits < 3; p++, digits++)
        n = n * 10 + (*p - '0');
    if (digits == 0 || digits > 2 || n > 16 ||
        (*p == '\n' ? p[1] != '\0' : *p != '\0'))
        return false;
    *need = n;
    return true;
}

static bool dlr_recv_policy(int *need, struct zcl_command_reply *reply)
{
    char state[DLR_PATH], path[DLR_PATH + 32], text[64];
    FILE *f;
    size_t n;
    bool ok;
    *need = 0;
    if (!platform_state_root(state, sizeof(state)))
        return true; /* no state root: the worktree step refuses as before */
    if (snprintf(path, sizeof(path), "%s/land/receive-policy", state) >=
        (int)sizeof(path)) {
        dlr_recv_fail(reply, "RECEIVE_BAD_POLICY", "policy",
                      "the receive-policy path is too long", state);
        return false;
    }
    f = fopen(path, "rb");
    if (!f) {
        if (errno == ENOENT)
            return true;
        dlr_recv_fail(reply, "RECEIVE_BAD_POLICY", "policy",
                      "receive-policy cannot be read", path);
        return false;
    }
    n = fread(text, 1, sizeof(text) - 1, f);
    ok = !ferror(f);
    (void)fclose(f);
    text[n] = '\0';
    if (ok && strlen(text) == n && dlr_policy_parse(text, need))
        return true;
    *need = 0;
    dlr_recv_fail(reply, "RECEIVE_BAD_POLICY", "policy",
                  "receive-policy must be exactly require_receipts=N, N 0 to "
                  "16",
                  path);
    return false;
}

/* With require_receipts=N > 0 the offered commit must pass check_offer and
 * be qualified by N distinct re-verified signers before anything is fetched
 * or queued. Without a policy this is a no-op. */
static bool dlr_recv_admit(const struct zcl_command_request *req,
                           const struct dlr_recv *r, const char *bundle,
                           struct zcl_command_reply *reply)
{
    const char *offer = zcl_dlr_str(req, "offer");
    const char *receipts = zcl_dlr_str(req, "receipts");
    struct dlr_qual q;
    struct zcl_command_reply tmp;
    char ev[256];
    int need;
    bool ok;
    if (!dlr_recv_policy(&need, reply))
        return false;
    if (need == 0)
        return true;
    if (!offer || !receipts) {
        dlr_recv_fail(reply, "RECEIVE_RECEIPTS_REQUIRED", "admit",
                      "this queue host requires offer and receipts: it "
                      "admits a commit only with qualified receipts",
                      offer ? "input.receipts missing" : "input.offer missing");
        return false;
    }
    if (!zcl_dlr_check_offer_at(r->root, bundle, offer, "dev.land.receive",
                                reply))
        return false;
    zcl_command_reply_init(&tmp, "zcl.land.v1");
    ok = zcl_dlr_qualify(offer, receipts, need, &q, &tmp);
    if (!ok) {
        char rej[200];
        zcl_dlr_rejected_text(&q, rej, sizeof(rej));
        (void)snprintf(ev, sizeof(ev),
                       "%s qualified=%d required=%d duplicates=%d %s", q.code,
                       q.qualified, q.required, q.duplicates,
                       rej[0] ? rej : tmp.error.evidence);
        dlr_recv_fail(reply, "RECEIVE_NOT_QUALIFIED", "admit",
                      "the offered commit is not qualified by enough "
                      "distinct re-verified receipts",
                      ev);
        zcl_dlr_push_rejected(reply, &q);
    }
    zcl_command_reply_free(&tmp);
    return ok;
}

static void dlr_receive(const struct zcl_command_request *req,
                        struct zcl_command_reply *reply)
{
    struct dlr_recv *r;
    const char *lane = zcl_dlr_str(req, "lane");
    const char *bundle = zcl_dlr_str(req, "bundle");
    if (!zcl_dlr_lane_ok(lane) || !bundle) {
        dlr_recv_fail(reply, "RECEIVE_BAD_LANE", "input",
                      "lane must match [a-z0-9][a-z0-9-]{0,47} and bundle "
                      "must name a file",
                      lane ? lane : "input.lane missing");
        return;
    }
    r = zcl_calloc(1, sizeof(*r), "dev_land_remote.recv");
    if (dlr_recv_root(req, r, reply) &&
        dlr_recv_admit(req, r, bundle, reply) &&
        dlr_recv_bundle_verify(r, bundle, reply) &&
        dlr_recv_head(r, reply) && dlr_recv_fetch(r, lane, reply) &&
        dlr_recv_worktree(r, lane, reply))
        dlr_recv_submit(r, req, reply);
    free(r);
}

/* ── send ──────────────────────────────────────────────────────────────── */

struct dlr_send {
    const char *host, *lane, *note, *cmd, *inbox, *checkout;
    const char *commit, *out;
    bool offer_mode;
    bool reused_bundle;
    char out_buf[DLR_PATH];
    char root[DLR_PATH];
    char sha[80];
    char base[80];
    char offer[DLR_PATH + 16];
    char tmpdir[PLATFORM_TEMP_PATH_MAX];
    char bundle[DLR_PATH];
    char remote[DLR_PATH];
    char dest[DLR_PATH + 160];
    char tmpref[DLR_PATH];
    char bsha[SHA256_OUTPUT_SIZE * 2 + 1];
    long ahead;
    char note_buf[DLR_NOTE_MAX + 1];
    char lane_buf[256];
    /* The bundle's one prerequisite and the offer's base, when it is not
     * origin/main with the commit's parent (zcl_dlr_bundle_pair); NULL for
     * every send. */
    const char *range_base;
};

static void dlr_send_fail(struct zcl_command_reply *reply, const char *code,
                          const char *phase, const char *msg,
                          const char *evidence)
{
    zcl_dlr_fail(reply, "dev.land.send", code, phase, msg, evidence);
}

/* The names that reach ssh. --bundle_out needs no host, so the host may be
 * absent only then; a host that is present is still checked. */
static bool dlr_send_names_ok(const struct dlr_send *s)
{
    return ((!s->host && (s->out || s->offer_mode)) || dlr_host_ok(s->host)) &&
           zcl_dlr_lane_ok(s->lane) && zcl_dlr_arg_ok(s->cmd, true) &&
           zcl_dlr_arg_ok(s->inbox, true) && !strchr(s->inbox, ' ') &&
           (!s->checkout || (s->checkout[0] == '/' &&
                              zcl_dlr_arg_ok(s->checkout, true))) &&
           (!s->note || (zcl_dlr_arg_ok(s->note, false) &&
                         strlen(s->note) <= DLR_NOTE_MAX));
}

/* A commit name is a git argument, never a shell word: revision characters
 * only, and never something that looks like an option. */
static bool dlr_commit_ok(const char *s)
{
    if (!s)
        return true;
    size_t n = strlen(s);
    return n > 0 && n <= 200 && s[0] != '-' &&
           strspn(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                     "0123456789._/~^-") == n;
}

/* An absolute path in the closed character set, short enough for DLR_PATH. */
static bool dlr_out_ok(const char *p)
{
    return !p || (p[0] == '/' && strlen(p) < DLR_PATH &&
                  zcl_dlr_arg_ok(p, true));
}

/* bundle_out and its <bundle_out>.offer.json must both be absent: neither
 * is ever overwritten. */
static bool dlr_send_out_free(struct dlr_send *s,
                              struct zcl_command_reply *reply)
{
    if (zcl_dlr_exists(s->out)) {
        dlr_send_fail(reply, "SEND_BUNDLE_EXISTS", "bundle",
                      "bundle_out already exists; it is never overwritten",
                      s->out);
        return false;
    }
    if (snprintf(s->offer, sizeof(s->offer), "%s.offer.json", s->out) >=
        (int)sizeof(s->offer)) {
        dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "input",
                      "bundle_out is too long for its .offer.json sibling",
                      "input.bundle_out");
        return false;
    }
    if (zcl_dlr_exists(s->offer)) {
        dlr_send_fail(reply, "SEND_OFFER_EXISTS", "offer",
                      "the .offer.json beside bundle_out already exists; it "
                      "is never overwritten",
                      s->offer);
        return false;
    }
    return true;
}

/* No --lane: the lane is the current branch, with a fleet "lane/" prefix
 * dropped (branch lane/<x> is lane <x>). A name that is still not a lane
 * refuses SEND_BAD_ARGUMENT naming it, so the caller knows what to pass. */
static bool dlr_send_lane(struct dlr_send *s, struct zcl_command_reply *reply)
{
    const char *head[] = {"rev-parse", "--abbrev-ref", "HEAD", NULL};
    char br[sizeof(s->lane_buf)], msg[400];
    const char *name;
    br[0] = '\0';
    if (dlr_git(".", head, br, sizeof(br)) != 0)
        br[0] = '\0';
    dlr_trim(br);
    name = strncmp(br, "lane/", 5) == 0 ? br + 5 : br;
    if (zcl_dlr_lane_ok(name)) {
        (void)snprintf(s->lane_buf, sizeof(s->lane_buf), "%s", name);
        s->lane = s->lane_buf;
        return true;
    }
    (void)snprintf(msg, sizeof(msg),
                   "no --lane given and the lane derived from the branch is "
                   "\"%.100s\", which is not a lane name "
                   "([a-z0-9][a-z0-9-]{0,47}); pass --lane=<name>",
                   name);
    dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "input", msg,
                  br[0] ? br : "branch unreadable (detached HEAD or not a "
                              "checkout)");
    return false;
}

static bool dlr_parse_offer_flag(const struct zcl_command_request *req,
                                 struct dlr_send *s,
                                 struct zcl_command_reply *reply)
{
    const struct json_value *v = req && req->input ? json_get(req->input, "offer") : NULL;
    if (!v)
        return true;
    if (v->type != JSON_BOOL) {
        dlr_send_fail(reply, "BAD_INPUT", "input",
                      "offer must be boolean", "input.offer");
        return false;
    }
    s->offer_mode = json_get_bool(v);
    if (s->offer_mode && s->host) {
        dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "input",
                      "offer mode publishes over the fleet swarm and board "
                      "without ssh; omit host", "input.host");
        return false;
    }
    return true;
}

static bool dlr_send_args(const struct zcl_command_request *req,
                          struct dlr_send *s, struct zcl_command_reply *reply)
{
    s->host = zcl_dlr_str(req, "host");
    s->lane = zcl_dlr_str(req, "lane");
    s->note = zcl_dlr_str(req, "note");
    s->cmd = zcl_dlr_str(req, "remote_cmd");
    s->inbox = zcl_dlr_str(req, "inbox");
    s->checkout = zcl_dlr_str(req, "remote_checkout");
    s->commit = zcl_dlr_str(req, "commit");
    s->out = zcl_dlr_str(req, "bundle_out");
    if (!s->cmd)
        s->cmd = DLR_DEFAULT_CMD;
    if (!s->inbox)
        s->inbox = DLR_DEFAULT_INBOX;
    if (!dlr_parse_offer_flag(req, s, reply))
        return false;
    if (!s->host && !s->out && !s->offer_mode) {
        dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "input",
                      "host is required unless bundle_out or offer is given: "
                      "send copies the bundle to the queue host over scp and "
                      "ssh",
                      "input.host");
        return false;
    }
    if (!s->lane && !dlr_send_lane(s, reply))
        return false;
    if (dlr_send_names_ok(s)) {
        if (!dlr_commit_ok(s->commit) || !dlr_out_ok(s->out)) {
            dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "input",
                          "commit must be 1-200 characters of "
                          "[A-Za-z0-9._/~^-] not starting with '-'; "
                          "bundle_out must be an absolute path "
                          "of [A-Za-z0-9 ._,:/+=-]",
                          "input.commit or input.bundle_out");
            return false;
        }
        return !s->out || s->offer_mode || dlr_send_out_free(s, reply);
    }
    dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "input",
                  "host, lane, note, remote_cmd, inbox and remote_checkout may hold "
                  "only "
                  "[A-Za-z0-9 ._,:/()+=-] (no parentheses in host, "
                  "remote_cmd or inbox; lane is [a-z0-9][a-z0-9-]{0,47}; "
                  "note is at most 512 characters); ssh joins them into one "
                  "remote shell string",
                  "input.host, lane, note, remote_cmd, inbox or remote_checkout");
    return false;
}

static bool dlr_send_git(struct dlr_send *s, const char *const *args,
                         char *out, size_t cap, const char *code,
                         struct zcl_command_reply *reply)
{
    if (dlr_git(s->root, args, out, cap) == 0) {
        dlr_trim(out);
        return true;
    }
    dlr_send_fail(reply, code, "git", "a git step on the sending checkout "
                  "failed", args[0]);
    return false;
}

/* A bundle carries commits only, so tracked changes refuse the plain send.
 * --commit skips this: the bundle is made from the object store. */
static bool dlr_send_clean(struct dlr_send *s, struct zcl_command_reply *reply)
{
    const char *dirty[] = {"status", "--porcelain", "--untracked-files=no",
                           NULL};
    char out[2048];
    if (!dlr_send_git(s, dirty, out, sizeof(out), "SEND_GIT_FAILED", reply))
        return false;
    if (out[0]) {
        dlr_send_fail(reply, "SEND_DIRTY_TREE", "tree",
                      "tracked files have uncommitted changes; commit or "
                      "stash them, a bundle carries commits only",
                      s->root);
        return false;
    }
    return true;
}

static bool dlr_send_head(struct dlr_send *s, struct zcl_command_reply *reply)
{
    const char *count[] = {"rev-list", "--count", "origin/main..HEAD", NULL};
    const char *head[] = {"rev-parse", "HEAD", NULL};
    char out[2048];
    if (!dlr_send_git(s, count, out, sizeof(out), "SEND_GIT_FAILED", reply))
        return false;
    s->ahead = strtol(out, NULL, 10);
    if (s->ahead <= 0) {
        dlr_send_fail(reply, "SEND_NOTHING_AHEAD", "tree",
                      "HEAD has no commits beyond origin/main; there is "
                      "nothing to send",
                      "origin/main..HEAD is empty");
        return false;
    }
    return dlr_send_git(s, head, s->sha, sizeof(s->sha), "SEND_GIT_FAILED",
                        reply);
}

/* --commit=<name> to a full commit id in this checkout (SEND_BAD_ARGUMENT
 * when it does not resolve). */
static bool dlr_send_resolve(struct dlr_send *s,
                             struct zcl_command_reply *reply)
{
    char spec[256], out[128];
    const char *argv[] = {"rev-parse", "--verify", "--quiet", spec, NULL};
    size_t n = 0;
    out[0] = '\0';
    if (snprintf(spec, sizeof(spec), "%s^{commit}", s->commit) >=
        (int)sizeof(spec))
        goto bad;
    if (dlr_git(s->root, argv, out, sizeof(out)) == 0) {
        dlr_trim(out);
        if (zcl_dlr_sha_ok(out, &n) && out[n] == '\0' &&
            snprintf(s->sha, sizeof(s->sha), "%s", out) < (int)sizeof(s->sha))
            return true;
    }
bad:
    dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "input",
                  "--commit does not name a commit in this checkout",
                  s->commit);
    return false;
}

/* origin/main..<commit> must be exactly that commit. Zero means it has
 * already landed; more than one would bundle a stack, so refuse with the
 * one command that makes a single-commit branch. */
static bool dlr_send_commit(struct dlr_send *s,
                            struct zcl_command_reply *reply)
{
    char out[2048], msg[600];
    if (!dlr_send_resolve(s, reply))
        return false;
    const char *count[] = {"rev-list", "--count", s->sha, "^origin/main",
                           NULL};
    if (!dlr_send_git(s, count, out, sizeof(out), "SEND_GIT_FAILED", reply))
        return false;
    s->ahead = strtol(out, NULL, 10);
    if (s->ahead == 0) {
        dlr_send_fail(reply, "SEND_NOTHING_AHEAD", "tree",
                      "--commit is already on origin/main; there is nothing "
                      "to send",
                      s->commit);
        return false;
    }
    if (s->ahead == 1)
        return true;
    (void)snprintf(msg, sizeof(msg),
                   "--commit is not exactly one commit beyond origin/main; "
                   "make a single-commit branch with: git switch -c "
                   "send/%s origin/main && git cherry-pick -S %s, then send "
                   "the new commit",
                   s->lane, s->commit);
    dlr_send_fail(reply, "SEND_NOT_SINGLE", "tree", msg, s->commit);
    return false;
}

static bool dlr_send_prepare(struct dlr_send *s,
                             struct zcl_command_reply *reply)
{
    const char *top[] = {"rev-parse", "--show-toplevel", NULL};
    const char *fetch_plain[] = {"fetch", "--quiet", "origin", "main", NULL};
    const char *fetch_no_ssh[] = {"-c", "protocol.ssh.allow=never",
                                  "fetch", "--quiet", "origin", "main", NULL};
    char out[2048];
    if (dlr_git(".", top, s->root, sizeof(s->root)) != 0) {
        dlr_send_fail(reply, "SEND_NO_CHECKOUT", "checkout",
                      "run this inside the git checkout to send", "cwd");
        return false;
    }
    dlr_trim(s->root);
    if (!s->commit && !dlr_send_clean(s, reply))
        return false;
    if (!dlr_send_git(s, s->offer_mode ? fetch_no_ssh : fetch_plain,
                      out, sizeof(out), "SEND_FETCH_FAILED", reply))
        return false;
    return s->commit ? dlr_send_commit(s, reply) : dlr_send_head(s, reply);
}

/* Test builds may put one program in front of ssh and scp. */
static const char *dlr_xport_prefix(void)
{
#if defined(ZCL_TESTING)
    const char *p = getenv("ZCL_LAND_REMOTE_XPORT");
    return p && p[0] ? p : NULL;
#else
    return NULL;
#endif
}

static int dlr_xport(const char *prog, const char *const *args, char *out,
                     size_t cap)
{
    const char *argv[32];
    size_t n = 0;
    const char *pre = dlr_xport_prefix();
    if (pre)
        argv[n++] = pre;
    argv[n++] = prog;
    for (size_t i = 0; args[i]; i++) {
        if (n + 2 > sizeof(argv) / sizeof(argv[0]))
            return -1;
        argv[n++] = args[i];
    }
    argv[n] = NULL;
    return zcl_spawn_capture(argv, out, cap, DLR_MS);
}

/* sha256 of a file, streamed in bounded reads, as lowercase hex. */
bool zcl_dlr_file_sha256(const char *path, char hex[SHA256_OUTPUT_SIZE * 2 + 1])
{
    unsigned char buf[8192];
    unsigned char dig[SHA256_OUTPUT_SIZE];
    struct sha256_ctx ctx;
    size_t n;
    bool ok;
    FILE *f = fopen(path, "rb");
    if (!f)
        return false;
    sha256_init(&ctx);
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
        sha256_write(&ctx, buf, n);
    ok = !ferror(f);
    if (fclose(f) != 0 || !ok)
        return false;
    sha256_finalize(&ctx, dig);
    for (size_t i = 0; i < sizeof(dig); i++)
        (void)snprintf(hex + 2 * i, 3, "%02x", dig[i]);
    return true;
}

/* git bundle takes refs, not bare ids: --commit pins the commit under a
 * refs/z23-send/ ref for the bundle. The ref is removed after the send. */
static bool dlr_send_pin(struct dlr_send *s, struct zcl_command_reply *reply)
{
    const char *upd[] = {"update-ref", s->tmpref, s->sha, NULL};
    char sink[1024];
    if (snprintf(s->tmpref, sizeof(s->tmpref), "refs/z23-send/%s-%.12s",
                 s->lane, s->sha) < (int)sizeof(s->tmpref) &&
        dlr_git(s->root, upd, sink, sizeof(sink)) == 0)
        return true;
    dlr_send_fail(reply, "SEND_BUNDLE_FAILED", "bundle",
                  "cannot pin the commit for git bundle", s->sha);
    return false;
}

static void dlr_send_unpin(const struct dlr_send *s)
{
    const char *del[] = {"update-ref", "-d", s->tmpref, NULL};
    char sink[1024];
    (void)dlr_git(s->root, del, sink, sizeof(sink));
}

/* Writes the bundle of origin/main..<tip> to path: HEAD, or the --commit. */
static bool dlr_send_make(struct dlr_send *s, const char *path,
                          struct zcl_command_reply *reply)
{
    char sink[1024], excluded[96];
    const char *tip, *mk[] = {"bundle", "create", path, NULL, excluded, NULL};
    (void)snprintf(excluded, sizeof(excluded), "^%s",
                   s->range_base ? s->range_base : "origin/main");
    if (s->commit && !dlr_send_pin(s, reply))
        return false;
    tip = s->commit ? s->tmpref : "HEAD";
    mk[3] = tip;
    if (dlr_git(s->root, mk, sink, sizeof(sink)) == 0)
        return true;
    dlr_send_fail(reply, "SEND_BUNDLE_FAILED", "bundle",
                  "git bundle create failed", path);
    return false;
}

static bool dlr_send_bundle(struct dlr_send *s, struct zcl_command_reply *reply)
{
    if (!platform_temp_directory_create("z23-land-send-", s->tmpdir,
                                        sizeof(s->tmpdir)) ||
        snprintf(s->bundle, sizeof(s->bundle), "%s/%s-%.12s.bundle", s->tmpdir,
                 s->lane, s->sha) >= (int)sizeof(s->bundle) ||
        snprintf(s->remote, sizeof(s->remote), "%s/%s-%.12s.bundle", s->inbox,
                 s->lane, s->sha) >= (int)sizeof(s->remote) ||
        snprintf(s->dest, sizeof(s->dest), "%s:%s", s->host, s->remote) >=
            (int)sizeof(s->dest)) {
        dlr_send_fail(reply, "SEND_TEMP_FAILED", "bundle",
                      "cannot make the scratch directory for the bundle",
                      "platform_temp_directory_create");
        return false;
    }
    if (!dlr_send_make(s, s->bundle, reply))
        return false;
    if (zcl_dlr_file_sha256(s->bundle, s->bsha))
        return true;
    dlr_send_fail(reply, "SEND_BUNDLE_FAILED", "bundle",
                  "cannot read back the bundle to hash it", s->bundle);
    return false;
}

/* One JSON object plus a newline, created exclusively at path (an existing
 * file is never replaced); a partial file is removed again. */
bool zcl_dlr_json_write_new(const struct json_value *doc, const char *path)
{
    char body[1024];
    size_t n = json_write(doc, body, sizeof(body) - 1);
    FILE *f = (n > 0 && n < sizeof(body) - 1) ? fopen(path, "wx") : NULL;
    bool ok;
    if (!f)
        return false;
    body[n++] = '\n';
    ok = fwrite(body, 1, n, f) == n;
    ok = fclose(f) == 0 && ok;
    if (!ok)
        (void)remove(path);
    return ok;
}

/* A full 40-hex commit id and nothing after it. */
static bool dlr_hex40_ok(const char *s)
{
    size_t n = 0;
    return s && zcl_dlr_sha_ok(s, &n) && n == 40 && !s[n];
}

/* Writes the manifest for the bundle, including a stack's prerequisite. */
static bool dlr_send_offer(struct dlr_send *s, struct zcl_command_reply *reply)
{
    char prerequisite[48];
    int count = 0;
    struct json_value doc;
    bool ok = false;
    /* Bind the manifest to the bundle actually written, including stacks. */
    if (!zcl_dlr_offer_prereq(s->out, prerequisite, &count) || count != 1 ||
        !dlr_hex40_ok(prerequisite) ||
        (s->range_base && strcmp(prerequisite, s->range_base) != 0)) {
        dlr_send_fail(reply, "SEND_OFFER_FAILED", "offer",
                      "the bundle must have exactly one valid prerequisite", s->out);
        return false;
    }
    (void)snprintf(s->base, sizeof(s->base), "%s", prerequisite);
    json_init(&doc);
    json_set_object(&doc);
    ok = json_push_kv_str(&doc, "schema", "zcl.dev_land_offer.v1") &&
         json_push_kv_str(&doc, "commit", s->sha) &&
         json_push_kv_str(&doc, "base", s->base) &&
         json_push_kv_str(&doc, "bundle_sha256", s->bsha) &&
         json_push_kv_str(&doc, "lane", s->lane);
    ok = ok && zcl_dlr_json_write_new(&doc, s->offer);
    json_free(&doc);
    if (!ok)
        dlr_send_fail(reply, "SEND_OFFER_FAILED", "offer",
                      "cannot write the offer manifest beside bundle_out",
                      s->offer);
    return ok;
}

/* The next step after --bundle_out. The READY line below names the commit and
 * the bundle hash only; the intake leaf needs root= and size= too, and root
 * exists only after the bundle is offered on the swarm. */
static void dlr_send_next_action(const struct dlr_send *s,
                                 struct zcl_command_reply *reply)
{
    char text[2 * DLR_PATH + 640], size[24] = "<bytes>";
    struct stat st;
    if (stat(s->out, &st) == 0 && st.st_size >= 0)
        (void)snprintf(size, sizeof(size), "%lld", (long long)st.st_size);
    if (snprintf(text, sizeof(text),
                 "run `z23 fleet bundle offer --file=%s`, then post "
                 "`READY root=<root from the offer> sha256=%s size=%s "
                 "peer=<onion>` with scope=fleet (or use `dev land send "
                 "--offer`); or carry the file to the queue host and run "
                 "`dev land receive --bundle=%s --lane=%s` there",
                 s->out, s->bsha, size, s->out, s->lane) >= (int)sizeof(text))
        (void)snprintf(text, sizeof(text),
                       "run `z23 fleet bundle offer --file=<bundle_out>`, "
                       "then post `READY root=<root> sha256=<bundle_sha256> "
                       "size=<bytes> peer=<onion>` with scope=fleet (or use "
                       "`dev land send --offer`)");
    (void)json_push_kv_str(&reply->data, "next_action", text);
}

/* An exact pair's bundle is made beside its destination under a name only
 * this call holds, then linked into place: link(2) never replaces, so a file
 * that appears at bundle_out after the up-front check is neither overwritten
 * nor, on any failure here, removed. A send keeps the plain path below. */
static bool dlr_pair_stage(struct dlr_send *s, struct zcl_command_reply *reply)
{
#if defined(_WIN32)
    dlr_send_fail(reply, "SEND_BUNDLE_FAILED", "bundle",
                  "an exact pair's bundle needs link(2)", s->out);
    return false;
#else
    char part[DLR_PATH + 32];
    bool ok = false;
    FILE *f;
    if (snprintf(part, sizeof(part), "%s.part-%ld", s->out,
                 (long)getpid()) >= (int)sizeof(part)) {
        dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "input",
                      "bundle_out is too long for its scratch sibling",
                      "input.bundle_out");
        return false;
    }
    f = fopen(part, "wx");
    if (!f) {
        dlr_send_fail(reply, "SEND_BUNDLE_FAILED", "bundle",
                      "cannot create a scratch file beside bundle_out", part);
        return false;
    }
    (void)fclose(f);
    if (!dlr_send_make(s, part, reply)) {
        /* reply already names the failure */
    } else if (!zcl_dlr_file_sha256(part, s->bsha)) {
        dlr_send_fail(reply, "SEND_BUNDLE_FAILED", "bundle",
                      "cannot read back the bundle to hash it", part);
    } else if (link(part, s->out) != 0) {
        bool exists = errno == EEXIST;
        dlr_send_fail(reply, exists ? "SEND_BUNDLE_EXISTS" : "SEND_BUNDLE_FAILED",
                      "bundle",
                      exists ? "bundle_out appeared while the pair was built; "
                               "it is never overwritten"
                             : "cannot place the bundle at bundle_out",
                      s->out);
    } else {
        ok = true;
    }
    (void)remove(part);
    return ok;
#endif
}

/* --bundle_out: the handoff for a machine with no ssh to the queue host. */
static void dlr_send_out(struct dlr_send *s, struct zcl_command_reply *reply)
{
    char ready[256];
    if (s->range_base) {
        /* Not ours until linked: nothing at bundle_out is ever removed
         * unless this call's own link put it there. */
        if (!dlr_pair_stage(s, reply))
            return;
    } else {
        /* bundle_out did not exist (dlr_send_args), so any file at it now is
         * this call's own partial output and is removed on failure. */
        if (!dlr_send_make(s, s->out, reply)) {
            (void)remove(s->out);
            return;
        }
        if (!zcl_dlr_file_sha256(s->out, s->bsha)) {
            (void)remove(s->out);
            dlr_send_fail(reply, "SEND_BUNDLE_FAILED", "bundle",
                          "cannot read back the bundle to hash it", s->out);
            return;
        }
    }
    if (!dlr_send_offer(s, reply)) {
        (void)remove(s->out);
        return;
    }
    /* The READY line is meant for the board, so it names no local path. */
    if (snprintf(ready, sizeof(ready), "READY %s %s bundle_sha256=%s",
                 s->lane, s->sha, s->bsha) >= (int)sizeof(ready)) {
        dlr_send_fail(reply, "SEND_BUNDLE_FAILED", "bundle",
                      "the READY line does not fit", s->out);
        return;
    }
    (void)json_push_kv_str(&reply->data, "leaf", "dev.land.send");
    (void)json_push_kv_str(&reply->data, "bundle", s->out);
    (void)json_push_kv_str(&reply->data, "bundle_sha256", s->bsha);
    (void)json_push_kv_str(&reply->data, "commit", s->sha);
    (void)json_push_kv_str(&reply->data, "lane", s->lane);
    (void)json_push_kv_str(&reply->data, "offer", s->offer);
    (void)json_push_kv_str(&reply->data, "ready", ready);
    dlr_send_next_action(s, reply);
}

/* The refusals --bundle_out gives before any work: not an absolute path in the
 * closed character set (SEND_BAD_ARGUMENT), or bundle_out or its .offer.json
 * already there (SEND_BUNDLE_EXISTS, SEND_OFFER_EXISTS). Nothing is written. */
bool zcl_dlr_bundle_out_free(const char *out, struct zcl_command_reply *reply)
{
    struct dlr_send *s = zcl_calloc(1, sizeof(*s), "dev_land_remote.out");
    bool ok = false;
    if (!s) {
        dlr_send_fail(reply, "SEND_BUNDLE_FAILED", "bundle",
                      "cannot allocate the bundle check", "memory");
        return false;
    }
    s->out = out;
    if (!out || !out[0] || !dlr_out_ok(out) || out[0] != '/')
        dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "input",
                      "bundle_out must be an absolute path of "
                      "[A-Za-z0-9 ._,:/+=-]", "input.bundle_out");
    else
        ok = dlr_send_out_free(s, reply);
    free(s);
    return ok;
}

/* The exact pair's names, into s: a checkout, two commit ids, a lane. */
static bool dlr_pair_args(struct dlr_send *s, const char *root,
                          const char *commit, const char *base,
                          const char *lane)
{
    return root && lane && zcl_dlr_lane_ok(lane) && dlr_hex40_ok(commit) &&
           dlr_hex40_ok(base) &&
           snprintf(s->root, sizeof(s->root), "%s", root) <
               (int)sizeof(s->root) &&
           snprintf(s->sha, sizeof(s->sha), "%s", commit) <
               (int)sizeof(s->sha);
}

/* The --bundle_out handoff for one exact pair: the bundle of base..commit made
 * from the object store of the checkout `root` (whose HEAD is `commit`, a
 * detached scratch worktree, so no ref is written) and the offer beside it,
 * created exclusively like a send's. The bundle's one prerequisite is `base`.
 * data.bundle, bundle_sha256, offer and commit on success; a refusal as in
 * a send. */
bool zcl_dlr_bundle_pair(const char *root, const char *commit, const char *base,
                         const char *out, const char *lane,
                         struct zcl_command_reply *reply)
{
    struct dlr_send *s = zcl_calloc(1, sizeof(*s), "dev_land_remote.pair");
    bool ok = false;
    if (!s) {
        dlr_send_fail(reply, "SEND_BUNDLE_FAILED", "bundle",
                      "cannot allocate the bundle", "memory");
        return false;
    }
    if (!dlr_pair_args(s, root, commit, base, lane)) {
        dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "input",
                      "an exact pair needs a checkout, 40-hex commit and base "
                      "and a lane name", "bundle pair");
    } else if (!out || out[0] != '/' || !dlr_out_ok(out)) {
        dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "input",
                      "bundle_out must be an absolute path of "
                      "[A-Za-z0-9 ._,:/+=-]", "input.bundle_out");
    } else {
        s->range_base = base;
        s->lane = lane;
        s->out = out;
        if (dlr_send_out_free(s, reply)) {
            dlr_send_out(s, reply);
            ok = reply->error.code[0] == '\0';
        }
    }
    free(s);
    return ok;
}

static bool dlr_send_copy(struct dlr_send *s, struct zcl_command_reply *reply)
{
    char quoted[DLR_PATH + 8], sink[1024];
    const char *mk[] = {"-o", "BatchMode=yes", s->host, "mkdir", "-p", "--",
                        quoted, NULL};
    const char *cp[] = {"-q", "-o", "BatchMode=yes", s->bundle, s->dest, NULL};
    (void)snprintf(quoted, sizeof(quoted), "'%s'", s->inbox);
    if (dlr_xport("ssh", mk, sink, sizeof(sink)) == 0 &&
        dlr_xport("scp", cp, sink, sizeof(sink)) == 0)
        return true;
    dlr_send_fail(reply, "SEND_COPY_FAILED", "copy",
                  "ssh or scp to the queue host failed; check the alias and "
                  "that key login works without a prompt",
                  s->host);
    return false;
}

static bool dlr_relay_body(const char *out, struct json_value *target)
{
    struct json_value doc = {0};
    bool parsed = json_read(&doc, out, strlen(out));
    bool ok = parsed ? json_push_kv(target, "remote", &doc)
                     : json_push_kv_str(target, "remote_output", out);
    json_free(&doc);
    return ok;
}

/* Reserve the other half for the fixed failure envelope, authority and next
 * action. Measure the whole facts object after JSON escaping, not raw bytes.
 * Oversize diagnostics are omitted explicitly, never silently clipped. */
static bool dlr_relay_failure_facts(const char *out, struct zcl_command_reply *reply)
{
    const size_t budget = ZCL_COMMAND_ERROR_BUDGET / 2u;
    struct json_value facts = {0};
    json_set_object(&facts);
    bool ok = dlr_relay_body(out, &facts);
    size_t encoded = ok ? json_write(&facts, NULL, 0) : 0;
    if (ok && encoded > budget) {
        json_free(&facts);
        json_set_object(&facts);
        ok = json_push_kv_bool(&facts, "remote_diagnostic_omitted", true) &&
            json_push_kv_int(&facts, "remote_captured_bytes", (int64_t)strlen(out)) &&
            json_push_kv_int(&facts, "remote_diagnostic_json_bytes", (int64_t)encoded) &&
            json_push_kv_int(&facts, "remote_diagnostic_budget_bytes", (int64_t)budget) &&
            json_push_kv_str(&facts, "remote_omission_reason", "failure_diagnostic_budget");
    }
    if (ok) ok = json_push_kv(&reply->data, "failure_facts", &facts);
    json_free(&facts);
    return ok;
}

/* Success keeps data.remote; failures use the serializer's explicit facts
 * opt-in instead of ordinary partial data, which is intentionally private. */
static void dlr_send_relay(const char *out, int rc,
                           struct zcl_command_reply *reply)
{
    if (rc == 0) {
        if (!dlr_relay_body(out, &reply->data))
            dlr_send_fail(reply, "SEND_RELAY_FAILED", "receive",
                          "cannot preserve the queue host reply", "remote reply allocation failed");
        return;
    }
    dlr_send_fail(reply, "SEND_REMOTE_REFUSED", "receive",
                  "the queue host refused or failed; its diagnostic or explicit "
                  "omission is in error.facts",
                  rc < 0 ? "ssh could not be launched" : "ssh exit nonzero");
    if (!dlr_relay_failure_facts(out, reply))
        dlr_send_fail(reply, "SEND_REMOTE_REFUSED", "receive",
                      "the queue host refused or failed; its diagnostic could not be preserved",
                      "remote diagnostic allocation failed");
}

/* The local lint precheck, before the bundle is made; --precheck=skip
 * appends its marker to the note that travels to the queue host. */
static bool dlr_send_precheck(struct dlr_send *s,
                              const struct zcl_command_request *req,
                              struct zcl_command_reply *reply)
{
    (void)snprintf(s->note_buf, sizeof(s->note_buf), "%s",
                   s->note ? s->note : "");
    if (!zcl_dev_land_precheck("dev.land.send", s->root, NULL,
                               zcl_dlr_str(req, "precheck"), NULL, false,
                               s->note_buf, sizeof(s->note_buf), reply))
        return false;
    if (s->note_buf[0])
        s->note = s->note_buf;
    return true;
}

static void dlr_send_receive(const struct dlr_send *s,
                             struct zcl_command_reply *reply)
{
    char b[DLR_PATH + 16], l[96], n[DLR_NOTE_MAX + 16], c[DLR_PATH + 16], *out;
    const char *argv[16];
    size_t k = 0;
    int rc;
    (void)snprintf(b, sizeof(b), "'--bundle=%s'", s->remote);
    (void)snprintf(l, sizeof(l), "'--lane=%s'", s->lane);
    argv[k++] = "-o";
    argv[k++] = "BatchMode=yes";
    argv[k++] = s->host;
    argv[k++] = s->cmd;
    argv[k++] = "dev";
    argv[k++] = "land";
    argv[k++] = "receive";
    argv[k++] = b;
    argv[k++] = l;
    if (s->note) {
        (void)snprintf(n, sizeof(n), "'--note=%s'", s->note);
        argv[k++] = n;
    }
    if (s->checkout) {
        (void)snprintf(c, sizeof(c), "'--checkout=%s'", s->checkout);
        argv[k++] = c;
    }
    argv[k] = NULL;
    out = zcl_calloc(1, DLR_OUT_CAP, "dev_land_remote.reply");
    if (!out) {
        dlr_send_fail(reply, "SEND_RELAY_FAILED", "receive",
                      "cannot allocate the queue host reply capture", "remote reply allocation failed");
        return;
    }
    rc = dlr_xport("ssh", argv, out, DLR_OUT_CAP);
    (void)json_push_kv_str(&reply->data, "leaf", "dev.land.send");
    (void)json_push_kv_str(&reply->data, "bundle", s->remote);
    (void)json_push_kv_str(&reply->data, "head", s->sha);
    (void)json_push_kv_int(&reply->data, "ahead", s->ahead);
    (void)json_push_kv_str(&reply->data, "commit", s->sha);
    (void)json_push_kv_str(&reply->data, "bundle_sha256", s->bsha);
    dlr_send_relay(out, rc, reply);
    free(out);
}

/* Failure serialization exposes only failure_facts, not successful partial
 * data. Preserve the observed precheck alongside any receiver diagnostic. */
static bool dlr_precheck_fields(struct json_value *facts,
                                const struct json_value *data)
{
    static const char *const keys[] = {
        "precheck_ran", "precheck_skipped", "precheck_deferred",
        "precheck_unproven", "precheck_timings", "precheck_timings_unavailable",
        "precheck_failed", "precheck_failed_unavailable"
    };
    for (size_t i = 0; i < sizeof keys / sizeof keys[0]; i++) {
        const struct json_value *v = json_get(data, keys[i]);
        if (v && !json_push_kv(facts, keys[i], v))
            return false;
    }
    return true;
}

static bool dlr_existing_facts(struct json_value *facts,
                               const struct json_value *existing)
{
    if (existing)
        return json_copy_checked(facts, existing);
    json_set_object(facts);
    return facts->type == JSON_OBJ;
}

static void dlr_precheck_failure_facts(struct zcl_command_reply *reply,
                                       const char *commit)
{
    if (!reply->error.code[0] || !json_get(&reply->data, "precheck_ran") ||
        !dlr_hex40_ok(commit))
        return;
    struct json_value *existing = NULL;
    for (size_t i = 0; i < reply->data.num_children; i++)
        if (!strcmp(reply->data.keys[i], "failure_facts"))
            existing = &reply->data.children[i];
    struct json_value facts = {0};
    if (!dlr_existing_facts(&facts, existing))
        return;
    bool ok = json_push_kv_str(&facts, "commit", commit) &&
              dlr_precheck_fields(&facts, &reply->data);
    /* The receiver diagnostic already has half the error envelope. */
    if (!ok || json_write(&facts, NULL, 0) > ZCL_COMMAND_ERROR_BUDGET * 2u / 3u) {
        json_free(&facts);
        if (!dlr_existing_facts(&facts, existing))
            return;
        ok = json_push_kv_str(&facts, "commit", commit) &&
             json_push_kv_bool(&facts, "precheck_details_omitted", true);
    }
    if (ok && existing) {
        json_free(existing);
        *existing = facts;
        return;
    }
    if (ok)
        (void)json_push_kv(&reply->data, "failure_facts", &facts);
    json_free(&facts);
}

/* ── --offer mode: bundle + fleet.bundle.offer + private scope=fleet READY ── */

typedef void (*dlr_sub_fn)(const struct zcl_command_request *,
                           struct zcl_command_reply *);

static dlr_sub_fn g_dlr_offer_hook, g_dlr_post_hook;

void zcl_dev_land_remote_offer_hooks_for_test(dlr_sub_fn offer_fn,
                                              dlr_sub_fn post_fn);
void zcl_dev_land_remote_offer_hooks_for_test(dlr_sub_fn offer_fn,
                                              dlr_sub_fn post_fn)
{
    g_dlr_offer_hook = offer_fn;
    g_dlr_post_hook = post_fn;
}

static bool dlr_hex64_ok(const char *s)
{
    size_t n = 0;
    return s && zcl_dlr_sha_ok(s, &n) && n == 64 && !s[n];
}

static bool dlr_sub_run(dlr_sub_fn fn, const char *path, const char *schema,
                        const struct json_value *input,
                        struct json_value *data_out, char code[64],
                        char msg[256])
{
    struct zcl_command_request rq;
    struct zcl_command_reply rp;
    bool ok;
    memset(&rq, 0, sizeof(rq));
    rq.input = input;
    rq.spec = zcl_command_registry_find(zcl_command_catalog(), path, NULL);
    zcl_command_reply_init(&rp, schema);
    fn(&rq, &rp);
    ok = rp.status == ZCL_COMMAND_STATUS_PASSED;
    if (ok && data_out) {
        json_free(data_out);
        *data_out = rp.data;
        json_init(&rp.data);
    }
    if (!ok) {
        (void)snprintf(code, 64, "%s", rp.error.code[0] ? rp.error.code : "SUB_FAILED");
        (void)snprintf(msg, 256, "%s", rp.error.message[0] ? rp.error.message : "sub-command refused");
    }
    zcl_command_reply_free(&rp);
    return ok;
}

static bool dlr_offer_ensure_dir(const char *root, char dir[DLR_PATH])
{
    static const char *const k_steps[] = {
        ".cache",
        ".cache/development-scratch",
        ".cache/development-scratch/z23",
        ".cache/development-scratch/z23/land-out",
    };
    for (size_t i = 0; i < sizeof(k_steps) / sizeof(k_steps[0]); i++) {
        if (snprintf(dir, DLR_PATH, "%s/%s", root, k_steps[i]) >= (int)DLR_PATH ||
            !platform_private_directory_ensure(dir))
            return false;
    }
    return true;
}

static bool dlr_offer_default_path(struct dlr_send *s,
                                   struct zcl_command_reply *reply)
{
    char dir[DLR_PATH];
    if (s->out)
        return true;
    if (!dlr_offer_ensure_dir(s->root, dir) ||
        snprintf(s->out_buf, sizeof(s->out_buf), "%s/%s-%.12s.bundle",
                 dir, s->lane, s->sha) >= (int)sizeof(s->out_buf)) {
        dlr_send_fail(reply, "SEND_BUNDLE_FAILED", "bundle",
                      "cannot prepare the default land-out bundle path",
                      s->root);
        return false;
    }
    s->out = s->out_buf;
    return true;
}

static bool dlr_offer_read_manifest(const char *path, struct json_value *doc)
{
    char buf[4096];
    FILE *f = fopen(path, "rb");
    if (!f)
        return false;
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    bool eof = feof(f) && !ferror(f);
    (void)fclose(f);
    if (!eof || n == 0)
        return false;
    buf[n] = '\0';
    return json_read(doc, buf, n) && doc->type == JSON_OBJ;
}

static bool dlr_offer_bundle_matches(struct dlr_send *s, const char *base,
                                     const char *bsha)
{
    struct dlr_recv r = {0};
    char prereq[48];
    int count = 0;
    if (snprintf(r.root, sizeof(r.root), "%s", s->root) >= (int)sizeof(r.root) ||
        snprintf(r.bundle, sizeof(r.bundle), "%s", s->out) >= (int)sizeof(r.bundle))
        return false;
    return zcl_dlr_file_sha256(s->out, s->bsha) &&
           !strcmp(s->bsha, bsha) &&
           zcl_dlr_bundle_verify_ok(&r) &&
           zcl_dlr_head_parse(&r) &&
           !strcmp(r.sha, s->sha) &&
           zcl_dlr_offer_prereq(s->out, prereq, &count) &&
           count == 1 && !strcmp(prereq, base);
}

static bool dlr_offer_matches_existing(struct dlr_send *s)
{
    struct json_value doc;
    json_init(&doc);
    if (!dlr_offer_read_manifest(s->offer, &doc)) {
        json_free(&doc);
        return false;
    }
    const char *schema = json_get_str(json_get(&doc, "schema"));
    const char *commit = json_get_str(json_get(&doc, "commit"));
    const char *base = json_get_str(json_get(&doc, "base"));
    const char *bsha = json_get_str(json_get(&doc, "bundle_sha256"));
    const char *lane = json_get_str(json_get(&doc, "lane"));
    bool ok = schema && !strcmp(schema, "zcl.dev_land_offer.v1") &&
              commit && !strcmp(commit, s->sha) &&
              lane && !strcmp(lane, s->lane) &&
              dlr_hex40_ok(base) && dlr_hex64_ok(bsha) &&
              dlr_offer_bundle_matches(s, base, bsha);
    if (ok)
        (void)snprintf(s->base, sizeof(s->base), "%s", base);
    json_free(&doc);
    return ok;
}

static bool dlr_offer_prepare_bundle(struct dlr_send *s,
                                     struct zcl_command_reply *reply)
{
    if (!dlr_offer_default_path(s, reply))
        return false;
    if (snprintf(s->offer, sizeof(s->offer), "%s.offer.json", s->out) >=
        (int)sizeof(s->offer)) {
        dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "input",
                      "bundle_out is too long for its .offer.json sibling",
                      "input.bundle_out");
        return false;
    }
    bool has_b = zcl_dlr_exists(s->out);
    bool has_o = zcl_dlr_exists(s->offer);
    if (has_b && has_o) {
        if (dlr_offer_matches_existing(s)) {
            s->reused_bundle = true;
            return true;
        }
        dlr_send_fail(reply, "SEND_BUNDLE_EXISTS", "bundle",
                      "existing bundle_out does not match this commit/lane "
                      "offer; it is never overwritten", s->out);
        return false;
    }
    if (has_b || has_o)
        return dlr_send_out_free(s, reply);
    if (!dlr_send_make(s, s->out, reply)) {
        (void)remove(s->out);
        return false;
    }
    if (!zcl_dlr_file_sha256(s->out, s->bsha)) {
        (void)remove(s->out);
        dlr_send_fail(reply, "SEND_BUNDLE_FAILED", "bundle",
                      "cannot read back the bundle to hash it", s->out);
        return false;
    }
    if (!dlr_send_offer(s, reply)) {
        (void)remove(s->out);
        return false;
    }
    return true;
}

static bool dlr_offer_format_ready(const struct dlr_send *s,
                                   const char *root, int64_t size,
                                   const char *peer, char *ready, size_t cap)
{
    int n;
    if (peer && peer[0])
        n = snprintf(ready, cap, "READY root=%s sha256=%s size=%lld peer=%s commit=%s base=%s lane=%s%s%s",
                     root, s->bsha, (long long)size, peer, s->sha, s->base, s->lane,
                     s->note && s->note[0] ? "\nNote: " : "",
                     s->note && s->note[0] ? s->note : "");
    else
        n = snprintf(ready, cap, "READY root=%s sha256=%s size=%lld commit=%s base=%s lane=%s%s%s",
                     root, s->bsha, (long long)size, s->sha, s->base, s->lane,
                     s->note && s->note[0] ? "\nNote: " : "",
                     s->note && s->note[0] ? s->note : "");
    return n > 0 && (size_t)n < cap;
}

static void dlr_offer_fail_facts(const struct dlr_send *s, const char *stage,
                                 const char *sub_code, const char *sub_msg,
                                 const char *root, int64_t size,
                                 const char *peer, const char *ready,
                                 struct zcl_command_reply *reply)
{
    struct json_value facts;
    json_init(&facts);
    json_set_object(&facts);
    (void)json_push_kv_str(&facts, "stage", stage);
    (void)json_push_kv_bool(&facts, "retryable", true);
    (void)json_push_kv_str(&facts, "bundle", s->out);
    (void)json_push_kv_str(&facts, "bundle_sha256", s->bsha);
    (void)json_push_kv_str(&facts, "offer", s->offer);
    (void)json_push_kv_str(&facts, "commit", s->sha);
    (void)json_push_kv_str(&facts, "lane", s->lane);
    if (root && root[0])
        (void)json_push_kv_str(&facts, "root", root);
    if (size > 0)
        (void)json_push_kv_int(&facts, "size", size);
    if (peer && peer[0])
        (void)json_push_kv_str(&facts, "peer", peer);
    if (ready && ready[0])
        (void)json_push_kv_str(&facts, "ready", ready);
    (void)json_push_kv_str(&facts, "sub_code", sub_code);
    (void)json_push_kv_str(&facts, "sub_message", sub_msg);
    (void)json_push_kv(&reply->data, "failure_facts", &facts);
    json_free(&facts);
}

struct dlr_swarm_offer {
    char root[65];
    char peer[128];
    int64_t size;
};

static bool dlr_offer_call_swarm(const struct dlr_send *s,
                                 struct dlr_swarm_offer *sw,
                                 struct zcl_command_reply *reply)
{
    struct json_value q, data;
    char scode[64] = "", smsg[256] = "";
    memset(sw, 0, sizeof(*sw));
    json_init(&q);
    json_set_object(&q);
    (void)json_push_kv_str(&q, "file", s->out);
    json_init(&data);
    bool ok = dlr_sub_run(g_dlr_offer_hook ? g_dlr_offer_hook
                                           : zcl_native_handle_fleet_bundle_offer,
                          "fleet.bundle.offer", "zcl.fleet_bundle_offer.v1",
                          &q, &data, scode, smsg);
    json_free(&q);
    if (!ok) {
        dlr_send_fail(reply, "SEND_SWARM_OFFER_FAILED", "offer",
                      "fleet.bundle.offer failed; bundle retained for retry",
                      scode);
        dlr_offer_fail_facts(s, "fleet.bundle.offer", scode, smsg,
                             NULL, 0, NULL, NULL, reply);
        json_free(&data);
        return false;
    }
    const char *root = json_get_str(json_get(&data, "root"));
    const char *sha = json_get_str(json_get(&data, "sha256"));
    const char *onion = json_get_str(json_get(&data, "onion"));
    int64_t sz = json_get_int(json_get(&data, "size"));
    bool valid = dlr_hex64_ok(root) && dlr_hex64_ok(sha) &&
                 !strcmp(sha, s->bsha) && sz > 0;
    if (valid) {
        (void)snprintf(sw->root, sizeof(sw->root), "%s", root);
        if (onion && onion[0])
            (void)snprintf(sw->peer, sizeof(sw->peer), "%s", onion);
        sw->size = sz;
    } else {
        dlr_send_fail(reply, "SEND_SWARM_OFFER_FAILED", "offer",
                      "fleet.bundle.offer reply did not match the bundle sha256",
                      s->out);
        dlr_offer_fail_facts(s, "fleet.bundle.offer", "OFFER_REPLY_MISMATCH",
                             "missing root/size or mismatched sha256",
                             NULL, 0, NULL, NULL, reply);
    }
    json_free(&data);
    return valid;
}

static void dlr_send_offer_mode(struct dlr_send *s,
                                struct zcl_command_reply *reply)
{
    struct dlr_swarm_offer sw;
    struct json_value pq, pdata;
    char ready[1024], scode[64] = "", smsg[256] = "";
    if (!dlr_offer_prepare_bundle(s, reply) ||
        !dlr_offer_call_swarm(s, &sw, reply))
        return;
    if (!dlr_offer_format_ready(s, sw.root, sw.size, sw.peer,
                                ready, sizeof(ready))) {
        dlr_send_fail(reply, "SEND_BUNDLE_FAILED", "offer",
                      "the private READY line does not fit", s->out);
        return;
    }
    json_init(&pq);
    json_set_object(&pq);
    (void)json_push_kv_str(&pq, "kind", "offer");
    (void)json_push_kv_str(&pq, "scope", "fleet");
    (void)json_push_kv_str(&pq, "agent", s->lane);
    (void)json_push_kv_str(&pq, "text", ready);
    json_init(&pdata);
    bool posted = dlr_sub_run(g_dlr_post_hook ? g_dlr_post_hook
                                              : zcl_native_handle_fleet_board_post,
                              "fleet.board.post", "zcl.fleet_board_post_id.v1",
                              &pq, &pdata, scode, smsg);
    json_free(&pq);
    if (!posted) {
        dlr_send_fail(reply, "SEND_BOARD_POST_FAILED", "post",
                      "fleet.board.post failed; bundle and offer manifest are "
                      "preserved unchanged for retry", scode);
        dlr_offer_fail_facts(s, "fleet.board.post", scode, smsg,
                             sw.root, sw.size, sw.peer, ready, reply);
        json_free(&pdata);
        return;
    }
    const char *pid = json_get_str(json_get(&pdata, "id"));
    (void)json_push_kv_str(&reply->data, "leaf", "dev.land.send");
    (void)json_push_kv_str(&reply->data, "bundle", s->out);
    (void)json_push_kv_str(&reply->data, "bundle_sha256", s->bsha);
    (void)json_push_kv_str(&reply->data, "commit", s->sha);
    (void)json_push_kv_str(&reply->data, "lane", s->lane);
    (void)json_push_kv_str(&reply->data, "offer", s->offer);
    (void)json_push_kv_str(&reply->data, "root", sw.root);
    (void)json_push_kv_int(&reply->data, "size", sw.size);
    if (sw.peer[0])
        (void)json_push_kv_str(&reply->data, "peer", sw.peer);
    (void)json_push_kv_str(&reply->data, "scope", "fleet");
    (void)json_push_kv_str(&reply->data, "kind", "offer");
    if (pid && pid[0])
        (void)json_push_kv_str(&reply->data, "post_id", pid);
    (void)json_push_kv_str(&reply->data, "ready", ready);
    (void)json_push_kv_bool(&reply->data, "reused_bundle", s->reused_bundle);
    json_free(&pdata);
}

static void dlr_send(const struct zcl_command_request *req,
                     struct zcl_command_reply *reply)
{
    struct dlr_send *s = zcl_calloc(1, sizeof(*s), "dev_land_remote.send");
    if (dlr_send_args(req, s, reply) && dlr_send_prepare(s, reply) &&
        dlr_send_precheck(s, req, reply)) {
        if (s->offer_mode)
            dlr_send_offer_mode(s, reply);
        else if (s->out)
            dlr_send_out(s, reply);
        else if (dlr_send_bundle(s, reply) && dlr_send_copy(s, reply))
            dlr_send_receive(s, reply);
    }
    if (s->bundle[0])
        (void)remove(s->bundle);
    if (s->tmpdir[0])
        (void)platform_private_directory_remove_empty(s->tmpdir);
    if (s->tmpref[0])
        dlr_send_unpin(s);
    dlr_precheck_failure_facts(reply, s->sha);
    free(s);
}

void zcl_native_handle_dev_land_remote(const struct zcl_command_request *req,
                                       struct zcl_command_reply *reply)
{
    const char *path;
    if (!reply)
        return;
    path = req && req->spec ? req->spec->path : NULL;
    if (path && strcmp(path, "dev.land.send") == 0)
        dlr_send(req, reply);
    else if (path && strcmp(path, "dev.land.receive") == 0)
        dlr_receive(req, reply);
    else if (zcl_dlr_offer_dispatch(path, req, reply))
        return;
    else
        zcl_dlr_fail(reply, "dev.land.remote", "UNKNOWN_LEAF", "route",
                 "this handler serves dev.land.send, dev.land.receive, "
                 "dev.land.check_offer, dev.land.attest_offer, "
                 "dev.land.verify_offer_receipt, dev.land.reverify_offer and "
                 "dev.land.qualify_offer",
                 path ? path : "no leaf resolved");
}
