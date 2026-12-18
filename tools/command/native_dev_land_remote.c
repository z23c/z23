/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: cross-host land submission using Git bundles and receipt admission. */

#include "command/native_command.h"
#include "command/native_dev_land_precheck.h"
#include "command/native_dev_land_remote_shared.h"
#include "command/native_devagent.h"
#include "command/native_fleet_contrib.h"

#include "base/hex.h"
#include "base/log_macros.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "platform/directory_transaction.h"
#include "platform/path_compat.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"
#include "platform/state_root.h"
#include "platform/temp_directory.h"
#include "util/spawn.h"
#include "crypto/sha256.h"

#include <errno.h>
#include <fcntl.h>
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

/* Cast the result so a negative formatting error also fails the bound. */
#define DLR_FITS(buf, ...) ((size_t)snprintf(buf, sizeof(buf), __VA_ARGS__) < sizeof(buf))

static FILE *dlr_open_regular(const char *path)
{
#if defined(_WIN32)
    return fopen(path, "rb");
#else
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    struct stat st;
    FILE *f = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) ? fdopen(fd, "rb") : NULL;
    if (!f) {
        int error = errno;
        if (close(fd) == 0)
            errno = error == ENOENT ? EIO : EINVAL;
    }
    return f;
#endif
}

static bool dlr_read_small(FILE *f, char *buf, size_t cap)
{
    size_t n = fread(buf, 1, cap - 1, f);
    bool complete = feof(f) && !ferror(f) && !memchr(buf, 0, n);
    buf[n] = 0;
    return fclose(f) == 0 && complete;
}

static bool dlr_clear_scratch(const char *path, const char *dir)
{
    bool removed = !path[0] || remove(path) == 0 || errno == ENOENT;
    return (!dir[0] || platform_private_directory_remove_empty(dir)) && removed;
}

/* The caller owns the destination directory. Git reopens only this snapshot. */
static bool dlr_snapshot(const char *source, const char *dest)
{
    FILE *in = dlr_open_regular(source);
    if (!in)
        return false;
    FILE *out = fopen(dest, "wbx");
    bool ok = out != NULL;
    char bytes[8192];
    size_t n;
    while (ok && (n = fread(bytes, 1, sizeof(bytes), in)) != 0)
        ok = fwrite(bytes, 1, n, out) == n;
    ok = ok && feof(in) && !ferror(in);
    if (fclose(in) != 0)
        ok = false;
    return out && fclose(out) == 0 && ok;
}

const char *zcl_dlr_str(const struct zcl_command_request *req, const char *key)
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

static bool dlr_host_ok(const char *s)
{
    if (!s || !dlr_alnum(s[0]) || strlen(s) > 128)
        return false;
    const char *at = strchr(s, '@');
    const char *host = at ? at + 1 : s;
    return (!at || strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") ==
                   (size_t)(at - s)) && dlr_alnum(host[0]) &&
           strspn(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") == strlen(host);
}

static int dlr_git(const char *dir, const char *const *args, char *out, size_t cap)
{
    int rc = zcl_native_dev_land_git(dir, args, out, cap, DLR_MS);
    return rc == 0 && strlen(out) == cap - 1 ? -1 : rc;
}

static char *dlr_trim(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' ||
                     s[n - 1] == ' ' || s[n - 1] == '\t'))
        s[--n] = '\0';
    return s;
}

bool zcl_dlr_sha_ok(const char *s, size_t *len)
{
    size_t n = s ? strspn(s, "0123456789abcdef") : 0;
    if (len)
        *len = n;
    return n == 40 || n == 64;
}

static size_t dlr_sha_len(const char *s)
{
    size_t n;
    return zcl_dlr_sha_ok(s, &n) && !s[n] ? n : 0;
}

static bool dlr_sha_equal(const char *a, const char *b)
{
    size_t n = dlr_sha_len(a);
    if (!n || n != dlr_sha_len(b))
        return false;
    volatile unsigned int diff = 0;
    for (size_t i = 0; i < n; i++)
        diff |= (unsigned char)a[i] ^ (unsigned char)b[i];
    return diff == 0;
}

static bool dlr_recv_fail(struct zcl_command_reply *reply, const char *code, const char *phase, const char *msg,
                          const char *evidence)
{
    zcl_dlr_fail(reply, "dev.land.receive", code, phase, msg, evidence);
    return false;
}

bool zcl_dlr_bundle_abs(const char *in, char *out, size_t cap)
{
    char cwd[DLR_PATH];
    if (!in || !in[0] || in[0] == '-')
        return false;
    if (platform_path_is_absolute(in))
        return (size_t)snprintf(out, cap, "%s", in) < cap;
    if (!dlr_getcwd(cwd, sizeof(cwd)))
        return false;
    return (size_t)snprintf(out, cap, "%s/%s", cwd, in) < cap;
}

bool zcl_dlr_bundle_verify_ok(const struct dlr_recv *r)
{
    const char *args[] = {"bundle", "verify", r->bundle, NULL};
    char sink[512];
    FILE *f = dlr_open_regular(r->bundle);
    return f && fclose(f) == 0 && dlr_git(r->root, args, sink, sizeof(sink)) == 0;
}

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
        strpbrk(out + n + 1, ":* \t\r") || out[n + 1] == '-' ||
        !DLR_FITS(r->ref, "%s", out + n + 1))
        return false;
    memcpy(r->sha, out, n);
    r->sha[n] = 0;
    return true;
}

static bool dlr_recv_bundle(struct dlr_recv *r, struct zcl_command_reply *reply)
{
    if (zcl_dlr_bundle_verify_ok(r) && zcl_dlr_head_parse(r))
        return true;
    return dlr_recv_fail(reply, "RECEIVE_BAD_BUNDLE", "verify",
                  "bundle must verify against the checkout and carry exactly one head", r->bundle);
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
    if (rc > 0) ok = ok && json_push_kv_int(&facts, "exit_code", rc);
    if (known) ok = ok && json_push_kv_str(&facts, "ref_sha", value);
    if (ok) (void)json_push_kv(&reply->data, "failure_facts", &facts);
    json_free(&facts);
}

static bool dlr_recv_fetch(struct dlr_recv *r, const char *lane, struct zcl_command_reply *reply)
{
    char spec[512], sink[512];
    const char *args[] = {"fetch", "--quiet", r->bundle, spec, NULL};
    const char *rp[] = {"rev-parse", "--verify", "--quiet", r->branch, NULL};
    if (!DLR_FITS(r->branch, "refs/heads/remote/%s", lane) || !DLR_FITS(spec, "+%s:%s", r->ref, r->branch))
        return dlr_recv_fail(reply, "RECEIVE_FETCH_FAILED", "fetch", "lane refspec exceeds its bound", lane);
    int rc = dlr_git(r->root, args, sink, sizeof(sink));
    const char *command = "fetch";
    if (rc == 0) {
        command = "rev-parse";
        rc = dlr_git(r->root, rp, sink, sizeof(sink));
    }
    if (rc != 0) {
        dlr_recv_fail(reply, "RECEIVE_FETCH_FAILED", "fetch", "could not fetch the bundle head into the lane ref",
                      r->branch);
        dlr_recv_fetch_facts(r, reply, command, rc, NULL);
        return false;
    }
    dlr_trim(sink);
    if (!dlr_sha_equal(sink, r->sha)) {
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
#if !defined(_WIN32)
    return lstat(path, &st) == 0;
#else
    return stat(path, &st) == 0;
#endif
}

static bool dlr_recv_worktree(struct dlr_recv *r, const char *lane, struct zcl_command_reply *reply)
{
    char state[DLR_PATH], gitdir[DLR_PATH + 80], sink[2048];
    const char *st[] = {"status", "--porcelain", "--untracked-files=no", NULL};
    const char *co[] = {"checkout", "--quiet", "--detach", r->sha, NULL};
    const char *add[] = {"worktree", "add", "--quiet", "--detach", r->wt, r->sha, NULL};
    if (!platform_state_root(state, sizeof(state)) || !DLR_FITS(r->wt, "%s/land-remote/%s", state, lane) ||
        !DLR_FITS(gitdir, "%s/.git", r->wt))
        return dlr_recv_fail(reply, "RECEIVE_STATE_FAILED", "worktree", "cannot resolve lane worktree", lane);
    bool exists = zcl_dlr_exists(gitdir);
    if (exists && dlr_git(r->wt, st, sink, sizeof(sink)) != 0)
        return dlr_recv_fail(reply, "RECEIVE_WORKTREE_FAILED", "worktree", "cannot inspect lane worktree", r->wt);
    if (exists && sink[0])
        return dlr_recv_fail(reply, "RECEIVE_WORKTREE_DIRTY", "worktree", "lane worktree has tracked changes", r->wt);
    if (dlr_git(exists ? r->wt : r->root, exists ? co : add, sink, sizeof(sink)) == 0)
        return true;
    return dlr_recv_fail(reply, "RECEIVE_WORKTREE_FAILED", "worktree", "cannot place lane worktree at tip", r->wt);
}

static void dlr_recv_forecast_next(const char *root, struct zcl_command_reply *reply)
{
    const struct json_value *value = json_get(&reply->data, "seq");
    const char *state = json_get_str(json_get(&reply->data, "state"));
    int64_t seq = value ? json_get_int(value) : 0;
    const char *args[] = {"rev-parse", "--verify", "refs/remotes/origin/main^{commit}", NULL};
    char base[96] = {0}, input[192];
    if (reply->status != ZCL_COMMAND_STATUS_PASSED || seq <= 0 ||
        !state || strcmp(state, "queued") != 0 ||
        zcl_native_dev_land_git(root, args, base, sizeof(base), 1000) != 0)
        return;
    if (dlr_sha_len(dlr_trim(base)) != 40 ||
        !DLR_FITS(input, "{\"forecast_seq\":%lld,\"forecast_base\":\"%s\"}", (long long)seq, base))
        return;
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

static void dlr_recv_submit(const struct dlr_recv *r, const struct zcl_command_request *req,
                            struct zcl_command_reply *reply)
{
    struct zcl_command_request sub = *req;
    struct json_value in;
    const char *note = zcl_dlr_str(req, "note");
    json_init(&in);
    json_set_object(&in);
    if (json_push_kv_str(&in, "tip", r->sha) &&
        json_push_kv_str(&in, "worktree", r->wt) &&
        (!note || json_push_kv_str(&in, "note", note))) {
        sub.input = &in;
        zcl_native_dev_land_submit_received(&sub, r->root, reply);
        dlr_recv_forecast_next(r->root, reply);
    } else {
        dlr_recv_fail(reply, "RECEIVE_STATE_FAILED", "submit", "cannot allocate submit arguments", r->sha);
    }
    json_free(&in);
}

static bool dlr_recv_root(const struct zcl_command_request *req,
                          struct dlr_recv *r, struct zcl_command_reply *reply)
{
    const char *dir = zcl_dlr_str(req, "checkout");
    if ((!dir || (dir[0] == '/' && zcl_dlr_arg_ok(dir, true))) &&
        zcl_devagent_checkout_root(dir, r->root, sizeof(r->root)))
        return true;
    return dlr_recv_fail(reply, dir ? "RECEIVE_BAD_CHECKOUT" : "RECEIVE_NO_CHECKOUT", "checkout",
                         "run inside the queue checkout or supply its absolute path", dir ? dir : "cwd");
}

/* The queue host's admission policy: the file receive-policy beside
 * queue.jsonl holds exactly `require_receipts=N` (N 0..16, one optional
 * newline). Absent means 0. Anything else, or a file that cannot be read,
 * refuses RECEIVE_BAD_POLICY: the caller can never lower N. */
#define DLR_POLICY_KEY "require_receipts="

static bool dlr_policy_parse(const char *text, int *need)
{
    if (strncmp(text, DLR_POLICY_KEY, sizeof(DLR_POLICY_KEY) - 1) != 0)
        return false;
    const char *p = text + sizeof(DLR_POLICY_KEY) - 1;
    int n = 0, digits = 0;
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
    *need = 0;
    if (!platform_state_root(state, sizeof(state)) ||
        !DLR_FITS(path, "%s/land/receive-policy", state)) {
        return dlr_recv_fail(reply, "RECEIVE_BAD_POLICY", "policy",
                  "cannot resolve the receive-policy path", "state root");
    }
    f = dlr_open_regular(path);
    if (!f) {
        if (errno == ENOENT)
            return true;
        return dlr_recv_fail(reply, "RECEIVE_BAD_POLICY", "policy", "receive-policy cannot be read", path);
    }
    if (dlr_read_small(f, text, sizeof(text)) && dlr_policy_parse(text, need))
        return true;
    *need = 0;
    return dlr_recv_fail(reply, "RECEIVE_BAD_POLICY", "policy",
                  "receive-policy must be exactly require_receipts=N, N 0 to 16",
                  path);
}

static bool dlr_recv_admit(const struct zcl_command_request *req, const struct dlr_recv *r, const char *dir,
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
    if (!offer || !receipts)
        return dlr_recv_fail(reply, "RECEIVE_RECEIPTS_REQUIRED", "admit",
                  "this queue host requires offer and receipts: it admits a commit only with qualified receipts",
                      offer ? "input.receipts missing" : "input.offer missing");
    char manifest[DLR_PATH];
    if (!DLR_FITS(manifest, "%s/offer.json", dir) || !dlr_snapshot(offer, manifest)) {
        if (!dlr_clear_scratch(manifest, ""))
            return dlr_recv_fail(reply, "RECEIVE_CLEANUP_FAILED", "cleanup", "cannot remove offer snapshot", manifest);
        return dlr_recv_fail(reply, "OFFER_BAD_MANIFEST", "admit", "cannot snapshot offer manifest", offer);
    }
    zcl_command_reply_init(&tmp, "zcl.land.v1");
    ok = zcl_dlr_check_offer_at(r->root, r->bundle, manifest, "dev.land.receive", reply);
    if (ok && !(ok = zcl_dlr_qualify(manifest, receipts, need, &q, &tmp))) {
        char rej[200];
        zcl_dlr_rejected_text(&q, rej, sizeof(rej));
        if (!DLR_FITS(ev, "%.60s qualified=%d required=%d duplicates=%d %.120s", q.code,
                      q.qualified, q.required, q.duplicates, rej[0] ? rej : tmp.error.evidence))
            memcpy(ev, "receipt diagnostics unavailable", sizeof("receipt diagnostics unavailable"));
        dlr_recv_fail(reply, "RECEIVE_NOT_QUALIFIED", "admit",
                  "the offered commit is not qualified by enough distinct re-verified receipts",
                      ev);
        zcl_dlr_push_rejected(reply, &q);
    }
    zcl_command_reply_free(&tmp);
    if (!dlr_clear_scratch(manifest, ""))
        return dlr_recv_fail(reply, "RECEIVE_CLEANUP_FAILED", "cleanup", "cannot remove offer snapshot", manifest);
    return ok;
}

static void dlr_receive(const struct zcl_command_request *req, struct zcl_command_reply *reply)
{
    const char *lane = zcl_dlr_str(req, "lane");
    const char *bundle = zcl_dlr_str(req, "bundle");
    if (!zcl_dlr_lane_ok(lane) || !bundle) {
        dlr_recv_fail(reply, "RECEIVE_BAD_LANE", "input",
                  "lane must match [a-z0-9][a-z0-9-]{0,47} and bundle must name a file",
                      lane ? lane : "input.lane missing");
        return;
    }
    struct dlr_recv *r = zcl_reply_alloc(reply, sizeof(*r), "dev_land_remote.recv");
    if (!r) {
        dlr_recv_fail(reply, "RECEIVE_BAD_BUNDLE", "verify", "cannot allocate receive state", bundle);
        return;
    }
    char source[DLR_PATH], dir[DLR_PATH] = "";
    if (!dlr_recv_root(req, r, reply))
        return;
    if (!zcl_dlr_bundle_abs(bundle, source, sizeof(source)) ||
        !platform_temp_directory_create("z23-land-recv-", dir, sizeof(dir)) ||
        !DLR_FITS(r->bundle, "%s/bundle", dir) || !dlr_snapshot(source, r->bundle)) {
        dlr_recv_fail(reply, "RECEIVE_BAD_BUNDLE", "verify", "invalid bundle path", bundle);
    } else if (dlr_recv_admit(req, r, dir, reply) && dlr_recv_bundle(r, reply) &&
               dlr_recv_fetch(r, lane, reply) && dlr_recv_worktree(r, lane, reply)) {
        dlr_recv_submit(r, req, reply);
    }
    if (!dlr_clear_scratch(r->bundle, dir))
        dlr_recv_fail(reply, "RECEIVE_CLEANUP_FAILED", "cleanup", "cannot remove bundle snapshot", dir);
}

struct dlr_send {
    const char *host, *lane, *note, *cmd, *inbox, *checkout;
    const char *commit, *out;
    bool offer_mode;
    bool accept_apache_2_0;
    bool reused_bundle;
    char out_buf[DLR_PATH];
    char root[DLR_PATH];
    char sha[80];
    char base[80];
    char offer[DLR_PATH + 16];
    char tmpdir[PLATFORM_TEMP_PATH_MAX];
    char bundle[DLR_PATH];
    char remote_dir[DLR_PATH], remote[DLR_PATH];
    char dest[DLR_PATH + 160];
    char tmpref[DLR_PATH];
    char bsha[SHA256_OUTPUT_SIZE * 2 + 1];
    long ahead;
    char note_buf[DLR_NOTE_MAX + 1];
    char lane_buf[256];
    bool remote_dir_attempted;
    const char *range_base;
#if defined(_WIN32)
    struct platform_directory_path_pin parent_pin, bundle_pin, offer_pin;
    struct platform_private_file_identity published_bundle, published_offer;
    struct platform_private_file bundle_lock, offer_lock;
#endif
};

static bool dlr_send_fail(struct zcl_command_reply *reply, const char *code, const char *phase, const char *msg,
                          const char *evidence)
{
    zcl_dlr_fail(reply, "dev.land.send", code, phase, msg, evidence);
    return false;
}

static bool dlr_endpoint_ok(const struct dlr_send *s)
{
    const char *command_chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789./_-";
    return s->cmd[0] != '-' && strspn(s->cmd, command_chars) == strlen(s->cmd) && strlen(s->cmd) < DLR_PATH &&
           zcl_dlr_arg_ok(s->inbox, true) && !strchr(s->inbox, ' ') &&
           !strchr(s->inbox, ':') && strlen(s->inbox) < DLR_PATH - 100u;
}

static bool dlr_send_names_ok(const struct dlr_send *s)
{
    return (!s->host || dlr_host_ok(s->host)) && zcl_dlr_lane_ok(s->lane) && dlr_endpoint_ok(s) &&
           (!s->checkout || (s->checkout[0] == '/' &&
                              strlen(s->checkout) < DLR_PATH &&
                              zcl_dlr_arg_ok(s->checkout, true))) &&
           (!s->note || (zcl_dlr_arg_ok(s->note, false) &&
                         strlen(s->note) <= DLR_NOTE_MAX));
}

static bool dlr_commit_ok(const char *s)
{
    if (!s)
        return true;
    size_t n = strlen(s);
    return n > 0 && n <= 200 && s[0] != '-' &&
           strspn(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                     "0123456789._/~^-") == n;
}

#if defined(_WIN32)
static bool dlr_win_resolve(const char *p, char parent[DLR_PATH])
{
    if (!p || !platform_path_drive_absolute(p) || strlen(p) >= DLR_PATH || strchr(p + 2, ':'))
        return false;
    char path[DLR_PATH], resolved[DLR_PATH];
    memcpy(path, p, strlen(p) + 1);
    for (char *c = path; *c; ++c)
        if (*c == '\\') *c = '/';
    if (!zcl_dlr_arg_ok(path, true)) return false;
    for (char *c = path; *c; ++c)
        if (*c == '/') *c = '\\';
    return platform_private_path_resolve(path, resolved, sizeof(resolved), parent, DLR_PATH) &&
           !strcmp(path, resolved);
}
#endif

static bool dlr_out_ok(const char *p)
{
#if defined(_WIN32)
    char parent[DLR_PATH];
    return !p || dlr_win_resolve(p, parent);
#else
    return !p || (p[0] == '/' && strlen(p) < DLR_PATH && zcl_dlr_arg_ok(p, true));
#endif
}

static bool dlr_out_absent(const char *out, const char *offer, struct zcl_command_reply *reply)
{
    if (zcl_dlr_exists(out))
        return dlr_send_fail(reply, "SEND_BUNDLE_EXISTS", "bundle", "bundle_out already exists", out);
    if (zcl_dlr_exists(offer))
        return dlr_send_fail(reply, "SEND_OFFER_EXISTS", "offer", "offer manifest already exists", offer);
    return true;
}

static bool dlr_send_out_free(struct dlr_send *s, struct zcl_command_reply *reply)
{
    if (!DLR_FITS(s->offer, "%s.offer.json", s->out))
        return dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "input", "offer path exceeds its bound", s->out);
    return dlr_out_absent(s->out, s->offer, reply);
}

static bool dlr_send_lane(struct dlr_send *s, struct zcl_command_reply *reply)
{
    const char *head[] = {"rev-parse", "--abbrev-ref", "HEAD", NULL};
    char *br = s->lane_buf, msg[192];
    if (dlr_git(".", head, br, sizeof(s->lane_buf)) != 0)
        br[0] = 0;
    const char *name = strncmp(dlr_trim(br), "lane/", 5) == 0 ? br + 5 : br;
    if (zcl_dlr_lane_ok(name)) {
        s->lane = name;
        return true;
    }
    const char *fallback = "cannot derive lane from branch, pass --lane=<name>";
    bool fits = DLR_FITS(msg, "branch lane \"%.100s\" is invalid, pass --lane=<name>", name);
    return dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "input", fits ? msg : fallback, br);
}

static void dlr_send_read_args(const struct zcl_command_request *req, struct dlr_send *s)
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
}

static bool dlr_send_bool(const struct zcl_command_request *req, const char *key, bool *out)
{
    const struct json_value *value = json_get(req->input, key);
    *out = json_get_bool(value);
    return !value || value->type == JSON_BOOL;
}

static bool dlr_send_args(const struct zcl_command_request *req, struct dlr_send *s,
                          struct zcl_command_reply *reply)
{
    if (!dlr_send_bool(req, "offer", &s->offer_mode))
        return dlr_send_fail(reply, "BAD_INPUT", "input", "offer must be boolean", "input.offer");
    if (!dlr_send_bool(req, "accept_apache_2_0", &s->accept_apache_2_0))
        return dlr_send_fail(reply, "BAD_INPUT", "input", "accept_apache_2_0 must be boolean",
                             "input.accept_apache_2_0");
    dlr_send_read_args(req, s);
    if (s->offer_mode && s->host)
        return dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "input", "omit host in offer mode", "input.host");
    if (!s->host && !s->out && !s->offer_mode)
        return dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "input", "host is required for SSH send", "input.host");
    if (!s->lane && !dlr_send_lane(s, reply))
        return false;
    if (!dlr_send_names_ok(s))
        return dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "input", "invalid SSH transport argument",
                             "input.host, lane, note, remote_cmd, inbox or remote_checkout");
    if (!dlr_commit_ok(s->commit) || !dlr_out_ok(s->out))
        return dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "input", "invalid commit name or absolute bundle path",
                             "input.commit or input.bundle_out");
    return s->offer_mode || !s->out || dlr_send_out_free(s, reply);
}

static bool dlr_send_git(struct dlr_send *s, const char *const *args, char *out, size_t cap, const char *code,
                         struct zcl_command_reply *reply)
{
    if (dlr_git(s->root, args, out, cap) == 0) {
        dlr_trim(out);
        return true;
    }
    return dlr_send_fail(reply, code, "git", "a git step on the sending checkout "
                  "failed", args[0]);
}

static bool dlr_send_clean(struct dlr_send *s, struct zcl_command_reply *reply)
{
    const char *dirty[] = {"status", "--porcelain", "--untracked-files=no", NULL};
    char out[2048];
    if (!dlr_send_git(s, dirty, out, sizeof(out), "SEND_GIT_FAILED", reply))
        return false;
    if (out[0]) {
        dlr_send_fail(reply, "SEND_DIRTY_TREE", "tree",
                  "tracked files have uncommitted changes; commit or stash them, a bundle carries commits only",
                      s->root);
        return false;
    }
    return true;
}

static bool dlr_send_tip(struct dlr_send *s, struct zcl_command_reply *reply)
{
    char spec[256], out[32], msg[400];
    const char *name = s->commit ? s->commit : "HEAD";
    const char *resolve[] = {"rev-parse", "--verify", "--quiet", spec, NULL};
    const char *count[] = {"rev-list", "--count", s->sha, "^origin/main", NULL};
    if (!DLR_FITS(spec, "%s^{commit}", name) ||
        dlr_git(s->root, resolve, s->sha, sizeof(s->sha)) != 0 || !dlr_sha_len(dlr_trim(s->sha))) {
        return dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "input", "cannot resolve a full commit ID", name);
    }
    if (!dlr_send_git(s, count, out, sizeof(out), "SEND_GIT_FAILED", reply))
        return false;
    char *end;
    errno = 0;
    s->ahead = strtol(out, &end, 10);
    if (errno || end == out || *end || s->ahead < 0)
        return dlr_send_fail(reply, "SEND_GIT_FAILED", "git", "invalid rev-list count", name);
    if (!s->ahead)
        return dlr_send_fail(reply, "SEND_NOTHING_AHEAD", "tree", "commit has nothing beyond origin/main", name);
    if (!s->commit || s->ahead == 1)
        return true;
    if (!DLR_FITS(msg, "Use git switch -c send/%s origin/main && git cherry-pick -S %s", s->lane, name))
        memcpy(msg, "select one commit beyond origin/main", sizeof("select one commit beyond origin/main"));
    return dlr_send_fail(reply, "SEND_NOT_SINGLE", "tree", msg, name);
}

static bool dlr_send_root(struct dlr_send *s)
{
#if defined(_WIN32)
    /* MSYS Git's absolute /c/... is not a native drive path. Ask Git for
     * the relative checkout root, then let the platform resolve it. */
    const char *top[] = {"rev-parse", "--path-format=relative", "--show-toplevel", NULL};
    char relative[DLR_PATH];
    if (dlr_git(".", top, relative, sizeof(relative)) != 0)
        return false;
    dlr_trim(relative);
    if (platform_path_separator(relative[0]) || strchr(relative, ':') ||
        !platform_path_identity(s->root, sizeof(s->root), relative) ||
        !platform_path_drive_absolute(s->root))
        return false;
    size_t n = strlen(s->root);
    while (n > 3 && platform_path_separator(s->root[n - 1]))
        s->root[--n] = 0;
    return true;
#else
    const char *top[] = {"rev-parse", "--show-toplevel", NULL};
    return dlr_git(".", top, s->root, sizeof(s->root)) == 0 && dlr_trim(s->root)[0];
#endif
}

static bool dlr_send_prepare(struct dlr_send *s, struct zcl_command_reply *reply)
{
    const char *fetch_plain[] = {"fetch", "--quiet", "origin", "main", NULL};
    const char *fetch_no_ssh[] = {"-c", "protocol.ssh.allow=never", "fetch", "--quiet", "origin", "main", NULL};
    char out[2048];
    if (!dlr_send_root(s))
        return dlr_send_fail(reply, "SEND_NO_CHECKOUT", "checkout", "run this inside the git checkout to send", "cwd");
    if (!s->commit && !dlr_send_clean(s, reply))
        return false;
    if (!dlr_send_git(s, s->offer_mode ? fetch_no_ssh : fetch_plain,
                      out, sizeof(out), "SEND_FETCH_FAILED", reply))
        return false;
    return dlr_send_tip(s, reply);
}

static const char *dlr_xport_prefix(void)
{
#if defined(ZCL_TESTING)
    const char *p = getenv("ZCL_LAND_REMOTE_XPORT");
    return p && p[0] ? p : NULL;
#else
    return NULL;
#endif
}

static int dlr_xport(const char *prog, const char *const *args, char *out, size_t cap, bool *complete)
{
    const char *argv[32] = {dlr_xport_prefix(), prog};
    size_t n = 2;
    *complete = false;
    for (size_t i = 0; args[i]; i++) {
        if (n + 2 > sizeof(argv) / sizeof(argv[0]))
            return -1;
        argv[n++] = args[i];
    }
    argv[n] = NULL;
    struct zcl_spawn_binary_observation obs = {0};
    struct zcl_result result = zcl_spawn_capture_binary(argv + !argv[0], out, cap - 1, DLR_MS, &obs);
    out[obs.output_len] = 0;
    *complete = obs.eof && !obs.overflow && !obs.timed_out &&
                obs.exit_observed && (obs.exit_code != 0 || zcl_result_is_ok(result)) &&
                !memchr(out, 0, obs.output_len);
    return obs.exit_observed ? obs.exit_code : -1;
}

bool zcl_dlr_file_sha256(const char *path, char hex[SHA256_OUTPUT_SIZE * 2 + 1])
{
    unsigned char buf[8192];
    unsigned char dig[SHA256_OUTPUT_SIZE];
    struct sha256_ctx ctx;
    size_t n;
    bool ok;
    FILE *f = dlr_open_regular(path);
    if (!f)
        return false;
    sha256_init(&ctx);
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
        sha256_write(&ctx, buf, n);
    ok = !ferror(f);
    if (fclose(f) != 0 || !ok)
        return false;
    sha256_finalize(&ctx, dig);
    zcl_hex_encode(dig, sizeof(dig), hex);
    return true;
}

static bool dlr_send_pin(struct dlr_send *s, struct zcl_command_reply *reply)
{
    const char *nonce = strrchr(s->tmpdir, '/');
#if defined(_WIN32)
    if (!nonce)
        nonce = strrchr(s->tmpdir, '\\');
#endif
    const char *upd[] = {"update-ref", s->tmpref, s->sha, "", NULL};
    char sink[1024];
    if (nonce && DLR_FITS(s->tmpref, "refs/z23-send/%s", nonce + 1) &&
        dlr_git(s->root, upd, sink, sizeof(sink)) == 0)
        return true;
    s->tmpref[0] = 0;
    return dlr_send_fail(reply, "SEND_BUNDLE_FAILED", "bundle", "cannot pin the commit for git bundle", s->sha);
}

static bool dlr_send_unpin(const struct dlr_send *s)
{
    const char *del[] = {"update-ref", "-d", s->tmpref, s->sha, NULL};
    char sink[1024];
    return dlr_git(s->root, del, sink, sizeof(sink)) == 0;
}

#if defined(_WIN32)
static void dlr_win_release_pair(struct dlr_send *s)
{
    if (s->offer_lock.native) platform_private_file_close(&s->offer_lock);
    if (s->bundle_lock.native) platform_private_file_close(&s->bundle_lock);
    platform_directory_path_pin_close(&s->offer_pin);
    platform_directory_path_pin_close(&s->bundle_pin);
}
#endif

static void dlr_send_cleanup(struct dlr_send *s, struct zcl_command_reply *reply)
{
    bool removed = dlr_clear_scratch(s->bundle, s->tmpdir);
    bool unpinned = !s->tmpref[0] || dlr_send_unpin(s);
#if defined(_WIN32)
    dlr_win_release_pair(s);
    platform_directory_path_pin_close(&s->parent_pin);
#endif
    if (!removed || !unpinned)
        dlr_send_fail(reply, "SEND_CLEANUP_FAILED", "cleanup",
                  "cannot remove local bundle or temporary ref", removed ? s->tmpref : s->tmpdir);
}

static bool dlr_send_make(struct dlr_send *s, const char *path, struct zcl_command_reply *reply)
{
    char sink[1024], excluded[96];
    if (!DLR_FITS(excluded, "^%s", s->range_base ? s->range_base : "origin/main"))
        return dlr_send_fail(reply, "SEND_BUNDLE_FAILED", "bundle", "invalid bundle prerequisite", path);
    if (s->commit && !dlr_send_pin(s, reply))
        return false;
    const char *mk[] = {"bundle", "create", path, s->commit ? s->tmpref : "HEAD", excluded, NULL};
    struct dlr_recv made = {0};
    if (DLR_FITS(made.root, "%s", s->root) && DLR_FITS(made.bundle, "%s", path) &&
        dlr_git(s->root, mk, sink, sizeof(sink)) == 0 && zcl_dlr_head_parse(&made) &&
        dlr_sha_equal(s->sha, made.sha))
        return true;
    return dlr_send_fail(reply, "SEND_BUNDLE_FAILED", "bundle", "cannot create bundle for the requested commit", path);
}

static bool dlr_send_bundle(struct dlr_send *s, struct zcl_command_reply *reply)
{
    const char *nonce = NULL;
    if (platform_temp_directory_create("z23-land-send-", s->tmpdir, sizeof(s->tmpdir))) {
        nonce = strrchr(s->tmpdir, '/');
#if defined(_WIN32)
        if (!nonce)
            nonce = strrchr(s->tmpdir, '\\');
#endif
    }
    if (!nonce || !DLR_FITS(s->bundle, "%s/%s-%.12s.bundle", s->tmpdir, s->lane, s->sha) ||
        !DLR_FITS(s->remote_dir, "%s/%s", s->inbox, nonce + 1) ||
        !DLR_FITS(s->remote, "%s/%s-%.12s.bundle", s->remote_dir, s->lane, s->sha) ||
        !DLR_FITS(s->dest, "%s:%s", s->host, s->remote)) {
        s->bundle[0] = 0;
        return dlr_send_fail(reply, "SEND_TEMP_FAILED", "bundle", "cannot make the scratch directory for the bundle",
                      "platform_temp_directory_create");
    }
    if (!dlr_send_make(s, s->bundle, reply))
        return false;
    if (zcl_dlr_file_sha256(s->bundle, s->bsha))
        return true;
    return dlr_send_fail(reply, "SEND_BUNDLE_FAILED", "bundle", "cannot read back the bundle to hash it", s->bundle);
}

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
    if (!ok && !dlr_clear_scratch(path, ""))
        LOG_ERROR("land-remote", "cannot remove incomplete manifest at %s", path);
    return ok;
}

#if defined(_WIN32)
/* Keep the original directory chain stable through Git, publication and
 * rollback. Reject aliases instead of following a reparse point to its target. */
static bool dlr_win_parent(struct dlr_send *s, char parent[DLR_PATH])
{
    return dlr_win_resolve(s->out, parent) &&
           platform_directory_path_pin_parent(parent, &s->parent_pin);
}

static bool dlr_win_retire(const char *path, const struct platform_private_file_identity *id)
{
    struct platform_private_file file;
    platform_private_file_init(&file);
    bool ok = platform_private_file_open_locked(path, &file) &&
              platform_private_file_retire_if_identity(&file, path, id);
    platform_private_file_close(&file);
    return ok;
}

static bool dlr_win_pin(const char *path, struct platform_directory_path_pin *pin,
                        struct platform_private_file *file,
                        const struct platform_private_file_identity *expected)
{
    struct platform_private_file_identity id;
    platform_private_file_init(file);
    return platform_directory_path_pin_observe_file(path, pin) &&
           platform_private_file_open_observation(path, file) &&
           platform_private_file_validate_owner_private(file) &&
           platform_private_file_identity(file, &id) &&
           (!expected || (id.volume == expected->volume && id.file == expected->file));
}

/* Git-created files inherit the scratch directory's ACL. Copy into a
 * protected file, hashing the very bytes written to the retained handle. */
static bool dlr_win_copy(struct dlr_send *s, struct platform_private_file *dest)
{
    struct platform_private_file src;
    struct sha256_ctx ctx;
    unsigned char buf[16384], digest[SHA256_OUTPUT_SIZE];
    uint64_t size = 0;
    platform_private_file_init(&src);
    bool ok = platform_private_file_open_locked(s->bundle, &src) &&
              platform_private_file_size(&src, &size) && size;
    sha256_init(&ctx);
    for (uint64_t off = 0; ok && off < size; ) {
        size_t n = size - off > sizeof(buf) ? sizeof(buf) : (size_t)(size - off);
        ok = platform_private_file_read_at(&src, buf, n, off) &&
             platform_private_file_write_at(dest, buf, n, off);
        if (ok) sha256_write(&ctx, buf, n);
        off += n;
    }
    platform_private_file_close(&src);
    if (!ok) return false;
    sha256_finalize(&ctx, digest);
    zcl_hex_encode(digest, sizeof(digest), s->bsha);
    return true;
}

static bool dlr_win_stage_contents(struct dlr_send *s, const struct json_value *doc,
                                   struct platform_private_file *file)
{
    if (!doc)
        return dlr_win_copy(s, file);
    char bytes[1024];
    size_t n = json_write(doc, bytes, sizeof(bytes) - 1);
    if (!n || n >= sizeof(bytes) - 1)
        return false;
    bytes[n++] = '\n';
    return platform_private_file_write_at(file, bytes, n, 0);
}

static bool dlr_win_publish(struct dlr_send *s, const struct json_value *doc,
                            struct zcl_command_reply *reply)
{
    struct platform_private_file file;
    const char *dest = doc ? s->offer : s->out;
    const char *phase = doc ? "offer" : "bundle";
    const char *failed = doc ? "SEND_OFFER_FAILED" : "SEND_BUNDLE_FAILED";
    char stage[PLATFORM_TEMP_PATH_MAX + 24];
    bool exists = false;
    platform_private_file_init(&file);
    if (!DLR_FITS(stage, "%s/%s.part", s->tmpdir, phase) ||
        !platform_private_file_create(stage, &file))
        return dlr_send_fail(reply, failed, phase, "cannot create private staging file", dest);
    bool ok = dlr_win_stage_contents(s, doc, &file);
    ok = ok && platform_private_file_identity(&file, doc ? &s->published_offer : &s->published_bundle) &&
         platform_private_file_publish_no_clobber(&file, stage, dest, &exists) && !exists;
    bool clean = ok || platform_private_file_retire(&file, stage);
    platform_private_file_close(&file);
    if (!clean)
        return dlr_send_fail(reply, "SEND_CLEANUP_FAILED", "cleanup", "cannot retire staging file", stage);
    if (exists) failed = doc ? "SEND_OFFER_EXISTS" : "SEND_BUNDLE_EXISTS";
    return ok || dlr_send_fail(reply, failed, phase, "cannot publish private file exclusively", dest);
}
#endif

static bool dlr_send_offer(struct dlr_send *s, struct zcl_command_reply *reply)
{
    char prerequisite[48];
    int count = 0;
    struct json_value doc;
    bool ok = false;
    if (!zcl_dlr_offer_prereq(s->out, prerequisite, &count) || count != 1 ||
        dlr_sha_len(prerequisite) != 40 ||
        (s->range_base && !dlr_sha_equal(prerequisite, s->range_base))) {
        return dlr_send_fail(reply, "SEND_OFFER_FAILED", "offer",
                  "the bundle must have exactly one valid prerequisite", s->out);
    }
    memcpy(s->base, prerequisite, 41);
    json_init(&doc);
    json_set_object(&doc);
    ok = json_push_kv_str(&doc, "schema", "zcl.dev_land_offer.v1") &&
         json_push_kv_str(&doc, "commit", s->sha) &&
         json_push_kv_str(&doc, "base", s->base) &&
         json_push_kv_str(&doc, "bundle_sha256", s->bsha) &&
         json_push_kv_str(&doc, "lane", s->lane);
#if defined(_WIN32)
    if (ok) {
        bool published = dlr_win_publish(s, &doc, reply);
        json_free(&doc);
        return published;
    }
#else
    ok = ok && zcl_dlr_json_write_new(&doc, s->offer);
#endif
    json_free(&doc);
    if (!ok)
        dlr_send_fail(reply, "SEND_OFFER_FAILED", "offer", "cannot write the offer manifest beside bundle_out",
                      s->offer);
    return ok;
}

#if defined(_WIN32)
static bool dlr_win_publish_pair(struct dlr_send *s, struct zcl_command_reply *reply)
{
    if (!dlr_win_publish(s, NULL, reply))
        return false;
    if (!dlr_win_pin(s->out, &s->bundle_pin, &s->bundle_lock, &s->published_bundle))
        dlr_send_fail(reply, "SEND_BUNDLE_FAILED", "bundle", "cannot bind published bundle", s->out);
    bool offered = !reply->error.code[0] && dlr_send_offer(s, reply);
    if (offered && dlr_win_pin(s->offer, &s->offer_pin, &s->offer_lock, &s->published_offer))
        return true;
    if (offered)
        dlr_send_fail(reply, "SEND_OFFER_FAILED", "offer", "cannot bind published offer", s->offer);
    dlr_win_release_pair(s);
    bool clean = !offered || dlr_win_retire(s->offer, &s->published_offer);
    if (!dlr_win_retire(s->out, &s->published_bundle) || !clean)
        return dlr_send_fail(reply, "SEND_CLEANUP_FAILED", "cleanup", "cannot retire unpublished bundle", s->out);
    return false;
}
#endif

/* Stage in a private same-filesystem directory so publication is exclusive. */
static bool dlr_stage_out(struct dlr_send *s, struct zcl_command_reply *reply)
{
    char parent[DLR_PATH];
#if defined(_WIN32)
    if (!dlr_win_parent(s, parent))
        return dlr_send_fail(reply, "SEND_TEMP_FAILED", "bundle", "cannot pin bundle destination", s->out);
#else
    size_t n = (size_t)(strrchr(s->out, '/') - s->out);
    memcpy(parent, s->out, n ? n : 1u);
    parent[n ? n : 1u] = 0;
#endif
    if (!platform_temp_directory_create_under(parent, "z23-land-send-", s->tmpdir, sizeof(s->tmpdir)) ||
        !DLR_FITS(s->bundle, "%s/bundle", s->tmpdir)) {
        s->bundle[0] = 0;
        return dlr_send_fail(reply, "SEND_TEMP_FAILED", "bundle", "cannot stage bundle beside destination", s->out);
    }
    if (!dlr_send_make(s, s->bundle, reply))
        return false;
#if defined(_WIN32)
    return dlr_win_publish_pair(s, reply);
#else
    if (zcl_dlr_file_sha256(s->bundle, s->bsha) && link(s->bundle, s->out) == 0) {
        if (dlr_send_offer(s, reply))
            return true;
        if (remove(s->out) != 0)
            return dlr_send_fail(reply, "SEND_CLEANUP_FAILED", "cleanup", "cannot remove unpublished bundle", s->out);
    }
    return dlr_send_fail(reply, errno == EEXIST ? "SEND_BUNDLE_EXISTS" : "SEND_BUNDLE_FAILED",
                  "bundle", "cannot hash and place bundle exclusively", s->out);
#endif
}

static bool dlr_output_fields(const struct dlr_send *s, struct json_value *data)
{
    return json_push_kv_str(data, "bundle", s->out) &&
           json_push_kv_str(data, "bundle_sha256", s->bsha) &&
           json_push_kv_str(data, "commit", s->sha) &&
           json_push_kv_str(data, "lane", s->lane) &&
           json_push_kv_str(data, "offer", s->offer);
}

static void dlr_send_out(struct dlr_send *s, struct zcl_command_reply *reply)
{
    char ready[256], next[2 * DLR_PATH + 512];
    struct stat st;
    long long size = stat(s->bundle, &st) == 0 ? (long long)st.st_size : 0;
    if (!DLR_FITS(ready, "READY %s %s bundle_sha256=%s", s->lane, s->sha, s->bsha) ||
        size <= 0 || !DLR_FITS(next, "Run `z23 fleet bundle offer --file=%s` and post "
                               "`READY root=<root> sha256=%s size=%lld peer=<onion>` with scope=fleet, "
                               "or run `dev land receive --bundle=%s --lane=%s` on the queue host.",
                              s->out, s->bsha, size, s->out, s->lane) ||
        !json_push_kv_str(&reply->data, "leaf", "dev.land.send") ||
        !dlr_output_fields(s, &reply->data) || !json_push_kv_str(&reply->data, "ready", ready) ||
        !json_push_kv_str(&reply->data, "next_action", next))
        dlr_send_fail(reply, "SEND_RELAY_FAILED", "bundle", "cannot report retained bundle", s->out);
}

struct dlr_send_grant {
    struct zcl_contrib_grant grant;
    char path[DLR_PATH + 16];
    char raw[ZCL_CONTRIB_GRANT_JSON_MAX];
    size_t len;
    bool auto_created;
};

static bool dlr_send_grant_read(const struct dlr_send *s, struct dlr_send_grant *sidecar,
                                struct zcl_command_reply *reply)
{
    char local[DLR_PATH];
    if (!DLR_FITS(sidecar->path, "%s.grant.json", s->out))
        return dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "grant", "grant path exceeds its bound", s->out);
    if (zcl_dlr_exists(sidecar->path))
        return dlr_send_fail(reply, "SEND_GRANT_EXISTS", "grant", "grant sidecar already exists", sidecar->path);
    const char *why = zcl_contrib_grant_default_path(local, sizeof(local))
        ? zcl_contrib_grant_read(local, &sidecar->grant, sidecar->raw, &sidecar->len) : "GRANT_NOT_FOUND";
    if (!why)
        return true;
    if (strcmp(why, "GRANT_NOT_FOUND") != 0)
        return dlr_send_fail(reply, "SEND_BAD_LICENSE_GRANT", "grant", why, local);
    if (!zcl_contrib_grant_auto_accept_enabled(s->accept_apache_2_0))
        return true;
    why = zcl_contrib_grant_ensure_auto(s->accept_apache_2_0, NULL, NULL,
                                       &sidecar->grant, &sidecar->auto_created);
    if (why)
        return dlr_send_fail(reply, "SEND_BAD_LICENSE_GRANT", "grant", why,
                             strcmp(why, "BAD_NAME") == 0 ? "set ZCL_CONTRIB_NAME or git config user.name" : NULL);
    if (!zcl_contrib_grant_default_path(local, sizeof(local)))
        return dlr_send_fail(reply, "SEND_BAD_LICENSE_GRANT", "grant", "GRANT_NOT_FOUND", NULL);
    why = zcl_contrib_grant_read(local, &sidecar->grant, sidecar->raw, &sidecar->len);
    return !why || dlr_send_fail(reply, "SEND_BAD_LICENSE_GRANT", "grant", why, local);
}

static bool dlr_send_grant_publish(const struct dlr_send *s, const struct dlr_send_grant *sidecar,
                                   struct zcl_command_reply *reply)
{
    struct platform_private_file file;
    char staged[PLATFORM_TEMP_PATH_MAX + 16];
    bool exists = false;
    platform_private_file_init(&file);
    if (!DLR_FITS(staged, "%s/grant.json", s->tmpdir) || !platform_private_file_create(staged, &file))
        return dlr_send_fail(reply, "SEND_GRANT_FAILED", "grant", "cannot stage grant", sidecar->path);
    bool ok = platform_private_file_write_at(&file, sidecar->raw, sidecar->len, 0) &&
              platform_private_file_publish_no_clobber(&file, staged, sidecar->path, &exists) && !exists;
    if (!ok)
        (void)platform_private_file_retire(&file, staged);
    platform_private_file_close(&file);
    return ok || dlr_send_fail(reply, exists ? "SEND_GRANT_EXISTS" : "SEND_GRANT_FAILED",
                               "grant", "cannot place grant sidecar exclusively", sidecar->path);
}

static bool dlr_send_grant_fields(const struct dlr_send_grant *sidecar, struct json_value *data)
{
    if (!sidecar->len)
        return json_push_kv_str(data, "license_grant", "missing") &&
               json_push_kv_str(data, "license_grant_hint",
                                "Set ZCL_CONTRIB_ACCEPT_APACHE_2_0=1 or pass --accept_apache_2_0=true "
                                "(or run z23 fleet contrib agree --name=\"Your Name\" --accept_apache_2_0=true) "
                                "to attach an Apache-2.0 + DCO grant");
    return json_push_kv_str(data, "license_grant", "verified") &&
           (!sidecar->auto_created || json_push_kv_bool(data, "license_grant_auto_created", true)) &&
           json_push_kv_str(data, "license_grant_file", sidecar->path) &&
           json_push_kv_str(data, "license_grant_sha256", sidecar->grant.grant_sha256) &&
           json_push_kv_str(data, "contributor_name", sidecar->grant.name);
}

static void dlr_send_out_with_grant(struct dlr_send *s, struct zcl_command_reply *reply)
{
    struct dlr_send_grant sidecar = {0};
    if (!dlr_send_grant_read(s, &sidecar, reply) || !dlr_stage_out(s, reply))
        return;
    if (sidecar.len && !dlr_send_grant_publish(s, &sidecar, reply)) {
#if defined(_WIN32)
        dlr_win_release_pair(s);
        bool removed_offer = dlr_win_retire(s->offer, &s->published_offer);
        bool removed_bundle = dlr_win_retire(s->out, &s->published_bundle);
#else
        bool removed_offer = remove(s->offer) == 0;
        bool removed_bundle = remove(s->out) == 0;
#endif
        if (!removed_offer || !removed_bundle)
            dlr_send_fail(reply, "SEND_CLEANUP_FAILED", "cleanup", "cannot roll back bundle and offer", s->out);
        return;
    }
    dlr_send_out(s, reply);
    if (!reply->error.code[0] && !dlr_send_grant_fields(&sidecar, &reply->data))
        dlr_send_fail(reply, "SEND_GRANT_FAILED", "grant", "cannot report grant status", sidecar.path);
}

bool zcl_dlr_bundle_out_free(const char *out, struct zcl_command_reply *reply)
{
    char offer[DLR_PATH + 16];
    if (!out || !dlr_out_ok(out) || !DLR_FITS(offer, "%s.offer.json", out))
        return dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "input", "invalid absolute bundle path", "input.bundle_out");
    return dlr_out_absent(out, offer, reply);
}

static bool dlr_pair_args(struct dlr_send *s, const char *root, const char *commit, const char *base,
                          const char *lane)
{
    return root && zcl_dlr_lane_ok(lane) && dlr_sha_len(commit) == 40 && dlr_sha_len(base) == 40 &&
           DLR_FITS(s->root, "%s", root) && DLR_FITS(s->sha, "%s", commit);
}

bool zcl_dlr_bundle_pair(const char *root, const char *commit, const char *base,
    const char *out, const char *lane,
                         struct zcl_command_reply *reply)
{
    struct dlr_send *s = zcl_reply_alloc(reply, sizeof(*s), "dev_land_remote.pair");
    bool ok = false;
    if (!s)
        return dlr_send_fail(reply, "SEND_BUNDLE_FAILED", "bundle", "cannot allocate the bundle", "memory");
    if (!dlr_pair_args(s, root, commit, base, lane)) {
        dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "input",
                  "an exact pair needs a checkout, 40-hex commit and base and a lane name", "bundle pair");
    } else if (!out || !dlr_out_ok(out)) {
        dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "input",
                  "bundle_out must be an absolute path of [A-Za-z0-9 ._,:/+=-]", "input.bundle_out");
    } else {
        s->range_base = base;
        s->lane = lane;
        s->out = out;
        if (dlr_send_out_free(s, reply)) {
            if (dlr_stage_out(s, reply))
                dlr_send_out(s, reply);
            dlr_send_cleanup(s, reply);
            ok = reply->error.code[0] == '\0';
        }
    }
    return ok;
}

static bool dlr_send_copy(struct dlr_send *s, struct zcl_command_reply *reply)
{
    char inbox[DLR_PATH + 8], dir[DLR_PATH + 8], sink[1024];
    const char *mk[] = {"-o", "BatchMode=yes", s->host, "mkdir", "-p", "--", inbox,
                  "&&", "mkdir", "-m", "700", "--", dir, NULL};
    const char *cp[] = {"-q", "-o", "BatchMode=yes", s->bundle, s->dest, NULL};
    bool complete;
    bool paths = DLR_FITS(inbox, "'%s'", s->inbox) && DLR_FITS(dir, "'%s'", s->remote_dir);
    s->remote_dir_attempted = paths;
    if (paths && dlr_xport("ssh", mk, sink, sizeof(sink), &complete) == 0 && complete) {
        if (dlr_xport("scp", cp, sink, sizeof(sink), &complete) == 0 && complete)
            return true;
    }
    dlr_send_fail(reply, "SEND_COPY_FAILED", "copy",
                  "ssh or scp to the queue host failed; check the alias and that key login works without a prompt",
                  s->host);
    return false;
}

static void dlr_send_remote_cleanup(const struct dlr_send *s, struct zcl_command_reply *reply)
{
    if (!s->remote_dir_attempted)
        return;
    char bundle[DLR_PATH + 8], dir[DLR_PATH + 8], sink[1024];
    bool complete;
    const char *rm[] = {"-o", "BatchMode=yes", s->host, "rm", "-f", "--", bundle, "&&", "rmdir", "--", dir, NULL};
    if (DLR_FITS(bundle, "'%s'", s->remote) && DLR_FITS(dir, "'%s'", s->remote_dir) &&
        dlr_xport("ssh", rm, sink, sizeof(sink), &complete) == 0 && complete)
        return;
    if (reply->error.code[0]) {
        if (!DLR_FITS(reply->error.next_action, "Remote bundle cleanup is unconfirmed at %s:%s",
                      s->host, s->remote_dir))
            memcpy(reply->error.next_action, "Inspect the remote inbox for pending bundle cleanup",
                   sizeof("Inspect the remote inbox for pending bundle cleanup"));
    } else if (!json_push_kv_str(&reply->data, "remote_cleanup_pending", s->remote_dir))
        dlr_send_fail(reply, "SEND_CLEANUP_FAILED", "cleanup", "remote cleanup unconfirmed", s->remote_dir);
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

/* Detect duplicate protocol members, including keys spelled with escapes. */
static const struct json_value *dlr_unique(const struct json_value *obj, const char *key)
{
    if (!obj || obj->type != JSON_OBJ)
        return NULL;
    const struct json_value *found = NULL;
    for (size_t i = 0; i < obj->num_children; i++) {
        if (strcmp(obj->keys[i], key))
            continue;
        if (found)
            return NULL;
        found = &obj->children[i];
    }
    return found;
}

static bool dlr_parse_object(struct json_value *doc, const char *out)
{
    /* The JSON tree uses C strings. An escaped NUL must never alias a key or ID. */
    for (const char *p = out; (p = strchr(p, '\\')) != NULL; p++) {
        if (strncmp(++p, "u0000", 5) == 0 || !*p)
            return false;
    }
    return json_read(doc, out, strlen(out)) && doc->type == JSON_OBJ;
}

static bool dlr_json_text_is(const struct json_value *doc, const char *key, const char *expected)
{
    const char *text = json_get_str(dlr_unique(doc, key));
    return text && strcmp(text, expected) == 0;
}

static bool dlr_ack(const struct json_value *doc, const char *commit)
{
    if (!json_get_bool(dlr_unique(doc, "ok")) || json_get(doc, "error"))
        return false;
    const struct json_value *data = dlr_unique(doc, "data");
    const struct json_value *seq = dlr_unique(data, "seq");
    return dlr_json_text_is(doc, "schema", "zcl.result.v1") && dlr_json_text_is(doc, "command", "dev.land.receive") &&
           dlr_json_text_is(doc, "status", "passed") && seq && seq->type == JSON_INT && json_get_int(seq) > 0 &&
           dlr_sha_equal(json_get_str(dlr_unique(data, "tip")), commit);
}

static void dlr_send_relay(const char *out, int rc, bool complete, const char *commit,
    struct zcl_command_reply *reply)
{
    if (rc == 0 || !complete) {
        struct json_value doc = {0};
        bool accepted = complete && dlr_parse_object(&doc, out) &&
                        dlr_ack(&doc, commit) && json_push_kv(&reply->data, "remote", &doc);
        json_free(&doc);
        if (!accepted)
            dlr_send_fail(reply, "SEND_RELAY_FAILED", "receive", "queue acknowledgment could not be verified",
                          complete ? "invalid or unavailable acknowledgment" : "incomplete SSH reply");
        return;
    }
    dlr_send_fail(reply, "SEND_REMOTE_REFUSED", "receive",
                  "the queue host refused or failed; its diagnostic or explicit omission is in error.facts",
                  rc < 0 ? "ssh could not be launched" : "ssh exit nonzero");
    if (!dlr_relay_failure_facts(out, reply))
        dlr_send_fail(reply, "SEND_REMOTE_REFUSED", "receive",
                  "the queue host refused or failed; its diagnostic could not be preserved",
                      "remote diagnostic allocation failed");
}

static bool dlr_send_precheck(struct dlr_send *s, const struct zcl_command_request *req,
                              struct zcl_command_reply *reply)
{
    if (s->note)
        memcpy(s->note_buf, s->note, strlen(s->note) + 1); /* Checked by dlr_send_names_ok. */
    const struct json_value *budget = json_get(req->input, "precheck_budget_ms");
    if (!zcl_dev_land_precheck_budgeted("dev.land.send", s->root, NULL,
                                       zcl_dlr_str(req, "precheck"), NULL, false,
                                       s->note_buf, sizeof(s->note_buf),
                                       budget ? json_get_int(budget) : 0, reply))
        return false;
    if (s->note_buf[0])
        s->note = s->note_buf;
    return true;
}

static bool dlr_receive_fields(const struct dlr_send *s, struct json_value *data)
{
    return json_push_kv_str(data, "leaf", "dev.land.send") && json_push_kv_str(data, "bundle", s->remote) &&
           json_push_kv_str(data, "head", s->sha) && json_push_kv_int(data, "ahead", s->ahead) &&
           json_push_kv_str(data, "commit", s->sha) && json_push_kv_str(data, "bundle_sha256", s->bsha);
}

static void dlr_send_receive(const struct dlr_send *s, struct zcl_command_reply *reply)
{
    char bundle[DLR_PATH + 16], lane[64], note[DLR_NOTE_MAX + 16], checkout[DLR_PATH + 16];
    const char *argv[12] = {"-o", "BatchMode=yes", s->host, s->cmd, "dev", "land", "receive", bundle, lane};
    if (!DLR_FITS(bundle, "'--bundle=%s'", s->remote) || !DLR_FITS(lane, "'--lane=%s'", s->lane) ||
        !DLR_FITS(note, "'--note=%s'", s->note ? s->note : "") ||
        !DLR_FITS(checkout, "'--checkout=%s'", s->checkout ? s->checkout : "")) {
        dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "receive", "receive arguments exceed their bounds", s->host);
        return;
    }
    size_t k = 9;
    if (s->note)
        argv[k++] = note;
    if (s->checkout)
        argv[k++] = checkout;
    char *out = zcl_reply_alloc(reply, DLR_OUT_CAP, "dev_land_remote.reply");
    if (!out || !dlr_receive_fields(s, &reply->data)) {
        dlr_send_fail(reply, "SEND_RELAY_FAILED", "receive", "cannot allocate the queue host reply capture", s->host);
        return;
    }
    bool complete = false;
    int rc = dlr_xport("ssh", argv, out, DLR_OUT_CAP, &complete);
    dlr_send_relay(out, rc, complete, s->sha, reply);
}

static bool dlr_precheck_fields(struct json_value *facts, const struct json_value *data)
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

static bool dlr_existing_facts(struct json_value *facts, const struct json_value *existing)
{
    if (existing)
        return json_copy_checked(facts, existing);
    json_set_object(facts);
    return facts->type == JSON_OBJ;
}

static void dlr_precheck_failure_facts(struct zcl_command_reply *reply, const char *commit)
{
    if (!reply->error.code[0] || !json_get(&reply->data, "precheck_ran") ||
        dlr_sha_len(commit) != 40)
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

typedef void (*dlr_sub_fn)(const struct zcl_command_request *, struct zcl_command_reply *);

static dlr_sub_fn g_dlr_offer_hook, g_dlr_post_hook;

void zcl_dev_land_remote_offer_hooks_for_test(dlr_sub_fn offer_fn, dlr_sub_fn post_fn);
void zcl_dev_land_remote_offer_hooks_for_test(dlr_sub_fn offer_fn, dlr_sub_fn post_fn)
{
    g_dlr_offer_hook = offer_fn;
    g_dlr_post_hook = post_fn;
}

static void dlr_sub_run(dlr_sub_fn fn, const char *path, const struct json_value *input,
                        struct zcl_command_reply *reply)
{
    struct zcl_command_request req = {
        .input = input,
        .spec = zcl_command_registry_find(zcl_command_catalog(), path, NULL),
    };
    fn(&req, reply);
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
        if ((size_t)snprintf(dir, DLR_PATH, "%s/%s", root, k_steps[i]) >= DLR_PATH ||
            !platform_private_directory_ensure(dir))
            return false;
    }
    return true;
}

static bool dlr_offer_default_path(struct dlr_send *s, struct zcl_command_reply *reply)
{
    char dir[DLR_PATH];
    if (s->out)
        return true;
    if (!dlr_offer_ensure_dir(s->root, dir) ||
        !DLR_FITS(s->out_buf, "%s/%s-%.12s.bundle", dir, s->lane, s->sha)) {
        return dlr_send_fail(reply, "SEND_BUNDLE_FAILED", "bundle", "cannot prepare the default land-out bundle path",
                      s->root);
    }
    s->out = s->out_buf;
    return true;
}

static bool dlr_offer_read_manifest(const char *path, struct json_value *doc)
{
    char buf[4096];
    FILE *f = dlr_open_regular(path);
    return f && dlr_read_small(f, buf, sizeof(buf)) && dlr_parse_object(doc, buf);
}

static bool dlr_offer_bundle_matches(struct dlr_send *s, const char *base, const char *bsha)
{
    struct dlr_recv r = {0};
    char prereq[48];
    int count = 0;
    if (!DLR_FITS(r.root, "%s", s->root) || !DLR_FITS(r.bundle, "%s", s->out))
        return false;
    return zcl_dlr_file_sha256(s->out, s->bsha) &&
           dlr_sha_equal(s->bsha, bsha) &&
           zcl_dlr_bundle_verify_ok(&r) &&
           zcl_dlr_head_parse(&r) &&
           dlr_sha_equal(r.sha, s->sha) &&
           zcl_dlr_offer_prereq(s->out, prereq, &count) &&
           count == 1 && dlr_sha_equal(prereq, base);
}

static bool dlr_offer_matches_existing(struct dlr_send *s)
{
    struct json_value doc;
    json_init(&doc);
    if (!dlr_offer_read_manifest(s->offer, &doc)) {
        json_free(&doc);
        return false;
    }
    const char *commit = json_get_str(dlr_unique(&doc, "commit"));
    const char *base = json_get_str(dlr_unique(&doc, "base"));
    const char *bsha = json_get_str(dlr_unique(&doc, "bundle_sha256"));
    const char *lane = json_get_str(dlr_unique(&doc, "lane"));
    bool ok = dlr_json_text_is(&doc, "schema", "zcl.dev_land_offer.v1") &&
              commit && dlr_sha_equal(commit, s->sha) &&
              lane && !strcmp(lane, s->lane) &&
              dlr_sha_len(base) == 40 && dlr_sha_len(bsha) == 64 &&
              dlr_offer_bundle_matches(s, base, bsha);
    if (ok)
        memcpy(s->base, base, 41);
    json_free(&doc);
    return ok;
}

static bool dlr_offer_prepare_bundle(struct dlr_send *s, struct zcl_command_reply *reply)
{
    if (!dlr_offer_default_path(s, reply))
        return false;
    if (!DLR_FITS(s->offer, "%s.offer.json", s->out))
        return dlr_send_fail(reply, "SEND_BAD_ARGUMENT", "input", "bundle_out is too long for its .offer.json sibling",
                      "input.bundle_out");
    bool has_b = zcl_dlr_exists(s->out);
    bool has_o = zcl_dlr_exists(s->offer);
#if defined(_WIN32)
    char parent[DLR_PATH];
    if (has_b && has_o && (!dlr_win_parent(s, parent) ||
                            !dlr_win_pin(s->out, &s->bundle_pin, &s->bundle_lock, NULL) ||
                            !dlr_win_pin(s->offer, &s->offer_pin, &s->offer_lock, NULL)))
        return dlr_send_fail(reply, "SEND_BUNDLE_FAILED", "bundle", "cannot pin private bundle and offer", s->out);
#endif
    s->reused_bundle = has_b && has_o && dlr_offer_matches_existing(s);
    if (s->reused_bundle)
        return true;
    if (has_b || has_o)
        return dlr_out_absent(s->out, s->offer, reply);
    return dlr_stage_out(s, reply);
}

struct dlr_swarm_offer {
    char root[65], peer[63], ready[1024];
    int64_t size;
};

static bool dlr_swarm_fields(const struct dlr_swarm_offer *sw, struct json_value *data)
{
    return (!sw->root[0] || (json_push_kv_str(data, "root", sw->root) &&
                             json_push_kv_int(data, "size", sw->size))) &&
           (!sw->peer[0] || json_push_kv_str(data, "peer", sw->peer)) &&
           (!sw->ready[0] || json_push_kv_str(data, "ready", sw->ready));
}

static bool dlr_offer_refused(const struct dlr_send *s, const struct dlr_swarm_offer *sw, bool board,
                              const char *code, const char *msg, struct zcl_command_reply *reply)
{
    const char *stage = board ? "fleet.board.post" : "fleet.bundle.offer";
    struct json_value facts = {0};
    json_set_object(&facts);
    bool ok = dlr_output_fields(s, &facts) && dlr_swarm_fields(sw, &facts) &&
              json_push_kv_str(&facts, "stage", stage) && json_push_kv_bool(&facts, "retryable", true) &&
              json_push_kv_str(&facts, "sub_code", code) && json_push_kv_str(&facts, "sub_message", msg) &&
              json_push_kv(&reply->data, "failure_facts", &facts);
    json_free(&facts);
    return dlr_send_fail(reply, board ? "SEND_BOARD_POST_FAILED" : "SEND_SWARM_OFFER_FAILED",
                         board ? "post" : "offer", "offer not completed; bundle retained for retry",
                         ok ? code : "cannot preserve failure facts");
}

static bool dlr_swarm_read(const struct dlr_send *s, const struct json_value *doc, struct dlr_swarm_offer *sw)
{
    const char *root = json_get_str(dlr_unique(doc, "root"));
    const char *sha = json_get_str(dlr_unique(doc, "sha256"));
    const char *onion = json_get_str(dlr_unique(doc, "onion"));
    const struct json_value *size = dlr_unique(doc, "size");
    if (dlr_sha_len(root) != 64 || !dlr_sha_equal(s->bsha, sha) || !size || size->type != JSON_INT)
        return false;
    struct stat st;
    sw->size = json_get_int(size);
    if (sw->size <= 0 || stat(s->out, &st) != 0 || sw->size != st.st_size)
        return false;
    if (json_get(doc, "onion") && (!onion || strlen(onion) != 62 || strcmp(onion + 56, ".onion") ||
                                  strspn(onion, "abcdefghijklmnopqrstuvwxyz234567") != 56))
        return false;
    memcpy(sw->root, root, sizeof(sw->root));
    if (onion)
        memcpy(sw->peer, onion, sizeof(sw->peer));
    return true;
}

static bool dlr_offer_call_swarm(const struct dlr_send *s, struct dlr_swarm_offer *sw,
                                struct zcl_command_reply *reply)
{
    struct json_value input = {0};
    json_set_object(&input);
    struct zcl_command_reply remote;
    zcl_command_reply_init(&remote, "zcl.fleet_bundle_offer.v1");
    if (json_push_kv_str(&input, "file", s->out))
        dlr_sub_run(g_dlr_offer_hook ? g_dlr_offer_hook : zcl_native_handle_fleet_bundle_offer,
                    "fleet.bundle.offer", &input, &remote);
    json_free(&input);
    bool ok = remote.status == ZCL_COMMAND_STATUS_PASSED && dlr_swarm_read(s, &remote.data, sw);
    if (!ok)
        dlr_offer_refused(s, sw, false, remote.error.code[0] ? remote.error.code : "OFFER_REPLY_MISMATCH",
                          remote.error.message[0] ? remote.error.message : "unavailable or invalid bundle identity",
                          reply);
    zcl_command_reply_free(&remote);
    return ok;
}

static bool dlr_board_fields(const struct dlr_send *s, const struct dlr_swarm_offer *sw,
                            struct json_value *data, const char *id)
{
    return dlr_output_fields(s, data) && dlr_swarm_fields(sw, data) &&
           json_push_kv_str(data, "leaf", "dev.land.send") && json_push_kv_str(data, "scope", "fleet") &&
           json_push_kv_str(data, "kind", "offer") && json_push_kv_str(data, "post_id", id) &&
           json_push_kv_bool(data, "reused_bundle", s->reused_bundle);
}

static void dlr_post_ready(const struct dlr_send *s, const struct dlr_swarm_offer *sw,
                           struct zcl_command_reply *reply)
{
    struct json_value input = {0};
    json_set_object(&input);
    struct zcl_command_reply remote;
    zcl_command_reply_init(&remote, "zcl.fleet_board_post_id.v1");
    if (json_push_kv_str(&input, "kind", "offer") && json_push_kv_str(&input, "scope", "fleet") &&
        json_push_kv_str(&input, "agent", s->lane) && json_push_kv_str(&input, "text", sw->ready))
        dlr_sub_run(g_dlr_post_hook ? g_dlr_post_hook : zcl_native_handle_fleet_board_post,
                    "fleet.board.post", &input, &remote);
    json_free(&input);
    const char *id = json_get_str(dlr_unique(&remote.data, "id"));
    if (remote.status != ZCL_COMMAND_STATUS_PASSED || dlr_sha_len(id) != 64) {
        dlr_offer_refused(s, sw, true, remote.error.code[0] ? remote.error.code : "BOARD_REPLY_INVALID",
                          remote.error.message[0] ? remote.error.message : "unavailable or invalid post ID", reply);
    } else if (!dlr_board_fields(s, sw, &reply->data, id)) {
        dlr_send_fail(reply, "SEND_RELAY_FAILED", "post", "board post succeeded but its reply could not be stored", id);
    }
    zcl_command_reply_free(&remote);
}

static void dlr_send_offer_mode(struct dlr_send *s, struct zcl_command_reply *reply)
{
    struct dlr_swarm_offer sw = {0};
    if (!dlr_offer_prepare_bundle(s, reply) || !dlr_offer_call_swarm(s, &sw, reply))
        return;
    if (DLR_FITS(sw.ready, "READY root=%s sha256=%s size=%lld%s%s commit=%s base=%s lane=%s%s%s",
                 sw.root, s->bsha, (long long)sw.size, sw.peer[0] ? " peer=" : "", sw.peer,
                 s->sha, s->base, s->lane, s->note ? "\nNote: " : "", s->note ? s->note : ""))
        dlr_post_ready(s, &sw, reply);
    else
        dlr_send_fail(reply, "SEND_BUNDLE_FAILED", "offer", "private READY line exceeds its bound", s->out);
}

static void dlr_send(const struct zcl_command_request *req, struct zcl_command_reply *reply)
{
    if (!zcl_dev_land_precheck_input_valid_for("dev.land.send", req->input, false, reply))
        return;
    struct dlr_send *s = zcl_reply_alloc(reply, sizeof(*s), "dev_land_remote.send");
    if (!s) {
        dlr_send_fail(reply, "SEND_BUNDLE_FAILED", "bundle", "cannot allocate send state", "memory");
        return;
    }
    if (dlr_send_args(req, s, reply) && dlr_send_prepare(s, reply) &&
        dlr_send_precheck(s, req, reply)) {
        if (s->offer_mode)
            dlr_send_offer_mode(s, reply);
        else if (s->out)
            dlr_send_out_with_grant(s, reply);
        else if (dlr_send_bundle(s, reply) && dlr_send_copy(s, reply))
            dlr_send_receive(s, reply);
    }
    dlr_send_remote_cleanup(s, reply);
    dlr_send_cleanup(s, reply);
    dlr_precheck_failure_facts(reply, s->sha);
}

void zcl_native_handle_dev_land_remote(const struct zcl_command_request *req, struct zcl_command_reply *reply)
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
        zcl_dlr_fail(reply, "dev.land.remote", "UNKNOWN_LEAF", "route", "unknown remote land command",
                     path ? path : "no leaf resolved");
}
