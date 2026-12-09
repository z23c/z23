/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: the zero-SSH tunnel transport helpers for dev.fleet.job. The
 * carrier is the local product binary running `ops mesh terminal connect`:
 * the typed job request rides the paired PSK device-host tunnel to the
 * peer's confined terminal hub, which runs the far z23-dev in its cage. No
 * ssh binary is ever invoked on this path, and the pairing route is
 * verified before any dispatch (native_dev_fleet_job.c). */
#include "command/native_dev_fleet_job.h"

#include "base/hex.h"
#include "command/native_pair_common.h"
#include "crypto/sha256.h"
#include "platform/os_proc.h"
#include "util/spawn.h"

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#if defined(ZCL_TESTING)
static zcl_fleet_job_test_tunnel_route fj_route_hook;

void zcl_fleet_job_set_test_tunnel_route(zcl_fleet_job_test_tunnel_route fn)
{
    fj_route_hook = fn;
}
#endif

/* The mesh terminal hub carries at most 16 exec words and 2000 exec bytes
 * (session/mesh_terminal_hub.h); a longer request is refused, never cut. */
enum { FJ_TUNNEL_EXEC_BYTES = 2000 };

/* The peer's active, non-expired pairing route: the same authority
 * fleet.vitals.table consults when it marks a machine no_route. */
bool zcl_fleet_job_tunnel_route(const char *peer, char *route_file, size_t cap)
{
#if defined(ZCL_TESTING)
    if (fj_route_hook) return fj_route_hook(peer, route_file, cap);
#endif
#if !defined(_WIN32)
    char state[PAIR_PATH_MAX];
    struct pair_active_route active;
    if (!pair_default_state_dir(state) || !pair_active_route_find(state, peer, pair_now(), &active))
        return false;
    return strlen(active.route_file) < cap &&
           snprintf(route_file, cap, "%s", active.route_file) >= 0;
#else
    /* The device-host tunnel stack is POSIX-only; refuse rather than guess. */
    (void)peer; (void)route_file; (void)cap;
    return false;
#endif
}

/* The product binary beside this one carries `ops mesh terminal connect`. */
bool zcl_fleet_job_tunnel_carrier(char *out, size_t cap)
{
    char self[1024];
    const char *slash;
    size_t dir;
    int n;
    if (!os_proc_exe_path(self, sizeof self)) return false;
    slash = strrchr(self, '/');
    if (!slash || slash == self) return false;
    dir = (size_t)(slash - self);
    n = snprintf(out, cap, "%.*s/z23", (int)dir, self);
    return n > 0 && (size_t)n < cap && out[0] == '/';
}

/* The operator copies the peer's terminal hub key beside its route file;
 * the far `mesh terminal serve` holds the other copy of the same key. */
bool zcl_fleet_job_tunnel_key(const char *route_file, char *key, size_t cap)
{
    const char *slash;
    size_t dir;
    int n;
    if (!route_file) return false;
    slash = strrchr(route_file, '/');
    if (!slash || slash == route_file) return false;
    dir = (size_t)(slash - route_file);
    n = snprintf(key, cap, "%.*s/terminal.key", (int)dir, route_file);
    return n > 0 && (size_t)n < cap;
}

bool zcl_fleet_job_tunnel_job_key(const char *route_file, char *key, size_t cap)
{
    const char *slash;
    size_t dir;
    int n;
    if (!route_file) return false;
    slash = strrchr(route_file, '/');
    if (!slash || slash == route_file) return false;
    dir = (size_t)(slash - route_file);
    n = snprintf(key, cap, "%.*s/job.key", (int)dir, route_file);
    return n > 0 && (size_t)n < cap;
}

bool zcl_fleet_job_tunnel_key_available(const char *key)
{
    struct stat st;
    return key && *key && stat(key, &st) == 0 && S_ISREG(st.st_mode);
}

/* Append raw text to a bounded buffer; a cut write is a refusal. */
static bool fjt_append(char *out, size_t cap, size_t *len, const char *text)
{
    int n = snprintf(out + *len, cap - *len, "%s", text);
    if (n < 0 || (size_t)n >= cap - *len) return false;
    *len += (size_t)n;
    return true;
}

/* Append one JSON word. Every argument the caller passes is already
 * validated (fj_path/fj_token/fj_head shapes), so no escaping is needed. */
static bool fjt_arg(char *out, size_t cap, size_t *len, bool *first, const char *arg)
{
    char word[1128];
    int n = snprintf(word, sizeof word, "%s\"%s\"", *first ? "" : ",", arg);
    if (n < 0 || (size_t)n >= sizeof word) return false;
    *first = false;
    return fjt_append(out, cap, len, word);
}

/* The wait flags: --job_id and --timeout_s, as the ssh dispatch sends them. */
static bool fjt_exec_wait(char *out, size_t cap, size_t *len, bool *first,
                          const char *id, int64_t timeout)
{
    char flag[160];
    if (snprintf(flag, sizeof flag, "--job_id=%s", id) >= (int)sizeof flag) return false;
    if (!fjt_arg(out, cap, len, first, flag)) return false;
    if (snprintf(flag, sizeof flag, "--timeout_s=%lld", (long long)timeout) >= (int)sizeof flag)
        return false;
    return fjt_arg(out, cap, len, first, flag);
}

/* The cancel flag: --job_id, as the ssh dispatch sends it. */
static bool fjt_exec_cancel(char *out, size_t cap, size_t *len, bool *first,
                            const char *id)
{
    char flag[160];
    if (snprintf(flag, sizeof flag, "--job_id=%s", id) >= (int)sizeof flag) return false;
    return fjt_arg(out, cap, len, first, flag);
}

/* Serialize the task arguments using the same flags as SSH dispatch. */
static bool fjt_append_task_args(char *out, size_t cap, size_t *len, bool *first,
                                 const char *cwd, const char *head, const char *task,
                                 const char *group, const char *bundle, bool no_cache)
{
    char flag[1128];
    if (snprintf(flag, sizeof flag, "--cwd=%s", cwd) >= (int)sizeof flag) return false;
    if (!fjt_arg(out, cap, len, first, flag)) return false;
    if (snprintf(flag, sizeof flag, "--expected_head=%s", head) >= (int)sizeof flag) return false;
    if (!fjt_arg(out, cap, len, first, flag)) return false;
    if (snprintf(flag, sizeof flag, "--task=%s", task) >= (int)sizeof flag) return false;
    if (!fjt_arg(out, cap, len, first, flag)) return false;
    if (*group) {
        if (snprintf(flag, sizeof flag, "--group=%s", group) >= (int)sizeof flag) return false;
        if (!fjt_arg(out, cap, len, first, flag)) return false;
    }
    if (*bundle) {
        if (snprintf(flag, sizeof flag, "--bundle_sha256=%s", bundle) >= (int)sizeof flag)
            return false;
        if (!fjt_arg(out, cap, len, first, flag)) return false;
    }
    return !no_cache || fjt_arg(out, cap, len, first, "--no_cache=true");
}

/* One --exec JSON array: the far slot plus the same `dev fleet job` words
 * the ssh dispatch sends, at most 12 of the hub's 16 words. */
bool zcl_fleet_job_tunnel_exec(char *out, size_t cap, const char *slot,
                               const char *op, const char *cwd, const char *head,
                               const char *task, const char *group,
                               const char *bundle, const char *id,
                               int64_t timeout, bool no_cache)
{
    char flag[48];
    size_t len = 0;
    bool first = true;
    bool ok = fjt_append(out, cap, &len, "[") &&
              fjt_arg(out, cap, &len, &first, slot) &&
              fjt_arg(out, cap, &len, &first, "dev") &&
              fjt_arg(out, cap, &len, &first, "fleet") &&
              fjt_arg(out, cap, &len, &first, "job");
    if (snprintf(flag, sizeof flag, "--operation=%s", op) >= (int)sizeof flag) return false;
    ok = ok && fjt_arg(out, cap, &len, &first, flag);
    if (ok && !strcmp(op, "wait"))
        ok = fjt_exec_wait(out, cap, &len, &first, id, timeout);
    else if (ok && !strcmp(op, "cancel"))
        ok = fjt_exec_cancel(out, cap, &len, &first, id);
    else if (ok)
        ok = fjt_append_task_args(out, cap, &len, &first, cwd, head, task,
                                  group, bundle, no_cache);
    ok = ok && fjt_arg(out, cap, &len, &first, "--json") &&
         fjt_append(out, cap, &len, "]");
    return ok && len <= FJ_TUNNEL_EXEC_BYTES;
}

/* One stable git object id, lower-hex, from the checkout at cwd. */
static bool fjt_git_id(const char *cwd, const char *rev, char out[41])
{
    const char *argv[] = {"git", "rev-parse", rev, NULL};
    char text[128];
    uint8_t raw[20];
    if (zcl_spawn_capture_in_dir_observed(argv, cwd, text, sizeof text, 15000, NULL) != 0)
        return false;
    text[strcspn(text, "\r\n")] = 0;
    if (strlen(text) != 40 || !zcl_hex_decode_lower(text, raw, sizeof raw)) return false;
    memcpy(out, text, 41);
    return true;
}

/* The content address of the exact commit: SHA-256 (FIPS 180-4, the
 * check-hash-pq-only policy's symmetric tier) over the stable git object
 * names "commit <head>\ntree <tree>\n", both read from the checkout at
 * head, so any machine holding the same commit derives the same digest. */
bool zcl_fleet_job_bundle_digest(const char *cwd, const char *head, char hex[65])
{
    char commit[41], rev[48], tree[41];
    struct sha256_ctx ctx;
    uint8_t digest[SHA256_OUTPUT_SIZE];
    if (!fjt_git_id(cwd, "HEAD", commit) || strcmp(commit, head)) return false;
    if (snprintf(rev, sizeof rev, "%s^{tree}", head) >= (int)sizeof rev) return false;
    if (!fjt_git_id(cwd, rev, tree)) return false;
    sha256_init(&ctx);
    sha256_write(&ctx, (const unsigned char *)"commit ", 7);
    sha256_write(&ctx, (const unsigned char *)commit, 40);
    sha256_write(&ctx, (const unsigned char *)"\ntree ", 6);
    sha256_write(&ctx, (const unsigned char *)tree, 40);
    sha256_write(&ctx, (const unsigned char *)"\n", 1);
    sha256_finalize(&ctx, digest);
    zcl_hex_encode(digest, sizeof digest, hex);
    return true;
}
