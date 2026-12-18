/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ACCEPTANCE BAR for dev.agent.worker (tools/command/native_devagent_worker.c)
 * plus the queue claim arm it consumes.
 *
 * Written against an isolated XDG_STATE_HOME, never the operator's real
 * state dir. It drives zcl_devagent_worker_drive DIRECTLY with tiny TEST
 * executor fixtures (no model, no network): the production seam
 * (zcl_devagent_worker_no_executor) is proven to run nothing, and the
 * lifecycle half — post, claim, execute, gate, receipt, reap, result —
 * is proven end to end. Restart, cancel, and crash cases pin the
 * never-duplicate and never-upgrade rules:
 *
 *   post -> worker claim -> fixture execution -> gate -> result/reap ->
 *     completed; restart before/after claim; cancel queued; crash
 *     incomplete; same task never submits twice; a model "completed" is
 *     never upgraded to PASS.
 */

/* realpath is declared by glibc only when this is visible first. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "test/test_core.h"
#include "test_group_catalog.h"

#include "command/native_command.h"
#include "command/native_devagent.h"
#include "command/native_fleet.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "platform/confined_process.h"
#include "platform/process_lifecycle.h"
#include "platform/time_compat.h"
#include "util/spawn.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

/* ── isolated state root (this group owns its own rig) ─────────────────── */

static char g_wtx_state[1024];
static char g_wtx_saved_xdg[4096];
static bool g_wtx_had_xdg;
static bool g_wtx_isolated;
static char g_fx_count[1024];
static char g_fx_task[1024];
static int g_fx_mode;
static char g_fx_terminal[32];
static long long g_fx_rc;
static bool g_fx_candidate;
static char g_fx_cand_raw[512];
static bool g_fx_block_receipt;
static bool g_wtx_stamp_exec;
static const char *g_fx_usage_field;

/* The sender authority this rig's rows spend under: one live "send" grant
 * minted lazily per isolation, whose binding and expiry the post helpers
 * stage into the receiver's per-ref evidence slot. The worker's pre-spend
 * guard reads that slot, so a row without it would (correctly) refuse. */
static char g_wtx_binding[ZCL_FLEET_STEER_BINDING_HEX + 1];
static long long g_wtx_expiry;
static bool g_wtx_grant_ok;

static void wtx_isolate(const char *tag)
{
    char base[512];
    test_make_tmpdir(base, sizeof(base), "devagent_worker", tag);
    (void)snprintf(g_wtx_state, sizeof(g_wtx_state), "%s/state", base);
    (void)snprintf(g_fx_count, sizeof(g_fx_count), "%s/fx.count", base);
    (void)snprintf(g_fx_task, sizeof(g_fx_task), "%s/fx.task", base);
    (void)remove(g_fx_count);
    (void)remove(g_fx_task);
    g_wtx_had_xdg = getenv("XDG_STATE_HOME") != NULL;
    if (g_wtx_had_xdg)
        (void)snprintf(g_wtx_saved_xdg, sizeof(g_wtx_saved_xdg), "%s",
                       getenv("XDG_STATE_HOME"));
    setenv("XDG_STATE_HOME", g_wtx_state, 1);
    g_wtx_isolated = true;
    g_wtx_grant_ok = false;
    g_fx_mode = 0;
    g_fx_terminal[0] = '\0';
    g_fx_rc = 0;
    g_fx_candidate = false;
    g_fx_cand_raw[0] = '\0';
    g_fx_block_receipt = false;
    g_fx_usage_field = NULL;
    g_wtx_stamp_exec = false;
}

static void wtx_restore(void)
{
    if (!g_wtx_isolated)
        return;
    g_wtx_isolated = false;
    if (g_wtx_had_xdg)
        setenv("XDG_STATE_HOME", g_wtx_saved_xdg, 1);
    else
        unsetenv("XDG_STATE_HOME");
}

/* ── one in-process queue invocation ───────────────────────────────────── */

struct wtx_call {
    struct json_value input;
    struct zcl_command_request request;
    struct zcl_command_reply reply;
};

#if !defined(_WIN32)
/* Remove a directory tree. Test-local, used only to put the state root back
 * into the "never existed" shape a status probe must not repair. */
static bool wtx_rm_rf(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) {
        if (errno == ENOENT) return true;
        fprintf(stderr, "worker test cleanup classification refused: %s errno=%d\n", path, errno);
        return false;
    }
    return test_rm_rf_recursive(path) == 0;
}

static bool wtx_cleanup_sentinel(const char *path, bool write_file)
{
    static const char expected[] = "owned sibling sentinel";
    char actual[sizeof(expected)] = {0};
    FILE *f = fopen(path, write_file ? "wb" : "rb");
    if (!f) {
        fprintf(stderr, "worker cleanup sentinel open refused: %s\n", path);
        return false;
    }
    bool ok = write_file ? fwrite(expected, 1, sizeof(expected), f) == sizeof(expected) :
        fread(actual, 1, sizeof(actual), f) == sizeof(actual) &&
        memcmp(actual, expected, sizeof(expected)) == 0 && fgetc(f) == EOF && !ferror(f);
    if (fclose(f) != 0) ok = false;
    return ok;
}

struct wtx_cleanup_link {
    char root[1024], target[1024], absolute[2048], link[2048], sentinel[2048];
    struct stat before, target_before;
};

static bool wtx_cleanup_link_setup(struct wtx_cleanup_link *f)
{
    test_make_tmpdir(f->root, sizeof(f->root), "devagent_worker", "cleanup-link");
    test_make_tmpdir(f->target, sizeof(f->target), "devagent_worker", "cleanup-target");
    int a = snprintf(f->link, sizeof(f->link), "%s/link", f->root);
    int b = snprintf(f->sentinel, sizeof(f->sentinel), "%s/sentinel", f->target);
    return a > 0 && (size_t)a < sizeof(f->link) && b > 0 &&
        (size_t)b < sizeof(f->sentinel) && test_abs_path(f->target, f->absolute, sizeof(f->absolute)) &&
        wtx_cleanup_sentinel(f->sentinel, true) && stat(f->sentinel, &f->before) == 0 &&
        stat(f->target, &f->target_before) == 0 && symlink(f->absolute, f->link) == 0;
}

static bool wtx_cleanup_link_preserved(const struct wtx_cleanup_link *f)
{
    struct stat after, target_after;
    return stat(f->sentinel, &after) == 0 && stat(f->target, &target_after) == 0 &&
        f->before.st_ino == after.st_ino && f->before.st_dev == after.st_dev &&
        f->target_before.st_ino == target_after.st_ino && f->target_before.st_dev == target_after.st_dev &&
        wtx_cleanup_sentinel(f->sentinel, false);
}

static bool wtx_cleanup_link_witness(void)
{
    struct wtx_cleanup_link f = {0};
    struct stat absent;
    bool setup = wtx_cleanup_link_setup(&f);
    bool removed = setup && wtx_rm_rf(f.link);
    bool preserved = setup && wtx_cleanup_link_preserved(&f);
    bool missing = setup && lstat(f.link, &absent) != 0 && errno == ENOENT;
    bool clean_root = wtx_rm_rf(f.root);
    bool clean_target = wtx_rm_rf(f.target);
    return removed && preserved && missing && clean_root && clean_target;
}

static bool wtx_cleanup_nested_witness(void)
{
    char root[1024], nested[2048], sentinel[2048];
    struct stat st;
    test_make_tmpdir(root, sizeof(root), "devagent_worker", "cleanup-nested");
    int a = snprintf(nested, sizeof(nested), "%s/nested", root);
    int b = snprintf(sentinel, sizeof(sentinel), "%s/nested/sentinel", root);
    bool setup = a > 0 && (size_t)a < sizeof(nested) && b > 0 &&
        (size_t)b < sizeof(sentinel) && mkdir(nested, 0700) == 0 &&
        wtx_cleanup_sentinel(sentinel, true);
    bool removed = wtx_rm_rf(root);
    bool absent = lstat(root, &st) != 0 && errno == ENOENT;
    bool repeated = wtx_rm_rf(root);
    return setup && removed && absent && repeated;
}

static int wtx_cleanup_cases(void)
{
    int failures = 0;
    TEST("worker cleanup: top symlink preserves owned sibling bytes and identity")
    {
        ASSERT(wtx_cleanup_link_witness());
        PASS();
    }
    TEST("worker cleanup: nested removal and absent paths succeed")
    {
        ASSERT(wtx_cleanup_nested_witness());
        PASS();
    }
_test_next:;
    return failures;
}

/* A fingerprint of every file under the isolated state root: relative path,
 * size, mtime seconds and inode, folded into one hex digest. mtime and
 * inode are in it so a rewrite that preserved the byte count, or a
 * replace-by-rename, still moves the digest. */
static void wtx_fp_fold(unsigned long long *h, const char *s)
{
    for (; *s; s++)
        *h = (*h ^ (unsigned char)*s) * 1099511628211ULL;
}

static bool wtx_fp_walk(const char *path, const char *rel,
                        unsigned long long *h, int depth)
{
    DIR *d;
    struct dirent *e;
    if (depth > 12)
        return false;
    d = opendir(path);
    if (!d)
        return false;
    while ((e = readdir(d)) != NULL) {
        char child[2048], crel[2048], num[96];
        struct stat st;
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        if ((size_t)snprintf(child, sizeof(child), "%s/%s", path,
                             e->d_name) >= sizeof(child) ||
            (size_t)snprintf(crel, sizeof(crel), "%s/%s", rel, e->d_name) >=
                sizeof(crel))
            continue;
        if (lstat(child, &st) != 0)
            continue;
        if (S_ISDIR(st.st_mode)) {
            (void)wtx_fp_walk(child, crel, h, depth + 1);
            continue;
        }
        wtx_fp_fold(h, crel);
        (void)snprintf(num, sizeof(num), "|%lld|%lld|%lld|",
                       (long long)st.st_size, (long long)st.st_mtime,
                       (long long)st.st_ino);
        wtx_fp_fold(h, num);
    }
    (void)closedir(d);
    return true;
}

static bool wtx_state_fingerprint(char *out, size_t cap)
{
    unsigned long long h = 14695981039346656037ULL;
    if (!out || cap < 17)
        return false;
    (void)wtx_fp_walk(g_wtx_state, "", &h, 0);
    return (size_t)snprintf(out, cap, "%016llx", h) < cap;
}
#endif

static void wtx_begin(struct wtx_call *c, const char *path,
                      const char *schema)
{
    json_init(&c->input);
    json_set_object(&c->input);
    memset(&c->request, 0, sizeof(c->request));
    c->request.input = &c->input;
    c->request.spec =
        zcl_command_registry_find(zcl_command_catalog(), path, NULL);
    c->request.view = "normal";
    zcl_command_reply_init(&c->reply, schema);
}

static void wtx_end(struct wtx_call *c)
{
    zcl_command_reply_free(&c->reply);
    json_free(&c->input);
}

static bool wtx_ok(const struct wtx_call *c)
{
    return c->reply.status == ZCL_COMMAND_STATUS_PASSED;
}

/* Mint the rig's live "send" grant once per isolation and remember what
 * its rows stamp and what expiry the worker must re-read. */
static void wtx_authority_ensure(void)
{
    struct wtx_call c;
    const struct json_value *v;
    const char *id;
    if (g_wtx_grant_ok)
        return;
    wtx_begin(&c, "fleet.steer.grant", "zcl.fleet_steer_grant.v1");
    (void)json_push_kv_str(&c.input, "action", "mint");
    (void)json_push_kv_str(&c.input, "scopes", "send");
    (void)json_push_kv_str(&c.input, "label", "wtx");
    (void)json_push_kv_int(&c.input, "ttl_seconds", 3600);
    zcl_native_handle_fleet_steer_grant(&c.request, &c.reply);
    g_wtx_grant_ok = wtx_ok(&c);
    v = json_get(&c.reply.data, "id");
    id = (v && v->type == JSON_STR) ? json_get_str(v) : "";
    if (g_wtx_grant_ok)
        g_wtx_grant_ok =
            zcl_fleet_steer_sender_binding(id, "wtx", g_wtx_binding,
                                           sizeof(g_wtx_binding)) &&
            zcl_fleet_steer_grant_expiry("wtx", "send", &g_wtx_expiry);
    wtx_end(&c);
}

static void wtx_mkdir_p(char *path)
{
    char *p = path;
    if (*p == '/')
        p++;
    for (; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(path, 0700);
            *p = '/';
        }
    }
    (void)mkdir(path, 0700);
}

/* Stage the per-ref evidence the worker's pre-spend guard reads: the
 * sender the row spends as, its live binding, and the install-time
 * expiry. Leaf and filler-brief rows name no workspace, so there is no
 * workspace_head line and the workspace guard has nothing to re-verify. */
static void wtx_authority_stage(const char *name)
{
    char dir[2048], path[2200], text[256];
    FILE *f;
    int w;
    wtx_authority_ensure();
    if (!g_wtx_grant_ok)
        return;
    (void)snprintf(dir, sizeof(dir), "%s/z23/dev/receive/brief", g_wtx_state);
    wtx_mkdir_p(dir);
    if (snprintf(path, sizeof(path), "%s/%s.evidence", dir, name) >=
        (int)sizeof(path))
        return;
    w = snprintf(text, sizeof(text),
                 "sender=wtx\nsender_binding=%s\ngrant_expiry=%lld\n",
                 g_wtx_binding, g_wtx_expiry);
    if (w <= 0 || (size_t)w >= sizeof(text))
        return;
    f = fopen(path, "wb");
    if (!f)
        return;
    (void)fwrite(text, 1, (size_t)w, f);
    (void)fclose(f);
}

static void wtx_queue_post(const char *name)
{
    struct wtx_call c;
    /* The worker may claim immediately after post; make its evidence ready. */
    wtx_authority_stage(name);
    wtx_begin(&c, "dev.agent.queue", "zcl.agent_queue.v1");
    (void)json_push_kv_str(&c.input, "action", "post");
    (void)json_push_kv_str(&c.input, "kind", "leaf");
    (void)json_push_kv_str(&c.input, "name", name);
    zcl_native_handle_dev_agent_queue(&c.request, &c.reply);
    (void)wtx_ok(&c);
    wtx_end(&c);
}

static bool wtx_queue_verb(const char *action, const char *extra_key,
                           const char *extra_val)
{
    struct wtx_call c;
    bool ok;
    wtx_begin(&c, "dev.agent.queue", "zcl.agent_queue.v1");
    (void)json_push_kv_str(&c.input, "action", action);
    if (extra_key)
        (void)json_push_kv_str(&c.input, extra_key, extra_val);
    if (strcmp(action, "status") == 0)
        (void)json_push_kv_bool(&c.input, "json", true);
    if ((strcmp(action, "claim") == 0) && !extra_key) {
        (void)json_push_kv_str(&c.input, "worker", "wtx");
        (void)json_push_kv_str(&c.input, "session", "s1");
    }
    zcl_native_handle_dev_agent_queue(&c.request, &c.reply);
    ok = wtx_ok(&c);
    wtx_end(&c);
    return ok;
}

#if !defined(_WIN32)
/* Find {verdict, rc} for name in the status outcomes array. */
static bool wtx_outcome(const char *name, char *verdict, size_t vcap,
                        long long *rc)
{
    struct wtx_call c;
    const struct json_value *arr;
    size_t n, i;
    bool found = false;
    wtx_begin(&c, "dev.agent.queue", "zcl.agent_queue.v1");
    (void)json_push_kv_str(&c.input, "action", "status");
    (void)json_push_kv_bool(&c.input, "json", true);
    zcl_native_handle_dev_agent_queue(&c.request, &c.reply);
    if (wtx_ok(&c)) {
        arr = json_get(&c.reply.data, "outcomes");
        if (arr && arr->type == JSON_ARR) {
            n = json_size(arr);
            for (i = 0; i < n && !found; i++) {
                const struct json_value *r = json_at(arr, i);
                const struct json_value *v;
                const char *nm;
                if (!r || r->type != JSON_OBJ)
                    continue;
                v = json_get(r, "name");
                nm = (v && v->type == JSON_STR) ? json_get_str(v) : "";
                if (strcmp(nm, name) != 0)
                    continue;
                v = json_get(r, "verdict");
                (void)snprintf(verdict, vcap, "%s",
                               (v && v->type == JSON_STR) ? json_get_str(v) :
                                                           "");
                v = json_get(r, "rc");
                *rc = (v && v->type == JSON_INT) ?
                      (long long)json_get_int(v) : -1;
                found = true;
            }
        }
    }
    wtx_end(&c);
    return found;
}
#endif

/* True when a result mail row under ref carries needle in its body. */
static bool wtx_mail_has(const char *ref, const char *needle)
{
    struct wtx_call c;
    const struct json_value *arr;
    size_t n, i;
    bool found = false;
    wtx_begin(&c, "dev.agent.mail", "zcl.agent_mail.v1");
    (void)json_push_kv_str(&c.input, "action", "pull");
    zcl_native_handle_dev_agent_mail(&c.request, &c.reply);
    if (wtx_ok(&c)) {
        arr = json_get(&c.reply.data, "rows");
        if (arr && arr->type == JSON_ARR) {
            n = json_size(arr);
            for (i = 0; i < n && !found; i++) {
                const struct json_value *r = json_at(arr, i);
                const struct json_value *v;
                const char *rr, *body;
                if (!r || r->type != JSON_OBJ)
                    continue;
                v = json_get(r, "ref");
                rr = (v && v->type == JSON_STR) ? json_get_str(v) : "";
                v = json_get(r, "body");
                body = (v && v->type == JSON_STR) ? json_get_str(v) : "";
                if (strcmp(rr, ref) == 0 && strstr(body, needle))
                    found = true;
            }
        }
    }
    wtx_end(&c);
    return found;
}

/* Rows under ref whose body contains needle. One page holds this test. */
static int wtx_mail_count(const char *ref, const char *needle)
{
    struct wtx_call c;
    const struct json_value *arr;
    size_t n, i;
    int found = 0;
    wtx_begin(&c, "dev.agent.mail", "zcl.agent_mail.v1");
    (void)json_push_kv_str(&c.input, "action", "pull");
    zcl_native_handle_dev_agent_mail(&c.request, &c.reply);
    if (wtx_ok(&c)) {
        arr = json_get(&c.reply.data, "rows");
        if (arr && arr->type == JSON_ARR) {
            n = json_size(arr);
            for (i = 0; i < n; i++) {
                const struct json_value *r = json_at(arr, i);
                const struct json_value *v;
                const char *rr, *body;
                if (!r || r->type != JSON_OBJ)
                    continue;
                v = json_get(r, "ref");
                rr = (v && v->type == JSON_STR) ? json_get_str(v) : "";
                v = json_get(r, "body");
                body = (v && v->type == JSON_STR) ? json_get_str(v) : "";
                if (strcmp(rr, ref) == 0 && strstr(body, needle))
                    found++;
            }
        }
    }
    wtx_end(&c);
    return found;
}

#if !defined(_WIN32)
static long long wtx_terminal_mail_count(const char *ref)
{
    struct wtx_call c;
    long long count = -1;
    wtx_begin(&c, "dev.agent.mail", "zcl.agent_mail.v1");
    (void)json_push_kv_str(&c.input, "action", "pull");
    zcl_native_handle_dev_agent_mail(&c.request, &c.reply);
    if (wtx_ok(&c)) {
        const struct json_value *rows = json_get(&c.reply.data, "rows");
        if (rows && rows->type == JSON_ARR) {
            count = 0;
            for (size_t i = 0; i < json_size(rows); i++) {
                const struct json_value *row = json_at(rows, i);
                const char *r = json_get_str(json_get(row, "ref"));
                const char *body = json_get_str(json_get(row, "body"));
                const char *kind = json_get_str(json_get(row, "kind"));
                if (r && body && kind && strcmp(kind, "result") == 0 &&
                    strcmp(r, ref) == 0 && strstr(body, "terminal="))
                    count++;
            }
        }
    }
    wtx_end(&c);
    return count;
}
#endif

#if !defined(_WIN32)
/* Copy the body of the result mail row under ref. False when no row
 * under that ref exists at all. */
static bool wtx_mail_body(const char *ref, char *out, size_t cap)
{
    struct wtx_call c;
    const struct json_value *arr;
    size_t n, i;
    bool found = false;
    out[0] = '\0';
    wtx_begin(&c, "dev.agent.mail", "zcl.agent_mail.v1");
    (void)json_push_kv_str(&c.input, "action", "pull");
    zcl_native_handle_dev_agent_mail(&c.request, &c.reply);
    if (wtx_ok(&c)) {
        arr = json_get(&c.reply.data, "rows");
        if (arr && arr->type == JSON_ARR) {
            n = json_size(arr);
            for (i = 0; i < n && !found; i++) {
                const struct json_value *r = json_at(arr, i);
                const struct json_value *v;
                const char *rr;
                if (!r || r->type != JSON_OBJ)
                    continue;
                v = json_get(r, "ref");
                rr = (v && v->type == JSON_STR) ? json_get_str(v) : "";
                if (strcmp(rr, ref) != 0)
                    continue;
                v = json_get(r, "body");
                (void)snprintf(out, cap, "%s",
                               (v && v->type == JSON_STR) ? json_get_str(v)
                                                          : "");
                found = true;
            }
        }
    }
    wtx_end(&c);
    return found;
}

/* True when the run's own outcome row (run.out) carries needle. */
static bool wtx_runout_has(const char *name, long long attempt,
                           const char *needle)
{
    char path[4096], text[8192];
    FILE *f;
    size_t n;
    (void)snprintf(path, sizeof(path),
                   "%s/z23/dev/engine/%s/a%lld/run.out", g_wtx_state, name,
                   attempt);
    f = fopen(path, "rb");
    if (!f)
        return false;
    n = fread(text, 1, sizeof(text) - 1, f);
    (void)fclose(f);
    text[n] = '\0';
    return strstr(text, needle) != NULL;
}

/* True when the run left a receipt.json behind. */
static bool wtx_receipt_exists(const char *name, long long attempt)
{
    char path[4096];
    struct stat st;
    (void)snprintf(path, sizeof(path),
                   "%s/z23/dev/engine/%s/a%lld/receipt.json", g_wtx_state,
                   name, attempt);
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

/* True when receipt.json for name/attempt contains needle verbatim. The
 * receipt is where provenance keeps its EXACT bytes, so a path-shaped
 * value is asserted here and never in the mail row. */
static bool wtx_receipt_has(const char *name, long long attempt,
                            const char *needle)
{
    char path[4096], text[8192];
    FILE *f;
    size_t n;
    (void)snprintf(path, sizeof(path),
                   "%s/z23/dev/engine/%s/a%lld/receipt.json", g_wtx_state,
                   name, attempt);
    f = fopen(path, "rb");
    if (!f)
        return false;
    n = fread(text, 1, sizeof(text) - 1, f);
    (void)fclose(f);
    text[n] = '\0';
    return strstr(text, needle) != NULL;
}

/* Read the actual per-attempt queue record. */
static bool wtx_run_json(const char *name, long long attempt, const char *leaf,
                          struct json_value *out)
{
    char path[4096], text[8192];
    if (snprintf(path, sizeof(path), "%s/z23/dev/engine/%s/a%lld/%s",
                 g_wtx_state, name, attempt, leaf) >= (int)sizeof(path))
        return false;
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    size_t n = fread(text, 1, sizeof(text) - 1u, f);
    int tail = fgetc(f);
    bool complete = tail == EOF && !ferror(f);
    bool closed = fclose(f) == 0;
    text[n] = '\0';
    return complete && closed && json_read(out, text, n) && out->type == JSON_OBJ;
}

static bool wtx_join_member(const struct json_value *receipt,
                            const struct json_value *claim, const char *key)
{
    const struct json_value *a = json_get(receipt, key), *b = json_get(claim, key);
    enum json_type expected = (strcmp(key, "attempt") == 0 || strcmp(key, "seq") == 0)
                                 ? JSON_INT : JSON_STR;
    if (!a || !b || a->type != expected || b->type != expected) return false;
    if (expected == JSON_INT) return json_get_int(a) == json_get_int(b);
    return a->type == JSON_STR && strcmp(json_get_str(a), json_get_str(b)) == 0;
}

static bool wtx_receipt_join(const char *name, long long attempt)
{
    struct json_value receipt, claim;
    json_init(&receipt);
    json_init(&claim);
    bool ok = wtx_run_json(name, attempt, "receipt.json", &receipt) &&
              wtx_run_json(name, attempt, "claim.json", &claim);
    static const char *const keys[] = {"name", "attempt", "seq", "worker", "session"};
    for (size_t i = 0; ok && i < sizeof(keys) / sizeof(keys[0]); i++)
        ok = wtx_join_member(&receipt, &claim, keys[i]);
    const struct json_value *kind = json_get(&receipt, "kind");
    ok = ok && kind && kind->type == JSON_STR && strcmp(json_get_str(kind), "leaf") == 0;
    json_free(&receipt);
    json_free(&claim);
    return ok;
}

static bool wtx_receipt_seq_matches_claim(const char *name, long long attempt)
{
    struct json_value receipt, claim;
    json_init(&receipt);
    json_init(&claim);
    bool ok = wtx_run_json(name, attempt, "receipt.json", &receipt) &&
              wtx_run_json(name, attempt, "claim.json", &claim) &&
              wtx_join_member(&receipt, &claim, "seq");
    const struct json_value *seq = json_get(&receipt, "seq");
    ok = ok && seq && seq->type == JSON_INT && json_get_int(seq) > 0;
    json_free(&receipt);
    json_free(&claim);
    return ok;
}

/* True when the queue status lists name under key ("queued"/"running"). */
static bool wtx_status_lists(const char *key, const char *name)
{
    struct wtx_call c;
    const struct json_value *arr;
    size_t n, i;
    bool found = false;
    wtx_begin(&c, "dev.agent.queue", "zcl.agent_queue.v1");
    (void)json_push_kv_str(&c.input, "action", "status");
    (void)json_push_kv_bool(&c.input, "json", true);
    zcl_native_handle_dev_agent_queue(&c.request, &c.reply);
    arr = wtx_ok(&c) ? json_get(&c.reply.data, key) : NULL;
    n = (arr && arr->type == JSON_ARR) ? json_size(arr) : 0;
    for (i = 0; i < n && !found; i++) {
        const struct json_value *r = json_at(arr, i);
        const struct json_value *v =
            (r && r->type == JSON_OBJ) ? json_get(r, "name") : NULL;
        found = v && v->type == JSON_STR && json_get_str(v) &&
                strcmp(json_get_str(v), name) == 0;
    }
    wtx_end(&c);
    return found;
}

/* Post one doc unit whose brief is `bytes` of filler ending in `tail`,
 * written under the state root where post admits briefs. */
static bool wtx_post_brief(const char *name, size_t bytes, const char *tail)
{
    struct wtx_call c;
    char path[4096];
    FILE *f;
    size_t k;
    bool ok;
    if (!wtx_queue_verb("reap", NULL, NULL))
        return false;
    (void)snprintf(path, sizeof(path), "%s/z23/dev/%s.brief", g_wtx_state,
                   name);
    f = fopen(path, "wb");
    if (!f)
        return false;
    for (k = 0; k < bytes; k++)
        (void)fputc((k % 64) == 63 ? '\n' : 'b', f);
    (void)fputs(tail, f);
    (void)fclose(f);
    wtx_begin(&c, "dev.agent.queue", "zcl.agent_queue.v1");
    (void)json_push_kv_str(&c.input, "action", "post");
    (void)json_push_kv_str(&c.input, "kind", "doc");
    (void)json_push_kv_str(&c.input, "name", name);
    (void)json_push_kv_str(&c.input, "path", "docs/brief-target.md");
    (void)json_push_kv_str(&c.input, "brief", path);
    zcl_native_handle_dev_agent_queue(&c.request, &c.reply);
    ok = wtx_ok(&c);
    wtx_end(&c);
    if (ok)
        wtx_authority_stage(name);
    return ok;
}

/* True when the task the fixture saw carries needle. */
static bool wtx_task_has(const char *needle)
{
    char text[16384];
    FILE *f = fopen(g_fx_task, "rb");
    size_t n;
    if (!f)
        return false;
    n = fread(text, 1, sizeof(text) - 1, f);
    (void)fclose(f);
    text[n] = '\0';
    return strstr(text, needle) != NULL;
}

/* Claim name's row from a child process that then exits, so the row's
 * claimant is provably dead, and delete the claim identity: the crash
 * landed between "mark running" and the first run artifact. */
static bool wtx_claim_then_die(const char *name)
{
    char path[4096];
    int st = 0;
    pid_t pid = fork();
    if (pid < 0)
        return false;
    if (pid == 0)
        _exit(wtx_queue_verb("claim", NULL, NULL) ? 0 : 1);
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) ||
        WEXITSTATUS(st) != 0)
        return false;
    (void)snprintf(path, sizeof(path),
                   "%s/z23/dev/engine/%s/a1/claim.json", g_wtx_state, name);
    return remove(path) == 0;
}

/* Rewrite every stored claimant start token in the ledger to `token`:
 * the claimant pid is alive, but it is no longer the process that
 * claimed (pid reuse). False when the ledger stores no token at all. */
static bool wtx_forge_owner_start(const char *token)
{
    char path[4096], text[16384], out[16384];
    const char *key = "\"owner_start\":";
    const char *p, *hit;
    size_t used = 0;
    FILE *f;
    size_t n;
    bool any = false;
    (void)snprintf(path, sizeof(path), "%s/z23/dev/queue/queue.jsonl",
                   g_wtx_state);
    f = fopen(path, "rb");
    if (!f)
        return false;
    n = fread(text, 1, sizeof(text) - 1, f);
    (void)fclose(f);
    text[n] = '\0';
    for (p = text; (hit = strstr(p, key)) != NULL;) {
        size_t pre = (size_t)(hit - p) + strlen(key);
        if (used + pre + strlen(token) >= sizeof(out))
            return false;
        memcpy(out + used, p, pre);
        used += pre;
        memcpy(out + used, token, strlen(token));
        used += strlen(token);
        p = hit + strlen(key);
        while (*p >= '0' && *p <= '9')
            p++;
        any = true;
    }
    if (!any || used + strlen(p) >= sizeof(out))
        return false;
    memcpy(out + used, p, strlen(p) + 1);
    f = fopen(path, "wb");
    if (!f)
        return false;
    (void)fwrite(out, 1, strlen(out), f);
    (void)fclose(f);
    return true;
}
#endif

/* ── TEST executor fixtures ──────────────────────────────────────────────
 * Modes: 0 guided outcome, 1 abort in child (crash), 2 sleep past the
 * wall cap (timeout), 3 hand-written receipt carrying g_fx_cand_raw as
 * the candidate byte for byte. The guided outcome writes a real
 * candidate file so the gate has something to judge. */

/* The executor runs in a forked child, so the run count crosses the
 * fork through an append-only file, never through process memory. */
static void wtx_count_bump(void)
{
    FILE *f;
    if (!g_fx_count[0])
        return;
    f = fopen(g_fx_count, "ab");
    if (f) {
        (void)fwrite("x", 1, 1, f);
        (void)fclose(f);
    }
}

/* The wake rig asks the executor child to stamp the monotonic time it
 * starts, through a file beside the run count (a child cannot hand back
 * process memory). The stamp is the last point the queue event drives:
 * wake, claim, fork. Everything after it is the job's own run. */

static bool wtx_stamp_path(char *out, size_t cap)
{
    return g_fx_count[0] &&
           snprintf(out, cap, "%s.start", g_fx_count) < (int)cap;
}

static void wtx_stamp_exec_start(void)
{
    char path[1100];
    long long now = (long long)platform_time_monotonic_ms();
    FILE *f;
    if (!g_wtx_stamp_exec || !wtx_stamp_path(path, sizeof(path)))
        return;
    f = fopen(path, "wb");
    if (f) {
        (void)fwrite(&now, sizeof(now), 1, f);
        (void)fclose(f);
    }
}

#if !defined(_WIN32)
static long long wtx_stamp_read(void)
{
    char path[1100];
    long long v = -1;
    FILE *f;
    if (!wtx_stamp_path(path, sizeof(path)))
        return -1;
    f = fopen(path, "rb");
    if (!f)
        return -1;
    if (fread(&v, sizeof(v), 1, f) != 1)
        v = -1;
    (void)fclose(f);
    return v;
}

static long long wtx_count_read(void)
{
    FILE *f;
    long long n = 0;
    int ch;
    f = fopen(g_fx_count, "rb");
    if (!f)
        return 0;
    while ((ch = fgetc(f)) != EOF) {
        if (ch == 'x')
            n++;
    }
    (void)fclose(f);
    return n;
}
#endif

/* The task the executor was handed, byte for byte, for the brief cases. */
static void wtx_task_record(const struct wkr_job *job)
{
    FILE *f;
    if (!g_fx_task[0])
        return;
    f = fopen(g_fx_task, "wb");
    if (f) {
        (void)fwrite(job->task, 1, strlen(job->task), f);
        (void)fclose(f);
    }
}

/* Mode 4: a legal candidate the gate passes whose JSON escape is ~6x its
 * length. The candidate file exists under the run dir, and the result
 * file carries the raw control bytes the way a broken executor would. */
static void wtx_fixture_wide_cand(const struct wkr_job *job)
{
    char path[4096 + 256], line[2048];
    FILE *f;
    int w;
    if (snprintf(path, sizeof(path), "%s/%s", job->rundir, g_fx_cand_raw) >=
        (int)sizeof(path))
        _exit(126);
    f = fopen(path, "wb");
    if (!f)
        _exit(126);
    (void)fputs("diff --wide\n", f);
    (void)fclose(f);
    w = snprintf(line, sizeof(line),
                 "{\"terminal\":\"pass\",\"rc\":0,\"candidate\":\"%s\","
                 "\"evidence\":\"wide candidate\",\"tokens_used\":42,"
                 "\"wall_ms\":7}\n",
                 g_fx_cand_raw);
    if (w <= 0 || (size_t)w >= sizeof(line) ||
        snprintf(path, sizeof(path), "%s/executor_result.json",
                 job->rundir) >= (int)sizeof(path))
        _exit(126);
    f = fopen(path, "wb");
    if (!f)
        _exit(126);
    (void)fwrite(line, 1, strlen(line), f);
    (void)fclose(f);
    (void)fflush(NULL);
    _exit(0);
}

/* Raw executor records exercise the worker's production parse and gate. */
static void wtx_fixture_usage(const struct wkr_job *job)
{
    char path[4096 + 64], line[2048];
    int w;
    if (snprintf(path, sizeof(path), "%s/cand.diff", job->rundir) >=
        (int)sizeof(path) ||
        !zcl_devagent_worker_write_atomic(path, "diff\n", 5))
        _exit(126);
    w = snprintf(line, sizeof(line),
                 "{\"terminal\":\"pass\",\"rc\":0,\"candidate\":\"cand.diff\","
                 "\"evidence\":\"usage fixture\"%s,\"wall_ms\":7}\n",
                 g_fx_usage_field);
    if (w <= 0 || (size_t)w >= sizeof(line) ||
        snprintf(path, sizeof(path), "%s/executor_result.json", job->rundir) >=
        (int)sizeof(path) ||
        !zcl_devagent_worker_write_atomic(path, line, (size_t)w))
        _exit(126);
    _exit(0);
}

static void wtx_fixture_receipt_block(const struct wkr_job *job)
{
    if (g_fx_block_receipt) {
        /* A directory at the receipt destination prevents installation. */
        char path[4096 + 32];
        if (snprintf(path, sizeof(path), "%s/receipt.json",
                     job->rundir) < (int)sizeof(path))
            (void)mkdir(path, 0700);
    }
}

static bool wtx_fixture(const struct wkr_job *job, struct wkr_result *res)
{
    wtx_stamp_exec_start();
    wtx_count_bump();
    wtx_task_record(job);
    if (g_fx_mode == 5)
        wtx_fixture_usage(job);
    if (g_fx_mode == 4)
        wtx_fixture_wide_cand(job);
    wtx_fixture_receipt_block(job);
    if (g_fx_mode == 1) {
#if !defined(_WIN32)
        struct rlimit core;
        /* A real crash: die by signal like a segfaulting adapter would.
         * Reset the harness's own fatal-signal watcher first (inherited
         * across the fork) and bar core files, so only the worker's
         * waitpid observes the death. */
        core.rlim_cur = 0;
        core.rlim_max = 0;
        (void)setrlimit(RLIMIT_CORE, &core);
#endif
        (void)signal(SIGABRT, SIG_DFL);
        (void)fflush(NULL);
        abort();
        _exit(134);
    }
    if (g_fx_mode == 2) {
        unsigned k;
        for (k = 0; k < 60; k++)
            (void)sleep(1);
    }
    if (g_fx_mode == 3) {
        /* The normal child path JSON-escapes the candidate, so a raw
         * newline could never reach the worker through it. Write the
         * receipt by hand and exit: the candidate arrives as exactly the
         * bytes a hostile or broken executor emitted. */
        char path[4096 + 64], line[2048];
        FILE *f;
        int w = snprintf(line, sizeof(line),
                         "{\"terminal\":\"pass\",\"rc\":0,\"candidate\":"
                         "\"%s\",\"evidence\":\"fixture receipt\","
                         "\"tokens_used\":42,\"wall_ms\":7}\n",
                         g_fx_cand_raw);
        if (w <= 0 || (size_t)w >= sizeof(line))
            _exit(126);
        if (snprintf(path, sizeof(path), "%s/executor_result.json",
                     job->rundir) >= (int)sizeof(path))
            _exit(126);
        f = fopen(path, "wb");
        if (!f)
            _exit(126);
        (void)fwrite(line, 1, strlen(line), f);
        (void)fclose(f);
        (void)fflush(NULL);
        _exit(0);
    }
    memset(res, 0, sizeof(*res));
    (void)snprintf(res->terminal, sizeof(res->terminal), "%s",
                   g_fx_terminal);
    res->rc = g_fx_rc;
    if (g_fx_candidate) {
        char path[4096 + 32];
        FILE *f;
        if (snprintf(path, sizeof(path), "%s/cand.diff", job->rundir) >=
            (int)sizeof(path))
            return true;
        f = fopen(path, "wb");
        if (f) {
            (void)fwrite("diff --breath\n", 1, 14, f);
            (void)fclose(f);
            (void)snprintf(res->candidate, sizeof(res->candidate), "%s",
                           "cand.diff");
        }
    }
    (void)snprintf(res->evidence, sizeof(res->evidence), "%s",
                   "fixture saw the task");
    res->tokens_used = 42;
    res->wall_ms = 7;
    /* Provenance, mixed on purpose: provider/command/diff fit the shared
     * name grammar and reach the mail row verbatim, while source is the
     * repo-relative path a real executor reports and can only reach the
     * receipt. */
    (void)snprintf(res->provider, sizeof(res->provider), "%s", "fixture");
    res->turns = 3;
    (void)snprintf(res->command, sizeof(res->command), "%s", "fixture-run");
    (void)snprintf(res->source, sizeof(res->source), "%s", "fixture/src.c");
    (void)snprintf(res->diff, sizeof(res->diff), "%s", "cand.diff");
    return true;
}

#if !defined(_WIN32)
static bool wtx_fixture_rate_limit(const struct wkr_job *job, struct wkr_result *res)
{
    if (!wtx_fixture(job, res)) return false;
    (void)snprintf(res->terminal, sizeof(res->terminal), "%s", "rate_limited");
    (void)snprintf(res->evidence, sizeof(res->evidence), "%s", "rate_limited");
    res->rc = 1;
    return true;
}
#endif

/* The executor child forks from this image, whose committed data (~900 MiB
 * .bss) already exceeds a 512 MiB RLIMIT_DATA. Give every drive the 512 MiB
 * executor budget above what the image has committed, as the production
 * worker's smaller image gets under its default. See test_forked_exec_data_mb. */
#define WTX_EXEC_BUDGET_MB 512

static void wtx_opts(struct wkr_drive_opts *o, const char *worker,
                     const char *session)
{
    memset(o, 0, sizeof(*o));
    (void)snprintf(o->worker, sizeof(o->worker), "%s", worker);
    (void)snprintf(o->session, sizeof(o->session), "%s", session);
    o->deadline_s = 30;
    o->idle_start_s = 1;
    o->idle_limit_s = 3;
    o->max_jobs = 1;
    o->time_cap_s = 30;
    o->cpu_s = 30;
    o->mem_mb = test_forked_exec_data_mb(WTX_EXEC_BUDGET_MB);
    o->token_cap = 32000;
}

/* ── idle wake rig ───────────────────────────────────────────────────────
 * A forked poster queues one row after `delay_ms`, the way the receiver
 * does from its own process, while this process drives the worker. The
 * measured latency is the drive return time minus the post time, on the
 * system-wide monotonic clock. */

#if !defined(_WIN32)
/* The drive's first empty claim tells the poster, through this pipe's write
 * end, that the ledger was observed empty. The poster waits for that byte
 * before its delay, so the row can never be present at the first claim,
 * however long a loaded host takes to set the drive up. */
static int g_wtx_claim_fd = -1;

/* Set by wtx_drive_late_post when the executor stamped its start: the
 * time from the post to the executor child starting, 2^40 when unstamped
 * so a missing stamp fails the bound. */
static long long g_wtx_wake_ms = -1;

static void wtx_note_empty_claim(void)
{
    if (g_wtx_claim_fd >= 0) {
        char b = 1;
        TEST_DISCARD(write(g_wtx_claim_fd, &b, 1));
        (void)close(g_wtx_claim_fd);
        g_wtx_claim_fd = -1;
    }
}

static pid_t wtx_post_later(const char *name, int delay_ms, int post_fd,
                            int claim_rd, int claim_wr)
{
    pid_t pid = fork();
    if (pid == 0) {
        long long posted[2];
        char b;
        (void)close(claim_wr);
        /* EOF without a byte: the drive ended with no empty claim. */
        if (read(claim_rd, &b, 1) != 1)
            _exit(0);
        (void)close(claim_rd);
        platform_sleep_ms(delay_ms);
        /* [0] before the post: no claim can precede it, so a wake measured
         * from it is never negative. [1] after it returns: the drive-return
         * bound keeps measuring from there. */
        posted[0] = (long long)platform_time_monotonic_ms();
        wtx_queue_post(name);
        posted[1] = (long long)platform_time_monotonic_ms();
        TEST_DISCARD(write(post_fd, posted, sizeof(posted)));
        (void)close(post_fd);
        _exit(0);
    }
    return pid;
}

/* One fixture job posted `delay_ms` after the drive starts. Returns jobs
 * run; *after_post_ms gets the drive's return time since the post and
 * *after_start_ms its return time since the drive began. The drive begins
 * before its first (empty) claim, so any wait the worker measures from
 * that claim is a lower bound on *after_start_ms however late a loaded
 * host runs the poster. A lower bound taken from the post is not: a
 * poster delayed past the wait makes the claim look early. */
static long long wtx_drive_late_post(struct wkr_drive_opts *o,
                                     const char *name, int delay_ms,
                                     long long *after_post_ms,
                                     long long *after_start_ms)
{
    long long jobs, posted_ms = -1, start_ms, done_ms;
    int st = 0;
    int post_pipe[2], claim_pipe[2];
    pid_t pid;
    /* Initialize the empty queue through a mutating verb, never a read. */
    if (!wtx_queue_verb("reap", NULL, NULL))
        return -1;
    if (pipe(post_pipe) != 0)
        return -1;
    if (pipe(claim_pipe) != 0) {
        (void)close(post_pipe[0]);
        (void)close(post_pipe[1]);
        return -1;
    }
    pid = wtx_post_later(name, delay_ms, post_pipe[1], claim_pipe[0],
                         claim_pipe[1]);
    (void)close(post_pipe[1]);
    (void)close(claim_pipe[0]);
    if (pid < 0) {
        (void)close(post_pipe[0]);
        (void)close(claim_pipe[1]);
        return -1;
    }
    g_wtx_claim_fd = claim_pipe[1];
    zcl_devagent_worker_test_after_empty_claim = wtx_note_empty_claim;
    start_ms = (long long)platform_time_monotonic_ms();
    jobs = zcl_devagent_worker_drive(o, wtx_fixture);
    done_ms = (long long)platform_time_monotonic_ms();
    zcl_devagent_worker_test_after_empty_claim = NULL;
    /* Closing the write end frees a poster still waiting for a claim. */
    if (g_wtx_claim_fd >= 0)
        (void)close(g_wtx_claim_fd);
    g_wtx_claim_fd = -1;
    long long posted[2] = {-1, -1};
    if (read(post_pipe[0], posted, sizeof(posted)) != (ssize_t)sizeof(posted))
        jobs = -1;
    posted_ms = posted[1];
    (void)close(post_pipe[0]);
    *after_post_ms = done_ms - posted_ms;
    *after_start_ms = done_ms - start_ms;
    long long exec_ms = wtx_stamp_read();
    g_wtx_wake_ms = exec_ms >= 0 ? exec_ms - posted[0] : (1LL << 40);
    (void)waitpid(pid, &st, 0);
    return jobs;
}
#endif

#if !defined(_WIN32)
/* ── result-mail safety rig ──────────────────────────────────────────────
 * The result row under the ref is the ONLY thing the originating client
 * sees, so malformed executor evidence must never cancel it. Each case
 * drives one job whose receipt names `cand` verbatim and copies back the
 * body the client would read. */

#define WTX_ELIDED "unsafe-elided"

static bool wtx_hostile_run(const char *tag, const char *name,
                            const char *cand, char *body, size_t cap)
{
    struct wkr_drive_opts o;
    wtx_isolate(tag);
    wtx_queue_post(name);
    (void)remove(g_fx_count);
    g_fx_mode = 3;
    (void)snprintf(g_fx_cand_raw, sizeof(g_fx_cand_raw), "%s", cand);
    wtx_opts(&o, "wtx", "s-hostile");
    if (zcl_devagent_worker_drive(&o, wtx_fixture) != 1)
        return false;
    return wtx_mail_body(name, body, cap);
}

/* Every hostile candidate ends the same way: the row is posted, the
 * candidate is the marker, the substitution is announced, and the
 * hostile bytes are nowhere in the body. */
static bool wtx_elided_ok(const char *body, const char *name,
                          const char *leak)
{
    char refline[128];
    (void)snprintf(refline, sizeof(refline), "ref=%s\n", name);
    return strstr(body, refline) != NULL &&
           strstr(body, "candidate=" WTX_ELIDED "\n") != NULL &&
           strstr(body, "elided=" WTX_ELIDED "\n") != NULL &&
           strstr(body, leak) == NULL;
}

static void wtx_flip_submitted(const char *name, long long attempt,
                               bool to_true)
{
    char path[4096], text[2048], out[2048];
    const char *hit;
    const char *from = to_true ? "\"submitted\":false" : "\"submitted\":true";
    const char *to = to_true ? "\"submitted\":true" : "\"submitted\":false";
    FILE *f;
    size_t n;
    (void)snprintf(path, sizeof(path), "%s/z23/dev/engine/%s/a%lld/claim.json",
                   g_wtx_state, name, attempt);
    f = fopen(path, "rb");
    if (!f)
        return;
    n = fread(text, 1, sizeof(text) - 1, f);
    (void)fclose(f);
    text[n] = '\0';
    hit = strstr(text, from);
    if (!hit)
        return;
    {
        size_t pre = (size_t)(hit - text);
        size_t rest = strlen(hit + strlen(from));
        memcpy(out, text, pre);
        memcpy(out + pre, to, strlen(to));
        memcpy(out + pre + strlen(to), hit + strlen(from), rest + 1);
    }
    f = fopen(path, "wb");
    if (f) {
        (void)fwrite(out, 1, strlen(out), f);
        (void)fclose(f);
    }
}

/* ── confinement backend: platform-neutral half ──────────────────────────
 * The caps, the outcome mapping, the result record/parse/gate, the job
 * hand-off, the write-root and environment choices are the same code on
 * every host; these cases pin them on Linux. The Windows-only half (the
 * restricted job itself) is proven natively by the devagent_worker_confine
 * Windows acceptance program. */

static bool wtx_fx_failed(const struct wkr_job *job, struct wkr_result *res)
{
    (void)job;
    memset(res, 0, sizeof(*res));
    (void)snprintf(res->terminal, sizeof(res->terminal), "%s", "failed");
    res->rc = 3;
    (void)snprintf(res->evidence, sizeof(res->evidence), "%s",
                   "fixture failed on purpose");
    res->tokens_used = 5;
    return true;
}

static bool wtx_mkfile(const char *path)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;
    (void)fclose(f);
    return true;
}

/* A temp dir that looks like a worktree: a directory holding ".git". */
static bool wtx_worktree(const char *tag, char *out, size_t cap, bool git)
{
    char marker[1200];
    test_make_tmpdir(out, cap, "devagent_worker_ws", tag);
    if (!git)
        return true;
    (void)snprintf(marker, sizeof(marker), "%s/.git", out);
    return wtx_mkfile(marker);
}

static bool wtx_env_has(const char **env, const char *needle)
{
    for (size_t i = 0; env[i]; i++)
        if (strstr(env[i], needle))
            return true;
    return false;
}

static bool wtx_outcome_is(int status, bool signaled, bool term, long long rc,
                           const char *terminal)
{
    struct wkr_spawn_out out;
    struct wkr_outcome o;
    memset(&out, 0, sizeof(out));
    out.status = status;
    out.signaled = signaled;
    zcl_devagent_worker_outcome(&out, term, &o);
    if (!terminal)
        return o.gate;
    return !o.gate && o.rc == rc && strcmp(o.terminal, terminal) == 0;
}

/* Only a termination REQUEST sets the cancelled flag that earns a receipt;
 * a crash, a timeout and a launch failure must all leave it clear. */
static bool wtx_cancelled_only_on_request(void)
{
    struct wkr_spawn_out out;
    struct wkr_outcome o;
    memset(&out, 0, sizeof(out));
    out.status = 1;
    out.signaled = true;
    zcl_devagent_worker_outcome(&out, false, &o);
    if (o.cancelled)
        return false;
    out.status = 0;
    out.signaled = false;
    zcl_devagent_worker_outcome(&out, false, &o);
    if (o.cancelled)
        return false;
    out.status = 1;
    zcl_devagent_worker_outcome(&out, true, &o);
    return o.cancelled && !o.gate;
}

/* Applies the caps to a forked child and reports, through its exit code,
 * which of the three expectations it broke. */
[[maybe_unused]] static void wtx_rlimit_child(const struct wkr_caps *caps)
{
    struct rlimit before, data, as, cpu;
    int bad = 0;
    if (getrlimit(RLIMIT_AS, &before) != 0)
        _exit(90);
    zcl_devagent_worker_confine(caps);
    if (getrlimit(RLIMIT_DATA, &data) != 0)
        _exit(91);
    if (getrlimit(RLIMIT_AS, &as) != 0)
        _exit(92);
    if (getrlimit(RLIMIT_CPU, &cpu) != 0)
        _exit(93);
    /* The heap is capped at the approved number, hard. */
    if (data.rlim_cur != (rlim_t)caps->memory_bytes)
        bad |= 1;
    if (data.rlim_max != (rlim_t)caps->memory_bytes)
        bad |= 2;
    /* Address space is left exactly as it was found, so a child git can
     * still map an object store it has to read. */
    if (as.rlim_cur != before.rlim_cur)
        bad |= 4;
    if (as.rlim_max != before.rlim_max)
        bad |= 8;
    /* The CPU ceiling is unchanged in kind and still applied. */
    if (cpu.rlim_cur != (rlim_t)caps->cpu_s)
        bad |= 16;
    /* The drives' fixture executor runs under these same caps: it must be
     * able to map fresh memory beneath the ceiling, or each allocation it
     * makes succeeds only when the heap inherited through fork happens to
     * have room. 64 MiB is past glibc's largest mmap threshold, so this
     * always asks the kernel for new pages. */
    void *fresh = malloc((size_t)64 << 20);
    if (!fresh)
        bad |= 32;
    free(fresh);
    _exit(bad);
}

/* The memory ceiling is on the heap (RLIMIT_DATA), not address space: git maps
 * packfiles and starts threads, which count against RLIMIT_AS but are not this
 * process's memory, so an RLIMIT_AS cap is not reproducible for the executor's
 * git calls. RLIMIT_DATA bounds the heap at the same number; the unit's cgroup
 * MemoryMax remains the outer bound. Checked in a forked child because the
 * limits are hard. */
/* GCC names a ThreadSanitizer build with __SANITIZE_THREAD__; Clang reports it
 * through __has_feature(thread_sanitizer). */
#if defined(__SANITIZE_THREAD__)
#define WTX_UNDER_TSAN 1
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define WTX_UNDER_TSAN 1
#endif
#endif

/* AddressSanitizer maps its shadow (about 15 TB) as private writable memory,
 * so it counts in VmData exactly as TSan's does: test_forked_exec_data_mb then
 * returns more than WKR_MEM_MB_MAX (1 TiB) and zcl_devagent_worker_caps keeps
 * no memory ceiling (it returns false, test_devagent_worker.c:1355 in the ASan
 * sweep and again when run alone). The case prints the measured budget when it
 * skips. GCC defines __SANITIZE_ADDRESS__; Clang reports it through
 * __has_feature(address_sanitizer). */
#if defined(__SANITIZE_ADDRESS__)
#define WTX_UNDER_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define WTX_UNDER_ASAN 1
#endif
#endif

static int wtx_rlimit_case(void)
{
    int failures = 0;
#if defined(WTX_UNDER_TSAN)
    /* TSan's shadow mappings count in VmData, so test_forked_exec_data_mb
     * overshoots WKR_MEM_MB_MAX and the caps keep no memory ceiling. Skipped
     * under TSan only; every other build runs the case unchanged. */
    return failures;
#elif defined(WTX_UNDER_ASAN)
    {
        struct wkr_drive_opts o;
        wtx_opts(&o, "wtx", "s-rlimit");
        printf("confine: the memory ceiling case SKIP under AddressSanitizer "
               "(measured mem_mb=%lld, over the 1 TiB WKR_MEM_MB_MAX)\n",
               (long long)o.mem_mb);
    }
    return failures;
#elif defined(__APPLE__)
    /* Measured on macOS arm64: setrlimit(RLIMIT_DATA) with any finite value
     * fails with EINVAL (soft alone or soft+hard), getrlimit keeps reporting
     * RLIM_INFINITY and a 1 GiB malloc still succeeds, so the heap ceiling
     * cannot be applied. The worker must say so with a typed reason (and
     * refuse the launch) rather than run uncapped; the Linux case below
     * keeps asserting the real ceiling. */
    TEST("confine: macOS cannot hold RLIMIT_DATA, so the worker refuses with a typed reason")
    {
        const char *why = zcl_devagent_worker_memory_ceiling_refusal();
        ASSERT(why != NULL);
        ASSERT(strncmp(why, "memory-ceiling-unavailable", 26) == 0);
        pid_t pid = fork();
        ASSERT(pid >= 0);
        if (pid == 0) {
            struct rlimit rl = {.rlim_cur = (rlim_t)512 << 20,
                                .rlim_max = (rlim_t)512 << 20};
            _exit(setrlimit(RLIMIT_DATA, &rl) != 0 && errno == EINVAL ? 0 : 1);
        }
        int status = 0;
        ASSERT(waitpid(pid, &status, 0) == pid);
        ASSERT(WIFEXITED(status));
        ASSERT_EQ(WEXITSTATUS(status), 0);
        PASS();
    }
_test_next:;
    return failures;
#else
    TEST("confine: the memory ceiling is RLIMIT_DATA and never RLIMIT_AS")
    {
        struct wkr_drive_opts o;
        struct wkr_caps caps;
        pid_t pid;
        int status = 0;
        ASSERT(zcl_devagent_worker_memory_ceiling_refusal() == NULL);
        wtx_opts(&o, "wtx", "s-rlimit");
        ASSERT(zcl_devagent_worker_caps(&o, &caps));
        pid = fork();
        ASSERT(pid >= 0);
        if (pid == 0)
            wtx_rlimit_child(&caps);
        ASSERT(waitpid(pid, &status, 0) == pid);
        ASSERT(WIFEXITED(status));
        ASSERT_EQ(WEXITSTATUS(status), 0);
        PASS();
    }
_test_next:;
    return failures;
#endif
}

/* The confinement cases, in their own function so the suite entry stays
 * under the complexity cap. Returns the failure count. */
static int wtx_confine_cases(void)
{
    int failures = wtx_rlimit_case();
    TEST("confine: caps derive the POSIX rlimits and the Windows job caps")
    {
        struct wkr_drive_opts o;
        struct wkr_caps caps;
        wtx_opts(&o, "wtx", "s-caps");
        o.mem_mb = 512;
        ASSERT(zcl_devagent_worker_caps(&o, &caps));
        ASSERT_EQ(caps.memory_bytes, 512ull * 1024ull * 1024ull);
        ASSERT_EQ(caps.cpu_s, 30);
        ASSERT_EQ(caps.wall_s, 30);
        ASSERT_EQ(caps.active_processes, WKR_ACTIVE_PROCESS_CAP);
        /* An uncapped field keeps POSIX's "not capped" meaning and makes
         * the set incomplete, which a Windows launch refuses. */
        o.mem_mb = 0;
        ASSERT(!zcl_devagent_worker_caps(&o, &caps));
        ASSERT_EQ(caps.memory_bytes, 0ull);
        ASSERT_EQ(caps.cpu_s, 30);
        o.mem_mb = 512;
        o.cpu_s = 0;
        ASSERT(!zcl_devagent_worker_caps(&o, &caps));
        ASSERT(!zcl_devagent_worker_caps(NULL, &caps));
        PASS();
    }

    TEST("confine: one outcome mapping for both backends")
    {
        ASSERT(wtx_outcome_is(-1, false, false, 127, "launch-failed"));
        ASSERT(wtx_outcome_is(-1, true, true, 127, "launch-failed"));
        ASSERT(wtx_outcome_is(0, false, false, 124, "timeout"));
        ASSERT(wtx_outcome_is(1, true, false, 130, "crashed"));
        /* An operator cancel outranks the child's own death signal: the
         * shutdown was asked for, so it earns the explicit word. */
        ASSERT(wtx_outcome_is(1, false, true, 130, "cancelled"));
        ASSERT(wtx_outcome_is(1, true, true, 130, "cancelled"));
        ASSERT(wtx_outcome_is(1, false, false, 0, NULL));
        ASSERT(wtx_cancelled_only_on_request());
        /* An exception or fast-fail exit is the Windows death by signal;
         * an ordinary nonzero exit (the executor's rc) is not. */
        ASSERT(platform_confined_exit_is_crash(0xC0000005u));
        ASSERT(platform_confined_exit_is_crash(0xC0000409u));
        ASSERT(platform_confined_exit_is_crash(0xC00000FDu));
        ASSERT(!platform_confined_exit_is_crash(0u));
        ASSERT(!platform_confined_exit_is_crash(3u));
        ASSERT(!platform_confined_exit_is_crash(125u));
        ASSERT(!platform_confined_exit_is_crash(1816u));
        PASS();
    }

    TEST("confine: a failing executor exit maps to the failed verdict")
    {
        struct wkr_job *job = calloc(1, sizeof(*job));
        struct wkr_result res;
        struct wkr_spawn_out out;
        struct wkr_outcome oc;
        char verdict[32];
        int code;
        ASSERT(job != NULL);
        test_make_tmpdir(job->rundir, sizeof(job->rundir),
                         "devagent_worker", "cfail");
        job->token_cap = 32000;
        code = zcl_devagent_worker_child_record(job, wtx_fx_failed);
        ASSERT_EQ(code, 3);
        /* The parent saw an ordinary exit: the result file is gated. */
        memset(&out, 0, sizeof(out));
        out.status = 1;
        zcl_devagent_worker_outcome(&out, false, &oc);
        ASSERT(oc.gate);
        ASSERT(zcl_devagent_worker_parse_result(job->rundir, &res));
        ASSERT_STR_EQ(res.terminal, "failed");
        ASSERT_EQ(res.rc, 3);
        ASSERT_EQ(zcl_devagent_worker_gate(job, &res, verdict,
                                           sizeof(verdict), NULL, 0, NULL), 1);
        ASSERT_STR_EQ(verdict, "failed");
        ASSERT_EQ(zcl_devagent_worker_child_record(job, NULL), 125);
        free(job);
        PASS();
    }

    TEST("confine: unarmed backend refuses and runs nothing")
    {
        struct wkr_drive_opts o;
        struct wkr_job *job = calloc(1, sizeof(*job));
        struct wkr_spawn_out out;
        struct wkr_outcome oc;
        struct platform_process proc;
        struct platform_confined_spec spec;
        struct platform_confined_report rep;
        char path[4200];
        ASSERT(job != NULL);
        ASSERT_EQ((int)platform_confined_probe(),
                  (int)PLATFORM_CONFINE_MISSING_OS);
        ASSERT_STR_EQ(platform_confine_missing_name(
                          PLATFORM_CONFINE_MISSING_OS), "os");
        ASSERT_STR_EQ(platform_confine_missing_name(
                          PLATFORM_CONFINE_MISSING_LOW_INTEGRITY),
                      "low-integrity");
        memset(&spec, 0, sizeof(spec));
        platform_process_init(&proc);
        ASSERT_EQ((int)platform_confined_start(&proc, &spec),
                  (int)PLATFORM_CONFINE_MISSING_OS);
        ASSERT(proc.native == UINTPTR_MAX);
        ASSERT(!platform_confined_report(&proc, &rep));
        ASSERT(!platform_confined_release_roots(NULL, 0));
        ASSERT_EQ((int)platform_confined_self_check(1u << 30),
                  (int)PLATFORM_CONFINE_MISSING_OS);
        test_make_tmpdir(job->rundir, sizeof(job->rundir),
                         "devagent_worker", "unarmed");
        wtx_opts(&o, "wtx", "s-unarmed");
        out = zcl_devagent_worker_spawn_confined(&o, job, NULL);
        ASSERT_EQ(out.status, -1);
        zcl_devagent_worker_outcome(&out, false, &oc);
        ASSERT_EQ(oc.rc, 127);
        ASSERT_STR_EQ(oc.note, "executor-launch-failed");
        /* The re-entry refuses on a host with no confined backend and
         * leaves no result behind. */
        ASSERT_EQ(zcl_devagent_worker_child_main(job->rundir, wtx_fixture),
                  2);
        (void)snprintf(path, sizeof(path), "%s/executor_result.json",
                       job->rundir);
        ASSERT(!zcl_devagent_worker_file_exists(path));
        free(job);
        PASS();
    }

    TEST("confine: the job crosses the process boundary intact")
    {
        struct wkr_job *a = calloc(1, sizeof(*a));
        struct wkr_job *b = calloc(1, sizeof(*b));
        unsigned long long mem = 0;
        char missing[1100];
        ASSERT(a != NULL && b != NULL);
        test_make_tmpdir(a->rundir, sizeof(a->rundir), "devagent_worker",
                         "jobfile");
        (void)snprintf(a->name, sizeof(a->name), "%s", "wtx-job");
        (void)snprintf(a->kind, sizeof(a->kind), "%s", "leaf");
        (void)snprintf(a->model, sizeof(a->model), "%s", "m-1");
        (void)snprintf(a->task, sizeof(a->task), "%s",
                       "name=wtx-job\nquote=\"q\" back=\\ tab=\t\n\nprose");
        a->attempt = 2;
        a->seq = 7;
        a->token_cap = 32000;
        a->time_cap_s = 30;
        ASSERT(zcl_devagent_worker_job_store(a, 512ull << 20));
        ASSERT(zcl_devagent_worker_job_load(a->rundir, b, &mem));
        ASSERT_EQ(mem, 512ull << 20);
        ASSERT_STR_EQ(b->rundir, a->rundir);
        ASSERT_STR_EQ(b->name, a->name);
        ASSERT_STR_EQ(b->kind, a->kind);
        ASSERT_STR_EQ(b->model, a->model);
        ASSERT_STR_EQ(b->task, a->task);
        ASSERT_EQ(b->attempt, 2);
        ASSERT_EQ(b->seq, 7);
        ASSERT_EQ(b->token_cap, 32000);
        ASSERT_EQ(b->time_cap_s, 30);
        /* No memory cap, no job: the child would have nothing to verify. */
        ASSERT(!zcl_devagent_worker_job_store(a, 0));
        (void)snprintf(missing, sizeof(missing), "%s/absent", a->rundir);
        ASSERT(!zcl_devagent_worker_job_load(missing, b, &mem));
        free(a);
        free(b);
        PASS();
    }

    TEST("confine: only a named worktree becomes a write root")
    {
        char ws[1024], bare[1024], task[3000], out[4096];
        ASSERT(wtx_worktree("git", ws, sizeof(ws), true));
        ASSERT(wtx_worktree("bare", bare, sizeof(bare), false));
        (void)snprintf(task, sizeof(task),
                       "name=n\nkind=doc\nmuse-workspace: %s  \n"
                       "muse-scope: src/\n\nprose", ws);
        ASSERT(zcl_devagent_worker_task_workspace(task, out, sizeof(out)));
        ASSERT_STR_EQ(out, ws);
        /* Not a checkout, a filesystem root, relative, climbing, after the
         * header block, or absent: never a write root. */
        (void)snprintf(task, sizeof(task), "muse-workspace: %s\n", bare);
        ASSERT(!zcl_devagent_worker_task_workspace(task, out, sizeof(out)));
        ASSERT_STR_EQ(out, "");
        ASSERT(!zcl_devagent_worker_task_workspace("muse-workspace: /\n",
                                                   out, sizeof(out)));
        ASSERT(!zcl_devagent_worker_task_workspace(
            "muse-workspace: C:\\\n", out, sizeof(out)));
        ASSERT(!zcl_devagent_worker_task_workspace(
            "muse-workspace: rel/dir\n", out, sizeof(out)));
        (void)snprintf(task, sizeof(task), "muse-workspace: %s/../x\n", ws);
        ASSERT(!zcl_devagent_worker_task_workspace(task, out, sizeof(out)));
        (void)snprintf(task, sizeof(task), "name=n\n\nmuse-workspace: %s\n",
                       ws);
        ASSERT(!zcl_devagent_worker_task_workspace(task, out, sizeof(out)));
        ASSERT(!zcl_devagent_worker_task_workspace("name=n\n", out,
                                                   sizeof(out)));
        ASSERT(!zcl_devagent_worker_task_workspace(NULL, out, sizeof(out)));
        PASS();
    }

    TEST("confine: the child environment is explicit and carries no secret")
    {
        static char store[WKR_ENV_MAX][WKR_ENV_ENTRY_MAX];
        const char *env[WKR_ENV_MAX + 1];
        static char saved_path[8192];
        static char saved_home[8192];
        const char *old_path = getenv("PATH");
        const char *old_home = getenv("HOME");
        bool had_path = old_path != NULL;
        bool had_home = old_home != NULL;
        int n;
        if (had_path)
            (void)snprintf(saved_path, sizeof(saved_path), "%s", old_path);
        if (had_home)
            (void)snprintf(saved_home, sizeof(saved_home), "%s", old_home);
        setenv("ANTHROPIC_API_KEY", "wtx-secret-anthropic", 1);
        setenv("GITHUB_TOKEN", "wtx-secret-github", 1);
        setenv("PATH", "/usr/bin:/bin", 1);
        setenv("HOME", "/wtx/home", 1);
        n = zcl_devagent_worker_child_env("/run/dir", store, env,
                                          WKR_ENV_MAX);
        unsetenv("ANTHROPIC_API_KEY");
        unsetenv("GITHUB_TOKEN");
        if (had_path)
            setenv("PATH", saved_path, 1);
        else
            unsetenv("PATH");
        if (had_home)
            setenv("HOME", saved_home, 1);
        else
            unsetenv("HOME");
        ASSERT(n >= 3);
        ASSERT(env[n] == NULL);
        ASSERT(wtx_env_has(env, "PATH=/usr/bin:/bin"));
        ASSERT(wtx_env_has(env, "TEMP=/run/dir"));
        ASSERT(wtx_env_has(env, "TMP=/run/dir"));
        /* `muse serve` resolves its config/auth from XDG_CONFIG_HOME or
         * HOME and exits before the handshake when neither is usable, so
         * the child must carry HOME. */
        ASSERT(wtx_env_has(env, "HOME=/wtx/home"));
        ASSERT(!wtx_env_has(env, "wtx-secret"));
        ASSERT(!wtx_env_has(env, "ANTHROPIC"));
        ASSERT(!wtx_env_has(env, "TOKEN"));
        /* Too little room is an overflow, never a truncated environment. */
        ASSERT_EQ(zcl_devagent_worker_child_env("/run/dir", store, env, 1),
                  -1);
        PASS();
    }
_test_next:;
    return failures;
}

/* The action=status cases, in their own function so the suite entry stays
 * under the complexity cap. Returns the failure count. */
static int wtx_status_unreadable_lock(void)
{
    int failures = 0;
    TEST("status: a lock lookup failure is unknown, never absent") {
        struct wtx_call c;
        char path[1200];
        struct stat before, after;
        wtx_isolate("statuslockloop");
        wtx_queue_post("wtx-status-lock-loop");
        (void)snprintf(path, sizeof(path), "%s/z23/dev/queue/worker.lock",
                       g_wtx_state);
        ASSERT(symlink("worker.lock", path) == 0);
        ASSERT(lstat(path, &before) == 0);
        wtx_begin(&c, "dev.agent.worker", "zcl.agent_worker.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        zcl_native_handle_dev_agent_worker(&c.request, &c.reply);
        ASSERT(wtx_ok(&c));
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "resident")),
                      "unknown");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "reason")),
                      "worker-lock-unreadable");
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "queued")), 1);
        wtx_end(&c);
        ASSERT(lstat(path, &after) == 0);
        ASSERT(before.st_ino == after.st_ino && before.st_size == after.st_size);
        ASSERT(unlink(path) == 0);
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_status_invalid_claims(void)
{
    int failures = 0;
    TEST("status: malformed or mismatched claims cannot prove identity") {
        const char *claims[] = {
            "not-json", "{}",
            "{\"name\":\"another-job\",\"attempt\":1,\"worker\":\"wtx\",\"session\":\"s\",\"submitted\":false}",
            "{\"name\":\"wtx-invalid-claim\",\"attempt\":2,\"worker\":\"wtx\",\"session\":\"s\",\"submitted\":false}",
            "{\"name\":\"wtx-invalid-claim\",\"attempt\":1,\"worker\":\"wtx\",\"session\":\"s\",\"submitted\":\"true\"}",
            "{\"name\":\"wtx-invalid-claim\",\"attempt\":1,\"worker\":\"wtx\",\"session\":\"s\",\"submitted\":false}junk"
        };
        char path[1200];
        wtx_isolate("statusinvalidclaim");
        wtx_queue_post("wtx-invalid-claim");
        ASSERT(wtx_queue_verb("claim", NULL, NULL));
        (void)snprintf(path, sizeof(path), "%s/z23/dev/engine/wtx-invalid-claim/a1/claim.json", g_wtx_state);
        for (size_t i = 0; i < sizeof(claims) / sizeof(claims[0]); i++) {
            FILE *f = fopen(path, "wb");
            ASSERT(f != NULL);
            size_t n = strlen(claims[i]);
            ASSERT(fwrite(claims[i], 1, n, f) == n);
            ASSERT(fclose(f) == 0);
            struct wtx_call c;
            wtx_begin(&c, "dev.agent.worker", "zcl.agent_worker.v1");
            (void)json_push_kv_str(&c.input, "action", "status");
            zcl_native_handle_dev_agent_worker(&c.request, &c.reply);
            ASSERT(wtx_ok(&c));
            const struct json_value *job = json_get(&c.reply.data, "job");
            ASSERT(job && job->type == JSON_OBJ);
            ASSERT(!json_get_bool(json_get(job, "claim_read")));
            ASSERT_STR_EQ(json_get_str(json_get(job, "worker")), "");
            ASSERT_STR_EQ(json_get_str(json_get(job, "session")), "");
            wtx_end(&c);
        }
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static bool wtx_status_queue_unknown(void)
{
    struct wtx_call c;
    wtx_begin(&c, "dev.agent.worker", "zcl.agent_worker.v1");
    (void)json_push_kv_str(&c.input, "action", "status");
    zcl_native_handle_dev_agent_worker(&c.request, &c.reply);
    bool ok = wtx_ok(&c) &&
        json_is_null(json_get(&c.reply.data, "queued")) &&
        json_is_null(json_get(&c.reply.data, "running")) &&
        json_is_null(json_get(&c.reply.data, "job")) &&
        strcmp(json_get_str(json_get(&c.reply.data, "reason")),
               "queue-ledger-unreadable") == 0;
    wtx_end(&c);
    return ok;
}

static int wtx_status_queue_errors(void)
{
    int failures = 0;
    TEST("status: inaccessible, non-file and incomplete ledgers stay unknown") {
        char path[1200], lock[1200];
        const char *rows[] = {
            "not-json\n",
            "{\"state\":\"queued\",\"name\":\"q\",\"attempt\":1}",
            "{\"state\":\"running\",\"name\":\"../outside\",\"attempt\":1}\n",
            "{\"state\":\"queued\",\"name\":\"q\",\"attempt\":1}\n{\"state\":",
            "{\"state\":\"running\",\"name\":\"q\",\"attempt\":\"1\"}\n"
        };
        wtx_isolate("statusqueueerrors");
        wtx_queue_post("wtx-status-queue-errors");
        (void)snprintf(path, sizeof(path), "%s/z23/dev/queue/queue.jsonl", g_wtx_state);
        (void)snprintf(lock, sizeof(lock), "%s/z23/dev/queue/worker.lock", g_wtx_state);
        int fd = open(lock, O_RDWR | O_CREAT, 0600);
        ASSERT(fd >= 0);
        ASSERT(close(fd) == 0);
        ASSERT(unlink(path) == 0);
        ASSERT(symlink("queue.jsonl", path) == 0);
        ASSERT(wtx_status_queue_unknown());
        ASSERT(unlink(path) == 0);
        ASSERT(mkdir(path, 0700) == 0);
        ASSERT(wtx_status_queue_unknown());
        ASSERT(rmdir(path) == 0);
        for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
            FILE *f = fopen(path, "wb");
            ASSERT(f != NULL);
            ASSERT(fputs(rows[i], f) >= 0);
            ASSERT(fclose(f) == 0);
            ASSERT(wtx_status_queue_unknown());
        }
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_usage_cases(void)
{
    int failures = 0;

    TEST("worker usage: absent zero positive negative and malformed")
    {
        static const struct {
            const char *name, *field, *verdict;
        } cases[] = {
            {"wtx-usage-absent", "", "gate-refused"},
            {"wtx-usage-zero", ",\"tokens_used\":0", "pass"},
            {"wtx-usage-positive", ",\"tokens_used\":42", "pass"},
            {"wtx-usage-negative", ",\"tokens_used\":-1", "gate-refused"},
            {"wtx-usage-malformed", ",\"tokens_used\":\"oops\"", "gate-refused"},
            {"wtx-usage-fraction", ",\"tokens_used\":0.5", "gate-refused"},
            {"wtx-usage-overflow", ",\"tokens_used\":9223372036854775808", "gate-refused"},
            {"wtx-usage-duplicate", ",\"tokens_used\":0,\"tokens_used\":42", "gate-refused"},
            {"wtx-usage-null", ",\"tokens_used\":null", "gate-refused"},
            {"wtx-usage-empty", ",\"tokens_used\":", "gate-refused"},
            {"wtx-usage-suffix", ",\"tokens_used\":0oops", "gate-refused"},
            {"wtx-usage-exponent", ",\"tokens_used\":0e0", "gate-refused"},
            {"wtx-usage-nested", ",\"nested\":{\"tokens_used\":0}", "gate-refused"},
            {"wtx-usage-string", ",\"note\":\"\\\"tokens_used\\\":0\"", "gate-refused"},
            {"wtx-usage-keyalias", ",\"tokens_used\":0,\"tokens\\u005fused\":42", "gate-refused"},
            {"wtx-usage-spaces", ",\"tokens_used\": 0 ", "pass"},
        };
        bool ok = true;
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            struct wkr_drive_opts o;
            char verdict[64] = "";
            long long rc = -1;
            wtx_isolate(cases[i].name);
            wtx_queue_post(cases[i].name);
            g_fx_mode = 5;
            g_fx_usage_field = cases[i].field;
            wtx_opts(&o, "wtx", "s-usage");
            bool observed = zcl_devagent_worker_drive(&o, wtx_fixture) == 1 &&
                            wtx_queue_verb("reap", NULL, NULL) &&
                            wtx_outcome(cases[i].name, verdict,
                                        sizeof(verdict), &rc);
            bool pass = strcmp(cases[i].verdict, "pass") == 0;
            bool matched = observed && strcmp(verdict, cases[i].verdict) == 0 &&
                           zcl_devagent_closed_pass(verdict, rc) == pass;
            if (!matched)
                fprintf(stderr, "worker usage case=%s expected=%s observed=%s rc=%lld; "
                        "usage admission mismatch\n",
                        cases[i].name, cases[i].verdict, verdict, rc);
            ok = ok && matched;
            g_fx_mode = 0;
            g_fx_usage_field = NULL;
            wtx_restore();
        }
        ASSERT(ok);
        PASS();
    }

_test_next:;
    return failures;
}

static int wtx_status_cases(void)
{
    int failures = wtx_status_unreadable_lock() + wtx_status_invalid_claims() +
                   wtx_status_queue_errors();
    /* ── action=status: read-only ───────────────────────────────────────────
     * Status answers from existing evidence and writes nothing, including not
     * creating the lock file it probes. */
    TEST("status: answers with no resident, no state root, and creates nothing")
    {
        struct wtx_call c;
        char root[1024];
        struct stat st;
        wtx_isolate("statusbare");
        /* A state root that does not exist yet: status must not make one. */
        (void)snprintf(root, sizeof(root), "%s/z23", g_wtx_state);
        ASSERT(wtx_rm_rf(root));
        ASSERT(stat(root, &st) != 0);
        wtx_begin(&c, "dev.agent.worker", "zcl.agent_worker.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        (void)json_push_kv_str(&c.input, "worker", "wtx");
        zcl_native_handle_dev_agent_worker(&c.request, &c.reply);
        ASSERT(wtx_ok(&c));
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "action")),
                      "status");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "worker")), "wtx");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "resident")),
                      "unknown");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "reason")),
                      "state-root-unavailable");
        /* Counts are null, never 0, when nothing could be read. */
        ASSERT(json_is_null(json_get(&c.reply.data, "queued")));
        ASSERT(json_is_null(json_get(&c.reply.data, "running")));
        ASSERT(json_is_null(json_get(&c.reply.data, "job")));
        ASSERT(json_get_bool(json_get(&c.reply.data, "read_only")) == true);
        wtx_end(&c);
        /* THE POINT: the root still does not exist. */
        ASSERT(stat(root, &st) != 0);
        wtx_restore();
        PASS();
    }

    TEST("status: a held worker.lock reads held, a free one reads free")
    {
        struct wtx_call c;
        char lockp[1200];
        struct stat st;
        int held;
        wtx_isolate("statuslock");
        /* One queue post makes the state root and the queue dir exist the
         * way a real box does, through the queue's own leaf. */
        wtx_queue_post("wtx-status-lock");
        (void)snprintf(lockp, sizeof(lockp), "%s/z23/dev/queue/worker.lock",
                       g_wtx_state);
        /* No lock file yet: free, and status must not create one. */
        ASSERT(stat(lockp, &st) != 0);
        wtx_begin(&c, "dev.agent.worker", "zcl.agent_worker.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        zcl_native_handle_dev_agent_worker(&c.request, &c.reply);
        ASSERT(wtx_ok(&c));
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "resident")),
                      "free");
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "reason")),
                      "worker-lock-absent");
        /* The queued row IS visible: the ledger is read, lockless. */
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "queued")), 1);
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "running")), 0);
        wtx_end(&c);
        ASSERT(stat(lockp, &st) != 0);

        /* Now hold it the way a live drive does. */
        held = open(lockp, O_RDWR | O_CREAT, 0600);
        ASSERT(held >= 0);
        ASSERT(flock(held, LOCK_EX) == 0);
        wtx_begin(&c, "dev.agent.worker", "zcl.agent_worker.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        zcl_native_handle_dev_agent_worker(&c.request, &c.reply);
        ASSERT(wtx_ok(&c));
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "resident")),
                      "held");
        wtx_end(&c);
        (void)flock(held, LOCK_UN);
        (void)close(held);
        /* Released: free again, so resident tracks the live holder and is
         * not a sticky flag. */
        wtx_begin(&c, "dev.agent.worker", "zcl.agent_worker.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        zcl_native_handle_dev_agent_worker(&c.request, &c.reply);
        ASSERT(wtx_ok(&c));
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "resident")),
                      "free");
        wtx_end(&c);
        wtx_restore();
        PASS();
    }

    /* A claimed job is reported only from existing evidence (running row plus
     * that run's claim.json); with the claim unreadable it stays unproven. */
    TEST("status: an active job comes from the claim, or stays unproven")
    {
        struct wtx_call c;
        const struct json_value *job;
        wtx_isolate("statusjob");
        wtx_queue_post("wtx-status-job");
        ASSERT(wtx_queue_verb("claim", NULL, NULL));
        wtx_begin(&c, "dev.agent.worker", "zcl.agent_worker.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        zcl_native_handle_dev_agent_worker(&c.request, &c.reply);
        ASSERT(wtx_ok(&c));
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "running")), 1);
        job = json_get(&c.reply.data, "job");
        ASSERT(job != NULL);
        ASSERT(job->type == JSON_OBJ);
        ASSERT_STR_EQ(json_get_str(json_get(job, "name")), "wtx-status-job");
        /* claim.json exists because claim wrote it, so the identity is
         * proven and carries the claimant the queue recorded. */
        ASSERT(json_get_bool(json_get(job, "claim_read")) == true);
        ASSERT_STR_EQ(json_get_str(json_get(job, "worker")), "wtx");
        wtx_end(&c);
        wtx_restore();
        PASS();
    }

    /* Repeated status calls change not one byte. The fingerprint is size +
     * mtime + inode over the whole state root, so a rewrite that preserved
     * length would still be caught. */
    TEST("status: repeated calls mutate zero bytes of the state root")
    {
        struct wtx_call c;
        char before[65], after[65];
        wtx_isolate("statusnomutate");
        wtx_queue_post("wtx-status-quiet");
        ASSERT(wtx_state_fingerprint(before, sizeof(before)));
        for (int i = 0; i < 12; i++) {
            wtx_begin(&c, "dev.agent.worker", "zcl.agent_worker.v1");
            (void)json_push_kv_str(&c.input, "action", "status");
            zcl_native_handle_dev_agent_worker(&c.request, &c.reply);
            ASSERT(wtx_ok(&c));
            wtx_end(&c);
        }
        ASSERT(wtx_state_fingerprint(after, sizeof(after)));
        ASSERT_STR_EQ(after, before);
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}
#endif

bool zcl_devagent_worker_test_options(const struct zcl_command_request *request);
static int wtx_option_encoding(void)
{
    int failures = 0;
    TEST("worker: identities and session boundaries refuse before claim") {
        char s48[49], s49[50], s55[56], selector129[130];
        memset(s48, 's', 48); s48[48] = '\0';
        memset(s49, 's', 49); s49[49] = '\0';
        memset(s55, 's', 55); s55[55] = '\0';
        memset(selector129, 'a', 129); selector129[129] = '\0';
        const struct {const char *worker, *session, *selector; bool ok;} cases[] = {
            {"a\"b", "s", "", false}, {"a\\u0062", "s", "", false},
            {"fixture", "a\"b", "", false}, {"fixture", "s", "a\"b", false},
            {"fixture", s48, "id:v1+fast", true},
            {"fixture", s49, "", false}, {"fixture", s55, "", false},
            {"fixture", "s", selector129, false}, {"a\xff", "s", "", false},
            {"..", "s", "", false}, {"fixture", "s", "a\\u0062", false}
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            struct wtx_call c;
            wtx_begin(&c, "dev.agent.worker", "zcl.agent_worker.v1");
            (void)json_push_kv_str(&c.input, "action", "run");
            (void)json_push_kv_str(&c.input, "worker", cases[i].worker);
            (void)json_push_kv_str(&c.input, "session", cases[i].session);
            (void)json_push_kv_str(&c.input, "model", cases[i].selector);
            ASSERT(zcl_devagent_worker_test_options(&c.request) == cases[i].ok);
            wtx_end(&c);
        }
        PASS();
    }
_test_next:;
    return failures;
}

#if !defined(_WIN32)
static bool wtx_receipt_retry(void)
{
    struct wkr_drive_opts o;
    wtx_isolate("receiptjoin");
    wtx_queue_post("wtx-join-a");
    (void)remove(g_fx_count);
    g_fx_mode = 0;
    (void)snprintf(g_fx_terminal, sizeof(g_fx_terminal), "%s", "pass");
    g_fx_rc = 0;
    g_fx_candidate = true;
    wtx_opts(&o, "wtx", "s-join");
    bool ok = zcl_devagent_worker_drive(&o, wtx_fixture_rate_limit) == 1 &&
              wtx_queue_verb("reap", NULL, NULL) &&
              wtx_receipt_join("wtx-join-a", 1);
    wtx_queue_post("wtx-join-b");
    o.max_jobs = 2;
    ok = ok && zcl_devagent_worker_drive(&o, wtx_fixture) == 2 &&
         wtx_queue_verb("reap", NULL, NULL) &&
         wtx_receipt_join("wtx-join-a", 2) &&
         wtx_receipt_join("wtx-join-b", 1) &&
         wtx_receipt_join("wtx-join-a", 1);
    wtx_restore();
    return ok;
}
#endif

#if !defined(_WIN32)
/* On a host that cannot hold the heap ceiling (macOS: setrlimit(RLIMIT_DATA)
 * is refused with EINVAL) the worker refuses every launch with a typed reason
 * instead of running the executor uncapped. The drive-through lifecycle
 * cases below need a launched executor, so such a host asserts the refusal
 * here (job taken, executor never run, outcome "no-receipt" rc=127, never a
 * pass) and skips them. Linux runs all of them. */
static int wtx_refusal_case(void)
{
    int failures = 0;
    TEST("launch refusal: no heap ceiling means no executor run, typed, never a pass")
    {
        struct wkr_drive_opts o;
        char verdict[64] = "";
        long long rc = -1;
        wtx_isolate("refused");
        wtx_queue_post("wtx-refused");
        (void)remove(g_fx_count);
        g_fx_mode = 0;
        wtx_opts(&o, "wtx", "s-refused");
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 1);
        ASSERT_EQ(wtx_count_read(), 0);
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        ASSERT(wtx_outcome("wtx-refused", verdict, sizeof(verdict), &rc));
        ASSERT_STR_EQ(verdict, "no-receipt");
        ASSERT_EQ(rc, 127);
        ASSERT(!zcl_devagent_closed_pass(verdict, rc));
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}
#endif /* !defined(_WIN32) */

static const char *wtx_field(const struct json_value *row, const char *key)
{
    const struct json_value *v = row ? json_get(row, key) : NULL;
    const char *s;
    if (!v || v->type != JSON_STR)
        return "";
    s = json_get_str(v);
    return s ? s : "";
}

static bool wtx_note_is_deferred(const struct json_value *row, const char *ref)
{
    return strcmp(wtx_field(row, "kind"), "note") == 0 &&
           strcmp(wtx_field(row, "ref"), ref) == 0 &&
           strstr(wtx_field(row, "body"), "disposition=DEFERRED\n") != NULL;
}

static int wtx_deferred_notes(const char *ref)
{
    struct wtx_call c;
    const struct json_value *arr;
    int found = 0;
    size_t i, n;
    wtx_begin(&c, "dev.agent.mail", "zcl.agent_mail.v1");
    (void)json_push_kv_str(&c.input, "action", "pull");
    (void)json_push_kv_int(&c.input, "since", 0);
    zcl_native_handle_dev_agent_mail(&c.request, &c.reply);
    arr = wtx_ok(&c) ? json_get(&c.reply.data, "rows") : NULL;
    n = arr && arr->type == JSON_ARR ? json_size(arr) : 0;
    for (i = 0; i < n; i++) {
        if (wtx_note_is_deferred(json_at(arr, i), ref))
            found++;
    }
    wtx_end(&c);
    return found;
}

static bool wtx_cursor_token(const char *agent)
{
    char path[1400], buf[4096];
    FILE *f;
    size_t n;
    (void)snprintf(path, sizeof(path), "%s/z23/dev/mail/cursor.%s", g_wtx_state,
                   agent);
    f = fopen(path, "rb");
    if (!f)
        return false;
    n = fread(buf, 1, sizeof(buf) - 1, f);
    buf[n] = '\0';
    return fclose(f) == 0 && strchr(buf, '|') != NULL;
}

#if !defined(_WIN32)
static int wtx_count_page(const struct json_value *rows, const char *ref)
{
    size_t i, n;
    int found = 0;
    n = rows && rows->type == JSON_ARR ? json_size(rows) : 0;
    for (i = 0; i < n; i++) {
        const struct json_value *row = json_at(rows, i);
        if (ref) {
            if (wtx_note_is_deferred(row, ref))
                found++;
            continue;
        }
        if (strcmp(wtx_field(row, "kind"), "note") == 0 &&
            strstr(wtx_field(row, "body"), "disposition=DEFERRED\n") != NULL)
            found++;
    }
    return found;
}

/* One mail page. *more is the leaf's truncated bit. next receives next_since. */
static int wtx_pull_deferred(const char *since, const char *ref, char *next,
                             size_t cap, bool *more)
{
    struct wtx_call c;
    const struct json_value *tr;
    const char *tok;
    int found;
    wtx_begin(&c, "dev.agent.mail", "zcl.agent_mail.v1");
    (void)json_push_kv_str(&c.input, "action", "pull");
    if (since && since[0])
        (void)json_push_kv_str(&c.input, "since", since);
    else
        (void)json_push_kv_int(&c.input, "since", 0);
    zcl_native_handle_dev_agent_mail(&c.request, &c.reply);
    if (!wtx_ok(&c)) {
        wtx_end(&c);
        return -1;
    }
    found = wtx_count_page(json_get(&c.reply.data, "rows"), ref);
    tr = json_get(&c.reply.data, "truncated");
    *more = tr && tr->type == JSON_BOOL && json_get_bool(tr);
    tok = wtx_field(&c.reply.data, "next_since");
    if ((size_t)snprintf(next, cap, "%s", tok) >= cap)
        found = -1;
    wtx_end(&c);
    return found;
}

/* Every deferred note, paging until the mailbox is exhausted. ref NULL
 * counts them all; a name counts that ref only. Stop when the page is
 * done or the resume token does not advance. */
static int wtx_deferred_total(const char *ref)
{
    char token[4096], next[4096];
    int total = 0;
    int guard = 0;
    token[0] = '\0';
    for (;;) {
        bool more = false;
        int n = wtx_pull_deferred(token, ref, next, sizeof(next), &more);
        if (n < 0)
            return -1;
        total += n;
        if (!more)
            return total;
        if (next[0] == '\0' || strcmp(next, token) == 0 || ++guard > 20000)
            return -1;
        memcpy(token, next, strlen(next) + 1);
    }
}
#endif

static bool wtx_post_directive(const char *ref, const char *body)
{
    struct wtx_call c;
    bool ok;
    wtx_begin(&c, "dev.agent.mail", "zcl.agent_mail.v1");
    (void)json_push_kv_str(&c.input, "action", "post");
    (void)json_push_kv_str(&c.input, "from", "guide");
    (void)json_push_kv_str(&c.input, "to", "wtx");
    (void)json_push_kv_str(&c.input, "kind", "directive");
    (void)json_push_kv_str(&c.input, "ref", ref);
    (void)json_push_kv_str(&c.input, "body", body);
    zcl_native_handle_dev_agent_mail(&c.request, &c.reply);
    ok = wtx_ok(&c);
    wtx_end(&c);
    return ok;
}

#if !defined(_WIN32)
static bool wtx_post_n_directives(int n)
{
    int i;
    for (i = 0; i < n; i++) {
        char ref[32];
        (void)snprintf(ref, sizeof(ref), "wtx-b%03d", i);
        if (!wtx_post_directive(ref, "backlog\n"))
            return false;
    }
    return true;
}

static void wtx_inbox_drive_opts(struct wkr_drive_opts *o, const char *session,
                                 long long deadline, long long idle_start)
{
    wtx_opts(o, "wtx", session);
    o->deadline_s = deadline;
    o->max_jobs = 0;
    o->idle_start_s = idle_start;
    o->idle_limit_s = 60;
}
#endif

static int g_wtx_late_posts;
static int g_wtx_job_posts;

static void wtx_post_job_mail(void)
{
    if (g_wtx_job_posts)
        return;
    g_wtx_job_posts = 1;
    (void)wtx_post_directive("wtx-job", "after startup\n");
}

/* One directive, posted from the empty-claim hook so it cannot be
 * present at the startup check. */
static void wtx_post_late_mail(void)
{
    struct wtx_call c;
    if (g_wtx_late_posts)
        return;
    g_wtx_late_posts = 1;
    wtx_begin(&c, "dev.agent.mail", "zcl.agent_mail.v1");
    (void)json_push_kv_str(&c.input, "action", "post");
    (void)json_push_kv_str(&c.input, "from", "guide");
    (void)json_push_kv_str(&c.input, "to", "wtx");
    (void)json_push_kv_str(&c.input, "kind", "directive");
    (void)json_push_kv_str(&c.input, "ref", "wtx-late");
    (void)json_push_kv_str(&c.input, "body", "while idle\n");
    zcl_native_handle_dev_agent_mail(&c.request, &c.reply);
    wtx_end(&c);
}

static int wtx_inbox_idle_case(void)
{
    int failures = 0;
    TEST("worker: mail that arrives while idle is deferred once") {
        struct wkr_drive_opts o;
        g_wtx_late_posts = 0;
        wtx_isolate("inbox-idle");
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        wtx_opts(&o, "wtx", "s-idle");
        o.deadline_s = 8;
        o.max_jobs = 0;
        o.idle_start_s = 1;
        o.idle_limit_s = 1;
        o.timed_idle_only = true;
        zcl_devagent_worker_test_after_empty_claim = wtx_post_late_mail;
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 0);
        zcl_devagent_worker_test_after_empty_claim = NULL;
        ASSERT_EQ(g_wtx_late_posts, 1);
        ASSERT_EQ(wtx_deferred_notes("wtx-late"), 1);
        ASSERT(wtx_cursor_token("wtx"));
        o.deadline_s = 0;
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 0);
        ASSERT_EQ(wtx_deferred_notes("wtx-late"), 1);
        wtx_restore();
        PASS();
    }
_test_next:;
    zcl_devagent_worker_test_after_empty_claim = NULL;
    wtx_restore();
    return failures;
}

#if !defined(_WIN32)
static void wtx_stop_when_late_noted(void)
{
    if (wtx_deferred_notes("wtx-late") >= 1)
        raise(SIGTERM);
}

static int wtx_inbox_wake_case(void)
{
    int failures = 0;
    TEST("worker: a mail write wakes the idle checkpoint") {
        struct wkr_drive_opts o;
        long long t0, elapsed;
        g_wtx_late_posts = 0;
        wtx_isolate("inbox-wake");
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        wtx_opts(&o, "wtx", "s-mailwake");
        o.deadline_s = 60;
        o.max_jobs = 0;
        o.idle_start_s = 30;
        o.idle_limit_s = 60;
        zcl_devagent_worker_test_after_empty_claim = wtx_post_late_mail;
        zcl_devagent_worker_test_after_inbox = wtx_stop_when_late_noted;
        t0 = (long long)platform_time_monotonic_ms();
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 0);
        elapsed = (long long)platform_time_monotonic_ms() - t0;
        zcl_devagent_worker_test_after_empty_claim = NULL;
        zcl_devagent_worker_test_after_inbox = NULL;
        ASSERT_EQ(g_wtx_late_posts, 1);
        ASSERT_EQ(wtx_deferred_notes("wtx-late"), 1);
        ASSERT(wtx_cursor_token("wtx"));
        ASSERT(elapsed < 3000);
        wtx_restore();
        PASS();
    }
_test_next:;
    zcl_devagent_worker_test_after_empty_claim = NULL;
    zcl_devagent_worker_test_after_inbox = NULL;
    wtx_restore();
    return failures;
}
#endif

static int wtx_inbox_job_case(void)
{
    int failures = 0;
    TEST("worker: a finished job checkpoints mail posted after startup") {
        struct wkr_drive_opts o;
        g_wtx_job_posts = 0;
        wtx_isolate("inbox-job");
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        wtx_queue_post("wtx-job-row");
        wtx_opts(&o, "wtx", "s-jobmail");
        o.deadline_s = 30;
        o.max_jobs = 1;
        o.idle_limit_s = 2;
        zcl_devagent_worker_test_before_step = wtx_post_job_mail;
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 1);
        zcl_devagent_worker_test_before_step = NULL;
        ASSERT_EQ(g_wtx_job_posts, 1);
        ASSERT_EQ(wtx_deferred_notes("wtx-job"), 1);
        ASSERT(wtx_cursor_token("wtx"));
        o.deadline_s = 0;
        o.max_jobs = 0;
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 0);
        ASSERT_EQ(wtx_deferred_notes("wtx-job"), 1);
        wtx_restore();
        PASS();
    }
_test_next:;
    zcl_devagent_worker_test_before_step = NULL;
    wtx_restore();
    return failures;
}

static int wtx_inbox_checkpoint_case(void)
{
    int failures = 0;
    TEST("worker: startup checkpoint defers its own mail once") {
        struct wkr_drive_opts o;
        struct wtx_call c;
        wtx_isolate("inbox");
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        wtx_begin(&c, "dev.agent.mail", "zcl.agent_mail.v1");
        (void)json_push_kv_str(&c.input, "action", "post");
        (void)json_push_kv_str(&c.input, "from", "guide");
        (void)json_push_kv_str(&c.input, "to", "wtx");
        (void)json_push_kv_str(&c.input, "kind", "directive");
        (void)json_push_kv_str(&c.input, "ref", "wtx-inbox");
        (void)json_push_kv_str(&c.input, "body", "check the inbox\n");
        zcl_native_handle_dev_agent_mail(&c.request, &c.reply);
        ASSERT(wtx_ok(&c));
        wtx_end(&c);
        wtx_opts(&o, "wtx", "s-inbox");
        o.deadline_s = 0;
        o.max_jobs = 0;
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 0);
        ASSERT_EQ(wtx_deferred_notes("wtx-inbox"), 1);
        ASSERT(wtx_cursor_token("wtx"));
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 0);
        ASSERT_EQ(wtx_deferred_notes("wtx-inbox"), 1);
        wtx_restore();
        PASS();
    }
_test_next:;
    wtx_restore();
    return failures;
}

#if !defined(_WIN32)
static int g_wtx_hook_notes;
static int g_wtx_hook_claims;
static int g_wtx_during_posts;
static int g_wtx_empty_claims;
static pid_t g_wtx_stop_pid = -1;

static void wtx_stop_reap(void)
{
    if (g_wtx_stop_pid > 0) {
        kill(g_wtx_stop_pid, SIGKILL);
        (void)waitpid(g_wtx_stop_pid, NULL, 0);
        g_wtx_stop_pid = -1;
    }
}

/* Observe the notes the startup check already stored, then stop before
 * the idle wait. The drive's own handler turns this into a clean return. */
static void wtx_stop_at_empty_claim(void)
{
    g_wtx_hook_claims++;
    g_wtx_hook_notes = wtx_deferred_total(NULL);
    raise(SIGTERM);
}

static void wtx_post_during_check(void)
{
    if (g_wtx_during_posts)
        return;
    g_wtx_during_posts = 1;
    (void)wtx_post_directive("wtx-during", "during check\n");
}

static void wtx_count_empty_claim(void)
{
    g_wtx_empty_claims++;
}

static void wtx_clear_inbox_hooks(void)
{
    zcl_devagent_worker_test_after_empty_claim = NULL;
    zcl_devagent_worker_test_after_inbox = NULL;
    zcl_devagent_worker_test_after_first_note = NULL;
    zcl_devagent_worker_test_before_step = NULL;
}

static int wtx_inbox_wide_case(void)
{
    int failures = 0;
    TEST("worker: a 4097-directive backlog is deferred before the idle wait") {
        struct wkr_drive_opts o;
        long long t0, elapsed;
        g_wtx_hook_claims = 0;
        g_wtx_hook_notes = -1;
        wtx_isolate("inbox-wide");
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        ASSERT(wtx_post_n_directives(4097));
        wtx_inbox_drive_opts(&o, "s-wide", 120, 180);
        o.idle_limit_s = 180;
        zcl_devagent_worker_test_after_empty_claim = wtx_stop_at_empty_claim;
        t0 = (long long)platform_time_monotonic_ms();
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 0);
        elapsed = (long long)platform_time_monotonic_ms() - t0;
        wtx_clear_inbox_hooks();
        ASSERT_EQ(g_wtx_hook_claims, 1);
        ASSERT_EQ(g_wtx_hook_notes, 4097);
        ASSERT(wtx_cursor_token("wtx"));
        ASSERT(elapsed < 180000);
        o.deadline_s = 0;
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 0);
        ASSERT_EQ(wtx_deferred_total(NULL), 4097);
        wtx_restore();
        PASS();
    }
_test_next:;
    wtx_clear_inbox_hooks();
    wtx_restore();
    return failures;
}

static int wtx_inbox_backlog_case(void)
{
    int failures = 0;
    TEST("worker: a 257-directive backlog is deferred before the idle wait") {
        struct wkr_drive_opts o;
        long long t0, elapsed;
        g_wtx_hook_claims = 0;
        g_wtx_hook_notes = -1;
        wtx_isolate("inbox-backlog");
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        ASSERT(wtx_post_n_directives(257));
        wtx_inbox_drive_opts(&o, "s-backlog", 25, 30);
        zcl_devagent_worker_test_after_empty_claim = wtx_stop_at_empty_claim;
        t0 = (long long)platform_time_monotonic_ms();
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 0);
        elapsed = (long long)platform_time_monotonic_ms() - t0;
        wtx_clear_inbox_hooks();
        ASSERT_EQ(g_wtx_hook_claims, 1);
        ASSERT_EQ(g_wtx_hook_notes, 257);
        ASSERT(wtx_cursor_token("wtx"));
        ASSERT(elapsed < 25000);
        o.deadline_s = 0;
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 0);
        ASSERT_EQ(wtx_deferred_total(NULL), 257);
        wtx_restore();
        PASS();
    }
_test_next:;
    wtx_clear_inbox_hooks();
    wtx_restore();
    return failures;
}

static int wtx_inbox_during_case(void)
{
    int failures = 0;
    TEST("worker: a directive posted during the inbox check is deferred before idle") {
        struct wkr_drive_opts o;
        long long t0, elapsed;
        g_wtx_hook_claims = 0;
        g_wtx_hook_notes = -1;
        g_wtx_during_posts = 0;
        wtx_isolate("inbox-during");
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        ASSERT(wtx_post_n_directives(257));
        wtx_inbox_drive_opts(&o, "s-during", 25, 30);
        zcl_devagent_worker_test_after_first_note = wtx_post_during_check;
        zcl_devagent_worker_test_after_empty_claim = wtx_stop_at_empty_claim;
        t0 = (long long)platform_time_monotonic_ms();
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 0);
        elapsed = (long long)platform_time_monotonic_ms() - t0;
        wtx_clear_inbox_hooks();
        ASSERT_EQ(g_wtx_during_posts, 1);
        ASSERT_EQ(g_wtx_hook_claims, 1);
        ASSERT_EQ(g_wtx_hook_notes, 258);
        ASSERT_EQ(wtx_deferred_total("wtx-during"), 1);
        ASSERT(wtx_cursor_token("wtx"));
        ASSERT(elapsed < 25000);
        o.deadline_s = 0;
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 0);
        ASSERT_EQ(wtx_deferred_total(NULL), 258);
        wtx_restore();
        PASS();
    }
_test_next:;
    wtx_clear_inbox_hooks();
    wtx_restore();
    return failures;
}

/* One row already in the mailbox, plus one appended after the first note
 * and before the check returns. A check that stops on the first
 * non-truncated page never sees the second row. */
static int wtx_inbox_during_short_case(void)
{
    int failures = 0;
    TEST("worker: mail appended before the inbox check returns is deferred once") {
        struct wkr_drive_opts o;
        long long t0, elapsed;
        g_wtx_hook_claims = 0;
        g_wtx_hook_notes = -1;
        g_wtx_during_posts = 0;
        wtx_isolate("inbox-during-short");
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        ASSERT(wtx_post_directive("wtx-seed", "seed\n"));
        wtx_inbox_drive_opts(&o, "s-during-short", 25, 30);
        zcl_devagent_worker_test_after_first_note = wtx_post_during_check;
        zcl_devagent_worker_test_after_empty_claim = wtx_stop_at_empty_claim;
        t0 = (long long)platform_time_monotonic_ms();
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 0);
        elapsed = (long long)platform_time_monotonic_ms() - t0;
        wtx_clear_inbox_hooks();
        ASSERT_EQ(g_wtx_during_posts, 1);
        ASSERT_EQ(g_wtx_hook_claims, 1);
        ASSERT_EQ(g_wtx_hook_notes, 2);
        ASSERT_EQ(wtx_deferred_total("wtx-during"), 1);
        ASSERT(wtx_cursor_token("wtx"));
        ASSERT(elapsed < 25000);
        o.deadline_s = 0;
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 0);
        ASSERT_EQ(wtx_deferred_total(NULL), 2);
        wtx_restore();
        PASS();
    }
_test_next:;
    wtx_clear_inbox_hooks();
    wtx_restore();
    return failures;
}

static int wtx_inbox_empty_wait_case(void)
{
    int failures = 0;
    TEST("worker: an empty inbox stays inside its first idle wait") {
        struct wkr_drive_opts o;
        long long t0, elapsed;
        void (*old)(int);
        g_wtx_empty_claims = 0;
        g_wtx_stop_pid = -1;
        wtx_isolate("inbox-empty");
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        wtx_inbox_drive_opts(&o, "s-empty", 12, 5);
        old = signal(SIGTERM, SIG_IGN);
        g_wtx_stop_pid = fork();
        ASSERT(g_wtx_stop_pid >= 0);
        if (g_wtx_stop_pid == 0) {
            sleep(3);
            kill(getppid(), SIGTERM);
            _exit(0);
        }
        zcl_devagent_worker_test_after_empty_claim = wtx_count_empty_claim;
        t0 = (long long)platform_time_monotonic_ms();
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 0);
        elapsed = (long long)platform_time_monotonic_ms() - t0;
        wtx_clear_inbox_hooks();
        wtx_stop_reap();
        (void)signal(SIGTERM, old);
        ASSERT_EQ(g_wtx_empty_claims, 1);
        ASSERT_EQ(wtx_deferred_total(NULL), 0);
        ASSERT(!wtx_cursor_token("wtx"));
        ASSERT(elapsed >= 2500);
        ASSERT(elapsed < 4500);
        wtx_restore();
        PASS();
    }
_test_next:;
    wtx_clear_inbox_hooks();
    wtx_stop_reap();
    (void)signal(SIGTERM, SIG_DFL);
    wtx_restore();
    return failures;
}
#endif

/* The drive's own presence note, read back through fleet.steer.brief.
 * sessions_active_reported counts busy work only. A waiting drive is a
 * live session whose activity is idle. */
static int g_wtx_presence_active = -1;
static char g_wtx_presence_activity[32];
static char g_wtx_presence_state[32];

static void wtx_read_presence(int *active, char *activity, size_t acap,
                              char *state, size_t scap)
{
    struct wtx_call c;
    const struct json_value *v;
    const struct json_value *arr;
    size_t i, n;
    *active = -1;
    if (acap)
        activity[0] = '\0';
    if (scap)
        state[0] = '\0';
    wtx_begin(&c, "fleet.steer.brief", "zcl.fleet_steer_brief.v1");
    (void)json_push_kv_int(&c.input, "since", 0);
    zcl_native_handle_fleet_steer_brief(&c.request, &c.reply);
    if (!wtx_ok(&c)) {
        wtx_end(&c);
        return;
    }
    v = json_get(&c.reply.data, "sessions_active_reported");
    if (v && v->type == JSON_INT)
        *active = (int)json_get_int(v);
    arr = json_get(&c.reply.data, "sessions");
    n = arr && arr->type == JSON_ARR ? json_size(arr) : 0;
    for (i = 0; i < n; i++) {
        const struct json_value *s = json_at(arr, i);
        if (strcmp(wtx_field(s, "role"), "wtx-live") != 0)
            continue;
        (void)snprintf(activity, acap, "%s", wtx_field(s, "activity"));
        (void)snprintf(state, scap, "%s", wtx_field(s, "state"));
    }
    wtx_end(&c);
}

static void wtx_observe_presence(void)
{
    wtx_read_presence(&g_wtx_presence_active, g_wtx_presence_activity,
                      sizeof(g_wtx_presence_activity), g_wtx_presence_state,
                      sizeof(g_wtx_presence_state));
}

static int wtx_presence_case(void)
{
    int failures = 0;
    TEST("worker: a drive posts presence and brief counts that worker live") {
        struct wkr_drive_opts o;
        int after = -1;
        char activity[32];
        char state[32];
        g_wtx_presence_active = -1;
        g_wtx_presence_activity[0] = '\0';
        g_wtx_presence_state[0] = '\0';
        wtx_isolate("presence-live");
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        wtx_opts(&o, "wtx-live", "s-presence");
        /* One wait past the 60s live window. The 30s floor can write a
         * fresh idle row only from the wait slices; start plus the
         * return post are two rows, and a third is the slice beat. */
        o.deadline_s = 120;
        o.max_jobs = 0;
        o.idle_start_s = 65;
        o.idle_limit_s = 65;
        o.timed_idle_only = true;
        zcl_devagent_worker_test_after_inbox = wtx_observe_presence;
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 0);
        zcl_devagent_worker_test_after_inbox = NULL;
        ASSERT_EQ(g_wtx_presence_active, 0);
        ASSERT_STR_EQ(g_wtx_presence_activity, "idle");
        ASSERT_STR_EQ(g_wtx_presence_state, "live");
        ASSERT(wtx_mail_has("presence-wtx-live", "presence.v1"));
        ASSERT(wtx_mail_has("presence-wtx-live", "phase=idle"));
        ASSERT(wtx_mail_has("presence-wtx-live", "role=wtx-live"));
        ASSERT(wtx_mail_count("presence-wtx-live", "phase=idle") >= 3);
        wtx_read_presence(&after, activity, sizeof(activity), state,
                          sizeof(state));
        ASSERT_EQ(after, 0);
        ASSERT_STR_EQ(activity, "completed");
        ASSERT(wtx_mail_has("presence-wtx-live", "phase=completed"));
        wtx_restore();
        PASS();
    }
_test_next:;
    zcl_devagent_worker_test_after_inbox = NULL;
    wtx_restore();
    return failures;
}

static void wtx_report(int failures)
{
    if (failures == 0)
        printf("test_devagent_worker: all passed\n");
    else
        printf("test_devagent_worker: %d FAILED\n", failures);
}

#if !defined(_WIN32)
static bool wtx_hold_pending(void) { return true; }
static int wtx_result_mail_recovery(void)
{
    int failures = 0;
    struct wkr_drive_opts o;
    char dir[1200], outbox[1300];
    const char *name = "wtx-mail-recovery";
    wtx_isolate("mail-recovery");
    wtx_queue_post(name);
    (void)snprintf(dir, sizeof(dir), "%s/z23/dev/mail", g_wtx_state);
    wtx_mkdir_p(dir);
    (void)snprintf(outbox, sizeof(outbox), "%s/outbox.jsonl", dir);
    TEST("worker recovers terminal result after local outbox failure") {
        ASSERT(mkdir(outbox, 0700) == 0);
        g_fx_mode = 0;
        (void)snprintf(g_fx_terminal, sizeof(g_fx_terminal), "%s", "pass");
        g_fx_rc = 0;
        g_fx_candidate = true;
        wtx_opts(&o, "wtx", "s-mail-first");
        long long jobs = zcl_devagent_worker_drive(&o, wtx_fixture);
        bool removed = rmdir(outbox) == 0;
        ASSERT(removed);
        ASSERT_EQ(jobs, 1);
        ASSERT(wtx_receipt_has(name, 1, "\"verdict\":\"pass\""));
        ASSERT(wtx_runout_has(name, 1, "result-mail-refused="));
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        for (int i = 0; i < 2; i++) {
            wtx_opts(&o, "wtx", i ? "s-mail-third" : "s-mail-second");
            zcl_devagent_worker_test_hold_pending = i ? NULL : wtx_hold_pending;
            (void)zcl_devagent_worker_drive(&o, wtx_fixture);
            zcl_devagent_worker_test_hold_pending = NULL;
            if (!i) {
                char pending[1400];
                struct stat st;
                (void)snprintf(pending, sizeof(pending), "%s/z23/dev/queue/worker-result.pending", g_wtx_state);
                ASSERT(stat(pending, &st) == 0 && S_ISREG(st.st_mode));
                ASSERT_EQ(wtx_terminal_mail_count(name), 1);
            }
            ASSERT(wtx_queue_verb("reap", NULL, NULL));
        }
        long long executions = wtx_count_read();
        long long results = wtx_terminal_mail_count(name);
        if (executions != 1 || results != 1)
            printf("mail recovery: executions=%lld terminal_results=%lld\n", executions, results);
        ASSERT_EQ(executions, 1);
        ASSERT_EQ(results, 1);
        ASSERT(wtx_mail_has(name, "terminal=pass"));
        ASSERT(wtx_mail_has(name, "gate=pass"));
        PASS();
    }
_test_next:;
    zcl_devagent_worker_test_hold_pending = NULL;
    (void)rmdir(outbox);
    wtx_restore();
    return failures;
}
static int wtx_missing_result_receipt(void)
{
    int failures = 0;
    struct wkr_drive_opts o;
    char dir[1200], outbox[1300], receipt[1400];
    const char *name = "wtx-mail-missing-receipt";
    wtx_isolate("mail-missing-receipt");
    wtx_queue_post(name);
    (void)snprintf(dir, sizeof(dir), "%s/z23/dev/mail", g_wtx_state);
    wtx_mkdir_p(dir);
    (void)snprintf(outbox, sizeof(outbox), "%s/outbox.jsonl", dir);
    (void)snprintf(receipt, sizeof(receipt), "%s/z23/dev/engine/%s/a1/receipt.json", g_wtx_state, name);
    TEST("worker never replays a pass after the matching receipt disappears") {
        ASSERT(mkdir(outbox, 0700) == 0);
        g_fx_mode = 0;
        (void)snprintf(g_fx_terminal, sizeof(g_fx_terminal), "%s", "pass");
        g_fx_rc = 0;
        g_fx_candidate = true;
        wtx_opts(&o, "wtx", "s-missing-first");
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 1);
        ASSERT(rmdir(outbox) == 0);
        ASSERT(wtx_receipt_exists(name, 1));
        ASSERT(unlink(receipt) == 0);
        wtx_opts(&o, "wtx", "s-missing-second");
        (void)zcl_devagent_worker_drive(&o, wtx_fixture);
        ASSERT_EQ(wtx_count_read(), 1);
        ASSERT(!wtx_mail_has(name, "gate=pass"));
        ASSERT(wtx_mail_has(name, "gate=no-receipt"));
        ASSERT(wtx_runout_has(name, 1, "receipt-unwritable"));
        PASS();
    }
_test_next:;
    (void)rmdir(outbox);
    wtx_restore();
    return failures;
}
static int wtx_tampered_pending_body(void)
{
    int failures = 0;
    struct wkr_drive_opts o;
    char dir[1200], outbox[1300], pending[1400], text[32768];
    const char *name = "wtx-mail-tampered";
    wtx_isolate("mail-tampered");
    wtx_queue_post(name);
    (void)snprintf(dir, sizeof(dir), "%s/z23/dev/mail", g_wtx_state);
    wtx_mkdir_p(dir);
    (void)snprintf(outbox, sizeof(outbox), "%s/outbox.jsonl", dir);
    (void)snprintf(pending, sizeof(pending), "%s/z23/dev/queue/worker-result.pending", g_wtx_state);
    TEST("worker refuses a changed pending body despite an intact receipt") {
        ASSERT(mkdir(outbox, 0700) == 0);
        g_fx_mode = 0;
        (void)snprintf(g_fx_terminal, sizeof(g_fx_terminal), "%s", "pass");
        g_fx_rc = 0;
        g_fx_candidate = true;
        wtx_opts(&o, "wtx", "s-tamper-first");
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 1);
        ASSERT(rmdir(outbox) == 0);
        ASSERT(wtx_receipt_exists(name, 1));
        ASSERT(zcl_devagent_worker_read_file(pending, text, sizeof(text)));
        char *gate = strstr(text, "gate=pass");
        ASSERT(gate != NULL);
        memcpy(gate, "gate=FAIL", 9);
        FILE *f = fopen(pending, "wb");
        ASSERT(f != NULL);
        size_t n = strlen(text);
        bool written = fwrite(text, 1, n, f) == n;
        bool closed = fclose(f) == 0;
        ASSERT(written && closed);
        wtx_opts(&o, "wtx", "s-tamper-second");
        (void)zcl_devagent_worker_drive(&o, wtx_fixture);
        ASSERT_EQ(wtx_count_read(), 1);
        ASSERT(!wtx_mail_has(name, "gate=pass"));
        ASSERT(!wtx_mail_has(name, "gate=FAIL"));
        struct stat st;
        ASSERT(stat(pending, &st) == 0 && S_ISREG(st.st_mode));
        PASS();
    }
_test_next:;
    (void)rmdir(outbox);
    wtx_restore();
    return failures;
}
#endif

#if !defined(_WIN32)
static int wtx_lifecycle_case(void)
{
    int failures = 0;
    TEST("lifecycle: drive reaps the completed job before exit")
    {
        struct wkr_drive_opts o;
        char verdict[64];
        long long rc = -1, jobs;
        /* The registry admits the new leaf's keys, ints included, so a
         * shell spelling reaches the handler. */
        struct wtx_call v;
        char why[256];
        wtx_isolate("lifecycle");
        wtx_begin(&v, "dev.agent.worker", "zcl.agent_worker.v1");
        (void)json_push_kv_str(&v.input, "action", "run");
        (void)json_push_kv_str(&v.input, "worker", "wtx");
        (void)json_push_kv_int(&v.input, "max_jobs", 1);
        (void)json_push_kv_int(&v.input, "time_cap_s", 30);
        ASSERT(v.request.spec != NULL);
        ASSERT(zcl_command_registry_input_validate(v.request.spec, &v.input,
                                                   why, sizeof(why)));
        wtx_end(&v);
        wtx_queue_post("wtx-life");
        (void)remove(g_fx_count);
        g_fx_mode = 0;
        (void)snprintf(g_fx_terminal, sizeof(g_fx_terminal), "%s", "pass");
        g_fx_rc = 0;
        g_fx_candidate = true;
        wtx_opts(&o, "wtx", "s-life");
        jobs = zcl_devagent_worker_drive(&o, wtx_fixture);
        ASSERT_EQ(jobs, 1);
        ASSERT_EQ(wtx_count_read(), 1);
        ASSERT(wtx_outcome("wtx-life", verdict, sizeof(verdict), &rc));
        ASSERT_STR_EQ(verdict, "pass");
        ASSERT_EQ(rc, 0);
        ASSERT(zcl_devagent_closed_pass(verdict, rc));
        ASSERT(wtx_mail_has("wtx-life", "gate=pass"));
        ASSERT(wtx_mail_has("wtx-life", "candidate=cand.diff"));
        ASSERT(wtx_mail_has("wtx-life", "tokens=42"));
        /* Provenance reaches the client's row whenever the shared name
         * grammar admits it. */
        ASSERT(wtx_mail_has("wtx-life", "provider=fixture"));
        ASSERT(wtx_mail_has("wtx-life", "turns=3"));
        ASSERT(wtx_mail_has("wtx-life", "command=fixture-run"));
        ASSERT(wtx_mail_has("wtx-life", "diff=cand.diff"));
        /* A repo-relative source is path-shaped, so the row carries the
         * marker and says so rather than losing the row to a refusal. */
        ASSERT(wtx_mail_has("wtx-life", "source=" WTX_ELIDED));
        ASSERT(wtx_mail_has("wtx-life", "elided=" WTX_ELIDED));
        /* The receipt is the record that keeps the exact bytes. */
        ASSERT(wtx_receipt_has("wtx-life", 1, "\"provider\":\"fixture\""));
        ASSERT(wtx_receipt_has("wtx-life", 1, "\"turns\":3"));
        ASSERT(wtx_receipt_has("wtx-life", 1, "\"command\":\"fixture-run\""));
        ASSERT(wtx_receipt_has("wtx-life", 1, "\"source\":\"fixture/src.c\""));
        ASSERT(wtx_receipt_has("wtx-life", 1, "\"diff\":\"cand.diff\""));
        bool joined = wtx_receipt_join("wtx-life", 1);
        wtx_restore();
        ASSERT(joined);
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_receipt_identity_case(void)
{
    int failures = 0;
    TEST("receipt identity follows distinct queue jobs and retry attempts")
    {
        ASSERT(wtx_receipt_retry());
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_no_resubmit_case(void)
{
    int failures = 0;
    TEST("completed work is never resubmitted")
    {
        struct wkr_drive_opts o;
        struct wtx_call c;
        wtx_isolate("noresubmit");
        wtx_queue_post("wtx-done");
        (void)remove(g_fx_count);
        g_fx_mode = 0;
        (void)snprintf(g_fx_terminal, sizeof(g_fx_terminal), "%s", "pass");
        g_fx_rc = 0;
        g_fx_candidate = true;
        wtx_opts(&o, "wtx", "s-first");
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 1);
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        /* A restarted worker with a new session finds CLAIM_COMPLETED,
         * never a fresh submission. */
        (void)remove(g_fx_count);
        wtx_opts(&o, "wtx", "s-second");
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 0);
        ASSERT_EQ(wtx_count_read(), 0);
        /* Re-post the same name: the finished ref stays finished. */
        wtx_queue_post("wtx-done");
        wtx_begin(&c, "dev.agent.queue", "zcl.agent_queue.v1");
        (void)json_push_kv_str(&c.input, "action", "claim");
        (void)json_push_kv_str(&c.input, "worker", "wtx");
        (void)json_push_kv_str(&c.input, "session", "s-third");
        zcl_native_handle_dev_agent_queue(&c.request, &c.reply);
        ASSERT(!wtx_ok(&c));
        wtx_end(&c);
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_adopt_orphan_case(void)
{
    int failures = 0;
    TEST("restart after claim adopts the un-submitted orphan once")
    {
        struct wkr_drive_opts o;
        char verdict[64];
        long long rc = -1;
        wtx_isolate("adopt");
        wtx_queue_post("wtx-orphan");
        ASSERT(wtx_queue_verb("claim", NULL, NULL));
        /* New process, new session, same queue: the orphan never
         * submitted, so it runs exactly once. */
        (void)remove(g_fx_count);
        g_fx_mode = 0;
        (void)snprintf(g_fx_terminal, sizeof(g_fx_terminal), "%s", "PASS");
        g_fx_rc = 0;
        g_fx_candidate = true;
        wtx_opts(&o, "wtx", "s-restart");
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 1);
        ASSERT_EQ(wtx_count_read(), 1);
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        ASSERT(wtx_receipt_seq_matches_claim("wtx-orphan", 1));
        ASSERT(wtx_outcome("wtx-orphan", verdict, sizeof(verdict), &rc));
        ASSERT_STR_EQ(verdict, "PASS");
        ASSERT(zcl_devagent_closed_pass(verdict, rc));
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_submitted_restart_case(void)
{
    int failures = 0;
    TEST("restart after submit crash-records and never resubmits")
    {
        struct wkr_drive_opts o;
        char verdict[64];
        long long rc = -1;
        wtx_isolate("lostsubmit");
        wtx_queue_post("wtx-lost");
        ASSERT(wtx_queue_verb("claim", NULL, NULL));
        /* The first drive submitted, then died before any receipt. */
        wtx_flip_submitted("wtx-lost", 1, true);
        (void)remove(g_fx_count);
        g_fx_mode = 0;
        (void)snprintf(g_fx_terminal, sizeof(g_fx_terminal), "%s", "pass");
        g_fx_rc = 0;
        g_fx_candidate = true;
        wtx_opts(&o, "wtx", "s-aftercrash");
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 1);
        ASSERT_EQ(wtx_count_read(), 0);
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        ASSERT(wtx_outcome("wtx-lost", verdict, sizeof(verdict), &rc));
        ASSERT_STR_EQ(verdict, "no-receipt");
        ASSERT(!zcl_devagent_closed_pass(verdict, rc));
        /* The row is settled; a further drive finds nothing to redo. */
        (void)remove(g_fx_count);
        wtx_opts(&o, "wtx", "s-later");
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 0);
        ASSERT_EQ(wtx_count_read(), 0);
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_queued_cancel_case(void)
{
    int failures = 0;
    TEST("queued cancel prevents claim")
    {
        struct wkr_drive_opts o;
        wtx_isolate("cancelq");
        wtx_queue_post("wtx-cancelled");
        ASSERT(wtx_queue_verb("cancel", "name", "wtx-cancelled"));
        (void)remove(g_fx_count);
        g_fx_mode = 0;
        (void)snprintf(g_fx_terminal, sizeof(g_fx_terminal), "%s", "pass");
        g_fx_rc = 0;
        g_fx_candidate = true;
        wtx_opts(&o, "wtx", "s-cancel");
        o.idle_limit_s = 2;
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 0);
        ASSERT_EQ(wtx_count_read(), 0);
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_queue_wake_case(void)
{
    int failures = 0;
    TEST("idle worker wakes on a queued row, not on its backoff")
    {
        struct wkr_drive_opts o;
        long long after_post_ms = -1, after_start_ms = -1;
        wtx_isolate("wake");
        (void)remove(g_fx_count);
        g_fx_mode = 0;
        (void)snprintf(g_fx_terminal, sizeof(g_fx_terminal), "%s", "pass");
        g_fx_rc = 0;
        g_fx_candidate = true;
        wtx_opts(&o, "wtx", "s-wake");
        /* A 30 s backoff: only the queue watch can claim inside 3 s. */
        o.idle_start_s = 30;
        o.idle_limit_s = 60;
        o.deadline_s = 60;
        /* The bound is on the wake (post to the executor child running):
         * the drive's own return also pays the job's fork, spawn poll and
         * result mail, which a loaded host stretches without the queue
         * watch being any slower. That total is still reported. */
        g_wtx_stamp_exec = true;
        ASSERT_EQ(wtx_drive_late_post(&o, "wtx-wake", 1500, &after_post_ms,
                                      &after_start_ms),
                  1);
        g_wtx_stamp_exec = false;
        ASSERT_EQ(wtx_count_read(), 1);
        (void)printf("    devagent_worker wake latency: %lld ms after post "
                     "(drive return %lld ms)\n",
                     g_wtx_wake_ms, after_post_ms);
        ASSERT(after_post_ms >= 0);
        ASSERT(g_wtx_wake_ms >= 0);
        ASSERT(g_wtx_wake_ms < 3000);
        /* The whole drive keeps its own bound: when it trips, the line above
         * shows whether the wake or the claim-fork-run after it was slow. */
        ASSERT(after_post_ms < 3000);
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_claim_floor_case(void)
{
    int failures = 0;
    TEST("a wake right after a failed claim waits out the one-second floor")
    {
        struct wkr_drive_opts o;
        long long after_post_ms = -1, after_start_ms = -1;
        wtx_isolate("floor");
        (void)remove(g_fx_count);
        g_fx_mode = 0;
        (void)snprintf(g_fx_terminal, sizeof(g_fx_terminal), "%s", "pass");
        g_fx_rc = 0;
        g_fx_candidate = true;
        wtx_opts(&o, "wtx", "s-floor");
        o.idle_start_s = 30;
        o.idle_limit_s = 60;
        o.deadline_s = 60;
        /* Posted 0.2 s after the empty claim: the next claim still waits
         * until 1 s after it, then happens at once. The floor runs from
         * the empty claim, which follows the drive start, so it is checked
         * from the start: a poster the host runs late cannot fake an
         * early claim. */
        ASSERT_EQ(wtx_drive_late_post(&o, "wtx-floor", 200, &after_post_ms,
                                      &after_start_ms),
                  1);
        ASSERT_EQ(wtx_count_read(), 1);
        (void)printf("    devagent_worker floor wake: %lld ms after post, "
                     "%lld ms after start\n",
                     after_post_ms, after_start_ms);
        ASSERT(after_start_ms >= 1000);
        ASSERT(after_post_ms < 2500);
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_queue_backoff_case(void)
{
    int failures = 0;
    TEST("without a queue watch the backoff still bounds the idle wait")
    {
        struct wkr_drive_opts o;
        long long after_post_ms = -1, after_start_ms = -1;
        wtx_isolate("nowatch");
        (void)remove(g_fx_count);
        g_fx_mode = 0;
        (void)snprintf(g_fx_terminal, sizeof(g_fx_terminal), "%s", "pass");
        g_fx_rc = 0;
        g_fx_candidate = true;
        wtx_opts(&o, "wtx", "s-nowatch");
        o.timed_idle_only = true;
        o.idle_start_s = 2;
        o.idle_limit_s = 4;
        /* Posted at 0.3 s: the timed path must not see it before its 2 s
         * backoff expires, and must claim it right after. The backoff runs
         * from the empty claim, so it is checked from the drive start. */
        ASSERT_EQ(wtx_drive_late_post(&o, "wtx-nowatch", 300, &after_post_ms,
                                      &after_start_ms),
                  1);
        ASSERT_EQ(wtx_count_read(), 1);
        (void)printf("    devagent_worker timed fallback: %lld ms after post, "
                     "%lld ms after start\n",
                     after_post_ms, after_start_ms);
        ASSERT(after_start_ms >= 2000);
        ASSERT(after_post_ms < 3500);
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_executor_crash_case(void)
{
    int failures = 0;
    TEST("executor crash stays incomplete")
    {
        struct wkr_drive_opts o;
        char verdict[64];
        long long rc = -1;
        wtx_isolate("crash");
        wtx_queue_post("wtx-crash");
        (void)remove(g_fx_count);
        g_fx_mode = 1;
        wtx_opts(&o, "wtx", "s-crash");
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 1);
        ASSERT_EQ(wtx_count_read(), 1);
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        ASSERT(wtx_outcome("wtx-crash", verdict, sizeof(verdict), &rc));
        ASSERT_STR_EQ(verdict, "no-receipt");
        ASSERT(!zcl_devagent_closed_pass(verdict, rc));
        ASSERT(wtx_mail_has("wtx-crash", "terminal=crashed"));
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_model_completed_case(void)
{
    int failures = 0;
    TEST("model completed is never upgraded to pass")
    {
        struct wkr_drive_opts o;
        char verdict[64];
        long long rc = -1;
        wtx_isolate("noupgrade");
        wtx_queue_post("wtx-completed");
        (void)remove(g_fx_count);
        g_fx_mode = 0;
        (void)snprintf(g_fx_terminal, sizeof(g_fx_terminal), "%s",
                       "completed");
        g_fx_rc = 0;
        g_fx_candidate = true;
        wtx_opts(&o, "wtx", "s-completed");
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 1);
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        ASSERT(wtx_outcome("wtx-completed", verdict, sizeof(verdict), &rc));
        ASSERT_STR_EQ(verdict, "gate-refused");
        ASSERT(!zcl_devagent_closed_pass(verdict, rc));
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_wall_cap_case(void)
{
    int failures = 0;
    TEST("wall cap kills a hung executor, incomplete")
    {
        struct wkr_drive_opts o;
        char verdict[64];
        long long rc = -1;
        wtx_isolate("timeout");
        wtx_queue_post("wtx-hung");
        (void)remove(g_fx_count);
        g_fx_mode = 2;
        wtx_opts(&o, "wtx", "s-hung");
        o.time_cap_s = 2;
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 1);
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        ASSERT(wtx_outcome("wtx-hung", verdict, sizeof(verdict), &rc));
        ASSERT_STR_EQ(verdict, "no-receipt");
        ASSERT(!zcl_devagent_closed_pass(verdict, rc));
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_no_executor_case(void)
{
    int failures = 0;
    TEST("no executor wired means no run, row untouched")
    {
        struct wkr_drive_opts o;
        struct wtx_call c;
        const struct json_value *arr;
        bool still_running = false;
        size_t n, i;
        wtx_isolate("noseam");
        wtx_queue_post("wtx-seam");
        wtx_opts(&o, "wtx", "s-seam");
        ASSERT_EQ(zcl_devagent_worker_drive(
                      &o, zcl_devagent_worker_no_executor),
                  0);
        /* The claim was adopted but refused at the seam: still running,
         * no receipt, ready for C's adapter. */
        wtx_begin(&c, "dev.agent.queue", "zcl.agent_queue.v1");
        (void)json_push_kv_str(&c.input, "action", "status");
        (void)json_push_kv_bool(&c.input, "json", true);
        zcl_native_handle_dev_agent_queue(&c.request, &c.reply);
        ASSERT(wtx_ok(&c));
        arr = json_get(&c.reply.data, "running");
        if (arr && arr->type == JSON_ARR) {
            n = json_size(arr);
            for (i = 0; i < n; i++) {
                const struct json_value *r = json_at(arr, i);
                const struct json_value *v;
                if (!r || r->type != JSON_OBJ)
                    continue;
                v = json_get(r, "name");
                if (v && v->type == JSON_STR && json_get_str(v) &&
                    strcmp(json_get_str(v), "wtx-seam") == 0)
                    still_running = true;
            }
        }
        wtx_end(&c);
        ASSERT(still_running);
        /* Claim input refuses a bad worker spelling. */
        wtx_begin(&c, "dev.agent.queue", "zcl.agent_queue.v1");
        (void)json_push_kv_str(&c.input, "action", "claim");
        (void)json_push_kv_str(&c.input, "worker", "bad worker!");
        (void)json_push_kv_str(&c.input, "session", "s1");
        zcl_native_handle_dev_agent_queue(&c.request, &c.reply);
        ASSERT(!wtx_ok(&c));
        wtx_end(&c);
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_absolute_candidate_case(void)
{
    int failures = 0;
    TEST("result mail survives an absolute-path candidate")
    {
        char body[4096];
        ASSERT(wtx_hostile_run("mabs", "wtx-abs", "/etc/passwd", body,
                               sizeof(body)));
        ASSERT(wtx_elided_ok(body, "wtx-abs", "/etc/passwd"));
        /* The gate verdict and the rc still reach the client. */
        ASSERT(strstr(body, "gate=gate-refused\n") != NULL);
        ASSERT(strstr(body, "rc=1\n") != NULL);
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_climbing_candidate_case(void)
{
    int failures = 0;
    TEST("result mail survives a climbing candidate")
    {
        char body[4096];
        ASSERT(wtx_hostile_run("mclimb", "wtx-climb", "cand/../../out.diff",
                               body, sizeof(body)));
        ASSERT(wtx_elided_ok(body, "wtx-climb", ".."));
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_home_candidate_case(void)
{
    int failures = 0;
    TEST("result mail survives a home-prefixed candidate")
    {
        char body[4096];
        ASSERT(wtx_hostile_run("mhome", "wtx-home", "~/keys.diff", body,
                               sizeof(body)));
        ASSERT(wtx_elided_ok(body, "wtx-home", "~/"));
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_drive_candidate_case(void)
{
    int failures = 0;
    TEST("result mail survives a drive-prefixed candidate")
    {
        char body[4096];
        ASSERT(wtx_hostile_run("mdrive", "wtx-drive", "C:/work/cand.diff",
                               body, sizeof(body)));
        ASSERT(wtx_elided_ok(body, "wtx-drive", "C:/"));
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_newline_candidate_case(void)
{
    int failures = 0;
    TEST("result mail survives a newline candidate, no forged line")
    {
        char body[4096];
        /* A body-structure attack, not a path: the mail leaf admits this
         * one, so only the safe-shape check keeps the forged key=value
         * line out of the row other code parses. */
        ASSERT(wtx_hostile_run("mline", "wtx-line", "cand\ninjected=1", body,
                               sizeof(body)));
        ASSERT(wtx_elided_ok(body, "wtx-line", "injected=1"));
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_carriage_return_candidate_case(void)
{
    int failures = 0;
    TEST("result mail survives a carriage-return candidate")
    {
        char body[4096];
        /* A bare CR is the other half of the line terminator, and a
         * reader that splits on CR as well as LF sees the same forged
         * key=value line an LF would have made. The allowlist excludes
         * it by construction, which is an argument; this is the
         * evidence, and it is what keeps the exclusion from being
         * deleted by someone who only sees the LF case. */
        ASSERT(wtx_hostile_run("mcr", "wtx-cr", "cand\rinjected=1", body,
                               sizeof(body)));
        ASSERT(wtx_elided_ok(body, "wtx-cr", "injected=1"));
        /* The gate verdict and the rc still reach the client. */
        ASSERT(strstr(body, "gate=gate-refused\n") != NULL);
        ASSERT(strstr(body, "rc=1\n") != NULL);
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_crlf_candidate_case(void)
{
    int failures = 0;
    TEST("result mail survives a CRLF candidate")
    {
        char body[4096];
        /* CR and LF together, the terminator every line-oriented reader
         * agrees on. Proven separately from either byte alone: a check
         * that rejected only the first character of a pair would still
         * pass both single-byte cases. */
        ASSERT(wtx_hostile_run("mcrlf", "wtx-crlf", "cand\r\ninjected=1",
                               body, sizeof(body)));
        ASSERT(wtx_elided_ok(body, "wtx-crlf", "injected=1"));
        ASSERT(strstr(body, "gate=gate-refused\n") != NULL);
        ASSERT(strstr(body, "rc=1\n") != NULL);
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_oversized_candidate_case(void)
{
    int failures = 0;
    TEST("an oversized candidate cannot cancel the row")
    {
        char body[4096], huge[256];
        size_t k;
        /* Over the grammar's bound, clean charset: a field too wide for
         * the row is elided like any other unsafe one, so it can neither
         * overflow the body nor take the row down with it. */
        for (k = 0; k + 1 < sizeof(huge); k++)
            huge[k] = 'a';
        huge[sizeof(huge) - 1] = '\0';
        ASSERT(wtx_hostile_run("mbig", "wtx-big", huge, body,
                               sizeof(body)));
        ASSERT(strstr(body, "ref=wtx-big\n") != NULL);
        ASSERT(strstr(body, "candidate=" WTX_ELIDED "\n") != NULL);
        ASSERT(strstr(body, "elided=" WTX_ELIDED "\n") != NULL);
        ASSERT(strstr(body, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == NULL);
        /* The verdict and the rc the client came for are still there. */
        ASSERT(strstr(body, "gate=gate-refused\n") != NULL);
        ASSERT(strstr(body, "rc=1\n") != NULL);
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_exact_result_mail_case(void)
{
    int failures = 0;
    TEST("a well-formed row keeps the byte-exact format")
    {
        struct wkr_drive_opts o;
        char body[4096];
        const char *expect =
            "ref=wtx-exact\nworker=wtx\nsession=s-exact\nmodel=\n"
            "attempt=1\nprovider=fixture\nturns=3\ncommand=fixture-run\n"
            "source=" WTX_ELIDED "\ndiff=cand.diff\n"
            "terminal=pass\ncandidate=cand.diff\ngate=pass\n"
            "rc=0\ntokens=42\nwall_ms=";
        const char *tail;
        size_t k = 0;
        wtx_isolate("mexact");
        wtx_queue_post("wtx-exact");
        (void)remove(g_fx_count);
        g_fx_mode = 0;
        (void)snprintf(g_fx_terminal, sizeof(g_fx_terminal), "%s", "pass");
        g_fx_rc = 0;
        g_fx_candidate = true;
        wtx_opts(&o, "wtx", "s-exact");
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 1);
        ASSERT(wtx_mail_body("wtx-exact", body, sizeof(body)));
        /* Other code parses these lines: the safe path adds nothing and
         * moves nothing. Only wall_ms is a measured number, and the
         * elided line closes the row because the fixture's source is the
         * path-shaped value the grammar cannot carry. */
        ASSERT(strncmp(body, expect, strlen(expect)) == 0);
        tail = body + strlen(expect);
        while (tail[k] >= '0' && tail[k] <= '9')
            k++;
        ASSERT(k > 0);
        ASSERT_STR_EQ(tail + k, "\nelided=" WTX_ELIDED "\n");
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_refused_result_mail_case(void)
{
    int failures = 0;
    TEST("a refused result post is recorded, never silent")
    {
        char body[4096];
        /* A candidate the safe shape admits but the mail leaf refuses on
         * its own admission rule. The row is lost; the loss is not. */
        ASSERT(!wtx_hostile_run("mrefused", "wtx-refused", "privkey", body,
                                sizeof(body)));
        ASSERT(!wtx_mail_has("wtx-refused", "ref=wtx-refused"));
        ASSERT(wtx_runout_has("wtx-refused", 1, "result-mail-refused="));
        ASSERT(wtx_runout_has("wtx-refused", 1, "MAIL_REFUSED_KEY"));
        /* The outcome row keeps its rc and its evidence. */
        ASSERT(wtx_runout_has("wtx-refused", 1, "rc=1\n"));
        ASSERT(wtx_runout_has("wtx-refused", 1, "fixture receipt"));
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_brief_fits_case(void)
{
    int failures = 0;
    TEST("a brief that fits reaches the executor whole")
    {
        struct wkr_drive_opts o;
        wtx_isolate("briefok");
        ASSERT(wtx_post_brief("wtx-brief-ok", 2000, "BRIEF-TAIL-OK\n"));
        (void)remove(g_fx_count);
        g_fx_mode = 0;
        (void)snprintf(g_fx_terminal, sizeof(g_fx_terminal), "%s", "pass");
        g_fx_rc = 0;
        g_fx_candidate = true;
        wtx_opts(&o, "wtx", "s-briefok");
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 1);
        ASSERT_EQ(wtx_count_read(), 1);
        ASSERT(wtx_task_has("name=wtx-brief-ok\n"));
        ASSERT(wtx_task_has("BRIEF-TAIL-OK\n"));
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_brief_too_large_case(void)
{
    int failures = 0;
    TEST("a brief that does not fit refuses by name, never runs truncated")
    {
        struct wkr_drive_opts o;
        char verdict[64];
        long long rc = -1;
        wtx_isolate("briefbig");
        /* Inside the 32 KiB read cap, over the 8 KiB task: the whole brief
         * reaches the executor. */
        ASSERT(wtx_post_brief("wtx-brief-big", 12000, "BRIEF-TAIL-BIG\n"));
        (void)remove(g_fx_count);
        g_fx_mode = 0;
        (void)snprintf(g_fx_terminal, sizeof(g_fx_terminal), "%s", "pass");
        g_fx_rc = 0;
        g_fx_candidate = true;
        wtx_opts(&o, "wtx", "s-briefbig");
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 1);
        ASSERT_EQ(wtx_count_read(), 0);
        ASSERT(wtx_runout_has("wtx-brief-big", 1, "brief-too-large"));
        ASSERT(!wtx_receipt_exists("wtx-brief-big", 1));
        ASSERT(wtx_mail_has("wtx-brief-big", "terminal=brief-too-large"));
        ASSERT(!wtx_mail_has("wtx-brief-big", "gate=pass"));
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        ASSERT(wtx_outcome("wtx-brief-big", verdict, sizeof(verdict), &rc));
        ASSERT_STR_EQ(verdict, "no-receipt");
        ASSERT(!zcl_devagent_closed_pass(verdict, rc));
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_brief_over_read_cap_case(void)
{
    int failures = 0;
    TEST("a brief over the read cap refuses by name too")
    {
        struct wkr_drive_opts o;
        wtx_isolate("briefhuge");
        ASSERT(wtx_post_brief("wtx-brief-huge", 40000, "BRIEF-TAIL-HUGE\n"));
        (void)remove(g_fx_count);
        g_fx_mode = 0;
        (void)snprintf(g_fx_terminal, sizeof(g_fx_terminal), "%s", "pass");
        g_fx_rc = 0;
        g_fx_candidate = true;
        wtx_opts(&o, "wtx", "s-briefhuge");
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 1);
        ASSERT_EQ(wtx_count_read(), 0);
        ASSERT(wtx_runout_has("wtx-brief-huge", 1, "brief-too-large"));
        ASSERT(!wtx_mail_has("wtx-brief-huge", "gate=pass"));
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_wide_candidate_case(void)
{
    int failures = 0;
    TEST("a wide control-byte candidate still gets its receipt")
    {
        struct wkr_drive_opts o;
        char verdict[64];
        long long rc = -1;
        size_t k;
        wtx_isolate("widecand");
        wtx_queue_post("wtx-wide");
        (void)remove(g_fx_count);
        /* 191 bytes, every one escaping to six: a legal file name whose
         * JSON form is 1146 bytes. */
        for (k = 0; k < 191; k++)
            g_fx_cand_raw[k] = (char)0x01;
        g_fx_cand_raw[191] = '\0';
        g_fx_mode = 4;
        wtx_opts(&o, "wtx", "s-wide");
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 1);
        ASSERT(wtx_receipt_exists("wtx-wide", 1));
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        ASSERT(wtx_outcome("wtx-wide", verdict, sizeof(verdict), &rc));
        ASSERT_STR_EQ(verdict, "pass");
        ASSERT_EQ(rc, 0);
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_unwritable_receipt_case(void)
{
    int failures = 0;
    TEST("an unwritable receipt records unknown and sends no pass mail")
    {
        struct wkr_drive_opts o;
        char verdict[64];
        long long rc = -1;
        wtx_isolate("noreceipt");
        wtx_queue_post("wtx-noreceipt");
        (void)remove(g_fx_count);
        g_fx_mode = 0;
        (void)snprintf(g_fx_terminal, sizeof(g_fx_terminal), "%s", "pass");
        g_fx_rc = 0;
        g_fx_candidate = true;
        g_fx_block_receipt = true;
        wtx_opts(&o, "wtx", "s-noreceipt");
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 1);
        g_fx_block_receipt = false;
        ASSERT(!wtx_receipt_exists("wtx-noreceipt", 1));
        ASSERT(wtx_runout_has("wtx-noreceipt", 1, "receipt-unwritable"));
        ASSERT(!wtx_runout_has("wtx-noreceipt", 1, "rc=0\n"));
        ASSERT(!wtx_mail_has("wtx-noreceipt", "gate=pass"));
        ASSERT(wtx_mail_has("wtx-noreceipt", "terminal=receipt-unwritable"));
        ASSERT(wtx_outcome("wtx-noreceipt", verdict, sizeof(verdict), &rc));
        ASSERT_STR_EQ(verdict, "unknown");
        ASSERT(!zcl_devagent_closed_pass(verdict, rc));
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_reap_dead_claimant_case(void)
{
    int failures = 0;
    TEST("reap requeues an artifact-free row whose claimant died")
    {
        wtx_isolate("reapdead");
        wtx_queue_post("wtx-deadclaim");
        ASSERT(wtx_claim_then_die("wtx-deadclaim"));
        ASSERT(wtx_status_lists("running", "wtx-deadclaim"));
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        ASSERT(!wtx_status_lists("running", "wtx-deadclaim"));
        ASSERT(wtx_status_lists("queued", "wtx-deadclaim"));
        /* Queued again, so cancel is no longer refused. */
        ASSERT(wtx_queue_verb("cancel", "name", "wtx-deadclaim"));
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_reap_live_claimant_case(void)
{
    int failures = 0;
    TEST("reap never touches an artifact-free row whose claimant lives")
    {
        char path[4096];
        wtx_isolate("reapalive");
        wtx_queue_post("wtx-liveclaim");
        /* Claimed by this very process, which is alive. */
        ASSERT(wtx_queue_verb("claim", NULL, NULL));
        (void)snprintf(path, sizeof(path),
                       "%s/z23/dev/engine/wtx-liveclaim/a1/claim.json",
                       g_wtx_state);
        ASSERT(remove(path) == 0);
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        ASSERT(wtx_status_lists("running", "wtx-liveclaim"));
        ASSERT(!wtx_status_lists("queued", "wtx-liveclaim"));
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_reap_reused_pid_case(void)
{
    int failures = 0;
    TEST("reap treats a reused claimant pid as dead")
    {
        char path[4096];
        wtx_isolate("reapreuse");
        wtx_queue_post("wtx-reuse");
        ASSERT(wtx_queue_verb("claim", NULL, NULL));
        (void)snprintf(path, sizeof(path),
                       "%s/z23/dev/engine/wtx-reuse/a1/claim.json",
                       g_wtx_state);
        ASSERT(remove(path) == 0);
        /* Same pid, different birth: not the process that claimed. */
        ASSERT(wtx_forge_owner_start("1"));
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        ASSERT(wtx_status_lists("queued", "wtx-reuse"));
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_reap_with_artifact_case(void)
{
    int failures = 0;
    TEST("reap leaves a dead claimant's row alone once an artifact exists")
    {
        struct wkr_drive_opts o;
        wtx_isolate("reapartifact");
        wtx_queue_post("wtx-artifact");
        ASSERT(wtx_claim_then_die("wtx-artifact"));
        {
            /* Put the claim identity back: adoption, not requeue, owns a
             * row that got as far as its first artifact. */
            char path[4096];
            FILE *f;
            (void)snprintf(path, sizeof(path),
                           "%s/z23/dev/engine/wtx-artifact/a1/claim.json",
                           g_wtx_state);
            f = fopen(path, "wb");
            ASSERT(f != NULL);
            (void)fputs("{\"name\":\"wtx-artifact\",\"attempt\":1,"
                        "\"submitted\":true}\n", f);
            (void)fclose(f);
        }
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        ASSERT(wtx_status_lists("running", "wtx-artifact"));
        /* The submitted claim crash-records; it is never rerun. */
        (void)remove(g_fx_count);
        g_fx_mode = 0;
        wtx_opts(&o, "wtx", "s-artifact");
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 1);
        ASSERT_EQ(wtx_count_read(), 0);
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}
#endif /* !defined(_WIN32) */

#if !defined(_WIN32)
/* The cancel and external-group cases, in their own function so the suite
 * entry stays under the complexity cap. Returns the failure count. */
static int wtx_cancel_and_group_cases(void)
{
    int failures = 0;
    TEST("executor cooperative cancel stays an explicit non-PASS")
    {
        struct wkr_drive_opts o;
        char verdict[64];
        long long rc = -1;
        wtx_isolate("coopcancel");
        wtx_queue_post("wtx-coop");
        (void)remove(g_fx_count);
        g_fx_mode = 0;
        (void)snprintf(g_fx_terminal, sizeof(g_fx_terminal), "%s",
                       "cancelled");
        g_fx_rc = 0;
        g_fx_candidate = true;
        wtx_opts(&o, "wtx", "s-coop");
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 1);
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        ASSERT(wtx_outcome("wtx-coop", verdict, sizeof(verdict), &rc));
        ASSERT_STR_EQ(verdict, "cancelled");
        ASSERT(!zcl_devagent_closed_pass(verdict, rc));
        ASSERT(wtx_mail_has("wtx-coop", "terminal=cancelled"));
        ASSERT(wtx_mail_has("wtx-coop", "gate=cancelled"));
        wtx_restore();
        PASS();
    }

    TEST("operator SIGTERM maps a running job to explicit cancelled")
    {
        struct wkr_drive_opts o;
        char verdict[64];
        long long rc = -1;
        pid_t killer;
        int st = 0;
        wtx_isolate("sigterm");
        wtx_queue_post("wtx-term");
        (void)fflush(NULL);
        killer = fork();
        ASSERT(killer >= 0);
        if (killer == 0) {
            (void)sleep(2);
            (void)kill(getppid(), SIGTERM);
            _exit(0);
        }
        (void)remove(g_fx_count);
        g_fx_mode = 2;
        wtx_opts(&o, "wtx", "s-term");
        o.time_cap_s = 60;
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 1);
        (void)waitpid(killer, &st, 0);
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        ASSERT(wtx_outcome("wtx-term", verdict, sizeof(verdict), &rc));
        /* The operator asked for the stop, so the run has a receipt and a
         * named word instead of the ambiguity of a missing file. */
        ASSERT(wtx_receipt_exists("wtx-term", 1));
        ASSERT_STR_EQ(verdict, "cancelled");
        ASSERT_EQ(rc, 130);
        ASSERT(!zcl_devagent_closed_pass(verdict, rc));
        ASSERT(wtx_mail_has("wtx-term", "terminal=cancelled"));
        wtx_restore();
        PASS();
    }

    TEST("a file kind cannot pass without its own test group passing")
    {
        struct wkr_drive_opts o;
        struct wtx_call c;
        char verdict[64], brief[1024], dir[1024];
        FILE *f;
        long long rc = -1;
        wtx_isolate("extgate");
        /* A brief must sit inside the checkout or the state root
         * (<state>/z23/dev), so the fixture writes it there. */
        (void)snprintf(dir, sizeof(dir), "%s/z23/dev", g_wtx_state);
        wtx_mkdir_p(dir);
        (void)snprintf(brief, sizeof(brief), "%s/brief.txt", dir);
        f = fopen(brief, "wb");
        ASSERT(f != NULL);
        if (f) {
            (void)fwrite("fix the bogus group\n", 1, 20, f);
            (void)fclose(f);
        }
        wtx_begin(&c, "dev.agent.queue", "zcl.agent_queue.v1");
        (void)json_push_kv_str(&c.input, "action", "post");
        (void)json_push_kv_str(&c.input, "kind", "file");
        (void)json_push_kv_str(&c.input, "name", "wtx-extgate");
        (void)json_push_kv_str(&c.input, "group", "wtx-bogus-group");
        (void)json_push_kv_str(&c.input, "path", "docs/README.md");
        (void)json_push_kv_str(&c.input, "brief", brief);
        zcl_native_handle_dev_agent_queue(&c.request, &c.reply);
        ASSERT(wtx_ok(&c));
        wtx_end(&c);
        wtx_authority_stage("wtx-extgate");
        (void)remove(g_fx_count);
        g_fx_mode = 0;
        (void)snprintf(g_fx_terminal, sizeof(g_fx_terminal), "%s", "pass");
        g_fx_rc = 0;
        g_fx_candidate = true;
        wtx_opts(&o, "wtx", "s-extgate");
        o.time_cap_s = 120;
        /* The executor's own PASS word and a real artifact are not enough:
         * the named group has to pass right now, and this one does not
         * exist, so the gate refuses. */
        ASSERT_EQ(zcl_devagent_worker_drive(&o, wtx_fixture), 1);
        ASSERT_EQ(wtx_count_read(), 1);
        ASSERT(wtx_queue_verb("reap", NULL, NULL));
        ASSERT(wtx_outcome("wtx-extgate", verdict, sizeof(verdict), &rc));
        ASSERT_STR_EQ(verdict, "gate-refused");
        ASSERT(!zcl_devagent_closed_pass(verdict, rc));
        ASSERT(wtx_runout_has("wtx-extgate", 1, "gate group=wtx-bogus-group"));
        wtx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

/* Direct ENGINE_WIRE_LOCAL_CLI dispatch. A compiled stub stands in for
 * codex/kimi/grok/claude. It records argv[0..], cwd and whether
 * OPENAI_API_KEY was inherited. PATH contains only that stub, so an
 * absent muse-engine cannot find `muse` and cannot fall through to a
 * real host. */
static const char k_wtx_stub_src[] =
    "#include <stdio.h>\n"
    "#include <stdlib.h>\n"
    "#include <unistd.h>\n"
    "int main(int argc, char **argv) {\n"
    "  const char *rec = getenv(\"Z23_WTX_STUB\");\n"
    "  FILE *f; char cwd[4096]; int i;\n"
    "  if (!rec) return 2;\n"
    "  f = fopen(rec, \"ab\");\n"
    "  if (!f) return 3;\n"
    "  fputs(\"BEGIN\\n\", f);\n"
    "  if (getcwd(cwd, sizeof cwd)) fprintf(f, \"cwd=%s\\n\", cwd);\n"
    "  fprintf(f, \"key=%s\\n\", getenv(\"OPENAI_API_KEY\") ? \"SET\" : \"UNSET\");\n"
    "  fprintf(f, \"argc=%d\\n\", argc);\n"
    "  for (i = 0; i < argc; i++) fprintf(f, \"arg=%s\\n\", argv[i]);\n"
    "  fputs(\"END\\n\", f);\n"
    "  if (fclose(f) != 0) return 4;\n"
    "  fputs(\"stub-ok\\n\", stdout);\n"
    "  return 0;\n"
    "}\n";

static bool wtx_cli_load(const char *path, char *out, size_t cap)
{
    FILE *f;
    size_t n;
    if (!out || cap == 0)
        return false;
    out[0] = '\0';
    f = fopen(path, "rb");
    if (!f)
        return false;
    n = fread(out, 1, cap - 1, f);
    out[n] = '\0';
    return fclose(f) == 0;
}

static char g_wtx_cli_bindir[700];

static bool wtx_cli_arg(const char *text, const char *arg)
{
    char line[900];
    if (!text || !arg)
        return false;
    if (snprintf(line, sizeof(line), "\narg=%s\n", arg) >= (int)sizeof(line))
        return false;
    return strstr(text, line) != NULL;
}

static bool wtx_cli_image(const char *text, const char *name)
{
    char expect[800];
    if (!name ||
        snprintf(expect, sizeof(expect), "%s/%s", g_wtx_cli_bindir, name) >=
            (int)sizeof(expect))
        return false;
    return wtx_cli_arg(text, expect);
}

static bool wtx_cli_field(const char *text, const char *key, char *out,
                          size_t cap)
{
    char pat[80];
    const char *p;
    const char *eol;
    size_t n;
    if (!text || !key || !out || cap == 0)
        return false;
    if (snprintf(pat, sizeof(pat), "\n%s=", key) >= (int)sizeof(pat))
        return false;
    p = strstr(text, pat);
    if (!p)
        return false;
    p += strlen(pat);
    eol = strchr(p, '\n');
    if (!eol)
        return false;
    n = (size_t)(eol - p);
    if (n >= cap)
        return false;
    memcpy(out, p, n);
    out[n] = '\0';
    return true;
}

static bool wtx_cli_physical(const char *path, char *out, size_t cap)
{
    char resolved[4096];
    if (!path || !realpath(path, resolved))
        return false;
    return snprintf(out, cap, "%s", resolved) < (int)cap;
}

static void wtx_cli_blank(const char *path)
{
    FILE *f = fopen(path, "wb");
    if (f)
        (void)fclose(f);
}

static bool wtx_cli_fill(struct wkr_job *job, const char *rundir,
                         const char *workspace, const char *engine,
                         const char *model, const char *prompt)
{
    int n;
    memset(job, 0, sizeof(*job));
    if (snprintf(job->rundir, sizeof(job->rundir), "%s", rundir) >=
        (int)sizeof(job->rundir))
        return false;
    if (snprintf(job->name, sizeof(job->name), "wtxcli") >=
        (int)sizeof(job->name))
        return false;
    job->attempt = 1;
    job->seq = 1;
    job->token_cap = 1000;
    job->time_cap_s = 30;
    if (model &&
        snprintf(job->model, sizeof(job->model), "%s", model) >=
            (int)sizeof(job->model))
        return false;
    if (engine && engine[0])
        n = snprintf(job->task, sizeof(job->task),
                     "muse-workspace: %s\n"
                     "muse-scope: src/\n"
                     "muse-gate: hex_codec\n"
                     "muse-engine: %s\n"
                     "\n%s\n",
                     workspace, engine, prompt);
    else
        n = snprintf(job->task, sizeof(job->task),
                     "muse-workspace: %s\n"
                     "muse-scope: src/\n"
                     "muse-gate: hex_codec\n"
                     "\n%s\n",
                     workspace, prompt);
    return n > 0 && (size_t)n < sizeof(job->task);
}

static bool wtx_cli_task(struct wkr_job *job, const char *rundir,
                         const char *task)
{
    memset(job, 0, sizeof(*job));
    if (snprintf(job->rundir, sizeof(job->rundir), "%s", rundir) >=
            (int)sizeof(job->rundir) ||
        snprintf(job->name, sizeof(job->name), "wtxcli") >=
            (int)sizeof(job->name) ||
        snprintf(job->model, sizeof(job->model), "gpt-6.2-sol") >=
            (int)sizeof(job->model) ||
        snprintf(job->task, sizeof(job->task), "%s", task) >=
            (int)sizeof(job->task))
        return false;
    job->attempt = 1;
    job->seq = 1;
    job->token_cap = 1000;
    job->time_cap_s = 30;
    return task[0] != '\0';
}

static bool wtx_cli_decoy(const char *dir, const char *name)
{
    char path[800];
    FILE *f;
    const char body[] =
        "#!/bin/sh\nprintf 'HIJACK\\n' >> \"$Z23_WTX_STUB\"\nexit 0\n";
    if (snprintf(path, sizeof(path), "%s/%s", dir, name) >= (int)sizeof(path))
        return false;
    f = fopen(path, "wb");
    if (!f)
        return false;
    if (fwrite(body, 1, sizeof(body) - 1, f) != sizeof(body) - 1) {
        (void)fclose(f);
        return false;
    }
    return fclose(f) == 0 && chmod(path, 0700) == 0;
}

static bool wtx_cli_output(const char *rundir, const char *needle)
{
    char path[4200], text[256];
    if (snprintf(path, sizeof(path), "%s/cli-output.txt", rundir) >=
        (int)sizeof(path))
        return false;
    return wtx_cli_load(path, text, sizeof(text)) &&
        strstr(text, needle) != NULL;
}

static bool wtx_cli_link(const char *dir, const char *name)
{
    char path[700];
    if (snprintf(path, sizeof(path), "%s/%s", dir, name) >= (int)sizeof(path))
        return false;
    if (symlink("stub", path) == 0)
        return true;
    return errno == EEXIST;
}

static bool wtx_cli_compile(const char *src, const char *stub, char *err,
                            size_t errcap)
{
    FILE *f = fopen(src, "wb");
    const char *cc_argv[] = {"cc", "-O2", "-o", NULL, NULL, NULL};
    if (!f)
        return false;
    if (fwrite(k_wtx_stub_src, 1, sizeof(k_wtx_stub_src) - 1, f) !=
        sizeof(k_wtx_stub_src) - 1) {
        (void)fclose(f);
        return false;
    }
    if (fclose(f) != 0)
        return false;
    cc_argv[3] = stub;
    cc_argv[4] = src;
    err[0] = '\0';
    return zcl_spawn_capture((const char *const *)cc_argv, err, errcap,
                             30000) == 0;
}

static bool wtx_cli_programs(const char *bindir)
{
    return wtx_cli_link(bindir, "codex") && wtx_cli_link(bindir, "kimi") &&
           wtx_cli_link(bindir, "grok") && wtx_cli_link(bindir, "claude");
}

static bool wtx_cli_arm(const char *bindir, const char *src, const char *stub,
                        const char *ws, const char *rec, char *physical,
                        size_t physical_cap, char *cc_out, size_t cc_cap)
{
    if (mkdir(bindir, 0700) != 0 || mkdir(ws, 0700) != 0)
        return false;
    if (!wtx_cli_physical(ws, physical, physical_cap))
        return false;
    if (!wtx_cli_compile(src, stub, cc_out, cc_cap))
        return false;
    if (!wtx_cli_programs(bindir))
        return false;
    if (snprintf(g_wtx_cli_bindir, sizeof(g_wtx_cli_bindir), "%s", bindir) >=
            (int)sizeof(g_wtx_cli_bindir) ||
        setenv("PATH", bindir, 1) != 0 || setenv("Z23_WTX_STUB", rec, 1) != 0)
        return false;
    wtx_isolate("local-cli-state");
    return true;
}

static int wtx_cli_case_gpt(bool armed, const char *ws, const char *rec,
                            const char *prompt)
{
    int failures = 0;
    TEST("gpt-6.2-sol scrubs OPENAI_API_KEY and does not call muse")
    {
        struct wkr_job job;
        struct wkr_result res;
        char rundir[700], text[16384], turn[4200];
        ASSERT(armed);
        test_make_tmpdir(rundir, sizeof(rundir), "devagent_worker", "cli-gpt");
        wtx_cli_blank(rec);
        ASSERT(wtx_cli_fill(&job, rundir, ws, "gpt-6.2-sol", "gpt-6.2-sol",
                            prompt));
        ASSERT(setenv("OPENAI_API_KEY", "sk-test-pay", 1) == 0);
        ASSERT(zcl_devagent_worker_muse_executor(&job, &res));
        ASSERT(getenv("OPENAI_API_KEY") == NULL);
        ASSERT(wtx_cli_load(rec, text, sizeof(text)));
        ASSERT(strstr(text, "\nkey=UNSET\n") != NULL);
        ASSERT(wtx_cli_image(text, "codex"));
        ASSERT(wtx_cli_arg(text, "exec"));
        ASSERT(wtx_cli_arg(text, "-C"));
        ASSERT(wtx_cli_arg(text, ws));
        ASSERT(wtx_cli_arg(text, "-m"));
        ASSERT(wtx_cli_arg(text, "gpt-6.2-sol"));
        ASSERT(wtx_cli_arg(text, "--"));
        ASSERT(wtx_cli_arg(text, prompt));
        ASSERT_STR_EQ(res.terminal, "pass");
        ASSERT_STR_EQ(res.provider, "local-cli");
        ASSERT(strstr(res.evidence, "wire=local-cli\nengine=gpt-6.2-sol\n") !=
               NULL);
        ASSERT(wtx_cli_output(rundir, "stub-ok"));
        ASSERT(snprintf(turn, sizeof(turn), "%s/muse-turn.jsonl", rundir) <
               (int)sizeof(turn));
        ASSERT(access(turn, F_OK) != 0);
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_cli_case_kimi(bool armed, const char *ws, const char *rec,
                             const char *physical, const char *prompt)
{
    int failures = 0;
    TEST("kimi-cli omits --model and starts in the workspace")
    {
        struct wkr_job job;
        struct wkr_result res;
        char rundir[700], text[4096], cwd[4096];
        ASSERT(armed);
        test_make_tmpdir(rundir, sizeof(rundir), "devagent_worker", "cli-kimi");
        wtx_cli_blank(rec);
        ASSERT(wtx_cli_fill(&job, rundir, ws, "kimi-cli", "", prompt));
        ASSERT(zcl_devagent_worker_muse_executor(&job, &res));
        ASSERT(wtx_cli_load(rec, text, sizeof(text)));
        ASSERT(wtx_cli_image(text, "kimi"));
        ASSERT(wtx_cli_arg(text, "-p"));
        ASSERT(wtx_cli_arg(text, prompt));
        ASSERT(!wtx_cli_arg(text, "--model"));
        ASSERT(!wtx_cli_arg(text, "-m"));
        ASSERT(wtx_cli_field(text, "cwd", cwd, sizeof(cwd)));
        ASSERT_STR_EQ(cwd, physical);
        ASSERT_STR_EQ(res.terminal, "pass");
        ASSERT_STR_EQ(res.command, "kimi");
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_cli_case_grok(bool armed, const char *ws, const char *rec,
                             const char *prompt)
{
    int failures = 0;
    TEST("grok-cli argv carries the prompt file, cwd and model")
    {
        struct wkr_job job;
        struct wkr_result res;
        char rundir[700], text[8192], prompt_path[4200], body[128];
        ASSERT(armed);
        test_make_tmpdir(rundir, sizeof(rundir), "devagent_worker", "cli-grok");
        wtx_cli_blank(rec);
        ASSERT(wtx_cli_fill(&job, rundir, ws, "grok-cli", "grok-4.6", prompt));
        ASSERT(zcl_devagent_worker_muse_executor(&job, &res));
        ASSERT(wtx_cli_load(rec, text, sizeof(text)));
        ASSERT(wtx_cli_image(text, "grok"));
        ASSERT(wtx_cli_arg(text, "--prompt-file"));
        ASSERT(wtx_cli_arg(text, "--cwd"));
        ASSERT(wtx_cli_arg(text, ws));
        ASSERT(wtx_cli_arg(text, "--model"));
        ASSERT(wtx_cli_arg(text, "grok-4.6"));
        ASSERT(wtx_cli_arg(text, "--max-turns"));
        ASSERT(wtx_cli_arg(text, "1"));
        ASSERT(snprintf(prompt_path, sizeof(prompt_path), "%s/cli-prompt.txt",
                        rundir) < (int)sizeof(prompt_path));
        ASSERT(wtx_cli_load(prompt_path, body, sizeof(body)));
        ASSERT(strstr(body, prompt) != NULL);
        ASSERT_STR_EQ(res.terminal, "pass");
        ASSERT_STR_EQ(res.command, "grok");
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_cli_case_claude(bool armed, const char *ws, const char *rec,
                               const char *physical, const char *prompt)
{
    int failures = 0;
    TEST("claude-sonnet argv passes the prompt and model")
    {
        struct wkr_job job;
        struct wkr_result res;
        char rundir[700], text[8192], cwd[4096];
        ASSERT(armed);
        test_make_tmpdir(rundir, sizeof(rundir), "devagent_worker",
                         "cli-claude");
        wtx_cli_blank(rec);
        ASSERT(wtx_cli_fill(&job, rundir, ws, "claude-sonnet",
                            "claude-sonnet-5-5", prompt));
        ASSERT(zcl_devagent_worker_muse_executor(&job, &res));
        ASSERT(wtx_cli_load(rec, text, sizeof(text)));
        ASSERT(wtx_cli_image(text, "claude"));
        ASSERT(wtx_cli_arg(text, "-p"));
        ASSERT(wtx_cli_arg(text, prompt));
        ASSERT(wtx_cli_arg(text, "--model"));
        ASSERT(wtx_cli_arg(text, "claude-sonnet-5-5"));
        ASSERT(wtx_cli_field(text, "cwd", cwd, sizeof(cwd)));
        ASSERT_STR_EQ(cwd, physical);
        ASSERT_STR_EQ(res.terminal, "pass");
        ASSERT_STR_EQ(res.command, "claude");
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_cli_case_closed(bool armed, const char *ws, const char *rec,
                               const char *prompt)
{
    int failures = 0;
    TEST("unknown engine and a prespend miss fail closed before any cli")
    {
        struct wkr_job job;
        struct wkr_result res;
        struct wkr_drive_opts o;
        char rundir[700], text[256], evidence[1400];
        ASSERT(armed);
        test_make_tmpdir(rundir, sizeof(rundir), "devagent_worker",
                         "cli-unknown");
        wtx_cli_blank(rec);
        ASSERT(wtx_cli_fill(&job, rundir, ws, "no-such-engine", "gpt-6.2-sol",
                            prompt));
        ASSERT(zcl_devagent_worker_muse_executor(&job, &res));
        ASSERT_STR_EQ(res.terminal, "refused");
        ASSERT(strstr(res.evidence, "refused: engine is not a local cli") !=
               NULL);
        ASSERT(wtx_cli_load(rec, text, sizeof(text)));
        ASSERT(text[0] == '\0');
        ASSERT(!wtx_cli_output(rundir, "stub-ok"));
        wtx_queue_post("wtx-cli-pre");
        ASSERT(snprintf(evidence, sizeof(evidence),
                        "%s/z23/dev/receive/brief/wtx-cli-pre.evidence",
                        g_wtx_state) < (int)sizeof(evidence));
        ASSERT(unlink(evidence) == 0);
        wtx_cli_blank(rec);
        wtx_opts(&o, "wtx", "s-cli-pre");
        ASSERT_EQ(zcl_devagent_worker_drive(
                      &o, zcl_devagent_worker_muse_executor),
                  1);
        ASSERT(wtx_runout_has("wtx-cli-pre", 1, "authority-unreadable"));
        ASSERT(!wtx_receipt_exists("wtx-cli-pre", 1));
        ASSERT(wtx_cli_load(rec, text, sizeof(text)));
        ASSERT(text[0] == '\0');
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_cli_case_muse(bool armed, const char *ws, const char *rec,
                             const char *prompt)
{
    int failures = 0;
    TEST("absent muse-engine stays on the muse path and does not exec a cli")
    {
        struct wkr_job job;
        struct wkr_result res;
        char rundir[700], text[256];
        ASSERT(armed);
        test_make_tmpdir(rundir, sizeof(rundir), "devagent_worker", "cli-muse");
        wtx_cli_blank(rec);
        ASSERT(wtx_cli_fill(&job, rundir, ws, NULL, "glm-5.3", prompt));
        ASSERT(zcl_devagent_worker_muse_executor(&job, &res));
        ASSERT(strcmp(res.provider, "local-cli") != 0);
        ASSERT(strstr(res.evidence, "wire=local-cli") == NULL);
        ASSERT(strstr(res.evidence, "verdict=") != NULL);
        ASSERT(wtx_cli_load(rec, text, sizeof(text)));
        ASSERT(text[0] == '\0');
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_cli_case_engine_closed(bool armed, const char *ws,
                                      const char *rec)
{
    int failures = 0;
    TEST("empty muse-engine fails closed and does not exec a cli")
    {
        struct wkr_job job;
        struct wkr_result res;
        char rundir[700], task[1400], text[256];
        const char *forms[] = {"muse-engine:\n", "muse-engine:   \t\n"};
        size_t i;
        ASSERT(armed);
        test_make_tmpdir(rundir, sizeof(rundir), "devagent_worker",
                         "cli-empty-engine");
        for (i = 0; i < sizeof(forms) / sizeof(forms[0]); i++) {
            wtx_cli_blank(rec);
            ASSERT(snprintf(task, sizeof(task),
                            "muse-workspace: %s\n"
                            "muse-scope: src/\n"
                            "muse-gate: hex_codec\n"
                            "%s"
                            "\nfix the gate\n",
                            ws, forms[i]) < (int)sizeof(task));
            ASSERT(wtx_cli_task(&job, rundir, task));
            ASSERT(zcl_devagent_worker_muse_executor(&job, &res));
            ASSERT_STR_EQ(res.terminal, "refused");
            ASSERT(strstr(res.evidence, "refused: muse-engine is empty") !=
                   NULL);
            ASSERT(strcmp(res.provider, "local-cli") != 0);
            ASSERT(wtx_cli_load(rec, text, sizeof(text)));
            ASSERT(text[0] == '\0');
        }
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_cli_case_engine_dup(bool armed, const char *ws, const char *rec)
{
    int failures = 0;
    TEST("duplicate muse-engine fails closed and does not exec a cli")
    {
        struct wkr_job job;
        struct wkr_result res;
        char rundir[700], task[1600], text[256];
        ASSERT(armed);
        test_make_tmpdir(rundir, sizeof(rundir), "devagent_worker",
                         "cli-dup-engine");
        wtx_cli_blank(rec);
        ASSERT(snprintf(task, sizeof(task),
                        "muse-workspace: %s\n"
                        "muse-scope: src/\n"
                        "muse-gate: hex_codec\n"
                        "muse-engine: gpt-6.2-sol\n"
                        "muse-engine: kimi-cli\n"
                        "\nfix the gate\n",
                        ws) < (int)sizeof(task));
        ASSERT(wtx_cli_task(&job, rundir, task));
        ASSERT(zcl_devagent_worker_muse_executor(&job, &res));
        ASSERT_STR_EQ(res.terminal, "refused");
        ASSERT(strstr(res.evidence, "refused: muse-engine is duplicated") !=
               NULL);
        ASSERT(strcmp(res.provider, "local-cli") != 0);
        ASSERT(wtx_cli_load(rec, text, sizeof(text)));
        ASSERT(text[0] == '\0');
        PASS();
    }
    TEST("muse-engine without a space still binds the local cli")
    {
        struct wkr_job job;
        struct wkr_result res;
        char rundir[700], task[1400], text[4096];
        ASSERT(armed);
        test_make_tmpdir(rundir, sizeof(rundir), "devagent_worker",
                         "cli-tight-engine");
        wtx_cli_blank(rec);
        ASSERT(snprintf(task, sizeof(task),
                        "muse-workspace: %s\n"
                        "muse-scope: src/\n"
                        "muse-gate: hex_codec\n"
                        "muse-engine:gpt-6.2-sol\n"
                        "\nfix the gate\n",
                        ws) < (int)sizeof(task));
        ASSERT(wtx_cli_task(&job, rundir, task));
        ASSERT(setenv("OPENAI_API_KEY", "sk-test-pay", 1) == 0);
        ASSERT(zcl_devagent_worker_muse_executor(&job, &res));
        ASSERT(getenv("OPENAI_API_KEY") == NULL);
        ASSERT(wtx_cli_load(rec, text, sizeof(text)));
        ASSERT(strstr(text, "\nkey=UNSET\n") != NULL);
        ASSERT(wtx_cli_image(text, "codex"));
        ASSERT_STR_EQ(res.terminal, "pass");
        ASSERT_STR_EQ(res.provider, "local-cli");
        PASS();
    }
_test_next:;
    return failures;
}

static int wtx_cli_case_path(bool armed, const char *ws, const char *rec,
                             const char *prompt)
{
    int failures = 0;
    char saved_cwd[4096], hijack[800];
    bool moved = false;
    bool path_set = false;
    if (getcwd(saved_cwd, sizeof(saved_cwd)) && chdir(ws) == 0)
        moved = true;
    if (snprintf(hijack, sizeof(hijack), ":.:%s", g_wtx_cli_bindir) <
            (int)sizeof(hijack) &&
        setenv("PATH", hijack, 1) == 0)
        path_set = true;
    TEST("relative PATH entries cannot supply the local cli image")
    {
        struct wkr_job job;
        struct wkr_result res;
        char rundir[700], text[4096];
        ASSERT(armed);
        ASSERT(moved);
        ASSERT(path_set);
        ASSERT(wtx_cli_decoy(ws, "kimi"));
        test_make_tmpdir(rundir, sizeof(rundir), "devagent_worker",
                         "cli-path");
        wtx_cli_blank(rec);
        ASSERT(wtx_cli_fill(&job, rundir, ws, "kimi-cli", "", prompt));
        ASSERT(zcl_devagent_worker_muse_executor(&job, &res));
        ASSERT(wtx_cli_load(rec, text, sizeof(text)));
        ASSERT(strstr(text, "HIJACK") == NULL);
        ASSERT(strstr(text, "BEGIN\n") == text);
        ASSERT(wtx_cli_image(text, "kimi"));
        ASSERT_STR_EQ(res.terminal, "pass");
        ASSERT_STR_EQ(res.command, "kimi");
        PASS();
    }
_test_next:;
    if (moved && chdir(saved_cwd) != 0) {
        printf("FAIL at %s:%d (restore cwd)\n", __FILE__, __LINE__);
        failures++;
    }
    if (g_wtx_cli_bindir[0] && setenv("PATH", g_wtx_cli_bindir, 1) != 0) {
        printf("FAIL at %s:%d (restore PATH)\n", __FILE__, __LINE__);
        failures++;
    }
    return failures;
}

static int wtx_local_cli_cases(void)
{
    int failures = 0;
    char root[512], bindir[600], src[700], stub[700], ws[700], rec[700];
    char saved_path[8192], saved_key[512], physical[4096];
    char cc_out[1024];
    const char *old_path = getenv("PATH");
    const char *old_key = getenv("OPENAI_API_KEY");
    bool had_path = old_path != NULL;
    bool had_key = old_key != NULL;
    bool armed = false;
    const char *prompt = "fix the gate";
    if (had_path)
        (void)snprintf(saved_path, sizeof(saved_path), "%s", old_path);
    if (had_key)
        (void)snprintf(saved_key, sizeof(saved_key), "%s", old_key);
    test_make_tmpdir(root, sizeof(root), "devagent_worker", "local-cli");
    (void)snprintf(bindir, sizeof(bindir), "%s/bin", root);
    (void)snprintf(src, sizeof(src), "%s/stub.c", root);
    (void)snprintf(stub, sizeof(stub), "%s/bin/stub", root);
    (void)snprintf(ws, sizeof(ws), "%s/ws", root);
    (void)snprintf(rec, sizeof(rec), "%s/record.txt", root);
    armed = wtx_cli_arm(bindir, src, stub, ws, rec, physical, sizeof(physical),
                        cc_out, sizeof(cc_out));
    if (!armed) {
        failures++;
        printf("local-cli stub setup failed: %s\n", cc_out);
    }
    failures += wtx_cli_case_gpt(armed, ws, rec, prompt);
    failures += wtx_cli_case_kimi(armed, ws, rec, physical, prompt);
    failures += wtx_cli_case_grok(armed, ws, rec, prompt);
    failures += wtx_cli_case_claude(armed, ws, rec, physical, prompt);
    failures += wtx_cli_case_closed(armed, ws, rec, prompt);
    failures += wtx_cli_case_muse(armed, ws, rec, prompt);
    failures += wtx_cli_case_engine_closed(armed, ws, rec);
    failures += wtx_cli_case_engine_dup(armed, ws, rec);
    failures += wtx_cli_case_path(armed, ws, rec, prompt);
    if (had_path)
        setenv("PATH", saved_path, 1);
    else
        unsetenv("PATH");
    unsetenv("Z23_WTX_STUB");
    if (had_key)
        setenv("OPENAI_API_KEY", saved_key, 1);
    else
        unsetenv("OPENAI_API_KEY");
    wtx_restore();
    return failures;
}
#endif /* !defined(_WIN32) */

/* The presence case waits 65 seconds. Keep the remaining measured load on
 * shards 02 through 04 so they all finish while that case is waiting. */
/* Keep the directly invoked umbrella in the original suite order. The
 * platform's heap-ceiling refusal takes the same alternate path as before. */
enum wtx_case_mode { WTX_ALWAYS, WTX_REFUSAL, WTX_LIFECYCLE };

struct wtx_shard_row {
    unsigned owner;
    const char *name;
    int (*run)(void);
    enum wtx_case_mode mode;
};

static const struct wtx_shard_row wtx_shard_rows[] = {
    {1u, "wtx_option_encoding", wtx_option_encoding, WTX_ALWAYS},
    {2u, "wtx_inbox_job_case", wtx_inbox_job_case, WTX_ALWAYS},
    {3u, "wtx_inbox_checkpoint_case", wtx_inbox_checkpoint_case, WTX_ALWAYS},
    {4u, "wtx_inbox_idle_case", wtx_inbox_idle_case, WTX_ALWAYS},
    {1u, "wtx_presence_case", wtx_presence_case, WTX_ALWAYS},
#if !defined(_WIN32)
    {4u, "wtx_inbox_wake_case", wtx_inbox_wake_case, WTX_ALWAYS},
    {2u, "wtx_inbox_wide_case", wtx_inbox_wide_case, WTX_ALWAYS},
    {4u, "wtx_inbox_backlog_case", wtx_inbox_backlog_case, WTX_ALWAYS},
    {3u, "wtx_inbox_during_case", wtx_inbox_during_case, WTX_ALWAYS},
    {3u, "wtx_inbox_during_short_case", wtx_inbox_during_short_case, WTX_ALWAYS},
    {2u, "wtx_inbox_empty_wait_case", wtx_inbox_empty_wait_case, WTX_ALWAYS},
    {2u, "wtx_status_cases", wtx_status_cases, WTX_ALWAYS},
    {2u, "wtx_cleanup_cases", wtx_cleanup_cases, WTX_ALWAYS},
    {2u, "wtx_refusal_case", wtx_refusal_case, WTX_REFUSAL},
    {4u, "wtx_usage_cases", wtx_usage_cases, WTX_LIFECYCLE},
    {2u, "wtx_result_mail_recovery", wtx_result_mail_recovery, WTX_LIFECYCLE},
    {3u, "wtx_missing_result_receipt", wtx_missing_result_receipt, WTX_LIFECYCLE},
    {3u, "wtx_tampered_pending_body", wtx_tampered_pending_body, WTX_LIFECYCLE},
    {2u, "wtx_lifecycle_case", wtx_lifecycle_case, WTX_LIFECYCLE},
    {2u, "wtx_receipt_identity_case", wtx_receipt_identity_case, WTX_LIFECYCLE},
    {3u, "wtx_no_resubmit_case", wtx_no_resubmit_case, WTX_LIFECYCLE},
    {4u, "wtx_adopt_orphan_case", wtx_adopt_orphan_case, WTX_LIFECYCLE},
    {2u, "wtx_submitted_restart_case", wtx_submitted_restart_case, WTX_LIFECYCLE},
    {3u, "wtx_queued_cancel_case", wtx_queued_cancel_case, WTX_LIFECYCLE},
    {2u, "wtx_queue_wake_case", wtx_queue_wake_case, WTX_LIFECYCLE},
    {2u, "wtx_claim_floor_case", wtx_claim_floor_case, WTX_LIFECYCLE},
    {2u, "wtx_queue_backoff_case", wtx_queue_backoff_case, WTX_LIFECYCLE},
    {4u, "wtx_executor_crash_case", wtx_executor_crash_case, WTX_LIFECYCLE},
    {3u, "wtx_model_completed_case", wtx_model_completed_case, WTX_LIFECYCLE},
    {4u, "wtx_wall_cap_case", wtx_wall_cap_case, WTX_LIFECYCLE},
    {3u, "wtx_no_executor_case", wtx_no_executor_case, WTX_LIFECYCLE},
    {4u, "wtx_absolute_candidate_case", wtx_absolute_candidate_case, WTX_LIFECYCLE},
    {3u, "wtx_climbing_candidate_case", wtx_climbing_candidate_case, WTX_LIFECYCLE},
    {3u, "wtx_home_candidate_case", wtx_home_candidate_case, WTX_LIFECYCLE},
    {4u, "wtx_drive_candidate_case", wtx_drive_candidate_case, WTX_LIFECYCLE},
    {3u, "wtx_newline_candidate_case", wtx_newline_candidate_case, WTX_LIFECYCLE},
    {4u, "wtx_carriage_return_candidate_case", wtx_carriage_return_candidate_case, WTX_LIFECYCLE},
    {4u, "wtx_crlf_candidate_case", wtx_crlf_candidate_case, WTX_LIFECYCLE},
    {2u, "wtx_oversized_candidate_case", wtx_oversized_candidate_case, WTX_LIFECYCLE},
    {2u, "wtx_exact_result_mail_case", wtx_exact_result_mail_case, WTX_LIFECYCLE},
    {3u, "wtx_refused_result_mail_case", wtx_refused_result_mail_case, WTX_LIFECYCLE},
    {2u, "wtx_brief_fits_case", wtx_brief_fits_case, WTX_LIFECYCLE},
    {2u, "wtx_brief_too_large_case", wtx_brief_too_large_case, WTX_LIFECYCLE},
    {3u, "wtx_brief_over_read_cap_case", wtx_brief_over_read_cap_case, WTX_LIFECYCLE},
    {3u, "wtx_wide_candidate_case", wtx_wide_candidate_case, WTX_LIFECYCLE},
    {2u, "wtx_unwritable_receipt_case", wtx_unwritable_receipt_case, WTX_LIFECYCLE},
    {2u, "wtx_reap_dead_claimant_case", wtx_reap_dead_claimant_case, WTX_LIFECYCLE},
    {2u, "wtx_reap_live_claimant_case", wtx_reap_live_claimant_case, WTX_LIFECYCLE},
    {2u, "wtx_reap_reused_pid_case", wtx_reap_reused_pid_case, WTX_LIFECYCLE},
    {4u, "wtx_reap_with_artifact_case", wtx_reap_with_artifact_case, WTX_LIFECYCLE},
    {3u, "wtx_cancel_and_group_cases", wtx_cancel_and_group_cases, WTX_LIFECYCLE},
    {2u, "wtx_confine_cases", wtx_confine_cases, WTX_ALWAYS},
    {1u, "wtx_local_cli_cases", wtx_local_cli_cases, WTX_ALWAYS},
#endif
};

static const char *const wtx_original_order[] = {
    "wtx_option_encoding",
    "wtx_inbox_job_case",
    "wtx_inbox_checkpoint_case",
    "wtx_inbox_idle_case",
    "wtx_presence_case",
#if !defined(_WIN32)
    "wtx_inbox_wake_case",
    "wtx_inbox_wide_case",
    "wtx_inbox_backlog_case",
    "wtx_inbox_during_case",
    "wtx_inbox_during_short_case",
    "wtx_inbox_empty_wait_case",
    "wtx_status_cases",
    "wtx_cleanup_cases",
    "wtx_refusal_case",
    "wtx_usage_cases",
    "wtx_result_mail_recovery",
    "wtx_missing_result_receipt",
    "wtx_tampered_pending_body",
    "wtx_lifecycle_case",
    "wtx_receipt_identity_case",
    "wtx_no_resubmit_case",
    "wtx_adopt_orphan_case",
    "wtx_submitted_restart_case",
    "wtx_queued_cancel_case",
    "wtx_queue_wake_case",
    "wtx_claim_floor_case",
    "wtx_queue_backoff_case",
    "wtx_executor_crash_case",
    "wtx_model_completed_case",
    "wtx_wall_cap_case",
    "wtx_no_executor_case",
    "wtx_absolute_candidate_case",
    "wtx_climbing_candidate_case",
    "wtx_home_candidate_case",
    "wtx_drive_candidate_case",
    "wtx_newline_candidate_case",
    "wtx_carriage_return_candidate_case",
    "wtx_crlf_candidate_case",
    "wtx_oversized_candidate_case",
    "wtx_exact_result_mail_case",
    "wtx_refused_result_mail_case",
    "wtx_brief_fits_case",
    "wtx_brief_too_large_case",
    "wtx_brief_over_read_cap_case",
    "wtx_wide_candidate_case",
    "wtx_unwritable_receipt_case",
    "wtx_reap_dead_claimant_case",
    "wtx_reap_live_claimant_case",
    "wtx_reap_reused_pid_case",
    "wtx_reap_with_artifact_case",
    "wtx_cancel_and_group_cases",
    "wtx_confine_cases",
    "wtx_local_cli_cases",
#endif
};

#if defined(_WIN32)
enum { WTX_ORIGINAL_COUNT = 5, WTX_SHARD_COUNT = 4 };
#else
enum { WTX_ORIGINAL_COUNT = 53, WTX_SHARD_COUNT = 4 };
#endif

static bool wtx_registry_valid(void)
{
    const char *umbrella = "test_devagent_worker";
    if (!zcl_test_group_is_umbrella(umbrella) ||
        zcl_test_group_umbrella_shard_count(umbrella) != WTX_SHARD_COUNT)
        return false;
    for (unsigned i = 1; i <= WTX_SHARD_COUNT; i++) {
        char id[ZCL_TEST_GROUP_FULL_MAX];
        (void)snprintf(id, sizeof(id), "test_devagent_worker_shard_%02u", i);
        if (!zcl_test_group_is_umbrella_shard(umbrella, id))
            return false;
    }
    return true;
}

static bool wtx_partition_valid(void)
{
    unsigned counts[WTX_SHARD_COUNT + 1] = {0};
    if (sizeof(wtx_shard_rows) / sizeof(wtx_shard_rows[0]) != WTX_ORIGINAL_COUNT ||
        sizeof(wtx_original_order) / sizeof(wtx_original_order[0]) != WTX_ORIGINAL_COUNT)
        return false;
    for (size_t i = 0; i < WTX_ORIGINAL_COUNT; i++) {
        const struct wtx_shard_row *row = &wtx_shard_rows[i];
        if (row->owner < 1 || row->owner > WTX_SHARD_COUNT ||
            !row->run || !row->name ||
            strcmp(row->name, wtx_original_order[i]) != 0)
            return false;
        for (size_t j = 0; j < i; j++)
            if (row->run == wtx_shard_rows[j].run)
                return false;
        counts[row->owner]++;
    }
    for (unsigned i = 1; i <= WTX_SHARD_COUNT; i++)
        if (!counts[i])
            return false;
    return wtx_registry_valid();
}

static int wtx_run_shard(unsigned shard)
{
    if (!wtx_partition_valid()) {
        fprintf(stderr, "devagent worker test shard partition is invalid\n");
        return 1;
    }
    int failures = 0;
    bool refused = false;
    for (size_t i = 0; i < WTX_ORIGINAL_COUNT; i++) {
        const struct wtx_shard_row *row = &wtx_shard_rows[i];
#if !defined(_WIN32)
        if (row->mode == WTX_REFUSAL)
            refused = zcl_devagent_worker_memory_ceiling_refusal() != NULL;
#endif
        if (shard != 0 && row->owner != shard)
            continue;
        if ((row->mode == WTX_REFUSAL && !refused) ||
            (row->mode == WTX_LIFECYCLE && refused))
            continue;
        failures += row->run();
        wtx_restore();
    }
    if (refused)
        printf("test_devagent_worker: SKIP: the drive-through lifecycle cases "
               "need a host that can hold the RLIMIT_DATA heap ceiling\n");
    wtx_report(failures);
    return failures;
}

int test_devagent_worker(void);
int test_devagent_worker_shard_01(void);
int test_devagent_worker_shard_02(void);
int test_devagent_worker_shard_03(void);
int test_devagent_worker_shard_04(void);

int test_devagent_worker(void) { return wtx_run_shard(0); }
int test_devagent_worker_shard_01(void) { return wtx_run_shard(1); }
int test_devagent_worker_shard_02(void) { return wtx_run_shard(2); }
int test_devagent_worker_shard_03(void) { return wtx_run_shard(3); }
int test_devagent_worker_shard_04(void) { return wtx_run_shard(4); }
