/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Acceptance tests for dev.agent.mail (tools/command/native_devagent_mail.c),
 * run against an isolated platform state root, never the real state dir.
 *
 * It calls the bound handler DIRECTLY: dev.agent.mail is a dev-lane leaf and
 * an in-process call is exactly what the CLI does after input validation, so
 * the input keys are additionally validated through the real registry. No
 * case here touches the network, sleeps, or polls: post returns the row,
 * pull returns what is already on disk, ack records the cursor.
 */

#include "test/test_core.h"

#include "command/native_command.h"
#include "command/native_devagent.h"
#include "command/native_devagent_mail_projection.h"
#include <sqlite3.h>
#include "base/safe_alloc.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "sha3/sha3.h"
#include "base/hex.h"
#include "zutf8/zutf8.h"
#include "kernel/command_registry.h"
#include "platform/private_directory.h"
#include "platform/state_root.h"
#include "platform/file_watch_compat.h"

#include <limits.h>
#include <errno.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if defined(__linux__)
#include <fcntl.h>
#endif
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <dirent.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#define DVX_PATH "dev.agent.mail"

/* ── isolated state root (this group owns its own rig) ─────────────────── */

static char g_dvx_state[1024];
static bool g_dvx_had_root;
static bool g_dvx_isolated;
static unsigned g_dvx_after_probe_calls;

static int test_mail_watch_held_inode(void)
{
    int failures = 0;
#if defined(__linux__)
    TEST("mail: descriptor watch follows held inode across rename") {
        char dir[512], original[600], moved[600], events[4096];
        test_make_tmpdir(dir, sizeof(dir), "dev_index", "watch_fd");
        ASSERT(snprintf(original, sizeof(original), "%s/original", dir) > 0);
        ASSERT(snprintf(moved, sizeof(moved), "%s/moved", dir) > 0);
        int fd = open(original, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        ASSERT(fd >= 0);
        int watch = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        ASSERT(watch >= 0);
        ASSERT(platform_file_watch_fd(watch, -1, IN_MODIFY) < 0);
        int wd = platform_file_watch_fd(watch, fd, IN_MODIFY);
        ASSERT(wd >= 0);
        ASSERT_EQ(rename(original, moved), 0);
        int replacement = open(original, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        ASSERT(replacement >= 0);
        ASSERT_EQ(write(replacement, "x", 1), 1);
        ASSERT_EQ(close(replacement), 0);
        ASSERT(read(watch, events, sizeof(events)) < 0 && errno == EAGAIN);
        ASSERT_EQ(write(fd, "y", 1), 1);
        ssize_t n = read(watch, events, sizeof(events));
        ASSERT(n >= (ssize_t)sizeof(struct inotify_event));
        struct inotify_event event;
        memcpy(&event, events, sizeof(event));
        ASSERT_EQ(event.wd, wd); ASSERT(event.mask & IN_MODIFY);
        ASSERT_EQ(close(watch), 0); ASSERT_EQ(close(fd), 0);
        test_rm_rf_recursive(dir);
        PASS();
    } _test_next:;
#else
    TEST("mail: descriptor watch is unavailable on this platform") {
        ASSERT(platform_file_watch_fd(-1, -1, 0) < 0 && errno == ENOTSUP);
        PASS();
    } _test_next:;
#endif
    return failures;
}
#if defined(_WIN32)
static wchar_t g_dvx_saved_root[32768];
#else
static char g_dvx_saved_root[4096];
static char g_dvx_saved_cache[4096];
static char g_dvx_cache[1024];
static bool g_dvx_had_cache;
#endif

static void dvx_fixture_fail(const char *context)
{
    fprintf(stderr, "devagent_mail fixture: %s\n", context);
    abort();
}

/* Save the ambient state-root environment variable and point it at the
 * isolated fixture directory, per platform. Split out of dvx_isolate() so
 * that function's own complexity does not fold both platforms' branches
 * together. */
#if defined(_WIN32)
static void dvx_isolate_env(const char *state)
{
    wchar_t root[1024];
    g_dvx_saved_root[0] = L'\0';
    SetLastError(ERROR_SUCCESS);
    DWORD length = GetEnvironmentVariableW(L"ZCL_STATE_ROOT", g_dvx_saved_root,
                                           32768);
    DWORD error = GetLastError();
    if (length >= 32768 || (length == 0 && error != ERROR_SUCCESS &&
                            error != ERROR_ENVVAR_NOT_FOUND))
        dvx_fixture_fail("could not preserve ZCL_STATE_ROOT");
    g_dvx_had_root = length > 0 || error == ERROR_SUCCESS;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, state, -1,
                            root, 1024) <= 0 ||
        !SetEnvironmentVariableW(L"ZCL_STATE_ROOT", root))
        dvx_fixture_fail("could not isolate ZCL_STATE_ROOT");
}
#else
static void dvx_isolate_env(const char *state)
{
    const char *original = getenv("XDG_STATE_HOME");
    g_dvx_had_root = original != NULL;
    if (original) {
        int n = snprintf(g_dvx_saved_root, sizeof(g_dvx_saved_root), "%s",
                         original);
        if (n < 0 || (size_t)n >= sizeof(g_dvx_saved_root))
            dvx_fixture_fail("could not preserve XDG_STATE_HOME");
    }
    const char *cache = getenv("XDG_CACHE_HOME");
    g_dvx_had_cache = cache != NULL;
    if (cache) {
        if (strlen(cache) >= sizeof(g_dvx_saved_cache))
            dvx_fixture_fail("could not preserve XDG_CACHE_HOME");
        memcpy(g_dvx_saved_cache, cache, strlen(cache) + 1u);
    }
    int n = snprintf(g_dvx_cache, sizeof(g_dvx_cache), "%s/../cache", state);
    if (n <= 0 || (size_t)n >= sizeof(g_dvx_cache) ||
        !platform_private_directory_ensure(g_dvx_cache) ||
        setenv("XDG_CACHE_HOME", g_dvx_cache, 1) != 0)
        dvx_fixture_fail("could not isolate XDG_CACHE_HOME");
    if (setenv("XDG_STATE_HOME", state, 1) != 0)
        dvx_fixture_fail("could not isolate XDG_STATE_HOME");
}
#endif

static void dvx_isolate(const char *tag)
{
    char base[512];
    if (g_dvx_isolated)
        dvx_fixture_fail("previous state root has not been restored");
    test_make_tmpdir(base, sizeof(base), "devagent_mail", tag);
    int n = snprintf(g_dvx_state, sizeof(g_dvx_state), "%s/state", base);
    if (n <= 0 || (size_t)n >= sizeof(g_dvx_state) ||
        !platform_private_directory_ensure(g_dvx_state))
        dvx_fixture_fail("could not create isolated state parent");
    dvx_isolate_env(g_dvx_state);
    g_dvx_isolated = true;
}

static void dvx_restore(void)
{
    if (!g_dvx_isolated) return;
#if defined(_WIN32)
    if (!SetEnvironmentVariableW(L"ZCL_STATE_ROOT",
                                 g_dvx_had_root ? g_dvx_saved_root : NULL))
        dvx_fixture_fail("could not restore ZCL_STATE_ROOT");
#else
    int restored = g_dvx_had_cache ? setenv("XDG_CACHE_HOME", g_dvx_saved_cache, 1)
                                   : unsetenv("XDG_CACHE_HOME");
    if (restored != 0)
        dvx_fixture_fail("could not restore XDG_CACHE_HOME");
    int rc = g_dvx_had_root ? setenv("XDG_STATE_HOME", g_dvx_saved_root, 1)
                            : unsetenv("XDG_STATE_HOME");
    if (rc != 0)
        dvx_fixture_fail("could not restore XDG_STATE_HOME");
#endif
    g_dvx_isolated = false;
}

static void dvx_maildir(char *out, size_t cap)
{
    (void)snprintf(out, cap, "%s/z23/dev/mail", g_dvx_state);
}

/* platform_private_directory_ensure creates one directory. A cold fixture
 * has no z23/dev parents until a post creates them. */
static bool dvx_ensure_maildir(const char *dir)
{
    char buf[1200];
    size_t n = strlen(dir);
    if (n == 0 || n >= sizeof(buf))
        return false;
    memcpy(buf, dir, n + 1u);
    for (char *p = buf + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(buf, 0700) != 0 && errno != EEXIST)
            return false;
        *p = '/';
    }
    return platform_private_directory_ensure(dir);
}

/* ── one in-process invocation ─────────────────────────────────────────── */

struct dvx_call {
    struct json_value input;
    struct zcl_command_request request;
    struct zcl_command_reply reply;
};

static void dvx_begin(struct dvx_call *c)
{
    json_init(&c->input);
    json_set_object(&c->input);
    memset(&c->request, 0, sizeof(c->request));
    c->request.input = &c->input;
    c->request.spec =
        zcl_command_registry_find(zcl_command_catalog(), DVX_PATH, NULL);
    zcl_command_reply_init(&c->reply, "zcl.agent_mail.v1");
}

/* Validate through the REAL registry first, so a key the .def never declared
 * is caught here rather than passing in-process and failing from a shell. */
static bool dvx_run_mode(struct dvx_call *c, bool brief_drain)
{
    char why[256];
    if (c->request.spec &&
        !zcl_command_registry_input_validate(c->request.spec, &c->input, why,
                                             sizeof(why))) {
        printf("[input rejected: %s] ", why);
        return false;
    }
    if (brief_drain)
        zcl_native_handle_dev_agent_mail_brief_drain(&c->request, &c->reply);
    else
        zcl_native_handle_dev_agent_mail(&c->request, &c->reply);
    return true;
}

static bool dvx_run(struct dvx_call *c)
{
    return dvx_run_mode(c, false);
}

static void dvx_end(struct dvx_call *c)
{
    zcl_command_reply_free(&c->reply);
    json_free(&c->input);
}

static bool dvx_ok(const struct dvx_call *c)
{
    return c->reply.status == ZCL_COMMAND_STATUS_PASSED;
}

static const char *dvx_str(const struct dvx_call *c, const char *key)
{
    const struct json_value *v = json_get(&c->reply.data, key);
    return v && v->type == JSON_STR && json_get_str(v) ? json_get_str(v) : "";
}

static int64_t dvx_int(const struct dvx_call *c, const char *key)
{
    const struct json_value *v = json_get(&c->reply.data, key);
    return v && v->type == JSON_INT ? json_get_int(v) : -1;
}

static const struct json_value *dvx_arr(const struct dvx_call *c,
                                        const char *key)
{
    const struct json_value *v = json_get(&c->reply.data, key);
    return v && v->type == JSON_ARR ? v : NULL;
}

static void dvx_post(struct dvx_call *c, const char *from, const char *to,
                     const char *kind, const char *body)
{
    dvx_begin(c);
    (void)json_push_kv_str(&c->input, "action", "post");
    if (from)
        (void)json_push_kv_str(&c->input, "from", from);
    if (to)
        (void)json_push_kv_str(&c->input, "to", to);
    if (kind)
        (void)json_push_kv_str(&c->input, "kind", kind);
    if (body)
        (void)json_push_kv_str(&c->input, "body", body);
}

static void dvx_pull(struct dvx_call *c, long long since, const char *from,
                     const char *kind)
{
    dvx_begin(c);
    (void)json_push_kv_str(&c->input, "action", "pull");
    (void)json_push_kv_int(&c->input, "since", since);
    if (from)
        (void)json_push_kv_str(&c->input, "from", from);
    if (kind)
        (void)json_push_kv_str(&c->input, "kind", kind);
}

static void dvx_ack(struct dvx_call *c, const char *agent, long long cursor)
{
    dvx_begin(c);
    (void)json_push_kv_str(&c->input, "action", "ack");
    if (agent)
        (void)json_push_kv_str(&c->input, "agent", agent);
    (void)json_push_kv_int(&c->input, "cursor", cursor);
}

/* Refused rows must never reach the outbox: a clean pull returns nothing. */
static bool dvx_outbox_empty(void)
{
    struct dvx_call p;
    const struct json_value *rows;
    bool empty;
    dvx_pull(&p, 0, NULL, NULL);
    if (!dvx_run(&p) || !dvx_ok(&p)) {
        dvx_end(&p);
        return false;
    }
    rows = dvx_arr(&p, "rows");
    empty = rows != NULL && rows->num_children == 0;
    dvx_end(&p);
    return empty;
}

static bool dvx_fresh_pull_unchanged(const char *maildir)
{
    struct dvx_call c;
    struct stat info;
    char root[4096];
    dvx_pull(&c, 0, NULL, NULL);
    bool refused = dvx_run(&c) && !dvx_ok(&c) &&
                   strcmp(c.reply.error.code, "STATE_DIR_FAILED") == 0;
    dvx_end(&c);
    if (!refused || !platform_state_root(root, sizeof(root))) return false;
    dvx_pull(&c, 0, NULL, NULL);
    bool empty = dvx_run(&c) && dvx_ok(&c) && dvx_int(&c, "count") == 0;
    dvx_end(&c);
    return empty && stat(maildir, &info) != 0 && errno == ENOENT;
}

static void dvx_import_stream(const char *name, const char *row)
{
    char maildir[1024], path[1200];
    if (!platform_state_root(path, sizeof(path)))
        dvx_fixture_fail("cannot initialize imported stream root");
    dvx_maildir(maildir, sizeof(maildir));
    if (!platform_private_directory_ensure(maildir))
        dvx_fixture_fail("cannot initialize imported stream directory");
    int n = snprintf(path, sizeof(path), "%s/%s.jsonl", maildir, name);
    if (n <= 0 || (size_t)n >= sizeof(path))
        dvx_fixture_fail("import path exceeds bound");
    FILE *f = fopen(path, "w");
    if (!f) dvx_fixture_fail("cannot create imported stream");
    bool wrote = fputs(row, f) >= 0;
    if (fclose(f) != 0 || !wrote)
        dvx_fixture_fail("cannot finish imported stream");
}

#if !defined(_WIN32)
/* ── admission must not depend on where the process runs ──────────────────
 * One body, several directories, one verdict. Each directory is BOTH chdir()-ed
 * into and passed as the leaf's `cwd` input, because the contract is that
 * neither can move the answer — a mail body crosses hosts, so the bytes
 * alone decide. The refusal must not resolve a checkout root
 * from the process cwd. */

/* Every directory this group judges the same body from: the real checkout,
 * this run's isolated state dir, $HOME, and the filesystem root. Derived at
 * runtime — no operator path is written down here. */
#define DVX_CWDS 4u

static size_t dvx_cwd_table(char table[DVX_CWDS][PATH_MAX])
{
    const char *home = getenv("HOME");
    size_t n = 0;
    char root[PATH_MAX];
    if (zcl_devagent_checkout_root(NULL, root, sizeof(root)))
        (void)snprintf(table[n++], PATH_MAX, "%s", root);
    (void)snprintf(table[n++], PATH_MAX, "%s", g_dvx_state);
    if (home && home[0])
        (void)snprintf(table[n++], PATH_MAX, "%s", home);
    (void)snprintf(table[n++], PATH_MAX, "%s", "/");
    return n;
}

/* One admission verdict: the MAIL_REFUSED_* code, or "" when admitted.
 * Returns false only when the rig could not enter the directory. */
static bool dvx_verdict(const char *body, const char *cwd, char *out,
                        size_t cap)
{
    struct dvx_call c;
    if (chdir(cwd) != 0)
        return false;
    dvx_post(&c, "alice", "probe-sink", "directive", body);
    (void)json_push_kv_str(&c.input, "cwd", cwd);
    if (!dvx_run(&c)) {
        dvx_end(&c);
        return false;
    }
    (void)snprintf(out, cap, "%s",
                   c.reply.error.code[0] ? c.reply.error.code : "");
    dvx_end(&c);
    return true;
}

/* Judge one body from every directory in the table and hand back the single
 * verdict. Fails the caller's assertion if any two disagree. */
static bool dvx_one_verdict(const char *body, char *out, size_t cap)
{
    char table[DVX_CWDS][PATH_MAX];
    char here[PATH_MAX];
    char other[128];
    size_t n = dvx_cwd_table(table), i;
    bool same = true;
    if (!getcwd(here, sizeof(here)))
        return false;
    if (!dvx_verdict(body, table[0], out, cap)) {
         TEST_DISCARD(chdir(here));
        return false;
    }
    for (i = 1; i < n; i++) {
        if (!dvx_verdict(body, table[i], other, sizeof(other))) {
            same = false;
            break;
        }
        if (strcmp(out, other) != 0) {
            printf("[verdict moved: %s gave '%s', %s gave '%s'] ", table[0],
                   out[0] ? out : "<admitted>", table[i],
                   other[0] ? other : "<admitted>");
            same = false;
            break;
        }
    }
    return chdir(here) == 0 && same;
}
#endif /* !defined(_WIN32) */

static bool dvx_cursor_refusal_serializes(const struct dvx_call *call)
{
    if (!call->request.spec) return false;
    struct zcl_command_spec spec = *call->request.spec;
    spec.handler = zcl_native_handle_dev_agent_mail;
    char wire[8192];
    enum zcl_command_exit code;
    size_t len = zcl_command_registry_execute_json(zcl_command_catalog(),
        &spec, NULL, &call->input, false, DVX_PATH, NULL, 0, 0, NULL,
        wire, sizeof(wire), &code);
    struct json_value doc;
    json_init(&doc);
    bool ok = len > 0 && code == ZCL_COMMAND_EXIT_FAILED &&
        json_read(&doc, wire, len);
    const struct json_value *error = json_get(&doc, "error");
    const char *error_code = json_get_str(json_get(error, "code"));
    const char *action = json_get_str(json_get(error, "next_action"));
    ok = ok && error_code && strcmp(error_code, "MAIL_CURSOR_AMBIGUOUS") == 0 &&
        action && strcmp(action, "z23-dev dev agent mail pull --since=0") == 0;
    json_free(&doc);
    return ok;
}

/* ── paging: a long history never fails a pull wholesale ─────────────────
 * The live defect: an append-only history of ~130 directive rows made one
 * `pull --since=0` exceed the leaf's response budget, so the CLI answered
 * RESPONSE_BUDGET_EXCEEDED and returned nothing at all. A pull is now one
 * bounded page plus a resume token, and draining the token returns every
 * row exactly once. */

#define DVX_PAGE_ROWS 202u

static void dvx_pull_token(struct dvx_call *c, const char *token,
                           const char *kind)
{
    dvx_begin(c);
    (void)json_push_kv_str(&c->input, "action", "pull");
    (void)json_push_kv_str(&c->input, "since", token);
    if (kind)
        (void)json_push_kv_str(&c->input, "kind", kind);
}

/* Serialize this exact pull through the real registry under the leaf's
 * own declared response budget: the CLI shape that failed before. */
static bool dvx_pull_fits_budget(const struct dvx_call *call)
{
    if (!call->request.spec)
        return false;
    struct zcl_command_spec spec = *call->request.spec;
    spec.handler = zcl_native_handle_dev_agent_mail;
    size_t cap = 65536;
    char *wire = malloc(cap);
    enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
    if (!wire)
        return false;
    size_t len = zcl_command_registry_execute_json(zcl_command_catalog(),
        &spec, NULL, &call->input, false, DVX_PATH, NULL, 0, 0, NULL,
        wire, cap, &code);
    bool ok = len > 0 && code == ZCL_COMMAND_EXIT_OK &&
              strstr(wire, "RESPONSE_BUDGET_EXCEEDED") == NULL &&
              strstr(wire, "\"truncated\":true") != NULL;
    free(wire);
    return ok;
}

/* Mark each row's "row-NNN" body index; false on a duplicate or a body
 * this rig never wrote. */
static bool dvx_mark_rows(const struct json_value *rows, unsigned char *seen,
                          size_t *total, unsigned *order,
                          size_t order_cap, size_t *order_n)
{
    for (size_t i = 0; rows && i < rows->num_children; i++) {
        const char *body = json_get_str(json_get(&rows->children[i], "body"));
        long idx;
        if (!body || strncmp(body, "row-", 4) != 0)
            return false;
        idx = strtol(body + 4, NULL, 10);
        if (idx < 0 || (size_t)idx >= DVX_PAGE_ROWS + 1u || seen[idx])
            return false;
        if (order && (!order_n || *order_n >= order_cap))
            return false;
        seen[idx] = 1;
        (*total)++;
        if (order)
            order[(*order_n)++] = (unsigned)idx;
    }
    return true;
}

/* Post n directive rows, each ~1.5 KiB, so the history is several times
 * one response budget. */
static bool dvx_post_history(size_t n)
{
    char body[1600];
    for (size_t i = 0; i < n; i++) {
        struct dvx_call c;
        int w = snprintf(body, sizeof(body), "row-%03zu ", i);
        memset(body + w, 'x', 1500);
        body[w + 1500] = '\0';
        dvx_post(&c, "alice", "*", "directive", body);
        bool ok = dvx_run(&c) && dvx_ok(&c);
        dvx_end(&c);
        if (!ok)
            return false;
    }
    return true;
}

/* Follow next_since from `token` until a page is the last one. Returns the
 * number of pages, or 0 when a page failed or repeated a row. */
static size_t dvx_drain_mode(char *token, size_t cap, unsigned char *seen,
                             size_t *total, bool brief_drain,
                             long long *cursor, long long *skipped,
                             unsigned *order, size_t order_cap,
                             size_t *order_n)
{
    size_t pages = 0;
    bool more = true;
    while (more && pages < 1000) {
        struct dvx_call p;
        const struct json_value *tr;
        dvx_pull_token(&p, token, "directive");
        if (!dvx_run_mode(&p, brief_drain) || !dvx_ok(&p) ||
            !dvx_mark_rows(dvx_arr(&p, "rows"), seen, total, order,
                           order_cap, order_n)) {
            dvx_end(&p);
            return 0;
        }
        tr = json_get(&p.reply.data, "truncated");
        more = tr && tr->type == JSON_BOOL && json_get_bool(tr);
        if (cursor)
            *cursor = dvx_int(&p, "cursor");
        if (skipped)
            *skipped += dvx_int(&p, "skipped");
        (void)snprintf(token, cap, "%s", dvx_str(&p, "next_since"));
        dvx_end(&p);
        pages++;
    }
    return more ? 0 : pages;
}

static size_t dvx_drain(char *token, size_t cap, unsigned char *seen,
                        size_t *total)
{
    return dvx_drain_mode(token, cap, seen, total, false, NULL, NULL, NULL,
                          0, NULL);
}

static void dvx_import_append(const char *name, const char *row)
{
    char maildir[1024], path[1200];
    dvx_maildir(maildir, sizeof(maildir));
    (void)snprintf(path, sizeof(path), "%s/%s.jsonl", maildir, name);
    FILE *f = fopen(path, "a");
    if (!f || fputs(row, f) < 0 || fclose(f) != 0)
        dvx_fixture_fail("cannot append to imported stream");
}

#if !defined(_WIN32)
static void dvx_rotate_after_brief_probe(void)
{
    char dir[1024], original[1200], replacement[1200];
    dvx_maildir(dir, sizeof(dir));
    (void)snprintf(original, sizeof(original), "%s/inbox.a.jsonl", dir);
    (void)snprintf(replacement, sizeof(replacement), "%s/inbox.b.jsonl", dir);
    dvx_import_stream("inbox.b",
        "{\"seq\":2,\"ts\":\"2020-01-01T00:00:00Z\",\"from\":\"a\","
        "\"to\":\"*\",\"kind\":\"note\",\"body\":\"new\",\"ref\":\"\"}\n");
    if (rename(replacement, original) != 0)
        dvx_fixture_fail("cannot rotate brief stream");
}

static bool dvx_brief_rejects_rotation(void)
{
    struct dvx_call p;
    dvx_isolate("brief_rotation");
    dvx_import_stream("inbox.a",
        "{\"seq\":1,\"ts\":\"2020-01-01T00:00:00Z\",\"from\":\"a\","
        "\"to\":\"*\",\"kind\":\"note\",\"body\":\"old\",\"ref\":\"\"}\n");
    dvx_pull_token(&p, "0|", NULL);
    zcl_devagent_mail_test_set_after_brief_probe(dvx_rotate_after_brief_probe);
    bool ran = dvx_run_mode(&p, true);
    zcl_devagent_mail_test_set_after_brief_probe(NULL);
    bool refused = ran && !dvx_ok(&p) && !strcmp(p.reply.error.code, "MAIL_READ_FAILED");
    dvx_end(&p);
    dvx_restore();
    return refused;
}
#endif

static void dvx_append_after_brief_probe(void)
{
    g_dvx_after_probe_calls++;
    dvx_import_append("outbox",
        "{\"seq\":1001,\"ts\":\"2019-01-01T00:00:00Z\","
        "\"from\":\"alice\",\"to\":\"*\",\"kind\":\"directive\","
        "\"body\":\"late row\",\"ref\":\"\"}\n");
}

static bool dvx_public_replay_matches(const char *brief_wire)
{
    struct dvx_call p;
    char public_wire[8192];
    dvx_pull_token(&p, "0|", "directive");
    bool matches = dvx_run(&p) && dvx_ok(&p) &&
        json_write(&p.reply.data, public_wire, sizeof(public_wire)) > 0 &&
        strcmp(public_wire, brief_wire) == 0;
    dvx_end(&p);
    return matches;
}

static bool dvx_brief_stage_append_safe(void)
{
    struct dvx_call p, b, scalar;
    char brief_wire[8192];
    bool matches;
    dvx_isolate("brief_stage_append");
    dvx_post(&p, "alice", "*", "directive", "initial row");
    if (!dvx_run(&p) || !dvx_ok(&p)) {
        dvx_end(&p);
        dvx_restore();
        return false;
    }
    dvx_end(&p);
    g_dvx_after_probe_calls = 0;
    (void)zcl_devagent_mail_test_max_seq_scans(true);
    zcl_devagent_mail_test_set_after_brief_probe(
        dvx_append_after_brief_probe);
    dvx_pull_token(&b, "0|", "directive");
    bool ran = dvx_run_mode(&b, true);
    zcl_devagent_mail_test_set_after_brief_probe(NULL);
    if (!ran || !dvx_ok(&b) || g_dvx_after_probe_calls != 1 ||
        zcl_devagent_mail_test_max_seq_scans(false) != 1 ||
        dvx_int(&b, "cursor") != 1001 || dvx_int(&b, "count") != 2 ||
        json_write(&b.reply.data, brief_wire, sizeof(brief_wire)) == 0) {
        dvx_end(&b);
        dvx_restore();
        return false;
    }
    dvx_end(&b);
    matches = dvx_public_replay_matches(brief_wire);
    dvx_pull(&scalar, 1001, NULL, "directive");
    matches = matches && dvx_run(&scalar) && dvx_ok(&scalar) &&
              dvx_int(&scalar, "count") == 0;
    dvx_end(&scalar);
    dvx_restore();
    return matches;
}

static int test_mail_paging(void)
{
    int failures = 0;
    TEST("mail: a pull over a large history pages with a token, every row once") {
        static unsigned char seen[DVX_PAGE_ROWS + 1u];
        char token[4096];
        size_t total = 0, pages;
        struct dvx_call p;
        memset(seen, 0, sizeof(seen));
        dvx_isolate("paging");
        ASSERT(dvx_post_history(200));
        /* A second stream whose rows sort BEFORE the whole outbox. */
        dvx_import_stream("inbox.peer",
            "{\"seq\":1,\"ts\":\"2020-01-01T00:00:00Z\",\"from\":\"bob\","
            "\"to\":\"*\",\"kind\":\"directive\",\"body\":\"row-200\","
            "\"ref\":\"\"}\n"
            "{\"seq\":2,\"ts\":\"2020-01-01T00:00:01Z\",\"from\":\"bob\","
            "\"to\":\"*\",\"kind\":\"directive\",\"body\":\"row-201\","
            "\"ref\":\"\"}\n");
        /* The first page is bounded, truncated, resumable, and serializes
         * inside the budget where the whole history could not. */
        dvx_pull(&p, 0, NULL, "directive");
        ASSERT(dvx_run(&p) && dvx_ok(&p));
        ASSERT(json_get_bool(json_get(&p.reply.data, "truncated")));
        ASSERT(dvx_int(&p, "count") > 0 && dvx_int(&p, "count") < 202);
        ASSERT(strchr(dvx_str(&p, "next_since"), '|') != NULL);
        ASSERT(dvx_pull_fits_budget(&p));
        dvx_end(&p);
        /* Draining the token from the start yields every row once. */
        (void)snprintf(token, sizeof(token), "%s", "0|");
        pages = dvx_drain(token, sizeof(token), seen, &total);
        ASSERT(pages > 1);
        ASSERT_EQ(total, (size_t)202);
        /* A row a transport appends later, with a ts OLDER than every row
         * already drained, is still returned: streams resume by offset. */
        dvx_import_append("inbox.peer",
            "{\"seq\":3,\"ts\":\"2019-01-01T00:00:00Z\",\"from\":\"bob\","
            "\"to\":\"*\",\"kind\":\"directive\",\"body\":\"row-202\","
            "\"ref\":\"\"}\n");
        ASSERT_EQ(dvx_drain(token, sizeof(token), seen, &total), (size_t)1);
        ASSERT_EQ(total, (size_t)203);
        /* A stream replaced under the token is refused, never guessed. */
        dvx_import_stream("inbox.peer", "\n");
        dvx_pull_token(&p, token, "directive");
        ASSERT(dvx_run(&p) && !dvx_ok(&p));
        ASSERT_STR_EQ(p.reply.error.code, "MAIL_CURSOR_STALE");
        dvx_end(&p);
        dvx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static bool dvx_brief_drain_equivalent(char *public_token,
                                      char *brief_token)
{
    unsigned char public_seen[DVX_PAGE_ROWS + 1u] = {0};
    unsigned char brief_seen[DVX_PAGE_ROWS + 1u] = {0};
    unsigned public_order[DVX_PAGE_ROWS + 1u] = {0};
    unsigned brief_order[DVX_PAGE_ROWS + 1u] = {0};
    size_t public_order_n = 0, brief_order_n = 0;
    size_t public_total = 0, brief_total = 0;
    size_t public_pages, brief_pages;
    size_t public_scans, brief_scans;
    long long public_cursor = -1, brief_cursor = -1;
    long long public_skipped = 0, brief_skipped = 0;
    (void)snprintf(public_token, 4096, "%s", "0|");
    (void)snprintf(brief_token, 4096, "%s", "0|");
    (void)zcl_devagent_mail_test_max_seq_scans(true);
    public_pages = dvx_drain_mode(public_token, 4096, public_seen,
                                  &public_total, false, &public_cursor,
                                  &public_skipped, public_order,
                                  sizeof(public_order) / sizeof(public_order[0]),
                                  &public_order_n);
    public_scans = zcl_devagent_mail_test_max_seq_scans(true);
    brief_pages = dvx_drain_mode(brief_token, 4096, brief_seen, &brief_total,
                                 true, &brief_cursor, &brief_skipped,
                                 brief_order,
                                 sizeof(brief_order) / sizeof(brief_order[0]),
                                 &brief_order_n);
    brief_scans = zcl_devagent_mail_test_max_seq_scans(false);
    return public_pages > 1 && brief_pages == 1 &&
           public_scans == public_pages * 2 && brief_scans == 2 &&
           brief_total == public_total &&
           memcmp(brief_seen, public_seen, sizeof(brief_seen)) == 0 &&
           brief_order_n == public_order_n &&
           memcmp(brief_order, public_order,
                  brief_order_n * sizeof(brief_order[0])) == 0 &&
           brief_cursor == public_cursor && brief_cursor == 1000 &&
           brief_skipped == public_skipped && brief_skipped == 1 &&
           strcmp(brief_token, public_token) == 0;
}

static bool dvx_brief_append_equivalent(char *public_token,
                                        char *brief_token)
{
    struct dvx_call p, b;
    char public_wire[8192], brief_wire[8192];
    bool same;
    dvx_import_append("inbox.peer",
        "{\"seq\":1001,\"ts\":\"2019-01-01T00:00:00Z\","
        "\"from\":\"bob\",\"to\":\"*\",\"kind\":\"directive\","
        "\"body\":\"row-202\",\"ref\":\"\"}\n");
    dvx_pull_token(&p, public_token, "directive");
    if (!dvx_run(&p) || !dvx_ok(&p) || dvx_int(&p, "cursor") != 1001 ||
        dvx_int(&p, "count") != 1 ||
        json_write(&p.reply.data, public_wire, sizeof(public_wire)) == 0) {
        dvx_end(&p);
        return false;
    }
    (void)snprintf(public_token, 4096, "%s", dvx_str(&p, "next_since"));
    dvx_end(&p);
    dvx_pull_token(&b, brief_token, "directive");
    if (!dvx_run_mode(&b, true) || !dvx_ok(&b) ||
        dvx_int(&b, "cursor") != 1001 || dvx_int(&b, "count") != 1 ||
        json_write(&b.reply.data, brief_wire, sizeof(brief_wire)) == 0) {
        dvx_end(&b);
        return false;
    }
    (void)snprintf(brief_token, 4096, "%s", dvx_str(&b, "next_since"));
    same = strcmp(brief_wire, public_wire) == 0 &&
           strcmp(brief_token, public_token) == 0;
    dvx_end(&b);
    return same;
}

static bool dvx_brief_stale_refusal_matches(const char *public_token,
                                           const char *brief_token)
{
    struct dvx_call p, b;
    bool public_stale, brief_stale;
    dvx_import_stream("inbox.peer", "\n");
    dvx_pull_token(&p, public_token, "directive");
    public_stale = dvx_run(&p) && !dvx_ok(&p) &&
                   strcmp(p.reply.error.code, "MAIL_CURSOR_STALE") == 0 &&
                   !p.reply.error.mutated;
    dvx_end(&p);
    dvx_pull_token(&b, brief_token, "directive");
    brief_stale = dvx_run_mode(&b, true) && !dvx_ok(&b) &&
                  strcmp(b.reply.error.code, "MAIL_CURSOR_STALE") == 0 &&
                  !b.reply.error.mutated;
    dvx_end(&b);
    return public_stale && brief_stale;
}

static bool dvx_brief_drain_fixture(void)
{
    char public_token[4096], brief_token[4096];
    bool ok = false;
    dvx_isolate("brief_drain");
    if (!dvx_post_history(200))
        goto done;
    dvx_import_stream("inbox.peer",
        "malformed row\n"
        "{\"seq\":999,\"ts\":\"2020-01-01T00:00:00Z\","
        "\"from\":\"bob\",\"to\":\"*\",\"kind\":\"directive\","
        "\"body\":\"row-200\",\"ref\":\"\"}\n"
        "{\"seq\":1000,\"ts\":\"2020-01-01T00:00:01Z\","
        "\"from\":\"bob\",\"to\":\"*\",\"kind\":\"directive\","
        "\"body\":\"row-201\",\"ref\":\"\"}\n");
    if (!dvx_brief_drain_equivalent(public_token, brief_token) ||
        !dvx_brief_append_equivalent(public_token, brief_token) ||
        !dvx_brief_stale_refusal_matches(public_token, brief_token))
        goto done;
    ok = true;
done:
    dvx_restore();
    return ok;
}

static int test_mail_brief_drain(void)
{
    int failures = 0;
    TEST("mail: brief drain defers only the intermediate global cursor") {
        ASSERT(dvx_brief_drain_fixture());
        PASS();
    }
    TEST("mail: append after final-page probe remains in the cursor result") {
        ASSERT(dvx_brief_stage_append_safe());
        PASS();
    }
#if !defined(_WIN32)
    TEST("mail: brief refuses a same-size replacement before sealing") {
        ASSERT(dvx_brief_rejects_rotation());
        PASS();
    }
#endif
_test_next:;
    return failures;
}

/* One conversation is one page, and a reader keeps its place across
 * restarts: ref/to filters, an acked next_since token resumed by `agent`,
 * late arrivals, re-reads before ack, and per-source completeness. */
static bool dvx_post_ref(const char *from, const char *to, const char *ref,
                         const char *body)
{
    struct dvx_call c;
    bool ok;
    dvx_post(&c, from, to, "note", body);
    (void)json_push_kv_str(&c.input, "ref", ref);
    ok = dvx_run(&c) && dvx_ok(&c);
    dvx_end(&c);
    return ok;
}

static void dvx_pull_agent(struct dvx_call *c, const char *agent,
                           const char *ref)
{
    dvx_begin(c);
    (void)json_push_kv_str(&c->input, "action", "pull");
    (void)json_push_kv_str(&c->input, "agent", agent);
    if (ref)
        (void)json_push_kv_str(&c->input, "ref", ref);
}

static bool dvx_ack_token(const char *agent, const char *token)
{
    struct dvx_call c;
    bool ok;
    dvx_begin(&c);
    (void)json_push_kv_str(&c.input, "action", "ack");
    (void)json_push_kv_str(&c.input, "agent", agent);
    (void)json_push_kv_str(&c.input, "cursor", token);
    ok = dvx_run(&c) && dvx_ok(&c);
    dvx_end(&c);
    return ok;
}

static bool dvx_sources_complete(const struct dvx_call *c, size_t want)
{
    const struct json_value *src = dvx_arr(c, "sources");
    if (!src || src->num_children != want)
        return false;
    for (size_t i = 0; i < src->num_children; i++)
        if (!json_get_bool(json_get(&src->children[i], "complete")))
            return false;
    return true;
}

static bool dvx_stored_cursor(const char *bytes, size_t n, bool accepted)
{
    char dir[1100], path[1200];
    struct dvx_call p;
    dvx_maildir(dir, sizeof(dir));
    (void)snprintf(path, sizeof(path), "%s/cursor.alice", dir);
    FILE *f = fopen(path, "wb");
    if (!f) dvx_fixture_fail("could not open stored cursor");
    bool written = fwrite(bytes, 1, n, f) == n;
    if (fclose(f) != 0 || !written)
        dvx_fixture_fail("could not write stored cursor");
    dvx_pull_agent(&p, "alice", NULL);
    bool ok = dvx_run(&p) && dvx_ok(&p) == accepted;
    if (!accepted)
        ok = ok && strcmp(p.reply.error.code, "MAIL_CURSOR_STALE") == 0;
    else
        ok = ok && strcmp(dvx_str(&p, "resumed_from"), "agent") == 0;
    dvx_end(&p);
    return ok;
}

static int test_mail_cursor_row(const char *name, const char *bytes, size_t n,
                                bool accepted)
{
    int failures = 0;
    TEST(name) {
        dvx_isolate("stored_cursor");
        ASSERT(dvx_ack_token("alice", "7"));
        ASSERT(dvx_stored_cursor(bytes, n, accepted));
        PASS();
    }
_test_next:;
    dvx_restore();
    return failures;
}

static int test_mail_stored_cursor(void)
{
    char oversized[4096];
    int failures = 0;
    memset(oversized, '0', sizeof(oversized));
    oversized[sizeof(oversized) - 1] = 'x';
    failures += test_mail_cursor_row("mail: stored NUL suffix refuses",
                                     "7\0junk", 6, false);
    failures += test_mail_cursor_row("mail: stored scalar suffix refuses",
                                     "7junk", 5, false);
    failures += test_mail_cursor_row("mail: stored oversized suffix refuses",
                                     oversized, sizeof(oversized), false);
    failures += test_mail_cursor_row("mail: stored scalar overflow refuses",
                                     "9223372036854775808", 19, false);
    failures += test_mail_cursor_row("mail: stored repeated newline refuses",
                                     "7\n\n", 3, false);
    failures += test_mail_cursor_row("mail: stored bare CR refuses",
                                     "7\r", 2, false);
    failures += test_mail_cursor_row("mail: stored scalar without newline",
                                     "7", 1, true);
    failures += test_mail_cursor_row("mail: stored scalar with LF",
                                     "7\n", 2, true);
    failures += test_mail_cursor_row("mail: stored scalar with CRLF",
                                     "7\r\n", 3, true);
    failures += test_mail_cursor_row("mail: stored token without newline",
                                     "0|", 2, true);
    failures += test_mail_cursor_row("mail: stored token with CRLF",
                                     "0|\r\n", 4, true);
    return failures;
}

static int test_mail_ref_filter_and_agent_resume(void)
{
    int failures = 0;
    TEST("mail: ref/to filters page one thread; agent resumes an acked token") {
        char token[4096];
        char maildir[1024], path[1200];
        struct dvx_call p;
        dvx_isolate("ref_resume");
        ASSERT(dvx_post_ref("B", "oauth", "thread-1", "one"));
        ASSERT(dvx_post_ref("A", "B", "thread-2", "other"));
        ASSERT(dvx_post_ref("B", "A", "thread-1", "two"));
        dvx_import_stream("inbox.peer",
            "{\"seq\":1,\"ts\":\"2020-01-01T00:00:00Z\",\"from\":\"C\","
            "\"to\":\"oauth\",\"kind\":\"note\",\"body\":\"three\","
            "\"ref\":\"thread-1\"}\n");
        /* ref: only the thread, across both streams; to: only that peer. */
        dvx_pull_agent(&p, "reader", "thread-1");
        ASSERT(dvx_run(&p) && dvx_ok(&p));
        ASSERT_EQ(dvx_int(&p, "count"), 3);
        ASSERT_STR_EQ(dvx_str(&p, "resumed_from"), "start");
        ASSERT(dvx_sources_complete(&p, 2));
        (void)snprintf(token, sizeof(token), "%s", dvx_str(&p, "next_since"));
        dvx_end(&p);
        dvx_pull(&p, 0, NULL, NULL);
        (void)json_push_kv_str(&p.input, "to", "oauth");
        ASSERT(dvx_run(&p) && dvx_ok(&p));
        ASSERT_EQ(dvx_int(&p, "count"), 2);
        dvx_end(&p);
        /* Ack the token; a fresh process (same agent, no since) sees nothing
         * new, then exactly the late row, and re-sees it until it acks. */
        ASSERT(dvx_ack_token("reader", token));
        dvx_pull_agent(&p, "reader", "thread-1");
        ASSERT(dvx_run(&p) && dvx_ok(&p));
        ASSERT_EQ(dvx_int(&p, "count"), 0);
        ASSERT_STR_EQ(dvx_str(&p, "resumed_from"), "agent");
        dvx_end(&p);
        dvx_import_append("inbox.peer",
            "{\"seq\":2,\"ts\":\"2019-01-01T00:00:00Z\",\"from\":\"C\","
            "\"to\":\"oauth\",\"kind\":\"note\",\"body\":\"late\","
            "\"ref\":\"thread-1\"}\n");
        for (int pass = 0; pass < 2; pass++) {
            dvx_pull_agent(&p, "reader", "thread-1");
            ASSERT(dvx_run(&p) && dvx_ok(&p));
            ASSERT_EQ(dvx_int(&p, "count"), 1);
            dvx_end(&p);
        }
        /* A stored cursor that is not one is refused by name, never
         * silently read as "from the start". A path in a token is bad. */
        dvx_maildir(maildir, sizeof(maildir));
        (void)snprintf(path, sizeof(path), "%s/cursor.reader", maildir);
        {
            FILE *f = fopen(path, "w");
            ASSERT(f && fputs("garbage\n", f) >= 0 && fclose(f) == 0);
        }
        dvx_pull_agent(&p, "reader", NULL);
        ASSERT(dvx_run(&p) && !dvx_ok(&p));
        ASSERT_STR_EQ(p.reply.error.code, "MAIL_CURSOR_STALE");
        dvx_end(&p);
        ASSERT(!dvx_ack_token("reader", "0|../outbox:1"));
        dvx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static bool dvx_keep_ref(const char *ref, void *ctx)
{
    return strcmp(ref, (const char *)ctx) == 0;
}

static int test_mail_filtered_crlf_hash(void)
{
    int failures = 0;
    TEST("mail: filtered CRLF row preserves raw hash and cursor") {
        struct dvx_call p;
        char cursor[4096] = "";
        dvx_isolate("filtered_crlf_hash");
        dvx_import_stream("inbox.peer",
            "{\"seq\":1,\"ts\":\"2020-01-01T00:00:00Z\",\"from\":\"C\",\"to\":\"reader\",\"kind\":\"note\",\"body\":\"escaped\",\"ref\":\"fo\\u006f\",\"steer_disposition\":{\"state\":\"BLOCKED\"}}\r\n"
            "{\"seq\":2,\"ts\":\"2020-01-01T00:00:00Z\",\"from\":\"C\",\"to\":\"reader\",\"kind\":\"note\",\"body\":\"filtered\",\"ref\":\"other\"}\n"
            "{\"seq\":\"bad\",\"ref\":\"else\"}\n");
        for (int brief = 0; brief < 2; ++brief) {
            dvx_pull_agent(&p, "reader", "foo");
            ASSERT(dvx_run_mode(&p, brief != 0) && dvx_ok(&p));
            ASSERT_EQ(dvx_int(&p, "count"), 1);
            ASSERT_EQ(dvx_int(&p, "skipped"), 1);
            const struct json_value *rows = dvx_arr(&p, "rows");
            ASSERT(rows && rows->num_children == 1);
            const struct json_value *row = &rows->children[0];
            ASSERT_STR_EQ(json_get_str(json_get(row, "row_sha3")),
                "7ca99a6e8377db62bb815dd5107057f3647eff920d9db6dd7b71fc48cb26eaff");
            ASSERT_STR_EQ(json_get_str(json_get(row, "observed_disposition")), "BLOCKED");
            if (!brief) (void)snprintf(cursor, sizeof(cursor), "%s", dvx_str(&p, "next_since"));
            else ASSERT_STR_EQ(dvx_str(&p, "next_since"), cursor);
            dvx_end(&p);
        }
        dvx_restore();
        PASS();
    } _test_next:;
    dvx_restore();
    return failures;
}

static int test_mail_projection_row_parity(void)
{
    int failures=0;
    TEST("mail: projection bridge preserves pull row bytes and JSON") {
        static const char raw[]="{\"seq\":1,\"ts\":\"2020-01-01T00:00:00Z\",\"from\":\"C\",\"to\":\"reader\",\"kind\":\"note\",\"body\":\"escaped\",\"ref\":\"fo\\u006f\",\"steer_disposition\":{\"state\":\"BLOCKED\"}}\r\n";
        struct dvx_call p; struct dev_mail_locator loc; struct json_value projected;
        char a[16384],b[16384];
        dvx_isolate("projection_row_parity"); dvx_import_stream("inbox.peer",raw);
        dvx_pull_agent(&p,"reader","foo"); ASSERT(dvx_run_mode(&p,false) && dvx_ok(&p));
        const struct json_value *rows=dvx_arr(&p,"rows"); ASSERT(rows && rows->num_children==1);
        ASSERT(dvm_projection_parse(raw,strlen(raw),"inbox.peer.jsonl",0,&loc,&projected));
        size_t x=json_write(&rows->children[0],a,sizeof(a)), y=json_write(&projected,b,sizeof(b));
        ASSERT(x>0 && x<sizeof(a) && x==y && !strcmp(a,b));
        ASSERT_STR_EQ(loc.ref,"foo"); ASSERT_EQ(loc.end,(int64_t)strlen(raw));
        json_free(&projected); dvx_end(&p); dvx_restore(); PASS();
    } _test_next:;
    dvx_restore(); return failures;
}

#if defined(ZCL_TESTING) && defined(__linux__)
static void dvx_projection_fail_parse(void) { zcl_alloc_fault_fail_next("json_string"); }
#endif

#if defined(ZCL_TESTING) && defined(__linux__)
static bool dvx_projection_maintenance(const char *root,bool conflict,
                                        struct zcl_command_reply *reply)
{
    struct json_value input; json_init(&input); json_set_object(&input);
    bool ok=json_push_kv_bool(&input,"mail-history",true) &&
        json_push_kv_str(&input,"state-root",root) &&
        (!conflict || json_push_kv_str(&input,"index","must-not-be-used"));
    const struct zcl_command_spec *spec=
        zcl_command_registry_find(zcl_command_catalog(),"dev.index.ingest",NULL);
    struct zcl_command_input_descriptor descriptor;
    ok=ok && zcl_command_registry_input_descriptor(spec,"mail-history",&descriptor) &&
        descriptor.type==JSON_BOOL;
    char why[192];
    ok=ok && zcl_command_registry_input_validate(spec,&input,why,sizeof(why));
    zcl_command_reply_init(reply,"");
    struct zcl_command_request request={.spec=spec,.input=&input,.view="normal"};
    if (ok) zcl_native_handle_dev_index_ingest(&request,reply);
    json_free(&input); return ok;
}
#endif

static int test_mail_projection_read_bounds(void)
{
    int failures=0;
#if defined(ZCL_TESTING) && defined(__linux__)
    TEST("mail: cold reads do not populate and large append rolls back") {
        static const char raw[]="{\"seq\":1,\"ts\":\"2020-01-01T00:00:00Z\",\"from\":\"C\",\"to\":\"reader\",\"kind\":\"note\",\"body\":\"x\",\"ref\":\"foo\"}\n";
        dvx_isolate("projection_bounds"); dvx_import_stream("inbox.peer",raw);
        char root[1024],path[1200],index[1200]; ASSERT(platform_state_root_existing(root,sizeof(root)));
        ASSERT(snprintf(path,sizeof(path),"%s/mail/inbox.peer.jsonl",root)>0);
        ASSERT(snprintf(index,sizeof(index),"%s/index/index.db",root)>0);
        ASSERT_EQ(chmod(path,0600),0);
        const char *refs[]={"foo"}; struct json_value rows; json_init(&rows); json_set_array(&rows);
        ASSERT(!dvm_projection_refs(refs,1,&rows));
        struct stat st; ASSERT(stat(index,&st)!=0 && errno==ENOENT);
        struct zcl_command_reply reply;
        ASSERT(dvx_projection_maintenance(root,true,&reply));
        ASSERT_STR_EQ(reply.error.code,"BAD_INPUT"); zcl_command_reply_free(&reply);
        ASSERT(stat(index,&st)!=0 && errno==ENOENT);
        ASSERT(dvx_projection_maintenance(root,false,&reply));
        ASSERT(!reply.error.code[0]);
        ASSERT_EQ(json_get_int(json_get(&reply.data,"streams")),1);
        ASSERT_EQ(json_get_int(json_get(&reply.data,"bytes")),(int64_t)strlen(raw));
        zcl_command_reply_free(&reply);
        ASSERT(dvm_projection_refs(refs,1,&rows)); ASSERT_EQ(json_size(&rows),1);
        for (int i=0;i<65;i++) dvx_import_append("inbox.peer",raw);
        (void)dvm_projection_test_tail_updates(true);
        ASSERT(!dvm_projection_refs(refs,1,&rows));
        ASSERT_EQ(dvm_projection_test_tail_updates(false),0);
        sqlite3 *db=NULL; ASSERT_EQ(sqlite3_open_v2(index,&db,SQLITE_OPEN_READONLY,NULL),SQLITE_OK);
        struct dev_mail_tuple saved;
        ASSERT(dev_mail_projection_get(db,"inbox.peer.jsonl",&saved));
        ASSERT_EQ(saved.frontier,(int64_t)strlen(raw));
        ASSERT_EQ(sqlite3_close(db),SQLITE_OK);
        ASSERT(dvx_projection_maintenance(root,false,&reply));
        ASSERT(!reply.error.code[0]); zcl_command_reply_free(&reply);
        ASSERT(dvm_projection_refs(refs,1,&rows)); ASSERT_EQ(json_size(&rows),66);
        json_free(&rows); dvx_restore(); PASS();
    } _test_next:;
    dvx_restore();
#endif
    return failures;
}

static int test_mail_projection_prefix_reuse(void)
{
    int failures=0;
#if defined(ZCL_TESTING) && defined(__linux__)
    TEST("mail: append reuses first hash prefix at SHA3 and read boundaries") {
        static const size_t sizes[]={0,135,136,137,65535,65536,65537};
        static const char tail[]="{\"seq\":1,\"ts\":\"2020-01-01T00:00:00Z\",\"from\":\"C\",\"to\":\"reader\",\"kind\":\"note\",\"body\":\"x\",\"ref\":\"foo\"}\r\n";
        char prefix[65538];
        for (size_t i=0;i<sizeof(sizes)/sizeof(sizes[0]);i++) {
            size_t old=sizes[i];
            dvx_isolate("projection_prefix_reuse");
            memset(prefix,old>8192 ? 'x' : '\n',old);
            if (old>8192) prefix[old-1]='\n';
            prefix[old]=0;
            dvx_import_stream("inbox.peer",prefix);
            char root[1024],path[1200]; ASSERT(platform_state_root_existing(root,sizeof(root)));
            ASSERT(snprintf(path,sizeof(path),"%s/mail/inbox.peer.jsonl",root)>0);
            ASSERT_EQ(chmod(path,0600),0);
            size_t streams=0; int64_t bytes=0;
            ASSERT(dvm_projection_rebuild_history(NULL,&streams,&bytes));
            ASSERT_EQ(streams,1); ASSERT_EQ(bytes,(int64_t)old);
            dvx_import_append("inbox.peer",tail);
            const char *refs[]={"foo"}; struct json_value rows; json_init(&rows); json_set_array(&rows);
            (void)dvm_projection_test_hash_bytes(true);
            (void)dvm_projection_test_tail_updates(true);
            ASSERT(dvm_projection_refs(refs,1,&rows)); ASSERT_EQ(json_size(&rows),1);
            ASSERT_EQ(dvm_projection_test_tail_updates(false),1);
            /* First full hash + suffix scan + final full verification. */
            ASSERT_EQ(dvm_projection_test_hash_bytes(false),2*(old+strlen(tail))+strlen(tail));
            const struct json_value *row=json_at(&rows,0);
            ASSERT_EQ(json_get_int(json_get(row,"row_offset")),(int64_t)old);
            ASSERT_STR_EQ(json_get_str(json_get(row,"row_sha3")),
                "7864c01604820e3ee5112c2c1f2d48183c7fe48cca65752f47109158855a1033");
            json_free(&rows); dvx_restore();
        }
        PASS();
    } _test_next:;
    dvx_restore();
#endif
    return failures;
}

static int test_mail_projection_parse_failure(void)
{
    int failures=0;
#if defined(ZCL_TESTING) && defined(__linux__)
    TEST("mail: failed parse cannot publish incomplete cache") {
        static const char raw[]="{\"seq\":1,\"ts\":\"2020-01-01T00:00:00Z\",\"from\":\"C\",\"to\":\"reader\",\"kind\":\"note\",\"body\":\"x\",\"ref\":\"foo\",\"steer_disposition\":{\"state\":\"BLOCKED\"}}\n";
        dvx_isolate("projection_parse_failure"); dvx_import_stream("inbox.peer",raw);
        char root[1024],path[1200]; ASSERT(platform_state_root_existing(root,sizeof(root)));
        ASSERT(snprintf(path,sizeof(path),"%s/mail/inbox.peer.jsonl",root)>0); ASSERT_EQ(chmod(path,0600),0);
        const char *refs[]={"foo"}; struct json_value rows; json_init(&rows); json_set_array(&rows);
        size_t streams; int64_t bytes;
        dvm_projection_test_before_parse(dvx_projection_fail_parse);
        ASSERT(!dvm_projection_rebuild_history(NULL,&streams,&bytes));
        ASSERT(!dvm_projection_refs(refs,1,&rows)); ASSERT_EQ(json_size(&rows),0);
        dvm_projection_test_before_parse(NULL); zcl_alloc_fault_clear();
        ASSERT(dvm_projection_rebuild_history(NULL,&streams,&bytes));
        ASSERT(dvm_projection_refs(refs,1,&rows)); ASSERT_EQ(json_size(&rows),1);
        (void)dvm_projection_test_warm_hits(true);
        ASSERT(dvm_projection_refs(refs,1,&rows)); ASSERT(dvm_projection_test_warm_hits(false)>0);
        json_free(&rows); dvx_restore(); PASS();
    } _test_next:;
    dvm_projection_test_before_parse(NULL); zcl_alloc_fault_clear(); dvx_restore();
#endif
    return failures;
}

static int test_mail_ref_escaped_and_skipped(void)
{
    int failures = 0;
    TEST("mail: filtered pulls decode escaped refs and count malformed rows") {
        struct dvx_call p;
        dvx_isolate("escaped_ref_skipped");
        dvx_import_stream("inbox.peer",
            "{\"seq\":1,\"ts\":\"2020-01-01T00:00:00Z\",\"from\":\"C\","
            "\"to\":\"reader\",\"kind\":\"note\",\"body\":\"escaped\","
            "\"ref\":\"fo\\u006f\"}\n"
            "{\"seq\":\"bad\",\"ref\":\"else\"}\n");
        for (int brief = 0; brief < 2; ++brief) {
            dvx_pull_agent(&p, "reader", "foo");
            ASSERT(dvx_run_mode(&p, brief != 0) && dvx_ok(&p));
            ASSERT_EQ(dvx_int(&p, "count"), 1);
            ASSERT_EQ(dvx_int(&p, "skipped"), 1);
            const struct json_value *rows = dvx_arr(&p, "rows");
            ASSERT(rows && rows->num_children == 1);
            ASSERT_STR_EQ(json_get_str(json_get(&rows->children[0], "ref")), "foo");
            dvx_end(&p);
        }
        dvx_pull_token(&p, "0|", NULL);
        g_dvx_after_probe_calls = 0;
        zcl_devagent_mail_test_set_after_brief_probe(dvx_append_after_brief_probe);
        zcl_native_handle_dev_agent_mail_brief_filtered(&p.request, &p.reply,
                                                        dvx_keep_ref, (void *)"foo");
        zcl_devagent_mail_test_set_after_brief_probe(NULL);
        ASSERT(dvx_ok(&p));
        ASSERT_EQ(g_dvx_after_probe_calls, 1);
        ASSERT_EQ(dvx_int(&p, "count"), 1);
        ASSERT_EQ(dvx_int(&p, "skipped"), 1);
        ASSERT_STR_EQ(json_get_str(json_get(&dvx_arr(&p, "rows")->children[0], "ref")), "foo");
        dvx_end(&p);
        dvx_restore();
        PASS();
    } _test_next:;
    zcl_devagent_mail_test_set_after_brief_probe(NULL);
    dvx_restore();
    return failures;
}

#if !defined(_WIN32)
static int test_mail_ack_sync(int mode);
#endif
static int test_mail_independent_cursor(void)
{
    int failures = 0;
    TEST("mail: scalar resume refuses a later independently sequenced stream") {
        struct dvx_call p;
        dvx_isolate("independent_cursor");
        dvx_import_stream("inbox-a",
            "{\"seq\":20,\"ts\":\"2026-09-09T00:00:00Z\",\"from\":\"alice\","
            "\"to\":\"bob\",\"kind\":\"note\",\"body\":\"first\",\"ref\":\"\"}\n");
        dvx_pull(&p, 0, NULL, NULL);
        ASSERT(dvx_run(&p) && dvx_ok(&p));
        ASSERT_EQ(dvx_int(&p, "count"), 1);
        ASSERT_EQ(dvx_int(&p, "cursor"), 20);
        dvx_end(&p);
        dvx_import_stream("inbox-c",
            "{\"seq\":1,\"ts\":\"2026-09-09T00:00:01Z\",\"from\":\"carol\","
            "\"to\":\"bob\",\"kind\":\"note\",\"body\":\"later\",\"ref\":\"\"}\n");
        dvx_pull(&p, 20, "carol", "note");
        ASSERT(dvx_run(&p));
        ASSERT(!dvx_ok(&p));
        ASSERT_STR_EQ(p.reply.error.code, "MAIL_CURSOR_AMBIGUOUS");
        ASSERT(!p.reply.error.mutated);
        ASSERT(dvx_arr(&p, "rows") == NULL);
        ASSERT(dvx_cursor_refusal_serializes(&p));
        dvx_end(&p);
        dvx_pull(&p, 0, NULL, NULL);
        ASSERT(dvx_run(&p) && dvx_ok(&p));
        ASSERT_EQ(dvx_int(&p, "count"), 2);
        dvx_end(&p);
        dvx_restore();
        PASS();
    }
_test_next:;
    dvx_restore();
#if !defined(_WIN32)
    failures += test_mail_ack_sync(1);
    failures += test_mail_ack_sync(2);
#endif
    return failures;
}

#if !defined(_WIN32)
/* Admission is a function of the body alone. Its own group function so
 * that adding a directory or a vector never pushes the main one over the
 * complexity cap. POSIX-only, because it chdir()s. */
static int test_mail_cwd_invariance(void)
{
    int failures = 0;
    /* ── B's durable regression, ported into this group ───────────────────
     * Same authenticated directive bytes plus same receiver state must give
     * the same admission verdict, wherever the process happens to be
     * running. */

    TEST("mail: one directive body gets one verdict from every directory") {
        char body[PATH_MAX + 256];
        char verdict[128];
        dvx_isolate("cwd_invariance");
        /* The pre-final cross-box directive: an absolute workspace, a
         * relative scope, a gate, a prompt. The absolute path is written
         * from this run's own state dir, so no operator path is spelled
         * out here and the body is still the shape that moved. */
        (void)snprintf(body, sizeof(body),
                       "muse-workspace: %s/trains/muse-accept-tree\n"
                       "muse-scope: tests/harness/src/test_hex_codec.c\n"
                       "muse-gate: hex_codec\n\n"
                       "Add one harmless explanatory comment.",
                       g_dvx_state);
        ASSERT(dvx_one_verdict(body, verdict, sizeof(verdict)));
        /* And the one verdict is the refusal: an absolute path in a body
         * that crosses hosts carries no authority anywhere. */
        ASSERT_STR_EQ(verdict, "MAIL_REFUSED_PATH");
        dvx_restore();
        PASS();
    }

    TEST("mail: a relative directive is admitted from every directory") {
        char verdict[128];
        dvx_isolate("cwd_relative");
        ASSERT(dvx_one_verdict("muse-scope: src/x.c", verdict,
                               sizeof(verdict)));
        ASSERT_STR_EQ(verdict, "");
        ASSERT(dvx_one_verdict("muse-gate: hex_codec\n"
                               "muse-scope: tests/harness/src/a.c",
                               verdict, sizeof(verdict)));
        ASSERT_STR_EQ(verdict, "");
        ASSERT(dvx_one_verdict("nothing here but plain words", verdict,
                               sizeof(verdict)));
        ASSERT_STR_EQ(verdict, "");
        dvx_restore();
        PASS();
    }

    TEST("mail: public web references are admitted from every directory") {
        static const char *const references[] = {
            "reference https://example.org/reference",
            "reference http://example.org/reference",
            "reference HTTPS://example.org/reference",
            "reference hTtP://example.org/reference",
        };
        char verdict[128];
        dvx_isolate("cwd_web_reference");
        for (size_t i = 0; i < sizeof(references) / sizeof(references[0]); i++) {
            ASSERT(dvx_one_verdict(references[i], verdict, sizeof(verdict)));
            ASSERT_STR_EQ(verdict, "");
        }
        dvx_restore();
        PASS();
    }

    TEST("mail: a foreign path is refused from every directory") {
        static const char *const hostile[] = {
            /* B's four fail-closed vectors. */
            "please read /etc/shadow",
            "key at ~/.ssh/id_rsa",
            "see /var/log/auth.log",
            "climb out: tests/../../../etc/passwd",
            /* The same climb toward a target NO marker matches, so only the
             * ".." SEGMENT rule can refuse it: delete that rule and this
             * line is admitted. B's climbing vector above refuses either
             * way, because the substring it climbs toward is on the marker
             * list. */
            "climb out: tests/../../../secrets/x",
            "a/../../b names the same place",
            /* A Windows drive path, both spellings. B's oracle claims this
             * vector in prose and has no case for it, so nothing there
             * would notice dvm_has_drive_path() breaking.
             *
             * KEEP THESE OFF THE TWO HOME PREFIXES, the Linux one and the
             * macOS one. check-no-operator-paths derives its
             * operator-identity tokens FROM the tree: a home-prefixed
             * absolute path in any tracked file mints the account segment
             * after that prefix as an identity, then hunts that word
             * through every file. Windows/Temp trips nothing. */
            "copied to C:\\Windows\\Temp\\notes.txt",
            "fetched C:/Windows/Temp/notes.txt",
            "reference https://example.org/C:/Windows/Temp/notes.txt",
            "reference https://example.org/../../secrets/x",
            "reference https://example.org then C:/Windows/Temp/notes.txt",
        };
        char verdict[128];
        size_t i;
        dvx_isolate("cwd_hostile");
        for (i = 0; i < sizeof(hostile) / sizeof(hostile[0]); i++) {
            ASSERT(dvx_one_verdict(hostile[i], verdict, sizeof(verdict)));
            ASSERT_STR_EQ(verdict, "MAIL_REFUSED_PATH");
        }
        ASSERT(dvx_outbox_empty());
        dvx_restore();
        PASS();
    }
_test_next:;
    return failures;
}
#endif /* !defined(_WIN32) */

/* A board-carrying transport appends board_post and board_signer to the
 * row it imported. Pull hands both back verbatim for the receiver to
 * verify; a row without them reads "", and a value too long to be a post
 * id or a host key reads "" too, never a truncated prefix. Post has no
 * input for either: only a transport writes them. */
static int test_mail_utf8_ref(void);
static int test_mail_board_fields(void)
{
    int failures = 0;
    failures += test_mail_utf8_ref();
    TEST("mail: pull returns board_post and board_signer a transport appended") {
        static const char id[] =
            "1111111111111111111111111111111111111111111111111111111111111111";
        static const char host[] =
            "2222222222222222222222222222222222222222222222222222222222222222";
        char line[1024];
        struct dvx_call p;
        const struct json_value *rows;
        dvx_isolate("board_fields");
        (void)snprintf(line, sizeof(line),
            "{\"seq\":1,\"ts\":\"2020-01-01T00:00:00Z\",\"from\":\"chatgpt\","
            "\"to\":\"node-b\",\"kind\":\"directive\",\"body\":\"go\","
            "\"ref\":\"job-1\",\"board_post\":\"%s\",\"board_signer\":\"%s\"}\n"
            "{\"seq\":2,\"ts\":\"2020-01-01T00:00:01Z\",\"from\":\"chatgpt\","
            "\"to\":\"node-b\",\"kind\":\"directive\",\"body\":\"go\","
            "\"ref\":\"job-2\",\"board_post\":\"%s0\"}\n"
            "{\"seq\":3,\"ts\":\"2020-01-01T00:00:02Z\",\"from\":\"chatgpt\","
            "\"to\":\"node-b\",\"kind\":\"directive\",\"body\":\"go\","
            "\"ref\":\"job-3\"}\n",
            id, host, id);
        dvx_import_stream("inbox.node-a", line);
        dvx_pull(&p, 0, NULL, NULL);
        ASSERT(dvx_run(&p) && dvx_ok(&p));
        ASSERT_EQ(dvx_int(&p, "count"), 3);
        rows = dvx_arr(&p, "rows");
        ASSERT(rows != NULL);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(rows, 0), "board_post")), id);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(rows, 0), "board_signer")),
                      host);
        /* 65 hex digits is not a post id: empty, never the first 64. */
        ASSERT_STR_EQ(json_get_str(json_get(json_at(rows, 1), "board_post")), "");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(rows, 2), "board_post")), "");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(rows, 2), "board_signer")),
                      "");
        dvx_end(&p);
        /* Post takes no board field: the registry refuses the key. */
        dvx_begin(&p);
        (void)json_push_kv_str(&p.input, "action", "post");
        (void)json_push_kv_str(&p.input, "to", "node-b");
        (void)json_push_kv_str(&p.input, "kind", "directive");
        (void)json_push_kv_str(&p.input, "body", "forge");
        (void)json_push_kv_str(&p.input, "board_post", id);
        ASSERT(!dvx_run(&p));
        dvx_end(&p);
        dvx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

static int test_mail_utf8_ref(void)
{
    int failures = 0;
    TEST("mail: invalid UTF-8 ref refuses before append; Unicode is exact") {
        struct dvx_call c;
        char maildir[1100], path[1200], line[8192];
        const char *text = "caf\xc3\xa9\n\"\\";
        const char *binding = "0123456789abcdef0123456789abcdef";
        FILE *f;
        struct json_value row;
        dvx_isolate("utf8-ref");
        dvx_post(&c, "alice", "bob", "note", "hello");
        ASSERT(json_push_kv_str(&c.input, "ref", "a\xff" "b"));
        ASSERT(dvx_run(&c));
        ASSERT(!dvx_ok(&c));
        ASSERT_STR_EQ(c.reply.error.code, "BAD_INPUT");
        dvx_end(&c);
        ASSERT(dvx_outbox_empty());
        dvx_post(&c, "alice", "bob", "note", "a\xff" "b");
        ASSERT(dvx_run(&c));
        ASSERT(!dvx_ok(&c));
        ASSERT_STR_EQ(c.reply.error.code, "BAD_INPUT");
        dvx_end(&c);
        ASSERT(dvx_outbox_empty());
        dvx_post(&c, "alice", "bob", "note", text);
        ASSERT(json_push_kv_str(&c.input, "ref", text));
        ASSERT(json_push_kv_str(&c.input, "sender_binding", binding));
        ASSERT(dvx_run(&c));
        ASSERT(dvx_ok(&c));
        dvx_end(&c);
        dvx_maildir(maildir, sizeof(maildir));
        ASSERT(snprintf(path, sizeof(path), "%s/outbox.jsonl", maildir) < (int)sizeof(path));
        f = fopen(path, "r");
        ASSERT(f != NULL);
        bool read = fgets(line, sizeof(line), f) != NULL;
        ASSERT_EQ(fclose(f), 0);
        ASSERT(read);
        ASSERT(zutf8_validate_n(line, strlen(line)));
        ASSERT(json_valid(line, strlen(line)));
        json_init(&row);
        ASSERT(json_read(&row, line, strlen(line)));
        ASSERT_STR_EQ(json_get_str(json_get(&row, "ref")), text);
        ASSERT_STR_EQ(json_get_str(json_get(&row, "body")), text);
        ASSERT_STR_EQ(json_get_str(json_get(&row, "sender_binding")), binding);
        json_free(&row);
        PASS();
    }
_test_next:;
    dvx_restore();
    return failures;
}

#if !defined(_WIN32)
static int dvx_sync_mode;
static bool dvx_overlap_exact;
static char dvx_cursor_path[1200];

static bool dvx_cursor_exact(const char *want)
{
    char text[64] = {0};
    FILE *f = fopen(dvx_cursor_path, "r");
    if (!f) return false;
    size_t n = fread(text, 1, sizeof(text) - 1, f);
    return fclose(f) == 0 && n == strlen(want) && strcmp(text, want) == 0;
}

static bool dvx_ack_ok(long long cursor)
{
    struct dvx_call a;
    dvx_ack(&a, "alice", cursor);
    bool ok = dvx_run(&a) && dvx_ok(&a);
    dvx_end(&a);
    return ok;
}

int zcl_devagent_mail_test_sync(int fd);
int zcl_devagent_mail_test_sync(int fd)
{
    if (dvx_sync_mode == 1) { errno = EIO; return -1; }
    if (dvx_sync_mode == 2) {
        struct dvx_call a;
        dvx_sync_mode = 0;
        dvx_ack(&a, "alice", 7);
        bool installed = dvx_run(&a) && dvx_ok(&a);
        dvx_end(&a);
        dvx_overlap_exact = installed && pwrite(fd, "12\n", 3, 0) == 3 &&
            dvx_cursor_exact("7\n");
    }
    return fsync(fd);
}

static int test_mail_ack_sync(int mode)
{
    int failures = 0;
    TEST("mail: ack flush refusal preserves OLD; overlap keeps installs whole") {
        struct dvx_call a;
        dvx_isolate("acksync");
        (void)snprintf(dvx_cursor_path, sizeof(dvx_cursor_path),
                       "%s/z23/dev/mail/cursor.alice", g_dvx_state);
        ASSERT(dvx_ack_ok(7));
        dvx_sync_mode = mode;
        dvx_overlap_exact = false;
        dvx_ack(&a, "alice", 12);
        ASSERT(dvx_run(&a));
        ASSERT(dvx_ok(&a) == (mode == 2));
        ASSERT(dvx_cursor_exact(mode == 1 ? "7\n" : "12\n"));
        ASSERT(mode == 1 || dvx_overlap_exact);
        dvx_end(&a);
        dvx_sync_mode = 0;
        ASSERT(dvx_ack_ok(12));
        ASSERT(dvx_cursor_exact("12\n"));
        PASS();
    }
_test_next:;
    dvx_sync_mode = 0;
    dvx_restore();
    return failures;
}
#endif

static void dvx_exact_input(struct dvx_call *c, const char *stream,
    long long offset, long long seq, const char *hash, const char *ref)
{
    dvx_begin(c);
    (void)json_push_kv_str(&c->input, "action", "exact");
    (void)json_push_kv_str(&c->input, "stream", stream);
    (void)json_push_kv_int(&c->input, "row_offset", offset);
    (void)json_push_kv_int(&c->input, "seq", seq);
    (void)json_push_kv_str(&c->input, "row_sha3", hash);
    (void)json_push_kv_str(&c->input, "ref", ref);
}

static bool dvx_exact_check(const char *stream, long long offset,
    long long seq, const char *hash, const char *ref, const char *raw)
{
    struct dvx_call c;
    dvx_exact_input(&c, stream, offset, seq, hash, ref);
    bool ok = dvx_run(&c) && dvx_ok(&c) == (raw != NULL);
    if (raw) ok = ok && !strcmp(dvx_str(&c, "raw_line"), raw) &&
        !strcmp(dvx_str(&c, "row_sha3"), hash) && dvx_int(&c, "row_offset") == offset;
    else ok = ok && json_get(&c.reply.data, "raw_line") == NULL;
    dvx_end(&c);
    return ok;
}

#if !defined(_WIN32)
static bool dvx_exact_mismatch(const char *stream, long long seq, const char *hash,
                               const char *ref, const char *message)
{
    struct dvx_call c;
    dvx_exact_input(&c, stream, 0, seq, hash, ref);
    bool ok = dvx_run(&c) && !dvx_ok(&c) &&
        !strcmp(c.reply.error.code, "MAIL_EXACT_MISMATCH") &&
        strstr(c.reply.error.message, message) != NULL &&
        json_get(&c.reply.data, "raw_line") == NULL;
    dvx_end(&c);
    return ok;
}
#endif

#if !defined(_WIN32)
static void dvx_exact_append_race(void)
{
    dvx_import_append("inbox.a", "{}\n");
}
#endif

static int test_mail_exact_locator(void)
{
    int failures = 0;
    TEST("mail: exact locator preserves earlier repeated-ref bytes and refuses mismatches") {
        dvx_isolate("exact_mail");
        const char *first = "{\"seq\":7,\"ts\":\"2026-10-14T00:00:00Z\",\"from\":\"a\",\"to\":\"b\",\"kind\":\"note\",\"body\":\"earlier\",\"ref\":\"repeat\"}\n";
        const char *second = "{\"seq\":7,\"ts\":\"2026-10-14T00:00:01Z\",\"from\":\"b\",\"to\":\"a\",\"kind\":\"ack\",\"body\":\"later\",\"ref\":\"repeat\"}\n";
        dvx_import_stream("inbox.a", first);
        dvx_import_stream("inbox.b", second);
        struct dvx_call p;
        dvx_pull(&p, 0, NULL, NULL);
        ASSERT(dvx_run(&p) && dvx_ok(&p));
        ASSERT_EQ(dvx_int(&p, "count"), 2);
        const struct json_value *row = json_at(dvx_arr(&p, "rows"), 0);
        char hash[65];
        (void)snprintf(hash, sizeof(hash), "%s", json_get_str(json_get(row, "row_sha3")));
        ASSERT_STR_EQ(hash, "a60a613ff26562fd83777e92347219d70e33e58b947e5937a1f61a40891714ab");
        ASSERT_STR_EQ(json_get_str(json_get(row, "stream")), "inbox.a.jsonl");
        ASSERT_EQ(json_get_int(json_get(row, "row_offset")), 0);
        dvx_end(&p);
#if defined(_WIN32)
        ASSERT(dvx_exact_check("inbox.a.jsonl", 0, 7, hash, "repeat", NULL));
#else
        ASSERT(dvx_exact_check("inbox.a.jsonl", 0, 7, hash, "repeat", first));
        zcl_devagent_mail_test_set_after_exact_read(dvx_exact_append_race);
        bool race_refused = dvx_exact_check("inbox.a.jsonl", 0, 7, hash, "repeat", NULL);
        zcl_devagent_mail_test_set_after_exact_read(NULL);
        ASSERT(race_refused);
        ASSERT(dvx_exact_mismatch("inbox.b.jsonl", 7, hash, "repeat", "row_sha3"));
        ASSERT(dvx_exact_check("inbox.a.jsonl", 1, 7, hash, "repeat", NULL));
        ASSERT(dvx_exact_mismatch("inbox.a.jsonl", 8, hash, "repeat", "sequence"));
        ASSERT(dvx_exact_mismatch("inbox.a.jsonl", 7, hash, "wrong", "reference"));
        ASSERT(dvx_exact_check("../inbox.a.jsonl", 0, 7, hash, "repeat", NULL));
        ASSERT(dvx_exact_check("missing.jsonl", 0, 7, hash, "repeat", NULL));
        dvx_import_append("inbox.a", second);
        ASSERT(dvx_exact_check("inbox.a.jsonl", 0, 7, hash, "repeat", first));
        dvx_import_stream("inbox.a", second);
        ASSERT(dvx_exact_check("inbox.a.jsonl", 0, 7, hash, "repeat", NULL));
        dvx_import_stream("inbox.a", first);
        ASSERT(dvx_exact_check("inbox.a.jsonl", 0, 7, hash, "repeat", first));
        char dir[1024], path[1200];
        dvx_maildir(dir, sizeof(dir));
        ASSERT(chmod(dir, 0777) == 0);
        bool permissive_refused = dvx_exact_check("inbox.a.jsonl", 0, 7, hash, "repeat", NULL);
        ASSERT(chmod(dir, 0700) == 0);
        ASSERT(permissive_refused);
        (void)snprintf(path, sizeof(path), "%s/inbox.a.jsonl", dir);
        ASSERT(truncate(path, (off_t)(strlen(first) - 1)) == 0);
        ASSERT(dvx_exact_check("inbox.a.jsonl", 0, 7, hash, "repeat", NULL));
        ASSERT(unlink(path) == 0);
        ASSERT(symlink("inbox.b.jsonl", path) == 0);
        ASSERT(dvx_exact_check("inbox.a.jsonl", 0, 7, hash, "repeat", NULL));
        ASSERT(unlink(path) == 0);
        ASSERT(mkdir(path, 0700) == 0);
        ASSERT(dvx_exact_check("inbox.a.jsonl", 0, 7, hash, "repeat", NULL));
        ASSERT(rmdir(path) == 0);
#endif
        dvx_restore();
        PASS();
    } _test_next:;
    zcl_devagent_mail_test_set_after_exact_read(NULL);
    dvx_restore();
    return failures;
}

static int test_mail_exact_maximum(void)
{
    int failures = 0;
    TEST("mail: maximum escaped body retains exact bytes in bounded native envelope") {
        dvx_isolate("exact_maximum");
        char body[4097];
        memset(body, '"', 3800); memset(body + 3800, 'a', 296); body[4096] = '\0';
        ASSERT(dvx_post_ref("a", "b", "maximum", body));
        struct dvx_call p;
        dvx_pull(&p, 0, NULL, NULL);
        ASSERT(dvx_run(&p) && dvx_ok(&p));
        const struct json_value *row = json_at(dvx_arr(&p, "rows"), 0);
        struct dvx_call exact;
        dvx_exact_input(&exact, "outbox.jsonl", 0, json_get_int(json_get(row, "seq")),
            json_get_str(json_get(row, "row_sha3")), "maximum");
        dvx_end(&p);
#if defined(_WIN32)
        ASSERT(dvx_run(&exact) && !dvx_ok(&exact));
        ASSERT_STR_EQ(exact.reply.error.code, "MAIL_EXACT_UNAVAILABLE");
#else
        struct zcl_command_spec spec = *exact.request.spec;
        spec.handler = zcl_native_handle_dev_agent_mail;
        char wire[32769];
        enum zcl_command_exit rc;
        size_t n = zcl_command_registry_execute_json(zcl_command_catalog(), &spec, NULL,
            &exact.input, false, DVX_PATH, "full", 32768, 0, NULL, wire, sizeof(wire), &rc);
        ASSERT(n > 0 && n <= 32768 && rc == ZCL_COMMAND_EXIT_OK);
        struct json_value result;
        json_init(&result);
        ASSERT(json_read(&result, wire, n));
        const struct json_value *data = json_get(&result, "data");
        ASSERT_STR_EQ(json_get_str(json_get(data, "body")), body);
        const char *raw = json_get_str(json_get(data, "raw_line"));
        ASSERT(raw && strlen(raw) > 7900 && raw[strlen(raw) - 1] == '\n');
        json_free(&result);
#endif
        dvx_end(&exact);
        dvx_restore();
        PASS();
    } _test_next:;
    dvx_restore();
    return failures;
}

static int test_mail_exact_malformed(void)
{
    int failures = 0;
    TEST("mail: matching digest never admits malformed JSONL or partial selectors") {
        dvx_isolate("exact_malformed");
        const char *const records[] = {
            "{\"seq\":7junk,\"ts\":\"t\",\"from\":\"a\",\"to\":\"b\",\"kind\":\"note\",\"body\":\"bad\",\"ref\":\"repeat\"}\n",
            "{\"seq\":7,\"ts\":\"t\",\"from\":\"a\",\"to\":\"b\",\"kind\":\"note\",\"body\":false,\"ref\":\"repeat\"}\n",
            "{\"seq\":7,\"ts\":\"t\",\"from\":\"a\",\"to\":\"b\",\"kind\":\"note\",\"body\":\"bad\",\"ref\":\"repeat\",\"board_post\":7}\n"};
        for (size_t i = 0; i < sizeof(records) / sizeof(records[0]); i++) {
            dvx_import_stream("inbox.a", records[i]);
            static const char domain[] = "z23.devagent.mail.row.v1";
            struct sha3_256_ctx ctx; unsigned char sum[32]; char hash[65];
            sha3_256_init(&ctx);
            sha3_256_write(&ctx, (const unsigned char *)domain, sizeof(domain));
            sha3_256_write(&ctx, (const unsigned char *)records[i], strlen(records[i]));
            sha3_256_finalize(&ctx, sum); zcl_hex_encode(sum, sizeof(sum), hash);
#if defined(_WIN32)
            ASSERT(dvx_exact_check("inbox.a.jsonl", 0, 7, hash, "repeat", NULL));
#else
            ASSERT(dvx_exact_mismatch("inbox.a.jsonl", 7, hash, "repeat", "invalid"));
#endif
        }
        struct dvx_call partial;
        dvx_begin(&partial);
        (void)json_push_kv_str(&partial.input, "action", "exact");
        (void)json_push_kv_str(&partial.input, "stream", "inbox.a.jsonl");
        ASSERT(dvx_run(&partial) && !dvx_ok(&partial));
        ASSERT_STR_EQ(partial.reply.error.code, "BAD_INPUT");
        dvx_end(&partial);
        dvx_restore();
        PASS();
    } _test_next:;
    dvx_restore();
    return failures;
}

static int test_mail_exact_nul(void)
{
    int failures = 0;
    TEST("mail: embedded NUL never produces an exact locator") {
        dvx_isolate("exact_nul");
        dvx_import_stream("inbox.a", "{}");
        char dir[1024], path[1200];
        dvx_maildir(dir, sizeof(dir));
        (void)snprintf(path, sizeof(path), "%s/inbox.a.jsonl", dir);
        const char bytes[] = "{\"seq\":7,\"ts\":\"t\",\"from\":\"a\",\"to\":\"b\",\"kind\":\"note\",\"body\":\"x\",\"ref\":\"repeat\"}\0\n";
        FILE *f = fopen(path, "wb");
        ASSERT(f != NULL);
        bool written = fwrite(bytes, 1, sizeof(bytes) - 1, f) == sizeof(bytes) - 1;
        written = fclose(f) == 0 && written;
        ASSERT(written);
        struct dvx_call p;
        dvx_pull(&p, 0, NULL, NULL);
        ASSERT(dvx_run(&p) && dvx_ok(&p));
        ASSERT_EQ(dvx_int(&p, "count"), 0);
        ASSERT_EQ(dvx_int(&p, "skipped"), 1);
        const char *entry = strstr(dvx_str(&p, "next_since"), "inbox.a.jsonl:");
        long long off = -1;
        ASSERT(entry && sscanf(entry, "inbox.a.jsonl:%lld", &off) == 1);
        ASSERT_EQ(off, sizeof(bytes) - 1);
        dvx_end(&p);
        dvx_restore();
        PASS();
    } _test_next:;
    dvx_restore();
    return failures;
}

static int test_mail_max_seq_boundaries(void)
{
    int failures = 0;
    TEST("mail: max sequence ignores NUL, oversized and unfinished rows") {
        dvx_isolate("max_seq_boundaries");
        dvx_import_stream("inbox.a", "");
        char dir[1024], path[1200]; dvx_maildir(dir, sizeof(dir));
        (void)snprintf(path, sizeof(path), "%s/inbox.a.jsonl", dir);
        FILE *f = fopen(path, "wb"); ASSERT(f != NULL);
        const char valid[] = "{\"seq\":42,\"ts\":\"t\",\"from\":\"a\",\"to\":\"b\",\"kind\":\"note\",\"body\":\"x\",\"ref\":\"a\"}\n";
        const char next[] = "{\"seq\":43,\"ts\":\"t\",\"from\":\"a\",\"to\":\"b\",\"kind\":\"note\",\"body\":\"y\",\"ref\":\"b\"}\n";
        const char edge[] = "{\"seq\":44,\"ts\":\"t\",\"from\":\"a\",\"to\":\"b\",\"kind\":\"note\",\"body\":\"z\",\"ref\":\"c\"}";
        const char nul[] = "{\"seq\":999,\"ts\":\"t\",\"from\":\"a\",\"to\":\"b\",\"kind\":\"note\",\"body\":\"x\",\"ref\":\"a\"}\0\n";
        bool ok = fwrite(valid, 1, sizeof(valid)-1, f) == sizeof(valid)-1 &&
                  fwrite(nul, 1, sizeof(nul)-1, f) == sizeof(nul)-1;
        for (size_t i = 0; ok && i < 10000; ++i) ok = fputc('x', f) != EOF;
        ok = ok && fputc('\n', f) != EOF && fwrite(next, 1, sizeof(next)-1, f) == sizeof(next)-1 &&
             fwrite(edge, 1, sizeof(edge)-1, f) == sizeof(edge)-1;
        for (size_t i = sizeof(edge)-1; ok && i < 8190; ++i) ok = fputc(' ', f) != EOF;
        ok = ok && fputc('\n', f) != EOF && fputs("{\"seq\":10000", f) >= 0;
        ok = fclose(f) == 0 && ok; ASSERT(ok);
        struct dvx_call p; dvx_pull(&p, 0, NULL, NULL);
        ASSERT(dvx_run(&p) && dvx_ok(&p));
        ASSERT_EQ(dvx_int(&p, "cursor"), 44);
        ASSERT_EQ(dvx_int(&p, "count"), 3);
        dvx_end(&p); dvx_restore(); PASS();
    } _test_next:;
    dvx_restore(); return failures;
}

static int test_mail_nul_line_reader(void)
{
    int failures = 0;
    TEST("mail: complete NUL lines are LONG; incomplete lines remain PARTIAL") {
        dvx_isolate("nul_line_reader");
        dvx_import_stream("inbox.a", "");
        char dir[1024], path[1200], line[256];
        dvx_maildir(dir, sizeof(dir));
        (void)snprintf(path, sizeof(path), "%s/inbox.a.jsonl", dir);
        FILE *f = fopen(path, "wb+");
        ASSERT(f != NULL);
        static const char data[] = {'{','\0','}','\n','{','}','\n','x','\0','y'};
        ASSERT_EQ(fwrite(data, 1, sizeof(data), f), sizeof(data));
        ASSERT_EQ(fseek(f, 0, SEEK_SET), 0);
        ASSERT_EQ(dvm_projection_read_line(f, line, sizeof(line)), DVM_PROJECTION_LONG);
        ASSERT_EQ(dvm_projection_read_line(f, line, sizeof(line)), DVM_PROJECTION_OK);
        ASSERT_STR_EQ(line, "{}\n");
        ASSERT_EQ(dvm_projection_read_line(f, line, sizeof(line)), DVM_PROJECTION_PARTIAL);
        ASSERT_EQ(fseek(f, 0, SEEK_END), 0);
        ASSERT(fputc('\n', f) != EOF && fflush(f) == 0);
        ASSERT_EQ(fseek(f, 7, SEEK_SET), 0);
        ASSERT_EQ(dvm_projection_read_line(f, line, sizeof(line)), DVM_PROJECTION_LONG);
        ASSERT_EQ(dvm_projection_read_line(f, line, sizeof(line)), DVM_PROJECTION_EOF);
        ASSERT_EQ(fclose(f), 0);
        dvx_restore(); PASS();
    } _test_next:;
    dvx_restore(); return failures;
}

static int test_mail_partial_sources(void)
{
    int failures = 0;
    TEST("mail: partial source marker requires a withheld row in that stream") {
        dvx_isolate("partial_sources");
        dvx_import_stream("inbox.a",
            "{\"seq\":1,\"ts\":\"t\",\"from\":\"a\",\"to\":\"b\",\"kind\":\"note\",\"body\":\"x\",\"ref\":\"a\"}\n{\"partial\"");
        dvx_import_stream("inbox.b", "{\"kind\":\"land\"}\n{\"partial\"");
        struct dvx_call p;
        dvx_pull_token(&p, "0|", NULL);
        ASSERT(dvx_run(&p) && dvx_ok(&p));
        ASSERT_EQ(dvx_int(&p, "count"), 1);
        const struct json_value *sources = dvx_arr(&p, "sources");
        ASSERT_EQ(json_size(sources), 2);
        const struct json_value *a = json_at(sources, 0);
        const struct json_value *b = json_at(sources, 1);
        ASSERT_STR_EQ(json_get_str(json_get(a, "stream")), "inbox.a.jsonl");
        ASSERT_STR_EQ(json_get_str(json_get(b, "stream")), "inbox.b.jsonl");
        ASSERT(!json_get_bool(json_get(a, "complete")));
        ASSERT(!json_get_bool(json_get(b, "complete")));
        ASSERT(json_get(a, "partial") == NULL);
        ASSERT(json_get_bool(json_get(b, "partial")));
        dvx_end(&p); dvx_restore(); PASS();
    } _test_next:;
    dvx_restore(); return failures;
}

static int test_mail_prefix_cursor(void)
{
    int failures = 0;
    struct zcl_frame fr = {0};
    struct json_value rows, row;
    json_init(&rows); json_set_array(&rows); json_init(&row); json_set_object(&row);
    TEST("mail: native prefix cursor preserves untouched streams and refuses mismatched floors") {
        ASSERT(json_push_kv_str(&row, "stream", "inbox.a.jsonl"));
        ASSERT(json_push_kv_int(&row, "row_offset", 5));
        ASSERT(json_push_kv_int(&row, "row_end", 15));
        ASSERT(json_push_back(&rows, &row));
        char token[256];
        const char *start = "0|inbox.a.jsonl:5,inbox.b.jsonl:7";
        const char *end = "0|inbox.a.jsonl:25,inbox.b.jsonl:37";
        ASSERT(zcl_devagent_mail_cursor_prefix(&fr, start, end, &rows, token, sizeof(token)));
        ASSERT_STR_EQ(token, "0|inbox.a.jsonl:15,inbox.b.jsonl:7");
        ASSERT(zcl_devagent_mail_cursor_prefix(&fr, start, "0|inbox.a.jsonl:25", &rows, token, sizeof(token)));
        ASSERT_STR_EQ(token, "0|inbox.a.jsonl:15");
        ASSERT(!zcl_devagent_mail_cursor_prefix(&fr, "1|inbox.a.jsonl:5,inbox.b.jsonl:7", end, &rows, token, sizeof(token)));
        ASSERT(!zcl_devagent_mail_cursor_prefix(&fr, start, "0|inbox.a.jsonl:10,inbox.b.jsonl:37", &rows, token, sizeof(token)));
        json_free(&rows); json_init(&rows); json_set_array(&rows);
        ASSERT(zcl_devagent_mail_cursor_prefix(&fr, start, end, &rows, token, sizeof(token)));
        ASSERT_STR_EQ(token, start);
        /* A later returned row does not cover the bytes in front of it. */
        json_free(&rows); json_init(&rows); json_set_array(&rows);
        json_free(&row); json_init(&row); json_set_object(&row);
        ASSERT(json_push_kv_str(&row, "stream", "outbox.jsonl"));
        ASSERT(json_push_kv_int(&row, "row_offset", 20));
        ASSERT(json_push_kv_int(&row, "row_end", 40));
        ASSERT(json_push_back(&rows, &row));
        ASSERT(zcl_devagent_mail_cursor_prefix(&fr, "0|outbox.jsonl:0",
                                               "0|outbox.jsonl:40", &rows,
                                               token, sizeof(token)));
        ASSERT_STR_EQ(token, "0|outbox.jsonl:0");
        json_free(&rows); json_init(&rows); json_set_array(&rows);
        json_free(&row); json_init(&row); json_set_object(&row);
        ASSERT(json_push_kv_str(&row, "stream", "outbox.jsonl"));
        ASSERT(json_push_kv_int(&row, "row_offset", 0));
        ASSERT(json_push_kv_int(&row, "row_end", 20));
        ASSERT(json_push_back(&rows, &row));
        json_free(&row); json_init(&row); json_set_object(&row);
        ASSERT(json_push_kv_str(&row, "stream", "outbox.jsonl"));
        ASSERT(json_push_kv_int(&row, "row_offset", 30));
        ASSERT(json_push_kv_int(&row, "row_end", 40));
        ASSERT(json_push_back(&rows, &row));
        ASSERT(zcl_devagent_mail_cursor_prefix(&fr, "0|outbox.jsonl:0",
                                               "0|outbox.jsonl:40", &rows,
                                               token, sizeof(token)));
        ASSERT_STR_EQ(token, "0|outbox.jsonl:20");
        PASS();
    } _test_next:;
    zcl_frame_free(&fr);
    json_free(&row); json_free(&rows);
    return failures;
}

/* The token a brief's pass over mail drains from: every stream at the
 * start of its newest `window` bytes, and no further back than a position
 * the caller's own token names. A pull resumes from it like from any
 * next_since, so the window is whole rows; a stream the window covers
 * whole starts at 0, and one whose cut falls inside a last line no newline
 * ends yet is read whole, never skipped past the row a writer may still be
 * appending. */
static int test_mail_brief_window(void)
{
    int failures = 0;
    struct zcl_frame fr = {0};
    TEST("mail: the brief window token parks each stream on a line start") {
        char token[4096], want[256], dir[1024], path[1200];
        struct stat st;
        struct dvx_call p;
        const struct json_value *rows;
        bool cut = true;
        char since[256];
        long long size, row, short_size, off3, off9;
        dvx_isolate("brief_window");
        /* Three rows of one length, and one other stream. */
        dvx_import_stream("inbox.long",
            "{\"seq\":1,\"ts\":\"2020-01-01T00:00:00Z\",\"from\":\"C\",\"to\":\"*\","
            "\"kind\":\"note\",\"body\":\"row-1\",\"ref\":\"\"}\n"
            "{\"seq\":2,\"ts\":\"2020-01-01T00:00:01Z\",\"from\":\"C\",\"to\":\"*\","
            "\"kind\":\"note\",\"body\":\"row-2\",\"ref\":\"\"}\n"
            "{\"seq\":3,\"ts\":\"2020-01-01T00:00:02Z\",\"from\":\"C\",\"to\":\"*\","
            "\"kind\":\"note\",\"body\":\"row-3\",\"ref\":\"\"}\n");
        dvx_import_stream("inbox.short",
            "{\"seq\":9,\"ts\":\"2020-01-02T00:00:00Z\",\"from\":\"D\",\"to\":\"*\","
            "\"kind\":\"note\",\"body\":\"row-9\",\"ref\":\"\"}\n");
        dvx_maildir(dir, sizeof(dir));
        (void)snprintf(path, sizeof(path), "%s/inbox.long.jsonl", dir);
        ASSERT(stat(path, &st) == 0);
        size = (long long)st.st_size;
        ASSERT(size > 0 && size % 3 == 0);
        row = size / 3;
        (void)snprintf(path, sizeof(path), "%s/inbox.short.jsonl", dir);
        ASSERT(stat(path, &st) == 0);
        short_size = (long long)st.st_size;
        /* Half the long stream: the cut falls inside its second row, so the
         * window is its third row; the short stream lies inside the window. */
        ASSERT(zcl_devagent_mail_brief_window(&fr, token, sizeof(token), size / 2, NULL, &cut));
        ASSERT(cut);
        (void)snprintf(want, sizeof(want),
                       "0|inbox.long.jsonl:%lld,inbox.short.jsonl:0", 2 * row);
        ASSERT_STR_EQ(token, want);
        ASSERT(zcl_devagent_mail_cursor_valid(token));
        dvx_pull_token(&p, token, NULL);
        ASSERT(dvx_run(&p) && dvx_ok(&p));
        rows = dvx_arr(&p, "rows");
        ASSERT(rows != NULL);
        ASSERT_EQ((long long)json_size(rows), 2);
        off3 = off9 = -1;
        for (size_t k = 0; k < json_size(rows); k++) {
            const struct json_value *r = json_at(rows, k);
            const char *body = json_get_str(json_get(r, "body"));
            if (body && strcmp(body, "row-3") == 0)
                off3 = json_get_int(json_get(r, "row_offset"));
            if (body && strcmp(body, "row-9") == 0)
                off9 = json_get_int(json_get(r, "row_offset"));
        }
        ASSERT_EQ(off3, 2 * row);
        ASSERT_EQ(off9, 0);
        dvx_end(&p);
        /* A window no shorter than either stream: nothing is cut. */
        cut = true;
        ASSERT(zcl_devagent_mail_brief_window(&fr, token, sizeof(token), size, NULL, &cut));
        ASSERT(!cut);
        ASSERT_STR_EQ(token, "0|inbox.long.jsonl:0,inbox.short.jsonl:0");
        /* One row exactly: the cut already is a line start and stays one. */
        ASSERT(zcl_devagent_mail_brief_window(&fr, token, sizeof(token), row, NULL, &cut));
        ASSERT(cut);
        (void)snprintf(want, sizeof(want),
                       "0|inbox.long.jsonl:%lld,inbox.short.jsonl:0", 2 * row);
        ASSERT_STR_EQ(token, want);
        /* The caller's own token folds in. A position older than the window
         * is kept, so the brief still has every row that came after it;
         * one inside the window moves back to the window's start. */
        (void)snprintf(since, sizeof(since),
                       "0|inbox.long.jsonl:%lld,inbox.short.jsonl:0", row);
        ASSERT(zcl_devagent_mail_brief_window(&fr, token, sizeof(token), row,
                                              since, &cut));
        ASSERT(cut);
        (void)snprintf(want, sizeof(want),
                       "0|inbox.long.jsonl:%lld,inbox.short.jsonl:0", row);
        ASSERT_STR_EQ(token, want);
        (void)snprintf(since, sizeof(since),
                       "0|inbox.long.jsonl:%lld,inbox.short.jsonl:%lld",
                       2 * row, short_size);
        ASSERT(zcl_devagent_mail_brief_window(&fr, token, sizeof(token), 2 * row,
                                              since, &cut));
        ASSERT_STR_EQ(token, want);
        /* A stream the token does not name is read whole by the resume, so
         * it is not skipped here either. One the dir no longer holds
         * changes nothing. */
        (void)snprintf(since, sizeof(since),
                       "0|inbox.gone.jsonl:5,inbox.long.jsonl:%lld", 2 * row);
        ASSERT(zcl_devagent_mail_brief_window(&fr, token, sizeof(token), 10,
                                              since, &cut));
        ASSERT(cut);
        (void)snprintf(want, sizeof(want),
                       "0|inbox.long.jsonl:%lld,inbox.short.jsonl:0", 2 * row);
        ASSERT_STR_EQ(token, want);
        /* Not a token this leaf hands out: no window, nothing cut. */
        cut = true;
        ASSERT(!zcl_devagent_mail_brief_window(&fr, token, sizeof(token), row,
                                               "1|inbox.long.jsonl", &cut));
        ASSERT(!cut);
        (void)snprintf(since, sizeof(since),
                       "0|inbox.long.jsonl:%lld,inbox.long.jsonl:%lld",
                       row, row);
        cut = true;
        ASSERT(!zcl_devagent_mail_brief_window(&fr, token, sizeof(token), row,
                                               since, &cut));
        ASSERT(!cut);
        /* A pull token's seq.max hint is not a stream. The caller's
         * positions fold in as above, the hint moves no stream, and the
         * token handed back names streams only: the hint is a pull's
         * observation, not a position this pass parked. */
        (void)snprintf(since, sizeof(since),
                        "0|inbox.long.jsonl:%lld,inbox.short.jsonl:%lld,"
                        "seq.max:9", row, short_size);
        cut = false;
        ASSERT(zcl_devagent_mail_brief_window(&fr, token, sizeof(token), row,
                                               since, &cut));
        ASSERT(cut);
        (void)snprintf(want, sizeof(want),
                       "0|inbox.long.jsonl:%lld,inbox.short.jsonl:0", row);
        ASSERT_STR_EQ(token, want);
        ASSERT(zcl_devagent_mail_cursor_valid(token));
        /* A last line no newline ends yet, with the cut inside it: the long
         * stream is read whole. The short stream's only row began before its
         * cut, so that stream starts at its end. */
        dvx_import_append("inbox.long",
            "{\"seq\":4,\"ts\":\"2020-01-01T00:00:03Z\",\"from\":\"C\",\"to\":\"*\","
            "\"kind\":\"note\",\"body\":\"row-4\",\"ref\":\"\"}");
        ASSERT(zcl_devagent_mail_brief_window(&fr, token, sizeof(token), 10, NULL, &cut));
        ASSERT(cut);
        (void)snprintf(want, sizeof(want),
                       "0|inbox.long.jsonl:0,inbox.short.jsonl:%lld", short_size);
        ASSERT_STR_EQ(token, want);
        /* No window asked: no token, and nothing said to be cut. */
        cut = true;
        ASSERT(!zcl_devagent_mail_brief_window(&fr, token, sizeof(token), 0, NULL, &cut));
        ASSERT(!cut);
        dvx_restore();
        PASS();
    } _test_next:;
    dvx_restore();
    zcl_frame_free(&fr);
    return failures;
}

/* The scan's state comes from the reply's frame and its label is still the
 * fault seam: a stream set or a page the frame refuses fails the pull by
 * name, the hook clears itself when it fires, and with nothing armed the
 * same pull answers. */
static int test_mail_frame_scratch(void)
{
    int failures = 0;
    TEST("mail: a stream set or page the frame cannot serve fails the pull by label") {
        struct dvx_call c, p;
        const struct json_value *rows;
        dvx_isolate("frame_scratch");
        dvx_post(&p, "alice", "bob", "note", "one row to pull");
        ASSERT(dvx_run(&p));
        ASSERT(dvx_ok(&p));
        dvx_end(&p);
        zcl_alloc_fault_fail_nth("devagent_mail.streams", 1);
        dvx_pull(&c, 0, NULL, NULL);
        ASSERT(dvx_run(&c));
        ASSERT(!dvx_ok(&c));
        ASSERT_STR_EQ(c.reply.error.code, "MAIL_READ_FAILED");
        ASSERT(zcl_alloc_fault_armed_label() == NULL);
        dvx_end(&c);
        zcl_alloc_fault_fail_nth("devagent_mail.page", 1);
        dvx_pull(&c, 0, NULL, NULL);
        ASSERT(dvx_run(&c));
        ASSERT(!dvx_ok(&c));
        ASSERT_STR_EQ(c.reply.error.code, "MAIL_READ_FAILED");
        ASSERT(zcl_alloc_fault_armed_label() == NULL);
        dvx_end(&c);
        zcl_alloc_fault_clear();
        dvx_pull(&c, 0, NULL, NULL);
        ASSERT(dvx_run(&c));
        ASSERT(dvx_ok(&c));
        rows = dvx_arr(&c, "rows");
        ASSERT(rows != NULL);
        ASSERT_EQ((long long)rows->num_children, 1);
        dvx_end(&c);
        dvx_restore();
        PASS();
    } _test_next:;
    dvx_restore();
    zcl_alloc_fault_clear();
    return failures;
}

/* The registry entry for the leaf, pinned to its declared keys. */
static int test_mail_leaf_registered(void)
{
    int failures = 0;
    TEST("mail: the leaf is registered with its post/pull/ack keys") {
        const struct zcl_command_spec *spec =
            zcl_command_registry_find(zcl_command_catalog(), DVX_PATH, NULL);
        ASSERT(spec != NULL);
        /* A DEV_COMMAND leaf binds its handler only in a dev build (the
         * test binary calls zcl_native_handle_dev_agent_mail directly,
         * exactly as the CLI does after input validation), so only the
         * declared keys are pinned here. */
        ASSERT(spec->input_keys && strstr(spec->input_keys, "action") != NULL);
        ASSERT(spec->input_keys && strstr(spec->input_keys, "to") != NULL);
        ASSERT(spec->input_keys && strstr(spec->input_keys, "kind") != NULL);
        ASSERT(spec->input_keys && strstr(spec->input_keys, "body") != NULL);
        ASSERT(spec->input_keys && strstr(spec->input_keys, "since") != NULL);
        ASSERT(spec->input_keys && strstr(spec->input_keys, "from") != NULL);
        ASSERT(spec->input_keys && strstr(spec->input_keys, "cursor") != NULL);
        PASS();
    }
_test_next:;
    dvx_restore();
    return failures;
}

/* A fresh state dir: the first post creates it, the row round-trips, and
 * the returned cursor reads nothing new. */
static int test_mail_first_post_roundtrip(void)
{
    int failures = 0;
    long long cursor = 0;

    TEST("mail: a missing state dir is created by the first post") {
        char maildir[1100], outbox[1200];
        struct dvx_call c;
        FILE *f;
        dvx_isolate("fresh");
        dvx_maildir(maildir, sizeof(maildir));
        (void)test_rm_rf_recursive(maildir);
        ASSERT(dvx_fresh_pull_unchanged(maildir));
        dvx_post(&c, "alice", "*", "note", "first hello");
        ASSERT(dvx_run(&c));
        ASSERT(dvx_ok(&c));
        ASSERT_STR_EQ(dvx_str(&c, "leaf"), DVX_PATH);
        ASSERT(dvx_int(&c, "seq") >= 1);
        (void)snprintf(outbox, sizeof(outbox), "%s/outbox.jsonl", maildir);
        f = fopen(outbox, "r");
        ASSERT(f != NULL);
        if (f)
            (void)fclose(f);
        cursor = dvx_int(&c, "cursor");
        dvx_end(&c);
        dvx_restore();
        PASS();
    }

    TEST("mail: post then pull returns the row") {
        struct dvx_call c, p;
        const struct json_value *rows;
        const struct json_value *row;
        dvx_isolate("roundtrip");
        dvx_post(&c, "alice", "bob", "need", "please review the lane");
        ASSERT(dvx_run(&c));
        ASSERT(dvx_ok(&c));
        ASSERT_STR_EQ(dvx_str(&c, "from"), "alice");
        ASSERT_STR_EQ(dvx_str(&c, "to"), "bob");
        ASSERT_STR_EQ(dvx_str(&c, "kind"), "need");
        ASSERT_STR_EQ(dvx_str(&c, "body"), "please review the lane");
        cursor = dvx_int(&c, "seq");
        ASSERT(cursor >= 1);
        dvx_end(&c);

        dvx_pull(&p, 0, NULL, NULL);
        ASSERT(dvx_run(&p));
        ASSERT(dvx_ok(&p));
        rows = dvx_arr(&p, "rows");
        ASSERT(rows != NULL);
        ASSERT_EQ((long long)rows->num_children, 1);
        row = &rows->children[0];
        ASSERT_STR_EQ(json_get_str(json_get(row, "from")), "alice");
        ASSERT_STR_EQ(json_get_str(json_get(row, "body")),
                      "please review the lane");
        ASSERT(dvx_int(&p, "cursor") >= cursor);
        cursor = dvx_int(&p, "cursor");
        dvx_end(&p);
        dvx_restore();
        PASS();
    }

    TEST("mail: pull with the returned cursor returns nothing") {
        struct dvx_call c, p;
        const struct json_value *rows;
        dvx_isolate("empty");
        dvx_post(&c, "alice", "*", "note", "one row");
        ASSERT(dvx_run(&c));
        ASSERT(dvx_ok(&c));
        cursor = dvx_int(&c, "cursor");
        dvx_end(&c);
        dvx_pull(&p, cursor, NULL, NULL);
        ASSERT(dvx_run(&p));
        ASSERT(dvx_ok(&p));
        rows = dvx_arr(&p, "rows");
        ASSERT(rows != NULL);
        ASSERT_EQ((long long)rows->num_children, 0);
        dvx_end(&p);
        dvx_restore();
        PASS();
    }
_test_next:;
    dvx_restore();
    return failures;
}

/* An ack persists the caller's cursor to the agent's cursor file. */
static int test_mail_ack_invalid_composite(void)
{
    int failures = 0;
    struct dvx_call a = {0};
    TEST("mail: malformed composite ack never replaces the stored cursor") {
        static const char *const bad[] = {"5|garbage", "5|outbox:1,outbox:2", "5|outbox:9223372036854775808", "5|outbox:1,"};
        dvx_isolate("ack_invalid_composite");
        dvx_ack(&a, "alice", 7);
        ASSERT(dvx_run(&a) && dvx_ok(&a));
        dvx_end(&a);
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            dvx_begin(&a);
            (void)json_push_kv_str(&a.input, "action", "ack");
            (void)json_push_kv_str(&a.input, "agent", "alice");
            (void)json_push_kv_str(&a.input, "cursor", bad[i]);
            ASSERT(dvx_run(&a));
            ASSERT(!dvx_ok(&a));
            ASSERT_STR_EQ(a.reply.error.code, "BAD_INPUT");
            dvx_end(&a);
            char path[1200], text[64];
            dvx_maildir(path, sizeof(path));
            size_t len = strlen(path);
            ASSERT(len + sizeof("/cursor.alice") < sizeof(path));
            strcat(path, "/cursor.alice");
            FILE *f = fopen(path, "rb"); ASSERT(f);
            ASSERT(fgets(text, sizeof(text), f) != NULL);
            ASSERT_EQ(fclose(f), 0);
            ASSERT_STR_EQ(text, "7\n");
        }
        PASS();
    }
_test_next:;
    dvx_end(&a); dvx_restore(); return failures;
}

static int test_mail_ack_persists_cursor(void)
{
    int failures = 0;
    long long cursor = 0;
    TEST("mail: ack persists the caller cursor") {
        struct dvx_call c, a;
        char path[1200];
        FILE *f;
        char body[64];
        dvx_isolate("ack");
        dvx_post(&c, "alice", "*", "note", "ack me");
        ASSERT(dvx_run(&c));
        ASSERT(dvx_ok(&c));
        cursor = dvx_int(&c, "cursor");
        dvx_end(&c);
        dvx_ack(&a, "alice", cursor);
        ASSERT(dvx_run(&a));
        ASSERT(dvx_ok(&a));
        ASSERT_STR_EQ(dvx_str(&a, "agent"), "alice");
        ASSERT_EQ(dvx_int(&a, "cursor"), cursor);
        dvx_end(&a);
        (void)snprintf(path, sizeof(path), "%s/z23/dev/mail/cursor.alice",
                       g_dvx_state);
        f = fopen(path, "r");
        ASSERT(f != NULL);
        if (f) {
            ASSERT(fgets(body, sizeof(body), f) != NULL);
            ASSERT(atoll(body) == cursor);
            (void)fclose(f);
        }
        dvx_restore();
        PASS();
    }
_test_next:;
    dvx_restore();
    return failures;
}

/* Bodies refused outright: onion, key, IPv4 and hostile path tokens. */
static int test_mail_body_refusals(void)
{
    int failures = 0;
    TEST("mail: a body containing an onion address is refused, not stored") {
        struct dvx_call c, p;
        const struct json_value *rows;
        dvx_isolate("onion");
        dvx_post(&c, "alice", "*",
                 "note", "meet at abcdef1234567890.onion right now");
        ASSERT(dvx_run(&c));
        ASSERT(!dvx_ok(&c));
        ASSERT(strstr(c.reply.error.code, "REFUSED") != NULL);
        ASSERT(strstr(c.reply.error.code, "ONION") != NULL);
        dvx_end(&c);
        dvx_pull(&p, 0, NULL, NULL);
        ASSERT(dvx_run(&p));
        ASSERT(dvx_ok(&p));
        rows = dvx_arr(&p, "rows");
        ASSERT(rows != NULL);
        ASSERT_EQ((long long)rows->num_children, 0);
        dvx_end(&p);
        dvx_restore();
        PASS();
    }

    TEST("mail: a traversal path starting with the real root is refused") {
        struct dvx_call c;
        char root[PATH_MAX];
        char body[PATH_MAX + 64];
        /* Reproduces the actual defect: a plain prefix strncmp against the
         * checkout root, with no canonicalization, let a body naming
         * <root>/../../../etc/shadow through as "under root" because the
         * bytes of `root` do prefix it. Use the REAL resolved root (not a
         * stand-in path) and a tail word that trips no other refusal rule,
         * so this test only passes when the ".." climb itself is caught. */
        ASSERT(zcl_devagent_checkout_root(NULL, root, sizeof(root)));
        (void)snprintf(body, sizeof(body), "read %s/../../../secret please",
                       root);
        dvx_isolate("dotdot");
        dvx_post(&c, "alice", "*", "note", body);
        ASSERT(dvx_run(&c));
        ASSERT(!dvx_ok(&c));
        ASSERT(strstr(c.reply.error.code, "REFUSED") != NULL);
        ASSERT(strstr(c.reply.error.code, "PATH") != NULL);
        dvx_end(&c);
        ASSERT(dvx_outbox_empty());
        dvx_restore();
        PASS();
    }

    TEST("mail: a bare .. and a mid-token /../ are both refused") {
        struct dvx_call c1, c2;
        char root[PATH_MAX];
        char body1[PATH_MAX + 64];
        char body2[PATH_MAX + 64];
        ASSERT(zcl_devagent_checkout_root(NULL, root, sizeof(root)));
        /* Token equal to the root plus a trailing "/.." (ends in "/.."). */
        (void)snprintf(body1, sizeof(body1), "see %s/.. please", root);
        /* ".." in the middle of the token, not just at the end. */
        (void)snprintf(body2, sizeof(body2), "see %s/../secret/x please",
                       root);
        dvx_isolate("dotdot2");
        dvx_post(&c1, "alice", "*", "note", body1);
        ASSERT(dvx_run(&c1));
        ASSERT(!dvx_ok(&c1));
        ASSERT(strstr(c1.reply.error.code, "REFUSED") != NULL);
        ASSERT(strstr(c1.reply.error.code, "PATH") != NULL);
        dvx_end(&c1);
        ASSERT(dvx_outbox_empty());
        dvx_restore();
        dvx_isolate("dotdot3");
        dvx_post(&c2, "alice", "*", "note", body2);
        ASSERT(dvx_run(&c2));
        ASSERT(!dvx_ok(&c2));
        ASSERT(strstr(c2.reply.error.code, "REFUSED") != NULL);
        ASSERT(strstr(c2.reply.error.code, "PATH") != NULL);
        dvx_end(&c2);
        ASSERT(dvx_outbox_empty());
        dvx_restore();
        PASS();
    }

    TEST("mail: a Z.ai-shaped key token in the body is refused") {
        struct dvx_call c;
        dvx_isolate("apikey");
        /* 32 hex chars, a dot, 16 alnum: the Z.ai key shape, bare. */
        dvx_post(&c, "alice", "*", "note",
                 "token 0123456789abcdef0123456789abcdef.ABCDEFGHIJKLMNOP " /* api-key-example-ok */
                 "leaked");
        ASSERT(dvx_run(&c));
        ASSERT(!dvx_ok(&c));
        ASSERT(strstr(c.reply.error.code, "REFUSED") != NULL);
        ASSERT(strstr(c.reply.error.code, "KEY") != NULL);
        dvx_end(&c);
        ASSERT(dvx_outbox_empty());
        dvx_restore();
        PASS();
    }

    TEST("mail: a bare IPv4 address in the body is refused") {
        struct dvx_call c;
        dvx_isolate("ipv4");
        dvx_post(&c, "alice", "*", "note",
                 "gateway at 192.168.1.7 is down again");
        ASSERT(dvx_run(&c));
        ASSERT(!dvx_ok(&c));
        ASSERT(strstr(c.reply.error.code, "REFUSED") != NULL);
        ASSERT(strstr(c.reply.error.code, "IP") != NULL);
        dvx_end(&c);
        ASSERT(dvx_outbox_empty());
        dvx_restore();
        PASS();
    }

    TEST("mail: an absolute path outside the root is refused") {
        struct dvx_call c;
        dvx_isolate("outside");
        dvx_post(&c, "alice", "*", "note",
                 "config broke, see /etc/shadow.conf for details");
        ASSERT(dvx_run(&c));
        ASSERT(!dvx_ok(&c));
        ASSERT(strstr(c.reply.error.code, "REFUSED") != NULL);
        ASSERT(strstr(c.reply.error.code, "PATH") != NULL);
        dvx_end(&c);
        ASSERT(dvx_outbox_empty());
        dvx_restore();
        PASS();
    }
_test_next:;
    dvx_restore();
    return failures;
}

/* A body naming only REPO-RELATIVE paths is accepted: the detector must
 * not require an absolute in-root token, or a cross-box directive naming
 * a workspace logically and a scope relatively could never pass. Every
 * absolute refusal below is unchanged. */
static int test_mail_body_path_verdicts(void)
{
    int failures = 0;
    TEST("mail: a body naming only relative paths is accepted") {
        struct dvx_call c, p;
        const struct json_value *rows;
        dvx_isolate("relative");
        dvx_post(&c, "alice", "*", "note",
                 "see docs/experiments/x.md for detail");
        ASSERT(dvx_run(&c));
        ASSERT(dvx_ok(&c));
        dvx_end(&c);
        dvx_pull(&p, 0, NULL, NULL);
        ASSERT(dvx_run(&p));
        ASSERT(dvx_ok(&p));
        rows = dvx_arr(&p, "rows");
        ASSERT(rows != NULL);
        ASSERT_EQ((long long)rows->num_children, 1);
        dvx_end(&p);
        dvx_restore();
        dvx_isolate("relative2");
        dvx_post(&c, "alice", "*", "note", "a/b/c relative only");
        ASSERT(dvx_run(&c));
        ASSERT(dvx_ok(&c));
        dvx_end(&c);
        dvx_restore();
        PASS();
    }

    TEST("mail: one real muse direction with a selector posts as itself") {
        struct dvx_call c;
        dvx_isolate("direction");
        /* Exactly the shape a cross-box directive now has: a logical
         * workspace, a relative scope, and a prompt naming relative paths.
         * No absolute token anywhere, which is the entire point. */
        dvx_post(&c, "alice", "box-a", "directive",
                 "muse-workspace: receiver\nmuse-scope: docs/experiments/\n"
                 "muse-gate: hex_codec\n\n"
                 "Write docs/experiments/plan.md from tools/dev/README.md.\n");
        ASSERT(dvx_run(&c));
        ASSERT(dvx_ok(&c));
        dvx_end(&c);
        dvx_restore();
        PASS();
    }

    TEST("mail: an absolute token after a delimiter is still refused") {
        struct dvx_call c;
        dvx_isolate("afterequals");
        /* '=' delimits a token, so this slash still STARTS one. */
        dvx_post(&c, "alice", "*", "note", "path=/etc/passwd is readable");
        ASSERT(dvx_run(&c));
        ASSERT(!dvx_ok(&c));
        ASSERT(strstr(c.reply.error.code, "PATH") != NULL);
        dvx_end(&c);
        ASSERT(dvx_outbox_empty());
        dvx_restore();
        dvx_isolate("afterequals2");
        dvx_post(&c, "alice", "*", "note", "/srv/data/x is mounted");
        ASSERT(dvx_run(&c));
        ASSERT(!dvx_ok(&c));
        ASSERT(strstr(c.reply.error.code, "PATH") != NULL);
        dvx_end(&c);
        ASSERT(dvx_outbox_empty());
        dvx_restore();
        PASS();
    }

    TEST("mail: an absolute path under our own checkout is refused too") {
        struct dvx_call c;
        char root[PATH_MAX];
        char body[PATH_MAX + 64];
        /* The old rule allowed this one, by resolving a checkout root from
         * the process cwd and letting anything under it pass. A mail body
         * crosses hosts: this box's build path names something else, or
         * nothing, on the receiver, and the allowance is what made the
         * verdict on fixed bytes move with the sending process's
         * directory. Every absolute path is refused now. */
        ASSERT(zcl_devagent_checkout_root(NULL, root, sizeof(root)));
        (void)snprintf(body, sizeof(body), "built %s/build/bin/z23 already",
                       root);
        dvx_isolate("inroot");
        dvx_post(&c, "alice", "*", "note", body);
        ASSERT(dvx_run(&c));
        ASSERT(!dvx_ok(&c));
        ASSERT(strstr(c.reply.error.code, "PATH") != NULL);
        dvx_end(&c);
        ASSERT(dvx_outbox_empty());
        dvx_restore();
        PASS();
    }

    TEST("mail: a purely relative token that climbs out is refused") {
        struct dvx_call c;
        dvx_isolate("reldotdot");
        /* No leading slash and no marker word: the only thing wrong with
         * this token is the ".." segment, which climbs to exactly what an
         * absolute path would have named. */
        dvx_post(&c, "alice", "*", "note", "read tests/../../secret/x now");
        ASSERT(dvx_run(&c));
        ASSERT(!dvx_ok(&c));
        ASSERT(strstr(c.reply.error.code, "PATH") != NULL);
        dvx_end(&c);
        ASSERT(dvx_outbox_empty());
        dvx_restore();
        dvx_isolate("reldotdot2");
        dvx_post(&c, "alice", "*", "note", "read /srv/../secret/x please");
        ASSERT(dvx_run(&c));
        ASSERT(!dvx_ok(&c));
        ASSERT(strstr(c.reply.error.code, "PATH") != NULL);
        dvx_end(&c);
        ASSERT(dvx_outbox_empty());
        dvx_restore();
        PASS();
    }


    TEST("mail: a dotted filename is not a climb and stays accepted") {
        struct dvx_call c;
        dvx_isolate("dottedname");
        /* "a..b" is one segment, not a "..", and "./x" climbs nowhere. */
        dvx_post(&c, "alice", "*", "note",
                 "diff docs/a..b.md against ./docs/x.md");
        ASSERT(dvx_run(&c));
        ASSERT(dvx_ok(&c));
        dvx_end(&c);
        dvx_restore();
        PASS();
    }

    TEST("mail: a Windows drive path is still refused") {
        struct dvx_call c;
        dvx_isolate("drive");
        dvx_post(&c, "alice", "*", "note", "copied to C:\\Windows\\Temp\\x");
        ASSERT(dvx_run(&c));
        ASSERT(!dvx_ok(&c));
        ASSERT(strstr(c.reply.error.code, "PATH") != NULL);
        dvx_end(&c);
        ASSERT(dvx_outbox_empty());
        dvx_restore();
        PASS();
    }
_test_next:;
    dvx_restore();
    return failures;
}

#if !defined(_WIN32)
/* An ack installs the cursor file whole: exact bytes, no temp file left. */
static int test_mail_ack_atomic(void)
{
    int failures = 0;
    long long cursor = 0;
    TEST("mail: ack leaves the cursor exact and no temp file behind") {
        struct dvx_call c, a;
        char maildir[1100], path[1200], buf[64];
        FILE *f;
        DIR *d;
        struct dirent *ent;
        bool stray_tmp = false;
        dvx_isolate("acktmp");
        dvx_post(&c, "alice", "*", "note", "cursor me atomically");
        ASSERT(dvx_run(&c));
        ASSERT(dvx_ok(&c));
        cursor = dvx_int(&c, "cursor");
        dvx_end(&c);
        dvx_ack(&a, "alice", cursor);
        ASSERT(dvx_run(&a));
        ASSERT(dvx_ok(&a));
        dvx_end(&a);
        dvx_maildir(maildir, sizeof(maildir));
        (void)snprintf(path, sizeof(path), "%s/cursor.alice", maildir);
        f = fopen(path, "r");
        ASSERT(f != NULL);
        if (f) {
            size_t got;
            ASSERT((got = fread(buf, 1, sizeof(buf) - 1, f)) > 0);
            buf[got] = '\0';
            /* EXACTLY the cursor: decimal, newline, nothing else. */
            ASSERT(got == strlen(buf));
            ASSERT_EQ((long long)atoll(buf), cursor);
            {
                char want[64];
                (void)snprintf(want, sizeof(want), "%lld\n", cursor);
                ASSERT(strcmp(buf, want) == 0);
            }
            (void)fclose(f);
        }
        d = opendir(maildir);
        ASSERT(d != NULL);
        if (d) {
            while ((ent = readdir(d)) != NULL) {
                if (strstr(ent->d_name, ".tmp") != NULL)
                    stray_tmp = true;
            }
            (void)closedir(d);
        }
        ASSERT(!stray_tmp);
        dvx_restore();
        PASS();
    }
_test_next:;
    dvx_restore();
    return failures;
}

/* _exit with the handler's verdict: a failure here must fail
 * the parent even though output is captured per process. */
static void dvx_fork_child_post(const char *from, const char *body)
{
    struct dvx_call c;
    dvx_post(&c, from, "*", "note", body);
    (void)dvx_run(&c);
    _exit(dvx_ok(&c) ? 0 : 1);
}

/* Reap one forked child, retrying while waitpid fails. */
static void dvx_wait_child(pid_t pid, int *status)
{
    while (waitpid(pid, status, 0) < 0)
        ;
}

/* Set the alpha/beta found flags by scanning each row's body. */
static void dvx_find_fork_bodies(const struct json_value *rows, int *found_a,
                                 int *found_b)
{
    for (size_t i = 0; i < rows->num_children; i++) {
        const char *body = json_get_str(json_get(&rows->children[i], "body"));
        if (body && strstr(body, "alpha"))
            *found_a = 1;
        if (body && strstr(body, "beta"))
            *found_b = 1;
    }
}

/* Two processes posting at once never interleave outbox bytes. */
static int test_mail_fork_interleave(void)
{
    int failures = 0;
    TEST("mail: two processes posting at once never interleave bytes") {
        char maildir[1100], outbox[1200];
        pid_t a, b;
        int sa = 0, sb = 0;
        struct dvx_call p;
        const struct json_value *rows;
        int found_a = 0, found_b = 0;
        FILE *f;
        char line[8192];
        int nlines = 0;
        dvx_isolate("fork");
        a = fork();
        ASSERT(a >= 0);
        if (a == 0)
            dvx_fork_child_post("proc-a",
                                "fork body alpha 0123456789 abcdefghij");
        b = fork();
        ASSERT(b >= 0);
        if (b == 0)
            dvx_fork_child_post("proc-b",
                                "fork body beta 9876543210 jihgfedcba");
        dvx_wait_child(a, &sa);
        dvx_wait_child(b, &sb);
        ASSERT(WIFEXITED(sa) && WEXITSTATUS(sa) == 0);
        ASSERT(WIFEXITED(sb) && WEXITSTATUS(sb) == 0);
        /* Byte-level proof: every line of the outbox is one complete,
         * parseable row. An interleaved write would leave a line that
         * fails to parse or a body split across lines. */
        dvx_maildir(maildir, sizeof(maildir));
        (void)snprintf(outbox, sizeof(outbox), "%s/outbox.jsonl", maildir);
        f = fopen(outbox, "r");
        ASSERT(f != NULL);
        if (f) {
            while (fgets(line, sizeof(line), f)) {
                struct json_value v;
                size_t len = strlen(line);
                while (len > 0 &&
                       (line[len - 1] == '\n' || line[len - 1] == '\r'))
                    line[--len] = '\0';
                if (len == 0)
                    continue;
                nlines++;
                json_init(&v);
                ASSERT(json_read(&v, line, len) && v.type == JSON_OBJ);
                json_free(&v);
            }
            (void)fclose(f);
        }
        ASSERT_EQ((long long)nlines, 2);
        dvx_pull(&p, 0, NULL, NULL);
        ASSERT(dvx_run(&p));
        ASSERT(dvx_ok(&p));
        rows = dvx_arr(&p, "rows");
        ASSERT(rows != NULL);
        ASSERT_EQ((long long)rows->num_children, 2);
        dvx_find_fork_bodies(rows, &found_a, &found_b);
        ASSERT(found_a && found_b);
        dvx_end(&p);
        dvx_restore();
        PASS();
    }
_test_next:;
    dvx_restore();
    return failures;
}
#endif /* !defined(_WIN32) */

static long long dvx_mono_ns(void)
{
#if defined(_WIN32)
    return -1;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return -1;
    return (long long)ts.tv_sec * 1000000000LL + (long long)ts.tv_nsec;
#endif
}

static unsigned long long dvx_fnv_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    unsigned long long h = 14695981039346656037ull;
    int c;
    if (!f)
        return 0;
    while ((c = fgetc(f)) != EOF) {
        h ^= (unsigned long long)(unsigned char)c;
        h *= 1099511628211ull;
    }
    (void)fclose(f);
    return h;
}

static unsigned long long dvx_dir_bytes(const char *dir)
{
    unsigned long long n = 0;
#if !defined(_WIN32)
    DIR *d = opendir(dir);
    struct dirent *ent;
    if (!d)
        return 0;
    while ((ent = readdir(d)) != NULL) {
        char path[1200];
        struct stat st;
        int wr;
        if (ent->d_name[0] == '.')
            continue;
        wr = snprintf(path, sizeof(path), "%s/%s", dir, ent->d_name);
        if (wr <= 0 || (size_t)wr >= sizeof(path))
            continue;
        if (stat(path, &st) == 0 && S_ISREG(st.st_mode))
            n += (unsigned long long)st.st_size;
    }
    (void)closedir(d);
#else
    (void)dir;
#endif
    return n;
}

static bool dvx_cursor_matches(const char *agent, const char *token)
{
    char dir[1024], path[1200], buf[4096];
    FILE *f;
    size_t n;
    dvx_maildir(dir, sizeof(dir));
    if (snprintf(path, sizeof(path), "%s/cursor.%s", dir, agent) <= 0)
        return false;
    f = fopen(path, "rb");
    if (!f || !fgets(buf, (int)sizeof(buf), f)) {
        if (f)
            (void)fclose(f);
        return false;
    }
    (void)fclose(f);
    n = strlen(buf);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
        buf[--n] = '\0';
    return strcmp(buf, token) == 0;
}

static bool dvx_drain_any(char *token, size_t cap, long long *pages)
{
    bool more = true;
    *pages = 0;
    while (more && *pages < 1000) {
        struct dvx_call p;
        const struct json_value *tr;
        dvx_pull_token(&p, token, NULL);
        if (!dvx_run(&p) || !dvx_ok(&p)) {
            dvx_end(&p);
            return false;
        }
        tr = json_get(&p.reply.data, "truncated");
        more = tr && tr->type == JSON_BOOL && json_get_bool(tr);
        if (snprintf(token, cap, "%s", dvx_str(&p, "next_since")) <= 0) {
            dvx_end(&p);
            return false;
        }
        dvx_end(&p);
        (*pages)++;
    }
    return !more;
}

/* One imported stream of `want` bytes, each line a real mail row. */
static bool dvx_write_bulk(const char *name, unsigned long long want)
{
    char dir[1024], path[1200], line[512], body[201], root[1024];
    FILE *f;
    unsigned long long n = 0;
    long long seq = 1;
    if (!platform_state_root(root, sizeof(root)))
        return false;
    dvx_maildir(dir, sizeof(dir));
    if (!platform_private_directory_ensure(dir))
        return false;
    if (snprintf(path, sizeof(path), "%s/%s.jsonl", dir, name) <= 0)
        return false;
    memset(body, 'b', 200);
    body[200] = '\0';
    f = fopen(path, "wb");
    if (!f)
        return false;
    while (n < want) {
        int w = snprintf(line, sizeof(line),
                         "{\"seq\":%lld,\"ts\":\"2020-01-01T00:00:00Z\","
                         "\"from\":\"bob\",\"to\":\"*\","
                         "\"kind\":\"note\",\"body\":\"%s-%lld\","
                         "\"ref\":\"bulk\"}\n",
                         seq, body, seq);
        if (w <= 0 || (size_t)w >= sizeof(line) || fputs(line, f) < 0) {
            (void)fclose(f);
            return false;
        }
        n += (unsigned long long)w;
        seq++;
    }
    return fclose(f) == 0;
}

/* Admitted rows survive a truncated page, a durable ack, and a second open.
 * The timed call is only the incremental pull, after the prefix is acked. */
static int test_mail_incremental_feed(void)
{
    int failures = 0;
    TEST("mail: incremental pull resumes without rereading the ack prefix") {
        static unsigned char seen[DVX_PAGE_ROWS + 1u];
        char token[4096], dir[1024], outbox[1200];
        struct dvx_call p;
        const struct json_value *rows;
        unsigned long long hash, bytes;
        long long small_ns, large_ns, pages, t0, t1;
        size_t total = 0;
        memset(seen, 0, sizeof(seen));
        dvx_isolate("feed");
        ASSERT(dvx_post_history(70));
        dvx_pull(&p, 0, NULL, "directive");
        ASSERT(dvx_run(&p) && dvx_ok(&p));
        ASSERT(json_get_bool(json_get(&p.reply.data, "truncated")));
        ASSERT(dvx_int(&p, "count") > 0 && dvx_int(&p, "count") < 70);
        ASSERT(dvx_mark_rows(dvx_arr(&p, "rows"), seen, &total, NULL, 0, NULL));
        ASSERT(snprintf(token, sizeof(token), "%s",
                        dvx_str(&p, "next_since")) > 0);
        dvx_end(&p);
        (void)zcl_devagent_mail_test_prefix_bytes(true);
        (void)zcl_devagent_mail_test_content_reads(true);
        dvx_pull_token(&p, token, "directive");
        ASSERT(dvx_run(&p) && dvx_ok(&p));
        /* This is the defect: the resume still reads bytes before the ack. */
        ASSERT_EQ(zcl_devagent_mail_test_prefix_bytes(false), 0ull);
        ASSERT(dvx_mark_rows(dvx_arr(&p, "rows"), seen, &total, NULL, 0, NULL));
        ASSERT(snprintf(token, sizeof(token), "%s",
                        dvx_str(&p, "next_since")) > 0);
        dvx_end(&p);
        ASSERT(dvx_drain(token, sizeof(token), seen, &total) > 0);
        ASSERT_EQ(total, (size_t)70);
        dvx_maildir(dir, sizeof(dir));
        ASSERT(snprintf(outbox, sizeof(outbox), "%s/outbox.jsonl", dir) > 0);
        hash = dvx_fnv_file(outbox);
        ASSERT(hash != 0);
        (void)zcl_devagent_mail_test_ack_writes(true);
        ASSERT(dvx_ack_token("owner", token));
        ASSERT_EQ(zcl_devagent_mail_test_ack_writes(false), (size_t)1);
        ASSERT(dvx_cursor_matches("owner", token));
        ASSERT_EQ(dvx_fnv_file(outbox), hash);
        bytes = dvx_dir_bytes(dir);
        (void)zcl_devagent_mail_test_prefix_bytes(true);
        (void)zcl_devagent_mail_test_content_reads(true);
        dvx_pull_token(&p, token, "directive");
        ASSERT(dvx_run(&p) && dvx_ok(&p));
        ASSERT_EQ(dvx_int(&p, "count"), 0);
        ASSERT(dvx_sources_complete(&p, 1));
        ASSERT_EQ(zcl_devagent_mail_test_prefix_bytes(false), 0ull);
        ASSERT_EQ(zcl_devagent_mail_test_content_reads(false), 0ull);
        ASSERT_STR_EQ(dvx_str(&p, "next_since"), token);
        dvx_end(&p);
        ASSERT_EQ(dvx_dir_bytes(dir), bytes);
        ASSERT_EQ(dvx_fnv_file(outbox), hash);
        ASSERT(dvx_ack_token("owner", token));
        ASSERT_EQ(zcl_devagent_mail_test_ack_writes(false), (size_t)1);
        ASSERT_EQ(dvx_dir_bytes(dir), bytes);
        dvx_pull_agent(&p, "owner", NULL);
        ASSERT(dvx_run(&p) && dvx_ok(&p));
        ASSERT_EQ(dvx_int(&p, "count"), 0);
        ASSERT_STR_EQ(dvx_str(&p, "next_since"), token);
        dvx_end(&p);
        ASSERT(dvx_post_history(1));
        (void)zcl_devagent_mail_test_prefix_bytes(true);
        t0 = dvx_mono_ns();
        dvx_pull_token(&p, token, "directive");
        ASSERT(dvx_run(&p) && dvx_ok(&p));
        t1 = dvx_mono_ns();
        small_ns = t1 - t0;
        /* The file grew, so seq.max is recomputed from offset 0. */
        ASSERT(zcl_devagent_mail_test_prefix_bytes(false) > 0ull);
        ASSERT(dvx_int(&p, "count") >= 1);
        ASSERT(snprintf(token, sizeof(token), "%s",
                        dvx_str(&p, "next_since")) > 0);
        dvx_end(&p);
        ASSERT(small_ns >= 0 && small_ns < 1000000000LL);
        dvx_restore();
        dvx_isolate("feed-bulk");
        ASSERT(dvx_write_bulk("inbox.bulk", 1536ull * 1024ull));
        ASSERT(snprintf(token, sizeof(token), "%s", "0|") > 0);
        ASSERT(dvx_drain_any(token, sizeof(token), &pages));
        ASSERT(pages > 1);
        dvx_import_append("inbox.bulk",
            "{\"seq\":1,\"ts\":\"2019-01-01T00:00:00Z\",\"from\":\"bob\","
            "\"to\":\"*\",\"kind\":\"note\",\"body\":\"suffix-row\","
            "\"ref\":\"bulk\"}\n");
        (void)zcl_devagent_mail_test_prefix_bytes(true);
        t0 = dvx_mono_ns();
        dvx_pull_token(&p, token, NULL);
        ASSERT(dvx_run(&p) && dvx_ok(&p));
        t1 = dvx_mono_ns();
        large_ns = t1 - t0;
        /* Growth invalidates the size match, so the prefix is scanned. */
        ASSERT(zcl_devagent_mail_test_prefix_bytes(false) > 0ull);
        ASSERT_EQ(dvx_int(&p, "count"), 1);
        rows = dvx_arr(&p, "rows");
        ASSERT(rows != NULL && rows->num_children == 1);
        ASSERT_STR_EQ(json_get_str(json_get(&rows->children[0], "body")),
                      "suffix-row");
        dvx_end(&p);
        ASSERT(large_ns >= 0 && large_ns < 1000000000LL);
        printf("incremental feed small_ns=%lld large_ns=%lld bulk_pages=%lld\n",
               small_ns, large_ns, pages);
        dvx_restore();
        PASS();
    }
_test_next:;
    dvx_restore();
    return failures;
}

/* The read-side checks (cursor, paging, refs, board), in original order.
 * Every call runs even after a failure, as the original calls did. */
static int test_mail_read_side_checks(void)
{
    int failures = 0;

    failures += test_mail_incremental_feed();
    failures += test_mail_independent_cursor();
    failures += test_mail_exact_locator();
    failures += test_mail_exact_maximum();
    failures += test_mail_exact_malformed();
    failures += test_mail_exact_nul();
    failures += test_mail_max_seq_boundaries();
    failures += test_mail_nul_line_reader();
    failures += test_mail_partial_sources();
    failures += test_mail_prefix_cursor();
    failures += test_mail_paging();
    failures += test_mail_brief_drain();
    failures += test_mail_brief_window();
    failures += test_mail_frame_scratch();
    failures += test_mail_ref_filter_and_agent_resume();
    failures += test_mail_ref_escaped_and_skipped();
    failures += test_mail_filtered_crlf_hash();
    failures += test_mail_projection_row_parity();
    failures += test_mail_projection_parse_failure();
    failures += test_mail_projection_read_bounds();
    failures += test_mail_projection_prefix_reuse();
    failures += test_mail_stored_cursor();
    failures += test_mail_board_fields();
#if !defined(_WIN32)
    failures += test_mail_cwd_invariance();
#endif
    return failures;
}

/* A post beside a second stream cannot resume by the scalar cursor. The
 * reply's next_since token is parked past every current row, so a pull of
 * that token is empty and the next post is the only row it returns. */
static int test_mail_post_resume_token(void)
{
    int failures = 0;
    TEST("mail: a post beside another stream returns a pullable next_since") {
        struct dvx_call c, p;
        char token[4096];
        const char *got;
        long long cursor;
        dvx_isolate("post_resume");
        dvx_import_stream("inbox.peer",
            "{\"seq\":1,\"ts\":\"2020-01-01T00:00:00Z\",\"from\":\"C\","
            "\"to\":\"*\",\"kind\":\"note\",\"body\":\"old-inbox\","
            "\"ref\":\"\"}\n");
        dvx_post(&c, "alice", "*", "note", "posted-marker");
        ASSERT(dvx_run(&c));
        ASSERT(dvx_ok(&c));
        got = dvx_str(&c, "next_since");
        ASSERT(strchr(got, '|') != NULL);
        ASSERT(strstr(got, "outbox.jsonl:") != NULL);
        ASSERT(strstr(got, "inbox.peer.jsonl:") != NULL);
        ASSERT(strlen(got) < sizeof(token));
        memcpy(token, got, strlen(got) + 1);
        cursor = dvx_int(&c, "cursor");
        dvx_end(&c);
        dvx_pull(&p, cursor, NULL, NULL);
        ASSERT(dvx_run(&p));
        ASSERT(!dvx_ok(&p));
        ASSERT_STR_EQ(p.reply.error.code, "MAIL_CURSOR_AMBIGUOUS");
        dvx_end(&p);
        dvx_pull_token(&p, token, NULL);
        ASSERT(dvx_run(&p));
        ASSERT(dvx_ok(&p));
        ASSERT_EQ(dvx_int(&p, "count"), 0);
        dvx_end(&p);
        dvx_post(&c, "alice", "*", "note", "after-marker");
        ASSERT(dvx_run(&c));
        ASSERT(dvx_ok(&c));
        dvx_end(&c);
        dvx_pull_token(&p, token, NULL);
        ASSERT(dvx_run(&p));
        ASSERT(dvx_ok(&p));
        ASSERT_EQ(dvx_int(&p, "count"), 1);
        {
            const struct json_value *rows = dvx_arr(&p, "rows");
            const struct json_value *row;
            ASSERT(rows != NULL);
            row = &rows->children[0];
            ASSERT_STR_EQ(json_get_str(json_get(row, "body")), "after-marker");
        }
        dvx_end(&p);
        dvx_begin(&p);
        (void)json_push_kv_str(&p.input, "action", "pull");
        (void)json_push_kv_str(&p.input, "cursor", token);
        ASSERT(dvx_run(&p) && dvx_ok(&p));
        ASSERT_EQ(dvx_int(&p, "count"), 1);
        dvx_end(&p);
        dvx_begin(&p);
        (void)json_push_kv_str(&p.input, "action", "pull");
        (void)json_push_kv_str(&p.input, "cursor", token);
        (void)json_push_kv_str(&p.input, "since", "0|");
        ASSERT(dvx_run(&p) && dvx_ok(&p));
        ASSERT_EQ(dvx_int(&p, "count"), 3);
        dvx_end(&p);
        dvx_restore();
        PASS();
    }
_test_next:;
    dvx_restore();
    return failures;
}

/* The post, ack and body-refusal checks, in original order. A failed test
 * ends this group, as its jump to the end of the original function did. */
static int test_mail_post_ack_checks(void)
{
    int failures = 0;

    failures += test_mail_leaf_registered();
    if (failures) return failures;
    failures += test_mail_first_post_roundtrip();
    if (failures) return failures;
    failures += test_mail_post_resume_token();
    if (failures) return failures;
    failures += test_mail_ack_invalid_composite();
    failures += test_mail_ack_persists_cursor();
    if (failures) return failures;
    failures += test_mail_body_refusals();
    if (failures) return failures;
    failures += test_mail_body_path_verdicts();
#if !defined(_WIN32)
    if (failures) return failures;
    failures += test_mail_ack_atomic();
    if (failures) return failures;
    failures += test_mail_fork_interleave();
#endif
    return failures;
}

extern size_t zcl_devagent_mail_test_post_seq_scans(bool reset);

static bool dvx_post_seq(const char *body, long long *seq_out,
                         char *err_code, size_t err_cap)
{
    struct dvx_call c;
    dvx_post(&c, "alice", "bob", "note", body);
    bool ran = dvx_run(&c);
    bool ok = ran && dvx_ok(&c);
    if (ok && seq_out)
        *seq_out = dvx_int(&c, "seq");
    if (err_code && err_cap)
        (void)snprintf(err_code, err_cap, "%s", c.reply.error.code);
    dvx_end(&c);
    return ok;
}

static bool dvx_write_file_exact(const char *path, const char *bytes, size_t n)
{
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    bool wrote = (n == 0) || fwrite(bytes, 1, n, f) == n;
    return fclose(f) == 0 && wrote;
}

static int test_mail_post_seq_fast_path(void)
{
    int failures = 0;
    TEST("mail: monotonic post seq uses O(1) cache across consecutive posts") {
        long long seq = 0;
        dvx_isolate("seq_fast");
        (void)zcl_devagent_mail_test_post_seq_scans(true);
        for (long long want = 1; want <= 20; want++) {
            ASSERT(dvx_post_seq("fast-path row", &seq, NULL, 0));
            ASSERT_EQ(seq, want);
        }
#if !defined(_WIN32)
        ASSERT_EQ(zcl_devagent_mail_test_post_seq_scans(false), (size_t)0);
#endif
        dvx_restore();
        PASS();
    } _test_next:;
    dvx_restore();
    return failures;
}

static int test_mail_post_seq_external_mutation(void)
{
    int failures = 0;
    TEST("mail: external append, rewrite, truncation and corruption invalidate seq cache") {
        char dir[1024], outbox[1200], err[64];
        long long seq = 0;
        static const char row7[] =
            "{\"seq\":7,\"ts\":\"2026-01-01T00:00:00Z\",\"from\":\"a\","
            "\"to\":\"b\",\"kind\":\"note\",\"body\":\"row\",\"ref\":\"\"}\n";
        dvx_isolate("seq_ext");
        ASSERT(dvx_post_seq("seed", &seq, NULL, 0));
        ASSERT_EQ(seq, 1);
        /* External append jumps seq to 500; cache must miss and rescan. */
        dvx_import_append("outbox",
            "{\"seq\":500,\"ts\":\"2026-01-01T00:00:00Z\",\"from\":\"ext\","
            "\"to\":\"*\",\"kind\":\"note\",\"body\":\"ext\",\"ref\":\"\"}\n");
        (void)zcl_devagent_mail_test_post_seq_scans(true);
        ASSERT(dvx_post_seq("after-append", &seq, NULL, 0));
        ASSERT_EQ(seq, 501);
#if !defined(_WIN32)
        ASSERT_EQ(zcl_devagent_mail_test_post_seq_scans(true), (size_t)1);
#endif
        ASSERT(dvx_post_seq("after-reseed", &seq, NULL, 0));
        ASSERT_EQ(seq, 502);
#if !defined(_WIN32)
        ASSERT_EQ(zcl_devagent_mail_test_post_seq_scans(true), (size_t)0);
#endif
        /* External truncation/replacement to seq 7; cache must miss. */
        dvx_maildir(dir, sizeof(dir));
        ASSERT(snprintf(outbox, sizeof(outbox), "%s/outbox.jsonl", dir) > 0);
        ASSERT(dvx_write_file_exact(outbox, row7, sizeof(row7) - 1));
        ASSERT(dvx_post_seq("after-truncate", &seq, NULL, 0));
        ASSERT_EQ(seq, 8);
#if !defined(_WIN32)
        ASSERT_EQ(zcl_devagent_mail_test_post_seq_scans(true), (size_t)1);
#endif
        ASSERT(dvx_post_seq("after-truncate-fast", &seq, NULL, 0));
        ASSERT_EQ(seq, 9);
#if !defined(_WIN32)
        ASSERT_EQ(zcl_devagent_mail_test_post_seq_scans(true), (size_t)0);
#endif
        /* Malformed/unterminated external tail still fails with MAIL_READ_FAILED. */
        dvx_import_append("outbox", "{\"seq\":11");
        ASSERT(!dvx_post_seq("after-corrupt", &seq, err, sizeof(err)));
        ASSERT_STR_EQ(err, "MAIL_READ_FAILED");
        dvx_restore();
        PASS();
    } _test_next:;
    dvx_restore();
    return failures;
}

static int test_mail_post_seq_cache_recovery(void)
{
    int failures = 0;
    TEST("mail: missing, empty, or corrupted post.lock cache falls back cleanly") {
        char dir[1024], lock_path[1200];
        long long seq = 0;
        dvx_isolate("seq_cache_recover");
        dvx_maildir(dir, sizeof(dir));
        ASSERT(snprintf(lock_path, sizeof(lock_path), "%s/post.lock", dir) > 0);
        ASSERT(dvx_post_seq("one", &seq, NULL, 0));
        ASSERT_EQ(seq, 1);
        ASSERT(dvx_post_seq("two", &seq, NULL, 0));
        ASSERT_EQ(seq, 2);
        /* Corrupt post.lock contents -> fallback scan -> seq 3 -> re-seeded. */
        ASSERT(dvx_write_file_exact(lock_path, "corrupt-seq-cache\n", 18));
        (void)zcl_devagent_mail_test_post_seq_scans(true);
        ASSERT(dvx_post_seq("three", &seq, NULL, 0));
        ASSERT_EQ(seq, 3);
#if !defined(_WIN32)
        ASSERT_EQ(zcl_devagent_mail_test_post_seq_scans(true), (size_t)1);
#endif
        ASSERT(dvx_post_seq("four", &seq, NULL, 0));
        ASSERT_EQ(seq, 4);
#if !defined(_WIN32)
        ASSERT_EQ(zcl_devagent_mail_test_post_seq_scans(true), (size_t)0);
#endif
        /* Truncate post.lock to empty -> fallback scan -> seq 5. */
        ASSERT(dvx_write_file_exact(lock_path, "", 0));
        ASSERT(dvx_post_seq("five", &seq, NULL, 0));
        ASSERT_EQ(seq, 5);
#if !defined(_WIN32)
        ASSERT_EQ(zcl_devagent_mail_test_post_seq_scans(true), (size_t)1);
#endif
        /* Delete post.lock -> fallback scan -> seq 6 -> re-seeded -> seq 7 fast. */
        ASSERT_EQ(remove(lock_path), 0);
        ASSERT(dvx_post_seq("six", &seq, NULL, 0));
        ASSERT_EQ(seq, 6);
#if !defined(_WIN32)
        ASSERT_EQ(zcl_devagent_mail_test_post_seq_scans(true), (size_t)1);
#endif
        ASSERT(dvx_post_seq("seven", &seq, NULL, 0));
        ASSERT_EQ(seq, 7);
#if !defined(_WIN32)
        ASSERT_EQ(zcl_devagent_mail_test_post_seq_scans(false), (size_t)0);
#endif
        dvx_restore();
        PASS();
    } _test_next:;
    dvx_restore();
    return failures;
}

static int test_mail_post_seq_same_size_inplace(void)
{
    int failures = 0;
    TEST("mail: same-size in-place rewrite invalidates seq cache via tail hash") {
        char dir[1024], outbox[1200], buf[512];
        long long seq = 0;
        dvx_isolate("seq_same_size");
        dvx_maildir(dir, sizeof(dir));
        ASSERT(snprintf(outbox, sizeof(outbox), "%s/outbox.jsonl", dir) > 0);
        ASSERT(dvx_post_seq("same-size-body", &seq, NULL, 0));
        ASSERT_EQ(seq, 1);
        /* Read the exact row, mutate only `"seq":1` -> `"seq":9` (exact same
         * byte length, same inode, same mtime jiffy), and overwrite in place. */
        FILE *f = fopen(outbox, "rb");
        ASSERT(f != NULL);
        size_t n = fread(buf, 1, sizeof(buf) - 1, f);
        ASSERT_EQ(fclose(f), 0);
        ASSERT(n > 0 && n < sizeof(buf) - 1);
        buf[n] = '\0';
        char *p = strstr(buf, "\"seq\":1,");
        ASSERT(p != NULL);
        p[6] = '9';
        ASSERT(dvx_write_file_exact(outbox, buf, n));
        (void)zcl_devagent_mail_test_post_seq_scans(true);
        ASSERT(dvx_post_seq("after-inplace", &seq, NULL, 0));
        ASSERT_EQ(seq, 10);
#if !defined(_WIN32)
        ASSERT_EQ(zcl_devagent_mail_test_post_seq_scans(true), (size_t)1);
#endif
        ASSERT(dvx_post_seq("after-inplace-fast", &seq, NULL, 0));
        ASSERT_EQ(seq, 11);
#if !defined(_WIN32)
        ASSERT_EQ(zcl_devagent_mail_test_post_seq_scans(false), (size_t)0);
#endif
        dvx_restore();
        PASS();
    } _test_next:;
    dvx_restore();
    return failures;
}

/* seq.max carried on a pull token, or -1 when the hint is absent. */
static long long dvx_token_seq_max(const char *token)
{
    const char *p = token ? strstr(token, "seq.max:") : NULL;
    return p ? strtoll(p + 8, NULL, 10) : -1;
}

static bool dvx_pull_cursor(bool brief, const char *token, long long *cursor,
                            char *next, size_t cap)
{
    struct dvx_call p;
    bool ok;
    if (token)
        dvx_pull_token(&p, token, NULL);
    else
        dvx_pull(&p, 0, NULL, NULL);
    ok = (brief ? dvx_run_mode(&p, true) : dvx_run(&p)) && dvx_ok(&p);
    if (ok && cursor)
        *cursor = dvx_int(&p, "cursor");
    if (ok && next && cap > 0)
        (void)snprintf(next, cap, "%s", dvx_str(&p, "next_since"));
    dvx_end(&p);
    return ok;
}

/* Public pull cursor and its token seq.max both equal the full-file oracle. */
static bool dvx_seqmax_oracle(long long want)
{
    char token[8192];
    long long cursor = -1;
    if (!dvx_pull_cursor(false, NULL, &cursor, token, sizeof(token)))
        return false;
    return cursor == want && dvx_token_seq_max(token) == want;
}

static bool dvx_rows_hide_seq(const struct json_value *rows, long long hidden)
{
    if (!rows || rows->num_children == 0)
        return false;
    for (size_t i = 0; i < rows->num_children; i++) {
        const struct json_value *seq = json_get(json_at(rows, i), "seq");
        if (seq && seq->type == JSON_INT && json_get_int(seq) == hidden)
            return false;
    }
    return true;
}

static bool dvx_seqmax_window_pull(const char *token, long long hidden)
{
    struct dvx_call p;
    bool ok;
    long long cursor;
    dvx_pull_token(&p, token, NULL);
    ok = dvx_run_mode(&p, true) && dvx_ok(&p);
    cursor = ok ? dvx_int(&p, "cursor") : -1;
    ok = ok && cursor == hidden &&
         dvx_token_seq_max(dvx_str(&p, "next_since")) == hidden &&
         dvx_rows_hide_seq(dvx_arr(&p, "rows"), hidden);
    dvx_end(&p);
    return ok;
}

/* The 1 MiB window excludes the prefix row. seq.max still names it. */
static bool dvx_seqmax_window(long long hidden)
{
    struct zcl_frame fr = {0};
    char token[8192];
    bool cut = false;
    bool ok = zcl_devagent_mail_brief_window(
                  &fr, token, sizeof(token), ZCL_DEVAGENT_MAIL_WINDOW_BYTES,
                  NULL, &cut) &&
              cut && dvx_seqmax_window_pull(token, hidden);
    zcl_frame_free(&fr);
    return ok;
}

static long long dvx_seqmax_pad_hi;

static bool dvx_seqmax_pad(FILE *f, unsigned long long target,
                           unsigned long long *n)
{
    char line[192];
    long long seq = 1;
    dvx_seqmax_pad_hi = 0;
    while (*n < target) {
        int w = snprintf(line, sizeof(line),
                         "{\"seq\":%lld,\"ts\":\"2020-01-01T00:00:00Z\","
                         "\"from\":\"bob\",\"to\":\"*\","
                         "\"kind\":\"note\",\"body\":\"p\",\"ref\":\"\"}\n",
                         seq);
        if (w <= 0 || (size_t)w >= sizeof(line) || fputs(line, f) < 0)
            return false;
        *n += (unsigned long long)w;
        dvx_seqmax_pad_hi = seq;
        seq++;
    }
    return true;
}

/* Poison seq, then one valid seq above every tail row, then low seqs. */
static bool dvx_seqmax_history(const char *path, unsigned long long target)
{
    static const char head[] =
        "{\"seq\":999999999999,\"ts\":\"2020-01-01T00:00:00Z\",\"from\":\"bob\","
        "\"to\":\"*\",\"kind\":\"note\",\"body\":\"p\",\"ref\":\"\"}x\n"
        "{\"seq\":9000001,\"ts\":\"2020-01-01T00:00:00Z\",\"from\":\"bob\","
        "\"to\":\"*\",\"kind\":\"note\",\"body\":\"prefix-high\",\"ref\":\"\"}\n";
    FILE *f = fopen(path, "wb");
    unsigned long long n = 0;
    bool ok = f && fputs(head, f) >= 0;
    if (ok) {
        n = sizeof(head) - 1u;
        ok = dvx_seqmax_pad(f, target, &n);
    }
    if (f && fclose(f) != 0)
        ok = false;
    return ok && n >= target;
}

#if !defined(_WIN32)
static bool dvx_seqmax_cache_setup(const char *dir, const char *stream,
                                   char *cache, size_t cap)
{
    char path[1400], key[65];
    unsigned char digest[32];
    struct stat st;
    if (setenv("XDG_CACHE_HOME", dir, 1) != 0)
        return false;
    /* Even a public pull with its cache home inside mail must stay quiet. */
    if (!dvx_seqmax_oracle(9000001))
        return false;
    (void)snprintf(path, sizeof(path), "%s/.seqmax", dir);
    if (lstat(path, &st) == 0 || errno != ENOENT)
        return false;
    (void)snprintf(path, sizeof(path), "%s/z23-mail.seqmax", dir);
    if (lstat(path, &st) == 0 || errno != ENOENT)
        return false;
    if (setenv("XDG_CACHE_HOME", g_dvx_cache, 1) != 0)
        return false;
    sha3_256((const unsigned char *)stream, strlen(stream), digest);
    zcl_hex_encode(digest, sizeof(digest), key);
    int n = snprintf(cache, cap, "%s/z23-mail.seqmax/%s", g_dvx_cache, key);
    return n > 0 && (size_t)n < cap;
}

#endif

static bool dvx_seqmax_rewrite(const char *path)
{
    static const char text[] =
        "{\"seq\":999999999999}\n"
        "{\"seq\":3,\"ts\":\"2020-01-01T00:00:00Z\",\"from\":\"bob\","
        "\"to\":\"*\",\"kind\":\"note\",\"body\":\"rebuilt\",\"ref\":\"\"}\n";
    return dvx_write_file_exact(path, text, sizeof(text) - 1u);
}

/* Same-length break of the high row, then an append. The old tail still
 * sits at the previous end, so a suffix cache would keep 9000001. The
 * oracle is the highest intact pad seq. */
static bool dvx_seqmax_rewrite_grow(const char *path, long long *oracle)
{
    FILE *f = fopen(path, "rb+");
    char buf[512];
    bool found = false;
    if (!f || dvx_seqmax_pad_hi < 3) {
        if (f)
            (void)fclose(f);
        return false;
    }
    while (fgets(buf, sizeof(buf), f)) {
        char *comma = strstr(buf, "\"seq\":9000001,");
        long end;
        if (!comma)
            continue;
        end = ftell(f);
        comma[13] = ' ';
        if (end < 0 || fseek(f, end - (long)strlen(buf), SEEK_SET) != 0 ||
            fputs(buf, f) < 0)
            break;
        found = true;
        break;
    }
    if (fclose(f) != 0)
        found = false;
    if (!found)
        return false;
    dvx_import_append("inbox.high",
        "{\"seq\":2,\"ts\":\"2020-01-01T00:00:00Z\",\"from\":\"bob\","
        "\"to\":\"*\",\"kind\":\"note\",\"body\":\"grown\",\"ref\":\"\"}\n");
    *oracle = dvx_seqmax_pad_hi;
    return true;
}

#if !defined(_WIN32)
static bool dvx_seqmax_hit_quiet(long long want)
{
    unsigned long long reads;
    (void)zcl_devagent_mail_test_content_reads(true);
    if (!dvx_seqmax_oracle(want))
        return false;
    reads = zcl_devagent_mail_test_content_reads(false);
    return reads == 0ull;
}

/* Drop the cache, then make the directory read-only. The pull still
 * reports the oracle and restores the mode before returning. */
static bool dvx_seqmax_readonly(char *path, long long want)
{
    char *slash = strrchr(path, '/');
    if (!slash || remove(path) != 0)
        return false;
    *slash = 0;
    if (chmod(path, 0555) != 0)
        return false;
    bool ok = dvx_seqmax_oracle(want);
    return chmod(path, 0700) == 0 && ok;
}
#else
static bool dvx_seqmax_hit_quiet(long long want)
{
    return dvx_seqmax_oracle(want);
}

static bool dvx_seqmax_readonly(const char *dir, long long want)
{
    (void)dir;
    return dvx_seqmax_oracle(want);
}
#endif

static int test_mail_seqmax_cache(void)
{
    int failures = 0;
    TEST("mail: seq.max cache matches the full scan across descent and growth") {
        char dir[1024], path[1200];
        char cache[1400] = "";
        unsigned long long target =
            (unsigned long long)ZCL_DEVAGENT_MAIL_WINDOW_BYTES + 8192ull;
        dvx_isolate("seqmax_cache");
        dvx_maildir(dir, sizeof(dir));
        ASSERT(dvx_ensure_maildir(dir));
        ASSERT(snprintf(path, sizeof(path), "%s/inbox.high.jsonl", dir) > 0);
        ASSERT(dvx_seqmax_history(path, target));
#if !defined(_WIN32)
        ASSERT(dvx_seqmax_cache_setup(dir, path, cache, sizeof(cache)));
#endif
        ASSERT(dvx_seqmax_oracle(9000001));
#if !defined(_WIN32)
        ASSERT(access(cache, F_OK) == 0);
        ASSERT(dvx_write_file_exact(cache, "garbage\n", 8));
#endif
        ASSERT(dvx_seqmax_oracle(9000001));
        ASSERT(dvx_seqmax_hit_quiet(9000001));
        ASSERT(dvx_seqmax_window(9000001));
        {
            long long grown = -1;
            ASSERT(dvx_seqmax_rewrite_grow(path, &grown));
            ASSERT(dvx_seqmax_oracle(grown));
            ASSERT(dvx_seqmax_hit_quiet(grown));
        }
        ASSERT(dvx_seqmax_rewrite(path));
        ASSERT(dvx_seqmax_oracle(3));
        ASSERT(dvx_seqmax_readonly(cache, 3));
        dvx_restore();
        PASS();
    }
_test_next:;
    dvx_restore();
    return failures;
}

int test_devagent_mail(void);
int test_devagent_mail(void)
{
    int failures = 0;
    failures += test_mail_watch_held_inode();

    failures += test_mail_read_side_checks();
    failures += test_mail_seqmax_cache();
    failures += test_mail_post_ack_checks();
    failures += test_mail_post_seq_fast_path();
    failures += test_mail_post_seq_external_mutation();
    failures += test_mail_post_seq_same_size_inplace();
    failures += test_mail_post_seq_cache_recovery();

    dvx_restore();
    if (failures == 0)
        printf("test_devagent_mail: all passed\n");
    else
        printf("test_devagent_mail: %d FAILED\n", failures);
    return failures;
}
