/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: dev.land qualify gates -- fetch, rebase, signed tip, derived files,
 *          lint-land and the exact affected test groups, in the lane's own
 *          worktree, before `dev land submit` queues it.
 *
 * Verdict rules:
 *   - lint-land passes only on a zero exit that prints "lint-land: OK";
 *   - a test group passes only on a PASS header in the harness output and
 *     no line of its section that begins with "FAIL at". A line that merely
 *     contains "FAIL at" (the net group prints "PARSE FAIL at" on purpose)
 *     is not a verdict; a group with no header has no verdict and fails;
 *   - the affected groups are the routes `code tests` reports for each path
 *     the lane changes relative to origin/main, run in one harness
 *     invocation (t-fast-exact over the whole set) so its workers run them
 *     in parallel; each group still gets its own section log;
 *   - a selection that cannot be listed exactly is not run here and is not
 *     recorded as passed: a path whose route lost groups, a union past
 *     DLQ_GROUPS_MAX, or a path list the capture truncated. The land proof
 *     owns that run. The result records selection "routed" or "deferred"
 *     and, for deferred, its cause. A group name the registry does not
 *     resolve is still refused;
 *   - a focused run whose capture reaches its cap is refused as
 *     log_overflow: a group whose section was cut off must not read as a
 *     missing verdict.
 * Every command's merged output is kept under build/scratch/qualify-*.log in
 * the worktree, and a refusal names the log of the command that failed.
 */

#include "command/native_dev_land_qualify.h"

#include "base/safe_alloc.h"
#include "command/native_command.h"
#include "controllers/agent_impact_rules.h"
#include "platform/logical_cpu.h"
#include "platform/private_directory.h"
#include "util/spawn.h"
#include "test_group_catalog.h"

#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define DLQ_LOG_CAP (32u * 1024u * 1024u)
#define DLQ_GIT_CAP (1024u * 1024u)
#define DLQ_MAKE_TIMEOUT_MS (90 * 60 * 1000)
#define DLQ_GIT_TIMEOUT_MS (10 * 60 * 1000)
#define DLQ_GROUPS_MAX 256u

struct dlq {
    const char *wt;
    bool exempt;
    char make_jobs[16];
    size_t log_cap;
    int make_timeout_ms;
    bool log_overflow;
    struct zcl_land_qualify *out;
};

/* `cap` names fit in `name`. A routed selection stops at DLQ_GROUPS_MAX. */
struct dlq_groups {
    size_t count;
    size_t cap;
    char (*name)[ZCL_AGENT_IMPACT_GROUP_MAX];
};

const char *zcl_dev_land_qualify_refusal(enum zcl_land_qualify_code code)
{
    static const char *const names[] = {
        [ZCL_LAND_QUALIFY_OK] = "ok",
        [ZCL_LAND_QUALIFY_DIRTY_TREE] = "dirty_tree",
        [ZCL_LAND_QUALIFY_FETCH_FAILED] = "fetch_failed",
        [ZCL_LAND_QUALIFY_REBASE_CONFLICT] = "rebase_conflict",
        [ZCL_LAND_QUALIFY_REBASE_FAILED] = "rebase_failed",
        [ZCL_LAND_QUALIFY_GROUP_SELECTION] = "group_selection",
        [ZCL_LAND_QUALIFY_UNSIGNED_TIP] = "unsigned_tip",
        [ZCL_LAND_QUALIFY_STEP_FAILED] = "step_failed",
        [ZCL_LAND_QUALIFY_LINT_FAILED] = "lint_failed",
        [ZCL_LAND_QUALIFY_GROUP_FAILED] = "group_failed",
        [ZCL_LAND_QUALIFY_TREE_CHANGED] = "tree_changed",
    };
    return (unsigned)code < sizeof(names) / sizeof(names[0]) ? names[code]
                                                              : "step_failed";
}

static bool dlq_format(char *out, size_t cap, const char *format, ...)
{
    va_list args;
    int n;
    if (!out || cap == 0)
        return false;
    va_start(args, format);
    n = vsnprintf(out, cap, format, args);
    va_end(args);
    if (n < 0 || (size_t)n >= cap) {
        out[0] = '\0';
        return false;
    }
    return true;
}

static bool dlq_size_product(size_t a, size_t b, size_t *result)
{
    if (a != 0 && b > SIZE_MAX / a)
        return false;
    *result = a * b;
    return true;
}

static bool dlq_worktree_ok(const char *wt)
{
    const char *component = wt;
    if (!wt || !wt[0])
        return false;
    for (const char *p = wt;; p++) {
        if (*p == '/' || *p == '\\' || *p == '\0') {
            if ((size_t)(p - component) == 2 && component[0] == '.' &&
                component[1] == '.')
                return false;
            if (!*p)
                return true;
            component = p + 1;
        }
    }
}

static bool dlq_log_name_ok(const char *name)
{
    if (!name || !name[0] || strstr(name, ".."))
        return false;
    for (const char *p = name; *p; p++) {
        if (*p == '/' || *p == '\\')
            return false;
    }
    return true;
}

static bool dlq_refuse(struct dlq *q, enum zcl_land_qualify_code code,
                       const char *name, const char *paths)
{
    q->out->code = code;
    if (name && !dlq_format(q->out->name, sizeof(q->out->name), "%s", name))
        (void)dlq_format(q->out->name, sizeof(q->out->name), "name_overflow");
    if (paths && !dlq_format(q->out->paths, sizeof(q->out->paths), "%s", paths))
        (void)dlq_format(q->out->paths, sizeof(q->out->paths), "paths_overflow");
    return false;
}

/* git -C wt ARGS..., stdout only. Returns the exit status, -1 on a launch
 * failure. `out` may be NULL when only the status matters. */
static int dlq_git(const struct dlq *q, const char *const *args, char *out,
                   size_t cap)
{
    const char *argv[24];
    char sink[2];
    size_t n = 0;
    argv[n++] = "git";
    argv[n++] = "-C";
    argv[n++] = q->wt;
    for (size_t i = 0; args[i]; i++) {
        if (n + 2 > sizeof(argv) / sizeof(argv[0]))
            return -1;
        argv[n++] = args[i];
    }
    argv[n] = NULL;
    if (out && cap)
        out[0] = '\0';
    return zcl_spawn_capture(argv, out ? out : sink, out ? cap : sizeof(sink),
                             DLQ_GIT_TIMEOUT_MS);
}

#if !defined(_WIN32)
static FILE *dlq_log_open(int dirfd, const char *name)
{
    int fd = openat(dirfd, name,
                    O_WRONLY | O_CREAT | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW,
                    0600);
    struct stat st;
    FILE *f;
    int flags;
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        ftruncate(fd, 0) != 0 || (flags = fcntl(fd, F_GETFL)) < 0 ||
        fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) != 0) {
        if (fd >= 0)
            (void)close(fd);
        return NULL;
    }
    f = fdopen(fd, "wb");
    if (!f)
        (void)close(fd);
    return f;
}
static int dlq_scratch_open(const char *wt, char *dir, size_t cap)
{
    int build_fd;
    int scratch_fd;
    if (!dlq_format(dir, cap, "%s/build", wt) ||
        !platform_private_directory_ensure(dir))
        return -1;
    build_fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (build_fd < 0 ||
        !dlq_format(dir, cap, "%s/build/scratch", wt) ||
        !platform_private_directory_ensure(dir)) {
        if (build_fd >= 0)
            (void)close(build_fd);
        return -1;
    }
    scratch_fd = openat(build_fd, "scratch",
                        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    (void)close(build_fd);
    return scratch_fd;
}
#endif

static bool dlq_write_log(struct dlq *q, const char *name, const char *text)
{
    char dir[4096 + 16];
    char file[ZCL_AGENT_IMPACT_GROUP_MAX + 16];
    FILE *f = NULL;
    size_t length;
    bool ok = false;
#if !defined(_WIN32)
    int scratch_fd;
#endif
    q->out->log[0] = '\0';
    if (!dlq_log_name_ok(name) || !text ||
        !dlq_format(file, sizeof(file), "qualify-%s.log", name))
        return false;
#if !defined(_WIN32)
    scratch_fd = dlq_scratch_open(q->wt, dir, sizeof(dir));
    if (scratch_fd < 0)
        return false;
#else
    if (!dlq_format(dir, sizeof(dir), "%s/build/scratch", q->wt) ||
        !platform_private_directory_ensure(dir))
        return false;
#endif
    if (!dlq_format(q->out->log, sizeof(q->out->log), "%s/%s", dir, file))
        goto done;
#if !defined(_WIN32)
    f = dlq_log_open(scratch_fd, file);
#else
    f = fopen(q->out->log, "wb");
#endif
    if (!f)
        goto done;
    length = strlen(text);
    ok = fwrite(text, 1, length, f) == length && !ferror(f);
    if (fclose(f) != 0)
        ok = false;
done:
#if !defined(_WIN32)
    (void)close(scratch_fd);
#endif
    if (!ok)
        q->out->log[0] = '\0';
    return ok;
}

#if defined(ZCL_TESTING)
static size_t g_dlq_log_cap;
#endif

/* The capture cap for a step's merged output. */
static size_t dlq_log_cap(const struct dlq *q)
{
#if defined(ZCL_TESTING)
    if (g_dlq_log_cap)
        return g_dlq_log_cap;
#endif
    return q->log_cap;
}

/* Run argv with merged output, keep it as the step's log and return it in
 * `*text` (owned by the caller, NULL when allocation failed). */
static int dlq_run(struct dlq *q, const char *name, const char *const argv[],
                   char **text)
{
    bool timed_out = false;
    size_t cap = dlq_log_cap(q);
    char *buf;
    int rc;
    *text = NULL;
    if (cap < 2 || q->make_timeout_ms <= 0)
        return -1;
    buf = (char *)zcl_malloc(cap, "dev.land.qualify.log");
    *text = buf;
    if (!buf)
        return -1;
    rc = zcl_spawn_capture_merged_observed(argv, buf, cap,
                                           q->make_timeout_ms, &timed_out);
    if (timed_out)
        rc = -1;
    /* The capture keeps cap-1 bytes and reports nothing more; a full buffer
     * is treated as cut off. */
    q->log_overflow = strlen(buf) + 1 >= cap;
    if (!dlq_write_log(q, name, buf))
        return -1;
    return rc;
}

/* make -C wt GOALS..., optionally under VENDOR_CC=gcc. */
static int dlq_make(struct dlq *q, const char *log_name,
                    const char *const *goals, bool gcc, char **text)
{
    const char *argv[16];
    size_t n = 0;
    if (gcc) {
        argv[n++] = "env";
        argv[n++] = "VENDOR_CC=gcc";
    }
    argv[n++] = "make";
    argv[n++] = "-C";
    argv[n++] = q->wt;
    if (q->make_jobs[0])
        argv[n++] = q->make_jobs;
    for (size_t i = 0; goals[i] && n + 1 < sizeof(argv) / sizeof(argv[0]); i++)
        argv[n++] = goals[i];
    argv[n] = NULL;
    return dlq_run(q, log_name, argv, text);
}

/* Paths of a `git status --porcelain` listing, space-separated. */
static void dlq_porcelain_paths(const char *text, char *paths, size_t cap)
{
    size_t used = 0;
    paths[0] = '\0';
    for (const char *line = text; line && *line;) {
        const char *end = strchr(line, '\n');
        size_t len = end ? (size_t)(end - line) : strlen(line);
        size_t need = len > 3 ? len - 3 + (used ? 1u : 0u) : 0;
        if (len > 3 && used < cap && need < cap - used) {
            if (!dlq_format(paths + used, cap - used, "%s%.*s",
                            used ? " " : "", (int)(len - 3), line + 3))
                break;
            used += need;
        }
        line = end ? end + 1 : NULL;
    }
}

static bool dlq_generated_path(const char *path, size_t len)
{
    static const char *const generated[] = {
        "docs/dev/CODEBASE_MAP.md", "docs/agent/EXECUTOR_HEURISTICS.md"
    };
    for (size_t i = 0; i < sizeof(generated) / sizeof(generated[0]); i++) {
        if (strlen(generated[i]) == len && memcmp(generated[i], path, len) == 0)
            return true;
    }
    return false;
}

/* True when every changed path of a porcelain listing is a generated file. */
static bool dlq_only_generated(const char *text)
{
    for (const char *line = text; line && *line;) {
        const char *end = strchr(line, '\n');
        size_t len = end ? (size_t)(end - line) : strlen(line);
        if (len <= 3 || !dlq_generated_path(line + 3, len - 3))
            return false;
        line = end ? end + 1 : NULL;
    }
    return true;
}

static bool dlq_status(struct dlq *q, char *out, size_t cap)
{
    const char *args[] = { "status", "--porcelain", "--untracked-files=no",
                           NULL };
    if (dlq_git(q, args, out, cap) != 0)
        return dlq_refuse(q, ZCL_LAND_QUALIFY_STEP_FAILED, "git_status", NULL);
    return true;
}

static bool dlq_clean(struct dlq *q)
{
    char status[4096], paths[1024];
    if (!dlq_status(q, status, sizeof(status)))
        return false;
    if (!status[0])
        return true;
    dlq_porcelain_paths(status, paths, sizeof(paths));
    return dlq_refuse(q, ZCL_LAND_QUALIFY_DIRTY_TREE, "worktree", paths);
}

static bool dlq_fetch(struct dlq *q)
{
    const char *args[] = { "fetch", "-q", "origin", NULL };
    if (dlq_git(q, args, NULL, 0) != 0)
        return dlq_refuse(q, ZCL_LAND_QUALIFY_FETCH_FAILED, "origin", NULL);
    return true;
}

/* Rebase onto origin/main when the lane is behind it. A conflict aborts the
 * rebase and names the unmerged paths; resolving them is the author's. A
 * rebase that fails without unmerged paths (a missing signing key, a hook)
 * is a different refusal, so the author is not sent to look for conflicts. */
static bool dlq_rebase(struct dlq *q)
{
    const char *ancestor[] = { "merge-base", "--is-ancestor", "origin/main",
                               "HEAD", NULL };
    const char *signed_args[] = { "rebase", "-q", "--gpg-sign", "origin/main",
                                  NULL };
    const char *plain_args[] = { "rebase", "-q", "origin/main", NULL };
    const char *unmerged[] = { "diff", "--name-only", "--diff-filter=U", NULL };
    const char *abort_args[] = { "rebase", "--abort", NULL };
    char names[1024];
    if (dlq_git(q, ancestor, NULL, 0) == 0)
        return true;
    if (dlq_git(q, q->exempt ? plain_args : signed_args, NULL, 0) == 0)
        return true;
    (void)dlq_git(q, unmerged, names, sizeof(names));
    (void)dlq_git(q, abort_args, NULL, 0);
    for (char *p = names; *p; p++)
        *p = *p == '\n' ? ' ' : *p;
    return names[0] ? dlq_refuse(q, ZCL_LAND_QUALIFY_REBASE_CONFLICT,
                                 "origin/main", names)
                    : dlq_refuse(q, ZCL_LAND_QUALIFY_REBASE_FAILED,
                                 "origin/main", NULL);
}

/* Every commit the lane adds must carry a good signature. */
static bool dlq_signed(struct dlq *q)
{
    const char *args[] = { "log", "origin/main..HEAD", "--format=%G?", NULL };
    char marks[4096];
    if (q->exempt)
        return true;
    if (dlq_git(q, args, marks, sizeof(marks)) != 0 || !marks[0])
        return dlq_refuse(q, ZCL_LAND_QUALIFY_STEP_FAILED, "no_commits", NULL);
    for (const char *p = marks; *p; p++) {
        if (*p != 'G' && *p != '\n')
            return dlq_refuse(q, ZCL_LAND_QUALIFY_UNSIGNED_TIP,
                              "origin/main..HEAD", NULL);
    }
    return true;
}

/* The qualified tree must be the tree that was gated and committed. Nothing
 * is folded or amended: a gate that rewrote a tracked file (a stale generated
 * document refreshed by lint-ready) is refused, naming the files and, for a
 * generated document, the make target that rewrites it. The author commits
 * the result and resubmits, so the tip that queues is the tip that was
 * reviewed. */
static bool dlq_settled(struct dlq *q)
{
    char status[4096], paths[1024];
    if (!dlq_status(q, status, sizeof(status)))
        return false;
    if (!status[0])
        return true;
    dlq_porcelain_paths(status, paths, sizeof(paths));
    if (dlq_only_generated(status))
        (void)dlq_format(q->out->detail, sizeof(q->out->detail), "%s",
                       "stale generated document: run `make fix-doc-counts` "
                       "(the doc-counts table) or `make "
                       "docs-executor-routing` (the executor-routing "
                       "table), commit it and resubmit");
    return dlq_refuse(q, ZCL_LAND_QUALIFY_TREE_CHANGED, "worktree", paths);
}

/* The first line of a failing log that names a failure, for the reply. */
static void dlq_first_fail(const char *text, char *out, size_t cap)
{
    if (!out || cap == 0)
        return;
    out[0] = '\0';
    for (const char *line = text; line && *line;) {
        const char *end = strchr(line, '\n');
        size_t len = end ? (size_t)(end - line) : strlen(line);
        if (strncmp(line, "FAIL", 4) == 0) {
            size_t keep = len < cap - 1 ? len : cap - 1;
            (void)dlq_format(out, cap, "%.*s", (int)keep, line);
            return;
        }
        line = end ? end + 1 : NULL;
    }
}

static bool dlq_line_starts(const char *text, const char *prefix)
{
    size_t n = strlen(prefix);
    for (const char *line = text; line && *line;) {
        if (strncmp(line, prefix, n) == 0)
            return true;
        line = strchr(line, '\n');
        if (line)
            line++;
    }
    return false;
}

/* The lint preparation, in order: each is one make goal. The land qualify
 * runs them through dlq_prepare, and reverify_offer --check=gate runs the same
 * goals behind the admission rail. */
static const char *const g_dlq_prepare_goals[] = {
    "docs-capability-inventory", "dev-bin", "install-hooks", "lint-ready",
};

size_t zcl_dev_land_qualify_prepare_count(void)
{
    return sizeof(g_dlq_prepare_goals) / sizeof(g_dlq_prepare_goals[0]);
}

const char *zcl_dev_land_qualify_prepare_goal(size_t i)
{
    return i < zcl_dev_land_qualify_prepare_count() ? g_dlq_prepare_goals[i]
                                                    : NULL;
}

void zcl_dev_land_qualify_first_fail(const char *text, char *out, size_t cap)
{
    dlq_first_fail(text, out, cap);
}

/* Lint passes only on a zero exit that printed its closing line. */
bool zcl_dev_land_qualify_lint_passed(int rc, const char *text)
{
    return rc == 0 && text && strstr(text, "LINT: all checks passed");
}

/* Regenerate derived files, then build and install what lint needs. */
static bool dlq_prepare(struct dlq *q)
{
    char jobs[16] = "-j1";
    if (!q->make_jobs[0])
        (void)platform_build_jobs_arg(jobs);
    for (size_t i = 0; i < zcl_dev_land_qualify_prepare_count(); i++) {
        const char *name = g_dlq_prepare_goals[i];
        const char *goals[3];
        size_t n = 0;
        char *text = NULL;
        int rc;
        if (!q->make_jobs[0] && strcmp(name, "dev-bin") == 0)
            goals[n++] = jobs; /* only the build step gets the derived -jN */
        goals[n++] = name;
        goals[n] = NULL;
        rc = dlq_make(q, name, goals, false, &text);
        free(text);
        if (rc != 0)
            return dlq_refuse(q, ZCL_LAND_QUALIFY_STEP_FAILED, name, NULL);
    }
    return true;
}

/* lint-land is the fast isolated target: edit-loop gates plus the cheap
 * gates that already catch land-proof failures. Full `make lint` stays the
 * proof's goal. A pass is that target's own closing line. */
static bool dlq_lint(struct dlq *q)
{
    const char *goals[] = { "lint-land", NULL };
    char *text = NULL;
    int rc = dlq_make(q, "lint-land", goals, true, &text);
    bool passed = rc == 0 && text && strstr(text, "lint-land: OK");
    if (!passed && text)
        dlq_first_fail(text, q->out->detail, sizeof(q->out->detail));
    free(text);
    return passed ? true
                  : dlq_refuse(q, ZCL_LAND_QUALIFY_LINT_FAILED, "lint-land",
                               NULL);
}

static bool dlq_complexity(struct dlq *q)
{
    const char *goals[] = { "check-cyclomatic-complexity", NULL };
    char *text = NULL;
    int rc = dlq_make(q, "complexity", goals, false, &text);
    if (rc != 0 && text)
        dlq_first_fail(text, q->out->detail, sizeof(q->out->detail));
    free(text);
    return rc == 0 ? true
                   : dlq_refuse(q, ZCL_LAND_QUALIFY_STEP_FAILED,
                                 "check-cyclomatic-complexity", NULL);
}

enum dlq_add { DLQ_ADD_OK, DLQ_ADD_UNRESOLVED, DLQ_ADD_FULL };

static enum dlq_add dlq_group_add(struct dlq_groups *g, const char *name)
{
    char full[ZCL_TEST_GROUP_FULL_MAX];
    if (!zcl_test_group_resolve_exact(name, full) ||
        strlen(full) >= sizeof(g->name[0]))
        return DLQ_ADD_UNRESOLVED;
    for (size_t i = 0; i < g->count; i++) {
        if (strcmp(g->name[i], full) == 0)
            return DLQ_ADD_OK;
    }
    if (g->count >= g->cap || g->count >= DLQ_GROUPS_MAX)
        return DLQ_ADD_FULL;
    if (!dlq_format(g->name[g->count], sizeof(g->name[0]), "%s", full))
        return DLQ_ADD_UNRESOLVED;
    g->count++;
    return DLQ_ADD_OK;
}

static int dlq_group_cmp(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

#if defined(ZCL_TESTING)
static void (*g_dlq_route)(const char *path, struct agent_impact_acc *acc);
static size_t g_dlq_capture_cap;
void zcl_dev_land_qualify_test_log_cap(size_t cap)
{
    g_dlq_log_cap = cap;
}

void zcl_dev_land_qualify_test_limits(
    void (*route)(const char *path, struct agent_impact_acc *acc),
    size_t capture_cap)
{
    g_dlq_route = route;
    g_dlq_capture_cap = capture_cap;
}
#endif

static void dlq_route(const char *path, struct agent_impact_acc *acc)
{
    bool risk = false;
#if defined(ZCL_TESTING)
    if (g_dlq_route) {
        g_dlq_route(path, acc);
        return;
    }
#endif
    (void)zcl_native_code_route_for_path(path, acc, &risk);
}

static size_t dlq_capture_cap(void)
{
#if defined(ZCL_TESTING)
    if (g_dlq_capture_cap)
        return g_dlq_capture_cap;
#endif
    return DLQ_GIT_CAP;
}

enum dlq_pick { DLQ_PICK_OK, DLQ_PICK_LOST, DLQ_PICK_UNRESOLVED };

/* Add one path's routed groups. LOST when the router dropped any or the union
 * would pass DLQ_GROUPS_MAX; `*cause` then names which. */
static enum dlq_pick dlq_select_path(struct dlq_groups *g, const char *path,
                                     const char **cause)
{
    struct agent_impact_acc acc = {0};
    dlq_route(path, &acc);
    if (acc.groups_len > ZCL_AGENT_IMPACT_MAX_GROUPS) {
        *cause = "groups_lost";
        return DLQ_PICK_LOST;
    }
    if (acc.groups_lost) {
        *cause = "groups_lost";
        return DLQ_PICK_LOST;
    }
    for (size_t i = 0; i < acc.groups_len; i++) {
        enum dlq_add added = dlq_group_add(g, acc.groups[i]);
        if (added == DLQ_ADD_UNRESOLVED)
            return DLQ_PICK_UNRESOLVED;
        if (added == DLQ_ADD_FULL) {
            *cause = "over_cap";
            return DLQ_PICK_LOST;
        }
    }
    return DLQ_PICK_OK;
}

/* A selection that cannot be listed exactly belongs to the land proof.
 * Drop any partial list so it is not recorded as locally passed. */
static bool dlq_defer(struct dlq *q, struct dlq_groups *g, const char *cause)
{
    g->count = 0;
    (void)dlq_format(q->out->selection, sizeof(q->out->selection), "deferred");
    (void)dlq_format(q->out->selection_cause, sizeof(q->out->selection_cause),
                   "%s", cause);
    return true;
}

/* The union of the routes for every path the lane changes. A selection that
 * cannot be listed exactly (a route that lost groups, a union past
 * DLQ_GROUPS_MAX, a truncated path list) is deferred, not run; a group name
 * the registry does not resolve is refused.
 *
 * zcl_spawn_capture() does not report overflow: it returns the child's exit
 * status (0 here) and silently keeps only the first cap-1 bytes. A capture
 * whose length reaches cap-1 is therefore treated as truncated, which also
 * covers a list of exactly cap-1 bytes. */
static bool dlq_select(struct dlq *q, struct dlq_groups *g)
{
    const char *args[] = { "diff", "--name-only", "origin/main...HEAD", NULL };
    size_t cap = dlq_capture_cap();
    char *paths;
    const char *cause = NULL;
    bool ok = true;
    if (cap < 2)
        return dlq_refuse(q, ZCL_LAND_QUALIFY_STEP_FAILED, "group_selection",
                          NULL);
    paths = (char *)zcl_malloc(cap, "dev.land.qualify.paths");
    if (!paths || dlq_git(q, args, paths, cap) != 0) {
        free(paths);
        return dlq_refuse(q, ZCL_LAND_QUALIFY_STEP_FAILED, "group_selection",
                          NULL);
    }
    if (strlen(paths) + 1 >= cap)
        cause = "path_list_truncated";
    for (char *line = paths; ok && !cause && *line;) {
        char *end = strchr(line, '\n');
        if (end)
            *end = '\0';
        enum dlq_pick pick = dlq_select_path(g, line, &cause);
        if (pick == DLQ_PICK_UNRESOLVED)
            ok = dlq_refuse(q, ZCL_LAND_QUALIFY_GROUP_SELECTION,
                            "group_unresolved", line);
        line = end ? end + 1 : line + strlen(line);
    }
    free(paths);
    if (ok && cause)
        ok = dlq_defer(q, g, cause);
    qsort(g->name, g->count, sizeof(g->name[0]), dlq_group_cmp);
    return ok;
}

static bool dlq_group_name_ok(const char *name)
{
    if (!name[0])
        return false;
    for (const char *p = name; *p; p++) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') ||
              *p == '_'))
            return false;
    }
    return true;
}

/* One group's section of the harness output: the text after its
 * "==== NAME (PASS|FAIL, Ns) ====" header up to the next header. */
struct dlq_section {
    char name[ZCL_AGENT_IMPACT_GROUP_MAX];
    bool seen;
    bool passed;
    const char *begin;
    size_t length;
};

/* Parse a header line into its group name and verdict. */
static bool dlq_header(const char *line, size_t len, char *name, size_t cap,
                       bool *passed)
{
    static const char bar[] = "==================== ";
    const size_t n = sizeof(bar) - 1;
    const char *space;
    const char *close;
    size_t width;
    if (len <= n || strncmp(line, bar, n) != 0)
        return false;
    space = memchr(line + n, ' ', len - n);
    if (!space)
        return false;
    width = (size_t)(space - line) - n;
    if (width == 0 || width >= cap || len - (size_t)(space - line) < 7 ||
        (strncmp(space, " (PASS,", 7) != 0 &&
         strncmp(space, " (FAIL,", 7) != 0))
        return false;
    close = memchr(space + 7, ')', len - (size_t)(space + 7 - line));
    if (!close || close == space + 7)
        return false;
    *passed = space[2] == 'P';
    memcpy(name, line + n, width);
    name[width] = '\0';
    return true;
}

static struct dlq_section *dlq_section_for(struct dlq_section *sections,
                                           size_t count, const char *header)
{
    for (size_t i = 0; i < count; i++) {
        if (strcmp(header, sections[i].name) == 0)
            return &sections[i];
    }
    return NULL;
}

/* Split the harness output into per-group sections and apply the verdict
 * rule: a section passes on a PASS header and no line that begins with
 * "FAIL at". */
static void dlq_sections(const char *text, struct dlq_section *sections,
                         size_t count)
{
    struct dlq_section *current = NULL;
    for (const char *line = text; line && *line;) {
        const char *end = strchr(line, '\n');
        size_t len = end ? (size_t)(end - line) : strlen(line);
        char header[ZCL_AGENT_IMPACT_GROUP_MAX];
        bool passed = false;
        if (dlq_header(line, len, header, sizeof(header), &passed)) {
            if (current)
                current->length = (size_t)(line - current->begin);
            current = dlq_section_for(sections, count, header);
            if (current) {
                current->passed = current->seen ? current->passed && passed : passed;
                current->seen = true;
                current->begin = line;
            }
        } else if (current && strncmp(line, "FAIL at", 7) == 0) {
            current->passed = false;
        }
        line = end ? end + 1 : NULL;
    }
    if (current)
        current->length = strlen(current->begin);
}

static bool dlq_section_log(struct dlq *q, const struct dlq_section *s)
{
    char *copy;
    char log[ZCL_AGENT_IMPACT_GROUP_MAX + 8];
    bool ok;
    if (!s->begin || s->length == SIZE_MAX)
        return false;
    copy = (char *)zcl_malloc(s->length + 1, "dev.land.qualify.section");
    if (!copy)
        return false;
    memcpy(copy, s->begin, s->length);
    copy[s->length] = '\0';
    ok = dlq_format(log, sizeof(log), "group-%s", s->name) &&
         dlq_write_log(q, log, copy);
    dlq_first_fail(copy, q->out->detail, sizeof(q->out->detail));
    free(copy);
    return ok;
}

/* The first group without a passing verdict, in selection order. */
static bool dlq_judge_groups(struct dlq *q, const struct dlq_groups *g,
                             struct dlq_section *sections)
{
    bool all = true;
    for (size_t i = 0; i < g->count; i++) {
        if (sections[i].seen && sections[i].passed)
            continue;
        if (all) {
            if (sections[i].seen) {
                if (!dlq_section_log(q, &sections[i]))
                    return dlq_refuse(q, ZCL_LAND_QUALIFY_STEP_FAILED,
                                      sections[i].name, "section log failed");
            } else {
                (void)dlq_format(q->out->detail, sizeof(q->out->detail), "%s",
                                 "no verdict reported for this group");
            }
            dlq_refuse(q, ZCL_LAND_QUALIFY_GROUP_FAILED, sections[i].name,
                       NULL);
        }
        all = false;
        size_t used = strlen(q->out->paths);
        size_t need = strlen(sections[i].name) + (used ? 1u : 0u);
        if (used < sizeof(q->out->paths) &&
            need < sizeof(q->out->paths) - used)
            (void)dlq_format(q->out->paths + used, sizeof(q->out->paths) - used,
                             "%s%s", used ? " " : "", sections[i].name);
    }
    return all;
}

static bool dlq_test_args(struct dlq *q, char *out, size_t cap)
{
    const char *jobs = q->make_jobs;
    const char *inherited = getenv("T_FAST_EXACT_ARGS");
    if (!inherited)
        inherited = "";
    if (!dlq_format(out, cap, "T_FAST_EXACT_ARGS=%s%s--jobs=%s",
                    inherited, inherited[0] ? " " : "", jobs + 2))
        return dlq_refuse(q, ZCL_LAND_QUALIFY_STEP_FAILED,
                          "T_FAST_EXACT_ARGS", "test arguments exceed limit");
    return true;
}

/* "ONLY=<group>,<group>..." into `only`. False when it would not fit. */
static bool dlq_only_arg(char *only, size_t cap, const struct dlq_groups *g)
{
    size_t used = 5;
    if (!dlq_format(only, cap, "ONLY="))
        return false;
    for (size_t i = 0; i < g->count; i++) {
        size_t need = strlen(g->name[i]) + (i ? 1u : 0u);
        if (used >= cap || need >= cap - used ||
            !dlq_format(only + used, cap - used, "%s%s", i ? "," : "",
                        g->name[i]))
            return false;
        used += need;
    }
    return true;
}

static bool dlq_run_caps(const struct dlq_groups *g, size_t *section_bytes,
                         size_t *only_cap)
{
    if (g->count == 0 || g->count > DLQ_GROUPS_MAX ||
        !dlq_size_product(g->count, sizeof(struct dlq_section), section_bytes) ||
        !dlq_size_product(g->count, ZCL_AGENT_IMPACT_GROUP_MAX + 1, only_cap) ||
        *only_cap > SIZE_MAX - 8)
        return false;
    *only_cap += 8;
    return true;
}

/* All affected groups in one harness invocation: its workers run the groups
 * in parallel and each reports its own verdict. */
static bool dlq_run_groups(struct dlq *q, const struct dlq_groups *g)
{
    char test_args[4096];
    bool capped = q->make_jobs[0] != 0;
    if (capped && !dlq_test_args(q, test_args, sizeof(test_args)))
        return false;
    size_t section_bytes;
    size_t only_cap;
    if (!dlq_run_caps(g, &section_bytes, &only_cap))
        return dlq_refuse(q, ZCL_LAND_QUALIFY_STEP_FAILED, "groups", NULL);
    struct dlq_section *sections = (struct dlq_section *)zcl_malloc(
        section_bytes, "dev.land.qualify.sections");
    char *only = (char *)zcl_malloc(only_cap, "dev.land.qualify.only");
    const char *goals[] = { "t-fast-exact", only, "T_FAST_EXACT_LITERAL=1",
                             capped ? test_args : NULL, NULL };
    char *text = NULL;
    int rc = -1;
    bool ok = false;
    if (!sections || !only || !dlq_only_arg(only, only_cap, g)) {
        free(sections);
        free(only);
        return dlq_refuse(q, ZCL_LAND_QUALIFY_STEP_FAILED, "groups", NULL);
    }
    for (size_t i = 0; i < g->count; i++) {
        memset(&sections[i], 0, sizeof(sections[i]));
        (void)dlq_format(sections[i].name, sizeof(sections[i].name), "%s",
                       g->name[i]);
    }
    rc = dlq_make(q, "groups", goals, false, &text);
    if (text && q->log_overflow) {
        (void)dlq_format(q->out->detail, sizeof(q->out->detail),
                       "test output reached the %zu byte capture cap; "
                       "later group sections are cut off", dlq_log_cap(q));
        ok = dlq_refuse(q, ZCL_LAND_QUALIFY_STEP_FAILED, "log_overflow", NULL);
    } else if (text) {
        dlq_sections(text, sections, g->count);
        ok = dlq_judge_groups(q, g, sections);
        if (ok && !(rc == 0 && dlq_line_starts(text, "ALL TESTS PASSED")))
            ok = dlq_refuse(q, ZCL_LAND_QUALIFY_STEP_FAILED, "t-fast-exact",
                            NULL);
    } else {
        (void)dlq_format(q->out->detail, sizeof(q->out->detail), "%s",
                         "test output capture allocation failed");
        ok = dlq_refuse(q, ZCL_LAND_QUALIFY_STEP_FAILED, "groups", NULL);
    }
    free(text);
    free(sections);
    free(only);
    return ok;
}

/* Name the selected groups in the result, even when none are routed. The
 * list keeps whole names up to its capacity; group_count stays the true count
 * and groups_truncated says the list is shorter. */
static void dlq_record_groups(struct dlq *q, const struct dlq_groups *g)
{
    size_t used = 0;
    q->out->group_count = g->count;
    q->out->groups[0] = '\0';
    q->out->groups_truncated = false;
    for (size_t i = 0; i < g->count; i++) {
        size_t need = strlen(g->name[i]) + (i ? 1 : 0);
        if (used >= sizeof(q->out->groups) ||
            need >= sizeof(q->out->groups) - used ||
            !dlq_format(q->out->groups + used, sizeof(q->out->groups) - used,
                        "%s%s", i ? " " : "", g->name[i])) {
            q->out->groups_truncated = true;
            break;
        }
        used += need;
    }
}

static bool dlq_groups_run(struct dlq *q)
{
    struct dlq_groups *g =
        (struct dlq_groups *)zcl_malloc(sizeof(*g), "dev.land.qualify.groups");
    size_t cap = zcl_test_group_catalog_count();
    size_t name_bytes = 0;
    bool ok = g != NULL;
    if (ok) {
        g->count = 0;
        g->cap = cap > DLQ_GROUPS_MAX ? cap : DLQ_GROUPS_MAX;
        ok = dlq_size_product(g->cap, sizeof(g->name[0]), &name_bytes);
    }
    if (ok) {
        g->name = (char (*)[ZCL_AGENT_IMPACT_GROUP_MAX])zcl_malloc(
            name_bytes, "dev.land.qualify.group_names");
        ok = g->name != NULL;
    }
    if (!ok) {
        free(g);
        return dlq_refuse(q, ZCL_LAND_QUALIFY_STEP_FAILED, "groups", NULL);
    }
    (void)dlq_format(q->out->selection, sizeof(q->out->selection), "routed");
    ok = dlq_select(q, g);
    for (size_t i = 0; ok && i < g->count; i++) {
        if (!dlq_group_name_ok(g->name[i]))
            ok = dlq_refuse(q, ZCL_LAND_QUALIFY_STEP_FAILED, "group_name",
                            g->name[i]);
    }
    if (ok)
        dlq_record_groups(q, g);
    if (ok && g->count > 0)
        ok = dlq_run_groups(q, g);
    free(g->name);
    free(g);
    return ok;
}

static bool dlq_finish(struct dlq *q)
{
    const char *rev[] = { "rev-parse", "HEAD", NULL };
    const char *sig[] = { "log", "-1", "--format=%G?", NULL };
    char tip[64], mark[16];
    if (dlq_git(q, rev, tip, sizeof(tip)) != 0 || strlen(tip) < 41)
        return dlq_refuse(q, ZCL_LAND_QUALIFY_STEP_FAILED, "rev_parse", NULL);
    if (!q->exempt && (dlq_git(q, sig, mark, sizeof(mark)) != 0 || mark[0] != 'G'))
        return dlq_refuse(q, ZCL_LAND_QUALIFY_UNSIGNED_TIP, "HEAD", NULL);
    (void)dlq_format(q->out->tip, sizeof(q->out->tip), "%.40s", tip);
    return true;
}

bool zcl_dev_land_qualify(const char *wt, bool signing_exempt,
                          struct zcl_land_qualify *out)
{
    struct dlq q = { .wt = wt, .exempt = signing_exempt, .out = out,
                     .log_cap = DLQ_LOG_CAP,
                     .make_timeout_ms = DLQ_MAKE_TIMEOUT_MS };
    if (!out)
        return false;
    memset(out, 0, sizeof(*out));
    if (!dlq_worktree_ok(wt) || strlen(wt) > sizeof(out->log) - 128)
        return dlq_refuse(&q, ZCL_LAND_QUALIFY_STEP_FAILED, "worktree", NULL);
    /* An explicit admitted cap controls every Make phase, not only dev-bin. */
    if (getenv("ZCL_BUILD_MAX_JOBS") &&
        !platform_build_jobs_arg(q.make_jobs))
        return dlq_refuse(&q, ZCL_LAND_QUALIFY_STEP_FAILED,
                          "ZCL_BUILD_MAX_JOBS", NULL);
    return dlq_clean(&q) && dlq_fetch(&q) && dlq_rebase(&q) &&
           dlq_signed(&q) && dlq_prepare(&q) && dlq_complexity(&q) && dlq_lint(&q) &&
           dlq_groups_run(&q) && dlq_settled(&q) && dlq_finish(&q);
}
