/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: which members of a stacked land train a red lint-land names. The
 *          failure body's paths come from the dev.batch.culprit reader
 *          (cp_log_paths, the same filters drop_culprit() applies: no
 *          compiler command lines, no selftest lines, no shared ratchet
 *          files); each path is then mapped to the members whose own commits
 *          changed it. Paths no member touched are skipped: a failure can
 *          name an unchanged registry alongside the offending file. No named
 *          member, a truncated body, a printed fix or more than half the
 *          train named answers zero and the caller halves the stack as before.
 *          A failed proof can also partition members by their selected test
 *          groups; the bounded planner child reads the prepared worktree. */

#include "command/native_dev_land_internal.h"
#include "command/native_dev_batch_culprit.h"
#include "command/native_dev_land_main_red.h"
#include "base/safe_alloc.h"
#include "dev/dev_proof.h"
#include "dev/devloop.h"
#include "platform/time_compat.h"

#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <errno.h>
#include <dirent.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#define DL_CULPRIT_PATHS 16

/* "FAIL <gate>: <body>", as the lint run renders its detail. */
static bool dl_culprit_split(char *detail, struct dl_culprit *out,
                             struct db_text *body)
{
    const char *gate = detail + 5, *colon;
    if (strncmp(detail, "FAIL ", 5) != 0)
        return false;
    colon = strchr(gate, ':');
    if (!colon || colon == gate || colon[1] != ' ' ||
        (size_t)(colon - gate) >= sizeof(out->gate))
        return false;
    memcpy(out->gate, gate, (size_t)(colon - gate));
    out->gate[colon - gate] = '\0';
    body->p = detail + 5 + (colon - gate) + 2;
    body->n = strlen(body->p);
    return true;
}

/* Does the member's own range change `path`? */
static bool dl_culprit_touched(const char *wt, const char *from, const char *to,
                               const char *path)
{
    char out[256];
    const char *args[] = { "diff", "--no-renames", "--name-only", from, to,
                           "--", path, NULL };
    return dl_git(wt, args, out, sizeof(out), DL_GIT_TIMEOUT_MS) == 0 &&
           out[0] != '\0';
}

/* Mark every member touching `path`; false when none does. */
static bool dl_culprit_mark(const char *wt, const char *const from[],
                            const char *const to[], size_t n, const char *path,
                            struct dl_culprit *out)
{
    bool any = false;
    for (size_t i = 0; i < n; i++) {
        if (!dl_culprit_touched(wt, from[i], to[i], path))
            continue;
        if (!out->hit[i])
            (void)snprintf(out->path[i], sizeof(out->path[i]), "%s", path);
        out->hit[i] = true;
        any = true;
    }
    return any;
}

size_t dl_train_culprits(const char *wt, char *detail, const char *const from[],
                         const char *const to[], size_t n,
                         struct dl_culprit *out)
{
    struct db_text body;
    struct cp_set paths = { 0 };
    size_t count = 0;
    bool ok;
    memset(out, 0, sizeof(*out));
    if (n < 2 || n > DL_CULPRIT_MAX || !dl_culprit_split(detail, out, &body) ||
        strstr(body.p, "[detail truncated]") || cp_log_fix_printed(&body))
        return 0;
    ok = cp_log_paths(&body, false, &paths) && paths.n > 0 &&
         paths.n <= DL_CULPRIT_PATHS;
    for (size_t i = 0; ok && i < paths.n; i++)
        (void)dl_culprit_mark(wt, from, to, n, paths.v[i], out);
    cp_set_free(&paths);
    for (size_t i = 0; ok && i < n; i++)
        count += out->hit[i];
    return ok && count * 2 <= n ? count : 0;
}

/* Reuse the red-main name reader, but require a complete line prefix and ':'. */
size_t dl_group_parse(const char *detail, char groups[][128], size_t cap)
{
    size_t n = 0;
    for (const char *p = detail; p && *p;) {
        char group[128];
        if (dlmr_group_of("test", p, group, sizeof(group)) &&
            p[5 + strlen(group)] == ':') {
            size_t i = 0;
            while (i < n && strcmp(groups[i], group) != 0)
                i++;
            if (i == n) {
                if (n == cap)
                    return 0;
                (void)snprintf(groups[n++], 128, "%s", group);
            }
        }
        const char *end = strchr(p, '\n');
        p = end ? end + 1 : NULL;
    }
    return n;
}

static bool dl_group_contains(const char *selected, const char *group)
{
    size_t len = strlen(group);
    for (const char *p = selected; p && *p;) {
        size_t n = strcspn(p, ",");
        if (n == len && strncmp(p, group, n) == 0)
            return true;
        p += n + (p[n] == ',');
    }
    return false;
}

bool dl_group_hit(const char *selected, char groups[][128], size_t count)
{
    for (size_t i = 0; i < count; i++)
        if (dl_group_contains(selected, groups[i]))
            return true;
    return false;
}

size_t dl_group_partition(size_t n, size_t groups, const bool suspect[],
                          size_t order[])
{
    size_t hits = 0, k = 0;
    if (!groups || n < 2 || n > DL_CULPRIT_MAX)
        return 0;
    for (size_t i = 0; i < n; i++)
        hits += suspect[i];
    if (!hits || hits > n / 2)
        return 0;
    /* The queue selects its earliest row first. If that row is a suspect,
     * its subgroup must be described first as well. */
    bool first_suspect = suspect[0];
    for (size_t i = 0; i < n; i++)
        if (suspect[i] == first_suspect)
            order[k++] = i;
    for (size_t i = 0; i < n; i++)
        if (suspect[i] != first_suspect)
            order[k++] = i;
    return first_suspect ? hits : n - hits;
}

#if !defined(_WIN32)
#define DL_GROUP_BUDGET_US 120000000LL
#define DL_GROUP_CLEANUP_US 10000000LL
struct dl_group_answer {
    size_t member;
    bool exact, hit;
    int64_t ms;
    char names[DL_GROUP_MAX * 128];
};

/* Retain only failing names, not the planner's potentially huge selector. */
static void dl_group_names(struct dl_group_answer *a, const char *selected,
                           char groups[][128], size_t count)
{
    size_t used = 0;
    a->hit = dl_group_hit(selected, groups, count);
    if (!a->hit)
        return;
    for (size_t i = 0; i < count; i++) {
        if (!dl_group_contains(selected, groups[i]))
            continue;
        int w = snprintf(a->names + used, sizeof(a->names) - used, "%s%s",
                         used ? "," : "", groups[i]);
        if (w < 0 || (size_t)w >= sizeof(a->names) - used)
            return;
        used += (size_t)w;
    }
}

static void dl_group_plan_one(int fd, const char *wt, const char *from,
                              const char *to, size_t member, bool route,
                              char groups[][128], size_t count)
{
    int64_t start = platform_time_monotonic_us();
    size_t cap = zcl_dev_proof_select_groups_capacity();
    char *selected = zcl_malloc(cap, "land.group.selector");
    char why[256] = {0};
    struct zcl_dev_proof_range_selection sel = {
        .groups = selected, .groups_size = cap, .route_only = route
    };
    struct dl_group_answer a = { .member = member, .exact = !route };
    if (selected && zcl_dev_proof_select_range(wt, from, to, &sel, why, sizeof(why)) &&
        (route || !sel.universal)) {
        dl_group_names(&a, selected, groups, count);
        int64_t end = platform_time_monotonic_us();
        a.ms = start > 0 && end >= start ? (end - start) / 1000 : -1;
        (void)write(fd, &a, sizeof(a));
    }
    free(selected);
}

/* Route floors first, so an exact selection interrupted at the deadline still
 * has the optimistic unknown answer available. */
static void dl_group_child(int fd, const char *wt, const char *base,
                           const struct dl_group_member members[], size_t n,
                           char groups[][128], size_t count)
{
    (void)setpgid(0, 0);
    for (unsigned pass = 0; pass < 2 && !zcl_devloop_process_cancel_requested(); pass++)
        for (size_t i = 0; i < n && !zcl_devloop_process_cancel_requested(); i++)
            dl_group_plan_one(fd, wt, i ? members[i - 1].commit : base,
                              members[i].commit, i, pass == 0, groups, count);
    (void)close(fd);
    _exit(0);
}

/* Cancellation enters the planner's existing process owner, which terminates
 * and reaps even an active helper in its own session. */
static void dl_group_cancel(int sig)
{
    (void)sig;
    zcl_devloop_process_cancel_request();
}

static bool dl_group_child_setup(void)
{
    struct sigaction action = {0};
    action.sa_handler = dl_group_cancel;
    (void)sigemptyset(&action.sa_mask);
    zcl_devloop_process_cancel_clear();
    return setpgid(0, 0) == 0 && sigaction(SIGTERM, &action, NULL) == 0;
}

#if defined(__linux__)
#define DL_GROUP_CHILD_MAX 128
struct dl_group_proc {
    pid_t pid, parent, group, session;
    unsigned long long start;
    char state;
};

/* The existing stat readers are file-local and omit ppid/group. Like them,
 * parse after the last ')' so spaces and parentheses in comm are harmless. */
static bool dl_group_proc_read(pid_t pid, struct dl_group_proc *out)
{
    char path[64], text[2048], *p;
    long parent, group, session;
    unsigned long long start;
    char state;
    (void)snprintf(path, sizeof(path), "/proc/%ld/stat", (long)pid);
    FILE *f = fopen(path, "r");
    if (!f)
        return false;
    bool got = fgets(text, sizeof(text), f) != NULL;
    (void)fclose(f);
    p = got ? strrchr(text, ')') : NULL;
    if (!p || sscanf(p + 1, " %c %ld %ld %ld"
        " %*s %*s %*s %*s %*s" " %*s %*s %*s %*s %*s"
        " %*s %*s %*s %*s %*s %llu",
        &state, &parent, &group, &session, &start) != 5 ||
        parent < 0 || group <= 0 || session <= 0 || !start)
        return false;
    *out = (struct dl_group_proc){pid, (pid_t)parent, (pid_t)group,
                                  (pid_t)session, start, state};
    return true;
}

static bool dl_group_children(pid_t parent, struct dl_group_proc children[], size_t *n)
{
    DIR *dir = opendir("/proc");
    if (!dir)
        return false;
    bool ok = true;
    struct dirent *ent;
    *n = 0;
    while ((ent = readdir(dir)) != NULL) {
        char *end;
        errno = 0;
        long value = strtol(ent->d_name, &end, 10);
        if (errno || *ent->d_name == '\0' || *end || value <= 1 || value > INT_MAX)
            continue;
        struct dl_group_proc child;
        if (!dl_group_proc_read((pid_t)value, &child) || child.parent != parent)
            continue;
        if (*n == DL_GROUP_CHILD_MAX) {
            ok = false;
            break;
        }
        children[(*n)++] = child;
    }
    (void)closedir(dir);
    return ok;
}

/* Only a still-bound PID/group identity may be signalled. A descendant that
 * creates another session below this helper is outside this cleanup scope. */
static bool dl_group_guard_kill(const struct dl_group_proc *saved, char *line, size_t cap)
{
    struct dl_group_proc live;
    if (!dl_group_proc_read(saved->pid, &live))
        return true; /* already absent */
    if (live.start != saved->start || live.group != saved->group) {
        (void)snprintf(line, cap, "helper_identity_refused pid=%ld", (long)saved->pid);
        return false;
    }
    if (kill(saved->pid, SIGKILL) != 0 &&
        errno != ESRCH) {
        (void)snprintf(line, cap, "helper_signal_failed pid=%ld", (long)saved->pid);
        return false;
    }
    return true;
}

/* -1 means already exited/reaped; 0 means stop timed out; 1 is stopped. */
static int dl_group_stop(pid_t pid)
{
    if (kill(pid, SIGSTOP) != 0)
        return -1;
    int64_t end = platform_time_monotonic_us() + 200000;
    do {
        int status;
        pid_t seen = waitpid(pid, &status, WUNTRACED | WNOHANG);
        if (seen == pid)
            return WIFSTOPPED(status) ? 1 : -1;
        if (seen < 0 && errno != EINTR)
            return -1;
        (void)poll(NULL, 0, 2);
    } while (platform_time_monotonic_us() < end);
    return 0;
}

static bool dl_group_wait_children(const struct dl_group_proc children[], size_t n,
                                   int wait_ms, char *line, size_t cap)
{
    int64_t end = platform_time_monotonic_us() + (int64_t)wait_ms * 1000;
    bool alive[DL_GROUP_CHILD_MAX] = {0};
    size_t remaining;
    do {
        remaining = 0;
        for (size_t i = 0; i < n; i++) {
            char path[64];
            (void)waitpid(children[i].pid, NULL, WNOHANG);
            (void)snprintf(path, sizeof(path), "/proc/%ld", (long)children[i].pid);
            alive[i] = access(path, F_OK) == 0 || errno != ENOENT;
            remaining += alive[i];
        }
        if (!remaining)
            break;
        (void)poll(NULL, 0, 10);
    } while (platform_time_monotonic_us() < end);
    if (!remaining) {
        (void)snprintf(line, cap, "helper_after_hard_kill=gone n=%zu", n);
        return true;
    }
    size_t used = (size_t)snprintf(line, cap, "helper_after_hard_kill=alive pid=");
    for (size_t i = 0; i < n && used < cap; i++)
        if (alive[i]) {
            int w = snprintf(line + used, cap - used, "%s%ld",
                             line[used - 1] == '=' ? "" : ",", (long)children[i].pid);
            if (w < 0 || (size_t)w >= cap - used)
                break;
            used += (size_t)w;
        }
    return false;
}

static bool dl_group_hard(pid_t pid, int wait_ms, char *line, size_t cap)
{
    struct dl_group_proc children[DL_GROUP_CHILD_MAX];
    struct dl_group_proc planner;
    size_t n = 0;
    bool planner_known = dl_group_proc_read(pid, &planner);
    int stopped = dl_group_stop(pid);
    if (stopped < 0) {
        (void)snprintf(line, cap, "helper_after_hard_kill=untracked");
        return false;
    }
    bool observed = stopped == 1 && dl_group_children(pid, children, &n);
    bool ok = observed && planner_known;
    char refused[128] = {0};
    for (size_t i = 0; i < n; i++)
        if (!dl_group_guard_kill(&children[i], refused, sizeof(refused))) {
            fprintf(stderr, "%s\n", refused);
            ok = false;
        }
    if (planner_known && !dl_group_guard_kill(&planner, refused, sizeof(refused))) {
        fprintf(stderr, "%s\n", refused);
        ok = false;
    }
    if (!observed) {
        (void)snprintf(line, cap, "helper_after_hard_kill=untracked");
        return false;
    }
    bool gone = dl_group_wait_children(children, n, wait_ms, line, cap);
    if ((!ok || stopped == 0) && gone)
        (void)snprintf(line, cap, "helper_after_hard_kill=untracked");
    return ok && gone && stopped == 1;
}
#else
static bool dl_group_hard(pid_t pid, int wait_ms, char *line, size_t cap)
{
    (void)wait_ms;
    (void)kill(pid, SIGKILL);
    (void)snprintf(line, cap, "helper_after_hard_kill=untracked");
    return false;
}
#endif

/* 1: cleanly reaped, -1: lost or failed, 0: still running. */
static int dl_group_observe(pid_t pid)
{
    int status;
    pid_t got = waitpid(pid, &status, WNOHANG);
    if (got == pid)
        return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 1 : -1;
    return got < 0 && errno != EINTR ? -1 : 0;
}

static int dl_group_cooperative(pid_t pid, int64_t deadline)
{
    int state = dl_group_observe(pid);
    if (state)
        return state;
    (void)kill(pid, SIGTERM);
    for (;;) {
        state = dl_group_observe(pid);
        if (state)
            return state;
        int64_t now = platform_time_monotonic_us();
        if (now <= 0 || now >= deadline)
            return 0;
        (void)poll(NULL, 0, 10);
    }
}

#if defined(ZCL_TESTING)
static bool dl_group_test_stuck_reap;
#endif

/* A killed child may remain in kernel sleep. Never turn cleanup into an
 * unbounded wait; a later owner must handle an unreaped child. */
static bool dl_group_reap(pid_t pid, int64_t deadline, char *line, size_t cap)
{
    for (;;) {
        pid_t got;
#if defined(ZCL_TESTING)
        got = dl_group_test_stuck_reap ? 0 : waitpid(pid, NULL, WNOHANG);
#else
        got = waitpid(pid, NULL, WNOHANG);
#endif
        if (got == pid || (got < 0 && errno == ECHILD))
            return true;
        if (got < 0 && errno != EINTR) {
            (void)snprintf(line, cap, "reap_failed pid=%ld errno=%d", (long)pid, errno);
            return false;
        }
        int64_t now = platform_time_monotonic_us();
        if (now <= 0 || now >= deadline) {
            (void)snprintf(line, cap, "reap_timeout pid=%ld", (long)pid);
            return false;
        }
        (void)poll(NULL, 0, 10);
    }
}

static bool dl_group_finish(pid_t pid, int64_t deadline, int wait_ms,
                            char *line, size_t cap)
{
    line[0] = '\0';
    int state = dl_group_cooperative(pid, deadline);
    if (state == 1)
        return true;
    if (state < 0) {
        (void)snprintf(line, cap, "helper_after_hard_kill=untracked");
        return false;
    }
    bool cleaned = dl_group_hard(pid, wait_ms, line, cap);
    int64_t now = platform_time_monotonic_us();
    bool reaped = dl_group_reap(pid, now > 0 ? now + (int64_t)wait_ms * 1000 : 0,
                                line, cap);
    return cleaned && reaped;
}

#if defined(ZCL_TESTING)
/* Same planner cancellation path with a session leader that ignores TERM. */
bool dl_group_test_timeout(const char *pidfile)
{
    (void)unlink(pidfile);
    pid_t worker = fork();
    if (worker == 0) {
        if (!dl_group_child_setup())
            _exit(1);
        const char *argv[] = { "/bin/sh", "-c",
            "trap '' TERM; printf '%s\\n' \"$$\" > \"$1\"; while :; do :; done",
            "fixture", pidfile, NULL };
        struct zcl_devloop_process_result result;
        (void)zcl_devloop_process_run("/", argv, 30000, &result);
        _exit(result.cancelled ? 0 : 1);
    }
    if (worker < 0)
        return false;
    int64_t end = platform_time_monotonic_us() + 10000000LL;
    while (access(pidfile, F_OK) != 0 && platform_time_monotonic_us() < end)
        (void)poll(NULL, 0, 10);
    FILE *f = fopen(pidfile, "r");
    long descendant = 0;
    bool read_pid = f && fscanf(f, "%ld", &descendant) == 1 && descendant > 1;
    if (f)
        (void)fclose(f);
    char line[256];
    bool cleaned = dl_group_finish(worker, platform_time_monotonic_us() + 10000000LL,
                                   5000, line, sizeof(line));
    bool gone = read_pid && kill((pid_t)descendant, 0) < 0 && errno == ESRCH;
    if (!cleaned || !gone)
        fprintf(stderr, "group timeout fixture: pid_read=%d worker_reaped=%d descendant_gone=%d\n",
                read_pid, cleaned, gone);
    (void)unlink(pidfile);
    return cleaned && gone;
}

bool dl_group_test_hard(long pid, char *line, size_t cap)
{
    return dl_group_finish((pid_t)pid, platform_time_monotonic_us() + 100000,
                           3000, line, cap);
}

bool dl_group_test_reap_deadline(long pid, char *line, size_t cap);
bool dl_group_test_reap_deadline(long pid, char *line, size_t cap)
{
    dl_group_test_stuck_reap = true;
    bool result = dl_group_finish((pid_t)pid, platform_time_monotonic_us(),
                                  50, line, cap);
    dl_group_test_stuck_reap = false;
    return result;
}

bool dl_group_test_guard(long pid, uint64_t start, long group, char *line, size_t cap)
{
#if defined(__linux__)
    struct dl_group_proc saved = { .pid = (pid_t)pid, .group = (pid_t)group,
                                   .start = start };
    line[0] = '\0';
    return dl_group_guard_kill(&saved, line, cap);
#else
    (void)pid; (void)start; (void)group; (void)line; (void)cap;
    return false;
#endif
}
#endif

static void dl_group_receive(int fd, int64_t deadline,
                             struct dl_group_answer answers[], size_t n)
{
    struct pollfd p = { .fd = fd, .events = POLLIN };
    for (;;) {
        int64_t now = platform_time_monotonic_us();
        if (now <= 0 || now >= deadline)
            break;
        int ms = (int)((deadline - now + 999) / 1000);
        int rc = poll(&p, 1, ms);
        if (rc < 0 && errno == EINTR)
            continue;
        if (rc <= 0 || !(p.revents & POLLIN))
            break;
        struct dl_group_answer a;
        ssize_t got = read(fd, &a, sizeof(a));
        if (got != (ssize_t)sizeof(a))
            break;
        if (a.member < n)
            answers[a.member] = a;
    }
}

static void dl_group_log(const struct dl_row *head,
                         const struct dl_group_member members[],
                         const struct dl_group_answer answers[], size_t n,
                         bool suspect[])
{
    for (size_t i = 0; i < n; i++) {
        char line[DL_GROUP_MAX * 128 + 160];
        suspect[i] = answers[i].hit;
        (void)snprintf(line, sizeof(line),
                       "train: group culprit seq=%lld %s%s ms=%lld\n",
                       members[i].seq, answers[i].hit ? answers[i].names : "none",
                       answers[i].exact ? "" : " unknown",
                       (long long)answers[i].ms);
        dl_log(head, line);
    }
}
#endif

bool dl_group_select(const char *wt, const char *base,
                     const struct dl_group_member members[], size_t n,
                     char groups[][128], size_t count, bool suspect[],
                     const struct dl_row *head)
{
#if !defined(_WIN32)
    struct dl_group_answer answers[DL_CULPRIT_MAX] = {{0}};
    int fds[2];
    int64_t now = platform_time_monotonic_us();
    bool cleanup_ok = true;
    if (n > DL_CULPRIT_MAX)
        return false;
    for (size_t i = 0; i < n; i++)
        answers[i].ms = -1;
    if (now > 0 && pipe(fds) == 0) {
        pid_t pid = fork();
        if (pid == 0) {
            (void)close(fds[0]);
            if (!dl_group_child_setup())
                _exit(1);
            dl_group_child(fds[1], wt, base, members, n, groups, count);
        }
        (void)close(fds[1]);
        if (pid > 0) {
            (void)setpgid(pid, pid);
            dl_group_receive(fds[0], now + DL_GROUP_BUDGET_US - DL_GROUP_CLEANUP_US,
                             answers, n);
            char line[2048];
            cleanup_ok = dl_group_finish(pid, now + DL_GROUP_BUDGET_US,
                                         5000, line, sizeof(line));
            if (line[0]) {
                dl_log(head, line);
                dl_log(head, "\n");
            }
        }
        (void)close(fds[0]);
    }
    dl_group_log(head, members, answers, n, suspect);
    return cleanup_ok;
#else
    (void)wt; (void)base; (void)members; (void)n; (void)groups;
    (void)count; (void)suspect; (void)head;
    return false;
#endif
}
