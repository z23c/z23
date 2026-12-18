/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * os_sandbox — Linux backing for the process-confinement builders.
 * See platform/os_sandbox.h for the design, the empirical grounding
 * (docs/work/session-substrate-probes.md), and the ordering invariant.
 *
 * The seccomp-bpf syscall tables and filter compiler live in
 * os_sandbox_seccomp_linux.c; the Landlock ruleset builder lives in
 * os_sandbox_landlock_linux.c. This file keeps the confinement witness
 * state, the rlimits/process-budget/namespaces builders, and the enter()
 * composer.
 *
 * Raw syscalls (prctl, landlock_*, seccomp via prctl, setrlimit, unshare)
 * live here because platform/modules/platform is the blessed raw-OS layer. The Landlock
 * and seccomp header groups are feature-tested with __has_include so a build
 * on an older kernel still COMPILES — the builders degrade at RUNTIME
 * (returning a typed zcl_result), never at compile time. */

#define _GNU_SOURCE

#include "platform/os_sandbox.h"
#include "os_sandbox_landlock_internal.h"
#include "os_sandbox_seccomp_internal.h"

#include "util/log_macros.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>

/* ── Feature detection (degrade at runtime, not compile-time) ──────────── */

#if defined(__has_include)
#  if __has_include(<linux/landlock.h>)
#    define ZCL_HAVE_LANDLOCK 1
#    include <linux/landlock.h>
#  endif
#  if __has_include(<linux/seccomp.h>) && __has_include(<linux/filter.h>) \
       && __has_include(<linux/audit.h>)
#    define ZCL_HAVE_SECCOMP 1
#    include <linux/seccomp.h>
#    include <linux/filter.h>
#    include <linux/audit.h>
#  endif
#endif

#ifndef PR_SET_NO_NEW_PRIVS
#define PR_SET_NO_NEW_PRIVS 38
#endif

/* Landlock syscall numbers — supply fallbacks so the code compiles even where
 * the C library headers predate them (they are stable across arches on the
 * mainline ABI). */
#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif
#ifndef __NR_landlock_add_rule
#define __NR_landlock_add_rule 445
#endif
#ifndef __NR_landlock_restrict_self
#define __NR_landlock_restrict_self 446
#endif

/* Process-wide "sandbox entered" latch. Set once, never cleared (enter is
 * one-way); a plain bool is safe because enter() is single-threaded. */
static bool g_sandbox_active = false;
static const char *g_active_profile_name = NULL;

/* Count of threads that have PROVABLY entered a Landlock domain in this process
 * — incremented once per successful landlock_restrict_self (whether via the
 * original os_sandbox_landlock_restrict() call or a later retrofit join via
 * os_sandbox_landlock_apply_to_self()). Landlock has no TSYNC equivalent and
 * is not retroactive, so this is the honest measure of Landlock thread
 * coverage (as opposed to seccomp, which TSYNC makes total). Children a
 * restricted thread later spawns inherit the domain but are NOT counted here,
 * so this is a conservative floor, never an over-count. */
static _Atomic int g_landlock_restrict_count = 0;

/* The ruleset fd from the most recent successful os_sandbox_landlock_restrict()
 * call, RETAINED (not closed) instead of being closed after that call's own
 * landlock_restrict_self. Why: Landlock's restrict-self only confines the
 * CALLING thread — a ruleset applied by the boot thread does not cover
 * threads that were already running (no TSYNC-style all-thread install
 * exists for Landlock, unlike seccomp). The fd table is shared by every
 * thread of a process, so this same fd number is valid from any of them, and
 * landlock_restrict_self() neither consumes nor requires exclusive use of the
 * fd it is given — multiple threads may each call it with the same ruleset
 * fd to independently join that domain. os_sandbox_landlock_apply_to_self()
 * is the retrofit join primitive that uses it. -1 means "no domain active
 * yet" (sandbox not entered, or Landlock unavailable on this kernel). */
static _Atomic int g_retained_ruleset_fd = -1;

/* Per-thread guard: has THIS thread already joined the retained Landlock
 * domain (via the original restrict call or a retrofit join)? Makes
 * os_sandbox_landlock_apply_to_self() idempotent — calling it every loop
 * iteration of a retrofitted thread costs one branch, not a repeated
 * syscall + wasted domain-stack layer. */
static _Thread_local bool tl_landlock_joined = false;

/* ── Confinement witness state (backs the `confinement` dumper) ────────────
 *
 * os_sandbox_active() alone cannot tell an operator the two things that
 * matter after a failed apply: that confinement was REQUESTED, and where the
 * process can still read/write. These records close that gap, and give any
 * subsystem about to open a path outside the datadir a way to REFUSE with a
 * named reason instead of surfacing a bare EACCES. */

/* The profile name confinement was requested under — COPIED, never aliased,
 * so a caller may pass a stack buffer. "" = never requested. */
static char g_requested_profile[64] = "";

struct sandbox_grant_record {
    char path[OS_SANDBOX_GRANT_PATH_MAX];
    bool allow_read;
    bool allow_write;
};
static struct sandbox_grant_record g_grants[OS_SANDBOX_MAX_RECORDED_GRANTS];
static _Atomic size_t g_grant_count = 0;

/* Latched true once a Landlock domain is enforced in this process. */
static _Atomic bool g_landlock_enforced = false;

/* The ABI observed while BUILDING the domain, cached so nothing has to
 * re-probe later: landlock_create_ruleset(2) is absent from both -confine
 * seccomp allow-sets, so a probe from inside a confined process is a
 * KILL_PROCESS, not an error. -1 = no domain was ever built. */
static _Atomic int g_landlock_abi_cached = -1;

/* Set when the grant set could NOT be recorded faithfully (more rules than
 * OS_SANDBOX_MAX_RECORDED_GRANTS, or a path over the length bound). It forces
 * os_sandbox_path_is_granted() to answer "granted" for everything, so this
 * module never hands a caller a refusal it cannot actually prove. */
static _Atomic bool g_grants_incomplete = false;

void os_sandbox_note_requested(const char *profile_name)
{
    if (!profile_name)
        profile_name = "";
    size_t n = strlen(profile_name);
    if (n >= sizeof(g_requested_profile))
        n = sizeof(g_requested_profile) - 1;
    memcpy(g_requested_profile, profile_name, n);
    g_requested_profile[n] = '\0';
}

const char *os_sandbox_requested_profile(void) { return g_requested_profile; }

bool os_sandbox_unconfined(void)
{
    /* Honest across every entry route: a profile may have entered via
     * os_sandbox_enter(), or an individual builder may have been applied
     * directly (the tests, and any future partial adopter). Confined means at
     * least one of the two enforcement mechanisms is live. */
    return !g_sandbox_active &&
           !atomic_load(&g_landlock_enforced) &&
           !os_sandbox_internal_seccomp_filter_installed();
}

int os_sandbox_landlock_abi_cached(void)
{
    return atomic_load(&g_landlock_abi_cached);
}

size_t os_sandbox_fs_grant_count(void) { return atomic_load(&g_grant_count); }

const char *os_sandbox_fs_grant_at(size_t i, bool *allow_read, bool *allow_write)
{
    if (i >= atomic_load(&g_grant_count))
        return NULL;
    if (allow_read)  *allow_read  = g_grants[i].allow_read;
    if (allow_write) *allow_write = g_grants[i].allow_write;
    return g_grants[i].path;
}

#ifdef ZCL_HAVE_LANDLOCK
/* Stage one grant into slot `idx`. Called from the rule loop BEFORE
 * restrict_self; the count is published only once the domain is live. Guarded
 * because its only call site is inside the same guard — on a build without the
 * Landlock headers no domain can exist, and an unused static is -Werror. */
static void sandbox_grant_stage(size_t idx, const struct os_sandbox_path_rule *r)
{
    if (idx >= OS_SANDBOX_MAX_RECORDED_GRANTS || !r || !r->path) {
        atomic_store(&g_grants_incomplete, true);
        return;
    }
    memset(&g_grants[idx], 0, sizeof(g_grants[idx]));
    char real[PATH_MAX];
    const char *src = realpath(r->path, real) ? real : r->path;
    size_t n = strlen(src);
    if (n >= sizeof(g_grants[idx].path)) {
        atomic_store(&g_grants_incomplete, true);
        return;
    }
    memcpy(g_grants[idx].path, src, n + 1);
    g_grants[idx].allow_read  = r->allow_read;
    g_grants[idx].allow_write = r->allow_write;
}
#endif /* ZCL_HAVE_LANDLOCK */

/* Does one recorded grant cover `path` (already absolute) with at least the
 * requested access? Prefix match anchored at a component boundary so a grant
 * of /x/.zclassic-c23 does not spuriously cover /x/.zclassic-c23-dev. */
static bool sandbox_grant_covers(const struct sandbox_grant_record *g,
                                 const char *path, bool need_write)
{
    if (need_write ? !g->allow_write : !g->allow_read)
        return false;
    size_t gl = strlen(g->path);
    if (gl == 0)
        return false;
    if (gl == 1 && g->path[0] == '/')
        return true;  /* a root grant covers everything beneath it */
    if (strncmp(path, g->path, gl) != 0)
        return false;
    return path[gl] == '\0' || path[gl] == '/';
}

bool os_sandbox_path_is_granted(const char *path, bool need_write)
{
    /* Fail OPEN on every "cannot prove a denial" branch — a caller may turn a
     * false answer into a refusal, so a false must mean provably-outside. */
    if (!atomic_load(&g_landlock_enforced))
        return true;                      /* no filesystem restriction in force */
    if (atomic_load(&g_grants_incomplete))
        return true;                      /* grant set not faithfully recorded */
    if (!path || path[0] != '/')
        return true;                      /* not an absolute path we scope */

    char real[PATH_MAX];
    const char *p = realpath(path, real) ? real : path;

    size_t n = atomic_load(&g_grant_count);
    for (size_t i = 0; i < n; i++)
        if (sandbox_grant_covers(&g_grants[i], p, need_write))
            return true;
    return false;
}

size_t os_sandbox_explain_denied_path(const char *path, bool need_write,
                                      char *out, size_t out_sz)
{
    if (!out || out_sz == 0)
        return 0;
    out[0] = '\0';
    if (os_sandbox_path_is_granted(path, need_write))
        return 0;

    char grants[320];
    grants[0] = '\0';
    size_t used = 0;
    size_t n = atomic_load(&g_grant_count);
    for (size_t i = 0; i < n && used + 1 < sizeof(grants); i++) {
        int w = snprintf(grants + used, sizeof(grants) - used, "%s%s(%s)",
                         used ? ", " : "", g_grants[i].path,
                         g_grants[i].allow_write ? "rw" : "ro");
        if (w < 0)
            break;
        used += (size_t)w;
        if (used >= sizeof(grants)) {
            used = sizeof(grants) - 1;
            break;
        }
    }

    const char *prof = g_active_profile_name ? g_active_profile_name : "?";
    int w = snprintf(out, out_sz,
                     "confinement: the kernel filesystem restriction (Landlock "
                     "ABI %d, profile '%s') does not grant %s access to '%s'. "
                     "Active grants: [%s]. Restart without the confinement flag "
                     "or extend the grant set to cover this path.",
                     atomic_load(&g_landlock_abi_cached), prof,
                     need_write ? "write" : "read", path ? path : "(null)",
                     grants);
    if (w < 0) {
        out[0] = '\0';
        return 0;
    }
    return strlen(out);
}

bool os_sandbox_active(void) { return g_sandbox_active; }

int os_sandbox_landlock_restricted_count(void)
{
    return atomic_load(&g_landlock_restrict_count);
}

const char *os_sandbox_active_profile_name(void) { return g_active_profile_name; }

/* ── no_new_privs ──────────────────────────────────────────────────────── */

bool os_sandbox_no_new_privs(void)
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        LOG_FAIL("os_sandbox", "prctl(PR_SET_NO_NEW_PRIVS) failed errno=%d (%s)",
                 errno, strerror(errno));
    /* PR_SET_DUMPABLE(0) also strips ptrace attach from a same-uid process,
     * which is part of the confinement — treat a failure as fatal too. */
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0)
        LOG_FAIL("os_sandbox", "prctl(PR_SET_DUMPABLE,0) failed errno=%d (%s)",
                 errno, strerror(errno));
    return true;
}

/* ── Landlock ──────────────────────────────────────────────────────────── */

int os_sandbox_landlock_abi(void)
{
#ifdef ZCL_HAVE_LANDLOCK
    errno = 0;
    int abi = (int)syscall(__NR_landlock_create_ruleset, NULL, (size_t)0, (uint32_t)LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0) return -1;
    return abi;
#else
    return -1;
#endif
}

/* The ruleset itself is built by os_sandbox_landlock_linux.c (every right
 * the ABI knows, plus optional TCP ports); this half enters it and keeps
 * the witness honest. See os_sandbox_landlock_internal.h. */
struct zcl_result os_sandbox_landlock_enforce_ruleset(
    int ruleset_fd, int abi, const struct os_sandbox_path_rule *rules,
    size_t n_rules)
{
#ifndef ZCL_HAVE_LANDLOCK
    (void)abi;
    (void)rules;
    (void)n_rules;
    if (ruleset_fd >= 0)
        close(ruleset_fd);
    return ZCL_ERR(OS_SANDBOX_ERR_LANDLOCK_UNAVAILABLE,
                   "Landlock headers absent at build time");
#else
    /* Stage the grants for the confinement witness. Staging (not
     * publishing) keeps the visible grant set empty until the domain is
     * actually live — a half-built ruleset restricts nothing. */
    for (size_t i = 0; i < n_rules; i++)
        sandbox_grant_stage(i, &rules[i]);

    if ((int)syscall(__NR_landlock_restrict_self, ruleset_fd, (uint32_t)0) != 0) {
        int e = errno;
        close(ruleset_fd);
        return ZCL_ERR(OS_SANDBOX_ERR_LANDLOCK_SYSCALL,
                       "landlock_restrict_self failed errno=%d (%s) "
                       "(no_new_privs run first?)", e, strerror(e));
    }
    /* Retain (do not close) the ruleset fd — see g_retained_ruleset_fd. Close
     * out any previously-retained fd first (this builder is one-way in
     * practice, but stay leak-safe if a caller ever re-enters). */
    int prev_fd = atomic_exchange(&g_retained_ruleset_fd, ruleset_fd);
    if (prev_fd >= 0)
        close(prev_fd);
    tl_landlock_joined = true;
    atomic_fetch_add(&g_landlock_restrict_count, 1);
    /* Publish the witness: the grant set is only meaningful now that the
     * domain is enforced, and this is the last moment the ABI can be read
     * without re-probing (landlock_create_ruleset is absent from the -confine
     * allow-sets, so a later probe would be SIGSYS-killed, not merely fail). */
    atomic_store(&g_landlock_abi_cached, abi);
    atomic_store(&g_grant_count,
                 n_rules < OS_SANDBOX_MAX_RECORDED_GRANTS
                     ? n_rules : OS_SANDBOX_MAX_RECORDED_GRANTS);
    atomic_store(&g_landlock_enforced, true);
    return ZCL_OK;
#endif
}

struct zcl_result os_sandbox_landlock_apply_to_self(void)
{
#ifndef ZCL_HAVE_LANDLOCK
    return ZCL_ERR(OS_SANDBOX_ERR_LANDLOCK_UNAVAILABLE,
                   "Landlock headers absent at build time");
#else
    if (tl_landlock_joined)
        return ZCL_OK;  /* idempotent: this thread already holds the domain */

    /* A retrofit join makes exactly two syscalls: prctl(PR_SET_NO_NEW_PRIVS)
     * and landlock_restrict_self(2). Under a seccomp ALLOW-list that omits
     * either — which BOTH -confine allow-sets do today — those are not
     * failures, they are SECCOMP_RET_KILL_PROCESS. Refuse the attempt with a
     * typed non-ok (callers already treat non-ok as "skip and retry later")
     * rather than taking the node down from inside a health-sweep tick. */
    if (!os_sandbox_retrofit_join_permitted())
        return ZCL_ERR(OS_SANDBOX_ERR_LANDLOCK_UNAVAILABLE,
                       "retrofit Landlock join refused: the active seccomp "
                       "allow-list omits prctl/landlock_restrict_self, so the "
                       "join would be killed rather than fail");

    int fd = atomic_load(&g_retained_ruleset_fd);
    if (fd < 0)
        return ZCL_ERR(OS_SANDBOX_ERR_LANDLOCK_UNAVAILABLE,
                       "no active Landlock domain to join (sandbox not "
                       "entered yet, or Landlock unavailable on this kernel)");

    /* no_new_privs is a per-THREAD kernel attribute (task_struct), not
     * process-wide — unlike seccomp's TSYNC install, there is no mechanism
     * that retroactively sets it on sibling threads. A thread spawned before
     * the boot thread's own os_sandbox_no_new_privs() call (exactly the
     * threads this retrofit exists for) never got it set on itself, and
     * landlock_restrict_self(2) requires it (or CAP_SYS_ADMIN) on the CALLING
     * thread. Setting it here is idempotent (prctl(PR_SET_NO_NEW_PRIVS,1) a
     * second time is a harmless no-op) and required for the join to succeed. */
    if (!os_sandbox_no_new_privs())
        return ZCL_ERR(OS_SANDBOX_ERR_NO_NEW_PRIVS,
                       "no_new_privs step failed for retrofit join");

    if ((int)syscall(__NR_landlock_restrict_self, fd, (uint32_t)0) != 0)
        return ZCL_ERR(OS_SANDBOX_ERR_LANDLOCK_SYSCALL,
                       "landlock_restrict_self (retrofit join) failed "
                       "errno=%d (%s)", errno, strerror(errno));

    tl_landlock_joined = true;
    atomic_fetch_add(&g_landlock_restrict_count, 1);
    return ZCL_OK;
#endif
}

/* ── rlimits ───────────────────────────────────────────────────────────── */
struct os_sandbox_rlimits os_sandbox_session_rlimits(void)
{
    return (struct os_sandbox_rlimits){
        .as_bytes    = (uint64_t)256 * 1024 * 1024,
        .cpu_seconds = OS_SANDBOX_RLIMIT_KEEP,   /* caller sets a session budget */
        .nproc       = 1,
        .fsize_bytes = (uint64_t)64 * 1024 * 1024,
        .nofile      = 16,
        .core_bytes  = 0,
    };
}

static struct zcl_result set_one_rlimit(int resource, uint64_t v, const char *name)
{
    if (v == OS_SANDBOX_RLIMIT_KEEP) return ZCL_OK;
    struct rlimit rl = { .rlim_cur = (rlim_t)v, .rlim_max = (rlim_t)v };
    if (setrlimit(resource, &rl) != 0)
        return ZCL_ERR(OS_SANDBOX_ERR_RLIMIT,
                       "setrlimit(%s, %llu) failed errno=%d (%s)",
                       name, (unsigned long long)v, errno, strerror(errno));
    return ZCL_OK;
}

struct zcl_result os_sandbox_set_rlimits(const struct os_sandbox_rlimits *lim)
{
    if (!lim) return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG, "lim==NULL");
    struct rlimit stk; /* glibc's pthread stack follows RLIMIT_STACK: clamp a big one (else EAGAIN under RLIMIT_AS) */
    if (lim->as_bytes != OS_SANDBOX_RLIMIT_KEEP && getrlimit(RLIMIT_STACK, &stk) == 0 &&
        stk.rlim_cur != RLIM_INFINITY && stk.rlim_cur > (rlim_t)8 << 20) {
        stk.rlim_cur = (rlim_t)8 << 20;
        (void)setrlimit(RLIMIT_STACK, &stk); /* lowering a soft limit cannot fail */
    }
    ZCL_CHECK(set_one_rlimit(RLIMIT_AS,   lim->as_bytes,    "RLIMIT_AS"));
    ZCL_CHECK(set_one_rlimit(RLIMIT_CPU,   lim->cpu_seconds, "RLIMIT_CPU"));
    ZCL_CHECK(set_one_rlimit(RLIMIT_NPROC, lim->nproc,       "RLIMIT_NPROC"));
    ZCL_CHECK(set_one_rlimit(RLIMIT_FSIZE, lim->fsize_bytes, "RLIMIT_FSIZE"));
    ZCL_CHECK(set_one_rlimit(RLIMIT_NOFILE,lim->nofile,      "RLIMIT_NOFILE"));
    ZCL_CHECK(set_one_rlimit(RLIMIT_CORE,  lim->core_bytes,  "RLIMIT_CORE"));
    return ZCL_OK;
}

/* ── process budget ────────────────────────────────────────────────────── */
static long sandbox_proc_pid(const char *name) {
    if (!name || name[0] < '0' || name[0] > '9') return 0;
    char *end = NULL; errno = 0;
    long pid = strtol(name, &end, 10);
    if (errno == ERANGE || !end || *end != '\0' || pid <= 0 ||
        pid > INT32_MAX) return 0;
    return pid;
}

bool os_sandbox_parse_pid_for_test(const char *name, long *out);
bool os_sandbox_parse_pid_for_test(const char *name, long *out) {
    if (!out) return false;
    long pid = sandbox_proc_pid(name);
    if (!pid) return false;
    *out = pid;
    return true;
}

uint64_t os_sandbox_uid_task_count(void)
{
    DIR *proc = opendir("/proc");
    if (!proc) return 0;
    const uid_t me = getuid();
    uint64_t total = 0;
    struct dirent *ent;
    while ((ent = readdir(proc)) != NULL) {
        long pid = sandbox_proc_pid(ent->d_name);
        if (!pid) continue;
        char tpath[64];
        int n = snprintf(tpath, sizeof(tpath), "/proc/%ld/task", pid);
        if (n <= 0 || (size_t)n >= sizeof(tpath)) continue;
        struct stat st;
        if (stat(tpath, &st) != 0 || st.st_uid != me) continue;
        DIR *tasks = opendir(tpath);
        if (!tasks) continue;
        struct dirent *te;
        while ((te = readdir(tasks)) != NULL)
            if (sandbox_proc_pid(te->d_name)) total++;
        closedir(tasks);
    }
    closedir(proc);
    return total;
}

uint64_t os_sandbox_nproc_hard_limit(void)
{
    struct rlimit rl;
    if (getrlimit(RLIMIT_NPROC, &rl) != 0 || rl.rlim_max == RLIM_INFINITY)
        return OS_SANDBOX_RLIMIT_KEEP;
    return (uint64_t)rl.rlim_max;
}

struct os_sandbox_process_budget os_sandbox_process_budget_at(
    uint64_t requested_ceiling, uint64_t required,
    uint64_t uid_tasks, uint64_t hard)
{
    struct os_sandbox_process_budget b = {
        .ceiling   = requested_ceiling,
        .requested = requested_ceiling,
        .hard      = hard,
        .uid_tasks = uid_tasks,
        .headroom  = 0,
        .required  = required,
        .admitted  = false,
    };
    /* setrlimit cannot RAISE a hard limit, so the uid's static NPROC hard
     * limit is the only thing allowed to lower the ceiling. That is host
     * CONFIGURATION, not host LOAD: it does not move while a suite runs. */
    if (hard != OS_SANDBOX_RLIMIT_KEEP && hard < b.ceiling)
        b.ceiling = hard;
    b.headroom = b.ceiling > uid_tasks ? b.ceiling - uid_tasks : 0;
    b.admitted = b.headroom >= required;
    return b;
}

struct os_sandbox_process_budget os_sandbox_process_budget_live(
    uint64_t requested_ceiling, uint64_t required)
{
    return os_sandbox_process_budget_at(requested_ceiling, required,
                                        os_sandbox_uid_task_count(),
                                        os_sandbox_nproc_hard_limit());
}

static int sandbox_census_read(int proc, const char *path, char *buf, size_t cap)
{
    int fd = openat(proc, path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT || errno == ESRCH ? 0 : -1;
    ssize_t got;
    do { got = read(fd, buf, cap - 1); } while (got < 0 && errno == EINTR);
    int saved = errno, closed = close(fd);
    if (got < 0 && (saved == ENOENT || saved == ESRCH)) return 0;
    if (got <= 0 || closed != 0) return -1;
    buf[got] = '\0';
    return 1;
}

/* getpgid takes the caller's PID numbers. A procfs mount inherited from
 * an ancestor namespace may enumerate different ones. Require exactly one
 * NStgid matching this process in the same open mount on every scan. */
static bool sandbox_census_local_pids(int proc)
{
    char status[4096], row[64];
    if (sandbox_census_read(proc, "self/status", status, sizeof(status)) != 1)
        return false;
    int n = snprintf(row, sizeof(row), "\nNStgid:\t%ld\n", (long)getpid());
    return n > 0 && (size_t)n < sizeof(row) && strstr(status, row) != NULL;
}

static int sandbox_census_entry(int proc, const char *name, pid_t pgid, bool local)
{
    long pid = sandbox_proc_pid(name);
    if (!pid) return 0;
    if (local) {
        pid_t group;
        do { group = getpgid((pid_t)pid); } while (group < 0 && errno == EINTR);
        if (group > 0) return group == pgid ? 1 : 0;
    }
    /* Retain the stat reader for other mounts, older kernels and any
     * failed lookup. Only procfs can confirm that an entry vanished. */
    char path[64], buf[512];
    int n = snprintf(path, sizeof(path), "%ld/stat", pid);
    if (n <= 0 || (size_t)n >= sizeof(path)) return -1;
    int read_result = sandbox_census_read(proc, path, buf, sizeof(buf));
    if (read_result <= 0) return read_result;
    /* comm can contain spaces and parentheses; anchor on the last ')'. */
    const char *after = strrchr(buf, ')');
    char state = 0; long ppid = 0, pgrp = 0;
    if (!after || sscanf(after + 1, " %c %ld %ld", &state, &ppid, &pgrp) != 3) return -1;
    return pgrp == (long)pgid ? 1 : 0;
}

uint64_t os_sandbox_process_group_census(pid_t pgid)
{
    if (pgid <= 0) return 0;
    DIR *proc = opendir("/proc");
    if (!proc) { LOG_WARN("os_sandbox", "process-group census open failed errno=%d", errno); return OS_SANDBOX_CENSUS_UNAVAILABLE; }
    uint64_t total = 0; bool ok = true;
    int fd = dirfd(proc);
    bool local = sandbox_census_local_pids(fd);
    for (;;) {
        errno = 0; struct dirent *ent = readdir(proc);
        if (!ent) { if (errno) ok = false; break; }
        int result = sandbox_census_entry(fd, ent->d_name, pgid, local);
        if (result < 0) { ok = false; break; }
        total += (uint64_t)result;
    }
    if (closedir(proc) != 0) ok = false;
    if (!ok) { LOG_WARN("os_sandbox", "process-group census incomplete"); return OS_SANDBOX_CENSUS_UNAVAILABLE; }
    return total;
}
/* ── namespaces ────────────────────────────────────────────────────────── */
int os_sandbox_session_ns_flags(void)
{
    return CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWPID |
           CLONE_NEWNS | CLONE_NEWIPC | CLONE_NEWUTS;
}

static struct zcl_result write_proc_file(pid_t pid, const char *leaf,
                                         const char *content)
{
    char path[64];
    if (pid == 0)
        snprintf(path, sizeof(path), "/proc/self/%s", leaf);
    else
        snprintf(path, sizeof(path), "/proc/%d/%s", (int)pid, leaf);
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return ZCL_ERR(OS_SANDBOX_ERR_USERNS_MAP,
                       "open(%s) failed errno=%d (%s)", path, errno, strerror(errno));
    size_t len = strlen(content);
    ssize_t w = write(fd, content, len);
    int e = errno;
    close(fd);
    if (w < 0 || (size_t)w != len)
        return ZCL_ERR(OS_SANDBOX_ERR_USERNS_MAP,
                       "write(%s) short/failed w=%zd errno=%d (%s)",
                       path, w, e, strerror(e));
    return ZCL_OK;
}

struct zcl_result os_sandbox_write_userns_maps(pid_t pid, unsigned inside_uid,
                                               unsigned inside_gid)
{
    /* setgroups must be denied before gid_map may be written by an
     * unprivileged process (kernel >= 3.19 requirement). */
    ZCL_CHECK(write_proc_file(pid, "setgroups", "deny"));
    uid_t outer_uid = getuid();
    gid_t outer_gid = getgid();
    char buf[64];
    snprintf(buf, sizeof(buf), "%u %u 1\n", inside_uid, (unsigned)outer_uid);
    ZCL_CHECK(write_proc_file(pid, "uid_map", buf));
    snprintf(buf, sizeof(buf), "%u %u 1\n", inside_gid, (unsigned)outer_gid);
    ZCL_CHECK(write_proc_file(pid, "gid_map", buf));
    return ZCL_OK;
}

/* ── capability probe ──────────────────────────────────────────────────── */
/* Exit 0 requires a user namespace with its identity map, not just unshare. */
struct os_sandbox_caps os_sandbox_probe_caps(void)
{
    struct os_sandbox_caps caps = {
        .userns = false,
        .landlock_abi = os_sandbox_landlock_abi(),
#ifdef ZCL_HAVE_SECCOMP
        .seccomp = true,
#else
        .seccomp = false,
#endif
    };
    pid_t pid = fork();
    if (pid == 0) {
        _exit(os_sandbox_userns_identity_probe() ? 0 : 1);
    } else if (pid > 0) {
        int status = 0;
        if (waitpid(pid, &status, 0) == pid &&
            WIFEXITED(status) && WEXITSTATUS(status) == 0)
            caps.userns = true;
    } else {
        LOG_WARN("os_sandbox", "fork for userns probe failed errno=%d (%s)",
                 errno, strerror(errno));
    }
    return caps;
}

bool os_sandbox_userns_available(void)
{
    return os_sandbox_probe_caps().userns;
}

/* ── named profiles ────────────────────────────────────────────────────── */
struct os_sandbox_profile os_sandbox_session_child_profile(
    const struct os_sandbox_path_rule *fs_rules, size_t n_fs_rules)
{
    size_t n_denied = 0;
    const int *denied = os_sandbox_session_denied_syscalls(&n_denied);
    return (struct os_sandbox_profile){
        .name = "session_child",
        .no_new_privs = true,
        .apply_rlimits = true,
        .rlimits = os_sandbox_session_rlimits(),
        .landlock = true,
        .fs_rules = fs_rules,
        .n_fs_rules = n_fs_rules,
        .seccomp = true,
        .denied_syscalls = denied,
        .n_denied = n_denied,
        .seccomp_deny_exec_mmap = true,
    };
}

struct os_sandbox_profile os_sandbox_node_steady_state_profile(
    const struct os_sandbox_path_rule *fs_rules, size_t n_fs_rules)
{
    /* The node runs many threads and legitimately opens fds + peer sockets
     * over its lifetime, so NO nproc=1 and NO AS clamp here, and the NODE
     * deny-set (execution/escape only — keeps socket/clone) instead of the
     * session set. Landlock grants the datadir (path-beneath covers the
     * late-opened <datadir>/ssl + SQLite WAL/shm/tmp). Wired at the late
     * SERVICES_RUNNING boundary via a SYSINIT record in engine/composition/src/boot.c. */
    size_t n_denied = 0;
    const int *denied = os_sandbox_node_steady_denied_syscalls(&n_denied);
    return (struct os_sandbox_profile){
        .name = "node_steady_state",
        .no_new_privs = true,
        .apply_rlimits = false,
        .rlimits = {0},
        .landlock = true,
        .fs_rules = fs_rules,
        .n_fs_rules = n_fs_rules,
        .seccomp = true,
        .denied_syscalls = denied,
        .n_denied = n_denied,
        .seccomp_deny_exec_mmap = false,  /* dlopen/JIT-free but keep headroom */
    };
}

struct os_sandbox_profile os_sandbox_node_confine_profile(
    const struct os_sandbox_path_rule *fs_rules, size_t n_fs_rules)
{
    /* The strict -confine node profile: Landlock (caller supplies the rw datadir
     * grant + read-only extra-path grants) + a seccomp ALLOW-list (default
     * KILL_PROCESS). No rlimit clamp — the node runs many threads with a large
     * address space. Wired at the late SERVICES_RUNNING boundary via
     * engine/composition/src/boot.c (sr_sandbox_enter, -confine branch). */
    size_t n_allowed = 0;
    const int *allowed = os_sandbox_node_confine_allowed_syscalls(&n_allowed);
    return (struct os_sandbox_profile){
        .name = "node_confine",
        .no_new_privs = true,
        .apply_rlimits = false,
        .rlimits = {0},
        .landlock = true,
        .fs_rules = fs_rules,
        .n_fs_rules = n_fs_rules,
        .seccomp = true,
        .denied_syscalls = NULL,
        .n_denied = 0,
        .seccomp_deny_exec_mmap = false,
        .seccomp_allowlist = true,
        .allowed_syscalls = allowed,
        .n_allowed = n_allowed,
    };
}

struct os_sandbox_profile os_sandbox_node_confine_serving_profile(
    const struct os_sandbox_path_rule *fs_rules, size_t n_fs_rules)
{
    /* The -confine=serving node profile: identical structure to
     * os_sandbox_node_confine_profile (Landlock + a seccomp ALLOW-list,
     * default KILL_PROCESS), but the allow-set is the serving one — the
     * strict steady set PLUS the socket family a node actively doing P2P/
     * HTTPS/onion I/O needs (net.c listener, connman.c reactor,
     * https_server.c, file_service.c, nat.c, netbase.c dialer,
     * ws_events.c). Wired at the late SERVICES_RUNNING boundary via
     * engine/composition/src/boot.c (sr_confine_enter, -confine=serving branch). */
    size_t n_allowed = 0;
    const int *allowed =
        os_sandbox_node_confine_serving_allowed_syscalls(&n_allowed);
    return (struct os_sandbox_profile){
        .name = "node_confine_serving",
        .no_new_privs = true,
        .apply_rlimits = false,
        .rlimits = {0},
        .landlock = true,
        .fs_rules = fs_rules,
        .n_fs_rules = n_fs_rules,
        .seccomp = true,
        .denied_syscalls = NULL,
        .n_denied = 0,
        .seccomp_deny_exec_mmap = false,
        .seccomp_allowlist = true,
        .allowed_syscalls = allowed,
        .n_allowed = n_allowed,
    };
}

/* ── enter (the one-correct-order composer) ────────────────────────────── */
struct zcl_result os_sandbox_enter(const struct os_sandbox_profile *p)
{
    if (!p) return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG, "profile==NULL");
    if (p->seccomp_local_sockets_only && !p->seccomp)
        return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG,
                       "local-socket filtering requires seccomp");
    /* 1. no_new_privs — unlocks rootless Landlock + seccomp. */
    if (p->no_new_privs && !os_sandbox_no_new_privs())
        return ZCL_ERR(OS_SANDBOX_ERR_NO_NEW_PRIVS,
                       "no_new_privs step failed for profile '%s'",
                       p->name ? p->name : "?");
    /* 2. rlimits — cheap, and cannot be re-raised once seccomp is in. */
    if (p->apply_rlimits)
        ZCL_CHECK(os_sandbox_set_rlimits(&p->rlimits));
    /* 3. Landlock — fds the child needs are already pre-opened by the caller. */
    if (p->landlock)
        ZCL_CHECK(os_sandbox_landlock_restrict(p->fs_rules, p->n_fs_rules));
    /* 4. seccomp LAST — the setup above needs syscalls a deny-list/allow-list
     *    would otherwise have to special-case (openat for Landlock O_PATH,
     *    etc.). An allow-list profile (the -confine mode) installs the strict
     *    default-KILL filter; otherwise the deny-list. */
    if (p->seccomp) {
        if (p->seccomp_allowlist)
            ZCL_CHECK(os_sandbox_seccomp_allow(p->allowed_syscalls,
                                               p->n_allowed));
        else
            ZCL_CHECK(os_sandbox_seccomp_deny_ext(p->denied_syscalls, p->n_denied, p->seccomp_deny_exec_mmap,
                p->enosys_syscalls, p->n_enosys, p->seccomp_clone_threads_only));
        if (p->seccomp_guard_signals) ZCL_CHECK(os_sandbox_seccomp_guard_signals());
        /* After the last fork (the filter captures the caller's pid): keeps
         * raise/abort alive, answers EPERM for every other signalling path. */
        if (p->seccomp_self_signals)
            ZCL_CHECK(os_sandbox_seccomp_self_signals_only());
        if (p->seccomp_local_sockets_only)
            ZCL_CHECK(os_sandbox_seccomp_local_sockets_only());
    }

    g_sandbox_active = true;
    g_active_profile_name = p->name;  /* profile literals are static-lifetime */
    return ZCL_OK;
}
#ifdef ZCL_TESTING
long os_sandbox_raw_syscall_for_testing(long nr, long a0, long a1, long a2)
{ return syscall(nr, a0, a1, a2, 0L, 0L, 0L); }
#endif
