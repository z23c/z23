/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: the S4 benchmark executor's sandbox canary self-check — three
 * forked probes that prove the confinement backend actually confines.
 *
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "services/zcode_benchmark_executor.h"

#if !defined(_WIN32)

#include "zcode_benchmark_executor_internal.h"

#include "platform/os_sandbox.h"
#include "platform/os_proc.h"
#include <string.h>
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* ── the sandbox canary self-check (escape-suite pattern) ────────────── */

static bool exec_canary_named_probe(int dir, int (*remove_probe)(int, const char *, int))
{
    long pid = (long)getpid();
    for (unsigned attempt = 0; attempt < 32; attempt++) {
        char name[64];
        snprintf(name, sizeof(name), ".zcode-canary-%ld-%u", pid, attempt);
        if (mkdirat(dir, name, 0700) != 0) {
            if (errno == EEXIST) continue;
            return false;
        }
        return remove_probe(dir, name, AT_REMOVEDIR) == 0;
    }
    return false;
}

static bool exec_canary_probe(int dir, int (*open_tmp)(int, const char *, int, ...),
                              int (*remove_probe)(int, const char *, int))
{
#ifdef O_TMPFILE
    int fd = open_tmp(dir, ".", O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
    if (fd >= 0) return close(fd) == 0;
    if (errno != EOPNOTSUPP && errno != EINVAL && errno != EISDIR) return false;
#else
    (void)open_tmp;
#endif
    return exec_canary_named_probe(dir, remove_probe);
}

int zcode_bench_canary_fs(const char *bench_dir,
                         int (*open_tmp)(int, const char *, int, ...),
                         int (*remove_probe)(int, const char *, int))
{
    struct os_sandbox_path_rule rules[] = {
        { .path = bench_dir, .allow_read = true, .allow_write = true,
          .allow_create = true },
    };
    struct os_sandbox_profile profile =
        os_sandbox_session_child_profile(rules, 1);
    profile.rlimits.as_bytes = OS_SANDBOX_RLIMIT_KEEP;
    profile.rlimits.nproc = OS_SANDBOX_RLIMIT_KEEP;
    if (!os_sandbox_enter(&profile).ok) return 70;
    if (!os_sandbox_active()) return 71;
    int dir = open(bench_dir, O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0) return 72;
    bool usable = exec_canary_probe(dir, open_tmp, remove_probe);
    close(dir);
    if (!usable) return 72; /* granted dir must stay usable */
    int out = open("/etc/passwd", O_RDONLY);
    if (out >= 0) {
        close(out);
        return 73; /* escape: outside the grant */
    }
    if (errno != EACCES) return 74;
    return 0;
}

static int exec_canary_fs(const char *bench_dir)
{
    return zcode_bench_canary_fs(bench_dir, openat, unlinkat);
}

static int exec_canary_socket(const char *bench_dir)
{
    struct os_sandbox_path_rule rules[] = {
        { .path = bench_dir, .allow_read = true },
    };
    struct os_sandbox_profile profile =
        os_sandbox_session_child_profile(rules, 1);
    profile.rlimits.as_bytes = OS_SANDBOX_RLIMIT_KEEP;
    profile.rlimits.nproc = OS_SANDBOX_RLIMIT_KEEP;
    if (!os_sandbox_enter(&profile).ok) return 70;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    (void)s;
    return 6; /* reached only if socket was not denied */
}

static int exec_canary_exec(const char *bench_dir)
{
    struct os_sandbox_path_rule rules[] = {
        { .path = bench_dir, .allow_read = true },
    };
    struct os_sandbox_profile profile =
        os_sandbox_session_child_profile(rules, 1);
    profile.rlimits.as_bytes = OS_SANDBOX_RLIMIT_KEEP;
    profile.rlimits.nproc = OS_SANDBOX_RLIMIT_KEEP;
    if (!os_sandbox_enter(&profile).ok) return 70;
    execve("/bin/true", (char *const[]){ "/bin/true", NULL },
           (char *const[]){ NULL });
    return 5; /* reached only if exec was not denied */
}

/* Walk from an anchored directory, including the workspace ancestors.
 * Only the final component may be created. */
int zcode_bench_open_dir(const char *path, bool create)
{
    char copy[EXEC_PATH_MAX];
    if (!path || !*path || strlen(path) >= sizeof(copy)) return -1;
    memcpy(copy, path, strlen(path) + 1);
    const int flags = O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC;
    int dir = open(*path == '/' ? "/" : ".", flags);
    char *save = NULL;
    char *part = strtok_r(copy, "/", &save);
    while (dir >= 0 && part) {
        char *next = strtok_r(NULL, "/", &save);
        if (!strcmp(part, "..") ||
            (create && !next && mkdirat(dir, part, 0700) && errno != EEXIST)) {
            close(dir);
            return -1;
        }
        int child = openat(dir, part, flags);
        close(dir);
        dir = child;
        part = next;
    }
    return dir;
}

/* Pin the grant as cwd before dropping inherited file capabilities.
 * The runner retains only its sample pipe. No child launches descendants. */
bool zcode_bench_child_init(int dir, int report, pid_t parent)
{
    if (setpgid(0, 0) || !os_proc_bind_parent_death(SIGKILL, (uint64_t)parent) ||
        fchdir(dir)) return false;
    int keep = report >= 0 ? report : dir;
    if (keep > STDERR_FILENO ? !os_proc_close_inherited_fds_except(keep)
                             : !os_proc_close_inherited_fds()) return false;
    if (report < 0 && keep > STDERR_FILENO) close(keep);
    for (int fd = 0; fd <= STDERR_FILENO; fd++)
        if (fd != report) close(fd);
    return true;
}

struct zcl_result zcode_bench_run_canary(int dir, zcode_bench_canary_fn fn,
                                         int64_t deadline, int *status)
{
    pid_t parent = getpid();
    pid_t pid = fork();
    if (pid < 0) return ZCL_ERR(-1, "canary fork failed");
    if (pid == 0)
        _exit(zcode_bench_child_init(dir, -1, parent) ? fn(".") : 71);
    return zcode_bench_wait(pid, deadline, status);
}

struct zcl_result zcode_bench_check_dir(int dir)
{
    if (os_sandbox_landlock_abi() < 1 || !os_sandbox_seccomp_supported())
        return ZCL_ERR(-1, "confinement backend unavailable");
    static const struct {
        zcode_bench_canary_fn fn;
        const char *name;
    } canaries[] = {
        { exec_canary_fs, "fs-grant" },
        { exec_canary_socket, "socket-deny" },
        { exec_canary_exec, "exec-deny" },
    };
    for (size_t i = 0; i < sizeof(canaries) / sizeof(canaries[0]); i++) {
        int status = 0;
        struct zcl_result waited = zcode_bench_run_canary(dir, canaries[i].fn,
                                                          0, &status);
        if (!waited.ok) return waited;
        bool ok;
        if (i == 0) {
            ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
        } else {
            ok = WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS;
        }
        if (!ok)
            return ZCL_ERR(-1, "canary %s: unexpected status %#x",
                           canaries[i].name, (unsigned)status);
    }
    return ZCL_OK;
}

struct zcl_result zcode_benchmark_executor_sandbox_selfcheck(const char *bench_dir)
{
    if (os_sandbox_landlock_abi() < 1 || !os_sandbox_seccomp_supported())
        return ZCL_ERR(-1, "confinement backend unavailable");
    int dir = zcode_bench_open_dir(bench_dir, false);
    if (dir < 0) return ZCL_ERR(-1, "selfcheck: invalid bench dir");
    struct zcl_result result = zcode_bench_check_dir(dir);
    close(dir);
    return result;
}

#endif /* !_WIN32 */
