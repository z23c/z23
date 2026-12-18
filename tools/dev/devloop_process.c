/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#define _GNU_SOURCE
#include "devloop.h"
#include "base/safe_alloc.h"

#include "platform/time_compat.h"
#include "platform/process_compat.h"
#include "platform/process_lifecycle.h"
#include <stdatomic.h>

static _Atomic bool g_process_cleanup_uncertain;
void zcl_devloop_process_cleanup_reset(void)
{ atomic_store_explicit(&g_process_cleanup_uncertain, false, memory_order_relaxed); }
void zcl_devloop_process_cleanup_uncertain_mark(void)
{ atomic_store_explicit(&g_process_cleanup_uncertain, true, memory_order_relaxed); }
bool zcl_devloop_process_cleanup_uncertain(void)
{ return atomic_load_explicit(&g_process_cleanup_uncertain, memory_order_relaxed); }

#if defined(_WIN32)

#include <stdio.h>
#include <string.h>

static _Atomic bool g_process_cancel_requested;
static zcl_devloop_process_cancel_poll_fn g_process_cancel_poll;
static void *g_process_cancel_poll_opaque;

void zcl_devloop_process_cancel_request(void)
{
    atomic_store_explicit(&g_process_cancel_requested, true,
                          memory_order_release);
}

void zcl_devloop_process_cancel_clear(void)
{ atomic_store_explicit(&g_process_cancel_requested, false,
                        memory_order_release); }

bool zcl_devloop_process_cancel_requested(void)
{ return atomic_load_explicit(&g_process_cancel_requested,
                              memory_order_acquire); }

void zcl_devloop_process_cancel_poll_set(
    zcl_devloop_process_cancel_poll_fn poll_fn, void *opaque)
{ g_process_cancel_poll = poll_fn; g_process_cancel_poll_opaque = opaque; }

void zcl_devloop_process_cancel_poll_clear(void)
{ g_process_cancel_poll = NULL; g_process_cancel_poll_opaque = NULL; }

/* A child started with no environment unless the caller gives one. */
static const char *const g_process_no_env[] = {NULL};

static bool process_windows_native_path(const char *image, size_t image_len)
{
    return (image_len >= 3u && image[1] == ':' &&
            (image[2] == '\\' || image[2] == '/')) ||
           (image_len >= 2u && image[0] == '\\' && image[1] == '\\');
}

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
static enum platform_process_wait_result process_windows_wait(
    struct platform_process *child, int64_t started, int timeout_ms,
    struct zcl_devloop_process_result *out, uint32_t *code)
{
    enum platform_process_wait_result waited = PLATFORM_PROCESS_WAIT_RUNNING;
    while (waited == PLATFORM_PROCESS_WAIT_RUNNING) {
        if (!zcl_devloop_process_cancel_requested() && g_process_cancel_poll &&
            g_process_cancel_poll(g_process_cancel_poll_opaque))
            zcl_devloop_process_cancel_request();
        int64_t elapsed = platform_time_monotonic_us() - started;
        if (zcl_devloop_process_cancel_requested() ||
            elapsed >= (int64_t)timeout_ms * 1000) {
            out->cancelled = zcl_devloop_process_cancel_requested();
            out->timed_out = !out->cancelled;
            (void)platform_process_terminate(child,
                                             out->cancelled ? 125u : 124u);
        }
        waited = platform_process_wait(child, 5u, code);
    }
    return waited;
}

static bool process_windows_finish(struct platform_process *child,
                                   int64_t started,
                                   enum platform_process_wait_result waited,
                                   uint32_t code,
                                   struct zcl_devloop_process_result *out)
{
    int64_t elapsed = platform_time_monotonic_us() - started;
    out->elapsed_ms = elapsed / 1000;
    out->body_us = elapsed > out->startup_us ? elapsed - out->startup_us : 0;
    bool ok = waited == PLATFORM_PROCESS_WAIT_EXITED;
    if (ok) out->exit_code = (int)code;
    platform_process_close(child);
    return ok;
}
#endif

static bool process_run_impl(const char *cwd, int exec_fd,
                             const char *const argv[],
                             const char *const envp[], int timeout_ms,
                             bool raise_stack,
                             struct zcl_devloop_process_result *out)
{
    (void)raise_stack;
    (void)envp; /* unused only when process execution is compiled out */
    size_t image_len = argv && argv[0] ? strlen(argv[0]) : 0u;
    if (!cwd || !cwd[0] || !argv || !argv[0] || !out || timeout_ms <= 0 ||
        exec_fd >= 0 || !process_windows_native_path(argv[0], image_len)) {
        if (out) { memset(out, 0, sizeof(*out)); out->exit_code = -1; }
        fprintf(stderr, "[devloop] process: Windows requires an absolute "
                        "native executable path; descriptor execution is unavailable\n");
        return false;
    }
    memset(out, 0, sizeof(*out)); out->exit_code = -1;
#if !defined(ZCL_DEV_BUILD) && !defined(ZCL_TESTING)
    fprintf(stderr, "[devloop] process execution is disabled outside a dev build\n");
    return false;
#else
    struct platform_process child;
    platform_process_init(&child);
    struct platform_process_options options = {
        .image = argv[0], .argv = argv, .cwd = cwd,
        .env = envp, .inherited = NULL, .inherited_count = 0};
    int64_t started = platform_time_monotonic_us();
    if (!platform_process_start_hidden(&child, &options))
        return false;
    out->startup_us = platform_time_monotonic_us() - started;
    uint32_t code = 0;
    enum platform_process_wait_result waited =
        process_windows_wait(&child, started, timeout_ms, out, &code);
    return process_windows_finish(&child, started, waited, code, out);
#endif
}

bool zcl_devloop_process_run(const char *cwd, const char *const argv[],
                             int timeout_ms,
                             struct zcl_devloop_process_result *out)
{ return process_run_impl(cwd, -1, argv, g_process_no_env, timeout_ms, false, out); }

bool zcl_devloop_process_run_test(const char *cwd, const char *const argv[],
                                  int timeout_ms,
                                  struct zcl_devloop_process_result *out)
{ return process_run_impl(cwd, -1, argv, g_process_no_env, timeout_ms, true, out); }

bool zcl_devloop_process_run_fd(const char *cwd, int exec_fd,
                                const char *const argv[], int timeout_ms,
                                struct zcl_devloop_process_result *out)
{
    return process_run_impl(cwd, exec_fd, argv, g_process_no_env, timeout_ms,
                            false, out);
}

static bool process_run_fd_inherit_platform(
    const char *cwd, int exec_fd, const char *const argv[],
    const char *const envp[], int inherited_fd, int timeout_ms,
    bool (*cancel)(void *), void *cancel_ctx,
    struct zcl_devloop_process_result *out)
{
    (void)cwd; (void)exec_fd; (void)argv; (void)envp; (void)inherited_fd;
    (void)timeout_ms; (void)cancel; (void)cancel_ctx; (void)out;
    return false;
}

#else

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#if defined(__linux__)
#include <sys/syscall.h>
#endif
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#if defined(__APPLE__)
#include <mach-o/loader.h>
#include <spawn.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
static bool process_reap_owned(pid_t pid, int *status)
{
    pid_t got;
    do { got = waitpid(pid, status, 0); } while (got < 0 && errno == EINTR);
    if (got == pid) return true;
    zcl_devloop_process_cleanup_uncertain_mark(); return false;
}
#if defined(ZCL_TESTING)
bool zcl_devloop_process_test_reap_invalid(void)
{ return process_reap_owned(getpid(), NULL); }
#endif
#endif

static volatile sig_atomic_t g_process_cancel_requested;
static volatile sig_atomic_t g_process_active_leader;
static pid_t g_process_cancel_parent;
static zcl_devloop_process_cancel_poll_fn g_process_cancel_poll;
static void *g_process_cancel_poll_opaque;
static pthread_mutex_t g_process_cancel_poll_mu = PTHREAD_MUTEX_INITIALIZER;

void zcl_devloop_process_cancel_request(void)
{
    g_process_cancel_requested = 1;
    /* This entry point is called from watcher/proof signal handlers. kill(2)
     * is async-signal-safe; wake the exact bounded child immediately instead
     * of waiting for the proof worker's next 5 ms control-loop poll. The
     * ordinary reap path below still performs the complete session sweep. */
    sig_atomic_t leader = g_process_active_leader;
    if (leader > 1) {
        (void)kill(-(pid_t)leader, SIGTERM);
        (void)kill((pid_t)leader, SIGTERM);
    }
}


void zcl_devloop_process_cancel_clear(void)
{
    g_process_cancel_requested = 0;
}

bool zcl_devloop_process_cancel_requested(void)
{
    if (g_process_cancel_parent > 1 &&
        getppid() != g_process_cancel_parent)
        g_process_cancel_requested = 1;
    return g_process_cancel_requested != 0;
}

void zcl_devloop_process_cancel_poll_set(
    zcl_devloop_process_cancel_poll_fn poll_fn, void *opaque)
{
    pthread_mutex_lock(&g_process_cancel_poll_mu);
    g_process_cancel_poll = poll_fn;
    g_process_cancel_poll_opaque = opaque;
    pthread_mutex_unlock(&g_process_cancel_poll_mu);
}

void zcl_devloop_process_cancel_poll_clear(void)
{
    pthread_mutex_lock(&g_process_cancel_poll_mu);
    g_process_cancel_poll = NULL;
    g_process_cancel_poll_opaque = NULL;
    pthread_mutex_unlock(&g_process_cancel_poll_mu);
}

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
static pid_t proc_session_id(pid_t pid, char *state_out)
{
    char path[64], body[1024];
    int n = snprintf(path, sizeof(path), "/proc/%ld/stat", (long)pid);
    if (n <= 0 || (size_t)n >= sizeof(path))
        return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    ssize_t got;
    do {
        got = read(fd, body, sizeof(body) - 1);
    } while (got < 0 && errno == EINTR);
    close(fd);
    if (got <= 0)
        return -1;
    body[got] = 0;
    char *fields = strrchr(body, ')');
    char state = 0;
    long parent = 0, group = 0, session = 0;
    if (!fields || sscanf(fields + 1, " %c %ld %ld %ld", &state, &parent,
                          &group, &session) != 4 || session <= 0)
        return -1;
    if (state_out)
        *state_out = state;
    return (pid_t)session;
}

static pid_t proc_entry_pid(const char *name)
{
    if (!name || name[0] < '0' || name[0] > '9')
        return 0;
    char *end = NULL;
    errno = 0;
    long value = strtol(name, &end, 10);
    if (errno == ERANGE || end == name || *end || value < 1 || value > INT32_MAX)
        return 0;
    return (pid_t)value;
}

/* Signal (sig > 0) or only count (sig == 0) every live member of `session`,
 * including members that moved to another process group, and collect up to
 * `cap` member pids into `out`. Zombies are dead and not counted. Returns -1
 * when /proc cannot be listed. */
static long sweep_session_members(pid_t session, int sig, int64_t *out,
                                  size_t cap)
{
    DIR *proc = opendir("/proc");
    if (!proc)
        return -1;
    long members = 0;
    struct dirent *entry;
    while ((entry = readdir(proc)) != NULL) {
        pid_t member = proc_entry_pid(entry->d_name);
        char state = 0;
        if (member <= 1 || proc_session_id(member, &state) != session ||
            state == 'Z')
            continue;
        if (out && (size_t)members < cap)
            out[members] = (int64_t)member;
        members++;
        if (sig > 0)
            (void)kill(member, sig);
    }
    closedir(proc);
    return members;
}

static long signal_session_members(pid_t session, int sig)
{
    return sweep_session_members(session, sig, NULL, 0);
}

size_t zcl_devloop_process_session_list(int64_t session, int64_t *out,
                                        size_t cap, bool *complete)
{
    if (complete)
        *complete = false;
    if (session <= 1 || session > INT_MAX)
        return 0;
    long swept = sweep_session_members((pid_t)session, 0, out, cap);
    if (swept < 0)
        return 0;
    if (complete)
        *complete = (size_t)swept <= cap;
    return (size_t)swept;
}

size_t zcl_devloop_process_session_members(int64_t session, int sig)
{
    if (session <= 1 || session > INT_MAX)
        return 0;
    pid_t leader = (pid_t)session;
    if (sig > 0)
        (void)kill(-leader, sig);
    long swept = signal_session_members(leader, sig);
    if (swept >= 0)
        return (size_t)swept;
    /* No /proc (Darwin): the session's own process group is what is left. */
    return kill(-leader, 0) == 0 ? 1u : 0u;
}

static void terminate_child_session(pid_t leader, int sig)
{
    /* The leader may have spawned grandchildren into distinct process groups.
     * Stop its own group first so it cannot race the /proc session sweep. */
    (void)kill(-leader, sig);
    if (signal_session_members(leader, sig) < 0)
        zcl_devloop_process_cleanup_uncertain_mark();
}
#endif

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
static void capture_tail(struct zcl_devloop_process_result *out,
                         const char *data, size_t len)
{
    const size_t cap = sizeof(out->output) - 1;
    if (len >= cap) {
        out->output_truncated = true;
        memcpy(out->output, data + len - cap, cap);
        out->output_len = cap;
    } else {
        size_t overflow = out->output_len + len > cap
            ? out->output_len + len - cap : 0;
        if (overflow > 0) {
            out->output_truncated = true;
            memmove(out->output, out->output + overflow,
                    out->output_len - overflow);
            out->output_len -= overflow;
        }
        memcpy(out->output + out->output_len, data, len);
        out->output_len += len;
    }
    out->output[out->output_len] = 0;
}

static void drain_output(int *fd, struct zcl_devloop_process_result *out)
{
    char buf[4096];
    if (*fd < 0) return;
    for (;;) {
        ssize_t n = read(*fd, buf, sizeof(buf));
        if (n > 0) {
            if ((size_t)n > sizeof(buf))
                break;
            capture_tail(out, buf, (size_t)n);
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        if (n == 0) {
            close(*fd);
            *fd = -1;
        }
        break;
    }
}

static void process_output_wait(int fd, int budget_ms)
{
#ifdef ZCL_TESTING
    const char *report = getenv("ZCL_DEVLOOP_TEST_WAIT_REPORT_FD");
    if (report && report[0] >= '0' && report[0] <= '9') {
        char *end = NULL;
        errno = 0;
        long target = strtol(report, &end, 10);
        int observation[2] = {fd, budget_ms};
        if (errno != ERANGE && end != report && !*end && target >= 0 && target <= INT32_MAX)
            { long ign_ = (long)write((int)target, observation, sizeof(observation)); (void)ign_; }
    }
#endif
    struct pollfd pending = {.fd = fd, .events = POLLIN};
    (void)poll(&pending, 1, budget_ms);
}
#endif

#if defined(__APPLE__) && \
    (defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING))
/* macOS has no fexecve(2), but its kernel can bind both sides of an
 * equivalent pre-execution identity check. F_ADDFILESIGS_INFO returns the
 * CodeDirectory hash for the already-open vnode. POSIX_SPAWN_START_SUSPENDED
 * maps the selected image without running its first instruction, and csops
 * returns the CodeDirectory hash of that exact mapped process. The pathname
 * obtained with F_GETPATH is therefore only a locator: replacement before
 * spawn yields a hash mismatch and the suspended child is killed before it
 * can execute.
 *
 * csops is stable Darwin kernel ABI (syscall 169) and exported by libSystem,
 * but the public macOS SDK omits its user declaration. Keep the declaration
 * and use confined to the non-shipping dev/test executor. */
extern int csops(pid_t pid, unsigned int ops, void *useraddr,
                 size_t usersize);

enum { ZCL_DARWIN_CS_OPS_CDHASH = 5 };

static bool darwin_pread_exact(int fd, void *body, size_t body_len,
                               off_t offset)
{
    size_t done = 0;
    while (done < body_len) {
        ssize_t got = pread(fd, (unsigned char *)body + done,
                            body_len - done, offset + (off_t)done);
        if (got > 0) {
            done += (size_t)got;
            continue;
        }
        if (got < 0 && errno == EINTR)
            continue;
        fprintf(stderr,
                "[devloop] process: Mach-O signature read failed at %lld: %s\n",
                (long long)(offset + (off_t)done),
                got == 0 ? "unexpected end of file" : strerror(errno));
        return false;
    }
    return true;
}

static bool darwin_scan_load_command(int fd, const struct stat *st,
                                     uint64_t commands_end, uint64_t *cursor,
                                     const struct load_command *command,
                                     bool *found, off_t *blob_offset,
                                     size_t *blob_size)
{
    if (command->cmdsize < sizeof(*command) ||
        *cursor + command->cmdsize > commands_end) {
        fprintf(stderr,
                "[devloop] process: malformed Mach-O load-command bounds\n");
        errno = ENOEXEC;
        return false;
    }
    if (command->cmd == LC_CODE_SIGNATURE) {
        struct linkedit_data_command signature_command;
        if (*found || command->cmdsize < sizeof(signature_command) ||
            !darwin_pread_exact(fd, &signature_command,
                                sizeof(signature_command), (off_t)*cursor)) {
            fprintf(stderr,
                    "[devloop] process: ambiguous Mach-O code signature command\n");
            errno = ENOEXEC;
            return false;
        }
        uint64_t signature_end =
            (uint64_t)signature_command.dataoff +
            (uint64_t)signature_command.datasize;
        if (signature_command.datasize == 0 ||
            signature_end > (uint64_t)st->st_size) {
            fprintf(stderr,
                    "[devloop] process: Mach-O code signature exceeds file bounds\n");
            errno = ENOEXEC;
            return false;
        }
        *blob_offset = (off_t)signature_command.dataoff;
        *blob_size = (size_t)signature_command.datasize;
        *found = true;
    }
    *cursor += command->cmdsize;
    return true;
}

static bool darwin_code_signature_region(int fd, const struct stat *st,
                                         off_t *blob_offset,
                                         size_t *blob_size)
{
    struct mach_header_64 header;
    if (!darwin_pread_exact(fd, &header, sizeof(header), 0))
        return false;
#if defined(__aarch64__)
    const cpu_type_t native_cpu = CPU_TYPE_ARM64;
#elif defined(__x86_64__)
    const cpu_type_t native_cpu = CPU_TYPE_X86_64;
#else
    fprintf(stderr,
            "[devloop] process: no native Mach-O identity arm for this CPU\n");
    errno = ENOTSUP;
    return false;
#endif
    uint64_t commands_end = sizeof(header) + (uint64_t)header.sizeofcmds;
    if (header.magic != MH_MAGIC_64 || header.cputype != native_cpu ||
        header.filetype != MH_EXECUTE || commands_end > (uint64_t)st->st_size) {
        fprintf(stderr,
                "[devloop] process: descriptor is not a native thin Mach-O executable\n");
        errno = ENOEXEC;
        return false;
    }
    if (header.ncmds > header.sizeofcmds / sizeof(struct load_command)) {
        fprintf(stderr,
                "[devloop] process: Mach-O load-command count exceeds its bounds\n");
        errno = ENOEXEC;
        return false;
    }

    uint64_t cursor = sizeof(header);
    bool found = false;
    for (uint32_t i = 0; i < header.ncmds; i++) {
        struct load_command command;
        if (cursor + sizeof(command) > commands_end ||
            !darwin_pread_exact(fd, &command, sizeof(command),
                                (off_t)cursor))
            return false;
        if (!darwin_scan_load_command(fd, st, commands_end, &cursor, &command,
                                      &found, blob_offset, blob_size))
            return false;
    }
    if (!found || cursor != commands_end) {
        fprintf(stderr,
                "[devloop] process: Mach-O has no exact embedded code signature\n");
        errno = ENOEXEC;
        return false;
    }
    return true;
}

static void darwin_reap_suspended(pid_t pid)
{
    (void)kill(pid, SIGKILL);
    (void)process_reap_owned(pid, NULL);
}

static int darwin_attested_actions_close(posix_spawn_file_actions_t *actions,
                                          int output_fd, int output_read_fd,
                                          int ready_read_fd, int ready_write_fd,
                                          int input_fd)
{
    int rc = 0;
    if (input_fd > STDERR_FILENO)
        rc = posix_spawn_file_actions_addclose(actions, input_fd);
    if (rc == 0 && output_read_fd >= 0)
        rc = posix_spawn_file_actions_addclose(actions, output_read_fd);
    if (rc == 0 && output_fd > STDERR_FILENO)
        rc = posix_spawn_file_actions_addclose(actions, output_fd);
    if (rc == 0 && ready_read_fd >= 0)
        rc = posix_spawn_file_actions_addclose(actions, ready_read_fd);
    if (rc == 0 && ready_write_fd >= 0)
        rc = posix_spawn_file_actions_addclose(actions, ready_write_fd);
    return rc;
}

static bool darwin_attested_actions_init(posix_spawn_file_actions_t *actions,
                                          const char *cwd, int output_fd,
                                          int output_read_fd, int ready_read_fd,
                                          int ready_write_fd, int input_fd)
{
    int rc = posix_spawn_file_actions_init(actions);
    if (rc != 0) {
        fprintf(stderr,
                "[devloop] process: spawn file-actions init failed: %s\n",
                strerror(rc));
        errno = rc;
        return false;
    }
    rc = posix_spawn_file_actions_addchdir_np(actions, cwd);
    if (rc == 0)
        rc = posix_spawn_file_actions_adddup2(actions, output_fd,
                                               STDOUT_FILENO);
    if (rc == 0)
        rc = posix_spawn_file_actions_adddup2(actions, output_fd,
                                               STDERR_FILENO);
    if (rc == 0 && input_fd >= 0)
        rc = posix_spawn_file_actions_adddup2(actions, input_fd,
                                               STDIN_FILENO);
    if (rc == 0)
        rc = darwin_attested_actions_close(actions, output_fd,
                                            output_read_fd, ready_read_fd,
                                            ready_write_fd, input_fd);
    if (rc == 0) return true;
    fprintf(stderr, "[devloop] process: spawn file-actions setup failed: %s\n",
            strerror(rc));
    (void)posix_spawn_file_actions_destroy(actions);
    errno = rc;
    return false;
}

static bool darwin_spawn_fd_attested(const char *cwd, int exec_fd,
                                     const char *const argv[], int output_fd,
                                     int output_read_fd, int ready_read_fd,
                                     int ready_write_fd, int input_fd,
                                     pid_t *pid_out)
{
    struct stat executable_stat;
    if (fstat(exec_fd, &executable_stat) != 0) {
        fprintf(stderr, "[devloop] process: executable fstat failed: %s\n",
                strerror(errno));
        return false;
    }
    if (!S_ISREG(executable_stat.st_mode) ||
        !(executable_stat.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH))) {
        fprintf(stderr,
                "[devloop] process: executable fd is not an executable regular file\n");
        errno = EACCES;
        return false;
    }

    off_t signature_offset = 0;
    size_t signature_size = 0;
    if (!darwin_code_signature_region(exec_fd, &executable_stat,
                                      &signature_offset, &signature_size))
        return false;
    fsignatures_t signature = {0};
    signature.fs_file_start = 0;
    signature.fs_blob_start = (void *)(uintptr_t)signature_offset;
    signature.fs_blob_size = signature_size;
    signature.fs_fsignatures_size = sizeof(signature);
    if (fcntl(exec_fd, F_ADDFILESIGS_INFO, &signature) != 0) {
        fprintf(stderr,
                "[devloop] process: descriptor CodeDirectory query failed: %s\n",
                strerror(errno));
        return false;
    }
    char path[PATH_MAX];
    if (fcntl(exec_fd, F_GETPATH, path) != 0) {
        fprintf(stderr,
                "[devloop] process: executable locator query failed: %s\n",
                strerror(errno));
        return false;
    }

    posix_spawn_file_actions_t actions;
    if (!darwin_attested_actions_init(&actions, cwd, output_fd, output_read_fd,
                                       ready_read_fd, ready_write_fd,
                                       input_fd))
        return false;

    posix_spawnattr_t attributes;
    int rc = posix_spawnattr_init(&attributes);
    if (rc != 0) {
        fprintf(stderr, "[devloop] process: spawn attributes init failed: %s\n",
                strerror(rc));
        (void)posix_spawn_file_actions_destroy(&actions);
        return false;
    }
    short flags = POSIX_SPAWN_START_SUSPENDED | POSIX_SPAWN_SETSID |
                  POSIX_SPAWN_CLOEXEC_DEFAULT;
    rc = posix_spawnattr_setflags(&attributes, flags);
    if (rc != 0) {
        fprintf(stderr,
                "[devloop] process: suspended spawn setup failed: %s\n",
                strerror(rc));
        (void)posix_spawnattr_destroy(&attributes);
        (void)posix_spawn_file_actions_destroy(&actions);
        return false;
    }

    extern char **environ;
    pid_t pid = -1;
    rc = posix_spawn(&pid, path, &actions, &attributes,
                     (char *const *)argv, environ);
    (void)posix_spawnattr_destroy(&attributes);
    (void)posix_spawn_file_actions_destroy(&actions);
    if (rc != 0) {
        fprintf(stderr, "[devloop] process: suspended spawn failed: %s\n",
                strerror(rc));
        return false;
    }

    unsigned char actual[USER_FSIGNATURES_CDHASH_LEN] = {0};
    if (csops(pid, ZCL_DARWIN_CS_OPS_CDHASH, actual, sizeof(actual)) != 0) {
        int saved = errno;
        darwin_reap_suspended(pid);
        fprintf(stderr,
                "[devloop] process: mapped CodeDirectory query failed: %s\n",
                strerror(saved));
        errno = saved;
        return false;
    }
    if (memcmp(actual, signature.fs_cdhash, sizeof(actual)) != 0) {
        darwin_reap_suspended(pid);
        fprintf(stderr,
                "[devloop] process: descriptor/mapped CodeDirectory mismatch; child refused before execution\n");
        errno = ESTALE;
        return false;
    }
    *pid_out = pid;
    return true;
}

bool zcl_devloop_process_spawn_fd_attested(const char *cwd, int exec_fd,
                                            const char *const argv[],
                                            const char *log_path,
                                            int64_t *pid_out)
{
    if (!cwd || !*cwd || !argv || !argv[0] || !log_path || !pid_out) {
        errno = EINVAL;
        return false;
    }
    if (zcl_devloop_process_cancel_requested()) {
        errno = ECANCELED;
        return false;
    }
    int output = open(log_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
                      0600);
    if (output < 0) return false;
    int input = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (input < 0) {
        int saved = errno;
        close(output);
        errno = saved;
        return false;
    }
    pid_t pid = -1;
    bool ok = darwin_spawn_fd_attested(cwd, exec_fd, argv, output, -1, -1,
                                        -1, input, &pid);
    int saved = errno;
    close(input);
    close(output);
    if (!ok) {
        errno = saved;
        return false;
    }
    if (zcl_devloop_process_cancel_requested()) {
        darwin_reap_suspended(pid);
        errno = ECANCELED;
        return false;
    }
    if (kill(pid, SIGCONT) != 0) {
        saved = errno;
        darwin_reap_suspended(pid);
        errno = saved;
        return false;
    }
    *pid_out = (int64_t)pid;
    return true;
}
#endif

/* The environment a child inherits when the caller names none. */
static const char *const *process_inherited_env(void)
{
    extern char **environ;
    return (const char *const *)environ;
}

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
/* The child may stop between setsid and exec. Poll the startup pipe so owner
 * death and the command deadline still apply before the normal wait loop. */
static ssize_t process_startup_read(int fd, char *byte, int64_t deadline_us,
                                    bool (*cancel)(void *), void *cancel_ctx,
                                    struct zcl_devloop_process_result *out)
{
    for (;;) {
        if (zcl_devloop_process_cancel_requested() || (cancel && cancel(cancel_ctx))) {
            out->cancelled = true;
            errno = ECANCELED;
            return -1;
        }
        int64_t remaining_us = deadline_us - platform_time_monotonic_us();
        if (remaining_us <= 0) {
            out->timed_out = true;
            errno = ETIMEDOUT;
            return -1;
        }
        int wait_ms = (int)((remaining_us + 999) / 1000);
        if (wait_ms > 5)
            wait_ms = 5;
        struct pollfd pending = {.fd = fd, .events = POLLIN | POLLHUP};
        int polled = poll(&pending, 1, wait_ms);
        if (polled < 0 && errno == EINTR)
            continue;
        if (polled < 0)
            return -1;
        if (polled == 0)
            continue;
        ssize_t got = read(fd, byte, 1);
        if (got < 0 && errno == EINTR)
            continue;
        return got;
    }
}
#endif

#ifdef ZCL_TESTING
static int g_process_test_preexec_notify_fd = -1;

void zcl_devloop_process_test_preexec_notify_fd_set(int fd)
{
    g_process_test_preexec_notify_fd = fd;
}

/* A deterministic stopped child between the first ready byte and exec. The
 * watcher fixture receives both pids before killing its owner. */
static void process_test_stall_before_exec(void)
{
    if (g_process_test_preexec_notify_fd < 0)
        return;
    pid_t pids[2] = {getppid(), getpid()};
    if (write(g_process_test_preexec_notify_fd, pids, sizeof(pids)) !=
        (ssize_t)sizeof(pids))
        _exit(ZCL_DEVLOOP_PROCESS_EXIT_SETUP_FAILED);
    for (;;)
        pause();
}
#endif

static bool process_run_admit(const char *cwd, const char *const argv[],
                              int timeout_ms,
                              struct zcl_devloop_process_result *out)
{
    if (!cwd || !cwd[0] || !argv || !argv[0] || !out || timeout_ms <= 0) {
        fprintf(stderr, "[devloop] process: invalid bounded invocation\n");
        return false;
    }
    memset(out, 0, sizeof(*out));
    out->exit_code = -1;
    if (zcl_devloop_process_cancel_requested()) {
        out->cancelled = true;
        errno = ECANCELED;
        fprintf(stderr, "[devloop] process: owner cancelled before spawn\n");
        return false;
    }
    return true;
}

#if defined(__linux__) && (defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING))
/* Only stdio, the executable, the lock and the exec-status pipe survive. */
static bool process_child_allow_fds(int executable, int inherited, int status)
{
#if defined(SYS_close_range)
    int keep[3] = {executable, inherited, status};
    for (int i = 0; i < 3; ++i)
        for (int j = i + 1; j < 3; ++j)
            if (keep[j] < keep[i]) { int t = keep[i]; keep[i] = keep[j]; keep[j] = t; }
    unsigned next = 3;
    for (int i = 0; i < 3; ++i) {
        if (keep[i] < 3) return false;
        unsigned current = (unsigned)keep[i];
        if (current > next && syscall(SYS_close_range, next, current - 1, 0) != 0)
            return false;
        next = current + 1;
    }
    return syscall(SYS_close_range, next, UINT_MAX, 0) == 0;
#else
    (void)executable; (void)inherited; (void)status;
    return false;
#endif
}
#endif

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
static void process_child_exec(const char *cwd, int exec_fd,
                               const char *const argv[],
                               const char *const envp[], bool raise_stack,
                               int fds[2], int ready_fds[2], int inherited_fd)
{
    close(ready_fds[0]);
    if (setsid() < 0)
        _exit(ZCL_DEVLOOP_PROCESS_EXIT_SETUP_FAILED);
    char ready = '1';
    if (write(ready_fds[1], &ready, 1) != 1)
        _exit(ZCL_DEVLOOP_PROCESS_EXIT_SETUP_FAILED);
#ifdef ZCL_TESTING
    process_test_stall_before_exec();
#endif
    /* Keep the CLOEXEC descriptor open through setup. The parent sees
     * EOF exactly when exec succeeds (or the child exits), separating
     * process startup from command body time without a wrapper. */
    close(fds[0]);
    if (raise_stack) {
        struct rlimit limit;
        if (getrlimit(RLIMIT_STACK, &limit) != 0)
            _exit(ZCL_DEVLOOP_PROCESS_EXIT_SETUP_FAILED);
        if (limit.rlim_cur != limit.rlim_max) {
            limit.rlim_cur = limit.rlim_max;
            if (setrlimit(RLIMIT_STACK, &limit) != 0)
                _exit(ZCL_DEVLOOP_PROCESS_EXIT_SETUP_FAILED);
        }
    }
    if (chdir(cwd) != 0)
        _exit(ZCL_DEVLOOP_PROCESS_EXIT_SETUP_FAILED);
    if (dup2(fds[1], STDOUT_FILENO) < 0 ||
        dup2(fds[1], STDERR_FILENO) < 0)
        _exit(ZCL_DEVLOOP_PROCESS_EXIT_SETUP_FAILED);
    close(fds[1]);
    if (inherited_fd >= 0) {
#if defined(__linux__)
        if (!process_child_allow_fds(exec_fd, inherited_fd, ready_fds[1]))
            _exit(ZCL_DEVLOOP_PROCESS_EXIT_SETUP_FAILED);
#else
        _exit(ZCL_DEVLOOP_PROCESS_EXIT_SETUP_FAILED);
#endif
        int flags = fcntl(inherited_fd, F_GETFD);

        if (flags < 0 || fcntl(inherited_fd, F_SETFD, flags & ~FD_CLOEXEC) != 0)
            _exit(ZCL_DEVLOOP_PROCESS_EXIT_SETUP_FAILED);
    }
    extern char **environ;

    environ = (char **)envp; /* the parent's own, or the bound set */
    if (exec_fd >= 0) {
        platform_execve_fd(exec_fd, (char *const *)argv, environ);
    } else {
        execvp(argv[0], (char *const *)argv);
    }
    _exit(127);
}

static bool process_pipes_open(int fds[2], int ready_fds[2])
{
    if (pipe(fds) != 0 || pipe(ready_fds) != 0) {
        fprintf(stderr, "[devloop] process: pipe failed: %s\n",
                strerror(errno));
        if (fds[0] >= 0) close(fds[0]);
        if (fds[1] >= 0) close(fds[1]);
        if (ready_fds[0] >= 0) close(ready_fds[0]);
        if (ready_fds[1] >= 0) close(ready_fds[1]);
        return false;
    }
    (void)fcntl(fds[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(fds[1], F_SETFD, FD_CLOEXEC);
    (void)fcntl(ready_fds[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(ready_fds[1], F_SETFD, FD_CLOEXEC);

    return true;
}

static bool process_startup_finish(pid_t pid, bool darwin_attested_spawn,
                                   int fds[2], int ready_fds[2],
                                   int64_t started_us, int64_t deadline_us,
                                   bool (*cancel)(void *), void *cancel_ctx,
                                   struct zcl_devloop_process_result *out)
{
#if defined(__APPLE__)
    if (darwin_attested_spawn) {
        close(ready_fds[0]);
        out->startup_us = platform_time_monotonic_us() - started_us;
        if (kill(pid, SIGCONT) != 0) {
            int saved = errno;
            darwin_reap_suspended(pid);
            close(fds[0]);
            if (g_process_active_leader == (sig_atomic_t)pid)
                g_process_active_leader = 0;
            fprintf(stderr,
                    "[devloop] process: attested child resume failed: %s\n",
                    strerror(saved));
            errno = saved;
            return false;
        }
    }
#endif
    char ready = 0;
    ssize_t ready_got;
    if (!darwin_attested_spawn) {
        ready_got = process_startup_read(ready_fds[0], &ready, deadline_us,
                                         cancel, cancel_ctx, out);
        if (ready_got != 1 || ready != '1') {
            close(ready_fds[0]);
            (void)kill(pid, SIGKILL);
            (void)process_reap_owned(pid, NULL);
            close(fds[0]);
            if (g_process_active_leader == (sig_atomic_t)pid)
                g_process_active_leader = 0;
            fprintf(stderr, "[devloop] process: child session setup failed\n");
            return false;
        }
        ready_got = process_startup_read(ready_fds[0], &ready, deadline_us,
                                         cancel, cancel_ctx, out);
        out->startup_us = platform_time_monotonic_us() - started_us;
        close(ready_fds[0]);
        if (ready_got != 0) {
            terminate_child_session(pid, SIGKILL);
            (void)process_reap_owned(pid, NULL);
            close(fds[0]);
            if (g_process_active_leader == (sig_atomic_t)pid)
                g_process_active_leader = 0;
            fprintf(stderr, "[devloop] process: exec boundary failed\n");
            return false;
        }
    }
    return true;
}

static void process_cancel_poll(void)
{
    if (!zcl_devloop_process_cancel_requested()) {
        pthread_mutex_lock(&g_process_cancel_poll_mu);
        zcl_devloop_process_cancel_poll_fn poll_fn =
            g_process_cancel_poll;
        void *poll_opaque = g_process_cancel_poll_opaque;
        bool requested = poll_fn && poll_fn(poll_opaque);
        pthread_mutex_unlock(&g_process_cancel_poll_mu);
        if (requested) zcl_devloop_process_cancel_request();
    }
}

static void process_stop_wait(pid_t pid, int fd, int *status)
{
    bool finished = false;
    terminate_child_session(pid, SIGTERM);
    for (int i = 0; i < 20; i++) {
        pid_t got = waitpid(pid, status, WNOHANG);
        if (got == pid) {
            finished = true;
            break;
        }
        if (got < 0 && errno != EINTR) zcl_devloop_process_cleanup_uncertain_mark();
        process_output_wait(fd, 1);
    }
    if (!finished) {
        terminate_child_session(pid, SIGKILL);
        (void)process_reap_owned(pid, status);
        finished = true;
    }
}

static void process_observe_wait_failed(pid_t pid, int *fd, const char *image,
                                        int *status)
{
    zcl_devloop_process_cleanup_uncertain_mark();
    fprintf(stderr, "[devloop] process: waitpid failed for %s: %s\n",
            image, strerror(errno));
    terminate_child_session(pid, SIGKILL);
    (void)process_reap_owned(pid, status);
    if (*fd >= 0) close(*fd);
    if (g_process_active_leader == (sig_atomic_t)pid)
        g_process_active_leader = 0;
}

static bool process_observe(pid_t pid, int *fd, const char *image,
                            int64_t started_us, int64_t deadline_us,
                            bool (*cancel)(void *), void *cancel_ctx,
                            struct zcl_devloop_process_result *out, int *status)
{
    bool finished = false;
    while (!finished) {
        process_cancel_poll();
        bool cancelled = zcl_devloop_process_cancel_requested() ||
                         (cancel && cancel(cancel_ctx));
        size_t output_before = out->output_len;
        drain_output(fd, out);
        if (out->first_output_us == 0 && out->output_len > output_before)
            out->first_output_us =
                platform_time_monotonic_us() - started_us;
        pid_t waited = waitpid(pid, status, WNOHANG);
        if (waited == pid) {
            finished = true;
            /* Cancellation armed before this reap owns the child's death:
             * cancel_request() signals the leader synchronously, so under
             * CPU saturation waitpid can reap the terminated child in the
             * SAME iteration, before the cancel/deadline branch below runs.
             * Attribute the cancellation here or the receipt lies about why
             * the child died. */
            if (cancelled || zcl_devloop_process_cancel_requested())
                out->cancelled = true;
            break;
        }
        if (waited < 0 && errno != EINTR) {
            process_observe_wait_failed(pid, fd, image, status);
            return false;
        }
        cancelled = cancelled || zcl_devloop_process_cancel_requested();
        if (cancelled || platform_time_monotonic_us() >= deadline_us) {
            out->cancelled = cancelled;
            out->timed_out = !cancelled;
            process_stop_wait(pid, *fd, status);
            break;
        }
        process_output_wait(*fd, 5);
    }
    return true;
}

static void process_finish(pid_t pid, int fd, int status, int64_t started_us,
                           struct zcl_devloop_process_result *out)
{
    /* A bounded command may not daemonize work past its receipt. Reap any
     * descendant process group that stayed in the command's private session. */
    if (signal_session_members(pid, SIGTERM) < 0) zcl_devloop_process_cleanup_uncertain_mark();
    if (signal_session_members(pid, SIGKILL) < 0) zcl_devloop_process_cleanup_uncertain_mark();
    size_t output_before = out->output_len;
    drain_output(&fd, out);
    if (out->first_output_us == 0 && out->output_len > output_before)
        out->first_output_us = platform_time_monotonic_us() - started_us;
    if (fd >= 0) close(fd);
    if (g_process_active_leader == (sig_atomic_t)pid)
        g_process_active_leader = 0;

    if (WIFEXITED(status))
        out->exit_code = WEXITSTATUS(status);
    else if (WIFSIGNALED(status))
        out->term_signal = WTERMSIG(status);
    int64_t elapsed_us = platform_time_monotonic_us() - started_us;
    out->elapsed_ms = elapsed_us / 1000;
    out->body_us = elapsed_us > out->startup_us
        ? elapsed_us - out->startup_us : 0;
}
#endif

static bool process_run_body(const char *cwd, int exec_fd,
                             const char *const argv[],
                             const char *const envp[], int timeout_ms,
                             bool raise_stack, int inherited_fd,
                             bool (*cancel)(void *), void *cancel_ctx,
                             struct zcl_devloop_process_result *out)
{
    if (!process_run_admit(cwd, argv, timeout_ms, out))
        return false;

#if !defined(ZCL_DEV_BUILD) && !defined(ZCL_TESTING)
    (void)exec_fd;
    (void)raise_stack;
    (void)inherited_fd;
    (void)cancel; (void)cancel_ctx;
    (void)envp;
    fprintf(stderr, "[devloop] process execution is disabled outside a dev build\n");
    return false;
#else
#ifdef ZCL_TESTING
    if (!getenv("ZCL_DEVLOOP_TEST_PROCESS") ||
        strcmp(getenv("ZCL_DEVLOOP_TEST_PROCESS"), "1") != 0) {
        (void)exec_fd;
        fprintf(stderr,
                "[devloop] process execution is disabled in tests unless the "
                "isolated fixture opts in\n");
        return false;
    }
#endif
    int fds[2] = {-1, -1}, ready_fds[2] = {-1, -1};
    if (!process_pipes_open(fds, ready_fds))
        return false;

    int64_t started_us = platform_time_monotonic_us();
    pid_t pid = -1;
    bool darwin_attested_spawn = false;
#if defined(__APPLE__)
    if (exec_fd >= 0) {
        if (!darwin_spawn_fd_attested(cwd, exec_fd, argv, fds[1], fds[0],
                                      ready_fds[0], ready_fds[1], -1, &pid)) {
            close(fds[0]);
            close(fds[1]);
            close(ready_fds[0]);
            close(ready_fds[1]);
            return false;
        }
        darwin_attested_spawn = true;
    }
#endif
    if (!darwin_attested_spawn)
        pid = fork();
    if (pid < 0) {
        fprintf(stderr, "[devloop] process: fork failed: %s\n",
                strerror(errno));
        close(fds[0]);
        close(fds[1]);
        close(ready_fds[0]);
        close(ready_fds[1]);
        return false;
    }
    if (!darwin_attested_spawn && pid == 0) {
        process_child_exec(cwd, exec_fd, argv, envp, raise_stack,
                           fds, ready_fds, inherited_fd);
    }
    g_process_active_leader = (sig_atomic_t)pid;

    close(fds[1]);
    close(ready_fds[1]);
    int64_t deadline_us = started_us + (int64_t)timeout_ms * 1000;
    if (!process_startup_finish(pid, darwin_attested_spawn, fds, ready_fds,
                                started_us, deadline_us, cancel, cancel_ctx, out))
        return false;
    int flags = fcntl(fds[0], F_GETFL, 0);
    if (flags >= 0)
        (void)fcntl(fds[0], F_SETFL, flags | O_NONBLOCK);

    int status = 0;
    if (!process_observe(pid, &fds[0], argv[0], started_us, deadline_us,
                         cancel, cancel_ctx, out, &status))
        return false;
    process_finish(pid, fds[0], status, started_us, out);
    return true;
#endif
}

/* Legacy runs retain their existing concurrency. The lock-inheriting run
 * requires exclusive cancellation ownership and refuses overlap both ways. */
static _Atomic int g_process_execution_owners;
#if defined(ZCL_TESTING) && defined(__linux__)
static _Atomic bool g_process_test_uncertain_after_acquire;
void zcl_devloop_process_test_uncertain_after_acquire(void)
{
    atomic_store_explicit(&g_process_test_uncertain_after_acquire, true, memory_order_relaxed);
}
#endif


static bool process_owner_acquire(bool exclusive)
{
    int current = atomic_load_explicit(&g_process_execution_owners, memory_order_relaxed);
    for (;;) {
        if (exclusive ? current != 0 : current < 0 || current == INT_MAX)
            return false;
        int desired = exclusive ? -1 : current + 1;
        if (atomic_compare_exchange_weak_explicit(&g_process_execution_owners,
                &current, desired, memory_order_acquire, memory_order_relaxed))
            return true;
    }
}

static bool process_run_impl(const char *cwd, int exec_fd,
                             const char *const argv[], const char *const envp[],
                             int timeout_ms, bool raise_stack, int inherited_fd,
                             bool (*cancel)(void *), void *cancel_ctx,
                             struct zcl_devloop_process_result *out)
{
    bool exclusive = inherited_fd >= 0;
    if (!process_owner_acquire(exclusive)) {
        if (out) { memset(out, 0, sizeof(*out)); out->exit_code = -1; }
        errno = EBUSY;
        return false;
    }
#if defined(ZCL_TESTING) && defined(__linux__)
    if (exclusive && atomic_exchange_explicit(&g_process_test_uncertain_after_acquire,
                                               false, memory_order_relaxed))
        zcl_devloop_process_cleanup_uncertain_mark();
#endif
    /* A preceding legacy owner may have reported uncertain cleanup while it
     * was releasing ownership. Check only after the exclusive fence is held. */
    if (exclusive && zcl_devloop_process_cleanup_uncertain()) {
        atomic_store_explicit(&g_process_execution_owners, 0, memory_order_release);
        if (out) { memset(out, 0, sizeof(*out)); out->exit_code = -1; }
        errno = EBUSY;
        return false;
    }
    bool ok = process_run_body(cwd, exec_fd, argv, envp, timeout_ms,
                               raise_stack, inherited_fd, cancel, cancel_ctx, out);
    /* Unreaped descendants keep exclusive cancellation ownership until this
     * process exits; releasing it would risk signaling an unrelated child. */
    if (!exclusive || !zcl_devloop_process_cleanup_uncertain()) {
        if (exclusive)
            atomic_store_explicit(&g_process_execution_owners, 0, memory_order_release);
        else
            atomic_fetch_sub_explicit(&g_process_execution_owners, 1, memory_order_release);
    }
    return ok;
}

bool zcl_devloop_process_run(const char *cwd,
                             const char *const argv[],
                             int timeout_ms,
                             struct zcl_devloop_process_result *out)
{
    return process_run_impl(cwd, -1, argv, process_inherited_env(),
                            timeout_ms, false, -1, NULL, NULL, out);
}

bool zcl_devloop_process_run_test(const char *cwd,
                                  const char *const argv[], int timeout_ms,
                                  struct zcl_devloop_process_result *out)
{
#ifdef ZCL_TESTING
    /* The opt-in authorizes this parent, not an unrelated test in its child.
     * Preserve every other inherited entry, including checkout lock/session
     * ownership. Admission still reads the parent's unchanged environment. */
    const char *const *inherited = process_inherited_env();
    size_t count = 0;
    while (inherited[count]) count++;
    const char **child = zcl_calloc(count + 1, sizeof(*child),
                                    "devloop test child environment");
    if (!child) {
        fprintf(stderr, "[devloop] process: test child environment allocation failed\n");
        return false;
    }
    size_t used = 0;
    static const char marker[] = "ZCL_DEVLOOP_TEST_PROCESS=";
    for (size_t i = 0; i < count; i++)
        if (strncmp(inherited[i], marker, sizeof(marker) - 1) != 0)
            child[used++] = inherited[i];
    bool ok = process_run_impl(cwd, -1, argv, child, timeout_ms, true, -1, NULL, NULL, out);
    free(child);
    return ok;
#else
    return process_run_impl(cwd, -1, argv, process_inherited_env(),
                            timeout_ms, true, -1, NULL, NULL, out);
#endif
}

bool zcl_devloop_process_run_fd(const char *cwd, int exec_fd,
                                const char *const argv[], int timeout_ms,
                                struct zcl_devloop_process_result *out)
{
    if (exec_fd < 0) {
        fprintf(stderr, "[devloop] process: invalid executable fd\n");
        return false;
    }
    return process_run_impl(cwd, exec_fd, argv, process_inherited_env(),
                            timeout_ms, false, -1, NULL, NULL, out);
}

static bool process_run_fd_inherit_platform(
    const char *cwd, int exec_fd, const char *const argv[],
    const char *const envp[], int inherited_fd, int timeout_ms,
    bool (*cancel)(void *), void *cancel_ctx,
    struct zcl_devloop_process_result *out)
{
#if defined(__linux__)
    if (exec_fd < 0 || inherited_fd < 3 || inherited_fd == exec_fd || !envp)
        return false;
    return process_run_impl(cwd, exec_fd, argv, envp, timeout_ms, false,
                            inherited_fd, cancel, cancel_ctx, out);
#else
    (void)cwd; (void)exec_fd; (void)argv; (void)envp; (void)inherited_fd;
    (void)timeout_ms; (void)cancel; (void)cancel_ctx; (void)out;
    return false;
#endif
}

#endif /* _WIN32 */

bool zcl_devloop_process_run_fd_inherit(
    const char *cwd, int exec_fd, const char *const argv[],
    const char *const envp[], int inherited_fd, int timeout_ms,
    bool (*cancel)(void *), void *cancel_ctx,
    struct zcl_devloop_process_result *out)
{
    return process_run_fd_inherit_platform(cwd, exec_fd, argv, envp, inherited_fd,
                                            timeout_ms, cancel, cancel_ctx, out);
}

void zcl_devloop_process_cancel_bind_parent(uint64_t expected_parent)
{
#if defined(_WIN32)
    (void)expected_parent;
#else
    g_process_cancel_parent = expected_parent > 1 &&
                              expected_parent <= INT_MAX
        ? (pid_t)expected_parent : 0;
#endif
}

/* One definition for every platform: the child gets exactly `envp`. */
bool zcl_devloop_process_run_env(const char *cwd,
                                 const char *const argv[],
                                 const char *const envp[], int timeout_ms,
                                 struct zcl_devloop_process_result *out)
{
    if (!envp) {
        fprintf(stderr, "[devloop] process: no child environment given\n");
        return false;
    }
#if defined(_WIN32)
    return process_run_impl(cwd, -1, argv, envp, timeout_ms, false, out);
#else
    return process_run_impl(cwd, -1, argv, envp, timeout_ms, false, -1, NULL, NULL, out);
#endif

}
