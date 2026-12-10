/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: the process side of `z23 app open`: identify a live process by
 * executable and kernel start time, find a copy started by hand, deliver the
 * raise signal to an app that declares it (and, on Linux, handles it), and
 * spawn a detached app
 * with a bounded wait for its ready marker. No shell anywhere. */

#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1 /* realpath and process descriptor interfaces */
#endif

#include "command/native_app_launch.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "command/app_image.h"
#include "platform/directory_compat.h"
#include "platform/time_compat.h"
#include "platform/resident_launch.h"
#include "services/package_resident_manifest.h"
#include "util/file_tree_ops.h"
#include "util/log_macros.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include "platform/windows_path.h"
#include <tlhelp32.h>
#else
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
#endif
#if defined(__APPLE__)
#include <libproc.h>
#include <sys/proc.h> /* SZOMB */
#include <sys/proc_info.h>
#endif

#define APP_LOG_SCAN_MAX (256u * 1024u)
#define APP_POLL_MS 50
#define APP_CLOCK_STALL_POLLS 20

/* Each public app_proc_* function is defined ONCE, at the end of this file;
 * the per-platform bodies are static app_os_* helpers. */
#if !defined(_WIN32)

/* Decimal tokens never accept signs or locale-dependent whitespace. */
static bool app_proc_decimal(const char *text, char delimiter, uint64_t max,
                             uint64_t *value)
{
    size_t digits = strspn(text, "0123456789");
    if (!digits || text[digits] != delimiter)
        return false;
    char *end = NULL;
    errno = 0;
    unsigned long long parsed = strtoull(text, &end, 10);
    if (errno || end != text + digits || parsed > max)
        return false;
    *value = (uint64_t)parsed;
    return true;
}

[[maybe_unused]] static bool app_proc_fd(const char *name, int *fd)
{
    uint64_t value;
    if (!app_proc_decimal(name, '\0', INT_MAX, &value))
        return false;
    *fd = (int)value;
    return true;
}

[[maybe_unused]] static bool app_proc_start(const char *text, uint64_t *start_time)
{
    uint64_t value;
    if (!app_proc_decimal(text, ' ', UINT64_MAX, &value) || value == 0)
        return false;
    *start_time = value;
    return true;
}

/* Reap pid when it is an exited child of this process (an MCP server keeps
 * its spawned apps as children); true when it is gone. */
[[maybe_unused]] static bool app_proc_reaped(long pid)
{
    int status;
    return waitpid((pid_t)pid, &status, WNOHANG) == (pid_t)pid;
}

#if defined(__linux__)

/* State and start time from /proc/<pid>/stat. Fields are read after the
 * LAST ')' because the command name may itself hold spaces and parens. */
static bool app_proc_stat(long pid, char *state, uint64_t *start_time)
{
    char path[64], buf[1024];
    snprintf(path, sizeof(path), "/proc/%ld/stat", pid);
    FILE *f = fopen(path, "re");
    if (!f)
        return false;
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    (void)fclose(f);
    buf[n] = '\0';
    char *p = strrchr(buf, ')');
    if (!p || p[1] != ' ' || !p[2])
        return false;
    *state = p[2];
    p += 3; /* the space before field 4 */
    /* Each step moves p to the start of field `field`, so the loop must end
     * on starttime, field 22 (field 21, itrealvalue, is always 0). */
    for (int field = 4; field <= 22 && p; field++) {
        p = strchr(p, ' ');
        p = p ? p + 1 : NULL;
    }
    if (!p)
        return false;
    return app_proc_start(p, start_time);
}

static bool app_proc_exe(long pid, char exe[APP_LAUNCH_PATH_MAX])
{
    static const char deleted[] = " (deleted)";
    char path[64];
    snprintf(path, sizeof(path), "/proc/%ld/exe", pid);
    ssize_t n = readlink(path, exe, APP_LAUNCH_PATH_MAX - 1);
    if (n <= 0 || (size_t)n >= APP_LAUNCH_PATH_MAX - 1)
        return false;
    exe[n] = '\0';
    size_t dl = sizeof(deleted) - 1;
    if ((size_t)n > dl && strcmp(exe + n - (ssize_t)dl, deleted) == 0)
        exe[n - (ssize_t)dl] = '\0';
    return true;
}

static bool app_os_identity(long pid, char exe[APP_LAUNCH_PATH_MAX],
                            uint64_t *start_time)
{
    char state = 0;
    if (pid <= 1 || app_proc_reaped(pid) ||
        !app_proc_stat(pid, &state, start_time) || state == 'Z' ||
        state == 'X')
        return false;
    return app_proc_exe(pid, exe);
}

static bool app_os_start_time(long pid, uint64_t *start_time)
{
    char state = 0;
    return pid > 1 && !app_proc_reaped(pid) &&
           app_proc_stat(pid, &state, start_time) && state != 'Z' && state != 'X';
}

static bool app_proc_numeric(const char *name, long *pid)
{
    uint64_t value;
    if (!app_proc_decimal(name, '\0', INT32_MAX, &value) || value == 0)
        return false;
    *pid = (long)value;
    return true;
}

#if defined(ZCL_TESTING)
bool zcl_test_app_proc_number(const char *text, unsigned kind, uint64_t *value);
bool zcl_test_app_proc_number(const char *text, unsigned kind, uint64_t *value)
{
    long pid;
    int fd;
    if (kind == 0) {
        if (!app_proc_numeric(text, &pid)) return false;
        *value = (uint64_t)pid;
        return true;
    }
    if (kind == 1) {
        if (!app_proc_fd(text, &fd)) return false;
        *value = (uint64_t)fd;
        return true;
    }
    return app_proc_start(text, value);
}
#endif

static long app_os_scan(const char *exe)
{
    DIR *d = opendir("/proc");
    long best = 0;
    if (!d)
        return 0;
    for (struct dirent *de = readdir(d); de; de = readdir(d)) {
        long pid;
        struct stat st;
        char path[64], seen[APP_LAUNCH_PATH_MAX];
        uint64_t start;
        if (!app_proc_numeric(de->d_name, &pid))
            continue;
        snprintf(path, sizeof(path), "/proc/%ld", pid);
        if (stat(path, &st) != 0 || st.st_uid != getuid())
            continue;
        if (app_proc_identity(pid, seen, &start) && strcmp(seen, exe) == 0 &&
            (best == 0 || pid < best))
            best = pid;
    }
    (void)closedir(d);
    return best;
}

/* True when /proc/<pid>/status says the process catches SIGUSR1. */
static bool app_proc_catches_usr1(long pid, bool *known)
{
    char path[64], line[256];
    snprintf(path, sizeof(path), "/proc/%ld/status", pid);
    FILE *f = fopen(path, "re");
    *known = false;
    if (!f)
        return false;
    unsigned long long mask = 0;
    while (fgets(line, sizeof(line), f))
        if (strncmp(line, "SigCgt:", 7) == 0) {
            *known = sscanf(line + 7, "%llx", &mask) == 1;
            break;
        }
    (void)fclose(f);
    return *known && (mask & (1ULL << (SIGUSR1 - 1))) != 0;
}

#elif defined(__APPLE__)

static bool app_os_identity(long pid, char exe[APP_LAUNCH_PATH_MAX],
                            uint64_t *start_time)
{
    struct proc_bsdinfo info;
    char path[PROC_PIDPATHINFO_MAXSIZE];
    if (pid <= 1 || app_proc_reaped(pid) ||
        proc_pidinfo((pid_t)pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info)) !=
            (int)sizeof(info) ||
        info.pbi_status == SZOMB ||
        proc_pidpath((pid_t)pid, path, sizeof(path)) <= 0 ||
        strlen(path) >= APP_LAUNCH_PATH_MAX)
        return false;
    memcpy(exe, path, strlen(path) + 1);
    *start_time = (uint64_t)info.pbi_start_tvsec * 1000000u +
                  (uint64_t)info.pbi_start_tvusec;
    return true;
}

/* This user's live process, same absolute executable proc_pidpath reports.
 * Identity is read here without waitpid: app_os_identity reaps a child, and
 * a scan of every pid must not consume some other child's exit status. */
static bool app_os_scan_match(pid_t pid, const char *exe)
{
    struct proc_bsdinfo info;
    char path[PROC_PIDPATHINFO_MAXSIZE];
    int n;
    if (pid <= 1)
        return false;
    if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info)) !=
        (int)sizeof(info))
        return false;
    if (info.pbi_uid != getuid() || info.pbi_status == SZOMB)
        return false;
    n = proc_pidpath(pid, path, sizeof(path));
    if (n <= 0)
        return false;
    path[sizeof(path) - 1] = '\0';
    if (strlen(path) >= APP_LAUNCH_PATH_MAX)
        return false;
    return strcmp(path, exe) == 0;
}

/* Lowest pid, matching the Linux scan, so two copies resolve to one. */
static long app_os_scan_best(const pid_t *pids, int count, const char *exe)
{
    long best = 0;
    for (int i = 0; i < count; i++) {
        pid_t pid = pids[i];
        if (app_os_scan_match(pid, exe) && (best == 0 || (long)pid < best))
            best = (long)pid;
    }
    return best;
}

/* A hand-started copy has no pid record. Only an absolute path can match
 * proc_pidpath. A pid buffer that comes back full is a short snapshot, so
 * the scan reports nobody instead of guessing from a partial list. */
static long app_os_scan(const char *exe)
{
    int count;
    size_t capacity;
    pid_t *pids;
    long best = 0;
    if (!exe || exe[0] != '/')
        return 0;
    count = proc_listallpids(NULL, 0);
    if (count <= 0 || count > 65536)
        return 0;
    capacity = (size_t)count + 64u;
    pids = zcl_calloc(capacity, sizeof(*pids), "app-launch/pids");
    if (!pids)
        return 0;
    count = proc_listallpids(pids, (int)(capacity * sizeof(*pids)));
    if (count > 0 && (size_t)count < capacity)
        best = app_os_scan_best(pids, count, exe);
    free(pids);
    return best;
}

#else

static bool app_os_identity(long pid, char exe[APP_LAUNCH_PATH_MAX],
                            uint64_t *start_time)
{
    (void)pid; (void)exe; (void)start_time;
    return false;
}

static long app_os_scan(const char *exe)
{
    (void)exe;
    return 0;
}

#endif

/* Whether text holds needle (text may hold NUL bytes). */
static bool app_text_has(const char *text, size_t len, const char *needle)
{
    size_t n = strlen(needle);
    if (n == 0 || n > len)
        return false;
    for (size_t i = 0; i + n <= len; i++)
        if (text[i] == needle[0] && memcmp(text + i, needle, n) == 0)
            return true;
    return false;
}

/* Whether the first APP_LOG_SCAN_MAX bytes of path hold needle. */
static bool app_log_has(const char *path, const char *needle)
{
    if (!path) return false;
    static char buf[APP_LOG_SCAN_MAX];
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return false;
    ssize_t n = read(fd, buf, sizeof(buf));
    (void)close(fd);
    return n > 0 && app_text_has(buf, (size_t)n, needle);
}

static bool app_log_fd_has(int fd, const char *needle)
{
    static char buf[APP_LOG_SCAN_MAX];
    ssize_t n = pread(fd, buf, sizeof(buf), 0);
    return n > 0 && app_text_has(buf, (size_t)n, needle);
}

static enum app_raise_outcome app_os_raise(long pid, char *note,
                                           size_t note_size)
{
#if defined(__linux__)
    bool known = false;
    bool handles = app_proc_catches_usr1(pid, &known);
    if (!known) {
        snprintf(note, note_size, "Could not check whether this app can bring its window forward. Select its window manually.");
        return APP_RAISE_FAILED;
    }
    if (!handles) {
        snprintf(note, note_size, "the app declares raise support but this "
                 "copy has no SIGUSR1 handler; nothing was sent");
        return APP_RAISE_NO_HANDLER;
    }
#endif
    if (kill((pid_t)pid, SIGUSR1) != 0) {
        snprintf(note, note_size, "Could not ask the app to bring its window forward. Select its window manually. Details: %s", strerror(errno));
        return APP_RAISE_FAILED;
    }
    snprintf(note, note_size, "Asked the app to bring its window forward.");
    return APP_RAISE_DELIVERED;
}

#if defined(ZCL_TESTING)
static _Thread_local pid_t (*app_test_waitpid)(pid_t, int *, int);
void zcl_test_app_settle_waitpid(pid_t (*hook)(pid_t, int *, int))
{ app_test_waitpid = hook; }
#endif

static pid_t app_waitpid(pid_t pid, int *status)
{
#if defined(ZCL_TESTING)
    if (app_test_waitpid) return app_test_waitpid(pid, status, WNOHANG);
#endif
    return waitpid(pid, status, WNOHANG);
}

/* Check child state without rereading a marker that is already known. */
static bool app_wait_exit(pid_t pid, int logfd, struct app_spawn_outcome *out)
{
    int status = 0;
    pid_t waited;
    do { waited = app_waitpid(pid, &status); } while (waited < 0 && errno == EINTR);
    if (waited < 0 && logfd >= 0) {
        out->spawn_errno = errno;
        return true;
    }
    if (waited == pid) {
        out->exited = true;
        out->exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        out->term_signal = WIFSIGNALED(status) ? WTERMSIG(status) : 0;
        return true;
    }
    return false;
}

/* One poll: exited (reaped here), ready, or neither. */
static bool app_wait_step(pid_t pid, const struct app_launch_entry *entry,
                          const char *log_path, int logfd, int64_t elapsed, int settle_ms,
                          struct app_spawn_outcome *out)
{
    if (app_wait_exit(pid, logfd, out)) return true;
    if (entry->ready_marker[0] ? (logfd >= 0 ? app_log_fd_has(logfd, entry->ready_marker) : app_log_has(log_path, entry->ready_marker))
                               : elapsed >= settle_ms) {
        out->ready = true;
        out->ready_ms = elapsed;
        return true;
    }
    return false;
}

/* A marker-based ready only says the app got that far: a game prints its
 * marker, then loses its X connection and dies. Keep polling for settle_ms
 * after the marker (an app with no marker already waited settle_ms), and if
 * the child exits in that window report it as exited, not ready. */
static void app_settle_after_ready(pid_t pid, const struct app_launch_entry *entry,
                                   int logfd, int settle_ms, struct app_spawn_outcome *out)
{
    if (!entry->ready_marker[0] || !out->ready)
        return;
    int64_t ready_ms = out->ready_ms;
    int64_t started = platform_time_monotonic_ms();
    int64_t now = started;
    unsigned stalled = 0;
    for (;;) {
        int64_t elapsed = now - started;
        if (elapsed >= settle_ms) { (void)app_wait_exit(pid, logfd, out); break; }
        int64_t remaining = (int64_t)settle_ms - elapsed;
        platform_sleep_ms(remaining < APP_POLL_MS ? (int)remaining : APP_POLL_MS);
        if (app_wait_exit(pid, logfd, out)) break;
        int64_t next = platform_time_monotonic_ms();
        if (next <= now) {
            if (++stalled >= APP_CLOCK_STALL_POLLS) { out->spawn_errno = ETIMEDOUT; break; }
        } else stalled = 0;
        now = next;
    }
    out->ready_ms = ready_ms;
    if (out->exited || out->spawn_errno)
        out->ready = false;
}

#if defined(ZCL_TESTING)
void zcl_test_app_settle_after_ready(long pid, bool marker, int settle_ms,
                                     struct app_spawn_outcome *out)
{
    struct app_launch_entry entry = {0};
    if (marker) (void)snprintf(entry.ready_marker, sizeof(entry.ready_marker), "READY");
    app_settle_after_ready((pid_t)pid, &entry, -1, settle_ms, out);
}
#endif

static bool app_resident_wait(const struct app_launch_entry *entry,
                              int logfd,
                              int timeout_ms, int settle_ms,
                              struct app_spawn_outcome *out)
{
    int64_t start = platform_time_monotonic_ms();
    for (;;) {
        int64_t elapsed = platform_time_monotonic_ms() - start;
        if (app_wait_step((pid_t)out->pid, entry, NULL, logfd, elapsed, settle_ms, out) ||
            elapsed >= timeout_ms) {
            app_settle_after_ready((pid_t)out->pid, entry, logfd, settle_ms, out);
            return out->spawn_errno == 0;
        }
        platform_sleep_ms(APP_POLL_MS);
    }
}

/* Copy complete trailing lines as printable ASCII and newlines only. */
static void app_log_printable(const char *buf, size_t len, char *out,
                               size_t out_size)
{
    size_t at = len >= out_size ? len - (out_size - 1) : 0;
    while (at > 0 && at < len && buf[at - 1] != '\n')
        at++;
    size_t w = 0;
    for (; at < len && w + 1 < out_size; at++) {
        unsigned char c = (unsigned char)buf[at];
        out[w++] = (c == '\n' || (c >= 0x20 && c < 0x7f)) ? (char)c : '?';
    }
    out[w] = '\0';
}

/* The last lines of the log, printable ASCII and newlines only. */
static void app_os_log_tail(const char *path, char *out, size_t out_size)
{
    char buf[APP_LAUNCH_TAIL_MAX * 2];
    struct stat st;
    out[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return;
    off_t from = 0;
    if (fstat(fd, &st) == 0 && st.st_size > (off_t)sizeof(buf) - 1)
        from = st.st_size - (off_t)(sizeof(buf) - 1);
    ssize_t n = pread(fd, buf, sizeof(buf) - 1, from);
    (void)close(fd);
    if (n <= 0)
        return;
    app_log_printable(buf, (size_t)n, out, out_size);
}

#define APP_CONFINED_PATHS 16u

struct app_confined {
    struct package_resident_manifest manifest;
    struct package_resident_confinement confinement;
    struct app_launch_env_child env;
    char data_dir[APP_LAUNCH_PATH_MAX];
    char paths[APP_CONFINED_PATHS][APP_LAUNCH_PATH_MAX];
    size_t n_paths;
};

static bool app_data_dir(const char *state_dir, const char digest[65],
                         char *out, size_t cap)
{
    if (!state_dir || state_dir[0] != '/' || !digest) return false;
    for (size_t i = 0; i < 64; ++i)
        if (!((digest[i] >= '0' && digest[i] <= '9') ||
              (digest[i] >= 'a' && digest[i] <= 'f'))) return false;
    if (digest[64] != '\0') return false;
    int n = snprintf(out, cap, "%s/data/%.64s", state_dir, digest);
    return n > 0 && (size_t)n < cap;
}

static bool app_data_dirs(char *data_dir)
{
    static const char *const suffix[] = {"", "/work", "/config", "/data",
                                         "/cache", "/state"};
    for (size_t i = 0; i < sizeof(suffix) / sizeof(suffix[0]); ++i) {
        char path[APP_LAUNCH_PATH_MAX];
        int n = snprintf(path, sizeof(path), "%s%s", data_dir, suffix[i]);
        if (n <= 0 || (size_t)n >= sizeof(path) || !zcl_mkdir_p(path, 0700).ok)
            return false;
    }
    char real[APP_LAUNCH_PATH_MAX];
    struct stat st;
    return platform_directory_canonical_real(data_dir, real, sizeof(real)) &&
           strcmp(real, data_dir) == 0 && stat(data_dir, &st) == 0 &&
           st.st_uid == getuid();
}

static bool app_add_path(struct app_confined *c, const char *path,
                         enum package_resident_grant grant, bool required)
{
    if (!path || !path[0]) return !required;
    if (c->n_paths >= APP_CONFINED_PATHS) return false;
    char *real = c->paths[c->n_paths];
    if (!realpath(path, real)) return !required;
    for (size_t i = 0; i < c->n_paths; ++i)
        if (strcmp(real, c->paths[i]) == 0) return true;
    struct zcl_result added = package_resident_confinement_add(
        &c->confinement, real, grant);
    if (!added.ok) return false;
    ++c->n_paths;
    return true;
}

static bool app_display_paths(struct app_confined *c)
{
    const char *auth = getenv("XAUTHORITY");
    if (auth && auth[0] == '/' && !app_add_path(c, auth, PACKAGE_RESIDENT_GRANT_READ, false))
        return false;
    const char *runtime = getenv("XDG_RUNTIME_DIR");
    const char *display = getenv("WAYLAND_DISPLAY");
    if (!runtime || !display || !display[0]) return true;
    char path[APP_LAUNCH_PATH_MAX];
    int n = display[0] == '/' ? snprintf(path, sizeof(path), "%s", display) :
        snprintf(path, sizeof(path), "%s/%s", runtime, display);
    return n > 0 && (size_t)n < sizeof(path) &&
           app_add_path(c, path, PACKAGE_RESIDENT_GRANT_WRITE, false);
}

static bool app_runtime_paths(struct app_confined *c)
{
    static const struct {
        const char *path;
        enum package_resident_grant grant;
        bool required;
    } paths[] = {
        {"/dev/null", PACKAGE_RESIDENT_GRANT_WRITE, true},
        {"/dev/urandom", PACKAGE_RESIDENT_GRANT_READ, true},
        {"/usr/lib", PACKAGE_RESIDENT_GRANT_EXECUTE, true},
        {"/usr/lib64", PACKAGE_RESIDENT_GRANT_EXECUTE, false},
        {"/etc/ld.so.cache", PACKAGE_RESIDENT_GRANT_READ, false},
        {"/etc/fonts", PACKAGE_RESIDENT_GRANT_READ, false},
        {"/usr/share/fonts", PACKAGE_RESIDENT_GRANT_READ, false},
        {"/usr/share/X11", PACKAGE_RESIDENT_GRANT_READ, false},
        {"/usr/share/vulkan", PACKAGE_RESIDENT_GRANT_READ, false},
    };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i)
        if (!app_add_path(c, paths[i].path, paths[i].grant, paths[i].required))
            return false;
    return app_display_paths(c);
}

static struct zcl_result app_confine(struct app_confined *c,
    const struct app_launch_entry *entry, struct resident_launch *prepared,
    const struct app_launch_scope *scope)
{
    memset(c, 0, sizeof(*c));
    if (!scope || (scope->profile_dir && !entry->allow_profile))
        return ZCL_ERR(-1, "app launch: an undeclared profile grant was refused");
    if (!app_data_dir(scope->state_dir, prepared->accepted.image_sha3_hex,
                      c->data_dir, sizeof(c->data_dir)) || !app_data_dirs(c->data_dir))
        return ZCL_ERR(-1, "app launch: private app data directory is unavailable");
    package_resident_manifest_init(&c->manifest);
    c->manifest.network = entry->allow_network ? PACKAGE_RESIDENT_NETWORK_ALL
                                               : PACKAGE_RESIDENT_NETWORK_LOCAL;
    c->manifest.rlimits.as_bytes = UINT64_C(4) << 30;
    c->manifest.rlimits.cpu_seconds = 86400;
    c->manifest.rlimits.nofile = 256;
    struct zcl_result built = package_resident_manifest_profile(
        &c->manifest, entry->executable, &c->confinement);
    bool ok = built.ok &&
        app_add_path(c, c->data_dir, PACKAGE_RESIDENT_GRANT_WRITE, true) &&
        app_runtime_paths(c) &&
        (!scope->profile_dir ||
         app_add_path(c, scope->profile_dir, PACKAGE_RESIDENT_GRANT_WRITE, true)) &&
        app_build_scrubbed_env(&c->env, c->data_dir) != 0;
    if (built.ok && !ok) built = ZCL_ERR(-1, "app launch: confinement grants could not be pinned");
    if (!built.ok) package_resident_confinement_release(&c->confinement);
    return built;
}

static bool app_prepare_image(const struct app_launch_entry *entry,
                              struct resident_launch *launch,
                              char *error, size_t error_size)
{
    struct app_image_build record;
    struct zcl_result captured = app_image_capture_executable(entry->executable,
                                                              &record, NULL);
    if (!captured.ok) {
        (void)snprintf(error, error_size, "%s", captured.message);
        return false;
    }
    struct resident_launch_accepted accepted;
    app_image_build_accepted(&record, &accepted);
    resident_launch_init(launch);
    return resident_launch_prepare(launch, entry->executable, &accepted,
                                   error, error_size);
}

#endif /* !_WIN32 */

/* ── public entry points: one definition each ─────────────────────────── */

size_t app_build_scrubbed_env(struct app_launch_env_child *env,
                              const char *data_dir)
{
    static const char *const host[] = {"PATH", "USER", "LOGNAME", "LANG",
        "LC_ALL", "LC_CTYPE", "TERM", "DISPLAY", "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR", "XDG_SESSION_TYPE", "XAUTHORITY"};
    static const char *const names[APP_LAUNCH_ENV_OVERRIDES] = {
        "HOME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
        "XDG_CACHE_HOME", "XDG_STATE_HOME", "ZCL_APP_DATA_DIR",
        "Z23_APP_DATA_DIR"};
    static const char *const suffix[APP_LAUNCH_ENV_OVERRIDES] = {
        "", "/work", "/config", "/data", "/cache", "/state", "", ""};
    if (!env) return 0;
    memset(env, 0, sizeof(*env));
    if (!data_dir || data_dir[0] != '/') return 0;
    for (const unsigned char *p = (const unsigned char *)data_dir; *p; ++p)
        if (*p < 32 || *p == 127) return 0;
    size_t n = 0;
#if !defined(_WIN32)
    for (size_t i = 0; i < sizeof(host) / sizeof(host[0]); ++i) {
        size_t len = strlen(host[i]);
        for (char **entry = environ; entry && *entry; ++entry) {
            if (strncmp(*entry, host[i], len) == 0 && (*entry)[len] == '=') {
                env->entries[n++] = *entry;
                break;
            }
        }
    }
#endif
    for (size_t i = 0; i < APP_LAUNCH_ENV_OVERRIDES; ++i) {
        int written = snprintf(env->values[i], sizeof(env->values[i]), "%s=%s%s",
                               names[i], data_dir, suffix[i]);
        if (written <= 0 || (size_t)written >= sizeof(env->values[i])) return 0;
        env->entries[n++] = env->values[i];
    }
    static_assert(sizeof(host) / sizeof(host[0]) + APP_LAUNCH_ENV_OVERRIDES <=
                  APP_LAUNCH_ENV_MAX, "app environment fits its vector");
    env->entries[n] = NULL;
    return n;
}

#if defined(_WIN32)

#define APP_WINDOWS_PATH_CAP 32768u

static HANDLE app_windows_open_process(DWORD pid)
{
    return OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                       FALSE, pid);
}

static bool app_windows_process_live(HANDLE process)
{
    DWORD code;
    /* The wait distinguishes a live process from one that exited with 259. */
    return GetExitCodeProcess(process, &code) && code == STILL_ACTIVE &&
           WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
}

static uint64_t app_windows_creation_time(HANDLE process)
{
    FILETIME created, exited, kernel, user;
    if (!GetProcessTimes(process, &created, &exited, &kernel, &user))
        return 0;
    return ((uint64_t)created.dwHighDateTime << 32) | created.dwLowDateTime;
}

static bool app_windows_image_path(HANDLE process, wchar_t *path, DWORD capacity)
{
    DWORD length = capacity;
    return QueryFullProcessImageNameW(process, 0, path, &length) &&
           length > 0 && length < capacity;
}

static bool app_windows_absolute_path(const wchar_t *path)
{
    /* The platform path converter prefixes drive-absolute and UNC paths. */
    if (wcsncmp(path, L"\\\\?\\", 4) != 0)
        return false;
    const wchar_t *dos = path + 4;
    if (wcslen(dos) >= 4 &&
        CompareStringOrdinal(dos, 4, L"UNC\\", 4, TRUE) == CSTR_EQUAL)
        return true;
    bool drive = (dos[0] >= L'A' && dos[0] <= L'Z') ||
                 (dos[0] >= L'a' && dos[0] <= L'z');
    return drive && dos[1] == L':' && dos[2] == L'\\';
}

static bool app_windows_final_path(const wchar_t *path,
                                   wchar_t final[APP_WINDOWS_PATH_CAP])
{
    HANDLE file = CreateFileW(path, FILE_READ_ATTRIBUTES,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return false;
    DWORD length = GetFinalPathNameByHandleW(file, final, APP_WINDOWS_PATH_CAP,
                                            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    CloseHandle(file);
    return length > 0 && length < APP_WINDOWS_PATH_CAP;
}

static const wchar_t *app_windows_unprefixed(const wchar_t *path)
{
    return wcsncmp(path, L"\\\\?\\", 4) == 0 ? path + 4 : path;
}

struct app_windows_token_user {
    TOKEN_USER user;
    BYTE sid[SECURITY_MAX_SID_SIZE];
};

static bool app_windows_process_user(HANDLE process, struct app_windows_token_user *info)
{
    HANDLE token;
    if (!OpenProcessToken(process, TOKEN_QUERY, &token))
        return false;
    DWORD size;
    bool queried = GetTokenInformation(token, TokenUser, info, sizeof(*info), &size) != 0;
    CloseHandle(token);
    return queried;
}

static bool app_windows_image_matches(HANDLE process, const wchar_t *target)
{
    wchar_t path[APP_WINDOWS_PATH_CAP], final[APP_WINDOWS_PATH_CAP];
    if (!app_windows_image_path(process, path, APP_WINDOWS_PATH_CAP) ||
        !platform_windows_prefix_extended(path, (DWORD)wcslen(path)) ||
        !app_windows_absolute_path(path) || !app_windows_final_path(path, final))
        return false;
    return CompareStringOrdinal(app_windows_unprefixed(final), -1,
                                app_windows_unprefixed(target), -1, TRUE) == CSTR_EQUAL;
}

static bool app_windows_scan_match(DWORD pid, PSID owner, const wchar_t *target)
{
    HANDLE process = app_windows_open_process(pid);
    if (!process)
        return false;
    struct app_windows_token_user info;
    bool matched = app_windows_process_user(process, &info) &&
                   EqualSid(owner, info.user.User.Sid) &&
                   app_windows_image_matches(process, target) &&
                   app_windows_process_live(process);
    CloseHandle(process);
    return matched;
}

static long app_windows_scan(const wchar_t *target, PSID owner)
{
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return 0;
    DWORD self = GetCurrentProcessId(), best = 0;
    PROCESSENTRY32W entry = { .dwSize = sizeof(entry) };
    for (BOOL more = Process32FirstW(snapshot, &entry); more;
         more = Process32NextW(snapshot, &entry)) {
        DWORD pid = entry.th32ProcessID;
        if (pid <= 1 || pid > INT32_MAX || pid == self || (best && pid >= best))
            continue;
        if (app_windows_scan_match(pid, owner, target))
            best = pid;
    }
    DWORD error = GetLastError();
    CloseHandle(snapshot);
    return error == ERROR_NO_MORE_FILES ? (long)best : 0;
}

#endif /* _WIN32 */

bool app_proc_identity(long pid, char exe[APP_LAUNCH_PATH_MAX],
                       uint64_t *start_time)
{
#if defined(_WIN32)
    if (exe)
        exe[0] = '\0';
    if (start_time)
        *start_time = 0;
    if (pid <= 1 || pid > INT32_MAX || !exe || !start_time)
        return false;
    HANDLE process = app_windows_open_process((DWORD)pid);
    if (!process)
        return false;
    wchar_t image[APP_LAUNCH_PATH_MAX];
    uint64_t created = app_windows_creation_time(process);
    bool identified = created && app_windows_image_path(process, image, APP_LAUNCH_PATH_MAX) &&
                      app_windows_process_live(process);
    CloseHandle(process);
    if (!identified || !platform_windows_copy_utf8(image, exe, APP_LAUNCH_PATH_MAX)) {
        exe[0] = '\0';
        return false;
    }
    *start_time = created;
    return true;
#else
    return app_os_identity(pid, exe, start_time);
#endif
}

bool app_proc_start_time(long pid, uint64_t *start_time)
{
#if defined(_WIN32)
    if (start_time)
        *start_time = 0;
    if (pid <= 1 || pid > INT32_MAX || !start_time)
        return false;
    HANDLE process = app_windows_open_process((DWORD)pid);
    if (!process)
        return false;
    uint64_t created = app_windows_creation_time(process);
    bool live = app_windows_process_live(process);
    CloseHandle(process);
    if (!live || !created)
        return false;
    *start_time = created;
    return true;
#elif defined(__linux__)
    return app_os_start_time(pid, start_time);
#else
    char exe[APP_LAUNCH_PATH_MAX];
    return app_os_identity(pid, exe, start_time);
#endif
}

long app_proc_scan(const char *exe)
{
#if defined(_WIN32)
    wchar_t path[APP_WINDOWS_PATH_CAP], target[APP_WINDOWS_PATH_CAP];
    struct app_windows_token_user owner;
    if (!platform_windows_wide_path(exe, path) || !app_windows_absolute_path(path) ||
        !app_windows_final_path(path, target) ||
        !app_windows_process_user(GetCurrentProcess(), &owner))
        return 0;
    return app_windows_scan(target, owner.user.User.Sid);
#else
    return app_os_scan(exe);
#endif
}

enum app_raise_outcome app_proc_raise(long pid, char *note, size_t note_size)
{
#if defined(_WIN32)
    (void)pid;
    snprintf(note, note_size, "Bringing an app window forward is unavailable on Windows. Select its window from the taskbar.");
    return APP_RAISE_FAILED;
#else
    return app_os_raise(pid, note, note_size);
#endif
}

bool app_proc_spawn_and_wait(const struct app_launch_entry *entry,
                             const char *log_path,
                             const struct app_launch_scope *scope,
                             int timeout_ms, int settle_ms,
                             struct app_spawn_outcome *out)
{
#if defined(_WIN32)
    (void)entry; (void)log_path; (void)scope; (void)timeout_ms; (void)settle_ms;
    memset(out, 0, sizeof(*out));
    out->spawn_errno = ENOSYS;
    return false;
#else
    if (!entry || !log_path || !out) return false;
    memset(out, 0, sizeof(*out));
    char error[RESIDENT_LAUNCH_ERROR_MAX] = {0};
    struct resident_launch launch;
    if (!app_prepare_image(entry, &launch, error, sizeof(error))) {
        out->spawn_errno = errno ? errno : ENOENT;
        LOG_ERROR("app-launch", "Could not start %s: %s", entry->executable, error);
        return false;
    }
    return app_proc_resident_spawn_and_wait(entry, &launch, log_path, scope,
        timeout_ms, settle_ms, &(struct resident_receipt){0}, out, error, sizeof(error));
#endif
}

static bool app_resident_inputs_valid(const struct app_launch_entry *entry,
                                      const struct resident_launch *prepared,
                                      const struct resident_receipt *receipt,
                                      const char *log_path)
{
    return entry && prepared && receipt && log_path &&
           entry->arg_count <= APP_LAUNCH_ARGS_MAX;
}

#if !defined(_WIN32)
static bool app_resident_posix(const struct app_launch_entry *entry,
    struct resident_launch *prepared, const char *log_path,
    const struct app_launch_scope *scope, int timeout_ms, int settle_ms,
    struct resident_receipt *receipt, struct app_spawn_outcome *out,
    char *error, size_t error_size)
{
    int logfd = open(log_path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (logfd < 0) {
        out->spawn_errno = errno;
        resident_launch_close(prepared);
        return false;
    }
    struct app_confined confined;
    struct zcl_result confinement = app_confine(&confined, entry, prepared, scope);
    if (!confinement.ok) {
        out->spawn_errno = errno ? errno : EPERM;
        if (error && error_size) (void)snprintf(error, error_size, "%s", confinement.message);
        close(logfd);
        resident_launch_close(prepared);
        return false;
    }
    char *argv[APP_LAUNCH_ARGS_MAX + 2];
    argv[0] = (char *)entry->executable;
    for (unsigned i = 0; i < entry->arg_count; ++i) argv[i + 1] = (char *)entry->args[i];
    argv[entry->arg_count + 1] = NULL;
    prepared->desktop_signals = true;
    prepared->log_stdio = true;
    prepared->log_stdio_fd = logfd;
    prepared->allow_dynamic_image = true;
    bool spawned = resident_launch_spawn_confined(prepared, argv, confined.env.entries,
        &confined.confinement.profile, receipt, error, error_size);
    package_resident_confinement_release(&confined.confinement);
    out->confined_proof = spawned &&
        strcmp(receipt->mapped_proof, "proc_exe_triple") == 0;
    if (spawned) {
        out->pid = receipt->pid;
        if (!app_resident_wait(entry, logfd, timeout_ms, settle_ms, out)) {
            bool cancelled = resident_launch_cancel(prepared, 20, error, error_size);
            if (cancelled && out->spawn_errno == ETIMEDOUT && error && error_size)
                (void)snprintf(error, error_size, "the monotonic clock did not advance during readiness observation");
            spawned = false;
        }
    } else out->spawn_errno = errno ? errno : EPERM;
    close(logfd);
    resident_launch_close(prepared);
    return spawned;
}
#endif

bool app_proc_resident_spawn_and_wait(const struct app_launch_entry *entry,
                                     struct resident_launch *prepared,
                                     const char *log_path,
                                     const struct app_launch_scope *scope,
                                     int timeout_ms, int settle_ms,
                                     struct resident_receipt *receipt,
                                     struct app_spawn_outcome *out,
                                     char *error, size_t error_size)
{
    if (!out) { resident_launch_close(prepared); errno = EINVAL; return false; }
    memset(out, 0, sizeof(*out));
    if (!app_resident_inputs_valid(entry, prepared, receipt, log_path)) {
        out->spawn_errno = EINVAL;
        resident_launch_close(prepared);
        return false;
    }
#if defined(_WIN32)
    (void)entry; (void)log_path; (void)scope; (void)timeout_ms; (void)settle_ms;
    (void)receipt; (void)error; (void)error_size;
    out->spawn_errno = ENOSYS;
    resident_launch_close(prepared);
    return false;
#else
    return app_resident_posix(entry, prepared, log_path, scope, timeout_ms,
                              settle_ms, receipt, out, error, error_size);
#endif
}

#if defined(ZCL_TESTING) && !defined(_WIN32)
bool zcl_test_app_data_dir(const char *image_path, const char *state_dir,
                           char *out, size_t cap)
{
    struct app_image_build record;
    struct zcl_result captured = app_image_capture_executable(image_path, &record, NULL);
    if (!captured.ok) return false;
    char digest[65];
    zcl_hex_encode(record.image_sha3, sizeof(record.image_sha3), digest);
    return app_data_dir(state_dir, digest, out, cap);
}
#endif

void app_proc_log_tail(const char *path, char *out, size_t out_size)
{
#if defined(_WIN32)
    (void)path;
    if (out_size)
        out[0] = '\0';
#else
    app_os_log_tail(path, out, out_size);
#endif
}

/* At most five lines and APP_LAUNCH_BRIEF_MAX bytes of the log's end, with
 * trailing newlines dropped, so a one-line reply can say why an app died. */
void app_proc_log_brief(const char *path, char *out, size_t out_size)
{
    char tail[APP_LAUNCH_BRIEF_MAX + 1];
    if (!out_size)
        return;
    out[0] = '\0';
    app_proc_log_tail(path, tail, sizeof(tail));
    size_t len = strlen(tail);
    while (len > 0 && tail[len - 1] == '\n')
        tail[--len] = '\0';
    size_t from = len;
    unsigned lines = 1;
    while (from > 0) {
        if (tail[from - 1] == '\n' && ++lines > 5)
            break;
        from--;
    }
    snprintf(out, out_size, "%s", tail + from);
}
