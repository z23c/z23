/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: lock the checkout once so a foreground build and the watcher
 *          never run at the same time. Foreground waits. The watcher defers
 *          with exit 99. ZCL_CHECKOUT_LOCK_HELD=1 means this process already
 *          holds the lock and must not take it again. */

#ifndef _WIN32
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#endif

#include "checkout_lock.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include "base/safe_alloc.h"
#include "platform/process_lifecycle.h"
#include "platform/windows_path.h"
#include <io.h>
#include <unistd.h>
#else
#include <fcntl.h>
#include <limits.h>
#include <spawn.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
#endif

static const char k_prefix[] = "checkout-lock: ";
static const char k_usage[] =
    "usage: checkout-lock {foreground|watcher} LOCK_FILE -- CMD...";

static const char k_defer[] = "deferred: foreground build holds the lock";
static const char k_spawn_error[] =
    "could not run command; check that the program is installed, "
    "is executable, and can be found using PATH or its full path";

static void cl_write_all(int fd, const char *s, size_t n)
{
    while (n > 0) {
#if defined(_WIN32)
        int w = _write(fd, s, (unsigned)n);
        if (w == 0)
            return;
#else
        ssize_t w = write(fd, s, n);
#endif
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return;
        }
        s += w;
        n -= (size_t)w;
    }
}

static void cl_line(int fd, const char *prefix, const char *text)
{
    if (fd < 0)
        fd = STDERR_FILENO;
    if (prefix)
        cl_write_all(fd, prefix, strlen(prefix));
    if (text)
        cl_write_all(fd, text, strlen(text));
    cl_write_all(fd, "\n", 1);
}

static int cl_mode_ok(const char *mode)
{
    return strcmp(mode, "foreground") == 0 || strcmp(mode, "watcher") == 0;
}

#if !defined(_WIN32)
static int cl_already(void)
{
    const char *v = getenv("ZCL_CHECKOUT_LOCK_HELD");
    return v != NULL && strcmp(v, "1") == 0;
}

static int cl_mkdir_parent(const char *path)
{
    char buf[PATH_MAX];
    size_t n = strlen(path);
    char *slash;
    char *p;
    if (n == 0 || n >= sizeof buf)
        return -1;
    memcpy(buf, path, n + 1);
    slash = strrchr(buf, '/');
    if (!slash || slash == buf)
        return 0;
    *slash = '\0';
    for (p = buf + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(buf, 0755) != 0 && errno != EEXIST)
            return -1;
        *p = '/';
    }
    if (mkdir(buf, 0755) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

static int cl_open_lock(const char *path, int err_fd)
{
    char buf[PATH_MAX + 64];
    int fd;
    if (cl_mkdir_parent(path) != 0) {
        (void)snprintf(buf, sizeof buf,
                       "cannot create lock directory for %s", path);
        cl_line(err_fd, k_prefix, buf);
        return -1;
    }
    fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0) {
        (void)snprintf(buf, sizeof buf, "cannot open %s", path);
        cl_line(err_fd, k_prefix, buf);
        return -1;
    }
    return fd;
}

static int cl_flock_wait(int fd)
{
    for (;;) {
        if (flock(fd, LOCK_EX) == 0)
            return 0;
        if (errno != EINTR)
            return -1;
    }
}

/* 0 when the flock is held. 99 when a watcher defers. 2 on failure. */
static int cl_take(const char *mode, const char *lock_file, int err_fd,
                   int *fd_out)
{
    int fd = cl_open_lock(lock_file, err_fd);
    if (fd < 0)
        return 2;
    if (strcmp(mode, "watcher") == 0 && flock(fd, LOCK_EX | LOCK_NB) != 0) {
        cl_line(err_fd, NULL, k_defer);
        (void)close(fd);
        return 99;
    }
    if (strcmp(mode, "watcher") != 0 && cl_flock_wait(fd) != 0) {
        char buf[PATH_MAX + 64];
        (void)snprintf(buf, sizeof buf, "could not acquire %s", lock_file);
        cl_line(err_fd, k_prefix, buf);
        (void)close(fd);
        return 2;
    }
    *fd_out = fd;
    return 0;
}

static int cl_publish(struct zcl_checkout_lock_hold *hold, int fd, int err_fd)
{
    const char *cur = getenv("ZCL_CHECKOUT_LOCK_HELD");
    if (cur) {
        hold->saved = strdup(cur);
        if (!hold->saved) {
            (void)flock(fd, LOCK_UN);
            (void)close(fd);
            cl_line(err_fd, k_prefix,
                    "not enough memory to save the lock environment; "
                    "close unused programs and retry");
            return 2;
        }
    }
    if (setenv("ZCL_CHECKOUT_LOCK_HELD", "1", 1) != 0) {
        free(hold->saved);
        hold->saved = NULL;
        (void)flock(fd, LOCK_UN);
        (void)close(fd);
        cl_line(err_fd, k_prefix,
                "could not set ZCL_CHECKOUT_LOCK_HELD for the command; "
                "check available memory and retry");
        return 2;
    }
    hold->fd = fd;
    hold->active = 1;
    return 0;
}

static int cl_wait(pid_t pid)
{
    for (;;) {
        int st = 0;
        if (waitpid(pid, &st, 0) < 0) {
            if (errno == EINTR)
                continue;
            return 2;
        }
        if (WIFEXITED(st))
            return WEXITSTATUS(st);
        if (WIFSIGNALED(st))
            return 128 + WTERMSIG(st);
        return 2;
    }
}

static int cl_spawn(const char *const *argv, int err_fd)
{
    pid_t pid = 0;
    int rc = posix_spawnp(&pid, argv[0], NULL, NULL, (char *const *)argv,
                          environ);
    if (rc != 0) {
        cl_line(err_fd, k_prefix, k_spawn_error);
        return 127;
    }
    return cl_wait(pid);
}

#else

static const wchar_t k_held[] = L"ZCL_CHECKOUT_LOCK_HELD";

static int cl_already(void)
{
    wchar_t value[2];
    return GetEnvironmentVariableW(k_held, value, 2) == 1 && value[0] == L'1';
}

/* Skip the volume root, including the server and share of an extended UNC path. */
static wchar_t *cl_first_component(wchar_t *path)
{
    if (_wcsnicmp(path, L"\\\\?\\UNC\\", 8) != 0)
        return wcschr(path + 4, L'\\');
    wchar_t *server_end = wcschr(path + 8, L'\\');
    return server_end ? wcschr(server_end + 1, L'\\') : NULL;
}

static bool cl_mkdir_parents(wchar_t *path)
{
    wchar_t *root_end = cl_first_component(path);
    if (!root_end)
        return false;
    for (wchar_t *p = root_end + 1; (p = wcschr(p, L'\\')) != NULL; p++) {
        *p = L'\0';
        BOOL created = CreateDirectoryW(path, NULL);
        DWORD error = GetLastError();
        *p = L'\\';
        if (!created && error != ERROR_ALREADY_EXISTS)
            return false;
    }
    return true;
}

static HANDLE cl_open_lock(const char *path)
{
    wchar_t wide[32768], full[32768];
    if (!platform_windows_wide_path(path, wide))
        return INVALID_HANDLE_VALUE;
    DWORD n = GetFullPathNameW(wide, 32768, full, NULL);
    if (!n || n >= 32768 || !platform_windows_prefix_extended(full, n) ||
        !cl_mkdir_parents(full))
        return INVALID_HANDLE_VALUE;
    return CreateFileW(full, GENERIC_READ | GENERIC_WRITE,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
}

static void cl_unlock(HANDLE file)
{
    OVERLAPPED range = {0};
    (void)UnlockFileEx(file, 0, 1, 0, &range);
    (void)CloseHandle(file);
}

static int cl_take(const char *mode, const char *lock_file, int err_fd,
                   HANDLE *file_out)
{
    HANDLE file = cl_open_lock(lock_file);
    if (file == INVALID_HANDLE_VALUE) {
        char buf[512];
        (void)snprintf(buf, sizeof buf, "cannot open or create lock file %s", lock_file);
        cl_line(err_fd, k_prefix, buf);
        return 2;
    }
    bool watcher = strcmp(mode, "watcher") == 0;
    DWORD flags = LOCKFILE_EXCLUSIVE_LOCK | (watcher ? LOCKFILE_FAIL_IMMEDIATELY : 0);
    OVERLAPPED range = {0};
    if (LockFileEx(file, flags, 0, 1, 0, &range)) {
        *file_out = file;
        return 0;
    }
    DWORD error = GetLastError();
    (void)CloseHandle(file);
    if (watcher && error == ERROR_LOCK_VIOLATION) {
        cl_line(err_fd, NULL, k_defer);
        return 99;
    }
    cl_line(err_fd, k_prefix, "could not acquire the checkout lock");
    return 2;
}

static bool cl_save_env(wchar_t **saved)
{
    SetLastError(ERROR_SUCCESS);
    DWORD size = GetEnvironmentVariableW(k_held, NULL, 0);
    if (size == 0)
        return GetLastError() == ERROR_ENVVAR_NOT_FOUND;
    *saved = zcl_malloc(size * sizeof(**saved), "checkout-lock-environment");
    if (!*saved)
        return false;
    SetLastError(ERROR_SUCCESS);
    DWORD n = GetEnvironmentVariableW(k_held, *saved, size);
    return n < size && (n != 0 || GetLastError() == ERROR_SUCCESS);
}

static void cl_restore_env(const wchar_t *saved, int err_fd)
{
    /* The CRT treats an empty value as removal. Restore an originally empty
     * entry in the Win32 environment after updating the CRT copy. */
    int rc = _wputenv_s(k_held, saved ? saved : L"");
    if (rc != 0 || (saved && !saved[0])) {
        if (!SetEnvironmentVariableW(k_held, saved))
            cl_line(err_fd, k_prefix, "could not restore ZCL_CHECKOUT_LOCK_HELD");
    }
}

static int cl_publish(struct zcl_checkout_lock_hold *hold, HANDLE file, int err_fd)
{
    bool saved = cl_save_env(&hold->saved);
    if (!saved || _wputenv_s(k_held, L"1") != 0) {
        if (saved)
            cl_restore_env(hold->saved, err_fd);
        free(hold->saved);
        hold->saved = NULL;
        cl_unlock(file);
        cl_line(err_fd, k_prefix, "could not save or set ZCL_CHECKOUT_LOCK_HELD");
        return 2;
    }
    hold->handle = file;
    hold->active = 1;
    return 0;
}

static int cl_wait(HANDLE child, int err_fd)
{
    DWORD code;
    bool ok = WaitForSingleObject(child, INFINITE) == WAIT_OBJECT_0 &&
              GetExitCodeProcess(child, &code);
    (void)CloseHandle(child);
    if (!ok) {
        cl_line(err_fd, k_prefix, "could not read the wrapped command's exit status");
        return 2;
    }
    return (int)code;
}

/* MSYS also interprets unquoted apostrophes and wildcard characters when
 * launched by a native process. Quote every CRT token, extending the
 * platform encoder's quoting only for tokens it emits bare. */
static bool cl_append_arg(wchar_t *line, size_t *used, const char *arg)
{
    const char *const one[] = {arg, NULL};
    wchar_t *token = platform_process_windows_command_line(one);
    if (!token)
        return false;
    size_t len = wcslen(token);
    bool bare = token[0] != L'"';
    size_t trailing = 0;
    if (bare) {
        while (trailing < len && token[len - trailing - 1] == L'\\')
            trailing++;
    }
    size_t needed = len + (bare ? trailing + 2 : 0) + (*used != 0);
    if (needed >= 32767 - *used) {
        free(token);
        return false;
    }
    if (*used)
        line[(*used)++] = L' ';
    if (bare)
        line[(*used)++] = L'"';
    wmemcpy(line + *used, token, len);
    *used += len;
    if (bare) {
        wmemset(line + *used, L'\\', trailing);
        *used += trailing;
        line[(*used)++] = L'"';
    }
    free(token);
    return true;
}

static wchar_t *cl_command_line(const char *const *argv)
{
    wchar_t *line = zcl_malloc(32767 * sizeof(*line), "checkout-lock-command-line");
    if (!line)
        return NULL;
    size_t used = 0;
    for (size_t i = 0; argv[i]; i++) {
        if (!cl_append_arg(line, &used, argv[i])) {
            free(line);
            return NULL;
        }
    }
    line[used] = L'\0';
    return line;
}

static int cl_spawn(const char *const *argv, int err_fd)
{
    wchar_t *line = cl_command_line(argv);
    STARTUPINFOW startup = {.cb = sizeof(startup)};
    PROCESS_INFORMATION child;
    /* Inherit the calling make's environment, console and jobserver handles.
     * The lock file itself is opened with a noninheritable handle. */
    bool started = line &&
        CreateProcessW(NULL, line, NULL, NULL, TRUE, 0, NULL, NULL, &startup, &child);
    free(line);
    if (!started) {
        cl_line(err_fd, k_prefix, k_spawn_error);
        return 127;
    }
    (void)CloseHandle(child.hThread);
    return cl_wait(child.hProcess, err_fd);
}

#endif

int zcl_checkout_lock_enter(struct zcl_checkout_lock_hold *hold,
                            const char *mode, const char *lock_file,
                            int err_fd)
{
#if defined(_WIN32)
    HANDLE fd = INVALID_HANDLE_VALUE;
#else
    int fd = -1;
#endif
    int took;
    if (!hold)
        return 2;
    memset(hold, 0, sizeof(*hold));
#if !defined(_WIN32)
    hold->fd = -1;
#endif
    if (!mode || !mode[0] || !lock_file || !lock_file[0]) {
        cl_line(err_fd, k_prefix, k_usage);
        return 2;
    }
    if (!cl_mode_ok(mode)) {
        char buf[160];
        (void)snprintf(buf, sizeof buf, "unknown mode: %s", mode);
        cl_line(err_fd, k_prefix, buf);
        return 2;
    }
    if (cl_already())
        return 0;
    took = cl_take(mode, lock_file, err_fd, &fd);
    if (took != 0)
        return took;
    return cl_publish(hold, fd, err_fd);
}

void zcl_checkout_lock_leave(struct zcl_checkout_lock_hold *hold)
{
    if (!hold || !hold->active)
        return;
#if !defined(_WIN32)
    if (hold->saved)
        (void)setenv("ZCL_CHECKOUT_LOCK_HELD", hold->saved, 1);
    else
        (void)unsetenv("ZCL_CHECKOUT_LOCK_HELD");
    (void)flock(hold->fd, LOCK_UN);
    (void)close(hold->fd);
    hold->fd = -1;
#else
    cl_restore_env(hold->saved, -1);
    cl_unlock(hold->handle);
    hold->handle = NULL;
#endif
    free(hold->saved);
    hold->saved = NULL;
    hold->active = 0;
}

int zcl_checkout_lock_run(const char *mode, const char *lock_file,
                          const char *const *argv, int err_fd)
{
    struct zcl_checkout_lock_hold hold;
    int st;
    int rc;
    if (!argv || !argv[0]) {
        cl_line(err_fd, k_prefix, k_usage);
        return 2;
    }
    st = zcl_checkout_lock_enter(&hold, mode, lock_file, err_fd);
    if (st != 0)
        return st;
    rc = cl_spawn(argv, err_fd);
    zcl_checkout_lock_leave(&hold);
    return rc;
}
