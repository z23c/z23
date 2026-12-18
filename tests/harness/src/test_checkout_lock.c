/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Drives zcl_checkout_lock_run, the shipped checkout lock. A temporary
 * lock file is a real flock. The suite may itself be running with
 * ZCL_CHECKOUT_LOCK_HELD=1, so these cases clear that variable except
 * when the case is the already-held bypass.
 */

#include "test/test_core.h"
#include "test/windows_compat.h"

#include "checkout_lock.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <fcntl.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <unistd.h>
#else
#include "platform/windows_path.h"
#endif

#if !defined(_WIN32)
static char g_cl_saved_held[32];
static int g_cl_had_held;
static pid_t g_cl_holder = -1;

static void cl_env_clear(void)
{
    const char *cur = getenv("ZCL_CHECKOUT_LOCK_HELD");
    g_cl_had_held = cur && cur[0];
    g_cl_saved_held[0] = '\0';
    if (g_cl_had_held)
        (void)snprintf(g_cl_saved_held, sizeof g_cl_saved_held, "%s", cur);
    (void)unsetenv("ZCL_CHECKOUT_LOCK_HELD");
}

static void cl_env_restore(void)
{
    if (g_cl_had_held)
        (void)setenv("ZCL_CHECKOUT_LOCK_HELD", g_cl_saved_held, 1);
    else
        (void)unsetenv("ZCL_CHECKOUT_LOCK_HELD");
}

static void cl_holder_stop(void)
{
    if (g_cl_holder <= 0)
        return;
    (void)kill(g_cl_holder, SIGTERM);
    (void)waitpid(g_cl_holder, NULL, 0);
    g_cl_holder = -1;
    (void)alarm(0);
}

/* Child holds an exclusive flock and reports once it has it. */
static int cl_holder_start(const char *lock)
{
    int pipefd[2];
    char ready = 0;
    if (pipe(pipefd) != 0)
        return -1;
    g_cl_holder = fork();
    if (g_cl_holder < 0) {
        (void)close(pipefd[0]);
        (void)close(pipefd[1]);
        return -1;
    }
    if (g_cl_holder == 0) {
        int fd;
        (void)close(pipefd[0]);
        fd = open(lock, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        if (fd < 0 || flock(fd, LOCK_EX) != 0)
            _exit(1);
        ready = 1;
        if (write(pipefd[1], &ready, 1) != 1)
            _exit(1);
        (void)close(pipefd[1]);
        for (;;)
            pause();
    }
    (void)close(pipefd[1]);
    if (read(pipefd[0], &ready, 1) != 1)
        ready = 0;
    (void)close(pipefd[0]);
    return ready == 1 ? 0 : -1;
}

static int cl_capture(const char *mode, const char *lock,
                      const char *const *argv, char *err, size_t cap)
{
    int pipefd[2];
    int saved;
    int rc;
    ssize_t n;
    if (pipe(pipefd) != 0)
        return -1;
    saved = dup(STDERR_FILENO);
    if (saved < 0 || dup2(pipefd[1], STDERR_FILENO) < 0) {
        (void)close(pipefd[0]);
        (void)close(pipefd[1]);
        if (saved >= 0)
            (void)close(saved);
        return -1;
    }
    rc = zcl_checkout_lock_run(mode, lock, argv, -1);
    (void)dup2(saved, STDERR_FILENO);
    (void)close(saved);
    (void)close(pipefd[1]);
    n = read(pipefd[0], err, cap - 1);
    (void)close(pipefd[0]);
    if (n < 0)
        n = 0;
    err[n] = '\0';
    if (err[0])
        (void)fputs(err, stderr);
    return rc;
}

static int test_checkout_lock_cases(const char *root)
{
    int failures = 0;
    char lock[512];
    char marker[512];
    const char *exit0[] = {"/bin/sh", "-c", "exit 0", NULL};
    const char *exit3[] = {"/bin/sh", "-c", "exit 3", NULL};
    (void)snprintf(lock, sizeof lock, "%s/checkout.lock", root);
    (void)snprintf(marker, sizeof marker, "%s/ran", root);
    cl_env_clear();
    TEST("checkout lock: status, defer, usage, and the held bypass") {
        char err_a[256], err_b[256];
        char touch[640];
        const char *touch_argv[4];
        int rc_a, rc_b;
        (void)snprintf(touch, sizeof touch, "touch '%s'", marker);
        touch_argv[0] = "/bin/sh";
        touch_argv[1] = "-c";
        touch_argv[2] = touch;
        touch_argv[3] = NULL;
        rc_a = zcl_checkout_lock_run("foreground", lock, exit0, -1);
        rc_b = zcl_checkout_lock_run("foreground", lock, exit0, -1);
        ASSERT(rc_a == 0);
        ASSERT(rc_b == rc_a);
        rc_a = zcl_checkout_lock_run("foreground", lock, exit3, -1);
        rc_b = zcl_checkout_lock_run("foreground", lock, exit3, -1);
        ASSERT(rc_a == 3);
        ASSERT(rc_b == rc_a);
        (void)unlink(marker);
        rc_a = zcl_checkout_lock_run("watcher", lock, touch_argv, -1);
        ASSERT(rc_a == 0);
        ASSERT(access(marker, F_OK) == 0);
        (void)unlink(marker);
        ASSERT(cl_holder_start(lock) == 0);
        (void)alarm(5);
        rc_a = cl_capture("watcher", lock, touch_argv, err_a, sizeof err_a);
        rc_b = cl_capture("watcher", lock, touch_argv, err_b, sizeof err_b);
        (void)alarm(0);
        ASSERT(rc_a == 99);
        ASSERT(rc_b == rc_a);
        ASSERT(strcmp(err_a, err_b) == 0);
        ASSERT(strstr(err_a, "deferred: foreground build holds the lock") !=
               NULL);
        ASSERT(access(marker, F_OK) != 0);
        (void)setenv("ZCL_CHECKOUT_LOCK_HELD", "1", 1);
        (void)alarm(5);
        rc_a = zcl_checkout_lock_run("foreground", lock, exit0, -1);
        rc_b = zcl_checkout_lock_run("foreground", lock, exit0, -1);
        (void)alarm(0);
        (void)unsetenv("ZCL_CHECKOUT_LOCK_HELD");
        ASSERT(rc_a == 0);
        ASSERT(rc_b == rc_a);
        cl_holder_stop();
        rc_a = cl_capture("sideways", lock, exit0, err_a, sizeof err_a);
        rc_b = cl_capture("sideways", lock, exit0, err_b, sizeof err_b);
        ASSERT(rc_a == 2);
        ASSERT(rc_b == rc_a);
        ASSERT(strcmp(err_a, err_b) == 0);
        ASSERT(strncmp(err_a, "checkout-lock:", 14) == 0);
        rc_a = cl_capture("foreground", lock, NULL, err_a, sizeof err_a);
        rc_b = cl_capture("foreground", lock, NULL, err_b, sizeof err_b);
        ASSERT(rc_a == 2);
        ASSERT(rc_b == rc_a);
        ASSERT(strcmp(err_a, err_b) == 0);
        ASSERT(strncmp(err_a, "checkout-lock:", 14) == 0);
        PASS();
    } _test_next:;
    cl_holder_stop();
    cl_env_restore();
    return failures;
}
#else

static const wchar_t k_held[] = L"ZCL_CHECKOUT_LOCK_HELD";
static const char *const k_exit0[] = {"sh.exe", "-c", "exit 0", NULL};
static const char *const k_exit3[] = {"sh.exe", "-c", "exit 3", NULL};

static int cl_capture(const char *mode, const char *lock,
                      const char *const *argv, char *err, size_t cap)
{
    int fds[2];
    if (pipe(fds) != 0)
        return -1;
    int rc = zcl_checkout_lock_run(mode, lock, argv, fds[1]);
    close(fds[1]);
    int n = _read(fds[0], err, (unsigned)(cap - 1));
    close(fds[0]);
    if (n < 0)
        return -1;
    err[n] = '\0';
    return rc;
}

static int cl_invalid(const char *lock)
{
    int failures = 0;
    char err[256];
    TEST("checkout lock: missing command and invalid mode") {
        ASSERT(cl_capture("foreground", lock, NULL, err, sizeof err) == 2);
        ASSERT(strstr(err, "checkout-lock: usage:") == err);
        ASSERT(cl_capture("sideways", lock, k_exit0, err, sizeof err) == 2);
        ASSERT(strstr(err, "checkout-lock: unknown mode: sideways") == err);
        PASS();
    } _test_next:;
    return failures;
}

static int cl_run_and_restore(const char *lock)
{
    int failures = 0;
    wchar_t value[32];
    TEST("checkout lock: propagate child status and restore the lock marker") {
        ASSERT(SetEnvironmentVariableW(k_held, L"previous value"));
        ASSERT(zcl_checkout_lock_run("foreground", lock, k_exit3, -1) == 3);
        ASSERT(GetEnvironmentVariableW(k_held, value, 32) == 14);
        ASSERT(wcscmp(value, L"previous value") == 0);
        ASSERT(zcl_checkout_lock_run("watcher", lock, k_exit0, -1) == 0);
        ASSERT(SetEnvironmentVariableW(k_held, NULL));
        ASSERT(zcl_checkout_lock_run("watcher", lock, k_exit0, -1) == 0);
        ASSERT(GetEnvironmentVariableW(k_held, value, 32) == 0);
        ASSERT(GetLastError() == ERROR_ENVVAR_NOT_FOUND);
        ASSERT(SetEnvironmentVariableW(k_held, L""));
        ASSERT(zcl_checkout_lock_run("watcher", lock, k_exit0, -1) == 0);
        SetLastError(ERROR_SUCCESS);
        ASSERT(GetEnvironmentVariableW(k_held, value, 32) == 0);
        ASSERT(GetLastError() == ERROR_SUCCESS);
        PASS();
    } _test_next:;
    return failures;
}

static int cl_nested(const char *lock)
{
    int failures = 0;
    char err[256];
    struct zcl_checkout_lock_hold hold = {0};
    TEST("checkout lock: watcher defers and the held marker allows nesting") {
        ASSERT(zcl_checkout_lock_enter(&hold, "foreground", lock, -1) == 0);
        ASSERT(hold.active);
        ASSERT(SetEnvironmentVariableW(k_held, NULL));
        ASSERT(cl_capture("watcher", lock, k_exit3, err, sizeof err) == 99);
        ASSERT(strstr(err, "deferred: foreground build holds the lock") == err);
        ASSERT(SetEnvironmentVariableW(k_held, L"1"));
        ASSERT(zcl_checkout_lock_run("watcher", lock, k_exit3, -1) == 3);
        PASS();
    } _test_next:;
    zcl_checkout_lock_leave(&hold);
    return failures;
}

static int test_checkout_lock_cases(const char *root)
{
    char lock[512];
    wchar_t saved[32768];
    SetLastError(ERROR_SUCCESS);
    DWORD n = GetEnvironmentVariableW(k_held, saved, 32768);
    bool had = n || GetLastError() == ERROR_SUCCESS;
    int len = snprintf(lock, sizeof lock, "%s/checkout.lock", root);
    if (len < 0 || (size_t)len >= sizeof lock || n >= 32768 ||
        !SetEnvironmentVariableW(k_held, NULL))
        return 1;
    int failures = cl_invalid(lock);
    failures += cl_run_and_restore(lock);
    if (SetEnvironmentVariableW(k_held, NULL))
        failures += cl_nested(lock);
    else
        failures++;
    if (!SetEnvironmentVariableW(k_held, had ? saved : NULL))
        failures++;
    return failures;
}
#endif

int test_checkout_lock(void);
int test_checkout_lock(void)
{
    char root[512];
    int failures;
    test_make_tmpdir(root, sizeof root, "checkout_lock", "root");
    failures = test_checkout_lock_cases(root);
    (void)test_rm_rf_recursive(root);
    if (failures == 0)
        printf("test_checkout_lock: all passed\n");
    else
        printf("test_checkout_lock: %d FAILED\n", failures);
    return failures;
}
