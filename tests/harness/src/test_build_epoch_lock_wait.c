/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Drives zcl_build_epoch_flock_bounded. A child that locks an inherited
 * descriptor and exits must leave the lock held for the parent. A second
 * open of the same file must not acquire it until the parent closes. */

#include "test/windows_compat.h"
#include "test/test_core.h"

#include "build_epoch_lock_wait.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/file.h>
#include <sys/wait.h>
#endif
#include <unistd.h>

static char g_bel_saved[64];
static int g_bel_had;

#define main bel_cli_main
#include "../../../tools/dev/build_epoch_lock_wait_main.c"
#undef main

/* This CLI harness is not a semantic leaf: it also exercises the standalone
 * fleet observer without adding source includes to test_fleet_observe.c. */
#define main fo_cli_main
#include "../../../tools/dev/fleet_observe_main.c"
#undef main

static int test_fleet_observe_days(void)
{
    int failures = 0;
    char ledger[PATH_MAX] = "", output[PATH_MAX] = "";
    const char *bad[] = {"10abc", "-1", "+1", " 1", "\t1", "1\n", "", "0",
        "2147483648", "999999999999999999999999999999"};
    TEST("fleet observe refuses malformed days before writing output") {
        char ledger_arg[PATH_MAX + 16], output_arg[PATH_MAX + 16], days[128];
        int fd = test_mkstemp(ledger, sizeof ledger, "fo_cli_ledger");
        ASSERT(fd >= 0);
        /* An empty ledger is valid and keeps this CLI test independent of
         * observation classification; malformed days must still refuse. */
        ASSERT_EQ(close(fd), 0);
        fd = test_mkstemp(output, sizeof output, "fo_cli_output");
        ASSERT(fd >= 0);
        ASSERT_EQ(close(fd), 0);
        ASSERT_EQ(unlink(output), 0);
        snprintf(ledger_arg, sizeof ledger_arg, "--ledger=%s", ledger);
        snprintf(output_arg, sizeof output_arg, "--out=%s", output);
        char *args[] = {"z23-fleet-observe", ledger_arg, output_arg, days, NULL};
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            snprintf(days, sizeof days, "--days=%s", bad[i]);
            ASSERT_EQ(fo_cli_main(4, args), 2);
            ASSERT_EQ(access(output, F_OK), -1);
        }
        snprintf(days, sizeof days, "--days=%d", INT_MAX);
        errno = ERANGE;
        ASSERT_EQ(fo_cli_main(4, args), 0);
        ASSERT_EQ(access(output, F_OK), 0);
        PASS();
    } _test_next:;
    if (ledger[0]) (void)unlink(ledger);
    if (output[0]) (void)unlink(output);
    return failures;
}

#if defined(__linux__) || defined(__APPLE__)
static int test_bel_lease_numbers(void)
{
    int failures = 0;
    const char *bad[] = {"10abc", "-1", "+1", " 1", "\t1", "0",
        "2147483648", "999999999999999999999999999999"};
    TEST("epoch lease PID requires an exact positive int32 decimal") {
        char lease[128];
        long pid;
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            snprintf(lease, sizeof lease, "pid=%s\nstart=abcd\n", bad[i]);
            ASSERT(!lease_pid(lease, (ssize_t)strlen(lease), &pid));
        }
        const char valid[] = "pid=2147483647\nstart=abcd\n";
        errno = ERANGE;
        ASSERT(lease_pid(valid, sizeof valid - 1, &pid));
        ASSERT_EQ(pid, INT32_MAX);
        PASS();
    } _test_next:;
    return failures;
}
#endif

static int test_bel_fd_numbers(const char *root)
{
    int failures = 0, fd = -1;
    char lock[512], number[128];
    const char *bad[] = {"-1", "+%d", " %d", "%dabc",
        "2147483648", "999999999999999999999999999999"};
    TEST("epoch CLI rejects malformed descriptor text") {
        snprintf(lock, sizeof lock, "%s/fd-numbers.lock", root);
        fd = open(lock, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        ASSERT(fd >= 0);
        char *args[] = {"build-epoch-lock-wait", "fixture", number, lock, "kind", NULL};
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            snprintf(number, sizeof number, bad[i], fd);
            ASSERT_EQ(bel_cli_main(5, args), 1);
        }
        snprintf(number, sizeof number, "%d", fd);
        errno = ERANGE;
        ASSERT_EQ(bel_cli_main(5, args), 0);
        PASS();
    } _test_next:;
    if (fd >= 0) (void)close(fd);
    return failures;
}

#if !defined(_WIN32)
static pid_t g_bel_holder = -1;

static void bel_holder_stop(void)
{
    if (g_bel_holder <= 0)
        return;
    (void)kill(g_bel_holder, SIGTERM);
    (void)waitpid(g_bel_holder, NULL, 0);
    g_bel_holder = -1;
}
#endif

static void bel_env_clear(void)
{
    const char *cur = getenv("ZCL_BUILD_EPOCH_LOCK_TIMEOUT");
    g_bel_had = cur != NULL;
    g_bel_saved[0] = '\0';
    if (cur)
        (void)snprintf(g_bel_saved, sizeof g_bel_saved, "%s", cur);
    (void)unsetenv("ZCL_BUILD_EPOCH_LOCK_TIMEOUT");
}

static void bel_env_restore(void)
{
    if (g_bel_had)
        (void)setenv("ZCL_BUILD_EPOCH_LOCK_TIMEOUT", g_bel_saved, 1);
    else
        (void)unsetenv("ZCL_BUILD_EPOCH_LOCK_TIMEOUT");
}

static int bel_capture(const char *tag, int fd, const char *lock,
                       const char *kind, char *err, size_t cap)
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
    rc = zcl_build_epoch_flock_bounded(tag, fd, lock, kind, -1);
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

#if !defined(_WIN32)
/* 0 when a different open cannot take the lock. */
static int bel_other_blocked(const char *lock)
{
    pid_t pid = fork();
    int st = 0;
    if (pid < 0)
        return -1;
    if (pid == 0) {
        int fd = open(lock, O_RDWR | O_CLOEXEC);
        int rc = fd < 0 ? 0 : flock(fd, LOCK_EX | LOCK_NB);
        _exit(rc == 0 ? 0 : 1);
    }
    if (waitpid(pid, &st, 0) < 0)
        return -1;
    return WIFEXITED(st) && WEXITSTATUS(st) == 1;
}
#endif

static int test_build_epoch_lock_wait_numbers(const char *root)
{
    static const char *bad[] = {
        "garbage", "-1", "+1", " 1", "1 ", "1x", "01", "0",
        "2147483648", "4294967297", "999999999999999999999999999999"
    };
    int failures = 0, fd = -1;
    char lock[512], err[1024], limit[32];
    (void)snprintf(lock, sizeof lock, "%s/numbers.lock", root);
    (void)snprintf(limit, sizeof limit, "%d", INT_MAX);
    bel_env_clear();
    TEST("epoch timeout rejects malformed and overflowing decimals") {
        fd = open(lock, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        ASSERT(fd >= 0);
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            ASSERT(setenv("ZCL_BUILD_EPOCH_LOCK_TIMEOUT", bad[i], 1) == 0);
            ASSERT_EQ(bel_capture("numbers", fd, lock, "kind", err, sizeof err), 1);
            ASSERT(strstr(err, "invalid ZCL_BUILD_EPOCH_LOCK_TIMEOUT=") != NULL);
        }
        ASSERT(setenv("ZCL_BUILD_EPOCH_LOCK_TIMEOUT", "1", 1) == 0);
        ASSERT_EQ(bel_capture("numbers", fd, lock, "kind", err, sizeof err), 0);
        ASSERT(setenv("ZCL_BUILD_EPOCH_LOCK_TIMEOUT", limit, 1) == 0);
        ASSERT_EQ(bel_capture("numbers", fd, lock, "kind", err, sizeof err), 0);
        PASS();
    } _test_next:;
    if (fd >= 0)
        (void)close(fd);
    bel_env_restore();
    return failures;
}

#if !defined(_WIN32)
static int test_build_epoch_lock_wait_cases(const char *root)
{
    int failures = 0;
    char lock[512];
    (void)snprintf(lock, sizeof lock, "%s/epoch.lock", root);
    bel_env_clear();
    TEST("epoch lock: held across return, timeout names the holder, "
         "invalid timeout is stable") {
        char err_a[1024], err_b[1024];
        char pid_text[32];
        int fd;
        int rc_a, rc_b;
        pid_t holder;
        fd = open(lock, O_RDWR | O_CREAT, 0600);
        ASSERT(fd >= 0);
        holder = fork();
        ASSERT(holder >= 0);
        if (holder == 0) {
            int rc = zcl_build_epoch_flock_bounded("child", fd, lock, "kind",
                                                   STDERR_FILENO);
            _exit(rc == 0 ? 0 : 2);
        }
        {
            int st = 0;
            ASSERT(waitpid(holder, &st, 0) > 0);
            ASSERT(WIFEXITED(st) && WEXITSTATUS(st) == 0);
        }
        ASSERT(bel_other_blocked(lock) == 1);
        ASSERT(flock(fd, LOCK_UN) == 0);
        (void)close(fd);
        ASSERT(bel_other_blocked(lock) == 0);
        fd = open(lock, O_RDWR | O_CLOEXEC);
        ASSERT(fd >= 0);
        ASSERT(zcl_build_epoch_flock_bounded("live", fd, lock, "kind",
                                             STDERR_FILENO) == 0);
        ASSERT(bel_other_blocked(lock) == 1);
        (void)setenv("ZCL_BUILD_EPOCH_LOCK_TIMEOUT", "0", 1);
        rc_a = bel_capture("epoch", fd, lock, "kind", err_a, sizeof err_a);
        rc_b = bel_capture("epoch", fd, lock, "kind", err_b, sizeof err_b);
        ASSERT(rc_a == 1);
        ASSERT(rc_b == rc_a);
        ASSERT(strcmp(err_a, err_b) == 0);
        ASSERT(strstr(err_a,
                      "invalid ZCL_BUILD_EPOCH_LOCK_TIMEOUT=0 (must be a "
                      "positive integer number of seconds)") != NULL);
        (void)flock(fd, LOCK_UN);
        (void)close(fd);
        {
            int readyfd[2];
            char ready = 0;
            ASSERT(pipe(readyfd) == 0);
            holder = fork();
            ASSERT(holder >= 0);
            if (holder == 0) {
                int held = open(lock, O_RDWR | O_CLOEXEC);
                (void)close(readyfd[0]);
                if (held < 0 || flock(held, LOCK_EX) != 0)
                    _exit(2);
                ready = 1;
                if (write(readyfd[1], &ready, 1) != 1)
                    _exit(2);
                for (;;)
                    pause();
            }
            g_bel_holder = holder;
            (void)close(readyfd[1]);
            ASSERT(read(readyfd[0], &ready, 1) == 1);
            (void)close(readyfd[0]);
        }
        (void)snprintf(pid_text, sizeof pid_text, "%ld", (long)holder);
        (void)setenv("ZCL_BUILD_EPOCH_LOCK_TIMEOUT", "1", 1);
        fd = open(lock, O_RDWR | O_CLOEXEC);
        ASSERT(fd >= 0);
        rc_a = bel_capture("epoch-wait", fd, lock, "epoch admission", err_a,
                           sizeof err_a);
        bel_holder_stop();
        (void)close(fd);
        ASSERT(rc_a == 1);
        ASSERT(strstr(err_a, "timed out after 1s waiting for exclusive "
                             "epoch admission lock ") != NULL);
        ASSERT(strstr(err_a, pid_text) != NULL);
        PASS();
    } _test_next:;
    bel_holder_stop();
    bel_env_restore();
    return failures;
}

static int test_build_epoch_lock_wait_relative(const char *root)
{
    int failures = 0;
    int cwd = -1, fd = -1, readyfd[2] = {-1, -1};
    char err[1024], pid_text[32], ready = 0;
    pid_t holder;
    bel_env_clear();
    TEST("epoch lock: relative path names the holder") {
        cwd = open(".", O_RDONLY | O_CLOEXEC);
        ASSERT(cwd >= 0);
        ASSERT(chdir(root) == 0);
        ASSERT(pipe(readyfd) == 0);
        holder = fork();
        ASSERT(holder >= 0);
        if (holder == 0) {
            int held = open("epoch.lock", O_RDWR | O_CREAT | O_CLOEXEC, 0600);
            (void)close(readyfd[0]);
            if (held < 0 || flock(held, LOCK_EX) != 0)
                _exit(2);
            ready = 1;
            if (write(readyfd[1], &ready, 1) != 1)
                _exit(2);
            for (;;)
                pause();
        }
        g_bel_holder = holder;
        (void)close(readyfd[1]);
        readyfd[1] = -1;
        ASSERT(read(readyfd[0], &ready, 1) == 1);
        (void)snprintf(pid_text, sizeof pid_text, "%ld", (long)holder);
        (void)setenv("ZCL_BUILD_EPOCH_LOCK_TIMEOUT", "1", 1);
        fd = open("epoch.lock", O_RDWR | O_CLOEXEC);
        ASSERT(fd >= 0);
        ASSERT(bel_capture("epoch-wait", fd, "epoch.lock", "epoch admission",
                           err, sizeof err) == 1);
        ASSERT(strstr(err, "lock epoch.lock (held by pid(s): ") != NULL);
        ASSERT(strstr(err, pid_text) != NULL);
        ASSERT(strstr(err, "unknown") == NULL);
        PASS();
    } _test_next:;
    bel_holder_stop();
    if (fd >= 0)
        (void)close(fd);
    if (readyfd[0] >= 0)
        (void)close(readyfd[0]);
    if (readyfd[1] >= 0)
        (void)close(readyfd[1]);
    if (cwd >= 0) {
        if (fchdir(cwd) != 0) {
            (void)fprintf(stderr, "failed to restore cwd: %s\n", strerror(errno));
            failures++;
        }
        (void)close(cwd);
    }
    bel_env_restore();
    return failures;
}
#endif

#if defined(__linux__)
static int test_build_epoch_lock_wait_deleted(const char *root)
{
    int failures = 0, readyfd[2] = {-1, -1}, fd = -1, held = -1;
    char lock[512], backup[512], proc[128], target[1024];
    char err[1024], pid_text[32];
    pid_t holder;
    ssize_t n;
    (void)snprintf(lock, sizeof lock, "%s/deleted.lock", root);
    (void)snprintf(backup, sizeof backup, "%s/deleted.backup", root);
    bel_env_clear();
    TEST("epoch lock: deleted target requires matching inode") {
        fd = open(lock, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        ASSERT(fd >= 0);
        ASSERT(link(lock, backup) == 0);
        ASSERT(pipe(readyfd) == 0);
        holder = fork();
        ASSERT(holder >= 0);
        if (holder == 0) {
            held = open(lock, O_RDWR | O_CLOEXEC);
            (void)close(readyfd[0]);
            if (held < 0 || flock(held, LOCK_EX) != 0 ||
                write(readyfd[1], &held, sizeof held) != sizeof held)
                _exit(2);
            for (;;)
                pause();
        }
        g_bel_holder = holder;
        (void)close(readyfd[1]);
        readyfd[1] = -1;
        ASSERT(read(readyfd[0], &held, sizeof held) == sizeof held);
        ASSERT(unlink(lock) == 0);
        ASSERT(link(backup, lock) == 0);
        (void)snprintf(proc, sizeof proc, "/proc/%ld/fd/%d", (long)holder, held);
        n = readlink(proc, target, sizeof target - 1);
        ASSERT(n > 0 && (size_t)n < sizeof target - 1);
        target[n] = '\0';
        ASSERT(strstr(target, " (deleted)") != NULL);
        (void)snprintf(pid_text, sizeof pid_text, "%ld", (long)holder);
        (void)setenv("ZCL_BUILD_EPOCH_LOCK_TIMEOUT", "1", 1);
        ASSERT(bel_capture("epoch-wait", fd, lock, "epoch admission", err,
                           sizeof err) == 1);
        ASSERT(strstr(err, pid_text) != NULL);
        ASSERT(unlink(lock) == 0);
        { int replacement = open(lock, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
          ASSERT(replacement >= 0); (void)close(replacement); }
        ASSERT(bel_capture("epoch-wait", fd, lock, "epoch admission", err,
                           sizeof err) == 1);
        ASSERT(strstr(err, "unknown (no matching open file descriptor found)") != NULL);
        PASS();
    } _test_next:;
    bel_holder_stop();
    if (fd >= 0) (void)close(fd);
    if (readyfd[0] >= 0) (void)close(readyfd[0]);
    if (readyfd[1] >= 0) (void)close(readyfd[1]);
    bel_env_restore();
    return failures;
}

static int test_build_epoch_lock_wait_suffix(const char *root)
{
    int failures = 0, readyfd[2] = {-1, -1}, fd = -1;
    char lock[512], other[512], err[1024], ready = 0;
    pid_t holder;
    (void)snprintf(lock, sizeof lock, "%s/suffix.lock", root);
    (void)snprintf(other, sizeof other, "%s/suffix.lock (deleted)x", root);
    bel_env_clear();
    TEST("epoch lock: similar suffix does not name holder") {
        fd = open(lock, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        ASSERT(fd >= 0);
        ASSERT(link(lock, other) == 0);
        ASSERT(pipe(readyfd) == 0);
        holder = fork();
        ASSERT(holder >= 0);
        if (holder == 0) {
            int held;
            (void)close(fd);
            (void)close(readyfd[0]);
            held = open(other, O_RDWR | O_CLOEXEC);
            if (held < 0 || flock(held, LOCK_EX) != 0 ||
                write(readyfd[1], "x", 1) != 1)
                _exit(2);
            for (;;)
                pause();
        }
        g_bel_holder = holder;
        (void)close(readyfd[1]);
        readyfd[1] = -1;
        ASSERT(read(readyfd[0], &ready, 1) == 1);
        (void)setenv("ZCL_BUILD_EPOCH_LOCK_TIMEOUT", "1", 1);
        ASSERT(bel_capture("epoch-wait", fd, lock, "epoch admission", err,
                           sizeof err) == 1);
        ASSERT(strstr(err, "unknown (no matching open file descriptor found)") != NULL);
        PASS();
    } _test_next:;
    bel_holder_stop();
    if (fd >= 0) (void)close(fd);
    if (readyfd[0] >= 0) (void)close(readyfd[0]);
    if (readyfd[1] >= 0) (void)close(readyfd[1]);
    bel_env_restore();
    return failures;
}
#endif

int test_build_epoch_lock_wait(void);
int test_build_epoch_lock_wait(void)
{
    char root[512];
    int failures;
    test_make_tmpdir(root, sizeof root, "epoch_lock", "root");
#if !defined(_WIN32)
    failures = test_build_epoch_lock_wait_cases(root);
#else
    failures = 0;
#endif
    failures += test_build_epoch_lock_wait_numbers(root);
#if defined(__linux__) || defined(__APPLE__)
    failures += test_bel_lease_numbers();
#endif
    failures += test_bel_fd_numbers(root);
    failures += test_fleet_observe_days();
#if !defined(_WIN32)
    failures += test_build_epoch_lock_wait_relative(root);
#endif
#if defined(__linux__)
    failures += test_build_epoch_lock_wait_deleted(root);
    failures += test_build_epoch_lock_wait_suffix(root);
#endif
    (void)test_rm_rf_recursive(root);
    if (failures == 0)
        printf("test_build_epoch_lock_wait: all passed\n");
    else
        printf("test_build_epoch_lock_wait: %d FAILED\n", failures);
    return failures;
}
