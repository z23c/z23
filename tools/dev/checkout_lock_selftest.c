/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Prove the checkout lock defers a watcher, blocks a second
 *          foreground caller, nests without deadlock, and that the public
 *          test recipes take that lock before they build. */

#include "checkout_lock_selftest.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include "platform/process_lifecycle.h"
#include "platform/windows_path.h"
#define CLS_SHELL "sh.exe"
#define CLS_TOOL "build/bin/checkout-lock.exe"
typedef intptr_t cls_child;
#else
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define CLS_SHELL "/bin/sh"
#define CLS_TOOL "build/bin/checkout-lock"
typedef pid_t cls_child;
#endif

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define CLS_OUT 4096

static const char k_lock_phrase[] =
    "$(CHECKOUT_LOCK_TOOL) foreground \"$(CHECKOUT_LOCK)\"";

static const char k_fast_phrase[] =
    "$(CHECKOUT_LOCK_TOOL) $(CHECKOUT_LOCK_MODE) \"$(CHECKOUT_LOCK)\"";

static const char k_exact_build[] =
    "$(call ZCL_TEST_BUILD_NEEDS,$(TEST_PARALLEL_FAST_ACTIVE),--exact=$(EXACT_ONLY_MATCHED) $(T_FAST_EXACT_ARGS))";

static const char k_exact_run[] =
    "$(LINKED_TEST_ENV) $(TEST_PARALLEL_FAST_ACTIVE) --exact=$(EXACT_ONLY_MATCHED) $(T_FAST_EXACT_ARGS)";

static const char k_inner_phrase[] =
    "internal locked test goal requires the checkout lock";

struct cls_pair {
    const char *pub;
    const char *inner;
    const char *need;
};

static const struct cls_pair k_pairs[] = {
    {"test-parallel", "test-parallel-locked", "dev-package-verifier-ensure"},
    {"test-parallel-active", "test-parallel-active-locked", "dev-package-verifier-ensure"},
    {"test-parallel-fast-active", "test-parallel-fast-active-locked",
     "dev-package-verifier-ensure"},
    {"t", "t-locked", "dev-package-verifier-ensure"},
    {"t-fast", "t-fast-locked", "$(TEST_PARALLEL_FAST_CANDIDATE)"},
    {"t-fast-exact", "t-fast-exact-locked", "$(TEST_PARALLEL_FAST_CANDIDATE)"},
    {"test", "test-locked", "dev-package-verifier-ensure"},
    {"test-full", "test-full-locked", "test_zcl"},
    {"secure-release-regressions", "secure-release-regressions-locked",
     "dev-package-verifier-ensure"},
};

struct cls_job {
    char root[PATH_MAX];
    char tool[PATH_MAX];
    char work[PATH_MAX];
    char lock[PATH_MAX];
    char make_path[PATH_MAX];
    cls_child kids[4];
    int nkids;
    cls_child side;
};

static int cls_fail(const char *msg)
{
    fprintf(stderr, "checkout-lock-selftest: FAIL: %s\n"
                    "The checkout lock check did not pass. Review the detail above before retrying.\n", msg);
    return 1;
}

static int cls_fail2(const char *prefix, const char *detail)
{
    fprintf(stderr, "checkout-lock-selftest: FAIL: %s%s\n"
                    "The checkout lock check did not pass. Review the detail above before retrying.\n", prefix, detail);
    return 1;
}

static int cls_path(char *out, size_t cap, const char *root, const char *rel)
{
    size_t nr = strlen(root);
    size_t nl = strlen(rel);
    if (nr + nl + 2 > cap)
        return -1;
    memcpy(out, root, nr);
    out[nr] = '/';
    memcpy(out + nr + 1, rel, nl + 1);
    return 0;
}

static void cls_chomp(char *s)
{
    size_t n;
    if (s == NULL)
        return;
    n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r'))
        s[--n] = '\0';
}

#if defined(_WIN32)

static int cls_pause(int ms)
{
    Sleep((DWORD)ms);
    return 0;
}

static bool cls_child_running(cls_child child)
{
    return WaitForSingleObject((HANDLE)child, 0) == WAIT_TIMEOUT;
}

static int cls_reap(cls_child child)
{
    HANDLE process = (HANDLE)child;
    DWORD code = 125;
    if (WaitForSingleObject(process, 15000) == WAIT_OBJECT_0)
        (void)GetExitCodeProcess(process, &code);
    else if (TerminateProcess(process, 125))
        (void)WaitForSingleObject(process, INFINITE);
    CloseHandle(process);
    return (int)code;
}

static void cls_terminate(cls_child child)
{
    (void)TerminateProcess((HANDLE)child, 125);
}

static HANDLE cls_output(const struct cls_job *job, const char *name)
{
    char path[PATH_MAX];
    wchar_t wide[32768];
    SECURITY_ATTRIBUTES sa = {.nLength = sizeof(sa), .bInheritHandle = TRUE};
    if (cls_path(path, sizeof path, job->work, name) != 0 ||
        !platform_windows_wide_path(path, wide))
        return INVALID_HANDLE_VALUE;
    return CreateFileW(wide, GENERIC_WRITE, FILE_SHARE_READ, &sa, CREATE_ALWAYS,
                       FILE_ATTRIBUTE_NORMAL, NULL);
}

static cls_child cls_spawn_win(char *const argv[], STARTUPINFOW *startup)
{
    wchar_t *line = platform_process_windows_command_line((const char *const *)argv);
    PROCESS_INFORMATION child;
    bool ok = line && CreateProcessW(NULL, line, NULL, NULL, TRUE, 0, NULL,
                                     NULL, startup, &child);
    free(line);
    if (!ok)
        return -1;
    CloseHandle(child.hThread);
    return (cls_child)child.hProcess;
}

static cls_child cls_exec_bg(struct cls_job *job, char *const argv[],
                             const char *out_name, const char *err_name,
                             const char *held)
{
    /* cls_go clears the marker for the whole run. The inner make guard
     * refuses an absent marker just as it refuses the POSIX test's "0". */
    (void)held;
    STARTUPINFOW startup = {.cb = sizeof(startup)};
    if (!out_name)
        return cls_spawn_win(argv, &startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    startup.hStdOutput = cls_output(job, out_name);
    startup.hStdError = cls_output(job, err_name);
    cls_child child = -1;
    if (startup.hStdOutput != INVALID_HANDLE_VALUE &&
        startup.hStdError != INVALID_HANDLE_VALUE)
        child = cls_spawn_win(argv, &startup);
    if (startup.hStdOutput != INVALID_HANDLE_VALUE)
        CloseHandle(startup.hStdOutput);
    if (startup.hStdError != INVALID_HANDLE_VALUE)
        CloseHandle(startup.hStdError);
    return child;
}

#else

static int cls_pause(int ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) != 0) {
        if (errno != EINTR)
            return -1;
    }
    return 0;
}

static int cls_reap(cls_child pid)
{
    int code = 0;
    pid_t saw = -1;
    while (saw != pid) {
        saw = waitpid(pid, &code, 0);
        if (saw < 0 && errno == EINTR) {
            saw = -1;
            continue;
        }
        if (saw != pid)
            return 125;
    }
    if (WIFEXITED(code))
        return WEXITSTATUS(code);
    return WIFSIGNALED(code) ? 128 + WTERMSIG(code) : 125;
}

static bool cls_child_running(cls_child child)
{
    return kill(child, 0) == 0;
}

static void cls_terminate(cls_child child)
{
    kill(child, SIGTERM);
}

static cls_child cls_exec_bg(struct cls_job *job, char *const argv[],
                         const char *out_name, const char *err_name,
                         const char *held)
{
    char outp[PATH_MAX];
    char errp[PATH_MAX];
    pid_t child;
    if (!out_name) {
        child = fork();
        if (child == 0) {
            execvp(argv[0], argv);
            _exit(127);
        }
        return child;
    }
    if (cls_path(outp, sizeof outp, job->work, out_name) != 0)
        return -1;
    if (cls_path(errp, sizeof errp, job->work, err_name) != 0)
        return -1;
    unlink(outp);
    unlink(errp);
    child = fork();
    if (child < 0)
        return -1;
    if (child == 0) {
        int fo = open(outp, O_CREAT | O_TRUNC | O_WRONLY, 0600);
        int fe = open(errp, O_CREAT | O_TRUNC | O_WRONLY, 0600);
        if (fo < 0 || fe < 0)
            _exit(127);
        if (dup2(fo, STDOUT_FILENO) < 0 || dup2(fe, STDERR_FILENO) < 0)
            _exit(127);
        close(fo);
        close(fe);
        if (held != NULL)
            setenv("ZCL_CHECKOUT_LOCK_HELD", held, 1);
        execvp(argv[0], argv);
        _exit(127);
    }
    return child;
}
#endif

static FILE *cls_open(const char *path, const char *mode)
{
#if defined(_WIN32)
    wchar_t wide[32768];
    wchar_t wide_mode[4];
    if (!platform_windows_wide_path(path, wide) ||
        !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, mode, -1,
                             wide_mode, 4))
        return NULL;
    return _wfopen(wide, wide_mode);
#else
    return fopen(path, mode);
#endif
}

static bool cls_exists(const char *path)
{
#if defined(_WIN32)
    wchar_t wide[32768];
    return platform_windows_wide_path(path, wide) &&
           GetFileAttributesW(wide) != INVALID_FILE_ATTRIBUTES;
#else
    return access(path, F_OK) == 0;
#endif
}

static void cls_remove_file(const char *path)
{
#if defined(_WIN32)
    wchar_t wide[32768];
    if (platform_windows_wide_path(path, wide))
        DeleteFileW(wide);
#else
    unlink(path);
#endif
}

static int cls_remove_dir(const char *path)
{
#if defined(_WIN32)
    wchar_t wide[32768];
    if (platform_windows_wide_path(path, wide) && RemoveDirectoryW(wide))
        return 0;
    return -1;
#else
    return rmdir(path);
#endif
}

static void cls_load(const char *path, char *buf, size_t cap)
{
    FILE *fp = cls_open(path, "rb");
    size_t n = 0;
    if (fp) {
        n = fread(buf, 1, cap - 1, fp);
        fclose(fp);
    }
    buf[n] = '\0';
}

static int cls_exec(struct cls_job *job, char *const argv[], char *out, size_t oc,
                    char *err, size_t ec, const char *held)
{
    char outp[PATH_MAX];
    char errp[PATH_MAX];
    cls_child child;
    int rc;
    child = cls_exec_bg(job, argv, "child.out", "child.err", held);
    if (child < 0)
        return 127;
    rc = cls_reap(child);
    if (cls_path(outp, sizeof outp, job->work, "child.out") != 0)
        return 127;
    if (cls_path(errp, sizeof errp, job->work, "child.err") != 0)
        return 127;
    cls_load(outp, out, oc);
    cls_load(errp, err, ec);
    cls_chomp(out);
    return rc;
}

static int cls_tool(struct cls_job *job, const char *mode, char *const cmd[],
                    char *out, size_t oc, char *err, size_t ec)
{
    char *argv[16];
    int i = 0;
    int c = 0;
    argv[i++] = job->tool;
    argv[i++] = (char *)mode;
    argv[i++] = job->lock;
    argv[i++] = "--";
    while (cmd[c] != NULL && i + 1 < (int)(sizeof argv / sizeof argv[0]))
        argv[i++] = cmd[c++];
    argv[i] = NULL;
    if (cmd[c] != NULL)
        return 127;
    return cls_exec(job, argv, out, oc, err, ec, NULL);
}

static cls_child cls_bg(struct cls_job *job, char *const cmd[])
{
    char *argv[12];
    int i = 0;
    int c = 0;
    cls_child child;
    argv[i++] = job->tool;
    argv[i++] = "foreground";
    argv[i++] = job->lock;
    argv[i++] = "--";
    while (cmd[c] != NULL && i + 1 < (int)(sizeof argv / sizeof argv[0]))
        argv[i++] = cmd[c++];
    argv[i] = NULL;
    child = cls_exec_bg(job, argv, NULL, NULL, NULL);
    if (child < 0)
        return -1;
    if (job->nkids < (int)(sizeof job->kids / sizeof job->kids[0]))
        job->kids[job->nkids++] = child;
    return child;
}

static int cls_wait_kids(struct cls_job *job)
{
    int failed = 0;
    for (int i = 0; i < job->nkids; i++) {
        if (job->kids[i] > 1 && cls_reap(job->kids[i]) != 0)
            failed = 1;
        job->kids[i] = -1;
    }
    job->nkids = 0;
    return failed;
}

static void cls_stop(struct cls_job *job)
{
    int i;
    for (i = 0; i < job->nkids; i++) {
        if (job->kids[i] > 1)
            cls_terminate(job->kids[i]);
    }
    for (i = 0; i < job->nkids; i++) {
        if (job->kids[i] > 1)
            cls_reap(job->kids[i]);
        job->kids[i] = -1;
    }
    job->nkids = 0;
}

static int cls_scrub(struct cls_job *job)
{
    char path[PATH_MAX];
    static const char *names[] = {
        "child.out", "child.err", "fg-holding", "fg-release", "watcher-ran",
        "fg2-start", "fg2-done", "checkout.lock", "inner.out", "inner.err",
        NULL};
    int i;
    cls_stop(job);
    if (job->side > 1) {
        cls_terminate(job->side);
        cls_reap(job->side);
        job->side = -1;
    }
    if (!job->work[0])
        return 0;
    for (i = 0; names[i] != NULL; i++) {
        if (cls_path(path, sizeof path, job->work, names[i]) == 0)
            cls_remove_file(path);
    }
    return cls_remove_dir(job->work);
}

static int cls_marker(struct cls_job *job, const char *name, char *out, size_t cap)
{
    return cls_path(out, cap, job->work, name);
}

static int cls_wait_file(const char *path, cls_child holder)
{
    for (int attempt = 0; attempt < 1000; attempt++) {
        if (cls_exists(path))
            return 0;
        if (!cls_child_running(holder))
            return -1;
        if (cls_pause(10) != 0)
            return -1;
    }
    return -1;
}

static int cls_uncontended(struct cls_job *job)
{
    char out[CLS_OUT];
    char err[CLS_OUT];
    char *cmd[] = {CLS_SHELL, "-c", "echo uncontended", NULL};
    int rc = cls_tool(job, "watcher", cmd, out, sizeof out, err, sizeof err);
    if (rc != 0 || strcmp(out, "uncontended") != 0)
        return cls_fail("uncontended watcher call did not run the command");
    if (!cls_exists(job->lock))
        return cls_fail("uncontended watcher did not create the lockfile");
    return 0;
}

#if defined(_WIN32)
static int cls_argv(struct cls_job *job)
{
    char out[CLS_OUT];
    char err[CLS_OUT];
    char *cmd[] = {CLS_SHELL, "-c", "printf '[%s]' \"$@\"", "probe",
                   "", "two words\\", "say\\\"hello", "single'quote", "*",
                   "bare\\path", NULL};
    int rc = cls_tool(job, "foreground", cmd, out, sizeof out, err, sizeof err);
    if (rc != 0 || strcmp(out, "[][two words\\][say\\\"hello][single'quote][*][bare\\path]") != 0)
        return cls_fail2("wrapped MSYS command did not receive the original arguments: ", out);
    return 0;
}
#endif

static int cls_defer(struct cls_job *job)
{
    char hold[PATH_MAX];
    char release[PATH_MAX];
    char ran[PATH_MAX];
    char script[PATH_MAX * 2];
    char out[CLS_OUT];
    char err[CLS_OUT];
    char touch[PATH_MAX + 16];
    char *hold_cmd[4];
    char *watch_cmd[4];
    cls_child holder;
    int rc;
    int nw;
    if (cls_marker(job, "fg-holding", hold, sizeof hold) != 0)
        return cls_fail("foreground holder did not start");
    if (cls_marker(job, "fg-release", release, sizeof release) != 0)
        return cls_fail("foreground holder did not start");
    if (cls_marker(job, "watcher-ran", ran, sizeof ran) != 0)
        return cls_fail("foreground holder did not start");
    nw = snprintf(script, sizeof script,
                  ": > '%s'; i=0; while [ ! -e '%s' ]; do "
                  "[ \"$i\" -lt 1000 ] || exit 125; i=$((i+1)); sleep 0.01; done",
                  hold, release);
    if (nw < 0 || (size_t)nw >= sizeof script)
        return cls_fail("foreground holder did not start");
    hold_cmd[0] = CLS_SHELL;
    hold_cmd[1] = "-c";
    hold_cmd[2] = script;
    hold_cmd[3] = NULL;
    holder = cls_bg(job, hold_cmd);
    if (holder < 0)
        return cls_fail("foreground holder did not start");
    if (cls_wait_file(hold, holder) != 0)
        return cls_fail("foreground holder did not start");
    nw = snprintf(touch, sizeof touch, ": > '%s'", ran);
    if (nw < 0 || (size_t)nw >= sizeof touch)
        return cls_fail("watcher must defer with exit 99 under contention, got setup");
    watch_cmd[0] = CLS_SHELL;
    watch_cmd[1] = "-c";
    watch_cmd[2] = touch;
    watch_cmd[3] = NULL;
    rc = cls_tool(job, "watcher", watch_cmd, out, sizeof out, err, sizeof err);
    if (rc != 99) {
        fprintf(stderr,
                "checkout-lock-selftest: FAIL: watcher must defer with exit 99 under contention, got %d\n",
                rc);
        return 1;
    }
    if (cls_exists(ran))
        return cls_fail("watcher ran the wrapped command instead of deferring");
    if (strstr(err, "deferred: foreground build holds the lock") == NULL)
        return cls_fail2("watcher did not print the documented deferred status: ", err);
    return 0;
}

static int cls_second(struct cls_job *job)
{
    char start[PATH_MAX];
    char done[PATH_MAX];
    char release[PATH_MAX];
    char script[PATH_MAX * 2];
    char *cmd[4];
    cls_child second;
    int nw;
    FILE *fp;
    if (cls_marker(job, "fg2-start", start, sizeof start) != 0)
        return cls_fail("second foreground caller never ran after the holder released");
    if (cls_marker(job, "fg2-done", done, sizeof done) != 0)
        return cls_fail("second foreground caller never ran after the holder released");
    if (cls_marker(job, "fg-release", release, sizeof release) != 0)
        return cls_fail("second foreground caller never ran after the holder released");
    nw = snprintf(script, sizeof script, ": > '%s'; : > '%s'", start, done);
    if (nw < 0 || (size_t)nw >= sizeof script)
        return cls_fail("second foreground caller never ran after the holder released");
    cmd[0] = CLS_SHELL;
    cmd[1] = "-c";
    cmd[2] = script;
    cmd[3] = NULL;
    second = cls_bg(job, cmd);
    if (second < 0)
        return cls_fail("second foreground caller never ran after the holder released");
    if (cls_pause(200) != 0)
        return cls_fail("second foreground caller ran while the first still held the lock");
    if (!cls_child_running(second) || cls_exists(start))
        return cls_fail("second foreground caller ran while the first still held the lock");
    fp = cls_open(release, "w");
    if (!fp)
        return cls_fail("second foreground caller never ran after the holder released");
    fclose(fp);
    if (cls_wait_kids(job) != 0)
        return cls_fail("foreground holder or waiter did not exit successfully");
    if (!cls_exists(done))
        return cls_fail("second foreground caller never ran after the holder released");
    return 0;
}

static int cls_nested(struct cls_job *job)
{
    char script[PATH_MAX * 2];
    char out[CLS_OUT];
    char err[CLS_OUT];
    char *cmd[4];
    int nw;
    int rc;
    nw = snprintf(script, sizeof script, "'%s' foreground '%s' -- %s -c 'echo nested-ok'",
                  job->tool, job->lock, CLS_SHELL);
    if (nw < 0 || (size_t)nw >= sizeof script)
        return cls_fail("nested acquisition inside a held lock deadlocked or misbehaved");
    cmd[0] = CLS_SHELL;
    cmd[1] = "-c";
    cmd[2] = script;
    cmd[3] = NULL;
    rc = cls_tool(job, "foreground", cmd, out, sizeof out, err, sizeof err);
    if (rc != 0 || strcmp(out, "nested-ok") != 0)
        return cls_fail("nested acquisition inside a held lock deadlocked or misbehaved");
    return 0;
}

static int cls_release(struct cls_job *job)
{
    char out[CLS_OUT];
    char err[CLS_OUT];
    char *bad[] = {CLS_SHELL, "-c", "exit 3", NULL};
    char *missing[] = {"z23-checkout-lock-nonexistent-probe.exe", NULL};
    char *ok[] = {CLS_SHELL, "-c", "echo released-after-failure", NULL};
    int rc = cls_tool(job, "foreground", bad, out, sizeof out, err, sizeof err);
    if (rc != 3)
        return cls_fail("wrapped command did not propagate exit 3");
    rc = cls_tool(job, "foreground", missing, out, sizeof out, err, sizeof err);
    if (rc != 127)
        return cls_fail("missing command did not propagate exit 127");
    rc = cls_tool(job, "watcher", ok, out, sizeof out, err, sizeof err);
    if (rc != 0 || strcmp(out, "released-after-failure") != 0)
        return cls_fail("lock was not released after the wrapped command failed");
    return 0;
}

static int cls_append(char *dst, size_t cap, size_t *used, const char *src)
{
    size_t n = strlen(src);
    if (*used + n >= cap)
        return -1;
    memcpy(dst + *used, src, n);
    *used += n;
    dst[*used] = '\0';
    return 0;
}

static int cls_fast_ci(FILE *fp)
{
    char line[2048];
    char block[8192];
    size_t used = 0;
    int seen = 0;
    block[0] = '\0';
    rewind(fp);
    while (fgets(line, sizeof line, fp) != NULL) {
        if (!seen) {
            if (strncmp(line, "fast-ci agent-fast-ci:", 22) == 0)
                seen = 1;
            else
                continue;
        }
        if (cls_append(block, sizeof block, &used, line) != 0)
            return cls_fail("fast-ci source-wide proof is outside the checkout lock");
        if (seen && strncmp(line, "agent-plan:", 11) == 0)
            break;
    }
    if (!seen || strstr(block, k_fast_phrase) == NULL)
        return cls_fail("fast-ci source-wide proof is outside the checkout lock");
    return 0;
}

static int cls_find_exact(FILE *fp, const char *target, char *line, size_t cap)
{
    char want[160];
    int nw = snprintf(want, sizeof want, "%s:", target);
    if (nw < 0 || (size_t)nw >= sizeof want)
        return -1;
    rewind(fp);
    while (fgets(line, (int)cap, fp) != NULL) {
        cls_chomp(line);
        if (strcmp(line, want) == 0)
            return 0;
    }
    return -1;
}

static int cls_block(FILE *fp, const char *header, const char *inner)
{
    char chunk[16384];
    char line[2048];
    size_t used = 0;
    int i;
    const char *at;
    chunk[0] = '\0';
    if (cls_append(chunk, sizeof chunk, &used, header) != 0)
        return 0;
    if (cls_append(chunk, sizeof chunk, &used, "\n") != 0)
        return 0;
    for (i = 0; i < 7; i++) {
        if (fgets(line, sizeof line, fp) == NULL)
            break;
        if (cls_append(chunk, sizeof chunk, &used, line) != 0)
            return 0;
    }
    at = strstr(chunk, k_lock_phrase);
    if (at == NULL)
        return 0;
    return strstr(at, inner) != NULL;
}

static int cls_inner_need(FILE *fp, const char *inner, const char *need)
{
    char line[2048];
    char prefix[160];
    int nw = snprintf(prefix, sizeof prefix, "%s:", inner);
    if (nw < 0 || (size_t)nw >= sizeof prefix)
        return 0;
    rewind(fp);
    while (fgets(line, sizeof line, fp) != NULL) {
        cls_chomp(line);
        if (strncmp(line, prefix, strlen(prefix)) == 0)
            return strstr(line, need) != NULL;
    }
    return 0;
}

static int cls_one_pair(FILE *fp, const struct cls_pair *pair)
{
    char header[2048];
    if (cls_find_exact(fp, pair->pub, header, sizeof header) != 0)
        return cls_fail2(pair->pub, " has prerequisites outside the checkout lock");
    if (!cls_block(fp, header, pair->inner))
        return cls_fail2(pair->pub, " does not delegate construction under the checkout lock");
    if (!cls_inner_need(fp, pair->inner, pair->need)) {
        fprintf(stderr,
                "checkout-lock-selftest: FAIL: %s does not own required prerequisite %s\n",
                pair->inner, pair->need);
        return 1;
    }
    return 0;
}

static int cls_pairs(FILE *fp)
{
    size_t i;
    for (i = 0; i < sizeof k_pairs / sizeof k_pairs[0]; i++) {
        int rc = cls_one_pair(fp, &k_pairs[i]);
        if (rc != 0)
            return rc;
    }
    return 0;
}

static int cls_selected(FILE *fp, const char *target, const char *build,
                        const char *run)
{
    char line[2048];
    char block[16384];
    size_t used = 0;
    int seen = 0;
    block[0] = '\0';
    rewind(fp);
    while (fgets(line, sizeof line, fp) != NULL) {
        if (!seen) {
            size_t len = strlen(target);
            if (strncmp(line, target, len) != 0 || line[len] != ':')
                continue;
            seen = 1;
        }
        cls_chomp(line);
        if (line[0] == '\0')
            break;
        if (cls_append(block, sizeof block, &used, line) != 0)
            return cls_fail2(target, " selected-needs recipe is too long");
        if (cls_append(block, sizeof block, &used, "\n") != 0)
            return cls_fail2(target, " selected-needs recipe is too long");
    }
    const char *found = strstr(block, build);
    if (!seen || found == NULL || strstr(found, run) == NULL)
        return cls_fail2(target, " must build selected needs before running the same selection");
    return 0;
}

static int cls_inner_make_start(struct cls_job *job)
{
    char *argv[] = {
        "make", "-s", "-C", job->root, "-n", "t-fast-locked", "ONLY=build_fabric", NULL};
    cls_child child = cls_exec_bg(job, argv, "inner.out", "inner.err", "0");
    if (child < 0)
        return -1;
    job->side = child;
    return 0;
}

static int cls_inner_make_reap(struct cls_job *job, char *err, size_t ec)
{
    char errp[PATH_MAX];
    cls_child pid = job->side;
    int rc;
    job->side = -1;
    if (pid < 1)
        return 125;
    rc = cls_reap(pid);
    if (cls_path(errp, sizeof errp, job->work, "inner.err") != 0)
        return 125;
    cls_load(errp, err, ec);
    cls_chomp(err);
    return rc;
}

#if defined(_WIN32)
static int cls_temp(char work[PATH_MAX])
{
    wchar_t wide[32768];
    char tmp[PATH_MAX];
    char path[PATH_MAX];
    DWORD n = GetTempPathW(32768, wide);
    if (!n || n >= 32768 || !platform_windows_copy_utf8(wide, tmp, sizeof tmp))
        return -1;
    /* Exercise checkout-lock.exe and the marker files under a Unicode path. */
    for (unsigned attempt = 0; attempt < 100; attempt++) {
        int len = snprintf(path, sizeof path,
                           "%szcl-checkout-lock-selftest-%lu-%u-\xe6\xb5\x8b\xe8\xaf\x95",
                           tmp, (unsigned long)GetCurrentProcessId(), attempt);
        if (len < 0 || (size_t)len >= sizeof path ||
            !platform_windows_wide_path(path, wide))
            return -1;
        if (CreateDirectoryW(wide, NULL)) {
            for (int i = 0; i <= len; i++)
                work[i] = path[i] == '\\' ? '/' : path[i];
            return 0;
        }
        if (GetLastError() != ERROR_ALREADY_EXISTS)
            return -1;
    }
    return -1;
}
#else
static int cls_temp(char work[PATH_MAX])
{
    const char *tmp = getenv("TMPDIR");
    if (tmp == NULL || tmp[0] == '\0')
        tmp = "/tmp";
    char path[PATH_MAX];
    int n = snprintf(path, sizeof path, "%s/zcl-checkout-lock-selftest.XXXXXX", tmp);
    if (n < 0 || (size_t)n >= sizeof path || mkdtemp(path) == NULL)
        return -1;
    memcpy(work, path, (size_t)n + 1);
    return 0;
}
#endif

static int cls_prepare(struct cls_job *job, const char *repo)
{
    memset(job, 0, sizeof *job);
    job->side = -1;
    if (repo == NULL || repo[0] == '\0')
        return cls_fail("repo is required");
    if (snprintf(job->root, sizeof job->root, "%s", repo) >= (int)sizeof job->root)
        return cls_fail("repo is required");
    if (cls_path(job->tool, sizeof job->tool, job->root, CLS_TOOL) != 0)
        return cls_fail("checkout-lock is not executable");
#if defined(_WIN32)
    for (char *p = job->tool; *p; p++)
        if (*p == '\\')
            *p = '/';
    if (!cls_exists(job->tool))
#else
    if (access(job->tool, X_OK) != 0)
#endif
        return cls_fail("checkout-lock is not executable");
    if (cls_path(job->make_path, sizeof job->make_path, job->root, "Makefile") != 0)
        return cls_fail("fast-ci source-wide proof is outside the checkout lock");
    if (cls_temp(job->work) != 0)
        return cls_fail("foreground holder did not start");
    if (cls_path(job->lock, sizeof job->lock, job->work, "checkout.lock") != 0)
        return cls_fail("foreground holder did not start");
    return 0;
}

static int cls_makefile_checks(struct cls_job *job)
{
    FILE *fp;
    int rc;
    fp = cls_open(job->make_path, "r");
    if (fp == NULL)
        return cls_fail("fast-ci source-wide proof is outside the checkout lock");
    rc = cls_fast_ci(fp);
    if (rc == 0)
        rc = cls_pairs(fp);
    if (rc == 0)
        rc = cls_selected(fp, "t-fast-exact-locked", k_exact_build, k_exact_run);
    if (rc == 0)
        rc = cls_selected(fp, "t-fast-locked",
            "$(call ZCL_TEST_BUILD_NEEDS,$(TEST_PARALLEL_FAST_ACTIVE),--only=$(ONLY))",
            "$(LINKED_TEST_ENV) $(TEST_PARALLEL_FAST_ACTIVE) --only=$(ONLY)");
    fclose(fp);
    return rc;
}

static int cls_body(struct cls_job *job)
{
    char err[CLS_OUT];
    int rc;
    int src;
    if (cls_inner_make_start(job) != 0)
        return cls_fail("direct inner target unexpectedly ran unlocked");
    rc = cls_uncontended(job);
#if defined(_WIN32)
    if (rc == 0)
        rc = cls_argv(job);
#endif
    if (rc == 0)
        rc = cls_defer(job);
    if (rc == 0)
        rc = cls_second(job);
    if (rc == 0)
        rc = cls_nested(job);
    if (rc == 0)
        rc = cls_release(job);
    if (rc == 0)
        rc = cls_makefile_checks(job);
    if (rc != 0)
        return rc;
    src = cls_inner_make_reap(job, err, sizeof err);
    if (src == 0)
        return cls_fail("direct inner target unexpectedly ran unlocked");
    if (strstr(err, k_inner_phrase) == NULL)
        return cls_fail2("direct inner target did not report the lock invariant: ", err);
    return 0;
}

static int cls_run(const char *repo)
{
    struct cls_job job;
    int rc = cls_prepare(&job, repo);
    if (rc == 0)
        rc = cls_body(&job);
    if (cls_scrub(&job) != 0 && rc == 0)
        rc = cls_fail("could not remove the selftest lock and temporary files");
    if (rc == 0)
        printf("checkout-lock-selftest: PASS uncontended=true watcher_defers=true foreground_blocks=true nested_no_deadlock=true releases_on_failure=true fast_ci_serialized=true build_and_run_serialized=true inner_bypass_refused=true\n");
    return rc;
}

int zcl_checkout_lock_selftest(const char *repo)
{
#if defined(_WIN32)
    const wchar_t *key = L"ZCL_CHECKOUT_LOCK_HELD";
    wchar_t saved[32768];
    SetLastError(ERROR_SUCCESS);
    DWORD n = GetEnvironmentVariableW(key, saved, 32768);
    bool had = n || GetLastError() == ERROR_SUCCESS;
    if (n >= 32768 || !SetEnvironmentVariableW(key, NULL))
        return cls_fail("could not clear the inherited lock marker");
    int rc = cls_run(repo);
    if (had && !SetEnvironmentVariableW(key, saved))
        return cls_fail("could not restore the inherited lock marker");
    return rc;
#else
    char saved[32];
    const char *held = getenv("ZCL_CHECKOUT_LOCK_HELD");
    int had = held != NULL;
    int rc;
    saved[0] = '\0';
    if (had && strlen(held) + 1 <= sizeof saved)
        memcpy(saved, held, strlen(held) + 1);
    unsetenv("ZCL_CHECKOUT_LOCK_HELD");
    rc = cls_run(repo);
    if (had)
        setenv("ZCL_CHECKOUT_LOCK_HELD", saved, 1);
    return rc;
#endif
}
