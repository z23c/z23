/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: process spawn for the lib module link graph: runs nm over a
 * batch of objects and hands each output line to a callback, reporting
 * every pipe, fork, read, wait and signal failure distinctly so the gate
 * can fail closed (see gate_lib_module_order_graph.c).
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#if defined(_WIN32)
#include <limits.h>
#include "base/safe_alloc.h"
#include "lintc_read_regular.h"
#include "platform/directory_transaction.h"
#include "platform/path_compat.h"
#include "platform/positioned_file.h"
#include "platform/process_lifecycle.h"
#else
#include <sys/wait.h>
#include <unistd.h>
#endif
#include "gate_lib_module_order_priv.h"

static const char k_lmo_gate[] = "check_lib_module_order";

#if defined(_WIN32)
/* One bounded batch. Only the operator's explicit NM image is eligible.
 * Don't search PATH, accept drive-relative spellings or silently run a
 * different executable after a lossy narrow environment conversion. */
enum { LMO_NM_BYTES = 32 * 1024 * 1024, LMO_NM_MS = 30000 };

static int lmo_refuse(const char *why)
{
    fprintf(stderr, "%s: nm %s\n", k_lmo_gate, why);
    return LMO_CAP_FAIL;
}

static bool lmo_nm_tool(const char *path)
{
    if (!path || !platform_path_drive_absolute(path) ||
        !lint_path_spelling_ok(path) || strpbrk(path + 2, ":\"\r\n"))
        return false;
    wchar_t configured[32768], supplied[32768];
    DWORD n = GetEnvironmentVariableW(L"NM", configured, 32768);
    return n && n < 32768 &&
           MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1,
                               supplied, 32768) && !wcscmp(configured, supplied);
}

static bool lmo_nm_args(char *const argv[])
{
    if (!argv || !lmo_nm_tool(argv[0]) ||
        !argv[1] || strcmp(argv[1], "-A") || !argv[2] || strcmp(argv[2], "-g") ||
        !argv[3] || strcmp(argv[3], "--") || !argv[4])
        return false;
    /* Binutils expands response files before processing the -- separator. */
    for (size_t i = 4; argv[i]; ++i)
        if (!argv[i][0] || argv[i][0] == '@' || strpbrk(argv[i], "\"\r\n"))
            return false;
    return true;
}

static bool lmo_nm_incomplete(const struct platform_process_capture_result *r,
                              const struct platform_process_evidence *e)
{
    return r->timed_out || r->output_truncated || !r->job.valid ||
           !e->stdout_complete || !e->stderr_complete ||
           e->stdout_observed > LMO_NM_BYTES || r->exit_code > INT_MAX;
}

/* Deliver mutable lines only after both pipes and the owned job have
 * drained. Preserve a final unterminated line. A warning on exit zero
 * (in particular, an unavailable LTO plugin) cannot certify a graph. */
static int lmo_nm_deliver(char *out, const struct platform_process_capture_result *r,
                          const struct platform_process_evidence *e,
                          int (*cb)(void *, char *), void *ctx)
{
    if (lmo_nm_incomplete(r, e))
        return lmo_refuse("capture incomplete or abnormal");
    if (!r->exit_code && e->stderr_observed)
        return lmo_refuse("emitted diagnostics; verify the object format and LTO plugin");
    size_t n = (size_t)e->stdout_observed;
    if (memchr(out, '\0', n))
        return lmo_refuse("output contains NUL");
    out[n] = '\0';
    for (char *p = out; p < out + n;) {
        char *lf = memchr(p, '\n', (size_t)(out + n - p));
        if (lf) {
            *lf = '\0';
            if (lf > p && lf[-1] == '\r') lf[-1] = '\0';
        }
        if (cb(ctx, p))
            return lmo_refuse("line rejected by graph reader");
        if (!lf) break;
        p = lf + 1;
    }
    return (int)r->exit_code;
}

static int lmo_nm_stream_windows(char *const argv[], int (*cb)(void *, char *), void *ctx)
{
    if (!cb || !lmo_nm_args(argv))
        return lmo_refuse("requires an explicit absolute NM and object arguments");

    /* The path pin denies replacement of every component. Keep the separate
     * no-follow reader open through capture to deny writes to the image. */
    struct platform_directory_path_pin pin = {0};
    if (!platform_directory_path_pin_observe_file(argv[0], &pin))
        return lmo_refuse("cannot pin executable");
    FILE *lock = lintc_read_regular(argv[0]);
    struct platform_positioned_file image;
    platform_positioned_file_init(&image);
    bool valid = lock && platform_positioned_file_open(&image, argv[0]) &&
                 platform_positioned_file_is_executable(&image);
    platform_positioned_file_close(&image);

    static const char *const env[] = { "LANG=C", "LC_ALL=C", "MSYS=noglob", NULL };
    struct platform_process_options options = {
        .image = argv[0], .argv = (const char *const *)argv, .env = env
    };
    struct platform_process_capture_result result = {0};
    struct platform_process_evidence evidence = {0};
    char *out = valid ? zcl_malloc(LMO_NM_BYTES + 1, "lint-nm-output") : NULL;
    bool ok = out && platform_process_capture_evidence(
        &options, out, LMO_NM_BYTES + 1, LMO_NM_MS, &result, &evidence);
    if (lock && fclose(lock)) ok = false;
    platform_directory_path_pin_close(&pin);
    int rc = ok ? lmo_nm_deliver(out, &result, &evidence, cb, ctx)
                : lmo_refuse("cannot verify image or capture output");
    free(out);
    return rc;
}
#else
/* Child side: stdout to wfd, stderr to /dev/null, then exec. */
static void lmo_child(char *const argv[], int rfd, int wfd)
{
    close(rfd);
    dup2(wfd, 1);
    close(wfd);
    int dn = open("/dev/null", O_WRONLY);
    if (dn >= 0) {
        dup2(dn, 2);
        close(dn);
    }
    execvp(argv[0], argv);
    _exit(127);
}

/* Waits for pid, retrying EINTR. 0 and *st filled, or -1. */
static int lmo_reap(pid_t pid, int *st)
{
    pid_t w;
    do {
        w = waitpid(pid, st, 0);
    } while (w < 0 && errno == EINTR);
    return w == pid ? 0 : -1;
}

/* Feeds every line of f (newline stripped) to cb. Keeps draining after a
 * callback refusal so the child never blocks on a full pipe. */
static int lmo_lines(FILE *f, int (*cb)(void *, char *), void *ctx)
{
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    int bad = 0;
    while ((n = getline(&line, &cap, f)) >= 0) {
        if (n > 0 && line[n - 1] == '\n')
            line[n - 1] = '\0';
        if (!bad && cb(ctx, line) != 0)
            bad = 1;
    }
    int rerr = ferror(f);
    free(line);
    return bad || rerr ? LMO_CAP_FAIL : 0;
}

/* fork+execvp argv with stderr discarded; each stdout line goes to cb. A
 * non-zero cb return stops the processing and fails the call. Returns the
 * child's exit status (>= 0), or LMO_CAP_FAIL (pipe, fork, read, wait,
 * abnormal exit or callback refusal: message printed). */
#endif

int lmo_nm_stream(char *const argv[], int (*cb)(void *ctx, char *line),
                  void *ctx)
{
#if defined(_WIN32)
    return lmo_nm_stream_windows(argv, cb, ctx);
#else
    int pfd[2];
    if (pipe(pfd) != 0) {
        fprintf(stderr, "%s: pipe failed\n", k_lmo_gate);
        return LMO_CAP_FAIL;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        fprintf(stderr, "%s: fork failed\n", k_lmo_gate);
        return LMO_CAP_FAIL;
    }
    if (pid == 0)
        lmo_child(argv, pfd[0], pfd[1]);
    close(pfd[1]);
    FILE *f = fdopen(pfd[0], "r");
    int pr = f ? lmo_lines(f, cb, ctx) : LMO_CAP_FAIL;
    if (f)
        fclose(f);
    else
        close(pfd[0]);
    int st = 0;
    if (lmo_reap(pid, &st) != 0 || pr == LMO_CAP_FAIL) {
        fprintf(stderr, "%s: cannot read or reap %s\n", k_lmo_gate, argv[0]);
        return LMO_CAP_FAIL;
    }
    if (!WIFEXITED(st)) {
        fprintf(stderr, "%s: %s terminated abnormally\n", k_lmo_gate,
                argv[0]);
        return LMO_CAP_FAIL;
    }
    return WEXITSTATUS(st);
#endif
}
