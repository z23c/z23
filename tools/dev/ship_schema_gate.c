/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: ship.sh's rollback gate: git around the one schema rule. */
#define _POSIX_C_SOURCE 200809L
#include "ship_schema_gate.h"
#include "command/ship_schema_rule.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

/* A full object id, lowercase: what ship.sh reads from the running node's
 * environment or resolves from HEAD, never an abbreviation. */
bool ship_schema_gate_is_hex_id(const char *s)
{
    if (!s || strlen(s) != 40)
        return false;
    for (const char *p = s; *p; p++)
        if (!(*p >= '0' && *p <= '9') && !(*p >= 'a' && *p <= 'f'))
            return false;
    return true;
}

/* The child half of ship_schema_gate_run: `git -C repo argv...` with its
 * stdout on fd and its stderr discarded. Never returns. */
static _Noreturn void gate_exec(int fd, const char *repo, char *const argv[])
{
    int null = open("/dev/null", O_WRONLY);
    if (null < 0 || dup2(null, STDERR_FILENO) < 0 ||
        dup2(fd, STDOUT_FILENO) < 0)
        _exit(126);
    if (null > STDERR_FILENO)
        close(null);
    close(fd);
    char *args[24];
    size_t n = 0;
    args[n++] = (char *)"git";
    args[n++] = (char *)"-C";
    args[n++] = (char *)repo;
    for (size_t i = 0; argv[i] && n < sizeof(args) / sizeof(args[0]) - 1; i++)
        args[n++] = argv[i];
    args[n] = NULL;
    execvp("git", args);
    _exit(127);
}

/* The parent half: git's stdout into out, NUL-terminated. 0, or -1 on a
 * read failure, -2 when the output did not fit (out is then truncated). */
static int gate_drain(int fd, char *out, size_t cap)
{
    size_t used = 0;
    int result = 0;
    for (;;) {
        ssize_t k = read(fd, out + used, cap - 1 - used);
        if (k < 0 && errno == EINTR)
            continue;
        if (k < 0) {
            result = -1;
            break;
        }
        if (k == 0)
            break;
        used += (size_t)k;
        if (used + 1 >= cap) {
            /* Full: closed, so a writer with more to say sees the pipe
             * go rather than blocking a wait on it. */
            char more[256];
            ssize_t m = read(fd, more, sizeof(more));
            if (m > 0)
                result = -2; /* the output did not fit */
            break;
        }
    }
    close(fd);
    out[used] = '\0';
    return result;
}

/* `git -C repo argv...`: its stdout into out (at most cap - 1 bytes) and
 * its exit status; -1 when it could not run or be reaped, -2 when its
 * output did not fit. */
int ship_schema_gate_run(char *out, size_t cap, const char *repo,
                         char *const argv[])
{
    int fds[2];
    if (!out || cap < 2 || pipe(fds))
        return -1;
    out[0] = '\0';
    pid_t pid = fork();
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    if (pid == 0) {
        close(fds[0]);
        gate_exec(fds[1], repo, argv);
    }
    close(fds[1]);
    int result = gate_drain(fds[0], out, cap);
    int status;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR)
            return -1;
    if (result)
        return result;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static bool commit_exists(const char *repo, const char *commit)
{
    char rev[80], out[2];
    int n = snprintf(rev, sizeof(rev), "%s^{commit}", commit);
    if (n < 0 || (size_t)n >= sizeof(rev))
        return false;
    char *args[] = { (char *)"cat-file", (char *)"-e", rev, NULL };
    /* cat-file -e writes nothing; `out` is its own, never rev's. */
    return ship_schema_gate_run(out, sizeof(out), repo, args) == 0;
}

/* The header's text at `commit`: false when git fails. */
static bool show_header(char *out, size_t cap, const char *repo,
                        const char *commit)
{
    char spec[160];
    char *args[] = { (char *)"show", spec, NULL };
    int n = snprintf(spec, sizeof(spec), "%s:%s", commit, ZCL_SHIP_SCHEMA_HEADER);
    if (n < 0 || (size_t)n >= sizeof(spec))
        return false;
    return ship_schema_gate_run(out, cap, repo, args) == 0;
}

int ship_schema_gate_decide(const char *repo, const char *prior,
                            const char *candidate, bool accept,
                            struct ship_schema_gate_result *r)
{
    static const char *const pathspecs[] = ZCL_SHIP_SCHEMA_PATHSPECS;
    int verdict = SHIP_SCHEMA_GATE_CANNOT_COMPARE;
    r->files[0] = '\0';
    r->count = 0;
    char *out = calloc(1, SHIP_SCHEMA_GATE_GIT_OUT); // raw-alloc-ok:standalone-gate
    if (!out)
        goto done;
    if (!ship_schema_gate_is_hex_id(prior)) {
        verdict = SHIP_SCHEMA_GATE_NOT_A_COMMIT;
        goto done;
    }
    if (!commit_exists(repo, prior)) {
        verdict = SHIP_SCHEMA_GATE_UNAVAILABLE;
        goto done;
    }
    if (!ship_schema_gate_is_hex_id(candidate) ||
        !commit_exists(repo, candidate))
        goto done;
    /* The header's text at each commit, the baseline's then the head's
     * after it: a version that moved, or cannot be read on either side, is
     * a change, failing closed. */
    size_t half = SHIP_SCHEMA_GATE_GIT_OUT / 2;
    if (!show_header(out, half, repo, prior) ||
        !show_header(out + half, half, repo, candidate) ||
        zcl_ship_schema_version_moved(out, out + half))
        zcl_ship_schema_list_add(r->files, sizeof(r->files),
                                 ZCL_SHIP_SCHEMA_HEADER);
    char *diff[] = {
        (char *)"diff",           (char *)"-U0",
        (char *)"--no-color",     (char *)"--no-ext-diff",
        (char *)prior,            (char *)candidate,
        (char *)"--",             (char *)pathspecs[0],
        (char *)pathspecs[1],     (char *)pathspecs[2],
        (char *)pathspecs[3],     NULL
    };
    if (ship_schema_gate_run(out, SHIP_SCHEMA_GATE_GIT_OUT, repo, diff) != 0) {
        r->files[0] = '\0';
        goto done;
    }
    zcl_ship_schema_scan_diff(out, r->files, sizeof(r->files));
    for (const char *c = r->files; *c; c++)
        r->count += *c == '\n';
    verdict = (int)zcl_ship_schema_decide(r->count, accept);
done:
    free(out);
    r->exit_code = verdict;
    return verdict;
}

const char *ship_schema_gate_name(int exit_code)
{
    switch (exit_code) {
    case SHIP_SCHEMA_GATE_NONE:
        return "armed";
    case SHIP_SCHEMA_GATE_REFUSE:
        return "refused";
    case SHIP_SCHEMA_GATE_FORWARD_ONLY:
        return "forward_only";
    case SHIP_SCHEMA_GATE_NOT_A_COMMIT:
        return "not_a_commit";
    case SHIP_SCHEMA_GATE_UNAVAILABLE:
        return "unavailable";
    default:
        return "cannot_compare";
    }
}
