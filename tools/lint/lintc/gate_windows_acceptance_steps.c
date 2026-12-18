/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: the make-driving steps of the check-windows-acceptance gate:
 * the compile step (cross-link every catalog row, or UNOBSERVED without
 * mingw), the split --global mode (reconcile plus a make -n plan of the
 * whole cross-link) and --row=ID (cross-link exactly the named rows in a
 * fresh output directory), plus the fork+execvp spawn helper and the
 * cross-link job count. Ported from tools/lint/check_windows_acceptance.sh
 * (deleted). No system(), no popen(): the child always clears MAKEFLAGS
 * and names its own -j count so a dead inherited jobserver cannot force a
 * serial cross-link.
 */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include "lintc_host.h"
#include <sys/wait.h>
#include <unistd.h>
#include "lintc.h"
#include "gate_windows_acceptance_priv.h"

#if defined(__APPLE__) && !defined(st_mtim)
#define WA_MTIM(st) ((st).st_mtimespec)
#else
#define WA_MTIM(st) ((st).st_mtim)
#endif

static const char k_was_gate[] = "check-windows-acceptance";
static char wa_cap[WA_TEXT]; /* make -n capture for the --global fail path */

int wa_repo_root(char *buf, size_t cap)
{
    if (getcwd(buf, cap))
        return 0;
    if (ovf(snprintf(buf, cap, "."), cap))
        return 2;
    return 0;
}

/* Runs argv[0] with execvp. The child always drops MAKEFLAGS. quiet sends
 * the child's stdout and stderr to /dev/null; capture pipes them into out
 * instead. Returns 0 with the exit status in code, non-zero on failure. */
/* Reads everything from fd into out, NUL-terminated, up to cap-1 bytes. */
static void wa_drain(int fd, char *out, size_t cap)
{
    size_t got = 0;
    ssize_t r;
    while (got + 1 < cap && (r = read(fd, out + got, cap - 1 - got)) > 0)
        got += (size_t)r;
    out[got] = '\0';
}

/* Waits for pid, retrying on EINTR. Any other waitpid failure is -1. */
static int wa_wait_child(pid_t pid, int *st)
{
    for (;;) {
        pid_t w = waitpid(pid, st, 0);
        if (w == pid)
            return 0;
        if (w < 0 && errno == EINTR)
            continue;
        return -1;
    }
}

int wa_spawn(char *const argv[], int quiet, int capture, char *out, size_t cap,
             int *code)
{
    int fds[2] = { -1, -1 };
    if (capture && pipe(fds))
        return -1;
    pid_t pid = fork();
    if (pid < 0) {
        if (capture) {
            close(fds[0]);
            close(fds[1]);
        }
        return -1;
    }
    if (pid == 0) {
        unsetenv("MAKEFLAGS");
        if (capture) {
            dup2(fds[1], 1);
            dup2(fds[1], 2);
            close(fds[0]);
            close(fds[1]);
        } else if (quiet) {
            int dn = open("/dev/null", O_WRONLY);
            if (dn >= 0) {
                dup2(dn, 1);
                dup2(dn, 2);
            }
        }
        execvp(argv[0], argv);
        _exit(127);
    }
    if (capture) {
        close(fds[1]);
        wa_drain(fds[0], out, cap);
        close(fds[0]);
    }
    int st = 0;
    if (wa_wait_child(pid, &st))
        return -1;
    *code = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
    return 0;
}

/* Resolves executable name (path or PATH lookup) to its canonical realpath. */
static int wa_resolve_exe(const char *name, char real[PATH_MAX])
{
    if (!name || !name[0])
        return 0;
    if (strchr(name, '/'))
        return access(name, X_OK) == 0 && realpath(name, real) != NULL;
    const char *path = getenv("PATH");
    for (const char *p = path ? path : ""; *p;) {
        size_t n = strcspn(p, ":");
        char cand[WA_PATH];
        if (n > 0 && n < sizeof cand &&
            !ovf(snprintf(cand, sizeof cand, "%.*s/%s", (int)n, p, name),
                 sizeof cand) &&
            access(cand, X_OK) == 0 && realpath(cand, real) != NULL)
            return 1;
        p += n + (p[n] == ':');
    }
    return 0;
}

static int wa_in_path(const char *name)
{
    char real[PATH_MAX];
    return wa_resolve_exe(name, real);
}

static const char *wa_cc(void)
{
    return env_or("ZCL_WINDOWS_ACCEPTANCE_CC", "x86_64-w64-mingw32-gcc");
}

static const char *wa_compile_target(void)
{
    lint_host_info u;
    if (lint_host_read(&u) == 0 && lint_host_windows(&u))
        return "windows-acceptance";
    return "windows-acceptance-compile";
}

static int wa_num(const char *s)
{
    if (!s || !s[0])
        return 0;
    for (; *s; s++)
        if (*s < '0' || *s > '9')
            return 0;
    return 1;
}

int wa_cross_link_jobs(void)
{
    const char *h = getenv("ZCL_HOST_JOBS");
    long v;
    if (wa_num(h)) {
        v = atol(h);
    } else {
        v = sysconf(_SC_NPROCESSORS_ONLN);
        if (v <= 0)
            v = 8;
    }
    if (v < 4)
        v = 4;
    if (v > 32)
        v = 32;
    return (int)v;
}

/* Formats the canonical compiler identity written to <dir>/.mingw-id so any
 * toolchain swap invalidates cached acceptance objects via Make prereqs. */
static int wa_format_cc_stamp(const char *cc, char *buf, size_t cap)
{
    char real[PATH_MAX];
    struct stat st;
    if (!wa_resolve_exe(cc, real) || stat(real, &st) != 0)
        return -1;
    int n = snprintf(buf, cap,
                     "%s\nsize=%lld mtime=%lld.%09ld dev=%llu ino=%llu\n",
                     real, (long long)st.st_size,
                     (long long)WA_MTIM(st).tv_sec,
                     (long)WA_MTIM(st).tv_nsec,
                     (unsigned long long)st.st_dev,
                     (unsigned long long)st.st_ino);
    return ovf(n, cap) ? -1 : 0;
}

static int wa_stamp_matches(const char *path, const char *want, size_t wlen)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return 0;
    struct stat st;
    char cur[PATH_MAX + 128];
    int same = 0;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
        (size_t)st.st_size == wlen && wlen < sizeof cur) {
        size_t got = 0;
        ssize_t r;
        while (got < wlen + 1 &&
               (r = read(fd, cur + got, wlen + 1 - got)) > 0)
            got += (size_t)r;
        same = (r == 0 && got == wlen && memcmp(cur, want, wlen) == 0);
    }
    close(fd);
    return same;
}

static int wa_atomic_write_stamp(const char *dir, const char *stamp,
                                 const char *want, size_t wlen, FILE *err)
{
    char tmp[WA_PATH + 48];
    if (ovf(snprintf(tmp, sizeof tmp, "%s/.mingw-id.XXXXXX", dir),
            sizeof tmp)) {
        fprintf(err, "%s: compiler stamp path overflow in %s\n",
                k_was_gate, dir);
        return 2;
    }
    int fd = mkstemp(tmp);
    if (fd < 0) {
        fprintf(err, "%s: cannot create compiler stamp in %s\n",
                k_was_gate, dir);
        return 2;
    }
    size_t off = 0;
    int bad = 0;
    while (!bad && off < wlen) {
        ssize_t w = write(fd, want + off, wlen - off);
        if (w > 0)
            off += (size_t)w;
        else if (w == 0 || errno != EINTR)
            bad = 1;
    }
    if (close(fd) != 0)
        bad = 1;
    if (bad || rename(tmp, stamp) != 0) {
        unlink(tmp);
        fprintf(err, "%s: cannot write compiler stamp %s\n",
                k_was_gate, stamp);
        return 2;
    }
    return 0;
}

static int wa_write_cc_stamp(const char *dir, const char *cc, FILE *err)
{
    char want[PATH_MAX + 128];
    char stamp[WA_PATH + 32];
    if (wa_format_cc_stamp(cc, want, sizeof want) ||
        ovf(snprintf(stamp, sizeof stamp, "%s/.mingw-id", dir),
            sizeof stamp)) {
        fprintf(err, "%s: cannot format compiler stamp for %s\n",
                k_was_gate, cc);
        return 2;
    }
    size_t wlen = strlen(want);
    if (wa_stamp_matches(stamp, want, wlen))
        return 0;
    return wa_atomic_write_stamp(dir, stamp, want, wlen, err);
}

static int wa_prepare_dir(const char *dir, int check_cache, FILE *err)
{
    struct stat st;
    if (check_cache &&
        (csr_mkdirs(".cache") || lstat(".cache", &st) ||
         !S_ISDIR(st.st_mode))) {
        fprintf(err, "%s: cannot create private cross-link directory\n",
                k_was_gate);
        return 2;
    }
    if (csr_mkdirs(dir) || lstat(dir, &st) || !S_ISDIR(st.st_mode)) {
        fprintf(err, "%s: cannot create cross-link directory %s\n",
                k_was_gate, dir);
        return 2;
    }
    return wa_write_cc_stamp(dir, wa_cc(), err);
}

static int wa_clean_dir(const char *dir, FILE *err)
{
    struct stat st;
    if (rap_rm_rf(dir) || lstat(dir, &st) == 0 || errno != ENOENT) {
        fprintf(err, "%s: cannot clean %s\n", k_was_gate, dir);
        return 2;
    }
    return 0;
}

/* Cold proof lint overlaps the real-tree codeindex tests. Keep the cross
 * compiler's changing .d files outside build/ in a stable relative cache dir
 * (.cache/windows-acceptance), preserving objects on green runs and cleaning
 * only on make failure so a red build never leaves partial objects behind. */
static int wa_compile_make(char *root, char *jobs, int quiet, FILE *err)
{
    char *target = (char *)wa_compile_target();
    int cold = !strcmp(target, "windows-acceptance-compile") &&
               !strcmp(env_or("ZCL_LINT_TU_CACHE", "1"), "0");
    const char *env_dir = env_or("ZCL_WINDOWS_ACCEPTANCE_DIR", "");
    int owned_cold = cold && !env_dir[0];
    const char *dir = env_dir[0] ? env_dir :
                      (cold ? ".cache/windows-acceptance"
                            : "build/tests/windows");
    char setting[WA_PATH + 32];
    if (wa_prepare_dir(dir, owned_cold, err))
        return 2;
    char *av[9] = {(char *)"make", (char *)"-C", root, jobs,
                   (char *)"--no-print-directory", (char *)"--silent",
                   NULL, NULL, NULL};
    int n = 6;
    if (cold || env_dir[0]) {
        if (ovf(snprintf(setting, sizeof setting,
                         "ZCL_WINDOWS_ACCEPTANCE_DIR=%s", dir),
                sizeof setting))
            return 2;
        av[n++] = setting;
    }
    av[n++] = target;
    int code = 0;
    if (wa_spawn(av, quiet, 0, NULL, 0, &code)) {
        fprintf(err, "%s: FAIL (cannot run make)\n", k_was_gate);
        code = 2;
    }
    if (owned_cold && code != 0 && wa_clean_dir(dir, err))
        return 2;
    return code;
}

int wa_compile_step_io(FILE *out, FILE *err, int quiet)
{
    /* Child make writes to fd 1 directly: flush so the reconcile line
     * already printed lands before the cross-link output, as in the shell. */
    fflush(out);
    const char *cc = wa_cc();
    if (!wa_in_path(cc)) {
        if (!strcmp(env_or("ZCL_REQUIRE_MINGW", "0"), "1")) {
            fprintf(err,
                    "check-windows-acceptance: FAIL (required compiler %s is unavailable)\n",
                    cc);
            return 2;
        }
        fprintf(out,
                "check-windows-acceptance: UNOBSERVED (%s not installed; reconcile still ran and PASSED)\n",
                cc);
        return 0;
    }
    static char root[WA_PATH], js[16];
    if (wa_repo_root(root, sizeof root))
        return 2;
    if (ovf(snprintf(js, sizeof js, "-j%d", wa_cross_link_jobs()), sizeof js))
        return 2;
    return wa_compile_make(root, js, quiet, err);
}

static void wa_print_tail(FILE *out, const char *buf, int keep)
{
    int n = 0;
    size_t pos = 0;
    char line[WA_LINE];
    while (wa_next_line(buf, &pos, line, sizeof line) == 1)
        n++;
    int start = n - keep;
    if (start < 0)
        start = 0;
    pos = 0;
    int i = 0;
    while (wa_next_line(buf, &pos, line, sizeof line) == 1)
        if (i++ >= start)
            fprintf(out, "    %s\n", line);
}

int wa_global_main_io(FILE *out)
{
    const char *env = getenv("ZCL_WINDOWS_ACCEPTANCE_ROOT");
    static char rbuf[WA_PATH], root[WA_PATH], vdir[WA_PATH + 64];
    const char *use = rbuf;
    if (env && env[0]) {
        use = env;
    } else if (wa_repo_root(rbuf, sizeof rbuf)) {
        return 2;
    }
    if (wa_reconcile_root(use, out))
        return 1;
    if (wa_repo_root(root, sizeof root))
        return 2;
    if (ovf(snprintf(vdir + 0, sizeof vdir, "ZCL_WINDOWS_ACCEPTANCE_DIR=%s/build/tests/windows-plan",
                     root), sizeof vdir))
        return 2;
    char *av[8] = { (char *)"make", (char *)"-C", root, (char *)"-n",
                    (char *)"--no-print-directory", vdir,
                    (char *)"windows-acceptance-compile", NULL };
    int code = 0;
    if (wa_spawn(av, 0, 1, wa_cap, sizeof wa_cap, &code))
        return 1;
    if (code != 0) {
        fprintf(out,
                "check-windows-acceptance: FAIL: make cannot plan the cross-link:\n");
        wa_print_tail(out, wa_cap, 20);
        return 1;
    }
    fprintf(out,
            "check-windows-acceptance: global PASS — make plans the cross-link of every catalog row\n");
    return 0;
}

static int wa_rows_check(const struct wa_ids *ids, const char *dir, FILE *err,
                         FILE *out);

static int wa_compile_rows(const struct wa_ids *ids, FILE *out, FILE *err)
{
    const char *cc = wa_cc();
    if (!wa_in_path(cc)) {
        if (!strcmp(env_or("ZCL_REQUIRE_MINGW", "0"), "1")) {
            fprintf(err,
                    "check-windows-acceptance: FAIL (required compiler %s is unavailable)\n",
                    cc);
            return 2;
        }
        fprintf(out,
                "check-windows-acceptance: UNOBSERVED (%s not installed; no row was cross-linked)\n",
                cc);
        return 0;
    }
    static char root[WA_PATH], dir[WA_PATH], js[16];
    static char vdir[WA_PATH + 64];
    static char *av[8 + WA_IDS];
    static char tgt[WA_IDS][WA_PATH + 8];
    if (wa_repo_root(root, sizeof root))
        return 2;
    if (ovf(snprintf(dir, sizeof dir, "%s/build/tests/windows-rows", root),
            sizeof dir))
        return 2;
    if (ovf(snprintf(js, sizeof js, "-j%d", wa_cross_link_jobs()), sizeof js))
        return 2;
    if (ovf(snprintf(vdir, sizeof vdir, "ZCL_WINDOWS_ACCEPTANCE_DIR=%s", dir),
            sizeof vdir))
        return 2;
    rap_rm_rf(dir);
    int i = 0, code = 0;
    av[i++] = (char *)"make";
    av[i++] = (char *)"-C";
    av[i++] = root;
    av[i++] = js;
    av[i++] = (char *)"--no-print-directory";
    av[i++] = vdir;
    for (int k = 0; k < ids->n; k++) {
        if (ovf(snprintf(tgt[k], sizeof tgt[k], "%s/%s.exe", dir, ids->v[k]),
                sizeof tgt[k]))
            return 2;
        av[i++] = tgt[k];
    }
    av[i] = NULL;
    if (wa_spawn(av, 0, 0, NULL, 0, &code)) {
        fprintf(err, "%s: FAIL (cannot run make)\n", k_was_gate);
        return 2;
    }
    if (code != 0)
        return 1;
    return wa_rows_check(ids, dir, err, out);
}

/* Verifies each produced binary is present and non-empty, then reports. */
static int wa_rows_check(const struct wa_ids *ids, const char *dir, FILE *err,
                         FILE *out)
{
    struct stat st;
    char p[WA_PATH + 64];
    for (int k = 0; k < ids->n; k++) {
        if (ovf(snprintf(p, sizeof p, "%s/%s.exe", dir, ids->v[k]), sizeof p))
            return 2;
        if (stat(p, &st) != 0 || st.st_size <= 0) {
            fprintf(err, "check-windows-acceptance: FAIL: missing/empty %s\n",
                    p);
            return 1;
        }
    }
    fprintf(out, "check-windows-acceptance: rows cross-link PASS (%d row(s))\n",
            ids->n);
    return 0;
}

int wa_rows_main_io(int argc, char **argv, FILE *out, FILE *err)
{
    static char root[WA_PATH];
    static struct wa_ids known, ids;
    memset(&known, 0, sizeof known);
    memset(&ids, 0, sizeof ids);
    if (wa_repo_root(root, sizeof root))
        return 2;
    if (wa_catalog_tests(root, &known))
        known.n = 0;
    for (int i = 0; i < argc; i++) {
        const char *arg = argv[i];
        const char *id = strncmp(arg, "--row=", 6) ? "" : arg + 6;
        if (!id[0] || !wa_ids_has(&known, id)) {
            fprintf(err,
                    "check-windows-acceptance: REFUSE: '%s' does not name an active catalog row\n",
                    arg);
            return 2;
        }
        if (ids.n >= WA_IDS || ovf(snprintf(ids.v[ids.n], WA_ID, "%s", id), WA_ID)) {
            fprintf(err, "check-windows-acceptance: too many --row IDs\n");
            return 2;
        }
        ids.n++;
    }
    return wa_compile_rows(&ids, out, err);
}
