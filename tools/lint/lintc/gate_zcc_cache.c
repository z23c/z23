/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: gate check_zcc_cache - the in-tree compile cache serves correct
 * bytes (hits identical, warnings replayed, header/compiler/library edits
 * missed, poisoned or missing artifacts repaired, singleflight and bootstrap
 * identity). Ported from tools/lint/check_zcc_cache.sh; the sections live in
 * gate_zcc_cache_{core,stage,tools,flight,boot}.c over gate_zcc_cache_util.c.
 * The macOS backend-selection block of the original is not ported: it only
 * ran on Darwin and needs a Mac to prove. Selftest: gate_zcc_cache_selftest.c.
 * With --changed-files, unrelated inputs skip the expensive suite and report
 * zero examined files. Any lint-runtime, cache, bootstrap or catalog-listed
 * dependency runs every section; make lint and land proof always run them all.
 */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "lintc.h"
#include "gate_zcc_cache_priv.h"

static const struct zc_group zc_groups[] = {
    { "basic",     5,  1, { zc_sec_basic, zc_sec_header, NULL, NULL } },
    { "linux",     8,  0, { zc_sec_linux, NULL, NULL, NULL } },
    { "apple",     8,  0, { zc_sec_apple, NULL, NULL, NULL } },
    { "env",       4,  1, { zc_sec_envfilter, zc_sec_compilerversion,
                            zc_sec_truncated, NULL } },
    { "race",      4,  1, { zc_sec_racing, zc_sec_verified, NULL, NULL } },
    { "probe",     3,  1, { zc_sec_optional, zc_sec_search, NULL, NULL } },
    { "named",     7,  1, { zc_sec_named, zc_sec_archive, NULL, NULL } },
    { "stage",     5,  1, { zc_sec_explicit, zc_sec_stage, NULL, NULL } },
    { "artifacts", 7,  0, { zc_sec_artifacts, NULL, NULL, NULL } },
    { "rsp",       5,  1, { zc_sec_rsp, zc_sec_epoch, NULL, NULL } },
    { "envkey",    6,  0, { zc_sec_envkey, NULL, NULL, NULL } },
    { "portable",  8,  0, { zc_sec_portable, NULL, NULL, NULL } },
    { "flight",    9,  0, { zc_sec_flight, NULL, NULL, NULL } },
    { "boot",     10,  0, { zc_sec_boot, NULL, NULL, NULL } },
};

enum { ZC_GROUP_CAP = 32 };

struct zc_group_res {
    int rc;
    int failures;
    int overflow;
};

/* Also used by the real-compiler observation selftest. */
int zc_find_zcc(void);
int zc_find_zcc(void)
{
    char out[ZC_PATH];
    struct zc_cmd c = { .argv = ZC_ARGV(zcf("%s/tools/dev/zcc_bootstrap.sh", zc.root)),
                        .out = out, .cap = sizeof out };
    int rc = zc_run(&c);
    size_t n = strlen(out);
    while (n && out[n - 1] == '\n')
        out[--n] = '\0';
    if (rc != 0 || !out[0] || access(out, X_OK) != 0) {
        fputs("check_zcc_cache: FAIL — could not build tools/zcc.c\n", stderr);
        return 1;
    }
    zc_str(zc.zcc, sizeof zc.zcc, out);
    return 0;
}

static int zc_init_workdir(void)
{
    if (ovf(snprintf(zc.log, sizeof zc.log, "%s/zcc.log", zc.work), sizeof zc.log))
        return 2;
    setenv("ZCC_DIR", zcw("cache"), 1);
    setenv("ZCC_LOG", zc.log, 1);
    return zc_put("dep.h", "#define ZCL_GATE_VALUE 42\n") ||
           zc_put("main.c", "#include <stdio.h>\n#include \"dep.h\"\n"
                  "/* deliberately unused: this gate asserts the warning is replayed on a hit */\n"
                  "static int never_called(void) { return 1; }\n"
                  "int main(void)\n{\n    printf(\"%d\\n\", ZCL_GATE_VALUE);\n    return 0;\n}\n");
}

static int zc_redir_stream(const char *path, int target)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return -1;
    int rc = (fd != target && dup2(fd, target) < 0) ? -1 : 0;
    if (fd != target)
        close(fd);
    return rc;
}

static int zc_write_res(const char *path, const struct zc_group_res *res)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return -1;
    const unsigned char *p = (const unsigned char *)res;
    size_t left = sizeof *res;
    while (left > 0) {
        ssize_t n = write(fd, p, left);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            close(fd);
            return -1;
        }
        p += (size_t)n;
        left -= (size_t)n;
    }
    return close(fd) == 0 ? 0 : -1;
}

static int zc_read_res(const char *path, struct zc_group_res *res)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    unsigned char *p = (unsigned char *)res;
    size_t left = sizeof *res;
    while (left > 0) {
        ssize_t n = read(fd, p, left);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            close(fd);
            return -1;
        }
        p += (size_t)n;
        left -= (size_t)n;
    }
    return close(fd) == 0 ? 0 : -1;
}

static int zc_copy_stream(const char *path, FILE *dst)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return 0;
    char buf[4096];
    int err = 0;
    for (;;) {
        size_t n = fread(buf, 1, sizeof buf, f);
        if (n > 0 && fwrite(buf, 1, n, dst) != n) {
            err = 2;
            break;
        }
        if (n < sizeof buf) {
            if (ferror(f))
                err = 2;
            break;
        }
    }
    fclose(f);
    if (err == 0 && fflush(dst) != 0)
        err = 2;
    return err;
}

static void zc_worker_exec(const struct zc_group *g, const char *sub,
                           const char *out_p, const char *err_p,
                           const char *res_p)
{
    if (zc_redir_stream(out_p, STDOUT_FILENO) != 0 ||
        zc_redir_stream(err_p, STDERR_FILENO) != 0)
        _exit(2);
    zc.failures = 0;
    zc.overflow = 0;
    zc.sha_a[0] = '\0';
    zc_str(zc.work, sizeof zc.work, sub);
    int rc = (zc.overflow || csr_mkdirs(zc.work) != 0) ? 2 : zc_init_workdir();
    for (size_t k = 0; rc == 0 && !zc.overflow && k < ZC_GROUP_MAX_SECS && g->secs[k]; k++)
        rc = g->secs[k]();
    if (rc == 0 && !zc.overflow && g->check_unkey)
        rc = zc_sec_unkey();
    if (fflush(NULL) != 0 && rc == 0)
        rc = 2;
    struct zc_group_res res = { .rc = rc, .failures = zc.failures,
                                .overflow = zc.overflow };
    if (zc_write_res(res_p, &res) != 0)
        _exit(2);
    _exit(0);
}

static pid_t zc_spawn_group(const struct zc_group *g, size_t idx,
                            const char *parent_work, char *out_p,
                            char *err_p, char *res_p)
{
    char sub[ZC_PATH];
    if (ovf(snprintf(sub, sizeof sub, "%s/g%02zu-%s", parent_work, idx, g->name), sizeof sub) ||
        ovf(snprintf(out_p, ZC_PATH, "%s/g%02zu.out", parent_work, idx), ZC_PATH) ||
        ovf(snprintf(err_p, ZC_PATH, "%s/g%02zu.err", parent_work, idx), ZC_PATH) ||
        ovf(snprintf(res_p, ZC_PATH, "%s/g%02zu.res", parent_work, idx), ZC_PATH))
        return -2;
    (void)fflush(NULL);
    pid_t pid = fork();
    if (pid == 0)
        zc_worker_exec(g, sub, out_p, err_p, res_p);
    return pid;
}

static void zc_sort_order(const struct zc_group *groups, size_t count,
                          size_t order[ZC_GROUP_CAP])
{
    for (size_t i = 0; i < count; i++)
        order[i] = i;
    for (size_t i = 1; i < count; i++) {
        size_t cur = order[i];
        size_t j = i;
        while (j > 0 && groups[order[j - 1]].priority < groups[cur].priority) {
            order[j] = order[j - 1];
            j--;
        }
        order[j] = cur;
    }
}

static int zc_reap_owned_one(pid_t pids[ZC_GROUP_CAP], int wait_st[ZC_GROUP_CAP],
                             int done[ZC_GROUP_CAP], size_t count, int block_first)
{
    for (;;) {
        for (size_t i = 0; i < count; i++) {
            if (pids[i] <= 0 || done[i])
                continue;
            int st = 0;
            pid_t got = waitpid(pids[i], &st, block_first ? 0 : WNOHANG);
            if (got == pids[i]) {
                wait_st[i] = st;
                done[i] = 1;
                return 0;
            }
            if (got < 0 && errno != EINTR) {
                done[i] = -1;
                return -1;
            }
        }
        if (!block_first) {
            struct timespec ts = { 0, 1000000L };
            nanosleep(&ts, NULL);
        }
    }
}

static int zc_replay_group(int st, int is_done, const char *out_p,
                           const char *err_p, const char *res_p)
{
    int io = zc_copy_stream(out_p, stdout);
    if (io == 0)
        io = zc_copy_stream(err_p, stderr);
    if (io != 0)
        return io;
    if (is_done <= 0)
        return 2;
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        int wrc = WIFEXITED(st) ? WEXITSTATUS(st)
                                : (WIFSIGNALED(st) ? 128 + WTERMSIG(st) : 2);
        return wrc ? wrc : 2;
    }
    struct zc_group_res res;
    if (zc_read_res(res_p, &res) != 0)
        return 2;
    zc.failures += res.failures;
    zc.overflow |= res.overflow;
    if (res.rc || res.overflow)
        return res.rc ? res.rc : 2;
    return 0;
}

struct zc_pool {
    char out_p[ZC_GROUP_CAP][ZC_PATH];
    char err_p[ZC_GROUP_CAP][ZC_PATH];
    char res_p[ZC_GROUP_CAP][ZC_PATH];
    pid_t pids[ZC_GROUP_CAP];
    int wait_st[ZC_GROUP_CAP];
    int done[ZC_GROUP_CAP];
};

static int zc_dispatch_groups(const struct zc_group *groups, size_t count,
                              size_t max_jobs, const char *parent_work,
                              struct zc_pool *pool)
{
    size_t order[ZC_GROUP_CAP];
    zc_sort_order(groups, count, order);
    size_t launched = 0, running = 0;
    int spawn_rc = 0;
    while ((launched < count && spawn_rc == 0) || running > 0) {
        while (launched < count && running < max_jobs && spawn_rc == 0) {
            size_t idx = order[launched++];
            pid_t pid = zc_spawn_group(&groups[idx], idx, parent_work,
                                       pool->out_p[idx], pool->err_p[idx],
                                       pool->res_p[idx]);
            if (pid <= 0) {
                spawn_rc = 2;
                break;
            }
            pool->pids[idx] = pid;
            running++;
        }
        if (running == 0)
            break;
        int drain = (launched >= count || spawn_rc != 0);
        if (zc_reap_owned_one(pool->pids, pool->wait_st, pool->done,
                              count, drain) != 0)
            spawn_rc = 2;
        running--;
    }
    return spawn_rc;
}

int zc_run_groups_parallel(const struct zc_group *groups, size_t count,
                           size_t max_jobs)
{
    if (count == 0 || count > ZC_GROUP_CAP || !zc.work[0])
        return 2;
    size_t jobs = max_jobs < 1 ? 1 : (max_jobs > count ? count : max_jobs);
    char parent_work[ZC_PATH];
    zc_str(parent_work, sizeof parent_work, zc.work);
    if (zc.overflow)
        return 2;
    static struct zc_pool pool;
    for (size_t i = 0; i < count; i++) {
        pool.pids[i] = -1;
        pool.wait_st[i] = 0;
        pool.done[i] = 0;
    }
    int dispatch_rc = zc_dispatch_groups(groups, count, jobs, parent_work, &pool);
    for (size_t i = 0; i < count; i++) {
        if (pool.pids[i] <= 0)
            return dispatch_rc ? dispatch_rc : 2;
        int grc = zc_replay_group(pool.wait_st[i], pool.done[i],
                                  pool.out_p[i], pool.err_p[i], pool.res_p[i]);
        if (grc != 0)
            return grc;
    }
    return dispatch_rc;
}

static size_t zc_default_jobs(size_t count)
{
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    if (n < 1)
        n = 1;
    return (size_t)n > count ? count : (size_t)n;
}

static int zc_sections_run(void)
{
    size_t count = sizeof zc_groups / sizeof zc_groups[0];
    return zc_run_groups_parallel(zc_groups, count, zc_default_jobs(count));
}

static int zc_prefix(const char *path, const char *prefix)
{
    return strncmp(path, prefix, strlen(prefix)) == 0;
}

static int zc_catalog_relevant(const struct lint_changed *ch)
{
    FILE *f = fopen("tools/dev/zcc-bootstrap-inputs.list", "r");
    if (!f)
        return 1;
    char line[4096];
    int relevant = 0;
    while (!relevant && fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = '\0';
        if (!line[0] || strncmp(line, "license=", 8) == 0)
            continue;
        for (int i = 0; i < ch->n; i++)
            if (strcmp(line, ch->path[i]) == 0) {
                relevant = 1;
                break;
            }
    }
    if (ferror(f))
        relevant = 1;
    fclose(f);
    return relevant;
}

int zc_changed_relevant(const struct lint_changed *ch)
{
    if (!ch->active)
        return 1;
    for (int i = 0; i < ch->n; i++) {
        const char *path = ch->path[i];
        if (zc_prefix(path, "tools/lint/lintc/") ||
            zc_prefix(path, "tools/dev/zcc_") ||
            zc_prefix(path, "tools/dev/build-epoch-") ||
            strcmp(path, "tools/dev/zcc-bootstrap-inputs.list") == 0 ||
            strcmp(path, "tools/zcc.c") == 0 || strcmp(path, "Makefile") == 0)
            return 1;
    }
    return zc_catalog_relevant(ch);
}

int check_zcc_cache_run(int argc, char **argv)
{
    struct utsname un;
    struct lint_changed ch;
    if (lint_changed_bind(&argc, &argv, &ch) != 0)
        return 2;
    if (!zc_changed_relevant(&ch)) {
        lint_changed_free(&ch);
        return lint_examined_print(0, 0) < 0 ? 2 : 0;
    }
    lint_changed_free(&ch);
    unsetenv("ZCC_VERIFIED");
    if (uname(&un) == 0 && strncmp(un.sysname, "MINGW", 5) == 0) {
        puts("check_zcc_cache: SKIP — POSIX compile-cache process backend is unavailable on native Windows");
        return 0;
    }
    memset(&zc, 0, sizeof zc);
    if (!getcwd(zc.root, sizeof zc.root))
        return 1;
    if (zc_find_zcc())
        return 1;
    int rc = 0;
    if (zc_mkwork("zcl-zcc-gate.XXXXXX")) {
        fputs("check_zcc_cache: FAIL — mktemp failed\n", stderr);
        rc = 1;
    }
    if (rc == 0)
        rc = zc_sections_run();
    if (zc.work[0]) {
        if (rc || zc.failures)
            fprintf(stderr, "check_zcc_cache: failure fixtures retained: %s\n",
                    zc.work);
        else
            rap_rm_rf(zc.work);
    }
    if (rc)
        return rc;
    if (zc.failures) {
        fprintf(stderr, "check_zcc_cache: %d failure(s); the compile cache is NOT trustworthy\n",
                zc.failures);
        fputs("  clear it now: make cc-cache-clear\n", stderr);
        return 1;
    }
    puts("check_zcc_cache: OK — hits are byte-identical; concurrent requests share compilation, audits remain independent, failed owners recover, changed inputs stay fresh; bootstrap bytes reproduce and retain source/flag sensitivity");
    return 0;
}
