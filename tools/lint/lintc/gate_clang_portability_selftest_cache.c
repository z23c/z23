/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: the tu-cache (tu-result-cache/v4) soundness proofs for the
 * check-clang-portability selftest. The stub compiler is this gate's own
 * --stub-cc mode, exec'd from this binary, so no shell is ever involved.
 */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include "util/safe_alloc.h"
#include "lintc.h"
#include "lintc_text.h"
#include "gate_clang_portability_priv.h"

static int cpt_copy_dir(const char *src, const char *dst);

static const char *const k_cpt_producers[] = {
    "tools/lint/lintc/gate_clang_portability_cache.c",
    "tools/lint/lintc/tu_package_layout.h",
    "tools/lint/lintc/tu_package_flags.h",
    "tools/lint/lintc/gate_clang_portability_priv.h",
    "tools/lint/lintc/gate_clang_portability_run.c",
    "tools/lint/lintc/gate_clang_portability_scan.c",
    "tools/lint/lintc/gate_clang_portability_util.c"
};

static int cpt_fail(const char *msg)
{
    fprintf(stderr, "FAIL: --self-test — tu-cache: %s\n", msg);
    return 1;
}

static pid_t cpt_no_fork(void) { errno = EAGAIN; return -1; }
static pid_t cpt_workers[3];
static size_t cpt_worker_count;
static int cpt_worker_exit;
static pid_t cpt_quick_fork(void)
{
    pid_t p = fork();
    if (!p) _exit(cpt_worker_exit);
    if (p > 0 && cpt_worker_count < 3) cpt_workers[cpt_worker_count++] = p;
    return p;
}
static int cpt_wait_fault;
static pid_t cpt_wait_injected(pid_t pid, int *status, int options)
{
    if (cpt_wait_fault) {
        int fault = cpt_wait_fault; cpt_wait_fault = 0;
        if (fault == ECHILD) {
            pid_t got;
            do { got = waitpid(pid, status, 0); } while (got < 0 && errno == EINTR);
        }
        errno = fault; return -1;
    }
    return waitpid(pid, status, options);
}
static int cpt_pool_fork_failure(void)
{
    struct cp_ctx *c = zcl_calloc(1, sizeof(*c), "clang_pool_test");
    if (!c) return 2;
    c->nmiss = c->jobs = 1;
    int rc = cp_compile_misses_with(c, cpt_no_fork, waitpid);
    free(c);
    return rc != 0 ? 0 : cpt_fail("compiler pool accepted failed fork");
}
static bool cpt_workers_reaped(void)
{
    for (size_t i = 0; i < cpt_worker_count; i++) {
        int st; errno = 0;
        if (waitpid(cpt_workers[i], &st, WNOHANG) != -1 || errno != ECHILD) return false;
    }
    return true;
}
static int cpt_pool_wait_case(int fault, int exit_code, bool expected_success)
{
    struct cp_ctx *c = zcl_calloc(1, sizeof(*c), "clang_pool_test");
    if (!c) return 2;
    pid_t foreign = fork();
    if (!foreign) _exit(0);
    if (foreign < 0) { free(c); return 2; }
    c->nmiss = 3; c->jobs = 2; cpt_wait_fault = fault;
    cpt_worker_count = 0; cpt_worker_exit = exit_code;
    int rc = cp_compile_misses_with(c, cpt_quick_fork, cpt_wait_injected);
    int st = 0; pid_t got;
    do { got = waitpid(foreign, &st, 0); } while (got < 0 && errno == EINTR);
    free(c);
    return ((rc == 0) == expected_success && got == foreign && WIFEXITED(st) &&
            WEXITSTATUS(st) == 0 && cpt_workers_reaped())
        ? 0 : cpt_fail("compiler pool wait failure or foreign child ownership");
}

/* ── depfile parser + worker pool selftest ───────────────────────────── */

static int cpt_depfile_bad_case(const char *path, const void *bytes, size_t n,
                                const char *msg)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return 2;
    if (n && fwrite(bytes, 1, n, f) != n) {
        fclose(f);
        return 2;
    }
    fclose(f);
    char **v = NULL;
    size_t nv = 0;
    int rc = cp_depfile_parse_paths(path, &v, &nv);
    lintc_strv_free(v, nv);
    return rc != 0 ? 0 : cpt_fail(msg);
}

static int cpt_depfile_parser_cases(const char *base)
{
    char p[CP_PATH];
    if (cps_snp(p, "%s/good.d", base) ||
        cps_static_write(p, "a\\ b.o: src/a.c \\\n"
                            "  inc/with\\ space.h inc/with$$dollar.h \\\n"
                            "  inc/with\\\\z.h\n"))
        return 2;
    char **v = NULL;
    size_t nv = 0;
    if (cp_depfile_parse_paths(p, &v, &nv) != 0 || nv != 4 ||
        strcmp(v[0], "src/a.c") != 0 ||
        strcmp(v[1], "inc/with space.h") != 0 ||
        strcmp(v[2], "inc/with$dollar.h") != 0 ||
        strcmp(v[3], "inc/with\\z.h") != 0) {
        lintc_strv_free(v, nv);
        return cpt_fail("depfile parser misparsed valid GNU Make .d syntax");
    }
    lintc_strv_free(v, nv);
    static const char nul_case[] = "t.o: a.c\0b.h\n";
    if (cps_snp(p, "%s/bad.d", base) ||
        cpt_depfile_bad_case(p, "", 0, "accepted empty depfile") ||
        cpt_depfile_bad_case(p, "no colon here\n", 14, "accepted colonless depfile") ||
        cpt_depfile_bad_case(p, "t.o:\n", 5, "accepted depfile with zero deps") ||
        cpt_depfile_bad_case(p, "t.o: a.c\\", 9, "accepted trailing lone backslash") ||
        cpt_depfile_bad_case(p, nul_case, sizeof nul_case - 1,
                             "accepted depfile with NUL byte"))
        return 1;
    return 0;
}

int cp_pool_selftest(const char *scratch)
{
    if (cpt_pool_fork_failure()) return 1;
    if (cpt_pool_wait_case(EIO, 0, false) || cpt_pool_wait_case(ECHILD, 0, false) ||
        cpt_pool_wait_case(EINTR, 0, true) || cpt_pool_wait_case(0, 7, false) ||
        cpt_pool_wait_case(0, 0, true)) return 1;
    char base[CP_PATH];
    if (cps_snp(base, "%s/tu-dep-self", scratch))
        return 2;
    cp_mkdirs(base);
    int rc = cpt_depfile_parser_cases(base);
    rap_rm_rf(base);
    if (rc)
        return rc;
    printf("  OK: tu-cache pool & GNU Make .d parser selftest — continuations,\n"
           "      escaped spaces/dollars/backslashes parsed; malformed/empty/NUL\n"
           "      depfiles fail closed\n");
    return 0;
}

/* shared with the other selftest file */
int cps_static_write(const char *path, const char *text)
{
    FILE *f = fopen(path, "w");
    if (!f)
        return -1;
    fputs(text, f);
    fclose(f);
    return 0;
}

static int cpt_seed_producers(const char *root)
{
    char dir[CP_PATH], p[CP_PATH];
    if (cps_snp(dir, "%s/tools/lint/lintc", root) || cp_mkdirs(dir) != 0)
        return 2;
    for (size_t i = 0; i < sizeof k_cpt_producers / sizeof k_cpt_producers[0]; i++) {
        if (cps_snp(p, "%s/%s", root, k_cpt_producers[i]) ||
            cps_static_write(p, "/* producer fixture */\n") != 0)
            return 2;
    }
    if (cps_snp(p, "%s/tools/lint/lintc/gate_unrelated_other.c", root) ||
        cps_static_write(p, "/* unrelated lintc fixture */\n") != 0)
        return 2;
    return 0;
}

/* ── synthetic sweep ─────────────────────────────────────────────────── */

struct cpt_counts { int h, m, s; };

static int cpt_counts_read(const struct cp_ctx *c, struct cpt_counts *o)
{
    o->h = o->m = o->s = 0;
    FILE *f = fopen(c->events, "r");
    if (!f)
        return 0;
    char line[64];
    while (fgets(line, sizeof line, f)) {
        int n = 0;
        line[strcspn(line, "\n")] = '\0';
        if (line[0] == 's')
            o->s++;
        else if (lct_parse_int(line + 1, 0, INT_MAX, &n)) {
            if (line[0] == 'H')
                o->h = n > INT_MAX - o->h ? INT_MAX : o->h + n;
            if (line[0] == 'M')
                o->m = n > INT_MAX - o->m ? INT_MAX : o->m + n;
        }
    }
    fclose(f);
    return 0;
}

static void cpt_load_srcs(struct cp_ctx *c, const char *list)
{
    char line[CP_PATH];
    FILE *f = fopen(list, "r");
    c->nsrc = 0;
    while (f && fgets(line, sizeof line, f) && c->nsrc < CP_MAXSRC) {
        char *nl = strchr(line, '\n');
        if (nl)
            *nl = '\0';
        if (line[0])
            snprintf(c->srcs[c->nsrc++], CP_PATH, "%s", line);
    }
    if (f)
        fclose(f);
}

static int cpt_sweep_at(struct cp_ctx *c, const char *base,
                        const char *cachedir, const char *cc,
                        const char *flags_nul, const char *root,
                        const char *srclist_path, int jobs,
                        const char *bad_dep, struct cpt_counts *out)
{
    c->cc = cc;
    c->flags_nul[0] = '\0';
    cps_snp(c->flags_nul, "%s", flags_nul);
    c->nflags = 1;
    c->stub_cc = 1;
    snprintf(c->flags[0], CP_PATH, "%s", "-c");
    if (bad_dep && bad_dep[0])
        snprintf(c->flags[c->nflags++], CP_PATH, "--stub-bad-dep=%s", bad_dep);
    c->jobs = jobs;
    char work[CP_PATH], keep[CP_PATH], keepout[CP_PATH];
    cps_snp(work, "%s/work", base);
    cp_mkdirs(work);
    cps_snp(keep, "%s", c->work);
    cps_snp(c->work, "%s", work);
    cps_snp(keepout, "%s", c->out_dir);
    cps_snp(c->out_dir, "%s/out", base);
    cp_mkdirs(c->out_dir);
    int rc = cp_cache_setup(c, cachedir, root);
    if (rc || !c->cache_on) {
        char m[256];
        cps_snp(m, "the cache refused to enable on a synthetic root (%s)",
                c->cache_off);
        cps_snp(c->work, "%s", keep);
        cps_snp(c->out_dir, "%s", keepout);
        return cpt_fail(m);
    }
    cpt_load_srcs(c, srclist_path);
    rc = cp_cache_plan(c);
    if (rc == 0)
        rc = cp_compile_misses(c);
    cpt_counts_read(c, out);
    cps_snp(c->work, "%s", keep);
    cps_snp(c->out_dir, "%s", keepout);
    return rc;
}

static int cpt_sweep(struct cp_ctx *c, const char *base, const char *cc,
                     const char *flags_nul, const char *root,
                     const char *srclist_path, int jobs,
                     const char *bad_dep, struct cpt_counts *out)
{
    char cachedir[CP_PATH];
    cps_snp(cachedir, "%s/cachedir", base);
    return cpt_sweep_at(c, base, cachedir, cc, flags_nul, root, srclist_path,
                        jobs, bad_dep, out);
}

static int cpt_want(struct cpt_counts *o, int h, int m, int s, const char *msg)
{
    if (o->h == h && o->m == m && o->s == s)
        return 0;
    char mm[256];
    cps_snp(mm, "%s (got %d/%d/%d)", msg, o->h, o->m, o->s);
    return cpt_fail(mm);
}

static int cpt_units(const char *root, const char *list, int n, int rel_paths)
{
    char p[CP_PATH], sd[CP_PATH];
    if (cps_snp(sd, "%s/src", root) || cp_mkdirs(sd) != 0)
        return 2;
    if (cps_snp(p, "%s/src/shared.h", root) ||
        cps_static_write(p, "#define TU_SELFTEST_SHARED 1\n") != 0 ||
        cps_snp(p, "%s/src/only_u1.h", root) ||
        cps_static_write(p, "#define TU_SELFTEST_U1 1\n") != 0)
        return 2;
    FILE *f = fopen(list, "w");
    if (!f)
        return 2;
    for (int i = 0; i < n; i++) {
        char src[CP_PATH];
        cps_snp(src, "%s/src/u%d.c", root, i);
        FILE *u = fopen(src, "w");
        if (!u)
            continue;
        fprintf(u, "#include \"shared.h\"\n");
        if (i == 1)
            fprintf(u, "#include \"only_u1.h\"\n");
        fprintf(u, "int unit_%d(void);\n", i);
        fclose(u);
        if (rel_paths)
            fprintf(f, "src/u%d.c\n", i);
        else
            fprintf(f, "%s\n", src);
    }
    fclose(f);
    return 0;
}

static int cpt_mixed_includes(const char *root)
{
    static const char *const names[] = { "bare.c", "nested/qualified.c",
                                         "nested/regex[1].c" };
    char d[CP_PATH];
    cps_snp(d, "%s/src/nested", root);
    cp_mkdirs(d);
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        char p[CP_PATH];
        cps_snp(p, "%s/src/%s", root, names[i]);
        cps_static_write(p, "/* included body */\n");
    }
    char p[CP_PATH];
    cps_snp(p, "%s/src/u0.c", root);
    FILE *f = fopen(p, "a");
    if (!f)
        return 2;
    fprintf(f, "#include \"bare.c\"\n#include \"nested/qualified.c\"\n"
               "#include \"nested/regex[1].c\"\n");
    fclose(f);
    return 0;
}

static int cpt_runfile_count(const char *runs)
{
    return cp_count_lines(runs);
}

static int cpt_artifacts_eq(struct cp_ctx *c, const char *dira, const char *dirb)
{
    for (int i = 0; i < c->nsrc; i++) {
        char key[CP_PATH], a[CP_PATH], b[CP_PATH];
        cp_key(c->srcs[i], key, sizeof key);
        cps_snp(a, "%s/%s.log", dira, key);
        cps_snp(b, "%s/%s.log", dirb, key);
        if (cp_file_eq(a, b) != 1)
            return 0;
        cps_snp(a, "%s/%s.rc", dira, key);
        cps_snp(b, "%s/%s.rc", dirb, key);
        if (cp_file_eq(a, b) != 1)
            return 0;
    }
    return 1;
}

struct cpt_st {
    struct cp_ctx *c;
    const char *self;
    char base[CP_PATH], root[CP_PATH], list[CP_PATH], flags[CP_PATH];
    char runs[CP_PATH], cold[CP_PATH], real[CP_PATH], realcc[CP_PATH];
    int nflags;
    char flag0[CP_PATH], flag1[CP_PATH], flags_nul[CP_PATH];
    int n;
    struct cpt_counts ct;
};

static int cpt_run_mode(struct cpt_st *st, const char *bad_dep)
{
    return cpt_sweep(st->c, st->base, st->self, st->flags, st->root, st->list,
                     4, bad_dep, &st->ct);
}

static int cpt_run(struct cpt_st *st)
{
    return cpt_run_mode(st, NULL);
}

static int cpt_run_want(struct cpt_st *st, int h, int m, int s, const char *msg)
{
    int rc = cpt_run(st);
    return rc ? rc : cpt_want(&st->ct, h, m, s, msg);
}

static int cpt_setup(struct cpt_st *st)
{
    st->nflags = st->c->nflags;
    snprintf(st->flag0, sizeof st->flag0, "%s", st->c->flags[0]);
    snprintf(st->flag1, sizeof st->flag1, "%s",
             st->nflags > 1 ? st->c->flags[1] : "");
    snprintf(st->flags_nul, sizeof st->flags_nul, "%s", st->c->flags_nul);
    snprintf(st->realcc, sizeof st->realcc, "%s", st->c->cc);
    if (cps_snp(st->base, "%s/tu-cache-selftest", st->c->work) ||
        cp_mkdirs(st->base) != 0)
        return 2;
    char abs_base[PATH_MAX];
    if (!realpath(st->base, abs_base) || cps_snp(st->base, "%s", abs_base))
        return 2;
    if (cps_snp(st->root, "%s/root", st->base) ||
        cps_snp(st->list, "%s/srcs.txt", st->base) ||
        cps_snp(st->flags, "%s/sflags.nul", st->base) ||
        cps_snp(st->runs, "%s/runs", st->base) ||
        cps_snp(st->cold, "%s/cold-out", st->base))
        return 2;
    if (cpt_seed_producers(st->root) != 0)
        return 2;
    setenv("ZCL_TU_CACHE_SELFTEST_FORCE", "1", 1);
    setenv("ZCL_TU_STUB_RUNS", st->runs, 1);
    FILE *ff = fopen(st->flags, "wb");
    if (!ff)
        return 2;
    fputs("-c", ff);
    fputc('\0', ff);
    fclose(ff);
    st->n = 16;
    if (cpt_units(st->root, st->list, st->n, 0) || cpt_mixed_includes(st->root))
        return 2;
    return cps_static_write(st->runs, "") != 0;
}

/* (1) a cold run misses and stores everything, and the planted failure fails */
static int cpt_cold(struct cpt_st *st)
{
    char u7rc[CP_PATH], u7src[CP_PATH], u7key[CP_PATH], first[32];
    int rc = cpt_run_want(st, 0, st->n, st->n, "cold run was not 0/16/16");
    if (rc)
        return rc;
    if (cps_snp(u7src, "%s/src/u7.c", st->root))
        return 2;
    cp_key(u7src, u7key, sizeof u7key);
    if (cps_snp(u7rc, "%s/out/%s.rc", st->base, u7key))
        return 2;
    if (cp_first_line(u7rc, first, sizeof first) != 0 || strcmp(first, "1") != 0)
        return cpt_fail("the planted failing unit did not fail on the cold run");
    cp_mkdirs(st->cold);
    char od[CP_PATH];
    cps_snp(od, "%s/out", st->base);
    cpt_copy_dir(od, st->cold);
    return 0;
}

/* (2) warm runs are 100% hit, byte-identical, with no recompiles */
static int cpt_warm(struct cpt_st *st)
{
    int before = cpt_runfile_count(st->runs);
    int rc = cpt_run_want(st, st->n, 0, 0, "warm run was not 16/0/0");
    if (rc)
        return rc;
    if (cpt_runfile_count(st->runs) != before)
        return cpt_fail("a warm run still invoked the compiler");
    char od[CP_PATH];
    cps_snp(od, "%s/out", st->base);
    if (!cpt_artifacts_eq(st->c, st->cold, od))
        return cpt_fail("a replayed artifact differs from the cold artifact");
    return cpt_run_want(st, st->n, 0, 0, "third run was not 16/0");
}

static int cpt_corrupt_symlink_escape(struct cpt_st *st, const char *u7,
                                      const char *sha)
{
    char out_h[CP_PATH], esc_link[CP_PATH], out_sha[CP_SHA];
    char ent[CP_PATH * 2], forged[256];
    if (cps_snp(out_h, "%s/outside_dep.h", st->base) ||
        cps_snp(esc_link, "%s/src/escape_link.h", st->root) ||
        cps_static_write(out_h, "#define OUTSIDE 1\n") != 0 ||
        cp_sha256_file(out_h, out_sha) != 0 ||
        symlink(out_h, esc_link) != 0)
        return 2;
    int rc = cpt_run_want(st, 0, st->n, st->n,
                          "adding symlink did not change layout salt");
    if (!rc && (cp_cache_entry_path(st->c, u7, sha, ent, sizeof ent) != 0 ||
                cps_snp(forged, "v4 0 1 0\n%s R src/escape_link.h\n", out_sha) ||
                cps_static_write(ent, forged) != 0))
        rc = 2;
    if (!rc)
        rc = cpt_run_want(st, st->n - 1, 1, 1,
                          "R entry escaping cache_root via symlink hit");
    unlink(esc_link);
    return rc ? rc : cpt_run_want(st, st->n, 0, 0,
                                  "removing symlink did not restore salt");
}

/* (2b) corrupt v4 cache entries (rc overflow, truncation, trailing bytes,
 * traversal dep, bad hex, symlink escape) must fail closed as misses. */
static int cpt_corrupt_entries(struct cpt_st *st)
{
    static const char *const bad_entries[] = {
        "v4 99999999999 1 0\n0000000000000000000000000000000000000000000000000000000000000000 R src/u7.c\n",
        "v4 0 1 50\n0000000000000000000000000000000000000000000000000000000000000000 R src/u7.c\nshort",
        "v4 0 1 0\n0000000000000000000000000000000000000000000000000000000000000000 R ../escape.h\n",
        "v4 0 1 0\n0000000000000000000000000000000000000000000000000000000000000000 R src/nonexistent.h\n",
        "v4 0 1 0\n0000000000000000000000000000000000000000000000000000000000000000 A /usr/../etc/passwd\n",
        "v4 0 1 0\n0000000000000000000000000000000000000000000000000000000000000000 A /usr//double\n",
        "v4 0 1 0\n0000000000000000000000000000000000000000000000000000000000000000 A /usr/./dot\n",
        "v4 0 1 0\nzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz R src/u7.c\n"
    };
    char u7[CP_PATH], sha[CP_SHA], ent[CP_PATH * 2];
    if (cps_snp(u7, "%s/src/u7.c", st->root) || cp_sha256_file(u7, sha) != 0 ||
        cp_cache_entry_path(st->c, u7, sha, ent, sizeof ent) != 0)
        return 2;
    for (size_t i = 0; i < sizeof bad_entries / sizeof bad_entries[0]; i++) {
        cps_static_write(ent, bad_entries[i]);
        int rc = cpt_run_want(st, st->n - 1, 1, 1,
                              "a corrupt cache entry was replayed as a hit");
        if (rc)
            return rc;
    }
    /* Append one extra byte past the valid stored log -> trailing garbage miss. */
    FILE *af = fopen(ent, "ab");
    if (!af)
        return 2;
    fputc('X', af);
    fclose(af);
    int rc = cpt_run_want(st, st->n - 1, 1, 1,
                          "a cache entry with trailing garbage replayed as a hit");
    return rc ? rc : cpt_corrupt_symlink_escape(st, u7, sha);
}

/* (2c) the summary counts whole "H n" and "M n" rows only. */
static int cpt_summary_case(struct cpt_st *st)
{
    static const char text[] =
        "H 3\nM 2\ns\nh 9\nH 4\nM x\nH 99999999999999999999\nH \n"
        "H 5 junk\nM 3\ns with a tail\nM 7x\nH4\n";
    static const char want[] = "tu-cache: 11 hit, 5 miss, 2 stored";
    char path[CP_PATH], cap[CP_PATH], keep[CP_PATH], line[128];
    int rc = 2, ok = 0;
    if (cps_snp(path, "%s.junk", st->c->events) ||
        cps_snp(cap, "%s.summary", st->c->events) ||
        cps_static_write(path, text) != 0)
        return cpt_fail("cannot write the junk events fixture");
    fflush(stdout);
    int saved = dup(1);
    if (saved >= 0 && freopen(cap, "w", stdout)) {
        cps_snp(keep, "%s", st->c->events);
        cps_snp(st->c->events, "%s", path);
        rc = cp_cache_summary(st->c);
        cps_snp(st->c->events, "%s", keep);
        fflush(stdout);
        dup2(saved, 1);
    }
    if (saved >= 0)
        close(saved);
    if (rc == 0) {
        FILE *f = fopen(cap, "r");
        if (f) {
            while (fgets(line, sizeof line, f))
                ok |= strstr(line, want) != NULL;
            fclose(f);
        }
    }
    unlink(path);
    unlink(cap);
    return ok ? 0 : cpt_fail("the summary counted a junk hit/miss row, or "
                             "printed no total");
}

/* (3) editing an included C body misses ONLY u0.c (15 hit, 1 miss, 1 stored) */
static int cpt_included(struct cpt_st *st)
{
    static const char *const inc[] = { "bare.c", "nested/qualified.c",
                                       "nested/regex[1].c" };
    for (size_t i = 0; i < sizeof inc / sizeof inc[0]; i++) {
        char p[CP_PATH], m[128];
        cps_snp(p, "%s/src/%s", st->root, inc[i]);
        cps_static_write(p, "/* changed included body */\n");
        cps_snp(m, "editing u0-only included C body '%s' did not miss exactly 1",
                inc[i]);
        int rc = cpt_run_want(st, st->n - 1, 1, 1, m);
        if (rc)
            return rc;
    }
    return 0;
}

/* (4) targeted header edit misses 1, shared header edit misses all, .c edit
 * misses 1 and revert hits; missing dep fails closed on lookup. */
static int cpt_edits(struct cpt_st *st)
{
    char sh[CP_PATH], u1h[CP_PATH], u3[CP_PATH];
    cps_snp(sh, "%s/src/shared.h", st->root);
    cps_snp(u1h, "%s/src/only_u1.h", st->root);
    cps_snp(u3, "%s/src/u3.c", st->root);
    cps_static_write(u1h, "#define TU_SELFTEST_U1 2\n");
    int rc = cpt_run_want(st, st->n - 1, 1, 1,
                          "editing u1-only header did not miss only u1");
    if (rc)
        return rc;
    /* Deleting an included header after caching changes layout salt -> all miss. */
    if (unlink(u1h) != 0)
        return 2;
    rc = cpt_run_mode(st, "absent");
    if (!rc)
        rc = cpt_want(&st->ct, 0, st->n, 0,
                      "deleting a cached dep header still hit");
    if (rc)
        return rc;
    cps_static_write(u1h, "#define TU_SELFTEST_U1 2\n");
    rc = cpt_run_want(st, st->n, 0, 0,
                      "restoring identical u1-only header did not hit");
    if (rc)
        return rc;
    cps_static_write(sh, "#define TU_SELFTEST_SHARED 2\n");
    rc = cpt_run_want(st, 0, st->n, st->n,
                      "editing shared header left stale entries");
    if (rc)
        return rc;
    cps_static_write(u3, "#include \"shared.h\"\nint unit_3(int);\n");
    rc = cpt_run_want(st, st->n - 1, 1, 1, "editing one TU was not 15/1");
    if (rc)
        return rc;
    cps_static_write(u3, "#include \"shared.h\"\nint unit_3(void);\n");
    return cpt_run_want(st, st->n, 0, 0, "reverting one TU was not 16/0");
}

/* (5) malformed / absent / empty / missing-dep / fatal depfiles fail closed */
static int cpt_bad_dep_modes(struct cpt_st *st)
{
    static const char *const modes[] = { "absent", "malformed", "empty",
                                         "missing_dep", "fatal" };
    char sub[CP_PATH], lst[CP_PATH], u0[CP_PATH];
    if (cps_snp(sub, "%s/bad-dep", st->base) ||
        cps_snp(lst, "%s/one.txt", sub) ||
        cps_snp(u0, "%s/src/u0.c\n", st->root) ||
        cp_mkdirs(sub) != 0 || cps_static_write(lst, u0) != 0)
        return 2;
    for (size_t i = 0; i < sizeof modes / sizeof modes[0]; i++) {
        char mbase[CP_PATH], msg[160];
        if (cps_snp(mbase, "%s/%s", sub, modes[i]))
            return 2;
        int rc = cpt_sweep(st->c, mbase, st->self, st->flags, st->root, lst,
                           1, modes[i], &st->ct);
        cps_snp(msg, "bad dep mode '%s' stored an entry", modes[i]);
        if (rc || cpt_want(&st->ct, 0, 1, 0, msg))
            return rc ? rc : 1;
        /* Next enabled run must NOT hit anything from the failed store. */
        rc = cpt_sweep(st->c, mbase, st->self, st->flags, st->root, lst,
                       1, NULL, &st->ct);
        cps_snp(msg, "run after bad dep mode '%s' got a stale hit", modes[i]);
        if (rc || cpt_want(&st->ct, 0, 1, 1, msg))
            return rc ? rc : 1;
    }
    return 0;
}

/* ── env save/restore helper for HOME / XDG tests ────────────────────── */

struct cpt_env_save {
    char *home, *xdg, *cdir, *force, *cpath, *cinc, *cppinc, *objcinc, *ccfg;
    char cwd[CP_PATH];
};

static char *cpt_dup_env(const char *k)
{
    const char *v = getenv(k);
    return v ? strdup(v) : NULL;
}

static void cpt_restore_env_one(const char *k, char *v)
{
    if (v)
        setenv(k, v, 1);
    else
        unsetenv(k);
    free(v);
}

static int cpt_env_push(struct cpt_env_save *s)
{
    memset(s, 0, sizeof *s);
    if (!getcwd(s->cwd, sizeof s->cwd))
        return 2;
    s->home = cpt_dup_env("HOME");
    s->xdg = cpt_dup_env("XDG_CACHE_HOME");
    s->cdir = cpt_dup_env("ZCL_LINT_TU_CACHE_DIR");
    s->force = cpt_dup_env("ZCL_TU_CACHE_SELFTEST_FORCE");
    s->cpath = cpt_dup_env("CPATH");
    s->cinc = cpt_dup_env("C_INCLUDE_PATH");
    s->cppinc = cpt_dup_env("CPLUS_INCLUDE_PATH");
    s->objcinc = cpt_dup_env("OBJC_INCLUDE_PATH");
    s->ccfg = cpt_dup_env("CLANG_CONFIG_FILE");
    return 0;
}

static void cpt_env_pop(struct cpt_env_save *s)
{
    if (s->cwd[0] && chdir(s->cwd) != 0)
        fprintf(stderr, "tu-cache selftest: chdir('%s') failed\n", s->cwd);
    cpt_restore_env_one("HOME", s->home);
    cpt_restore_env_one("XDG_CACHE_HOME", s->xdg);
    cpt_restore_env_one("ZCL_LINT_TU_CACHE_DIR", s->cdir);
    cpt_restore_env_one("ZCL_TU_CACHE_SELFTEST_FORCE", s->force);
    cpt_restore_env_one("CPATH", s->cpath);
    cpt_restore_env_one("C_INCLUDE_PATH", s->cinc);
    cpt_restore_env_one("CPLUS_INCLUDE_PATH", s->cppinc);
    cpt_restore_env_one("OBJC_INCLUDE_PATH", s->objcinc);
    cpt_restore_env_one("CLANG_CONFIG_FILE", s->ccfg);
}

static int cpt_disabled_body(struct cpt_st *st, const char *dbase,
                             const char *dcache)
{
    struct cp_ctx *c = st->c;
    struct stat sb;
    cps_snp(c->work, "%s/work", dbase);
    cps_snp(c->out_dir, "%s/out", dbase);
    cp_mkdirs(c->work);
    cp_mkdirs(c->out_dir);
    c->cc = st->self;
    c->stub_cc = 1;
    c->nflags = 1;
    snprintf(c->flags[0], CP_PATH, "-c");
    cps_snp(c->flags_nul, "%s", st->flags);
    cpt_load_srcs(c, st->list);
    int rc = cp_cache_setup(c, NULL, st->root);
    if (!rc && c->cache_on)
        return cpt_fail("ZCL_LINT_TU_CACHE=0 did not disable the cache");
    if (!rc && (cp_cache_plan(c) != 0 || c->nmiss != c->nsrc))
        return cpt_fail("disabled cache did not plan all sources as misses");
    if (!rc && cp_compile_misses(c) != 0)
        return cpt_fail("disabled cache failed to compile misses");
    if (!rc && stat(dcache, &sb) == 0)
        return cpt_fail("ZCL_LINT_TU_CACHE=0 created a cache directory");
    return rc;
}

/* (6) ZCL_LINT_TU_CACHE=0: neither reads nor writes, next enabled run misses */
static int cpt_disabled(struct cpt_st *st)
{
    struct cpt_env_save ev;
    if (cpt_env_push(&ev))
        return 2;
    char dbase[CP_PATH], dhome[CP_PATH], dcache[CP_PATH];
    if (cps_snp(dbase, "%s/disabled", st->base) ||
        cps_snp(dhome, "%s/home", dbase) ||
        cps_snp(dcache, "%s/.cache", dhome) ||
        cp_mkdirs(dhome) != 0) {
        cpt_env_pop(&ev);
        return 2;
    }
    unsetenv("ZCL_TU_CACHE_SELFTEST_FORCE");
    unsetenv("ZCL_LINT_TU_CACHE_DIR");
    unsetenv("XDG_CACHE_HOME");
    setenv("HOME", dhome, 1);
    setenv("ZCL_LINT_TU_CACHE", "0", 1);
    int rc = cpt_disabled_body(st, dbase, dcache);
    unsetenv("ZCL_LINT_TU_CACHE");
    if (!rc) {
        rc = cpt_sweep_at(st->c, dbase, NULL, st->self, st->flags, st->root,
                          st->list, 2, NULL, &st->ct);
        if (!rc)
            rc = cpt_want(&st->ct, 0, st->n, st->n,
                          "enabled run after ZCL_LINT_TU_CACHE=0 got a hit");
    }
    cpt_env_pop(&ev);
    return rc;
}

/* ── cross-worktree, compiler-bytes, producer/non-producer proofs ────── */

static int cpt_make_alt_cc(const char *self, const char *dst)
{
    FILE *in = fopen(self, "rb");
    if (!in)
        return 2;
    FILE *out = fopen(dst, "wb");
    if (!out) {
        fclose(in);
        return 2;
    }
    char buf[16384];
    size_t n;
    int bad = 0;
    while ((n = fread(buf, 1, sizeof buf, in)) > 0)
        if (fwrite(buf, 1, n, out) != n) { bad = 1; break; }
    if (ferror(in))
        bad = 1;
    static const char tail[] = "\n/* z23-selftest-alt-compiler-bytes */\n";
    if (!bad && fwrite(tail, 1, sizeof tail - 1, out) != sizeof tail - 1)
        bad = 1;
    fclose(in);
    if (fclose(out) != 0)
        bad = 1;
    if (bad || chmod(dst, 0755) != 0)
        return 2;
    return 0;
}

struct cpt_xw {
    char base[CP_PATH], home[CP_PATH], altcc[CP_PATH];
    char wt[2][CP_PATH], wbase[2][CP_PATH], list[2][CP_PATH];
    int n;
};

static int cpt_xw_setup(struct cpt_st *st, struct cpt_xw *x)
{
    x->n = 6;
    if (cps_snp(x->base, "%s/xw", st->base) ||
        cps_snp(x->home, "%s/home", x->base) ||
        cps_snp(x->altcc, "%s/stub_cc_alt", x->base) ||
        cp_mkdirs(x->home) != 0 ||
        cpt_make_alt_cc(st->self, x->altcc) != 0)
        return 2;
    static const char *const names[2] = { "wt_alpha_one", "wt_beta_different" };
    for (int i = 0; i < 2; i++) {
        if (cps_snp(x->wbase[i], "%s/%s_work", x->base, names[i]) ||
            cps_snp(x->wt[i], "%s/%s_tree", x->base, names[i]) ||
            cps_snp(x->list[i], "%s/srcs.txt", x->wbase[i]) ||
            cp_mkdirs(x->wbase[i]) != 0 ||
            cpt_seed_producers(x->wt[i]) != 0 ||
            cpt_units(x->wt[i], x->list[i], x->n, 1) != 0)
            return 2;
    }
    return 0;
}

static int cpt_xw_run(struct cpt_st *st, const struct cpt_xw *x, int idx,
                      const char *cc, int h, int m, int s, const char *msg)
{
    if (chdir(x->wt[idx]) != 0)
        return 2;
    int rc = cpt_sweep_at(st->c, x->wbase[idx], NULL, cc, st->flags, ".",
                          x->list[idx], 2, NULL, &st->ct);
    return rc ? rc : cpt_want(&st->ct, h, m, s, msg);
}

static int cpt_xw_producer_and_cc(struct cpt_st *st, const struct cpt_xw *x)
{
    /* Same --version line + different compiler binary bytes -> misses all. */
    int rc = cpt_xw_run(st, x, 1, x->altcc, 0, x->n, x->n,
                        "different compiler binary bytes still hit");
    if (rc)
        return rc;
    /* Control with original binary still hits. */
    rc = cpt_xw_run(st, x, 1, st->self, x->n, 0, 0,
                    "original compiler binary control missed");
    if (rc)
        return rc;
    /* Byte edit of a producer file misses all; restoring hits again. */
    char prod[CP_PATH], other[CP_PATH];
    if (cps_snp(prod, "%s/tools/lint/lintc/gate_clang_portability_cache.c",
                x->wt[1]) ||
        cps_snp(other, "%s/tools/lint/lintc/gate_unrelated_other.c", x->wt[1]))
        return 2;
    cps_static_write(prod, "/* modified producer byte */\n");
    rc = cpt_xw_run(st, x, 1, st->self, 0, x->n, x->n,
                    "editing gate_clang_portability_cache.c still hit");
    if (rc)
        return rc;
    cps_static_write(prod, "/* producer fixture */\n");
    rc = cpt_xw_run(st, x, 1, st->self, x->n, 0, 0,
                    "restoring gate_clang_portability_cache.c missed");
    if (rc)
        return rc;
    /* Missing producer file disables cache fail-closed. */
    if (unlink(prod) != 0 || chdir(x->wt[1]) != 0)
        return 2;
    st->c->cc = st->self;
    st->c->stub_cc = 1;
    cps_snp(st->c->flags_nul, "%s", st->flags);
    cps_snp(st->c->work, "%s/work", x->wbase[1]);
    if (cp_cache_setup(st->c, NULL, ".") != 0 || st->c->cache_on)
        return cpt_fail("missing producer file still enabled cache");
    cps_static_write(prod, "/* producer fixture */\n");
    /* Byte edit of an unrelated tools/lint/lintc/ file STILL HITS all. */
    cps_static_write(other, "/* unrelated edit should not invalidate */\n");
    rc = cpt_xw_run(st, x, 1, st->self, x->n, 0, 0,
                    "editing unrelated lintc file invalidated cache");
    if (rc)
        return rc;
    /* Changing inherited CPATH (non-empty and empty vs unset) must miss all. */
    setenv("CPATH", x->base, 1);
    rc = cpt_xw_run(st, x, 1, st->self, 0, x->n, x->n,
                    "changing CPATH still hit cached entries");
    if (rc)
        return rc;
    setenv("CPATH", "", 1);
    rc = cpt_xw_run(st, x, 1, st->self, 0, x->n, x->n,
                    "empty CPATH collided with unset CPATH");
    unsetenv("CPATH");
    return rc ? rc : cpt_xw_run(st, x, 1, st->self, x->n, 0, 0,
                                "restoring unset CPATH did not hit");
}

static int cpt_cross_worktree(struct cpt_st *st)
{
    struct cpt_env_save ev;
    if (cpt_env_push(&ev))
        return 2;
    struct cpt_xw x;
    int rc = cpt_xw_setup(st, &x);
    if (!rc) {
        unsetenv("ZCL_LINT_TU_CACHE_DIR");
        unsetenv("XDG_CACHE_HOME");
        unsetenv("ZCL_TU_CACHE_SELFTEST_FORCE");
        setenv("HOME", x.home, 1);
        rc = cpt_xw_run(st, &x, 0, st->self, 0, x.n, x.n,
                        "cross-worktree tree 1 cold was not 0/N/N");
    }
    int before = cpt_runfile_count(st->runs);
    if (!rc)
        rc = cpt_xw_run(st, &x, 1, st->self, x.n, 0, 0,
                        "cross-worktree tree 2 was not N/0/0");
    if (!rc && cpt_runfile_count(st->runs) != before)
        rc = cpt_fail("cross-worktree warm hit still invoked compiler");
    if (!rc) {
        char oa[CP_PATH], ob[CP_PATH];
        cps_snp(oa, "%s/out", x.wbase[0]);
        cps_snp(ob, "%s/out", x.wbase[1]);
        if (!cpt_artifacts_eq(st->c, oa, ob))
            rc = cpt_fail("cross-worktree replayed artifacts differ");
    }
    /* Targeted header edit in tree 2 misses ONLY u1.c; others still hit. */
    if (!rc) {
        char h1[CP_PATH];
        cps_snp(h1, "%s/src/only_u1.h", x.wt[1]);
        cps_static_write(h1, "#define TU_SELFTEST_U1 99\n");
        rc = cpt_xw_run(st, &x, 1, st->self, x.n - 1, 1, 1,
                        "cross-worktree targeted header edit missed wrong count");
        cps_static_write(h1, "#define TU_SELFTEST_U1 1\n");
        if (!rc)
            rc = cpt_xw_run(st, &x, 1, st->self, x.n - 1, 1, 1,
                            "cross-worktree header restore did not re-store");
    }
    if (!rc)
        rc = cpt_xw_producer_and_cc(st, &x);
    cpt_env_pop(&ev);
    return rc;
}

/* (8) real wiring: real compiler, real flags, one real source. */
struct cpt_real {
    char rdir[CP_PATH], rlog[CP_PATH], rrc[CP_PATH], clog[CP_PATH], crc[CP_PATH];
};

static void cpt_copy_file(const char *from, const char *to)
{
    char b[8192];
    size_t t;
    FILE *in = fopen(from, "rb"), *out = fopen(to, "wb");
    while (in && out && (t = fread(b, 1, sizeof b, in)) > 0)
        fwrite(b, 1, t, out);
    if (in)
        fclose(in);
    if (out)
        fclose(out);
}

static int cpt_real_cold(struct cpt_st *st, struct cpt_real *r)
{
    struct cp_ctx *c = st->c;
    char rwork[CP_PATH], rcachedir[CP_PATH], key[CP_PATH];
    if (cps_snp(r->rdir, "%s/real", st->base) ||
        cps_snp(rcachedir, "%s/cachedir", r->rdir) ||
        cps_snp(rwork, "%s/rwork", r->rdir))
        return 2;
    cp_mkdirs(rwork);
    snprintf(c->cc_buf, sizeof c->cc_buf, "%s", st->realcc);
    c->cc = c->cc_buf;
    c->stub_cc = 0;
    c->nflags = st->nflags;
    snprintf(c->flags[0], CP_PATH, "%s", st->flag0);
    if (st->nflags > 1)
        snprintf(c->flags[1], CP_PATH, "%s", st->flag1);
    snprintf(c->flags_nul, sizeof c->flags_nul, "%s", st->flags_nul);
    c->jobs = 1;
    cps_snp(c->work, "%s", rwork);
    cps_snp(c->out_dir, "%s/out", r->rdir);
    cp_mkdirs(c->out_dir);
    c->nsrc = 1;
    snprintf(c->srcs[0], CP_PATH, "%s", st->real);
    int rc = cp_cache_setup(c, rcachedir, ".");
    if (rc || !c->cache_on)
        return cpt_fail("the real gate configuration disabled the cache");
    rc = cp_cache_plan(c);
    if (rc)
        return rc;
    if (c->nmiss != 1)
        return cpt_fail("a fresh generation served the source without "
                        "compiling it");
    rc = cp_compile_one(c, st->real);
    cp_key(st->real, key, sizeof key);
    if (cps_snp(r->rlog, "%s/%s.log", c->out_dir, key) ||
        cps_snp(r->rrc, "%s/%s.rc", c->out_dir, key) ||
        cps_snp(r->clog, "%s/cold.log", r->rdir) ||
        cps_snp(r->crc, "%s/cold.rc", r->rdir))
        return 2;
    return rc;
}

static int cpt_real_replay(struct cpt_st *st, const struct cpt_real *r)
{
    struct cp_ctx *c = st->c;
    cpt_copy_file(r->rlog, r->clog);
    cpt_copy_file(r->rrc, r->crc);
    unlink(r->rlog);
    unlink(r->rrc);
    int rc = cp_cache_plan(c);
    if (rc)
        return rc;
    if (c->nmiss != 0)
        return cpt_fail("the real compiler's stored result did not replay");
    if (cp_file_eq(r->rlog, r->clog) != 1)
        return cpt_fail("the real compiler's replayed log differs from its "
                        "cold log");
    if (cp_file_eq(r->rrc, r->crc) != 1)
        return cpt_fail("the real compiler's replayed status differs from its "
                        "cold status");
    return 0;
}

static int cpt_real_init_ctx(struct cp_ctx *c, const char *realcc,
                             const char *wdir, const char *src_rel)
{
    static const char *const fl[] = {
        "-std=c23", "-Wall", "-Wextra", "-Werror", "-pedantic",
        "-fsyntax-only", "-Iinc_first", "-Iinc_second"
    };
    if (cps_snp(c->work, "%s/work", wdir) ||
        cps_snp(c->out_dir, "%s/out", wdir) ||
        cps_snp(c->flags_nul, "%s/flags.nul", wdir) ||
        cp_mkdirs(c->work) != 0 || cp_mkdirs(c->out_dir) != 0)
        return 2;
    FILE *ff = fopen(c->flags_nul, "wb");
    if (!ff)
        return 2;
    for (size_t i = 0; i < sizeof fl / sizeof fl[0]; i++) {
        snprintf(c->flags[c->nflags++], CP_PATH, "%s", fl[i]);
        fprintf(ff, "%s%c", fl[i], '\0');
    }
    const char *pkg = "-Icontexts/commons/packages/zsynthetic_test/include";
    if (access(pkg + 2, F_OK) == 0) {
        snprintf(c->flags[c->nflags++], CP_PATH, "%s", pkg);
        fprintf(ff, "%s%c", pkg, '\0');
    }
    fclose(ff);
    snprintf(c->cc_buf, sizeof c->cc_buf, "%s", realcc);
    c->cc = c->cc_buf;
    c->jobs = 1;
    c->nsrc = 1;
    snprintf(c->srcs[0], CP_PATH, "%s", src_rel);
    return 0;
}

static int cpt_real_one(const char *realcc, const char *tree, const char *wdir,
                        const char *cachedir, const char *src_rel,
                        struct cpt_counts *ct, int *compile_rc)
{
    struct cp_ctx *c = zcl_calloc(1, sizeof *c, "cp_real_neg_ctx");
    if (!c)
        return 2;
    int rc = chdir(tree) == 0 ? cpt_real_init_ctx(c, realcc, wdir, src_rel) : 2;
    if (!rc) rc = cp_cache_setup(c, cachedir, ".");
    if (!rc && !c->cache_on)
        rc = cpt_fail("real negative-include fixture disabled cache");
    if (!rc) rc = cp_cache_plan(c);
    if (!rc) rc = cp_compile_misses(c);
    if (!rc) {
        cpt_counts_read(c, ct);
        char key[CP_PATH], rcf[CP_PATH], line[32];
        cp_key(src_rel, key, sizeof key);
        if (cps_snp(rcf, "%s/%s.rc", c->out_dir, key) ||
            cp_first_line(rcf, line, sizeof line) != 0 ||
            !lct_parse_int(line, 0, 255, compile_rc))
            rc = 2;
    }
    free(c);
    return rc;
}

static int cpt_seed_neg_tree(const char *tree, const char *src_rel,
                             const char *src_body, const char *h2_body)
{
    char d1[CP_PATH], d2[CP_PATH], ds[CP_PATH], p[CP_PATH];
    if (cpt_seed_producers(tree) != 0 ||
        cps_snp(d1, "%s/inc_first", tree) ||
        cps_snp(d2, "%s/inc_second", tree) ||
        cps_snp(ds, "%s/src", tree) ||
        cp_mkdirs(d1) != 0 || cp_mkdirs(d2) != 0 || cp_mkdirs(ds) != 0 ||
        cps_snp(p, "%s/%s", tree, src_rel) ||
        cps_static_write(p, src_body) != 0)
        return 2;
    if (h2_body && (cps_snp(p, "%s/inc_second/cfg.h", tree) ||
                    cps_static_write(p, h2_body) != 0))
        return 2;
    return 0;
}

static int cpt_real_expect(const char *realcc, const char *tree,
                           const char *wdir, const char *cd,
                           const char *src_rel, int h, int m, int s,
                           int want_zero_rc, const char *msg)
{
    struct cpt_counts ct;
    int crc = -1;
    int rc = cpt_real_one(realcc, tree, wdir, cd, src_rel, &ct, &crc);
    if (rc)
        return rc;
    if (s >= 0 && cpt_want(&ct, h, m, s, msg))
        return 1;
    if (s < 0 && (ct.h != h || ct.m != m))
        return cpt_fail(msg);
    if ((crc == 0) != (want_zero_rc != 0))
        return cpt_fail(msg);
    return 0;
}

static int cpt_add_package(void)
{
    const char *dir = "contexts/commons/packages/zsynthetic_test/include/zsynthetic_test";
    char header[CP_PATH];
    return cp_mkdirs(dir) || cps_snp(header, "%s/zsynthetic_test.h", dir) ||
           cps_static_write(header, "#define NEW_PACKAGE 1\n");
}

static int cpt_real_shadow_case(const char *realcc, const char *nb,
                                const char *cd)
{
    static const char k_sh_src[] =
        "#include \"cfg.h\"\nint main_cfg(void);\n"
        "int main_cfg(void) { return CFG_VAL; }\n";
    char t1[CP_PATH], t2[CP_PATH], w1[CP_PATH], w2[CP_PATH], shadow[CP_PATH];
    if (cps_snp(t1, "%s/sh1", nb) || cps_snp(t2, "%s/sh2", nb) ||
        cps_snp(w1, "%s/w1", nb) || cps_snp(w2, "%s/w2", nb) ||
        cpt_seed_neg_tree(t1, "src/main.c", k_sh_src, "#define CFG_VAL 7\n") ||
        cpt_seed_neg_tree(t2, "src/main.c", k_sh_src, "#define CFG_VAL 7\n"))
        return 2;
    int rc = cpt_real_expect(realcc, t1, w1, cd, "src/main.c", 0, 1, 1, 1,
                             "shadow cold was not 0/1/1");
    if (!rc)
        rc = cpt_real_expect(realcc, t2, w2, cd, "src/main.c", 1, 0, 0, 1,
                             "shadow cross-tree was not 1/0/0");
    if (rc)
        return rc;
    if (cpt_add_package()) return 2;
    rc = cpt_real_expect(realcc, t2, w2, cd, "src/main.c", 1, 0, 0, 1,
                         "unrelated package split the cache");
    if (rc) return rc;
    if (cps_snp(shadow, "%s/inc_first/cfg.h", t2) ||
        cps_static_write(shadow, "#error shadowed_cfg_must_fail\n") != 0)
        return 2;
    return cpt_real_expect(realcc, t2, w2, cd, "src/main.c", 0, 1, -1, 0,
                           "absent->present header shadowing got stale hit");
}

static int cpt_package_probe(const char *realcc, const char *nb, const char *cd,
                             const char *name, const char *src)
{
    char tree[CP_PATH], work[CP_PATH];
    if (cps_snp(tree, "%s/%s", nb, name) || cps_snp(work, "%s/pwork", nb) ||
        cpt_seed_neg_tree(tree, "src/pkg.c", src, NULL)) return 2;
    int rc = cpt_real_expect(realcc, tree, work, cd, "src/pkg.c", 0, 1, 1, 1,
                             "package probe did not cache");
    if (rc) return rc;
    if (cpt_add_package() ||
        cps_static_write("contexts/commons/packages/zsynthetic_test/README.md", "\n"))
        return 2;
    return cpt_real_expect(realcc, tree, work, cd, "src/pkg.c", 0, 1, -1, 0,
                           name);
}

static int cpt_real_has_include_case(const char *realcc, const char *nb,
                                     const char *cd)
{
    static const char k_hi_src[] =
        "#if __has_include(\"opt_feature.h\")\n#include \"opt_feature.h\"\n"
        "#else\n#define OPT_VAL 0\n#endif\n"
        "int probe_fn(void);\nint probe_fn(void) { return OPT_VAL; }\n";
    char th[CP_PATH], wh[CP_PATH], opt_h[CP_PATH];
    if (cps_snp(th, "%s/hi", nb) || cps_snp(wh, "%s/wh", nb) ||
        cpt_seed_neg_tree(th, "src/probe.c", k_hi_src, NULL))
        return 2;
    int rc = cpt_real_expect(realcc, th, wh, cd, "src/probe.c", 0, 1, 1, 1,
                             "__has_include cold was not 0/1/1");
    if (!rc)
        rc = cpt_real_expect(realcc, th, wh, cd, "src/probe.c", 1, 0, 0, 1,
                             "__has_include warm was not 1/0/0");
    if (rc)
        return rc;
    if (cps_snp(opt_h, "%s/inc_first/opt_feature.h", th) ||
        cps_static_write(opt_h, "#error opt_feature_appeared\n") != 0)
        return 2;
    return cpt_real_expect(realcc, th, wh, cd, "src/probe.c", 0, 1, -1, 0,
                           "__has_include false->true got stale hit");
}

/* Real-compiler proofs for (a) absent->present header shadowing across trees
 * and (b) __has_include flipping false->true. */
static int cpt_real_neg_includes(struct cpt_st *st)
{
    struct cpt_env_save ev;
    if (cpt_env_push(&ev))
        return 2;
    char nb[CP_PATH], cd[CP_PATH];
    int rc = 2;
    if (!cps_snp(nb, "%s/neg-inc", st->base) &&
        !cps_snp(cd, "%s/cachedir", nb)) {
        rc = cpt_real_shadow_case(st->realcc, nb, cd);
        if (!rc)
            rc = cpt_package_probe(st->realcc, nb, cd, "spliced",
                "#if __has_include(<zsynthetic_\\\ntest/zsynthetic_\\\ntest.h>)\n"
                "#error package_appeared\n#endif\nint package_probe;\n");
        if (!rc)
            rc = cpt_package_probe(st->realcc, nb, cd, "parent",
                "#if __has_include(<../README.md>)\n"
                "#error package_parent_appeared\n#endif\nint parent_probe;\n");
        if (!rc)
            rc = cpt_package_probe(st->realcc, nb, cd, "computed",
                "#define CAT(a,b) a##b\n#define HEADER(x) <x/x.h>\n"
                "#define HAS(a,b) CAT(__has_,include)(HEADER(CAT(a,b)))\n"
                "#if HAS /* split */ (zsynthetic_,test)\n"
                "#error package_appeared\n#endif\nint macro_probe;\n");
        if (!rc)
            rc = cpt_package_probe(st->realcc, nb, cd, "object",
                "#define CAT(a,b) a##b\n#define OP(a,b,c) a##b##c\n"
                "#define HEADER(x) <x/x.h>\n"
                "#define CHECK OP(__,has_,include)(HEADER(CAT(zsynthetic_,test)))\n"
                "#if CHECK\n#error package_appeared\n#endif\nint object_probe;\n");
        if (!rc)
            rc = cpt_real_has_include_case(st->realcc, nb, cd);
    }
    cpt_env_pop(&ev);
    return rc;
}

static int cpt_real(struct cpt_st *st)
{
    struct cpt_real r;
    int rc = cpt_real_cold(st, &r);
    if (!rc)
        rc = cpt_real_replay(st, &r);
    return rc ? rc : cpt_real_neg_includes(st);
}

int cp_tu_cache_selftest(struct cp_ctx *c, const char *self, const char *real_src)
{
    static struct cpt_st st;
    memset(&st, 0, sizeof st);
    st.c = c;
    st.self = self;
    snprintf(st.real, sizeof st.real, "%s", real_src);
    int rc = cpt_setup(&st);
    if (!rc) rc = cpt_cold(&st);
    if (!rc) rc = cpt_warm(&st);
    if (!rc) rc = cpt_corrupt_entries(&st);
    if (!rc) rc = cpt_summary_case(&st);
    if (!rc) rc = cpt_included(&st);
    if (!rc) rc = cpt_edits(&st);
    if (!rc) rc = cpt_bad_dep_modes(&st);
    if (!rc) rc = cpt_disabled(&st);
    if (!rc) rc = cpt_cross_worktree(&st);
    if (!rc) rc = cpt_real(&st);
    unsetenv("ZCL_TU_STUB_RUNS");
    unsetenv("ZCL_TU_CACHE_SELFTEST_FORCE");
    if (rc)
        return rc;
    rap_rm_rf(st.base);
    printf("  OK: --self-test — tu-result-cache/v4 over synthetic + cross-worktree\n"
           "      + real %s: cross-worktree default store hits 100%%, targeted header\n"
           "      edits miss only dependents, compiler-byte and producer edits miss\n"
           "      all, unrelated lintc edits still hit, corrupt/missing deps fail\n"
           "      closed, ZCL_LINT_TU_CACHE=0 stores none, real TU replays exact\n",
           c->cc);
    return 0;
}

static int cpt_copy_dir(const char *src, const char *dst)
{
    DIR *d = opendir(src);
    if (!d)
        return -1;
    cp_mkdirs(dst);
    struct dirent *e;
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
            continue;
        char a[CP_PATH], b[CP_PATH];
        cps_snp(a, "%s/%s", src, e->d_name);
        cps_snp(b, "%s/%s", dst, e->d_name);
        FILE *fa = fopen(a, "rb"), *fb = fopen(b, "wb");
        if (fa && fb) {
            char buf[8192];
            size_t n;
            while ((n = fread(buf, 1, sizeof buf, fa)) > 0)
                fwrite(buf, 1, n, fb);
        }
        if (fa)
            fclose(fa);
        if (fb)
            fclose(fb);
    }
    closedir(d);
    return 0;
}
