/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: gate family — raw malloc/calloc/realloc freeze (check-raw-malloc).
 * .git probe first; lint_git_index_foreach only when .git exists.
 * --changed-files scans the same production root/exclusion set only at the
 * changed paths, skipping deleted files and reporting the examined count.
 * No argument keeps the full-tree scan used by make lint and land proof.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <regex.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "lintc.h"

enum { RMA_MAX = 8192, RMA_LINE = 8192, RMA_HIT = 512, RMA_BULK = 262144 };

struct rma_set { char p[RMA_MAX][RS_PATH]; int n; };
struct rma_idx { struct rma_set *s; const char (*roots)[RS_PATH]; int nr; };

static const char k_rma_allow[] = "tools/scripts/raw_malloc_allowlist.txt";
static const char k_rma_call[] =
    "(^|[^[:alnum:]_])(malloc|calloc|realloc)[[:space:]]*\\(";

static int rma_add(struct rma_set *s, const char *path)
{
    size_t n;
    int i;
    for (i = 0; i < s->n; i++)
        if (strcmp(s->p[i], path) == 0)
            return 0;
    n = strlen(path);
    if (s->n >= RMA_MAX || n >= RS_PATH)
        return die("z23-lint: raw-malloc overflow\n", "");
    memcpy(s->p[s->n++], path, n + 1);
    return 0;
}

static int rma_has(const struct rma_set *s, const char *path)
{
    int i;
    for (i = 0; i < s->n; i++)
        if (strcmp(s->p[i], path) == 0)
            return 1;
    return 0;
}

static int rma_under(const char *path, const char (*roots)[RS_PATH], int nr)
{
    int i;
    for (i = 0; i < nr; i++) {
        size_t k = strlen(roots[i]);
        if (strncmp(path, roots[i], k) == 0
            && (path[k] == '/' || path[k] == '\0'))
            return 1;
    }
    return 0;
}

static int rma_is_ch(const char *path)
{
    size_t n = strlen(path);
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    if (strstr(path, "vendor/") || strstr(path, "/test/")
        || strstr(path, "safe_alloc"))
        return 0;
    if (strncmp(base, "test_", 5) == 0 && n >= 2 && path[n - 2] == '.'
        && path[n - 1] == 'c')
        return 0;
    return n >= 2 && path[n - 2] == '.'
        && (path[n - 1] == 'c' || path[n - 1] == 'h');
}

static int rma_add_sorted(struct rma_set *s, const char *path)
{
    size_t n;
    if (s->n > 0 && strcmp(s->p[s->n - 1], path) == 0)
        return 0;
    n = strlen(path);
    if (s->n >= RMA_MAX || n >= RS_PATH)
        return die("z23-lint: raw-malloc overflow\n", "");
    memcpy(s->p[s->n++], path, n + 1);
    return 0;
}

static int rma_on_idx(const char *path, int stage, void *ctx)
{
    struct rma_idx *c = ctx;
    (void)stage;
    if (!rma_is_ch(path) || lint_path_is_excluded(path))
        return 0;
    if (!rma_under(path, c->roots, c->nr))
        return 0;
    return rma_add_sorted(c->s, path);
}

static int rma_on_walk(const char *path, void *ctx)
{
    if (!rma_is_ch(path) || lint_path_is_excluded(path))
        return 0;
    return rma_add(ctx, path);
}

static int rma_fill_roots(char out[][RS_PATH], int *n)
{
    int na = 0, nl = 0, rc, i;
    char app[RS_MAX][RS_PATH], lib[RS_MAX][RS_PATH];
    const char *extra[] = { "engine/composition", "tools" };
    *n = 0;
    rc = repo_shape_dirs("app", "", app, RS_MAX, &na);
    if (rc)
        return rc;
    rc = repo_shape_dirs("lib", "", lib, RS_MAX, &nl);
    if (rc)
        return rc;
    for (i = 0; i < na; i++) {
        if (ovf(snprintf(out[*n], RS_PATH, "%s", app[i]), RS_PATH))
            return 2;
        (*n)++;
    }
    for (i = 0; i < nl; i++) {
        if (ovf(snprintf(out[*n], RS_PATH, "%s", lib[i]), RS_PATH))
            return 2;
        (*n)++;
    }
    for (i = 0; i < 2; i++) {
        struct stat st;
        if (stat(extra[i], &st) != 0 || !S_ISDIR(st.st_mode))
            continue;
        if (ovf(snprintf(out[*n], RS_PATH, "%s", extra[i]), RS_PATH))
            return 2;
        (*n)++;
    }
    return 0;
}

static int rma_collect(struct rma_set *s, const char (*roots)[RS_PATH], int nr)
{
    struct rma_idx ix = { .s = s, .roots = roots, .nr = nr };
    struct stat st;
    char bad[8] = {0};
    int rc = 0, i;
    s->n = 0;
    if (stat(".git", &st) == 0) {
        rc = lint_git_index_foreach(rma_on_idx, &ix, bad);
        if (rc)
            fprintf(stderr, "check_raw_malloc: UNPROVEN — git index%s%s\n",
                    bad[0] ? " extension " : "", bad);
        return rc;
    }
    for (i = 0; rc == 0 && i < nr; i++)
        rc = walk_src(roots[i], 1, rma_on_walk, s);
    return rc;
}

static int rma_load_allow(struct rma_set *a, const char *path)
{
    FILE *f = fopen(path, "r");
    char buf[RMA_LINE];
    a->n = 0;
    if (!f)
        return 0;
    while (fgets(buf, (int)sizeof buf, f)) {
        size_t n = strlen(buf);
        if (n && buf[n - 1] == '\n')
            buf[--n] = '\0';
        if (buf[0] == '\0' || buf[0] == '#')
            continue;
        if (rma_add(a, buf)) {
            fclose(f);
            return 2;
        }
    }
    fclose(f);
    return 0;
}

static int rma_skip_line(const char *line, size_t call_pos)
{
    const char *cslash, *cstar;
    if (strstr(line, "zcl_malloc") || strstr(line, "zcl_calloc")
        || strstr(line, "zcl_realloc"))
        return 1;
    if (strstr(line, "raw-alloc-ok:"))
        return 1;
    if (strchr(line, '"') && (strstr(line, "malloc") || strstr(line, "calloc")
                              || strstr(line, "realloc")))
        return 1;
    /* Original script's comment filter only fires when a comment-open
     * marker (a slash-star, or a star-space continuation bullet) occurs
     * BEFORE the malloc/calloc/realloc mention on the line — not anywhere
     * on the line. An unanchored check wrongly treats
     * "malloc(count * size)" (the star is a multiplication, not a
     * comment) as commented-out and silently drops a real violation. */
    cslash = strstr(line, "/*");
    cstar = strstr(line, "* ");
    if ((cslash && (size_t)(cslash - line) < call_pos)
        || (cstar && (size_t)(cstar - line) < call_pos))
        return 1;
    return 0;
}

static int rma_unproven(const char *path)
{
    fprintf(stderr, "check_raw_malloc: UNPROVEN — cannot read %s\n", path);
    fputs("  The allocation check could not finish reading this file. "
          "Check that it is readable and has not changed during the scan, "
          "then rerun this check.\n", stderr);
    return 2;
}

static void rma_check_line(const char *path, int lineno, char *buf, size_t n,
                           const regex_t *re, const struct rma_set *allow,
                           int *nallow, char viol[][RMA_LINE], int *nv)
{
    regmatch_t m;
    if (n && buf[n - 1] == '\n')
        buf[--n] = '\0';
    if (!strstr(buf, "alloc"))
        return;
    if (regexec(re, buf, 1, &m, 0) != 0)
        return;
    if (rma_skip_line(buf, (size_t)m.rm_so))
        return;
    if (rma_has(allow, path)) {
        (*nallow)++;
        return;
    }
    if (*nv < RMA_HIT) {
        viol_put(viol[*nv], RMA_LINE, "%s:%d:%s", path, lineno, buf);
        (*nv)++;
    }
}

static const char *rma_next_alloc(const char *buf, size_t len)
{
    const char *p = buf, *end = len >= 5 ? buf + len - 4 : buf;
    for (; p < end; p++) {
        const char *q = memchr(p, 'a', (size_t)(end - p));
        if (!q)
            return NULL;
        if (memcmp(q, "alloc", 5) == 0)
            return q;
        p = q;
    }
    return NULL;
}

static int rma_scan_fdopen(int fd, const char *path, const regex_t *re,
                           const struct rma_set *allow, int *nallow,
                           char viol[][RMA_LINE], int *nv)
{
    FILE *f = fdopen(fd, "r");
    char buf[RMA_LINE];
    int lineno = 0;
    if (!f) {
        (void)close(fd);
        return rma_unproven(path);
    }
    while (fgets(buf, (int)sizeof buf, f)) {
        lineno++;
        rma_check_line(path, lineno, buf, strlen(buf), re, allow, nallow,
                       viol, nv);
    }
    int io_err = ferror(f) != 0;
    if (fclose(f) != 0 || io_err)
        return rma_unproven(path);
    return 0;
}

static void rma_scan_buf(const char *path, const char *raw, size_t len,
                         const regex_t *re, const struct rma_set *allow,
                         int *nallow, char viol[][RMA_LINE], int *nv)
{
    char buf[RMA_LINE];
    const char *end = raw + len;
    const char *alloc = rma_next_alloc(raw, len);
    int lineno = 0;
    while (alloc) {
        size_t left = (size_t)(end - raw);
        size_t max_n = left < RMA_LINE - 1 ? left : RMA_LINE - 1;
        const char *nl = memchr(raw, '\n', max_n);
        size_t n = nl ? (size_t)(nl - raw) + 1 : max_n;
        lineno++;
        if (alloc < raw + n) {
            /* Keep fgets chunk boundaries, including for split tokens. */
            memcpy(buf, raw, n);
            buf[n] = '\0';
            rma_check_line(path, lineno, buf, n, re, allow, nallow, viol, nv);
            alloc = rma_next_alloc(raw + n, left - n);
        }
        raw += n;
    }
}

/* Read up to cap bytes into raw; returns 0 on EOF (<cap), 1 if buffer filled
 * (regular file grew), or -1 on read error. */
static int rma_fill_bulk(int fd, char *raw, size_t cap, size_t *out_n)
{
    size_t total = 0;
    for (;;) {
        ssize_t n = read(fd, raw + total, cap - total);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0) {
            *out_n = total;
            return 0;
        }
        total += (size_t)n;
        if (total == cap)
            return 1;
    }
}

static int rma_scan_file(const char *path, const regex_t *re,
                         const struct rma_set *allow, int *nallow,
                         char viol[][RMA_LINE], int *nv)
{
    static char raw[RMA_BULK];
    struct stat st;
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return rma_unproven(path);
    if (fstat(fd, &st) != 0 || S_ISDIR(st.st_mode)) {
        (void)close(fd);
        return rma_unproven(path);
    }
    if (!S_ISREG(st.st_mode) || st.st_size < 0
        || (uintmax_t)st.st_size >= sizeof raw)
        return rma_scan_fdopen(fd, path, re, allow, nallow, viol, nv);
    size_t total = 0;
    int fr = rma_fill_bulk(fd, raw, sizeof raw, &total);
    if (fr < 0) {
        (void)close(fd);
        return rma_unproven(path);
    }
    if (fr > 0) {
        if (lseek(fd, 0, SEEK_SET) != 0) {
            (void)close(fd);
            return rma_unproven(path);
        }
        return rma_scan_fdopen(fd, path, re, allow, nallow, viol, nv);
    }
    if (close(fd) != 0)
        return rma_unproven(path);
    rma_scan_buf(path, raw, total, re, allow, nallow, viol, nv);
    return 0;
}

static int rma_collect_changed(struct rma_set *s,
                               const char (*roots)[RS_PATH], int nr,
                               const struct lint_changed *ch)
{
    s->n = 0;
    for (int i = 0; i < ch->n; i++) {
        const char *path = ch->path[i];
        struct stat st;
        if (!rma_is_ch(path) || lint_path_is_excluded(path) ||
            !rma_under(path, roots, nr))
            continue;
        if (stat(path, &st) != 0) {
            if (errno == ENOENT)
                continue;
            return 2;
        }
        if (S_ISREG(st.st_mode) && rma_add(s, path) != 0)
            return 2;
    }
    return 0;
}

static int rma_prepare(struct rma_set *files, struct rma_set *allow,
                       const struct lint_changed *ch)
{
    char roots[RS_MAX][RS_PATH];
    int nr = 0, rc = rma_fill_roots(roots, &nr);
    if (rc)
        return rc;
    rc = rma_load_allow(allow, k_rma_allow);
    if (rc)
        return rc;
    rc = ch && ch->active ? rma_collect_changed(files, roots, nr, ch)
                          : rma_collect(files, roots, nr);
    if (rc)
        return rc;
    return ch && ch->active && lint_examined_print(files->n, 0) < 0 ? 2 : 0;
}

static int rma_run(const struct lint_changed *ch)
{
    static struct rma_set files, allow;
    static char viol[RMA_HIT][RMA_LINE];
    regex_t re;
    int nv = 0, nallow = 0, rc, i;
    rc = rma_prepare(&files, &allow, ch);
    if (rc)
        return rc;
    if (reg_fail(&re, regcomp(&re, k_rma_call, REG_EXTENDED)))
        return 2;
    for (i = 0; rc == 0 && i < files.n; i++)
        rc = rma_scan_file(files.p[i], &re, &allow, &nallow, viol, &nv);
    regfree(&re);
    if (rc)
        return rc;
    if (nv) {
        for (i = 0; i < nv; i++)
            printf("%s\n", viol[i]);
        fputs("FAIL: raw malloc/calloc/realloc in production code\n"
              "  Use zcl_malloc / zcl_calloc / zcl_realloc (see\n"
              "  platform/modules/util/include/util/safe_alloc.h) — the "
              "wrappers log + emit an\n"
              "  EV_OOM event on failure. For unavoidable cases, add a\n"
              "  // raw-alloc-ok:<reason-slug> comment on the line — no space\n"
              "  after the colon, slug is one word, e.g. "
              "raw-alloc-ok:build-tool.\n", stdout);
        if (nallow > 0)
            printf("  Allowlisted (still pending migration):\n"
                   "    %d raw call sites\n", nallow);
        return 1;
    }
    if (nallow > 0) {
        printf("check_raw_malloc: clean outside allowlist\n"
               "  Allowlisted: %d raw call sites across %d files\n", nallow,
               allow.n);
        return 0;
    }
    fputs("OK: check_raw_malloc - no raw malloc/calloc/realloc in production "
          "code\n", stdout);
    return 0;
}

/* An overlong report is cut to its cap and still counted by the caller;
 * a report vsnprintf cannot format (glibc: "x%2147483647s" returns -1)
 * becomes the fixed placeholder, so neither case is dropped. */
static int rma_viol_selftest(void)
{
    char viol[2][8];
    int nv = 0;
    if (nv < 2) {
        viol_put(viol[nv], sizeof viol[0], "%s", "abcdefghijklmnop");
        nv++;
    }
    if (nv != 1 || strcmp(viol[0], "abcdefg") != 0) {
        fprintf(stderr, "check_raw_malloc selftest: FAIL — overlong report "
                        "not cut and counted (nv=%d text=%s)\n", nv, viol[0]);
        return 1;
    }
    char bad[64];
    viol_put(bad, sizeof bad, "x%2147483647s", "");
    if (strcmp(bad, "(unformattable lint report)") != 0) {
        fprintf(stderr, "check_raw_malloc selftest: FAIL — unformattable "
                        "report left as %s\n", bad);
        return 1;
    }
    return 0;
}

static int rma_changed_selftest(void)
{
    char roots[RS_MAX][RS_PATH];
    int nr = 0;
    static struct rma_set files;
    char *paths[] = { "docs/README.md", "tools/lint/lintc/gate_raw_malloc.c",
                      "tools/deleted-fixture.c" };
    struct lint_changed ch = { paths, 3, 1 };
    if (rma_fill_roots(roots, &nr) != 0 ||
        rma_collect_changed(&files, roots, nr, &ch) != 0)
        return 1;
    if (files.n == 1 && strcmp(files.p[0], paths[1]) == 0)
        return 0;
    fprintf(stderr, "check_raw_malloc selftest: changed-file collection "
                    "returned %d files, want only %s\n", files.n, paths[1]);
    return 1;
}

int check_raw_malloc_selftest(void)
{
    if (rma_viol_selftest() != 0 || rma_changed_selftest() != 0)
        return 1;
    int rc = rma_run(NULL);
    if (rc != 0) {
        fprintf(stderr, "check_raw_malloc selftest: FAIL — clean tree rc=%d "
                        "want=0\n", rc);
        return 1;
    }
    fputs("check_raw_malloc selftest: PASS — clean tree has no unallowlisted "
          "raw malloc\n", stdout);
    return 0;
}

int check_raw_malloc_run(int argc, char **argv)
{
    struct lint_changed ch;
    if (lint_changed_bind(&argc, &argv, &ch) != 0)
        return 2;
    int rc = rma_run(&ch);
    lint_changed_free(&ch);
    return rc;
}
