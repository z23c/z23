/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: C23 lint gate — check-byte-order-codec-single. Port of
 * tools/lint/lintc/gate_byte_order_codec_single_report.c: loading or storing a
 * 16/32/64-bit integer at a byte address in a declared byte order must
 * live in exactly one place (platform/modules/base/include/base/
 * serialize_le.h). Any other production .c/.h that hand-rolls the shift
 * ladder, the unrolled form, or a byte-swap mask is a violation, at file
 * granularity, against a shrink-only baseline
 * (tools/lint/byte_order_codec_baseline.txt). A coverage check compares
 * the realized filesystem scan against an independent git-index-derived
 * expectation so a scan that silently lost roots is UNPROVEN, never a
 * quiet pass.
 *
 * Single-gate family file (new port, 2026-09-07); selftest lives in the
 * sibling gate_byte_order_codec_single_selftest.c.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <errno.h>
#include <fcntl.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "lintc.h"
#include "lintc_path.h"
#include "lint_narrow_hook.h"
#include "gate_byte_order_codec_single_priv.h"

enum { BO_BULK = 262144 };

/* An indexed shift loop: a right or left shift by 8 (optionally 8u) times
 * a loop index, in either operand order. */
static const char k_bo_re_loop[] =
    "(>>|<<) *\\( *8u? *\\* *[a-z_][a-z_0-9]* *\\)|"
    "(>>|<<) *\\( *[a-z_][a-z_0-9]* *\\* *8u? *\\)";
/* An unrolled ladder: a top-byte shift AND a byte-array subscript, same
 * line. Split from the shell's single alternation so the GNU word-boundary token after
 * "(24|56)" in its FIRST arm becomes an explicit trailing-boundary check
 * (bo_flat_a) while its second arm keeps no boundary at all (bo_flat_b),
 * exactly reproducing the two different behaviors under one name. */
static const char k_bo_re_flat_a[] = "\\[[^]]*\\][^;]*(>>|<<) *(24|56)";
static const char k_bo_re_flat_b[] = "(>>|<<) *(24|56)[^;]*\\[[^]]*\\]";
/* A hand-rolled byte swap. Each mask literal is split across an adjacent
 * string-literal line break (the compiler concatenates them back to the
 * exact intended pattern) so this constant's own source text never carries
 * one of the four masks it detects — otherwise this gate would flag its
 * own detector definition when it scans tools/. */
static const char k_bo_re_bswap[] =
    "0x00FF00"
    "FF|0x00ff00"
    "ff|0x00FF0000"
    "00FF0000"
    "|0xFF00FF00"
    "FF00FF00";

static const char *const k_bo_excl[BO_NEXCL] = {
    "platform/modules/base/", "contexts/commons/packages/",
    "tests/harness/include/test/"
};
static const char *const k_bo_extra_roots[3] = {
    "engine/composition", "engine/entry", "tools"
};

int bo_excluded(const char *path)
{
    for (int i = 0; i < BO_NEXCL; i++) {
        size_t n = strlen(k_bo_excl[i]);
        if (strncmp(path, k_bo_excl[i], n) == 0)
            return 1;
    }
    return 0;
}

/* SCAN_ROOTS_DEFAULT: every existing app authority/shape room, every
 * physical lib module directory, plus the three fixed extras. */
int bo_default_roots(char out[][RS_PATH], int max, int *n)
{
    *n = 0;
    int rc = repo_shape_dirs("app", "", out, max, n);
    if (rc)
        return rc;
    int napp = *n;
    char libs[RS_MAX][RS_PATH];
    int nlib = 0;
    rc = repo_shape_dirs("lib", "", libs, RS_MAX, &nlib);
    if (rc)
        return rc;
    for (int i = 0; i < nlib; i++) {
        if (napp + i >= max)
            return die("z23-lint: byte-order-codec root set overflow\n", "");
        memcpy(out[napp + i], libs[i], strlen(libs[i]) + 1);
    }
    *n = napp + nlib;
    for (int i = 0; i < 3; i++) {
        if (*n >= max)
            return die("z23-lint: byte-order-codec root set overflow\n", "");
        memcpy(out[*n], k_bo_extra_roots[i], strlen(k_bo_extra_roots[i]) + 1);
        (*n)++;
    }
    return 0;
}

static int bo_split_args_ok(const char *s, const void *out, int max,
                            const int *n)
{
    if (!s || !out || !n || max < 0)
        return 0;
    return 1;
}

int bo_split_ws(const char *s, char out[][RS_PATH], int max, int *n)
{
    if (!bo_split_args_ok(s, out, max, n))
        return die("z23-lint: byte-order-codec root set overflow\n", "");
    *n = 0;
    const char *p = s;
    while (*p) {
        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        const char *start = p;
        while (*p && *p != ' ' && *p != '\t')
            p++;
        size_t len = (size_t)(p - start);
        if (*n >= max || len >= RS_PATH)
            return die("z23-lint: byte-order-codec root set overflow\n", "");
        memcpy(out[*n], start, len);
        out[*n][len] = '\0';
        (*n)++;
    }
    return 0;
}

int bo_comp_regexes(struct bo_regexes *r)
{
    int rc = pair_comp(&r->loop, REG_EXTENDED, k_bo_re_loop, "", "", "",
                       &r->bswap, REG_EXTENDED, k_bo_re_bswap, "", "", "");
    if (rc)
        return rc;
    rc = pair_comp(&r->flat_a, REG_EXTENDED, k_bo_re_flat_a, "", "", "",
                   &r->flat_b, REG_EXTENDED, k_bo_re_flat_b, "", "", "");
    if (rc) {
        drop2(&r->loop, &r->bswap);
        return rc;
    }
    return 0;
}

void bo_drop_regexes(struct bo_regexes *r)
{
    drop2(&r->loop, &r->bswap);
    drop2(&r->flat_a, &r->flat_b);
}

static int bo_ident(unsigned char c)
{
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z')
        || (c >= 'a' && c <= 'z') || c == '_';
}

/* flat_a alone carries the shell's trailing word-boundary token after
 * "(24|56)": reject a match whose next byte is still an identifier byte
 * (so "240" is not mistaken for a top-byte shift by "24"). */
static int bo_flat_a_hit(const regex_t *re, const char *line)
{
    size_t off = 0;
    for (;;) {
        regmatch_t m;
        int flags = off ? REG_NOTBOL : 0;
        if (regexec(re, line + off, 1, &m, flags) != 0)
            return 0;
        m.rm_eo += (regoff_t)off;
        if (!bo_ident((unsigned char)line[m.rm_eo]))
            return 1;
        size_t nxt = (size_t)m.rm_eo;
        if (nxt <= off)
            nxt = off + 1;
        off = nxt;
        if (line[off] == '\0')
            return 0;
    }
}

/* Every match of loop/flat_a/flat_b contains "<<" or ">>"; every match of
 * bswap contains "0x00" or "0xFF". Scanning raw bytes with memchr skips
 * ~85-90% of files and >99% of lines without invoking POSIX regexec. */
static int bo_has_pair(const char *buf, size_t len, char ch)
{
    const char *p = buf;
    const char *end = buf + len;
    while ((size_t)(end - p) >= 2) {
        const char *hit = memchr(p, (unsigned char)ch, (size_t)(end - p) - 1);
        if (!hit)
            return 0;
        if (hit[1] == ch)
            return 1;
        p = hit + 1;
    }
    return 0;
}

static int bo_has_bswap_pfx(const char *buf, size_t len)
{
    if (len < 4)
        return 0;
    const char *p = buf + 1;
    const char *end = buf + len - 2;
    while (p < end) {
        const char *hit = memchr(p, 'x', (size_t)(end - p));
        if (!hit)
            return 0;
        if (hit[-1] == '0'
            && ((hit[1] == '0' && hit[2] == '0')
                || (hit[1] == 'F' && hit[2] == 'F')))
            return 1;
        p = hit + 1;
    }
    return 0;
}

int bo_line_hits(const struct bo_regexes *r, const char *line)
{
    size_t len = strlen(line);
    if (bo_has_pair(line, len, '<') || bo_has_pair(line, len, '>')) {
        if (regexec(&r->loop, line, 0, NULL, 0) == 0
            || bo_flat_a_hit(&r->flat_a, line)
            || regexec(&r->flat_b, line, 0, NULL, 0) == 0)
            return 1;
    }
    if (bo_has_bswap_pfx(line, len)
        && regexec(&r->bswap, line, 0, NULL, 0) == 0)
        return 1;
    return 0;
}

static int bo_detect_fd_stdio(int fd, const char *path, int rewind_fd,
                              const struct bo_regexes *r, int *hit)
{
    if (rewind_fd && lseek(fd, 0, SEEK_SET) != 0) {
        close(fd);
        return die("z23-lint: read failed: %s\n", path);
    }
    FILE *f = fdopen(fd, "r");
    if (!f) {
        close(fd);
        return die("z23-lint: cannot open %s\n", path);
    }
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    while (!*hit && (n = getline(&line, &cap, f)) >= 0) {
        if (n > 0 && line[n - 1] == '\n')
            line[n - 1] = '\0';
        if (bo_line_hits(r, line))
            *hit = 1;
    }
    return fin(f, line, path, 0);
}

static void bo_detect_buf(char *fbuf, size_t len, const struct bo_regexes *r,
                          int *hit)
{
    fbuf[len] = '\0';
    char *p = fbuf;
    char *end = fbuf + len;
    while (!*hit && p < end) {
        char *nl = memchr(p, '\n', (size_t)(end - p));
        if (nl)
            *nl = '\0';
        if (bo_line_hits(r, p))
            *hit = 1;
        if (!nl)
            break;
        p = nl + 1;
    }
}

int bo_finish_fd_buf(int close_rc, const char *path, char *fbuf, size_t got,
                     const struct bo_regexes *r, int *hit)
{
    if (bo_has_pair(fbuf, got, '<') || bo_has_pair(fbuf, got, '>')
        || bo_has_bswap_pfx(fbuf, got))
        bo_detect_buf(fbuf, got, r, hit);
    if (close_rc != 0)
        return die("z23-lint: fclose failed: %s\n", path);
    return 0;
}

/* A file already named by the directory walk that this process cannot
 * open is UNPROVEN, never a silent "no match". */
int bo_detect_file(const char *path, const struct bo_regexes *r, int *hit)
{
    static char fbuf[BO_BULK + 1];
    struct stat st;
    *hit = 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return die("z23-lint: cannot open %s\n", path);
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0
        || st.st_size >= BO_BULK)
        return bo_detect_fd_stdio(fd, path, 0, r, hit);
    size_t got = 0;
    while (got < BO_BULK) {
        ssize_t n = read(fd, fbuf + got, BO_BULK - got);
        if (n > 0 && got + (size_t)n == (size_t)st.st_size)
            got += (size_t)n, n = 0;
        if (n == 0) {
            int cerr = close(fd);
            return bo_finish_fd_buf(cerr, path, fbuf, got, r, hit);
        }
        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return die("z23-lint: read failed: %s\n", path);
        }
        got += (size_t)n;
    }
    return bo_detect_fd_stdio(fd, path, 1, r, hit);
}

struct bo_collect_ctx {
    struct bo_pathset *set;
};

static int bo_collect_cb(const char *path, void *vctx)
{
    struct bo_collect_ctx *ctx = vctx;
    if (bo_excluded(path))
        return 0;
    return bo_pathset_add(ctx->set, path);
}

int bo_collect(const char roots[][RS_PATH], int nroots, struct bo_pathset *set)
{
    set->n = 0;
    struct bo_collect_ctx ctx = { .set = set };
    int rc = 0;
    for (int i = 0; rc == 0 && i < nroots; i++)
        rc = walk_src(roots[i], 1, bo_collect_cb, &ctx);
    return rc;
}

/* bo_path_form/bo_under_roots bodies live in the shared narrowing hooks
 * (lint_narrow_hook.h). */
static const char *bo_path_form(const char *path, const char *repo)
{
    return lint_narrow_repo_form(path, repo);
}

static int bo_under_roots(const char *path, const char roots[][RS_PATH], int nroots,
                          const char *repo)
{
    return lint_narrow_under_roots(path, (char (*)[RS_PATH])roots, nroots,
                                   repo);
}

int bo_collect_changed(const char roots[][RS_PATH], int nroots,
                       const struct lint_changed *ch, struct bo_pathset *set)
{
    char repo[4096];
    if (cic_repo_root(repo, sizeof repo) != 0)
        return 2;
    set->n = 0;
    for (int i = 0; i < ch->n; i++) {
        const char *path = bo_path_form(ch->path[i], repo);
        size_t n = strlen(path);
        enum lint_path_kind kind;
        if (n < 2 || (path[n - 2] != '.' ||
                      (path[n - 1] != 'c' && path[n - 1] != 'h')) ||
            bo_excluded(path) || !bo_under_roots(path, roots, nroots, repo))
            continue;
        if (lint_path_classify(path, &kind) != 0) {
            if (errno == ENOENT)
                continue;
            fprintf(stderr, "z23-lint: cannot stat %s: %s\n", path, strerror(errno));
            return 2;
        }
        if (kind == LINT_PATH_REGULAR && bo_pathset_add(set, path) != 0)
            return 2;
    }
    return 0;
}

int bo_pathset_add(struct bo_pathset *set, const char *path)
{
    size_t n = strlen(path);
    if (set->n >= BO_SET_MAX || n >= RS_PATH)
        return die("z23-lint: byte-order-codec scan set overflow\n", "");
    memcpy(set->p[set->n++], path, n + 1);
    return 0;
}

int bo_pathset_has(const struct bo_pathset *set, const char *path)
{
    for (int i = 0; i < set->n; i++)
        if (strcmp(set->p[i], path) == 0)
            return 1;
    return 0;
}

static int bo_cmp_str(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

int bo_pathset_has_sorted(const struct bo_pathset *sorted, const char *path)
{
    if (sorted->n <= 0)
        return 0;
    return bsearch(path, sorted->p, (size_t)sorted->n, RS_PATH, bo_cmp_str)
        != NULL;
}

void bo_pathset_sort(struct bo_pathset *set)
{
    if (set->n > 1)
        qsort(set->p, (size_t)set->n, RS_PATH, bo_cmp_str);
}

int bo_find_hits(const struct bo_pathset *scan, const struct bo_regexes *r,
                struct bo_pathset *found)
{
    found->n = 0;
    for (int i = 0; i < scan->n; i++) {
        int hit = 0;
        int rc = bo_detect_file(scan->p[i], r, &hit);
        if (rc)
            return rc;
        if (hit) {
            int arc = bo_pathset_add(found, scan->p[i]);
            if (arc)
                return arc;
        }
    }
    return 0;
}

/* The exact "git ls-files -- <pathspecs>" text the shell original ran for
 * its coverage oracle (SCAN_ROOTS_DEFAULT's per-root .c/.h globs, then
 * the three ":!:"-prefixed carve-outs) — reproduced here only so an
 * UNPROVEN "could not run" message names the same pathspec set the shell
 * gate printed, when the native index reader fails (e.g. no .git at all,
 * as in a git-archive sandbox). */
static int bo_ps_fit(char *out, size_t cap, size_t *used, int n)
{
    (void)out;
    if (n < 0 || *used >= cap || (size_t)n >= cap - *used)
        return die("z23-lint: byte-order-codec pathspec overflow\n", "");
    *used += (size_t)n;
    return 0;
}

int bo_pathspec_msg(const char roots[][RS_PATH], int nroots, char *out,
                    size_t cap)
{
    size_t used = 0;
    if (!out || cap == 0 || nroots < 0)
        return die("z23-lint: byte-order-codec pathspec overflow\n", "");
    if (nroots > 0 && !roots)
        return die("z23-lint: byte-order-codec pathspec overflow\n", "");
    out[0] = '\0';
    for (int i = 0; i < nroots; i++) {
        int n = snprintf(out + used, cap - used, "%s%s/*.c %s/*.h",
                         i ? " " : "", roots[i], roots[i]);
        if (bo_ps_fit(out, cap, &used, n))
            return 2;
    }
    for (int i = 0; i < BO_NEXCL; i++) {
        int n = snprintf(out + used, cap - used, " :!:%s*", k_bo_excl[i]);
        if (bo_ps_fit(out, cap, &used, n))
            return 2;
    }
    return 0;
}
