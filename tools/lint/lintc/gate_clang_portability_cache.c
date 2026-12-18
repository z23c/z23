/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: the per-translation-unit result cache (tu-result-cache/v4) for
 * check-clang-portability. Stores per-TU -MD -MF dependency manifests with
 * repo-relative paths inside the worktree and canonical realpaths outside,
 * verified against live file bytes via an in-process SHA-256 memo table.
 * Default store lives under $XDG_CACHE_HOME/z23/lint-tu or
 * $HOME/.cache/z23/lint-tu so fresh worktrees share warm results.
 * Fail-safe, never fail-open.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utime.h>
#include "util/safe_alloc.h"
#include "zsha256/zsha256.h"
#include "lintc.h"
#include "lintc_text.h"
#include "gate_clang_portability_priv.h"
#include "tu_package_layout.h"

static const char k_cpc_gate[] = "check-clang-portability";

static const char *const k_cp_producers[] = {
    "tools/lint/lintc/gate_clang_portability_cache.c",
    "tools/lint/lintc/tu_package_layout.h",
    "tools/lint/lintc/tu_package_flags.h",
    "tools/lint/lintc/gate_clang_portability_priv.h",
    "tools/lint/lintc/gate_clang_portability_run.c",
    "tools/lint/lintc/gate_clang_portability_scan.c",
    "tools/lint/lintc/gate_clang_portability_util.c"
};

static const char *const k_cp_cc_env[] = {
    "CPATH",
    "C_INCLUDE_PATH",
    "CPLUS_INCLUDE_PATH",
    "OBJC_INCLUDE_PATH",
    "CLANG_CONFIG_FILE"
};

enum {
    CP_MAXDEPS = 16384,
    CP_MAXDEPFILE = 16 * 1024 * 1024,
    CP_MAXLOG = 64 * 1024 * 1024
};

static unsigned g_cp_tmp_seq;

/* ── growable string vector ──────────────────────────────────────────── */

struct cp_vec {
    char **v;
    size_t n, cap;
};

static int cp_vec_add(struct cp_vec *s, const char *p)
{
    if (s->n == s->cap) {
        size_t nc = s->cap ? s->cap * 2 : 64;
        char **nv = zcl_realloc(s->v, nc * sizeof *nv, "cp_vec");
        if (!nv)
            return -1;
        s->v = nv;
        s->cap = nc;
    }
    char *d = strdup(p);
    if (!d)
        return -1;
    s->v[s->n++] = d;
    return 0;
}

static void cp_vec_sort_uniq(struct cp_vec *s)
{
    if (s->n > 1)
        qsort(s->v, s->n, sizeof *s->v, lintc_strcmp_ptr);
    size_t w = 0;
    for (size_t i = 0; i < s->n; i++) {
        if (w && !strcmp(s->v[w - 1], s->v[i]))
            free(s->v[i]);
        else
            s->v[w++] = s->v[i];
    }
    s->n = w;
}

/* ── in-process single-pass SHA-256 memo table ───────────────────────── */

struct cp_memo_ent {
    char *path;
    int status;
    int in_root; /* -1 unchecked, 0 outside cache_root, 1 inside cache_root */
    char sha[CP_SHA];
};

struct cp_memo {
    struct cp_memo_ent *tab;
    size_t cap;
    size_t used;
};

static uint64_t cp_fnv1a(const char *s)
{
    uint64_t h = 14695981039346656037ULL;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h ^= (uint64_t)*p;
        h *= 1099511628211ULL;
    }
    return h;
}

static void cp_memo_free(struct cp_memo *m)
{
    if (!m || !m->tab)
        return;
    for (size_t i = 0; i < m->cap; i++)
        free(m->tab[i].path);
    free(m->tab);
    m->tab = NULL;
    m->cap = 0;
    m->used = 0;
}

static int cp_memo_grow(struct cp_memo *m)
{
    size_t nc = m->cap ? m->cap * 2 : 4096;
    struct cp_memo_ent *nt = zcl_calloc(nc, sizeof *nt, "cp_memo");
    if (!nt)
        return -1;
    size_t mask = nc - 1;
    for (size_t i = 0; i < m->cap; i++) {
        if (!m->tab[i].path)
            continue;
        size_t slot = (size_t)(cp_fnv1a(m->tab[i].path) & mask);
        while (nt[slot].path)
            slot = (slot + 1) & mask;
        nt[slot] = m->tab[i];
    }
    free(m->tab);
    m->tab = nt;
    m->cap = nc;
    return 0;
}

static int cp_path_in_root(const char *cache_root, const char *path)
{
    char real[PATH_MAX];
    if (!cache_root || !cache_root[0] || !realpath(path, real))
        return 0;
    size_t rlen = strlen(cache_root);
    return rlen > 0 && strncmp(real, cache_root, rlen) == 0 &&
           real[rlen] == '/';
}

static int cp_dep_sha(const char *path, char out[CP_SHA])
{
    if (!tu_count) return cp_sha256_file(path, out);
    FILE *f = fopen(path, "rb");
    return f ? tu_dep_sha(f, path, out) : 1;
}

static struct cp_memo_ent *cp_memo_find_or_insert(struct cp_memo *m,
                                                  const char *path,
                                                  char out[CP_SHA],
                                                  int *rc_out)
{
    if ((m->used + 1) * 2 > m->cap && cp_memo_grow(m) != 0)
        return NULL;
    size_t mask = m->cap - 1;
    size_t slot = (size_t)(cp_fnv1a(path) & mask);
    while (m->tab[slot].path) {
        if (!strcmp(m->tab[slot].path, path)) {
            if (m->tab[slot].status == 0)
                memcpy(out, m->tab[slot].sha, CP_SHA);
            *rc_out = m->tab[slot].status;
            return &m->tab[slot];
        }
        slot = (slot + 1) & mask;
    }
    int rc = cp_dep_sha(path, out);
    *rc_out = rc;
    char *copy = strdup(path);
    if (!copy)
        return NULL;
    m->tab[slot].path = copy;
    m->tab[slot].status = rc;
    m->tab[slot].in_root = -1;
    if (rc == 0)
        memcpy(m->tab[slot].sha, out, CP_SHA);
    m->used++;
    return &m->tab[slot];
}

static int cp_memo_sha256(struct cp_memo *m, const char *path, char out[CP_SHA])
{
    if (!m)
        return cp_dep_sha(path, out);
    int rc = 0;
    if (!cp_memo_find_or_insert(m, path, out, &rc))
        return cp_dep_sha(path, out);
    return rc;
}

static int cp_memo_sha256_in_root(struct cp_memo *m, const char *cache_root,
                                  const char *path, char out[CP_SHA])
{
    if (!m) {
        if (!cp_path_in_root(cache_root, path))
            return 1;
        return cp_dep_sha(path, out);
    }
    int rc = 0;
    struct cp_memo_ent *e = cp_memo_find_or_insert(m, path, out, &rc);
    if (!e)
        return cp_path_in_root(cache_root, path) ? cp_dep_sha(path, out) : 1;
    if (rc != 0)
        return rc;
    if (e->in_root < 0)
        e->in_root = cp_path_in_root(cache_root, path);
    return e->in_root ? 0 : 1;
}

/* ── strict GNU Make .d depfile parser ───────────────────────────────── */

static int cp_read_depfile_bytes(const char *path, char **buf_out, size_t *n_out)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return -1;
    struct stat st;
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size <= 0 || st.st_size > CP_MAXDEPFILE) {
        fclose(f);
        return -1;
    }
    size_t sz = (size_t)st.st_size;
    char *buf = zcl_calloc(sz + 1, 1, "cp_depfile");
    if (!buf) {
        fclose(f);
        return -1;
    }
    size_t got = fread(buf, 1, sz, f);
    int bad = ferror(f) || got != sz || fgetc(f) != EOF;
    fclose(f);
    if (bad || memchr(buf, '\0', sz) != NULL) {
        free(buf);
        return -1;
    }
    *buf_out = buf;
    *n_out = sz;
    return 0;
}

static size_t cp_dep_cont_len(const char *s, size_t n, size_t i)
{
    if (i + 1 < n && s[i] == '\\' && s[i + 1] == '\n')
        return 2;
    if (i + 2 < n && s[i] == '\\' && s[i + 1] == '\r' && s[i + 2] == '\n')
        return 3;
    return 0;
}

static int cp_dep_is_ws(char ch)
{
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
}

static int cp_dep_is_colon_sep(const char *s, size_t n, size_t i)
{
    if (i + 1 >= n)
        return 1;
    return cp_dep_is_ws(s[i + 1]) || cp_dep_cont_len(s, n, i + 1) > 0;
}

/* Skip whitespace/blank lines, then a rule target up to its unescaped ':'.
 * Returns 0 on target found, 1 at clean EOF, -1 on malformed input. */
static int cp_dep_skip_target(const char *s, size_t n, size_t *pos)
{
    size_t i = *pos;
    while (i < n && cp_dep_is_ws(s[i]))
        i++;
    if (i >= n) {
        *pos = i;
        return 1;
    }
    int saw_target = 0;
    while (i < n) {
        size_t cl = cp_dep_cont_len(s, n, i);
        if (cl) { i += cl; continue; }
        if (s[i] == '\\') {
            if (i + 1 >= n) return -1;
            saw_target = 1;
            i += 2;
            continue;
        }
        if (s[i] == '\n' || s[i] == '\r')
            return -1;
        if (s[i] == ':' && cp_dep_is_colon_sep(s, n, i)) {
            *pos = i + 1;
            return saw_target ? 0 : -1;
        }
        saw_target = 1;
        i++;
    }
    return -1;
}

static int cp_dep_append_ch(char out[CP_PATH], size_t *len, char ch)
{
    if (*len + 1 >= CP_PATH)
        return -1;
    out[(*len)++] = ch;
    return 0;
}

static int cp_dep_consume_escape(const char *s, size_t n, size_t *ip,
                                 char out[CP_PATH], size_t *len)
{
    size_t i = *ip;
    if (i + 1 >= n)
        return -1;
    char nxt = s[i + 1];
    if (nxt == ' ' || nxt == '\t' || nxt == '#' || nxt == ':' || nxt == '\\') {
        if (cp_dep_append_ch(out, len, nxt) != 0)
            return -1;
    } else {
        if (cp_dep_append_ch(out, len, '\\') != 0 ||
            cp_dep_append_ch(out, len, nxt) != 0)
            return -1;
    }
    *ip = i + 2;
    return 0;
}

static size_t cp_dep_skip_hspace(const char *s, size_t n, size_t i)
{
    for (;;) {
        size_t cl = cp_dep_cont_len(s, n, i);
        if (cl)
            i += cl;
        else if (i < n && (s[i] == ' ' || s[i] == '\t'))
            i++;
        else
            return i;
    }
}

static int cp_dep_read_word(const char *s, size_t n, size_t *ip,
                            char out[CP_PATH])
{
    size_t i = *ip, len = 0;
    while (i < n && !cp_dep_is_ws(s[i]) && cp_dep_cont_len(s, n, i) == 0) {
        if (s[i] == '\\') {
            if (cp_dep_consume_escape(s, n, &i, out, &len) != 0)
                return -1;
            continue;
        }
        char ch = s[i++];
        if (ch == '$' && i < n && s[i] == '$')
            i++;
        if (cp_dep_append_ch(out, &len, ch) != 0)
            return -1;
    }
    if (len == 0)
        return -1;
    out[len] = '\0';
    *ip = i;
    return 0;
}

/* Parse next prerequisite token in current rule. 0 token, 1 end-of-rule, -1 bad. */
static int cp_dep_next_tok(const char *s, size_t n, size_t *pos,
                           char out[CP_PATH])
{
    size_t i = cp_dep_skip_hspace(s, n, *pos);
    if (i >= n) {
        *pos = i;
        return 1;
    }
    if (s[i] == '\r' || s[i] == '\n') {
        i += (s[i] == '\r' && i + 1 < n && s[i + 1] == '\n') ? 2 : 1;
        *pos = i;
        return 1;
    }
    int rc = cp_dep_read_word(s, n, &i, out);
    if (rc == 0)
        *pos = i;
    return rc;
}

int cp_depfile_parse_paths(const char *path, char ***out_v, size_t *out_n)
{
    *out_v = NULL;
    *out_n = 0;
    char *buf = NULL;
    size_t n = 0;
    if (cp_read_depfile_bytes(path, &buf, &n) != 0)
        return -1;
    struct cp_vec deps = { 0 };
    size_t pos = 0;
    int rules = 0, bad = 0;
    while (!bad) {
        int tr = cp_dep_skip_target(buf, n, &pos);
        if (tr < 0) {
            bad = 1;
            break;
        }
        if (tr == 1)
            break;
        rules++;
        for (;;) {
            char tok[CP_PATH];
            int kr = cp_dep_next_tok(buf, n, &pos, tok);
            if (kr < 0) {
                bad = 1;
                break;
            }
            if (kr == 1)
                break;
            if (deps.n >= CP_MAXDEPS || cp_vec_add(&deps, tok) != 0) {
                bad = 1;
                break;
            }
        }
    }
    free(buf);
    if (bad || rules == 0 || deps.n == 0) {
        lintc_strv_free(deps.v, deps.n);
        return -1;
    }
    *out_v = deps.v;
    *out_n = deps.n;
    return 0;
}

/* ── path normalization ──────────────────────────────────────────────── */

static int cp_resolve_root(const char *root, char out[CP_PATH])
{
    char real[PATH_MAX];
    if (!root || !root[0] || !realpath(root, real))
        return -1;
    size_t l = strlen(real);
    while (l > 1 && real[l - 1] == '/')
        real[--l] = '\0';
    if (l >= CP_PATH)
        return -1;
    memcpy(out, real, l + 1);
    return 0;
}

static int cp_segments_canonical(const char *p)
{
    if (!p || !p[0])
        return 0;
    for (;;) {
        const char *sl = strchr(p, '/');
        size_t len = sl ? (size_t)(sl - p) : strlen(p);
        if (len == 0 || (len == 1 && p[0] == '.') ||
            (len == 2 && p[0] == '.' && p[1] == '.'))
            return 0;
        if (!sl)
            return 1;
        p = sl + 1;
    }
}

static int cp_rel_safe(const char *rel)
{
    return cp_segments_canonical(rel);
}

static int cp_abs_canonical_safe(const char *abs)
{
    return abs && abs[0] == '/' && cp_segments_canonical(abs + 1);
}

/* Normalize a path via realpath. Writes "R <rel>" if inside cache_root, else
 * "A <real>". Returns 0 on success, -1 if unreadable/non-regular/overflow. */
static int cp_norm_dep(const char *cache_root, const char *raw,
                       char out[CP_PATH + 4])
{
    char real[PATH_MAX];
    struct stat st;
    if (!realpath(raw, real) || stat(real, &st) != 0 || !S_ISREG(st.st_mode))
        return -1;
    if (strchr(real, '\n') || strchr(real, '\r'))
        return -1;
    size_t rlen = strlen(cache_root);
    if (rlen > 0 && strncmp(real, cache_root, rlen) == 0 && real[rlen] == '/') {
        const char *rel = real + rlen + 1;
        if (!cp_rel_safe(rel))
            return -1;
        return ovf(snprintf(out, CP_PATH + 4, "R %s", rel), CP_PATH + 4) ? -1 : 0;
    }
    if (real[0] != '/')
        return -1;
    return ovf(snprintf(out, CP_PATH + 4, "A %s", real), CP_PATH + 4) ? -1 : 0;
}

int cp_cache_entry_path(const struct cp_ctx *c, const char *src,
                        const char *sha, char *out, size_t cap)
{
    char real[PATH_MAX];
    if (!c->cache_root[0] || !realpath(src, real))
        return -1;
    size_t rlen = strlen(c->cache_root);
    if (rlen == 0 || strncmp(real, c->cache_root, rlen) != 0 ||
        real[rlen] != '/')
        return -1;
    const char *rel = real + rlen + 1;
    if (!cp_rel_safe(rel))
        return -1;
    return ovf(snprintf(out, cap, "%s/%s.%s", c->cache_dir, rel, sha), cap)
        ? -1 : 0;
}

/* ── salt & cache setup (tu-result-cache/v4) ─────────────────────────── */

static void cp_cache_off(struct cp_ctx *c, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(c->cache_off, sizeof c->cache_off, fmt, ap);
    va_end(ap);
    c->cache_on = 0;
}

static int cp_cache_env_disabled(const char *cachedir)
{
    const char *force = getenv("ZCL_TU_CACHE_SELFTEST_FORCE");
    if (cachedir && *cachedir && force && !strcmp(force, "1"))
        return 0;
    const char *e = getenv("ZCL_LINT_TU_CACHE");
    return e && !strcmp(e, "0");
}

static int cp_cc_binary_sha(const char *cc, char out[CP_SHA])
{
    char cand[CP_PATH], real[PATH_MAX];
    struct stat st;
    if (!cc || !cc[0])
        return -1;
    if (strchr(cc, '/')) {
        if (!realpath(cc, real))
            return -1;
        return cp_sha256_file(real, out) == 0 ? 0 : -1;
    }
    const char *path = getenv("PATH");
    for (const char *p = path ? path : ""; *p;) {
        size_t n = strcspn(p, ":");
        int ok = n == 0
            ? !ovf(snprintf(cand, sizeof cand, "./%s", cc), sizeof cand)
            : !ovf(snprintf(cand, sizeof cand, "%.*s/%s", (int)n, p, cc),
                   sizeof cand);
        if (ok && stat(cand, &st) == 0 && S_ISREG(st.st_mode) &&
            access(cand, X_OK) == 0 && realpath(cand, real))
            return cp_sha256_file(real, out) == 0 ? 0 : -1;
        p += n + (p[n] == ':');
    }
    return -1;
}

static int cp_producer_sha(const char *root, char out[CP_SHA])
{
    zsha256_ctx ctx;
    unsigned char h[ZSHA256_DIGEST_LEN];
    zsha256_init(&ctx);
    for (size_t i = 0; i < sizeof k_cp_producers / sizeof k_cp_producers[0]; i++) {
        char path[CP_PATH], sha[CP_SHA];
        const char *rel = k_cp_producers[i];
        int bad = (root && root[0] && strcmp(root, ".") != 0)
            ? cps_snp(path, "%s/%s", root, rel)
            : cps_snp(path, "%s", rel);
        if (bad || cp_sha256_file(path, sha) != 0)
            return -1;
        zsha256_update(&ctx, (const unsigned char *)rel, strlen(rel));
        zsha256_update(&ctx, (const unsigned char *)"\t", 1);
        zsha256_update(&ctx, (const unsigned char *)sha, 64);
        zsha256_update(&ctx, (const unsigned char *)"\n", 1);
    }
    zsha256_final(&ctx, h);
    cp_sha256_hex(h, out);
    return 0;
}

static int cp_layout_pruned(const char *rel)
{
    static const char *const skip[] = {
        ".git", ".cache", "build", "test-tmp", ".claude", "vendor/tor"
    };
    for (size_t i = 0; i < sizeof skip / sizeof skip[0]; i++)
        if (!strcmp(rel, skip[i]))
            return 1;
    return 0;
}

static int cp_layout_ext_ok(const char *name)
{
    static const char *const exts[] = { ".h", ".inc", ".def", ".c" };
    size_t l = strlen(name);
    for (size_t i = 0; i < sizeof exts / sizeof exts[0]; i++) {
        size_t e = strlen(exts[i]);
        if (l > e && !strcmp(name + l - e, exts[i]))
            return 1;
    }
    return 0;
}

static int cp_layout_add_link(struct cp_vec *out, const char *full,
                              const char *rel)
{
    char target[CP_PATH], rec[CP_PATH * 2 + 8];
    ssize_t n = readlink(full, target, sizeof target - 1);
    if (n < 0 || (size_t)n >= sizeof target - 1)
        return -1;
    target[n] = '\0';
    if (ovf(snprintf(rec, sizeof rec, "L\t%s\t%s", rel, target), sizeof rec))
        return -1;
    return cp_vec_add(out, rec);
}

static int cp_layout_walk_dir(const char *base, const char *rel_prefix,
                              struct cp_vec *out);

static int cp_layout_visit(const char *base, const char *rel,
                           struct cp_vec *out)
{
    char full[CP_PATH * 2], rec[CP_PATH + 8];
    struct stat st;
    if (ovf(snprintf(full, sizeof full, "%s/%s", base, rel), sizeof full))
        return -1;
    if (lstat(full, &st) != 0)
        return -1;
    if (S_ISDIR(st.st_mode))
        return cp_layout_pruned(rel) ? 0 : cp_layout_walk_dir(base, rel, out);
    if (S_ISLNK(st.st_mode))
        return cp_layout_add_link(out, full, rel);
    if (S_ISREG(st.st_mode) && cp_layout_ext_ok(rel)) {
        if (tu_package_file(rel)) return 0;
        if (ovf(snprintf(rec, sizeof rec, "F\t%s", rel), sizeof rec))
            return -1;
        return cp_vec_add(out, rec);
    }
    return 0;
}

static int cp_layout_walk_dir(const char *base, const char *rel_prefix,
                              struct cp_vec *out)
{
    char dir[CP_PATH * 2];
    int bad = rel_prefix[0]
        ? ovf(snprintf(dir, sizeof dir, "%s/%s", base, rel_prefix), sizeof dir)
        : ovf(snprintf(dir, sizeof dir, "%s", base), sizeof dir);
    if (bad)
        return -1;
    DIR *d = opendir(dir);
    if (!d)
        return -1;
    struct dirent *e;
    int rc = 0;
    while (rc == 0 && (e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
            continue;
        char sub[CP_PATH];
        bad = rel_prefix[0]
            ? cps_snp(sub, "%s/%s", rel_prefix, e->d_name)
            : cps_snp(sub, "%s", e->d_name);
        rc = bad ? -1 : cp_layout_visit(base, sub, out);
    }
    closedir(d);
    return rc;
}

/* Zero-content-read include-layout digest: hashes sorted relative paths of
 * every .h/.inc/.def/.c file plus symlink targets so adding, removing,
 * shadowing, or retargeting any header/source busts the salt without reading
 * file contents. */
static int cp_layout_digest(const char *cache_root, char out[CP_SHA])
{
    struct cp_vec entries = { 0 };
    if (cp_layout_walk_dir(cache_root, "", &entries) != 0) {
        lintc_strv_free(entries.v, entries.n);
        return -1;
    }
    cp_vec_sort_uniq(&entries);
    zsha256_ctx ctx;
    unsigned char h[ZSHA256_DIGEST_LEN];
    zsha256_init(&ctx);
    for (size_t i = 0; i < entries.n; i++) {
        zsha256_update(&ctx, (const unsigned char *)entries.v[i],
                       strlen(entries.v[i]));
        zsha256_update(&ctx, (const unsigned char *)"\n", 1);
    }
    lintc_strv_free(entries.v, entries.n);
    zsha256_final(&ctx, h);
    cp_sha256_hex(h, out);
    return 0;
}

static void cp_cc_env_sha(char out[CP_SHA])
{
    zsha256_ctx ctx;
    unsigned char h[ZSHA256_DIGEST_LEN];
    zsha256_init(&ctx);
    for (size_t i = 0; i < sizeof k_cp_cc_env / sizeof k_cp_cc_env[0]; i++) {
        const char *name = k_cp_cc_env[i];
        const char *val = getenv(name);
        zsha256_update(&ctx, (const unsigned char *)name, strlen(name) + 1);
        if (!val) {
            zsha256_update(&ctx, (const unsigned char *)"U", 2);
        } else {
            char lbuf[32];
            int n = snprintf(lbuf, sizeof lbuf, "S%zu", strlen(val));
            if (n > 0)
                zsha256_update(&ctx, (const unsigned char *)lbuf, (size_t)n + 1);
            zsha256_update(&ctx, (const unsigned char *)val, strlen(val) + 1);
        }
    }
    zsha256_final(&ctx, h);
    cp_sha256_hex(h, out);
}

/* The salt of everything that decides a cached verdict. 0 ok, 1 cache off
 * (reason recorded), 2 hard failure. */
static int cp_cache_salt(struct cp_ctx *c, const char *root, char salt[CP_SHA])
{
    char capture[CP_PATH], ccid[CP_LINE], ccbin[CP_SHA];
    char prod_sha[CP_SHA], flags_sha[CP_SHA], layout_sha[CP_SHA];
    char env_sha[CP_SHA], pre[CP_LINE * 2];
    ccid[0] = '\0';
    if (cps_snp(capture, "%s/ccid.txt", c->work))
        return 2;
    cp_version_line(c, capture, ccid, sizeof ccid);
    if (!ccid[0]) {
        cp_cache_off(c, "'%s' printed no version line", c->cc);
        return 1;
    }
    if (cp_cc_binary_sha(c->cc, ccbin) != 0) {
        cp_cache_off(c, "could not hash compiler binary '%s'", c->cc);
        return 1;
    }
    if (cp_producer_sha(root, prod_sha) != 0) {
        cp_cache_off(c, "could not hash producer files under '%s'", root);
        return 1;
    }
    if (tu_flags_sha(c->flags_nul, flags_sha) != 0) {
        cp_cache_off(c, "could not hash '%s'", c->flags_nul);
        return 1;
    }
    if (cp_layout_digest(c->cache_root, layout_sha) != 0) {
        cp_cache_off(c, "could not digest include layout under '%s'", root);
        return 1;
    }
    cp_cc_env_sha(env_sha);
    if (cps_snp(pre, "tu-result-cache/v4\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n",
                k_cpc_gate, prod_sha, ccid, ccbin, flags_sha, layout_sha,
                env_sha))
        return 2;
    cp_sha256_data(pre, strlen(pre), salt);
    return 0;
}

static int cp_cache_gateroot(const struct cp_ctx *c, const char *cachedir,
                             char out[CP_PATH])
{
    if (cachedir && *cachedir)
        return ovf(snprintf(out, CP_PATH, "%s/%s", cachedir, k_cpc_gate), CP_PATH);
    const char *e = getenv("ZCL_LINT_TU_CACHE_DIR");
    if (e && *e)
        return ovf(snprintf(out, CP_PATH, "%s/%s", e, k_cpc_gate), CP_PATH);
    const char *xdg = getenv("XDG_CACHE_HOME");
    if (xdg && xdg[0] == '/')
        return ovf(snprintf(out, CP_PATH, "%s/z23/lint-tu/%s", xdg, k_cpc_gate),
                   CP_PATH);
    const char *home = getenv("HOME");
    if (home && home[0] == '/')
        return ovf(snprintf(out, CP_PATH, "%s/.cache/z23/lint-tu/%s", home,
                            k_cpc_gate), CP_PATH);
    return ovf(snprintf(out, CP_PATH, "%s/.cache/lint-tu/%s", c->root, k_cpc_gate),
               CP_PATH);
}

int cp_cache_setup(struct cp_ctx *c, const char *cachedir, const char *root)
{
    char salt[CP_SHA], gateroot[CP_PATH];
    c->cache_on = 0;
    c->cache_off[0] = '\0';
    c->cache_root[0] = '\0';
    if (cp_cache_env_disabled(cachedir)) {
        cp_cache_off(c, "ZCL_LINT_TU_CACHE=0");
        return 0;
    }
    if (cp_resolve_root(root, c->cache_root) != 0) {
        cp_cache_off(c, "cannot resolve root '%s'", root ? root : "");
        return 0;
    }
    int rc = cp_cache_salt(c, root, salt);
    if (rc)
        return rc == 1 ? 0 : rc;
    if (cp_cache_gateroot(c, cachedir, gateroot) ||
        cps_snp(c->cache_dir, "%s/%s", gateroot, salt) ||
        cps_snp(c->events, "%s/tu-cache.events", c->work))
        return 2;
    if (cp_mkdirs(c->cache_dir) != 0) {
        cp_cache_off(c, "cannot create '%s'", c->cache_dir);
        return 0;
    }
    (void)utime(c->cache_dir, NULL);
    FILE *f = fopen(c->events, "w");
    if (!f) {
        cp_cache_off(c, "cannot write '%s'", c->events);
        return 0;
    }
    fclose(f);
    c->cache_on = 1;
    return 0;
}

/* ── entry verification & replay ─────────────────────────────────────── */

static int cp_is_hex64(const char *s)
{
    for (int i = 0; i < 64; i++) {
        char ch = s[i];
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')))
            return 0;
    }
    return 1;
}

static int cp_parse_u64(const char *s, uint64_t max, uint64_t *out)
{
    if (!s || !s[0])
        return 0;
    for (const char *p = s; *p; p++)
        if (*p < '0' || *p > '9')
            return 0;
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno == ERANGE || !end || *end || v > max)
        return 0;
    *out = (uint64_t)v;
    return 1;
}

static int cp_entry_header_parse(FILE *f, int *rc_out, int *ndep_out,
                                 uint64_t *log_bytes_out)
{
    char line[128], ver[8], rcs[32], nds[32], lbs[32], extra[2];
    if (!fgets(line, sizeof line, f))
        return 1;
    size_t l = strlen(line);
    if (l == 0 || line[l - 1] != '\n')
        return 1;
    if (sscanf(line, "%7s %31s %31s %31s %1s", ver, rcs, nds, lbs, extra) != 4)
        return 1;
    if (strcmp(ver, "v4") != 0)
        return 1;
    int rc = 0, ndep = 0;
    uint64_t lb = 0;
    if (!lct_parse_int(rcs, 0, 255, &rc) ||
        !lct_parse_int(nds, 1, CP_MAXDEPS, &ndep) ||
        !cp_parse_u64(lbs, CP_MAXLOG, &lb))
        return 1;
    *rc_out = rc;
    *ndep_out = ndep;
    *log_bytes_out = lb;
    return 0;
}

static int cp_verify_dep_line(const struct cp_ctx *c, struct cp_memo *memo,
                              const char *line)
{
    size_t l = strlen(line);
    if (l < 68 || !cp_is_hex64(line) || line[64] != ' ' ||
        (line[65] != 'R' && line[65] != 'A') || line[66] != ' ')
        return 1;
    const char *dpath = line + 67;
    char full[CP_PATH * 2], cur[CP_SHA];
    int rc;
    if (line[65] == 'R') {
        if (!cp_rel_safe(dpath) ||
            ovf(snprintf(full, sizeof full, "%s/%s", c->cache_root, dpath),
                sizeof full))
            return 1;
        rc = cp_memo_sha256_in_root(memo, c->cache_root, full, cur);
    } else {
        if (!cp_abs_canonical_safe(dpath))
            return 1;
        rc = cp_memo_sha256(memo, dpath, cur);
    }
    if (rc != 0)
        return 1;
    return memcmp(cur, line, 64) == 0 ? 0 : 1;
}

/* Open and fully verify a cached v4 entry. On 0, *fp_out is positioned at the
 * first byte of the stored compiler log. On non-zero, *fp_out is NULL (miss). */
static int cp_entry_open_verify(const struct cp_ctx *c, const char *ent,
                                struct cp_memo *memo, FILE **fp_out,
                                int *rc_out, uint64_t *log_bytes_out)
{
    *fp_out = NULL;
    FILE *f = fopen(ent, "rb");
    if (!f)
        return 1;
    struct stat st;
    int ndep = 0;
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode) ||
        cp_entry_header_parse(f, rc_out, &ndep, log_bytes_out) != 0) {
        fclose(f);
        return 1;
    }
    char line[CP_PATH + 80];
    for (int i = 0; i < ndep; i++) {
        if (!fgets(line, sizeof line, f)) {
            fclose(f);
            return 1;
        }
        size_t l = strlen(line);
        if (l == 0 || line[l - 1] != '\n') {
            fclose(f);
            return 1;
        }
        line[l - 1] = '\0';
        if (cp_verify_dep_line(c, memo, line) != 0) {
            fclose(f);
            return 1;
        }
    }
    off_t pos = ftello(f);
    if (pos < 0 || st.st_size < pos ||
        (uint64_t)(st.st_size - pos) != *log_bytes_out) {
        fclose(f);
        return 1;
    }
    *fp_out = f;
    return 0;
}

static int cp_write_rc_file(const char *rcf, int rc)
{
    FILE *rf = fopen(rcf, "w");
    if (!rf)
        return 2;
    int bad = fprintf(rf, "%d\n", rc) < 0;
    if (fclose(rf) != 0)
        bad = 1;
    return bad ? 2 : 0;
}

static int cp_replay_log_bytes(FILE *in, const char *log, uint64_t log_bytes)
{
    FILE *lf = fopen(log, "wb");
    if (!lf)
        return 2;
    uint64_t copied = 0;
    int bad_r = 0, bad_w = 0;
    char buf[8192];
    while (copied < log_bytes) {
        size_t want = sizeof buf;
        if (log_bytes - copied < want)
            want = (size_t)(log_bytes - copied);
        size_t n = fread(buf, 1, want, in);
        if (n == 0) { bad_r = 1; break; }
        if (fwrite(buf, 1, n, lf) != n) { bad_w = 1; break; }
        copied += n;
    }
    if (!bad_r && !bad_w && (ferror(in) || fgetc(in) != EOF))
        bad_r = 1;
    if (fclose(lf) != 0)
        bad_w = 1;
    if (bad_w)
        return 2;
    return bad_r ? 1 : 0;
}

/* 0 ok, 1 cache read mismatch (treat as miss), 2 scratch write failure. */
static int cp_hit_replay(struct cp_ctx *c, const char *src, FILE *in,
                         int rc, uint64_t log_bytes)
{
    char key[CP_PATH], log[CP_PATH], rcf[CP_PATH];
    cp_key(src, key, sizeof key);
    if (cps_snp(log, "%s/%s.log", c->out_dir, key) ||
        cps_snp(rcf, "%s/%s.rc", c->out_dir, key))
        return 2;
    if (cp_write_rc_file(rcf, rc) != 0)
        return 2;
    int rr = cp_replay_log_bytes(in, log, log_bytes);
    if (rr == 1) {
        unlink(log);
        unlink(rcf);
    }
    return rr;
}

/* Cache off or unusable: every source is a miss and gets compiled. */
static int cp_all_miss(struct cp_ctx *c)
{
    memcpy(c->miss, c->srcs, (size_t)c->nsrc * sizeof c->srcs[0]);
    c->nmiss = c->nsrc;
    return 0;
}

static int cp_plan_add_miss(struct cp_ctx *c, const char *src)
{
    if (c->nmiss >= CP_MAXSRC) {
        fprintf(stderr, "%s: miss list exceeds %d\n", k_cpc_gate, CP_MAXSRC);
        return 2;
    }
    memcpy(c->miss[c->nmiss++], src, CP_PATH);
    return 0;
}

int cp_cache_plan(struct cp_ctx *c)
{
    c->nmiss = 0;
    if (!c->cache_on)
        return cp_all_miss(c);
    if (c->nsrc == 0) {
        cp_appendf(c->events, "H 0\nM 0\n");
        return 0;
    }
    char (*shas)[CP_SHA] = zcl_calloc((size_t)c->nsrc, sizeof *shas,
                                      "cp_plan_shas");
    if (!shas)
        return 2;
    struct cp_memo memo = { 0 };
    int hashed = 0;
    for (int i = 0; i < c->nsrc; i++) {
        if (cp_memo_sha256(&memo, c->srcs[i], shas[i]) != 0)
            break;
        hashed++;
    }
    if (hashed != c->nsrc) {
        char reason[128];
        snprintf(reason, sizeof reason, "hashed %d of %d source(s)", hashed,
                 c->nsrc);
        cp_cache_off(c, "%s", reason);
        cp_memo_free(&memo);
        free(shas);
        return cp_all_miss(c);
    }
    int hits = 0, ret = 0;
    for (int i = 0; i < c->nsrc && !ret; i++) {
        char ent[CP_PATH * 2];
        if (cp_cache_entry_path(c, c->srcs[i], shas[i], ent, sizeof ent) != 0) {
            ret = cp_plan_add_miss(c, c->srcs[i]);
            continue;
        }
        FILE *fp = NULL;
        int rc = 0;
        uint64_t log_bytes = 0;
        if (cp_entry_open_verify(c, ent, &memo, &fp, &rc, &log_bytes) == 0) {
            int rr = cp_hit_replay(c, c->srcs[i], fp, rc, log_bytes);
            fclose(fp);
            if (rr == 0)
                hits++;
            else if (rr == 1)
                ret = cp_plan_add_miss(c, c->srcs[i]);
            else
                ret = 2;
        } else {
            ret = cp_plan_add_miss(c, c->srcs[i]);
        }
    }
    cp_memo_free(&memo);
    free(shas);
    if (!ret)
        cp_appendf(c->events, "H %d\nM %d\n", hits, c->nmiss);
    return ret;
}

/* ── store & compile ─────────────────────────────────────────────────── */

static int cp_log_has_fatal_error(const char *log)
{
    FILE *f = fopen(log, "r");
    if (!f)
        return 1;
    char line[CP_LINE];
    int fatal = 0;
    while (fgets(line, sizeof line, f)) {
        if (strstr(line, ": fatal error:") != NULL) {
            fatal = 1;
            break;
        }
    }
    if (ferror(f))
        fatal = 1;
    if (fclose(f) != 0)
        fatal = 1;
    return fatal;
}

static int cp_collect_norm_deps(const struct cp_ctx *c, const char *depf,
                                struct cp_vec *out)
{
    char **raw = NULL;
    size_t nraw = 0;
    if (cp_depfile_parse_paths(depf, &raw, &nraw) != 0)
        return 1;
    int bad = 0;
    for (size_t i = 0; i < nraw && !bad; i++) {
        char norm[CP_PATH + 4];
        if (cp_norm_dep(c->cache_root, raw[i], norm) != 0 ||
            cp_vec_add(out, norm) != 0)
            bad = 1;
    }
    lintc_strv_free(raw, nraw);
    if (bad || out->n == 0) {
        lintc_strv_free(out->v, out->n);
        out->v = NULL;
        out->n = out->cap = 0;
        return 1;
    }
    cp_vec_sort_uniq(out);
    return out->n > 0 && out->n <= CP_MAXDEPS ? 0 : 1;
}

static int cp_hash_norm_deps(const struct cp_ctx *c, const struct cp_vec *deps,
                             struct cp_memo *memo, char (*shas)[CP_SHA])
{
    for (size_t i = 0; i < deps->n; i++) {
        const char *entry = deps->v[i];
        char full[CP_PATH * 2];
        const char *target = NULL;
        if (entry[0] == 'R' && entry[1] == ' ') {
            if (ovf(snprintf(full, sizeof full, "%s/%s", c->cache_root,
                             entry + 2), sizeof full))
                return 1;
            target = full;
        } else if (entry[0] == 'A' && entry[1] == ' ') {
            target = entry + 2;
        } else {
            return 1;
        }
        if (cp_memo_sha256(memo, target, shas[i]) != 0)
            return 1;
    }
    return 0;
}

static int cp_copy_exact_log(FILE *dst, const char *log, uint64_t want)
{
    if (want == 0)
        return 0;
    FILE *src = fopen(log, "rb");
    if (!src)
        return 1;
    char buf[8192];
    uint64_t copied = 0;
    int bad = 0;
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, src)) > 0) {
        if (fwrite(buf, 1, n, dst) != n) {
            bad = 1;
            break;
        }
        copied += n;
    }
    if (ferror(src) || copied != want)
        bad = 1;
    if (fclose(src) != 0)
        bad = 1;
    return bad;
}

static int cp_write_v4_entry(const char *ent, int rc, const char *log,
                             uint64_t log_bytes, const struct cp_vec *deps,
                             char (*dep_shas)[CP_SHA])
{
    char dir[CP_PATH * 2], tmp[CP_PATH * 2];
    if (ovf(snprintf(dir, sizeof dir, "%s", ent), sizeof dir))
        return 1;
    char *slash = strrchr(dir, '/');
    if (slash)
        *slash = '\0';
    if (cp_mkdirs(dir) != 0)
        return 1;
    if (ovf(snprintf(tmp, sizeof tmp, "%s/.tmp.%d.%u", dir, (int)getpid(),
                     ++g_cp_tmp_seq), sizeof tmp))
        return 1;
    FILE *f = fopen(tmp, "wb");
    if (!f)
        return 1;
    int bad = fprintf(f, "v4 %d %zu %llu\n", rc, deps->n,
                      (unsigned long long)log_bytes) < 0;
    for (size_t i = 0; i < deps->n && !bad; i++)
        if (fprintf(f, "%s %s\n", dep_shas[i], deps->v[i]) < 0)
            bad = 1;
    if (!bad)
        bad = cp_copy_exact_log(f, log, log_bytes);
    if (fclose(f) != 0)
        bad = 1;
    if (bad || rename(tmp, ent) != 0) {
        unlink(tmp);
        return 1;
    }
    return 0;
}

static int cp_store(struct cp_ctx *c, const char *src, int rc, const char *log,
                    const char *depf, struct cp_memo *memo)
{
    if (!cp_compiler_result_proven(log, rc) || cp_log_has_fatal_error(log))
        return 1;
    struct stat st;
    if (stat(log, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 0 || (uint64_t)st.st_size > CP_MAXLOG)
        return 1;
    char sha[CP_SHA], ent[CP_PATH * 2];
    if (cp_memo_sha256(memo, src, sha) != 0 ||
        cp_cache_entry_path(c, src, sha, ent, sizeof ent) != 0)
        return 1;
    struct cp_vec deps = { 0 };
    if (cp_collect_norm_deps(c, depf, &deps) != 0)
        return 1;
    char (*dep_shas)[CP_SHA] = zcl_calloc(deps.n, sizeof *dep_shas,
                                          "cp_store_shas");
    if (!dep_shas) {
        lintc_strv_free(deps.v, deps.n);
        return 1;
    }
    int fail = cp_hash_norm_deps(c, &deps, memo, dep_shas);
    if (!fail)
        fail = cp_write_v4_entry(ent, rc, log, (uint64_t)st.st_size,
                                 &deps, dep_shas);
    free(dep_shas);
    lintc_strv_free(deps.v, deps.n);
    if (fail)
        return 1;
    cp_appendf(c->events, "s\n");
    return 0;
}

int cp_source_flags(struct cp_ctx *c, const char *src, char **out)
{
    /* Explicit compiler probes supply their own flags without discovery. */
    bool full = c->discovered != c->nflags || tu_package_source(src);
    int n = full ? c->nflags : c->ncommon;
    for (int i = 0; i < n; i++) out[i] = c->flags[full ? i : c->common[i]];
    return n;
}

/* Compile one TU into its log and status artifacts and store the result.
 * 0 ok, 2 on a failure to name the artifacts. */
static int cp_compile_core(struct cp_ctx *c, const char *src,
                           struct cp_memo *memo)
{
    char key[CP_PATH], log[CP_PATH], rcf[CP_PATH], depf[CP_PATH];
    cp_key(src, key, sizeof key);
    if (cps_snp(log, "%s/%s.log", c->out_dir, key) ||
        cps_snp(rcf, "%s/%s.rc", c->out_dir, key) ||
        cps_snp(depf, "%s/%s.d", c->out_dir, key))
        return 2;
    static char *tail[CP_MAXARGS + 8];
    int a = cp_source_flags(c, src, tail);
    static char ident[] = "-DZCL_SOURCE_IDENTITY_BATCH_INPUT_ID=\""
        "0000000000000000000000000000000000000000000000000000000000000000\"";
    if (!strcmp(src, "tools/dev/source_identity_batch.c"))
        tail[a++] = ident;
    if (c->cache_on) {
        unlink(depf);
        tail[a++] = (char *)"-MD";
        tail[a++] = (char *)"-MF";
        tail[a++] = depf;
    }
    tail[a++] = (char *)src;
    tail[a] = NULL;
    int rc = 0;
    if (cp_cc_spawn(c, tail, log, log, &rc) != 0)
        rc = 127;
    FILE *f = fopen(rcf, "w");
    if (f) {
        fprintf(f, "%d\n", rc);
        fclose(f);
    }
    if (c->cache_on) {
        cp_store(c, src, rc, log, depf, memo);
        unlink(depf);
    }
    return 0;
}

/* Keep one worker per slot. Claiming a TU at a time balances the cost of
 * different sources without forking or polling in the parent for each TU. */
static void cp_child_compile(struct cp_ctx *c, _Atomic int *next)
{
    struct cp_memo memo = { 0 };
    for (;;) {
        int i = atomic_fetch_add_explicit(next, 1, memory_order_relaxed);
        if (i >= c->nmiss) {
            cp_memo_free(&memo);
            _exit(0);
        }
        int rc = cp_compile_core(c, c->miss[i], &memo);
        if (rc) {
            cp_memo_free(&memo);
            _exit(rc);
        }
    }
}

static pid_t cp_pool_wait(pid_t pid, int *status,
                          pid_t (*wait_child)(pid_t, int *, int))
{
    pid_t got;
    do { got = wait_child(pid, status, 0); } while (got < 0 && errno == EINTR);
    return got;
}

static int cp_pool_collect(const pid_t *pids, int count,
                           pid_t (*wait_child)(pid_t, int *, int))
{
    int rc = 0;
    for (int i = 0; i < count; i++) {
        int st = 0;
        pid_t got = cp_pool_wait(pids[i], &st, wait_child);
        if (got != pids[i]) {
            int error = got < 0 ? errno : EIO;
            fprintf(stderr, "%s: worker wait failed: %s\n", k_cpc_gate, strerror(error));
            if (error != ECHILD)
                (void)cp_pool_wait(pids[i], &st, waitpid);
            rc = 2;
        } else if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
            fprintf(stderr, "%s: compiler worker failed\n", k_cpc_gate);
            rc = 2;
        }
    }
    return rc;
}

static int cp_pool_start(struct cp_ctx *c, pid_t *pids, int slots,
                         _Atomic int *next, pid_t (*spawn)(void))
{
    for (int i = 0; i < slots; i++) {
        pid_t pid = spawn();
        if (pid == 0) cp_child_compile(c, next);
        if (pid < 0) {
            fprintf(stderr, "%s: compiler worker fork failed: %s\n", k_cpc_gate, strerror(errno));
            atomic_store_explicit(next, c->nmiss, memory_order_relaxed);
            return i;
        }
        pids[i] = pid;
    }
    return slots;
}

static _Atomic int *cp_pool_index(void)
{
    _Atomic int *next = mmap(NULL, sizeof *next, PROT_READ | PROT_WRITE,
                             MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (next == MAP_FAILED) {
        fprintf(stderr, "%s: cannot map shared work index: %s\n", k_cpc_gate, strerror(errno));
        return NULL;
    }
    atomic_init(next, 0);
    if (atomic_is_lock_free(next))
        return next;
    fprintf(stderr, "%s: shared work index is not lock-free\n", k_cpc_gate);
    (void)munmap(next, sizeof *next);
    return NULL;
}

int cp_compile_misses_with(struct cp_ctx *c, pid_t (*spawn)(void), pid_t (*wait_child)(pid_t, int *, int))
{
    if (!c || c->jobs <= 0 || c->nmiss < 0 || c->nmiss > CP_MAXSRC) return 2;
    if (!c->nmiss) return 0;
    int slots = c->jobs < c->nmiss ? c->jobs : c->nmiss;
    pid_t *pids = zcl_calloc((size_t)slots, sizeof(*pids), "clang_portability_pool");
    if (!pids) { fprintf(stderr, "%s: cannot allocate compiler worker slots\n", k_cpc_gate); return 2; }
    _Atomic int *next = cp_pool_index();
    if (!next) {
        free(pids);
        return 2;
    }
    int started = cp_pool_start(c, pids, slots, next, spawn);
    int rc = cp_pool_collect(pids, started, wait_child);
    if (munmap(next, sizeof *next) != 0) {
        fprintf(stderr, "%s: cannot unmap shared work index: %s\n", k_cpc_gate, strerror(errno));
        rc = 2;
    }
    free(pids);
    return started == slots ? rc : 2;
}
int cp_compile_misses(struct cp_ctx *c) { return cp_compile_misses_with(c, fork, waitpid); }

int cp_compile_one(struct cp_ctx *c, const char *src)
{
    return cp_compile_core(c, src, NULL);
}

int cp_cache_summary(const struct cp_ctx *c)
{
    if (!c->cache_on) {
        printf("  tu-cache: 0 hit, 0 miss, 0 stored (off: %s)\n",
               c->cache_off[0] ? c->cache_off : "not enabled");
        return 0;
    }
    int h = 0, m = 0, s = 0;
    FILE *f = fopen(c->events, "r");
    if (f) {
        char line[64];
        while (fgets(line, sizeof line, f)) {
            int n = 0;
            line[strcspn(line, "\n")] = '\0';
            if (line[0] == 's')
                s++;
            else if (lct_parse_int(line + 1, 0, INT_MAX, &n)) {
                if (line[0] == 'H')
                    h = n > INT_MAX - h ? INT_MAX : h + n;
                if (line[0] == 'M')
                    m = n > INT_MAX - m ? INT_MAX : m + n;
            }
        }
        fclose(f);
    }
    printf("  tu-cache: %d hit, %d miss, %d stored\n", h, m, s);
    return 0;
}
