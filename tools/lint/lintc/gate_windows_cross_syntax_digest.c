/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: sha256, header/source layout digest, stat-verified in-process
 * sha256 memoization, strict GNU Make depfile (.d) parsing, and canonical
 * cross-worktree dep-path normalization for check-windows-cross-syntax
 * (tu-result-cache/v4).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "lintc.h"
#include "zsha256/zsha256.h"
#include "gate_windows_cross_syntax_priv.h"
#include "tu_package_layout.h"
#if defined(_WIN32)
#include "lintc_read_regular.h"
#include "lintc_scan.h"
#include "platform/directory_compat.h"
#include "platform/path_compat.h"
enum { DG_PATH = WCS_PATH };
#else
enum { DG_PATH = PATH_MAX };
#endif

/* ── sha256 ─────────────────────────────────────────────────────────── */

struct wcs_sha {
    zsha256_ctx c;
};

static void sha_init(struct wcs_sha *s) { zsha256_init(&s->c); }

static void sha_update(struct wcs_sha *s, const uint8_t *p, size_t n)
{
    zsha256_update(&s->c, p, n);
}

static void sha_final(struct wcs_sha *s, char out[WCS_SHA])
{
    uint8_t d[ZSHA256_DIGEST_LEN];
    zsha256_final(&s->c, d);
    zcl_hex_encode(d, sizeof d, out);
}

void wcs_sha_str(const char *d, size_t n, char out[WCS_SHA])
{
    struct wcs_sha s;
    sha_init(&s);
    sha_update(&s, (const uint8_t *)d, n);
    sha_final(&s, out);
}

#if defined(_WIN32)
static int dg_windows_path(const char *path, char out[WCS_PATH])
{
    if (!lint_path_spelling_ok(path) || !zcl_windows_path_utf8_valid(path) ||
        platform_path_separator(path[0]) || wcs_copy(out, WCS_PATH, path))
        return -1;
    for (char *p = out; *p; p++)
        if (*p == '\\') *p = '/';
    const char *part = out + (platform_path_drive_absolute(out) ? 3 : 0);
    if (!*part || strchr(part, ':')) return -1;
    while (*part) {
        size_t n = strcspn(part, "/");
        if (!n || (n == 2 && !memcmp(part, "..", 2))) return -1;
        part += n;
        if (*part) part++;
    }
    return 0;
}

static FILE *dg_windows_read(const char *path, int *missing)
{
    char name[WCS_PATH];
    *missing = 0;
    if (dg_windows_path(path, name)) return NULL;
    char *part = name + (platform_path_drive_absolute(name) ? 3 : 0);
    enum lint_path_kind kind;
    for (char *end; (end = strchr(part, '/')) != NULL; part = end + 1) {
        *end = '\0';
        int rc = lint_path_classify(name, &kind);
        *end = '/';
        if (rc || kind != LINT_PATH_DIRECTORY) {
            *missing = rc && errno == ENOENT;
            return NULL;
        }
    }
    FILE *f = lintc_read_regular(name);
    if (!f) *missing = lint_path_classify(name, &kind) && errno == ENOENT;
    return f;
}
#endif

static int sha_stream(FILE *f, char out[WCS_SHA])
{
    static char buf[65536];
    struct wcs_sha s;
    sha_init(&s);
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0)
        sha_update(&s, (const uint8_t *)buf, n);
    int failed = ferror(f);
    if (fclose(f) != 0) failed = 1;
    if (failed) return -1;
    sha_final(&s, out);
    return 0;
}

/* -1 real error; 0 ok. A vanished path is the only tolerated omission. */
static int sha_file_ex(const char *path, char out[WCS_SHA], int *enoent,
                       struct stat *st_out)
{
    *enoent = 0;
    strcpy(out, "absent");
#if defined(_WIN32)
    FILE *f = dg_windows_read(path, enoent);
    if (!f) return *enoent ? 0 : -1;
    if (st_out && fstat(_fileno(f), st_out) != 0) { fclose(f); return -1; }
#else
    struct stat st;
    if (stat(path, &st) != 0) {
        *enoent = (errno == ENOENT);
        return *enoent ? 0 : -1;
    }
    if (!S_ISREG(st.st_mode)) { errno = EINVAL; return -1; }
    FILE *f = fopen(path, "rb");
    if (!f) { *enoent = (errno == ENOENT); return *enoent ? 0 : -1; }
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode)) {
        fclose(f);
        errno = EINVAL;
        return -1;
    }
    if (st_out) *st_out = st;
#endif
    if (st_out && tu_count) return tu_dep_sha(f, path, out);
    return sha_stream(f, out);
}

int wcs_sha_file(const char *path, char out[WCS_SHA])
{
    int en;
    return sha_file_ex(path, out, &en, NULL);
}

/* ── layout digest (.c/.h/.inc/.def names + symlink targets, no reads) ── */

enum { DG_MAX = 65536 };
static char (*dg_paths)[WCS_PATH];
static int dg_n;
static int dg_cap;
static char dg_root[DG_PATH];
#if defined(_WIN32)
static size_t dg_prefix;
#endif

static const char *const dg_pruned[] = { ".git", "build", "test-tmp",
    ".claude", ".cache", "vendor/tor", NULL };

static int dg_is_tracked_ext(const char *p)
{
    const char *dot = strrchr(p, '.');
    if (!dot) return 0;
#if defined(_WIN32)
    return !_stricmp(dot, ".c") || !_stricmp(dot, ".h") ||
           !_stricmp(dot, ".inc") || !_stricmp(dot, ".def");
#else
    return !strcmp(dot, ".c") || !strcmp(dot, ".h") ||
           !strcmp(dot, ".inc") || !strcmp(dot, ".def");
#endif
}

static int dg_bad_path(const char *p)
{
    for (const char *c = p; *c; c++)
        if (*c == '\\' || isspace((unsigned char)*c)) return 1;
    return 0;
}

#if !defined(_WIN32)
static bool dg_symlink_in_scope(const char *path, char target[PATH_MAX])
{
    if (!realpath(path, target)) return false;
    size_t n = strlen(dg_root);
    if (strncmp(target, dg_root, n) != 0 ||
        (n > 1 && target[n] != '/')) return false;
    const char *rel = (n == 1 && dg_root[0] == '/') ? target + 1 : target + n + 1;
    for (size_t i = 0; dg_pruned[i]; i++) {
        size_t len = strlen(dg_pruned[i]);
        if (strncmp(rel, dg_pruned[i], len) == 0 &&
            (rel[len] == '/' || rel[len] == '\0')) return false;
    }
    return true;
}
#endif

static int dg_scan(const char *dir, int depth);

static int dg_record_path(const char *p)
{
    if (dg_n >= DG_MAX) {
        fprintf(stderr, "%s: include-layout digest exceeds %d files; the "
                "cache key would be incomplete\n", k_wcs_gate, DG_MAX);
        return -1;
    }
    if (dg_n == dg_cap) {
        int ncap = dg_cap ? dg_cap * 2 : 256;
        if (ncap > DG_MAX) ncap = DG_MAX;
        void *np = zcl_realloc(dg_paths, (size_t)ncap * sizeof *dg_paths,
                               "wcs_dg_paths");
        if (!np) return -1;
        dg_paths = np;
        dg_cap = ncap;
    }
    if (wcs_copy(dg_paths[dg_n], WCS_PATH, p)) {
        fprintf(stderr, "%s: digest path exceeds %d bytes\n", k_wcs_gate,
                WCS_PATH);
        return -1;
    }
    dg_n++;
    return 0;
}

#if defined(_WIN32)
static int dg_entry(const char *p, int depth)
{
    if (wcs_name_in(p + dg_prefix, dg_pruned)) return 0;
    enum lint_path_kind kind;
    if (lint_path_classify(p, &kind)) return -1;
    if (kind == LINT_PATH_DIRECTORY) return dg_scan(p, depth + 1);
    if (kind != LINT_PATH_REGULAR) return -1;
    if (!dg_is_tracked_ext(p)) return 0;
    return dg_record_path(p);
}

static int dg_scan(const char *dir, int depth)
{
    if (depth > 64) return -1;
    struct dirent **names;
    int n = lint_scan_names(dir, &names);
    if (n < 0) return -1;
    int rc = 0;
    for (int i = 0; i < n; i++) {
        const char *name = names[i]->d_name;
        if (!rc && strcmp(name, ".") && strcmp(name, "..")) {
            char p[WCS_PATH];
            rc = ovf(snprintf(p, sizeof p, "%s/%s", dir, name), sizeof p)
                ? -1 : dg_entry(p, depth);
        }
        free(names[i]);
    }
    free(names);
    return rc;
}
#else
static int dg_entry(const char *p, int depth)
{
    struct stat st;
    const char *rel = p[0] == '.' && p[1] == '/' ? p + 2 : p;
    if (wcs_name_in(rel, dg_pruned)) return 0;
    if (lstat(p, &st) != 0) return errno == ENOENT ? 0 : -1;
    if (S_ISLNK(st.st_mode)) {
        char target[PATH_MAX];
        if (!dg_symlink_in_scope(p, target) || stat(target, &st) != 0 ||
            !S_ISREG(st.st_mode))
            return -1;
    } else if (S_ISDIR(st.st_mode)) {
        return dg_scan(p, depth + 1);
    }
    if (!S_ISREG(st.st_mode) || !dg_is_tracked_ext(p)) return 0;
    return dg_record_path(p);
}

static int dg_scan(const char *dir, int depth)
{
    if (depth > 64) return -1;
    DIR *d = opendir(dir);
    if (!d) return errno == ENOENT ? 0 : -1;
    struct dirent *de;
    int rc = 0;
    while (rc == 0) {
        errno = 0;
        de = readdir(d);
        if (!de) { if (errno != 0) rc = -1; break; }
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char p[WCS_PATH];
        if (ovf(snprintf(p, sizeof p, "%s/%s", dir, de->d_name), sizeof p))
            rc = -1;
        else
            rc = dg_entry(p, depth);
    }
    if (closedir(d) != 0) rc = -1;
    return rc;
}
#endif

static int dg_read_path(const char *path, char target[DG_PATH], bool *link)
{
#if defined(_WIN32)
    *link = false;
    return wcs_copy(target, DG_PATH, path);
#else
    struct stat st;
    if (lstat(path, &st) != 0) return -1;
    *link = S_ISLNK(st.st_mode);
    if (*link) {
        if (!dg_symlink_in_scope(path, target) || stat(target, &st) != 0 ||
            !S_ISREG(st.st_mode))
            return -1;
    } else if (!S_ISREG(st.st_mode) ||
               snprintf(target, PATH_MAX, "%s", path) >= PATH_MAX) {
        return -1;
    }
    return 0;
#endif
}

static int dg_cmp(const void *a, const void *b)
{
    const int *x = a, *y = b;
    return strcmp(dg_paths[*x], dg_paths[*y]);
}

static bool dg_collect(const char *root)
{
    dg_n = 0;
#if defined(_WIN32)
    char dir[WCS_PATH];
    if (dg_windows_path(root, dir) ||
        !platform_directory_canonical_real(dir, dg_root, sizeof dg_root))
        return false;
    size_t n = strlen(dir);
    if (dir[n - 1] == '/') dir[--n] = '\0';
    dg_prefix = n + 1;
    return dg_scan(dir, 0) == 0;
#else
    return realpath(root, dg_root) != NULL && dg_scan(root, 0) == 0;
#endif
}

static int dg_layout_ordered(const int *ord, int nord, char out[WCS_SHA])
{
    struct wcs_sha s;
    sha_init(&s);
    for (int i = 0; i < nord; i++) {
        const char *p = dg_paths[ord[i]];
        char target[DG_PATH];
        bool link = false;
        if (dg_read_path(p, target, &link) != 0) return -1;
        if (!link && tu_package_file(p)) continue;
        sha_update(&s, (const uint8_t *)p, strlen(p));
        sha_update(&s, (const uint8_t *)"\n", 1);
        if (link) {
            size_t n = strlen(dg_root);
            const char *rel = target + n + (n > 1);
            if (dg_bad_path(rel)) return -1;
            sha_update(&s, (const uint8_t *)"link\t", 5);
            sha_update(&s, (const uint8_t *)p, strlen(p));
            sha_update(&s, (const uint8_t *)"\t", 1);
            sha_update(&s, (const uint8_t *)rel, strlen(rel));
            sha_update(&s, (const uint8_t *)"\n", 1);
        }
    }
    sha_final(&s, out);
    return 0;
}

static void dg_release(void)
{
    free(dg_paths);
    dg_paths = NULL;
    dg_n = dg_cap = 0;
}

/* Digests the sorted set of reachable .c/.h/.inc/.def paths and in-scope
 * symlink targets under root without reading any file contents. Editing an
 * existing file leaves this digest unchanged; adding/removing/shadowing files
 * (including __has_include probes and vendor/ headers) or retargeting symlinks
 * changes it, and unsafe symlinks or unreadable directories fail closed (-1). */
int wcs_include_layout_digest(const char *root, char out[WCS_SHA])
{
    int rc = -1;
    int *ord = NULL;
    if (dg_collect(root)) {
        rc = 0;
        for (int i = 0; i < dg_n && rc == 0; i++)
            if (dg_bad_path(dg_paths[i])) rc = -1;
    }
    if (rc == 0 && dg_n > 0) {
        ord = zcl_malloc((size_t)dg_n * sizeof *ord, "wcs_dg_ord");
        if (!ord) rc = -1;
    }
    if (rc == 0) {
        for (int i = 0; i < dg_n; i++) ord[i] = i;
        if (dg_n > 1) qsort(ord, (size_t)dg_n, sizeof *ord, dg_cmp);
        rc = dg_layout_ordered(ord, dg_n, out);
    }
    free(ord);
    dg_release();
    return rc;
}

/* ── stat-verified in-process sha256 memo table ─────────────────────── */

int wcs_package_flags(const char *path, char out[WCS_SHA])
{
    tu_count = 0;
    return path ? tu_flags_sha(path, out) : 0;
}

static size_t memo_slot_index(const char *s, size_t mask)
{
    uint64_t h = 14695981039346656037ULL;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++)
        h = (h ^ (uint64_t)*p) * 1099511628211ULL;
    return (size_t)h & mask;
}

static void memo_mtime_of(const struct stat *st, time_t *sec, long *nsec)
{
#if defined(_WIN32)
    *sec = st->st_mtime;
    *nsec = 0;
#elif defined(__APPLE__)
    *sec = st->st_mtimespec.tv_sec;
    *nsec = st->st_mtimespec.tv_nsec;
#else
    *sec = st->st_mtim.tv_sec;
    *nsec = st->st_mtim.tv_nsec;
#endif
}

static bool memo_stat_same(const struct wcs_sha_memo_slot *s,
                           const struct stat *st)
{
    time_t sec = 0;
    long nsec = 0;
    memo_mtime_of(st, &sec, &nsec);
    return s->dev == st->st_dev && s->ino == st->st_ino &&
           s->size == st->st_size && s->mtime_sec == sec &&
           s->mtime_nsec == nsec;
}

int wcs_sha_memo_init(struct wcs_sha_memo *m, size_t initial_cap)
{
    size_t cap = 64;
    while (cap < initial_cap && cap < (1ULL << 20)) cap <<= 1;
    m->slots = zcl_calloc(cap, sizeof *m->slots, "wcs_sha_memo");
    if (!m->slots) { m->cap = m->len = 0; return -1; }
    m->cap = cap;
    m->len = 0;
    return 0;
}

void wcs_sha_memo_free(struct wcs_sha_memo *m)
{
    if (!m || !m->slots) return;
    for (size_t i = 0; i < m->cap; i++)
        free(m->slots[i].path);
    free(m->slots);
    m->slots = NULL;
    m->cap = m->len = 0;
}

static int memo_grow(struct wcs_sha_memo *m)
{
    size_t ncap = m->cap ? m->cap * 2 : 64;
    struct wcs_sha_memo_slot *ns = zcl_calloc(ncap, sizeof *ns, "wcs_sha_memo");
    if (!ns) return -1;
    size_t mask = ncap - 1;
    for (size_t i = 0; i < m->cap; i++) {
        if (!m->slots[i].state) continue;
        size_t idx = memo_slot_index(m->slots[i].path, mask);
        while (ns[idx].state) idx = (idx + 1) & mask;
        ns[idx] = m->slots[i];
    }
    free(m->slots);
    m->slots = ns;
    m->cap = ncap;
    return 0;
}

static size_t memo_find(const struct wcs_sha_memo *m, const char *path)
{
    size_t mask = m->cap - 1;
    size_t idx = memo_slot_index(path, mask);
    while (m->slots[idx].state) {
        if (strcmp(m->slots[idx].path, path) == 0) return idx;
        idx = (idx + 1) & mask;
    }
    return idx;
}

static void memo_store_meta(struct wcs_sha_memo_slot *slot,
                            const char sha[WCS_SHA], const struct stat *st)
{
    memcpy(slot->sha, sha, WCS_SHA);
    slot->dev = st->st_dev;
    slot->ino = st->st_ino;
    slot->size = st->st_size;
    memo_mtime_of(st, &slot->mtime_sec, &slot->mtime_nsec);
    slot->state = 1;
}

static int memo_refresh(struct wcs_sha_memo *m, size_t idx, const char *path,
                        char out[WCS_SHA])
{
    char sha[WCS_SHA];
    struct stat fst;
    int en = 0;
    if (sha_file_ex(path, sha, &en, &fst) != 0 || en || strlen(sha) != 64) {
        strcpy(out, "absent");
        return 1;
    }
    if (m->slots[idx].state == 0) {
        if ((m->len + 1) * 10 >= m->cap * 7 && memo_grow(m) != 0) return -1;
        idx = memo_find(m, path);
        size_t plen = strlen(path);
        char *copy = zcl_malloc(plen + 1, "wcs_sha_memo_path");
        if (!copy) return -1;
        memcpy(copy, path, plen + 1);
        m->slots[idx].path = copy;
        m->len++;
    }
    memo_store_meta(&m->slots[idx], sha, &fst);
    memcpy(out, sha, WCS_SHA);
    return 0;
}

/* 0 hashed ok (out holds 64-hex), 1 missing/unreadable/non-regular, -1 OOM.
 * Every hit is validated against current stat(dev, ino, size, mtime). */
int wcs_sha_memo_get(struct wcs_sha_memo *m, const char *path,
                     char out[WCS_SHA])
{
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
        strcpy(out, "absent");
        return 1;
    }
    if (!m || !m->slots) {
        struct stat fst;
        int en = 0;
        int ok = sha_file_ex(path, out, &en, &fst) == 0 && !en &&
                 strlen(out) == 64;
        return ok ? 0 : 1;
    }
    size_t idx = memo_find(m, path);
    if (m->slots[idx].state == 1 && memo_stat_same(&m->slots[idx], &st)) {
        memcpy(out, m->slots[idx].sha, WCS_SHA);
        return 0;
    }
    return memo_refresh(m, idx, path, out);
}

/* ── cross-worktree dep-path canonicalization ───────────────────────── */

static bool path_has_dot_segments(const char *p)
{
    for (const char *s = p; *s;) {
        size_t n = strcspn(s, "/");
        if (n == 0 || (n == 1 && s[0] == '.') ||
            (n == 2 && s[0] == '.' && s[1] == '.'))
            return true;
        s += n;
        if (*s == '/') {
            s++;
            if (*s == '\0') return true;
        }
    }
    return false;
}

bool wcs_rel_path_safe(const char *p)
{
    if (!p || !p[0] || p[0] == '/') return false;
    for (const char *c = p; *c; c++)
        if (*c == '\n' || *c == '\r') return false;
    return !path_has_dot_segments(p);
}

static const char *dep_rel_under_root(const char *real, const char *root_real)
{
    size_t rlen = strlen(root_real);
    if (rlen == 1 && root_real[0] == '/')
        return (real[0] == '/' && real[1] != '\0') ? real + 1 : NULL;
    if (strncmp(real, root_real, rlen) == 0 && real[rlen] == '/')
        return real + rlen + 1;
    return NULL;
}

int wcs_dep_canonicalize(const char *path, const char *root_real,
                         char *tag_out, char out[WCS_PATH])
{
    if (!path || !path[0] || !root_real || root_real[0] != '/') return -1;
    char real[PATH_MAX];
    if (!realpath(path, real)) return -1;
    const char *rel = dep_rel_under_root(real, root_real);
    if (rel) {
        if (!wcs_rel_path_safe(rel) || wcs_copy(out, WCS_PATH, rel) != 0)
            return -1;
        *tag_out = 'R';
        return 0;
    }
    if (real[0] != '/' || !wcs_rel_path_safe(real + 1) ||
        wcs_copy(out, WCS_PATH, real) != 0)
        return -1;
    *tag_out = 'A';
    return 0;
}

int wcs_dep_resolve(char tag, const char *path, const char *root_real,
                    char out[WCS_PATH])
{
    if (!path || !path[0] || !root_real || root_real[0] != '/') return -1;
    if (tag == 'R') {
        if (!wcs_rel_path_safe(path)) return -1;
        const char *sep = (root_real[0] == '/' && root_real[1] == '\0') ? "" : "/";
        return ovf(snprintf(out, WCS_PATH, "%s%s%s", root_real, sep, path),
                   WCS_PATH) ? -1 : 0;
    }
    if (tag == 'A') {
        if (path[0] != '/' || !wcs_rel_path_safe(path + 1)) return -1;
        return wcs_copy(out, WCS_PATH, path);
    }
    return -1;
}

/* ── GNU Make .d depfile parser ─────────────────────────────────────── */

static int dep_read_all(const char *path, char **buf_out, size_t *len_out)
{
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) return -1;
    if (st.st_size <= 0 || st.st_size > WCS_DEPFILE_MAX) return -1;
    size_t sz = (size_t)st.st_size;
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    char *buf = zcl_malloc(sz + 1, "wcs_depfile_buf");
    if (!buf) { fclose(f); return -1; }
    size_t got = fread(buf, 1, sz, f);
    int extra = fgetc(f);
    int err = ferror(f);
    if (fclose(f) != 0) err = 1;
    if (err || got != sz || extra != EOF || memchr(buf, '\0', sz) != NULL ||
        buf[sz - 1] != '\n') {
        free(buf);
        return -1;
    }
    buf[sz] = '\0';
    *buf_out = buf;
    *len_out = sz;
    return 0;
}

#define dep_is_ws(c) ((c) == ' ' || (c) == '\t' || (c) == '\n' || (c) == '\r')

/* Length of a line continuation starting at buf[i] (0 if none). */
static size_t dep_cont_len(const char *buf, size_t sz, size_t i)
{
    if (i + 1 >= sz || buf[i] != '\\') return 0;
    if (buf[i + 1] == '\n') return 2;
    if (buf[i + 1] == '\r' && i + 2 < sz && buf[i + 2] == '\n') return 3;
    return 0;
}

/* Advance past the target prefix up to the first unescaped ':' separator. */
static int dep_skip_target(const char *buf, size_t sz, size_t *pos)
{
    size_t i = 0, target_chars = 0;
    while (i < sz && (buf[i] == ' ' || buf[i] == '\t')) i++;
    while (i < sz) {
        size_t cl = dep_cont_len(buf, sz, i);
        if (cl) { i += cl; continue; }
        if (buf[i] == '\\' && i + 1 < sz) { target_chars++; i += 2; continue; }
        if (buf[i] == '\n' || buf[i] == '\r') return -1;
        if (buf[i] == ':' && (i + 1 >= sz || dep_is_ws(buf[i + 1]))) {
            if (target_chars == 0) return -1;
            *pos = i + 1;
            return 0;
        }
        target_chars++;
        i++;
    }
    return -1;
}

static int dep_append(struct wcs_dep_list *list, size_t *cap, const char *tok,
                      size_t tl)
{
    if (tl == 0 || tl >= WCS_PATH || list->count >= WCS_MAX_DEPS) return -1;
    if (list->count == *cap) {
        size_t ncap = *cap ? *cap * 2 : 64;
        if (ncap > WCS_MAX_DEPS) ncap = WCS_MAX_DEPS;
        void *p = zcl_realloc(list->paths, ncap * sizeof *list->paths,
                              "wcs_dep_list");
        if (!p) return -1;
        list->paths = p;
        *cap = ncap;
    }
    memcpy(list->paths[list->count], tok, tl);
    list->paths[list->count][tl] = '\0';
    list->count++;
    return 0;
}

static int dep_push_bytes(char tok[WCS_PATH], size_t *tl, char ch, size_t count)
{
    if (*tl + count >= WCS_PATH) return -1;
    memset(tok + *tl, ch, count);
    *tl += count;
    return 0;
}

static size_t dep_eol_len(const char *buf, size_t sz, size_t i)
{
    if (i >= sz) return 0;
    if (buf[i] == '\n') return 1;
    if (buf[i] == '\r' && i + 1 < sz && buf[i + 1] == '\n') return 2;
    return 0;
}

/* 0 continue token, 1 end token, -1 overflow error. */
static int dep_parse_bslash(const char *buf, size_t sz, size_t *pos,
                            char tok[WCS_PATH], size_t *tl)
{
    size_t i = *pos, k = 0;
    while (i + k < sz && buf[i + k] == '\\') k++;
    size_t eol = dep_eol_len(buf, sz, i + k);
    if (eol) {
        if (dep_push_bytes(tok, tl, '\\', k / 2) != 0) return -1;
        *pos = i + k + ((k & 1) ? eol : 0);
        return 1;
    }
    char next = (i + k < sz) ? buf[i + k] : '\0';
    if (next == ' ' || next == '\t' || next == '#') {
        if (dep_push_bytes(tok, tl, '\\', k / 2) != 0) return -1;
        *pos = i + k;
        if (!(k & 1)) return 1;
        (*pos)++;
        return dep_push_bytes(tok, tl, next, 1) == 0 ? 0 : -1;
    }
    *pos = i + k;
    return dep_push_bytes(tok, tl, '\\', k) == 0 ? 0 : -1;
}

/* Parse one Make prerequisite token using GCC libcpp/mkdeps.cc escape rules. */
static int dep_parse_token(const char *buf, size_t sz, size_t *pos,
                           char tok[WCS_PATH], size_t *tl_out)
{
    size_t i = *pos, tl = 0;
    while (i < sz && !dep_is_ws(buf[i])) {
        if (buf[i] == '\\') {
            int br = dep_parse_bslash(buf, sz, &i, tok, &tl);
            if (br < 0) return -1;
            if (br > 0) break;
            continue;
        }
        char c = buf[i++];
        if (c == '$' && i < sz && buf[i] == '$') i++;
        if (dep_push_bytes(tok, &tl, c, 1) != 0) return -1;
    }
    *pos = i;
    *tl_out = tl;
    return tl > 0 ? 0 : -1;
}

static int dep_rest_blank(const char *buf, size_t sz, size_t i)
{
    for (; i < sz; i++)
        if (!dep_is_ws(buf[i])) return -1;
    return 0;
}

static int dep_parse_prereqs(const char *buf, size_t sz, size_t i,
                             struct wcs_dep_list *out)
{
    size_t cap = 0;
    while (i < sz) {
        if (buf[i] == ' ' || buf[i] == '\t') { i++; continue; }
        size_t cl = dep_cont_len(buf, sz, i);
        if (cl) { i += cl; continue; }
        if (buf[i] == '\n' || buf[i] == '\r')
            return dep_rest_blank(buf, sz, i) == 0 && out->count > 0 ? 0 : -1;
        char tok[WCS_PATH];
        size_t tl = 0;
        if (dep_parse_token(buf, sz, &i, tok, &tl) != 0 ||
            dep_append(out, &cap, tok, tl) != 0)
            return -1;
    }
    return out->count > 0 ? 0 : -1;
}

int wcs_cmp_path(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

int wcs_depfile_parse(const char *depfile, struct wcs_dep_list *out)
{
    out->paths = NULL;
    out->count = 0;
    char *buf = NULL;
    size_t sz = 0, pos = 0;
    if (dep_read_all(depfile, &buf, &sz) != 0) return -1;
    int rc = dep_skip_target(buf, sz, &pos);
    if (rc == 0) rc = dep_parse_prereqs(buf, sz, pos, out);
    free(buf);
    if (rc != 0) { wcs_dep_list_free(out); return -1; }
    qsort(out->paths, out->count, WCS_PATH, wcs_cmp_path);
    size_t u = 0;
    for (size_t i = 0; i < out->count; i++) {
        if (u > 0 && strcmp(out->paths[u - 1], out->paths[i]) == 0) continue;
        if (u != i) memcpy(out->paths[u], out->paths[i], WCS_PATH);
        u++;
    }
    out->count = u;
    if (out->count == 0) {
        wcs_dep_list_free(out);
        return -1;
    }
    return 0;
}
