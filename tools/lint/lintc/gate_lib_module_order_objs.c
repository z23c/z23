/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: object-tree selection for the lib module link graph. Picks the
 * directory of compiled objects the graph is measured from (an explicit
 * --obj-dir, the newest epoch of --obj-root, or the first warm root of the
 * fixed preference list), lists its .o files and, for a root-selected tree,
 * drops objects whose source no longer exists. Ported from the selection
 * half of tools/dev/module-linkgraph.sh (deleted).
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <dirent.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include "base/safe_alloc.h"
#include "gate_lib_module_order_graph.h"
#if defined(_WIN32)
#include "lintc_path.h"
#include "platform/directory_compat.h"
#include "platform/path_compat.h"
#endif

/* Production tree first, then the release/fast/asan test trees and the dev
 * tree: a fixed order keeps the reported graph stable when several profiles
 * are warm. */
static const char *const k_lmg_roots[] = {
    "build/obj", "build/test-rel-obj", "build/test-obj", "build/test-asan-obj",
    "build/dev-obj",
};

struct lmg_list { char **p; size_t n, cap; };

static char *lmg_fmt2(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
#if defined(_WIN32)
    if (la && platform_path_separator(a[la - 1])) la--;
#endif
    char *s = zcl_malloc(la + lb + 2, "lmg_path");
    if (!s)
        return NULL;
    memcpy(s, a, la);
    s[la] = '/';
    memcpy(s + la + 1, b, lb + 1);
    return s;
}

/* root/p, or p alone when it is absolute. */
static char *lmg_join(const char *root, const char *p)
{
#if defined(_WIN32)
    if (platform_path_drive_absolute(p))
        return strdup(p);
    if (!*p || platform_path_separator(p[0]) || strchr(p, ':'))
        return NULL;
#else
    if (p[0] == '/')
        return strdup(p);
#endif
    return lmg_fmt2(root, p);
}

static int lmg_push(struct lmg_list *l, char *s)
{
    if (l->n == l->cap) {
        size_t nc = l->cap ? l->cap * 2 : 256;
        char **np = zcl_realloc(l->p, nc * sizeof *np, "lmg_objs");
        if (!np) {
            free(s);
            return -1;
        }
        l->p = np;
        l->cap = nc;
    }
    l->p[l->n++] = s;
    return 0;
}

static int lmg_is_obj_name(const char *name)
{
    size_t n = strlen(name);
    return n >= 2 && strcmp(name + n - 2, ".o") == 0;
}

#if defined(_WIN32)
static int lmg_check_prefixes(char *path, char *part, enum lint_path_kind want)
{
    for (;;) {
        char *end = strchr(part, '/');
        if (end) *end = '\0';
        enum lint_path_kind kind;
        int rc = lint_path_classify(path, &kind);
        if (end) *end = '/';
        if (rc) return errno == ENOENT ? 0 : -1;
        if (!end || !end[1]) return kind == want ? 1 : -1;
        if (kind != LINT_PATH_DIRECTORY) return -1;
        part = end + 1;
    }
}

static bool lmg_valid_parts(const char *part)
{
    if (!*part) return false;
    for (const char *p = part; *p; ) {
        size_t n = strcspn(p, "/");
        if (!n || (n == 2 && p[0] == '.' && p[1] == '.')) return false;
        p += n;
        if (*p) p++;
    }
    return true;
}

/* Examine each prefix without following a junction. Only proven absence
 * permits falling back to another tree or dropping a stale source. */
static int lmg_present(char *path, enum lint_path_kind want)
{
    bool drive = platform_path_drive_absolute(path);
    if (!lint_path_spelling_ok(path) || !zcl_windows_path_utf8_valid(path) ||
        platform_path_separator(path[0]) ||
        strchr(path + (drive ? 2 : 0), ':'))
        return -1;
    for (char *p = path; *p; ++p)
        if (*p == '\\') *p = '/';
    char *part = path + (drive ? 3 : 0);
    if (!lmg_valid_parts(part)) return -1;
    return lmg_check_prefixes(path, part, want);
}

static int lmg_walk(const char *dir, struct lmg_list *l, int stop_first)
{
    struct platform_directory_list dirs, files;
    if (!platform_directory_list_children_sorted(dir, &dirs, &files))
        return -1;
    int rc = 0;
    for (size_t i = 0; !rc && i < files.count; i++) {
        const char *name = files.entries[i].name;
        if (!lmg_is_obj_name(name)) continue;
        char *path = lmg_fmt2(dir, name);
        rc = path ? lmg_push(l, path) : -1;
        if (stop_first) break;
    }
    for (size_t i = 0; !rc && i < dirs.count && !(stop_first && l->n); i++) {
        const char *name = dirs.entries[i].name;
        char *path = lint_path_spelling_ok(name) ? lmg_fmt2(dir, name) : NULL;
        rc = path ? lmg_walk(path, l, stop_first) : -1;
        free(path);
    }
    platform_directory_list_free(&files);
    platform_directory_list_free(&dirs);
    return rc;
}
#else
/* Recurses into dir collecting regular *.o files into l (symlinks are not
 * followed, like find -type f). stop_first ends the walk at the first hit.
 * 0 ok, -1 on allocation failure. */
static int lmg_walk(const char *dir, struct lmg_list *l, int stop_first)
{
    DIR *d = opendir(dir);
    if (!d)
        return 0;
    struct dirent *e;
    int rc = 0;
    while (rc == 0 && (e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        char *path = lmg_fmt2(dir, e->d_name);
        if (!path) {
            rc = -1;
            break;
        }
        struct stat st;
        if (lstat(path, &st) != 0) {
            free(path);
        } else if (S_ISDIR(st.st_mode)) {
            rc = lmg_walk(path, l, stop_first);
            free(path);
        } else if (S_ISREG(st.st_mode) && lmg_is_obj_name(e->d_name)) {
            rc = lmg_push(l, path);
        } else {
            free(path);
        }
        if (rc == 0 && stop_first && l->n > 0)
            break;
    }
    closedir(d);
    return rc;
}
#endif

static void lmg_list_free(struct lmg_list *l)
{
    for (size_t i = 0; i < l->n; i++)
        free(l->p[i]);
    free(l->p);
    l->p = NULL;
    l->n = l->cap = 0;
}

/* True when dir holds at least one .o anywhere below it. */
static int lmg_has_obj(const char *dir)
{
    struct lmg_list l = { 0 };
    int rc = lmg_walk(dir, &l, 1);
    int found = l.n > 0;
    lmg_list_free(&l);
    return rc ? -1 : found;
}

#if defined(_WIN32)
/* The retained enumeration is bytewise sorted. Keep the first name
 * when two directories have the same last-write tick. */
static int lmg_newest_epoch(char *epochs, char **out)
{
    int present = lmg_present(epochs, LINT_PATH_DIRECTORY);
    if (present <= 0) return present;
    struct platform_directory_list dirs, files;
    if (!platform_directory_list_children_sorted(epochs, &dirs, &files))
        return -1;
    platform_directory_list_free(&files);
    const struct platform_directory_entry *best = NULL;
    int rc = 0;
    for (size_t i = 0; i < dirs.count; i++) {
        const struct platform_directory_entry *e = &dirs.entries[i];
        if (!e->snapshot_valid || !lint_path_spelling_ok(e->name)) {
            rc = -1;
            break;
        }
        if (!best || e->modified_seconds > best->modified_seconds ||
            (e->modified_seconds == best->modified_seconds &&
             e->modified_nanoseconds > best->modified_nanoseconds))
            best = e;
    }
    if (!rc && best && !(*out = lmg_fmt2(epochs, best->name)))
        rc = -1;
    platform_directory_list_free(&dirs);
    return rc;
}
#else
static int lmg_newer(const struct stat *a, const struct stat *b)
{
    if (a->st_mtim.tv_sec != b->st_mtim.tv_sec)
        return a->st_mtim.tv_sec > b->st_mtim.tv_sec;
    return a->st_mtim.tv_nsec > b->st_mtim.tv_nsec;
}

/* Set out to the newest directory under root/epochs when present. */
static int lmg_newest_epoch(const char *epochs, char **out)
{
    DIR *d = opendir(epochs);
    if (!d)
        return 0;
    char *best = NULL;
    struct stat bst = { 0 };
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        char *path = lmg_fmt2(epochs, e->d_name);
        struct stat st;
        if (path && lstat(path, &st) == 0 && S_ISDIR(st.st_mode) &&
            (!best || lmg_newer(&st, &bst))) {
            free(best);
            best = path;
            bst = st;
        } else {
            free(path);
        }
    }
    closedir(d);
    *out = best;
    return 0;
}
#endif

/* The tree to measure for one candidate root: its newest epoch holding an
 * object, else the root itself when any object sits below it. Returns the
 * relative directory through out. A failed scan must stop selection. */
static int lmg_pick_root(const char *root, const char *cand, char **out)
{
    char *rj = lmg_join(root, cand);
    if (!rj)
        return LMG_ERROR;
#if defined(_WIN32)
    int present = lmg_present(rj, LINT_PATH_DIRECTORY);
    if (present <= 0) {
        free(rj);
        return present ? LMG_ERROR : 0;
    }
#endif
    char *newest = NULL;
    char *ep = lmg_fmt2(rj, "epochs");
    int found = ep ? lmg_newest_epoch(ep, &newest) : -1;
    if (!found && newest) found = lmg_has_obj(newest);
    if (found > 0) {
        /* Keep the caller's spelling of the root: cand/epochs/<name>. */
        char *sub = lmg_fmt2(cand, "epochs");
        *out = sub ? lmg_fmt2(sub, strrchr(newest, '/') + 1) : NULL;
        free(sub);
    } else if (!found) {
        found = lmg_has_obj(rj);
        if (found > 0) *out = strdup(cand);
    }
    free(newest);
    free(ep);
    free(rj);
    return found < 0 || (found && !*out) ? LMG_ERROR : 0;
}

/* Sets o->dir_rel to the selected directory (explicit, or picked). 0 ok, or
 * LMG_NONE with the "no compiled objects" message. */
static int lmg_select(const struct lmg_req *req, struct lmg_objs *o, FILE *diag)
{
    if (req->obj_dir) {
        o->dir_rel = strdup(req->obj_dir);
        return o->dir_rel ? 0 : LMG_ERROR;
    }
    size_t n = req->obj_root ? 1 : sizeof k_lmg_roots / sizeof k_lmg_roots[0];
    for (size_t i = 0; i < n && !o->dir_rel; i++)
        if (lmg_pick_root(req->root, req->obj_root ? req->obj_root : k_lmg_roots[i],
                          &o->dir_rel))
            return LMG_ERROR;
    if (o->dir_rel)
        return 0;
    if (diag) {
        if (req->obj_root)
            fprintf(diag, "module-linkgraph: no compiled objects under %s.\n",
                    req->obj_root);
        else
            fputs("module-linkgraph: no compiled objects found.\n", diag);
        fputs("  Run 'make build-only -j$(nproc)' first.\n", diag);
    }
    return LMG_NONE;
}

/* qsort order for an array of C strings. */
int lmg_cmp_strp(const void *a, const void *b)
{
    int r = strcmp(*(char *const *)a, *(char *const *)b);
    return (r > 0) - (r < 0);
}

/* A root-selected object keeps its place only while its source file exists:
 * a stale object whose .c moved would otherwise add a false edge forever. */
static int lmg_source_exists(const char *root, const char *dirj, const char *obj)
{
    size_t dl = strlen(dirj);
    const char *rel = obj + dl + 1;
    size_t rl = strlen(rel);
    char *src = zcl_malloc(rl + 1, "lmg_src");
    if (!src)
        return -1;
    memcpy(src, rel, rl - 1);
    src[rl - 1] = 'c';
    src[rl] = '\0';
    char *full = lmg_join(root, src);
#if defined(_WIN32)
    int ok = full ? lmg_present(full, LINT_PATH_REGULAR) : -1;
#else
    struct stat st;
    int ok = full && stat(full, &st) == 0 && S_ISREG(st.st_mode);
#endif
    free(full);
    free(src);
    return ok;
}

static int lmg_filter_sources(const struct lmg_req *req, struct lmg_objs *o)
{
    size_t w = 0;
    int rc = 0;
    for (size_t i = 0; i < o->n; i++) {
        int exists = lmg_source_exists(req->root, o->dir, o->path[i]);
        if (exists < 0) rc = LMG_ERROR;
        if (exists > 0)
            o->path[w++] = o->path[i];
        else
            free(o->path[i]);
    }
    o->n = w;
    return rc;
}

static int lmg_object_directory(const struct lmg_req *req, struct lmg_objs *o,
                                FILE *diag)
{
#if defined(_WIN32)
    for (char *p = o->dir_rel; *p; ++p)
        if (*p == '\\') *p = '/';
#endif
    size_t dl = strlen(o->dir_rel);
    while (dl > 1 && o->dir_rel[dl - 1] == '/')
        o->dir_rel[--dl] = '\0';
    o->dir = lmg_join(req->root, o->dir_rel);
    if (!o->dir)
        return LMG_ERROR;
#if defined(_WIN32)
    int present = lmg_present(o->dir, LINT_PATH_DIRECTORY);
    if (present < 0) return LMG_ERROR;
    bool missing = !present;
#else
    struct stat st;
    bool missing = stat(o->dir, &st) != 0 || !S_ISDIR(st.st_mode);
#endif
    if (missing) {
        if (diag)
            fprintf(diag, "module-linkgraph: object dir not found: %s\n",
                    o->dir_rel);
        return LMG_NONE;
    }
    return 0;
}

int lmg_collect(const struct lmg_req *req, struct lmg_objs *o, FILE *diag)
{
    memset(o, 0, sizeof *o);
    int rc = lmg_select(req, o, diag);
    if (rc)
        return rc;
    rc = lmg_object_directory(req, o, diag);
    if (rc)
        return rc;
    struct lmg_list l = { 0 };
    if (lmg_walk(o->dir, &l, 0) != 0) {
        lmg_list_free(&l);
        return LMG_ERROR;
    }
    o->path = l.p;
    o->n = l.n;
    if (req->obj_root && lmg_filter_sources(req, o))
        return LMG_ERROR;
    if (o->n == 0) {
        if (diag)
            fprintf(diag, "module-linkgraph: no .o files under %s\n"
                    "  Run 'make build-only -j$(nproc)' first.\n", o->dir_rel);
        return LMG_NONE;
    }
    qsort(o->path, o->n, sizeof *o->path, lmg_cmp_strp);
    return 0;
}

void lmg_objs_free(struct lmg_objs *o)
{
    for (size_t i = 0; i < o->n; i++)
        free(o->path[i]);
    free(o->path);
    free(o->dir);
    free(o->dir_rel);
    memset(o, 0, sizeof *o);
}
