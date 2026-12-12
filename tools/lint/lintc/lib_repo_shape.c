/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 *
 * purpose: discover repository rooms and modules for lint gate scans.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <errno.h>
#include "lintc.h"
#include "lintc_scan.h"

int g_n_ctx, g_n_shapes, g_n_libs, g_n_mods, g_n_auth, g_rs_ready;
char g_ctx[RS_MAX][RS_NAME], g_shapes[RS_SHAPE][RS_NAME];
char g_libs[RS_MAX][RS_NAME], g_mods[RS_MAX][RS_PATH], g_auth[RS_AUTH][RS_PATH];
const char *const k_domain[] = {
    "contexts/wallet/domain", "platform/domain/encoding"
};

int rs_ovf(void) { return die("z23-lint: repo-shape overflow\n", ""); }
static const char *rs_root(void)
{ const char *e = getenv("ZCL_REPO_SHAPE_ROOT"); return (e && e[0]) ? e : "."; }
static int rs_continues(const char *s)
{
    size_t n = strlen(s);
    while (n && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' '
                 || s[n - 1] == '\t'))
        n--;
    return n && s[n - 1] == '\\';
}

static char *rs_skip_ws(char *p)
{
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    return p;
}

static char *rs_tok_end(char *p)
{
    while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') p++;
    return p;
}

static int rs_emit(char *line, char dst[][RS_NAME], int max, int *n)
{
    char *hash = strchr(line, '#');
    if (hash) *hash = '\0';
    for (char *q = line; *q; q++) if (*q == '\\') *q = ' ';
    *n = 0;
    for (char *p = line; *p; ) {
        p = rs_skip_ws(p);
        if (!*p) break;
        char *s = p;
        p = rs_tok_end(p);
        char save = *p;
        *p = '\0';
        if (*n >= max || strlen(s) >= RS_NAME) return rs_ovf();
        memcpy(dst[*n], s, strlen(s) + 1);
        (*n)++;
        *p = save;
        if (save) p++;
    }
    return 0;
}

static int rs_is_var_line(const char *line, const char *variable, size_t alen,
                          const char **rest)
{
    if (strncmp(line, variable, alen) != 0) return 0;
    const char *p = line + alen;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '=') return 0;
    *rest = p + 1;
    return 1;
}

static int rs_make_list(const char *variable, char dst[][RS_NAME], int max, int *n)
{
    const char *mk = getenv("ZCL_REPO_SHAPE_MAKEFILE");
    char path[4096];
    if (!mk || !mk[0]) {
        if (ovf(snprintf(path, sizeof path, "%s/Makefile", rs_root()), sizeof path))
            return 2;
        mk = path;
    }
    FILE *f = fopen(mk, "r");
    if (!f) return die("z23-lint: cannot open %s\n", mk);
    char *line = NULL, assembled[8192];
    size_t cap = 0, alen = strlen(variable);
    int found = 0, rc = 0;
    assembled[0] = '\0';
    while (getline(&line, &cap, f) >= 0) {
        if (!found) {
            const char *rest;
            if (!rs_is_var_line(line, variable, alen, &rest)) continue;
            found = 1;
            if (ovf(snprintf(assembled, sizeof assembled, "%s", rest), sizeof assembled)) {
                rc = 2; break;
            }
            if (!rs_continues(line)) break;
            continue;
        }
        size_t used = strlen(assembled);
        int k = snprintf(assembled + used, sizeof assembled - used, " %s", line);
        if (ovf(k, sizeof assembled - used)) { rc = 2; break; }
        if (!rs_continues(line)) break;
    }
    if (rc == 0) rc = found ? rs_emit(assembled, dst, max, n) : (*n = 0, 0);
    return fin(f, line, mk, rc);
}

static int rs_cmp_name(const void *a, const void *b) { return strcmp(a, b); }

static int rs_uniq(void *arr, int n, size_t stride)
{
    if (n <= 1) return n;
    qsort(arr, (size_t)n, stride, rs_cmp_name);
    int w = 1;
    char *base = arr;
    for (int i = 1; i < n; i++) {
        if (strcmp(base + (size_t)i * stride, base + (size_t)(w - 1) * stride) != 0) {
            if (w != i)
                memcpy(base + (size_t)w * stride, base + (size_t)i * stride, stride);
            w++;
        }
    }
    return w;
}

static const char *rs_env_or(const char *env, char *buf, size_t cap, const char *fmt)
{
    const char *e = getenv(env);
    if (e && e[0]) return e;
    return ovf(snprintf(buf, cap, fmt, rs_root()), cap) ? NULL : buf;
}

static int rs_lib_ident(const char *p, const char **end)
{
    const char *e = p;
    while ((*e >= 'A' && *e <= 'Z') || (*e >= 'a' && *e <= 'z')
           || (*e >= '0' && *e <= '9') || *e == '_')
        e++;
    *end = e;
    return 0;
}

static int rs_lib_modules(void)
{
    char path[4096];
    const char *md = rs_env_or("ZCL_REPO_SHAPE_MODULE_DEF", path, sizeof path,
                               "%s/engine/composition/lib_module_order.def");
    if (!md) return 2;
    FILE *f = fopen(md, "r");
    if (!f) return die("z23-lint: cannot open %s\n", md);
    char *line = NULL;
    size_t cap = 0;
    g_n_libs = 0;
    int rc = 0;
    while (getline(&line, &cap, f) >= 0) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (strncmp(p, "LIB_MODULE(\"", 12) != 0) continue;
        p += 12;
        const char *e;
        rs_lib_ident(p, &e);
        if (*e != '"' || e[1] != ')' ) continue;
        size_t n = (size_t)(e - p);
        if (g_n_libs >= RS_MAX || n >= RS_NAME) { rc = rs_ovf(); break; }
        memcpy(g_libs[g_n_libs], p, n);
        g_libs[g_n_libs][n] = '\0';
        g_n_libs++;
    }
    rc = fin(f, line, md, rc);
    if (rc) return rc;
    g_n_libs = rs_uniq(g_libs, g_n_libs, RS_NAME);
    return 0;
}

static int rs_is_module_dir(const char *rel)
{
    const char *slash = strrchr(rel, '/');
    if (!slash || slash == rel || slash[1] == '\0') return 0;
    if (slash >= rel + 8 && strncmp(slash - 8, "/modules", 8) == 0) return 1;
    return strncmp(rel, "modules/", 8) == 0 && strchr(rel + 8, '/') == NULL;
}

static int rs_mod_walk(const char *dir, int depth);

static int rs_mod_collect(const char *path, int nd)
{
    if (nd < 2 || nd > 4)
        return 0;
    const char *root = rs_root();
    size_t rl = strlen(root);
    const char *rel = (strncmp(path, root, rl) == 0 && path[rl] == '/')
        ? path + rl + 1 : path;
    if (!rs_is_module_dir(rel))
        return 0;
    if (g_n_mods >= RS_MAX || strlen(rel) >= RS_PATH)
        return rs_ovf();
    memcpy(g_mods[g_n_mods], rel, strlen(rel) + 1);
    g_n_mods++;
    return 0;
}

static int rs_mod_entry(const char *dir, const char *name, int depth)
{
    char path[4096];
    enum lint_path_kind kind;
    int k = snprintf(path, sizeof path, "%s/%s", dir, name);
    if (ovf(k, sizeof path)) return 2;
    if (lint_path_classify(path, &kind) != 0)
        return errno == ENOENT ? 0
            : die("z23-lint: cannot stat %s\n", path);
    if (kind != LINT_PATH_DIRECTORY)
        return 0;
    int nd = depth + 1;
    int rc = rs_mod_collect(path, nd);
    if (rc == 0 && nd < 4) rc = rs_mod_walk(path, nd);
    return rc;
}

static int rs_mod_walk(const char *dir, int depth)
{
    struct dirent **names = NULL;
    int n = lint_scan_names(dir, &names);
    if (n < 0)
        return errno == ENOENT ? 0
            : die("z23-lint: cannot scan %s\n", dir);
    int rc = 0;
    for (int i = 0; i < n; i++) {
        const char *name = names[i]->d_name;
        if (rc == 0 && strcmp(name, ".") && strcmp(name, ".."))
            rc = rs_mod_entry(dir, name, depth);
        free(names[i]);
    }
    free(names);
    return rc;
}

static int rs_isdir(const char *rel)
{
    char path[4096];
    if (ovf(snprintf(path, sizeof path, "%s/%s", rs_root(), rel), sizeof path))
        return -1;
#if defined(_WIN32)
    enum lint_path_kind kind;
    if (lint_path_classify(path, &kind) != 0)
        return errno == ENOENT ? 0 : -1;
    return kind == LINT_PATH_LINK ? -1 : kind == LINT_PATH_DIRECTORY;
#else
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
#endif
}

static int rs_put(char out[][RS_PATH], int max, int *n, const char *base,
                  const char *leaf)
{
    char path[RS_PATH];
    int k = (leaf && leaf[0]) ? snprintf(path, sizeof path, "%s/%s", base, leaf)
                              : snprintf(path, sizeof path, "%s", base);
    if (ovf(k, sizeof path)) return 2;
    int found = rs_isdir(path);
    if (found < 0) return die("z23-lint: cannot stat %s\n", path);
    if (!found) return 0;
    if (*n >= max) return rs_ovf();
    memcpy(out[*n], path, strlen(path) + 1);
    (*n)++;
    return 0;
}

static int rs_init_lists(void)
{
    int rc = rs_make_list("PRODUCT_CONTEXTS", g_ctx, RS_MAX, &g_n_ctx);
    if (rc == 0) rc = rs_make_list("APP_DIRS", g_shapes, RS_SHAPE, &g_n_shapes);
    if (rc == 0) rc = rs_lib_modules();
    if (rc == 0)
        rc = gate_require_scanned(g_n_ctx, 1, "repo-shape",
                                  "PRODUCT_CONTEXTS parse came back empty");
    if (rc == 0)
        rc = gate_require_scanned(g_n_shapes, 1, "repo-shape",
                                  "APP_DIRS parse came back empty");
    if (rc == 0)
        rc = gate_require_scanned(g_n_libs, 1, "repo-shape",
                                  "module declaration parse came back empty");
    return rc;
}

static int rs_init_walk_mods(void)
{
    static const char *const auth[] = {
        "core", "engine", "cognition", "platform", "contexts"
    };
    int rc = 0;
    g_n_mods = 0;
    for (size_t i = 0; rc == 0 && i < sizeof auth / sizeof auth[0]; i++) {
        char start[4096];
        if (ovf(snprintf(start, sizeof start, "%s/%s", rs_root(), auth[i]), sizeof start))
            return 2;
        rc = rs_mod_walk(start, 0);
    }
    return rc;
}

static int rs_init_auth_names(void)
{
    memcpy(g_auth[0], "engine", 7);
    memcpy(g_auth[1], "cognition", 10);
    g_n_auth = 2;
    for (int i = 0; i < g_n_ctx; i++) {
        if (g_n_auth >= RS_AUTH) return rs_ovf();
        if (ovf(snprintf(g_auth[g_n_auth], RS_PATH, "contexts/%s", g_ctx[i]), RS_PATH))
            return 2;
        g_n_auth++;
    }
    return 0;
}

int rs_init(void)
{
    if (g_rs_ready) return 0;
    char mk[4096], md[4096];
    const char *mkp = rs_env_or("ZCL_REPO_SHAPE_MAKEFILE", mk, sizeof mk, "%s/Makefile");
    const char *mdp = rs_env_or("ZCL_REPO_SHAPE_MODULE_DEF", md, sizeof md,
                                "%s/engine/composition/lib_module_order.def");
    if (!mkp || !mdp) return 2;
    FILE *fm = fopen(mkp, "r"), *fd = fopen(mdp, "r");
    if (!fm || !fd) {
        if (fm) fclose(fm);
        if (fd) fclose(fd);
        fputs("repo-shape: FATAL — architecture declarations are unreadable\n", stderr);
        return 2;
    }
    fclose(fm); fclose(fd);
    int rc = rs_init_lists();
    if (rc) return rc;
    rc = rs_init_walk_mods();
    if (rc) return rc;
    g_n_mods = rs_uniq(g_mods, g_n_mods, RS_PATH);
    rc = gate_require_scanned(g_n_mods, g_n_libs, "repo-shape",
                              "physical module directory set is incomplete");
    if (rc) return rc;
    rc = rs_init_auth_names();
    if (rc) return rc;
    g_rs_ready = 1;
    return 0;
}

int repo_shape_dirs(const char *family, const char *leaf,
                           char out[][RS_PATH], int max, int *n)
{
    int rc = rs_init();
    if (rc) return rc;
    *n = 0;
    if (strcmp(family, "app") == 0) {
        for (int a = 0; rc == 0 && a < g_n_auth; a++)
            for (int s = 0; rc == 0 && s < g_n_shapes; s++) {
                char base[RS_PATH];
                if (ovf(snprintf(base, sizeof base, "%s/%s", g_auth[a], g_shapes[s]),
                        sizeof base))
                    return 2;
                rc = rs_put(out, max, n, base, leaf);
            }
        return rc;
    }
    if (strcmp(family, "lib") == 0) {
        for (int i = 0; rc == 0 && i < g_n_mods; i++)
            rc = rs_put(out, max, n, g_mods[i], leaf);
        return rc;
    }
    if (strcmp(family, "domain") == 0) {
        for (size_t i = 0; rc == 0 && i < sizeof k_domain / sizeof k_domain[0]; i++)
            rc = rs_put(out, max, n, k_domain[i], leaf);
        return rc;
    }
    fprintf(stderr, "repo_shape_dirs: FATAL — unknown family '%s'\n", family);
    return 2;
}

int repo_shape_room_dirs(const char *shape, char out[][RS_PATH], int max,
                                int *n)
{
    int rc = rs_init();
    if (rc) return rc;
    *n = 0;
    for (int i = 0; rc == 0 && i < g_n_auth; i++)
        rc = rs_put(out, max, n, g_auth[i], shape);
    if (rc) return rc;
    if (*n == 0) {
        fprintf(stderr, "repo_shape_room_dirs: FATAL — no '%s' room exists\n", shape);
        return 2;
    }
    return 0;
}
