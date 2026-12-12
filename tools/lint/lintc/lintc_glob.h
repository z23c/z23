/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: expand lint source patterns before visiting any matches. */
#ifndef LINTC_GLOB_H
#define LINTC_GLOB_H
#include "lintc.h"
#if defined(_WIN32)
#include "lintc_scan.h"
#include "platform/glob_match.h"

struct lint_glob_list { char **paths; size_t count, cap; };

static inline bool lint_glob_push(struct lint_glob_list *g, const char *path)
{
    if (g->count == g->cap) {
        if (g->cap > SIZE_MAX / sizeof(*g->paths) / 2)
            return false;
        size_t cap = g->cap ? g->cap * 2 : 32;
        char **v = realloc(g->paths, cap * sizeof(*v)); // raw-alloc-ok:lint-runtime
        if (!v)
            return false;
        g->paths = v;
        g->cap = cap;
    }
    char *copy = strdup(path); // raw-alloc-ok:lint-runtime
    if (!copy)
        return false;
    g->paths[g->count++] = copy;
    return true;
}

static inline bool lint_glob_entry(struct lint_glob_list *out, const char *prefix,
                                   const char *name, bool dirs, bool expect_missing)
{
    char path[PLATFORM_GLOB_INPUT_MAX + 1];
    const char *sep = *prefix && prefix[strlen(prefix) - 1] != '/' ? "/" : "";
    int n = snprintf(path, sizeof path, "%s%s%s", prefix, sep, name);
    enum lint_path_kind kind;
    if (n < 0 || (size_t)n >= sizeof path)
        return false;
    if (lint_path_classify(path, &kind))
        return expect_missing && errno == ENOENT;
    if (expect_missing || (kind != LINT_PATH_DIRECTORY && kind != LINT_PATH_REGULAR))
        return false;
    return (dirs && kind != LINT_PATH_DIRECTORY) || lint_glob_push(out, path);
}

static inline bool lint_glob_part(struct lint_glob_list *out, const char *prefix,
                                  const char *part, bool dirs)
{
    if (!strcmp(part, "."))
        return lint_glob_entry(out, prefix, part, dirs, false);
    /* Some glob implementations return the navigation entries for .*
     * and some directory enumerators never report them. Do not guess. */
    if (*part == '.' && (platform_glob_match(part, ".", true) ||
                         platform_glob_match(part, "..", true)))
        return false;
    struct dirent **names = NULL;
    int count = lint_scan_names(*prefix ? prefix : ".", &names);
    bool ok = count >= 0, matched = false;
    for (int i = 0; i < count; i++) {
        const char *name = names[i]->d_name;
        if (strchr(part, '?'))
            for (const unsigned char *p = (const unsigned char *)name; *p; p++)
                if (*p >= 128)
                    ok = false;
        if (ok && (*name != '.' || *part == '.') &&
            strcmp(name, ".") && strcmp(name, "..") &&
            platform_glob_match(part, name, true)) {
            matched = true;
            ok = lint_glob_entry(out, prefix, name, dirs, false);
        }
        free(names[i]);
    }
    free(names);
    /* A literal missing from the exact name list must also be absent to
     * Windows. Reject a case variant or short-name alias, even after '*'. */
    if (ok && !matched && !strpbrk(part, "*?"))
        return lint_glob_entry(out, prefix, part, dirs, true);
    return ok;
}

/* Repository-relative and forward-slash drive paths. The shared matcher
 * operates on bytes. Refuse escapes and locale-dependent expressions
 * to avoid returning an ambiguous subset. */
static inline bool lint_glob_expand(struct lint_glob_list *g, const char *pattern, bool dirs)
{
    char buf[PLATFORM_GLOB_INPUT_MAX + 1], drive[4] = "";
    if (strnlen(pattern, sizeof buf) >= sizeof buf || !zcl_windows_path_utf8_valid(pattern) ||
        strpbrk(pattern, "\\[") || strstr(pattern, "//"))
        return false;
    strcpy(buf, pattern);
    char *part = buf;
    if (part[0] && part[1] == ':' && part[2] == '/') {
        if (!strchr("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", *part))
            return false;
        memcpy(drive, part, 3);
        part += 3;
    }
    if (!*part || *part == '/' || strchr(part, ':') || !lint_glob_push(g, drive))
        return false;
    for (;;) {
        char *next = strchr(part, '/');
        if (next)
            *next++ = '\0';
        struct lint_glob_list level = {0};
        bool ok = *part != 0 && strcmp(part, "..") != 0;
        for (size_t i = 0; ok && i < g->count; i++)
            ok = lint_glob_part(&level, g->paths[i], part, dirs || next);
        lintc_strv_free(g->paths, g->count);
        *g = level;
        if (!ok || !next)
            return ok;
        part = next;
    }
}
#else
#include <glob.h>
#endif

/* Preserve the caller's pattern order and stop on its first diagnostic. */
static inline int lint_glob_each(const char *pattern, bool dirs,
                                 int (*visit)(const char *, void *), void *ctx)
{
    int rc = 0;
#if defined(_WIN32)
    struct lint_glob_list g = {0};
    if (!lint_glob_expand(&g, pattern, dirs))
        rc = die("z23-lint: cannot expand pattern: %s\n", pattern);
    if (!rc && g.count > 1)
        qsort(g.paths, g.count, sizeof(*g.paths), lintc_strcmp_ptr);
    for (size_t i = 0; !rc && i < g.count; i++)
        rc = visit(g.paths[i], ctx);
    lintc_strv_free(g.paths, g.count);
#else
    glob_t g = {0};
    int gr = glob(pattern, 0, NULL, &g);
    if (gr && gr != GLOB_NOMATCH)
        rc = die("z23-lint: glob failed for pattern: %s\n", pattern);
    for (size_t i = 0; !rc && !gr && i < g.gl_pathc; i++)
        if (!dirs || lintc_is_dir(g.gl_pathv[i]))
            rc = visit(g.gl_pathv[i], ctx);
    globfree(&g);
#endif
    return rc;
}
#endif
