/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: expand lint source patterns before visiting any matches. */
#ifndef LINTC_GLOB_H
#define LINTC_GLOB_H
#include "lintc.h"
#if defined(_WIN32)
#include "lintc_scan.h"
#include "platform/directory_compat.h"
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

static inline void lint_glob_names_free(struct dirent **names, int count)
{
    for (int i = 0; i < count; i++)
        free(names[i]);
    free(names);
}

/* The shared index locator supports GIT_INDEX_FILE or a local .git.
 * Refuse a different repository authority and stale/lossy CRT paths. */
static inline bool lint_glob_index_scope(void)
{
    static const char *const keys[] = { "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR" };
    for (size_t i = 0; i < sizeof keys / sizeof keys[0]; i++) {
        if (getenv(keys[i]))
            return false;
        SetLastError(ERROR_SUCCESS);
        if (GetEnvironmentVariableA(keys[i], NULL, 0) ||
            GetLastError() != ERROR_ENVVAR_NOT_FOUND)
            return false;
    }
    const char *index = getenv("GIT_INDEX_FILE");
    wchar_t native[4608], decoded[4608];
    SetLastError(ERROR_SUCCESS);
    DWORD n = GetEnvironmentVariableW(L"GIT_INDEX_FILE", native, 4608);
    if (!n)
        return !index && GetLastError() == ERROR_ENVVAR_NOT_FOUND;
    return n < 4608 && index &&
           MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, index, -1,
                               decoded, 4608) == (int)n + 1 &&
           !wcscmp(native, decoded);
}

/* Opening the spelling is insufficient on Windows. An alternate case
 * or 8.3 spelling must not count one entry twice towards the floor. */
static inline bool lint_glob_exact_name(const char *path, const char *name)
{
    wchar_t wide[32768];
    if (!platform_windows_wide_path(path, wide))
        return false;
    WIN32_FIND_DATAW entry;
    HANDLE h = FindFirstFileW(wide, &entry);
    if (h == INVALID_HANDLE_VALUE)
        return false;
    char actual[PLATFORM_GLOB_INPUT_MAX + 1];
    return FindClose(h) && !(entry.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
           platform_windows_copy_utf8(entry.cFileName, actual, sizeof actual) &&
           !strcmp(name, actual);
}

static inline bool lint_glob_parts_ok(const char *path)
{
    /* Even a missing prefix must not hide navigation in the suffix. */
    for (const char *p = path; ; ) {
        size_t n = strcspn(p, "/");
        if (!n || (n == 1 && p[0] == '.') || (n == 2 && !strncmp(p, "..", 2)))
            return false;
        for (size_t i = 0; i < n; i++)
            if ((unsigned char)p[i] < 32)
                return false;
        if (!p[n])
            break;
        p += n + 1;
    }
    return true;
}

/* A selected index name is repository-relative. Distinguish absence (1)
 * from a refused path (2), including each intermediate reparse point. */
static inline int lint_glob_index_file(const char *path)
{
    char file[PLATFORM_GLOB_INPUT_MAX + 1];
    if (!lint_path_spelling_ok(path) || !zcl_windows_path_utf8_valid(path) ||
        strpbrk(path, ":\\?*<>\"|") || strlen(path) >= sizeof file)
        return 2;
    if (!lint_glob_parts_ok(path))
        return 2;
    strcpy(file, path);
    for (char *part = file; ; ) {
        char *end = strchr(part, '/');
        if (end)
            *end = '\0';
        enum lint_path_kind kind;
        if (lint_path_classify(file, &kind))
            return errno == ENOENT ? 1 : 2;
        if (!lint_glob_exact_name(file, part))
            return 2;
        if (!end)
            return kind == LINT_PATH_REGULAR ? 0 : 2;
        if (kind != LINT_PATH_DIRECTORY)
            return 2;
        *end = '/';
        part = end + 1;
    }
}

static inline bool lint_glob_subject_ok(const char *pattern, const char *name)
{
    if (strchr(pattern, '?'))
        for (const unsigned char *p = (const unsigned char *)name; *p; p++)
            if (*p >= 128)
                return false;
    return true;
}

static inline bool lint_glob_visible_match(const char *part, const char *name)
{
    return (*name != '.' || *part == '.') && strcmp(name, ".") &&
           strcmp(name, "..") && platform_glob_match(part, name, true);
}

static inline bool lint_glob_push_file(struct lint_glob_list *g, const char *path,
                                       size_t limit)
{
    enum lint_path_kind kind;
    return g->count < limit && !lint_path_classify(path, &kind) &&
           kind == LINT_PATH_REGULAR && lint_glob_push(g, path);
}

/* One literal directory, fnmatch flags 0. Dotfiles participate and '*'
 * may cross a slash when the caller compares the entire joined name.
 * Refuse ambiguous byte/locale patterns before publishing any matches. */
static inline bool lint_glob_flat(struct lint_glob_list *g, const char *dir,
                                  const char *pattern, bool full, size_t limit)
{
    char path[PLATFORM_GLOB_INPUT_MAX + 1];
    if (!lint_path_spelling_ok(dir) || !zcl_windows_path_utf8_valid(pattern) ||
        strpbrk(pattern, "\\[") || strlen(pattern) > PLATFORM_GLOB_INPUT_MAX ||
        !platform_directory_canonical_real(dir, path, sizeof path))
        return false;
    struct dirent **names = NULL;
    int count = lint_scan_names(dir, &names);
    bool ok = count >= 0;
    for (int i = 0; ok && i < count; i++) {
        const char *name = names[i]->d_name;
        if (ovf(snprintf(path, sizeof path, "%s/%s", dir, name), sizeof path)) {
            ok = false;
            break;
        }
        const char *subject = full ? path : name;
        if (!lint_glob_subject_ok(pattern, subject))
            ok = false;
        if (ok && platform_glob_match(pattern, subject, false))
            ok = lint_glob_push_file(g, path, limit);
    }
    lint_glob_names_free(names, count);
    return ok;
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
        if (!lint_glob_subject_ok(part, name))
            ok = false;
        if (ok && lint_glob_visible_match(part, name)) {
            matched = true;
            ok = lint_glob_entry(out, prefix, name, dirs, false);
        }
    }
    lint_glob_names_free(names, count);
    /* A literal missing from the exact name list must also be absent to
     * Windows. Reject a case variant or short-name alias, even after '*'. */
    if (ok && !matched && !strpbrk(part, "*?"))
        return lint_glob_entry(out, prefix, part, dirs, true);
    return ok;
}

static inline bool lint_glob_levels(struct lint_glob_list *g, char *part, bool dirs)
{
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
    return lint_glob_levels(g, part, dirs);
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
