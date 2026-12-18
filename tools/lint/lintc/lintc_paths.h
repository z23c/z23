/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Compact, insertion-ordered file sets for repository scans. */
#ifndef LINTC_PATHS_H
#define LINTC_PATHS_H
#include "lintc.h"

enum { LINT_PATHS = 32768, LINT_SLOTS = 2 * LINT_PATHS };
struct lint_paths {
    const char *p[LINT_PATHS];
    const char *slot[LINT_SLOTS];
    char pool[4 << 20];
    size_t used;
    int n;
};

static inline unsigned lint_path_slot(const struct lint_paths *s, const char *path)
{
    unsigned hash = 2166136261u;
    for (const char *p = path; *p; p++)
        hash = (hash ^ (unsigned char)*p) * 16777619u;
    /* At most half full. Slots point into the pool so sorting p is safe. */
    unsigned i = hash % LINT_SLOTS;
    while (s->slot[i] && strcmp(s->slot[i], path) != 0)
        i = (i + 1) % LINT_SLOTS;
    return i;
}

static inline int lint_paths_has(const struct lint_paths *s, const char *path)
{
    return s->n && s->slot[lint_path_slot(s, path)] != NULL;
}

static inline int lint_paths_add(struct lint_paths *s, const char *path,
                                 size_t limit, const char *error)
{
    if (!s->n) {
        memset(s->slot, 0, sizeof s->slot);
        s->used = 0;
    }
    unsigned i = lint_path_slot(s, path);
    if (s->slot[i])
        return 0;
    size_t len = strlen(path) + 1;
    if (s->n >= LINT_PATHS || len > limit || len > sizeof s->pool - s->used)
        return die("%s", error);
    s->slot[i] = s->p[s->n++] = memcpy(s->pool + s->used, path, len);
    s->used += len;
    return 0;
}

static inline int lint_path_cmp(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}
#endif
