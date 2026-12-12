/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: the watcher's pure edit-classification core — which saved paths
 * are C translation units and which component an edit epoch belongs to —
 * split out of devloop_watch.c so the HOT_FORK story
 * devloop-watch-classification-core.v1 compiles this small file instead of
 * the whole watcher. Deterministic and effect-free: reads caller-owned
 * strings, writes only the caller's output buffer, owns no file-scope state.
 * Behaviour is unchanged from its former static copies in devloop_watch.c. */

#include "devloop_watch_classify.h"

#include <stdio.h>
#include <string.h>

bool zcl_devloop_watch_c_source(const char *path)
{
    size_t n = path ? strlen(path) : 0;
    return n > 2 && path[n - 2] == '.' && path[n - 1] == 'c';
}

static bool watch_reflex_source(const char *path)
{
    if (!zcl_devloop_watch_c_source(path) || !strncmp(path, "core/", 5) ||
        strchr(path, '\\') || strchr(path, ':'))
        return false;
    /* A final .c component cannot be empty, "." or "..". */
    const char *slash;
    while ((slash = strchr(path, '/')) != NULL) {
        if (slash == path || !strncmp(path, "./", 2) || !strncmp(path, "../", 3))
            return false;
        path = slash + 1;
    }
    return true;
}

bool zcl_devloop_watch_epoch_all_c(const char *const *paths,
                                   size_t path_count)
{
    if (!paths || path_count == 0)
        return false;
    for (size_t i = 0; i < path_count; i++)
        if (!watch_reflex_source(paths[i]))
            return false;
    return true;
}

bool zcl_devloop_watch_should_yield(bool changed, bool commit_preempts,
                                    bool request_hint_changed)
{
    return changed || commit_preempts || request_hint_changed;
}

void zcl_devloop_watch_component_for_files(const char *const *files,
                                           size_t count, char out[128])
{
    out[0] = 0;
    for (size_t i = 0; i < count; i++) {
        char component[128];
        const char *first = strchr(files[i], '/');
        const char *second = first ? strchr(first + 1, '/') : NULL;
        size_t len = second ? (size_t)(second - files[i]) : strlen(files[i]);
        if (len >= sizeof(component))
            len = sizeof(component) - 1;
        memcpy(component, files[i], len);
        component[len] = 0;
        if (i == 0)
            (void)snprintf(out, 128, "%s", component);
        else if (strcmp(out, component) != 0) {
            (void)snprintf(out, 128, "%s", "mixed");
            return;
        }
    }
}

bool zcl_devloop_watch_result_current(uint64_t running, uint64_t latest,
                                      bool queued)
{
    return running != 0 && running == latest && !queued;
}

static bool watch_has_extension(const char *base, const char *const *extensions)
{
    const char *dot = strrchr(base, '.');
    if (!dot)
        return false;
    for (size_t i = 0; extensions[i]; i++)
        if (strcmp(dot, extensions[i]) == 0)
            return true;
    return false;
}

static bool watch_extra_input(const char *path, const char *base)
{
    if (strncmp(path, "core/", 5) == 0)
        return true;
    static const char *const inputs[] = {
        ".inc", ".inl", ".hpp", ".hh", ".cfg", ".conf", ".config",
        ".cmake", ".in", ".toml", NULL
    };
    if (watch_has_extension(base, inputs) || strcmp(base, "CMakeLists.txt") == 0 ||
        strcmp(base, "GNUmakefile") == 0 || strcmp(base, "configure") == 0)
        return true;
    /* Embedded editor suffixes and _*fixture* basenames can name real sources. */
    static const char *const sources[] = {
        ".c", ".h", ".mk", ".def", ".md", ".service", NULL
    };
    return watch_has_extension(base, sources) || strcmp(base, "Makefile") == 0;
}

bool zcl_devloop_watch_input(const char *path, bool planned)
{
    if (!path || !*path || strncmp(path, "build/", 6) == 0 ||
        strncmp(path, ".git/", 5) == 0 || strstr(path, "/build/"))
        return false;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    static const char *const noise[] = {".swp", ".swo", ".swx", ".tmp", NULL};
    if (!*base || !strncmp(base, ".#", 2) || base[strlen(base) - 1] == '~' ||
        watch_has_extension(base, noise))
        return false;
    return planned || watch_extra_input(path, base);
}
