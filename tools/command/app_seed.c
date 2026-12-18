/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: compose the self-contained staging tree an in-repo app is seeded
 *          from (see command/app_seed.h). Copies go through the one tree
 *          walker, zcl_tree_copy, which refuses symlinks; the closure
 *          query runs through app_build_make (lab_exec, nothing writable). */

#include "command/app_seed.h"

#include "command/app_build_make.h"
#include "framework/app_definition.h"
#include "platform/directory_compat.h"
#include "platform/file_metadata.h"
#include "util/file_io.h"
#include "util/file_tree_ops.h"
#include "util/path_util.h"
#include "vcs/package_manifest.h"

#include <dirent.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define AS_PATH 4400

struct as_ctx {
    const char *repo;
    const char *dest;
    char app_dir[AS_PATH];
    struct app_seed_stage *out;
};

static bool as_fail(struct app_seed_stage *o, const char *code,
                    const char *fmt, ...)
{
    va_list ap;
    (void)snprintf(o->code, sizeof(o->code), "%s", code);
    va_start(ap, fmt);
    (void)vsnprintf(o->why, sizeof(o->why), fmt, ap);
    va_end(ap);
    return false;
}

/* The built-in catalog (contexts/commons/apps/<name>/app.def, each with a
 * ZCL_APP_WEB_MOUNT) names the apps a node serves over its web port; the
 * desktop apps are not in it. */
bool app_seed_web_app_note(const char *app, char *out, size_t cap)
{
    if (!app || !out || cap == 0 || !zcl_app_definition_builtin_v1(app))
        return false;
    (void)snprintf(out, cap, "%.64s is a web app your node serves at /%.64s, "
                   "not a desktop app; app open and app copy work on desktop "
                   "apps (skycombat)", app, app);
    return true;
}

bool app_seed_name_valid(const char *app)
{
    size_t n = app ? strlen(app) : 0;
    if (n == 0 || n > APP_SEED_NAME_MAX ||
        !((app[0] >= 'a' && app[0] <= 'z') || (app[0] >= '0' && app[0] <= '9')))
        return false;
    for (size_t i = 0; i < n; i++) {
        char c = app[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' ||
              c == '-'))
            return false;
    }
    return true;
}

/* ── the app's own files ─────────────────────────────────────────────── */

/* Root-level names that never enter the tree: the seed's own inputs and
 * the local stores no package root covers. */
static bool as_skipped(const char *name)
{
    static const char *const skip[] = {".", "..", APP_SEED_DEF, "build",
                                       ".zvcs", ".codeindex"};
    for (size_t i = 0; i < sizeof(skip) / sizeof(skip[0]); i++)
        if (strcmp(name, skip[i]) == 0)
            return true;
    return false;
}

/* A real directory: never a symlink or reparse point, never followed. */
static bool as_plain_dir(const char *path)
{
    return platform_file_shape_read(path) == PLATFORM_FILE_SHAPE_OTHER &&
           platform_directory_probe_real(path) == PLATFORM_DIRECTORY_PROBE_OK;
}

/* Never merge a new seed with retained inputs from an earlier attempt. */
static bool as_empty_stage(struct as_ctx *c)
{
    if (!as_plain_dir(c->dest))
        return as_fail(c->out, "SEED_NOT_REGULAR", "staging directory must be a plain directory: %s", c->dest);
    DIR *dir = opendir(c->dest);
    if (!dir) return as_fail(c->out, "SEED_IO", "cannot list staging directory %s", c->dest);
    bool empty = true;
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) {
            empty = false;
            break;
        }
    }
    bool ok = errno == 0;
    if (closedir(dir) != 0) ok = false;
    if (!ok) return as_fail(c->out, "SEED_IO", "cannot read staging directory %s", c->dest);
    return empty || as_fail(c->out, "SEED_COLLISION", "staging directory is not empty: %s", c->dest);
}

static bool as_copy_entry(struct as_ctx *c, const char *name)
{
    char src[AS_PATH], dst[AS_PATH];
    if (!vcs_package_path_valid(name))
        return as_fail(c->out, "SEED_PATH_ESCAPE", "apps file '%s' is not a "
                       "canonical package path", name);
    enum platform_file_shape shape = PLATFORM_FILE_SHAPE_MISSING;
    if (zcl_path_join(src, sizeof(src), c->app_dir, name) &&
        zcl_path_join(dst, sizeof(dst), c->dest, name))
        shape = platform_file_shape_read(src);
    if (shape == PLATFORM_FILE_SHAPE_MISSING ||
        shape == PLATFORM_FILE_SHAPE_UNREADABLE)
        return as_fail(c->out, "SEED_IO", "cannot read %s/%s", c->app_dir,
                       name);
    if (shape == PLATFORM_FILE_SHAPE_SYMLINK ||
        (shape == PLATFORM_FILE_SHAPE_OTHER &&
         platform_directory_probe_real(src) != PLATFORM_DIRECTORY_PROBE_OK))
        return as_fail(c->out, "SEED_NOT_REGULAR", "%s is a symlink or "
                       "special file", src);
    struct zcl_result r = zcl_tree_copy(src, dst, 0, NULL, NULL);
    if (!r.ok)
        return as_fail(c->out, "SEED_NOT_REGULAR", "copying %s: %s", src,
                       r.message);
    return true;
}

/* Every top-level entry of apps/<app> but the skipped ones; the walker
 * copies each subtree and refuses any symlink in it. */
static bool as_copy_app(struct as_ctx *c)
{
    DIR *dh = opendir(c->app_dir);
    struct dirent *e;
    bool ok = dh != NULL;
    if (!ok)
        return as_fail(c->out, "SEED_IO", "cannot list %s", c->app_dir);
    errno = 0;
    while (ok && (e = readdir(dh)) != NULL) {
        if (!as_skipped(e->d_name))
            ok = as_copy_entry(c, e->d_name);
        if (ok) errno = 0;
    }
    if (ok && errno) ok = as_fail(c->out, "SEED_IO", "cannot finish listing %s", c->app_dir);
    if (closedir(dh) != 0 && ok) ok = as_fail(c->out, "SEED_IO", "cannot close listing %s", c->app_dir);
    return ok;
}

/* The app's own Makefile is its package entrypoint; it is staged with the
 * other app files. */
static bool as_entrypoint(struct as_ctx *c)
{
    char path[AS_PATH];
    if (zcl_path_join(path, sizeof(path), c->app_dir, APP_SEED_MAKEFILE) &&
        platform_file_shape_read(path) == PLATFORM_FILE_SHAPE_REGULAR)
        return true;
    return as_fail(c->out, "NO_PACKAGE_ENTRYPOINT", "%s is not a regular "
                   "file with the print-app-closure and app targets", path);
}

/* The staged tree answers its own `make print-app-closure` (confined,
 * nothing writable, bounded) and holds every input it names, so a copy
 * builds with nothing outside itself. */
static bool as_closure(struct as_ctx *c)
{
    char why[320] = "";
    struct app_build_closure closure;
    const struct app_build_make m = {.copy_dir = c->dest,
                                     .confine = app_build_make_confinable()};
    if (!app_build_closure_query(&m, &closure, why, sizeof(why), NULL))
        return as_fail(c->out, "NO_PACKAGE_TARGETS", "%s/Makefile does not "
                       "name a closure the staged package holds: %s",
                       c->app_dir, why);
    c->out->closure = closure.count;
    c->out->unconfined = !m.confine;
    app_build_closure_free(&closure);
    return true;
}

/* ── zcode-seed.def entries ──────────────────────────────────────────── */

/* Each component below the checkout is a plain directory and the last a
 * regular file: a symlink anywhere on the way is refused, never followed. */
static bool as_repo_file(struct as_ctx *c, const char *rel, char *abs,
                         size_t cap)
{
    char walk[AS_PATH];
    if (!zcl_path_join(abs, cap, c->repo, rel) ||
        !zcl_path_join(walk, sizeof(walk), c->repo, rel))
        return as_fail(c->out, "SEED_IO", "path too long: %s", rel);
    char *sep = walk + strlen(c->repo) + 1u;
    while ((sep = strchr(sep, '/')) != NULL) {
        *sep = '\0';
        if (!as_plain_dir(walk))
            return as_fail(c->out, "SEED_NOT_REGULAR", "zcode-seed.def entry "
                           "'%s' passes through %s, which is not a plain "
                           "directory", rel, walk);
        *sep++ = '/';
    }
    if (platform_file_shape_read(abs) != PLATFORM_FILE_SHAPE_REGULAR)
        return as_fail(c->out, "SEED_NOT_REGULAR", "zcode-seed.def entry '%s' "
                       "is not a regular file in the checkout", rel);
    return true;
}

static bool as_under_store(const char *tree)
{
    static const char *const stores[] = {"build", ".zvcs", ".codeindex"};
    for (size_t i = 0; i < sizeof(stores) / sizeof(stores[0]); i++)
        if (strncmp(tree, stores[i], strlen(stores[i])) == 0 &&
            (tree[strlen(stores[i])] == '/' || tree[strlen(stores[i])] == '\0'))
            return true;
    return false;
}

static bool as_copy_mapped(struct as_ctx *c, const char *rel,
                           const char *tree)
{
    char src[AS_PATH], dst[AS_PATH], parent[AS_PATH];
    if (!vcs_package_path_valid(rel) || !vcs_package_path_valid(tree) ||
        as_under_store(tree))
        return as_fail(c->out, "SEED_PATH_ESCAPE", "zcode-seed.def entry "
                       "'%s %s' is not a canonical relative path pair inside "
                       "the checkout and the tree", rel, tree);
    if (!as_repo_file(c, rel, src, sizeof(src)))
        return false;
    if (!zcl_path_join(dst, sizeof(dst), c->dest, tree) ||
        platform_file_shape_read(dst) != PLATFORM_FILE_SHAPE_MISSING)
        return as_fail(c->out, "SEED_COLLISION", "zcode-seed.def maps '%s' "
                       "onto '%s', which the tree already holds", rel, tree);
    (void)snprintf(parent, sizeof(parent), "%s", dst);
    char *slash = strrchr(parent, '/');
    if (slash)
        *slash = '\0';
    struct zcl_result r = zcl_mkdir_p(parent, 0755);
    if (r.ok)
        r = zcl_tree_copy(src, dst, 0, NULL, NULL);
    if (!r.ok)
        return as_fail(c->out, "SEED_COLLISION", "zcode-seed.def entry '%s' "
                       "cannot be placed at '%s': %s", rel, tree, r.message);
    c->out->mapped++;
    return true;
}

/* One "<repo path> <tree path>" line; false with SEED_DEF_INVALID when it
 * is not exactly two fields. */
static bool as_line(struct as_ctx *c, char *line, size_t lineno)
{
    char *save = NULL;
    char *rel = strtok_r(line, " \t\r", &save);
    char *tree = rel ? strtok_r(NULL, " \t\r", &save) : NULL;
    if (!rel || rel[0] == '#')
        return true;
    if (!tree || strtok_r(NULL, " \t\r", &save) != NULL)
        return as_fail(c->out, "SEED_DEF_INVALID", "zcode-seed.def line %zu "
                       "is not '<repo path> <tree path>'", lineno);
    if (c->out->mapped >= APP_SEED_ENTRIES_MAX)
        return as_fail(c->out, "SEED_DEF_INVALID", "zcode-seed.def maps more "
                       "than %u files", APP_SEED_ENTRIES_MAX);
    return as_copy_mapped(c, rel, tree);
}

static bool as_copy_def(struct as_ctx *c)
{
    char path[AS_PATH];
    char *text = NULL;
    size_t len = 0;
    if (!zcl_path_join(path, sizeof(path), c->app_dir, APP_SEED_DEF))
        return as_fail(c->out, "SEED_IO", "path too long: %s", c->app_dir);
    enum platform_file_shape shape = platform_file_shape_read(path);
    if (shape == PLATFORM_FILE_SHAPE_MISSING)
        return true; /* an app with no host files */
    if (shape != PLATFORM_FILE_SHAPE_REGULAR ||
        !zcl_read_whole_file_text(path, APP_SEED_DEF_BYTES_MAX, &text, &len,
                                  "app.seed"))
        return as_fail(c->out, "SEED_DEF_INVALID", "%s is not a readable "
                       "regular file of at most %u bytes", path,
                       APP_SEED_DEF_BYTES_MAX);
    bool ok = memchr(text, '\0', len) == NULL;
    if (!ok) (void)as_fail(c->out, "SEED_DEF_INVALID", "%s contains an embedded NUL", path);
    size_t lineno = 0;
    char *save = NULL;
    for (char *line = strtok_r(text, "\n", &save); ok && line;
         line = strtok_r(NULL, "\n", &save))
        ok = as_line(c, line, ++lineno);
    free(text);
    return ok;
}

/* ── the stage ───────────────────────────────────────────────────────── */

/* apps and apps/<app> are plain directories of the checkout. */
static bool as_locate(struct as_ctx *c, const char *app)
{
    char apps[AS_PATH];
    if (!zcl_path_join(apps, sizeof(apps), c->repo, "apps") ||
        !zcl_path_join(c->app_dir, sizeof(c->app_dir), apps, app))
        return as_fail(c->out, "SEED_IO", "path too long: %s", c->repo);
    if (!as_plain_dir(apps) || !as_plain_dir(c->app_dir)) {
        char note[400];
        if (app_seed_web_app_note(app, note, sizeof(note)))
            return as_fail(c->out, "APP_UNKNOWN", "%s", note);
        return as_fail(c->out, "APP_UNKNOWN", "%s is not an app directory "
                       "of the checkout", c->app_dir);
    }
    return true;
}

bool app_seed_stage(const char *repo_root, const char *app, const char *dest,
                    struct app_seed_stage *out)
{
    struct as_ctx c = {.repo = repo_root, .dest = dest, .out = out};
    if (!out)
        return false;
    memset(out, 0, sizeof(*out));
    if (!repo_root || repo_root[0] != '/' || !dest || dest[0] != '/')
        return as_fail(out, "SEED_IO", "the checkout and the staging "
                       "directory must be absolute paths");
    if (!app_seed_name_valid(app))
        return as_fail(out, "BAD_APP", "app must be 1..%u of [a-z0-9_-], "
                       "starting with a letter or digit", APP_SEED_NAME_MAX);
    return as_locate(&c, app) && as_entrypoint(&c) && as_empty_stage(&c) && as_copy_app(&c) &&
           as_copy_def(&c) && as_closure(&c);
}
