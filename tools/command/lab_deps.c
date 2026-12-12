/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: The `deps` input of lab.run and lab.test. A name resolves to the
 * root active for it in the local package store through the zcode lifecycle,
 * which also re-hashes the install tree against its build receipt; the
 * package's own dependencies resolve the same way. lab_build.c compiles
 * against the resolved trees. The lab receipt binds every package root and
 * installed build receipt. Nothing here builds, activates or executes a
 * package. */
#include "command/lab.h"
#include "command/lab_priv.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "services/package_lifecycle.h"
#include "util/path_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static_assert(LAB_DEP_NAME_MAX == VCS_PACKAGE_RELEASE_NAME_MAX,
              "lab dependency names carry the release name bound");
static_assert(LAB_DEP_DIR_MAX == PACKAGE_LIFECYCLE_INSTALL_DIR_MAX,
              "lab dependency paths carry the lifecycle install bound");
static_assert(LAB_DEP_LIB_MAX == VCS_PACKAGE_BUILD_PATH_MAX,
              "lab archive names carry the build receipt path bound");

const struct json_value *lab_in_deps(const struct zcl_command_request *rq)
{
    return rq->input ? json_get(rq->input, "deps") : NULL;
}

void lab_deps_free(struct lab_deps *deps)
{
    free(deps);
}

/* A typed refusal whose next_action is the plan-and-commit pair that installs
 * `name_or_root`, so the caller can act on it without a lookup. */
static void lab_dep_refuse(struct zcl_command_reply *reply, const char *code,
                           const char *message, const char *name_or_root)
{
    lab_fail(reply, code, "deps", message);
    snprintf(reply->error.next_action, sizeof(reply->error.next_action),
             "To install this dependency, run zcode package add plan --input='{\"name_or_root\":\"%.127s\"}', "
             "then zcode package add commit",
             name_or_root);
}

/* The member is an array of at most LAB_DEPS_MAX names, each a non-empty
 * "publisher/package" of at most LAB_DEP_NAME_MAX bytes. */
static bool lab_dep_shape_ok(const struct json_value *v)
{
    if (v->type != JSON_ARR || v->num_children > LAB_DEPS_MAX)
        return false;
    for (size_t i = 0; i < v->num_children; i++) {
        const struct json_value *item = &v->children[i];
        char publisher[VCS_PACKAGE_RELEASE_NAME_MAX + 1u];
        char package[VCS_PACKAGE_RELEASE_NAME_MAX + 1u];
        const char *text = json_get_str(item);
        if (item->type != JSON_STR || !text || !text[0] ||
            strlen(text) > LAB_DEP_NAME_MAX ||
            !vcs_package_name_split(text, publisher, package))
            return false;
    }
    return true;
}

static bool lab_dep_known(const struct lab_deps *d, const uint8_t root[32])
{
    for (size_t i = 0; i < d->n; i++)
        if (memcmp(d->items[i].root, root, 32) == 0)
            return true;
    return false;
}

/* The install tree the receipt declared: its include directory when it ships
 * headers, and every static archive under lib/ in the receipt's order. */
static bool lab_dep_outputs(struct lab_dep *item,
                            const struct vcs_package_build_receipt *receipt)
{
    bool headers = false;
    size_t n_libs = 0;
    /* The strict proof compile (-O1, _FORTIFY_SOURCE=2, -Werror=restrict)
     * loses the fact that install_dir and include/libs are distinct members
     * once this function is inlined; read the directory through its own
     * object so source and destination are provably separate. */
    char dir[sizeof(item->install_dir)];
    memcpy(dir, item->install_dir, sizeof(dir));
    for (size_t i = 0; i < receipt->output_count; i++) {
        const char *path = receipt->outputs[i].path;
        size_t len = strlen(path);
        if (strncmp(path, "include/", 8u) == 0)
            headers = true;
        else if (strncmp(path, "lib/", 4u) == 0 && len >= 3u &&
                 strcmp(path + len - 2u, ".a") == 0)
            n_libs++;
    }
    if (headers &&
        snprintf(item->include, sizeof(item->include), "%s/include", dir) >=
            (int)sizeof(item->include))
        return false;
    if (n_libs > LAB_DEP_LIBS_MAX)
        return false;
    for (size_t i = 0; i < receipt->output_count; i++) {
        const char *path = receipt->outputs[i].path;
        size_t len = strlen(path);
        if (strncmp(path, "lib/", 4u) != 0 || len < 3u ||
            strcmp(path + len - 2u, ".a") != 0)
            continue;
        if (snprintf(item->libs[item->n_libs], sizeof(item->libs[0]),
                     "%s/%s", dir, path) >=
            (int)sizeof(item->libs[0]))
            return false;
        item->n_libs++;
    }
    return true;
}

struct lab_dep_walk {
    const char *datadir;
    struct lab_deps *d;
    struct zcl_command_reply *reply;
};

/* On inspection, receipt_reused means the package's own lock matches. */
static bool lab_dep_receipt(const char *datadir,
                            const struct package_lifecycle_step *step,
                            struct vcs_package_build_receipt *receipt)
{
    return step->has_receipt && step->receipt_reused &&
           package_lifecycle_receipt_read(datadir, step->receipt_id, receipt).ok;
}

/* Resolve one root: its own dependencies land first (providers before
 * dependents), then the root. A root already in the set is skipped, so a
 * diamond links once; the depth bound refuses a cycle, which no lock
 * admits but a filed receipt could claim. `name` is NULL for a dependency
 * pulled in transitively, `parent` labels the package that needs it. */
static bool lab_dep_visit(struct lab_dep_walk *w, const uint8_t root[32],
                          const char *name, const char *parent, size_t depth)
{
    if (lab_dep_known(w->d, root))
        return true;
    char hex[65], label[LAB_DEP_NAME_MAX + 1], message[192];
    zcl_hex_encode(root, 32, hex);
    snprintf(label, sizeof(label), "%s", name && name[0] ? name : hex);
    if (depth > LAB_DEP_ITEMS_MAX) {
        snprintf(message, sizeof(message),
                 "the dependencies of %.64s form a cycle", label);
        lab_dep_refuse(w->reply, "LAB_DEP_INVALID", message, label);
        return false;
    }
    struct package_lifecycle_step step;
    bool installed = false;
    struct zcl_result r = package_lifecycle_installed_inspect(w->datadir, root,
                                                              &step, &installed);
    if (!r.ok) {
        snprintf(message, sizeof(message),
                 "installed package %.80s failed verification: %.60s", label,
                 r.message);
        lab_dep_refuse(w->reply, "LAB_DEP_INVALID", message, label);
        return false;
    }
    if (!installed) {
        snprintf(message, sizeof(message),
                 "package %.100s, needed by %.40s, is not installed", label,
                 parent ? parent : "the request");
        lab_dep_refuse(w->reply, "LAB_DEP_MISSING", message, label);
        return false;
    }
    struct vcs_package_build_receipt receipt;
    if (!lab_dep_receipt(w->datadir, &step, &receipt)) {
        snprintf(message, sizeof(message),
                 "installed package %.100s has no verified build receipt "
                 "for its current dependency lock", label);
        lab_dep_refuse(w->reply, "LAB_DEP_INVALID", message, label);
        return false;
    }
    for (size_t i = 0; i < receipt.dep_count; i++)
        if (!lab_dep_visit(w, receipt.dep_roots[i], NULL, label, depth + 1u))
            return false;
    if (w->d->n >= LAB_DEP_ITEMS_MAX) {
        lab_fail(w->reply, "LAB_BAD_INPUT", "deps",
                 "the dependencies resolve to more than 16 packages; name "
                 "fewer, or packages with fewer dependencies of their own");
        snprintf(w->reply->error.next_action,
                 sizeof(w->reply->error.next_action),
                 "list fewer dependencies in deps, at most 8 names");
        return false;
    }
    struct package_lifecycle_programs programs;
    r = package_lifecycle_installed_programs(w->datadir, root, &programs);
    if (!r.ok) {
        snprintf(message, sizeof(message),
                 "the install directory of %.100s could not be read", label);
        lab_dep_refuse(w->reply, "LAB_DEP_INVALID", message, label);
        return false;
    }
    struct lab_dep *item = &w->d->items[w->d->n];
    snprintf(item->name, sizeof(item->name), "%s", step.name);
    memcpy(item->root, root, 32);
    memcpy(item->receipt_id, step.receipt_id, 32);
    zcl_hex_encode(root, 32, item->root_hex);
    snprintf(item->install_dir, sizeof(item->install_dir), "%s",
             programs.install_dir);
    if (!lab_dep_outputs(item, &receipt)) {
        snprintf(message, sizeof(message),
                 "%.100s ships more than %d static archives or a path the lab "
                 "cannot name", label, LAB_DEP_LIBS_MAX);
        lab_dep_refuse(w->reply, "LAB_DEP_INVALID", message, label);
        return false;
    }
    w->d->n++;
    return true;
}

bool lab_deps_resolve(const char *datadir, const struct json_value *deps,
                      struct lab_deps **out, struct zcl_command_reply *reply)
{
    *out = NULL;
    if (!deps)
        return true;
    if (!lab_dep_shape_ok(deps)) {
        lab_fail(reply, "LAB_BAD_INPUT", "normalize",
                 "deps is an array of at most 8 package names, each a "
                 "publisher/package name of at most 127 bytes");
        snprintf(reply->error.next_action, sizeof(reply->error.next_action),
                 "name each dependency as the publisher/package of an "
                 "installed release");
        return false;
    }
    if (deps->num_children == 0)
        return true;
    struct lab_deps *d = zcl_calloc(1, sizeof(*d), "lab.deps");
    if (!d) {
        lab_fail(reply, "LAB_ALLOC", "deps", "the lab could not allocate");
        return false;
    }
    struct lab_dep_walk w = { .datadir = datadir, .d = d, .reply = reply };
    bool ok = datadir && datadir[0];
    if (!ok) {
        const char *first = json_get_str(&deps->children[0]);
        char message[192];
        snprintf(message, sizeof(message),
                 "no datadir is configured, so %.100s cannot be installed; "
                 "start z23 with --datadir=<dir>", first);
        lab_dep_refuse(reply, "LAB_DEP_MISSING", message, first);
    }
    for (size_t i = 0; ok && i < deps->num_children; i++) {
        const char *name = json_get_str(&deps->children[i]);
        uint8_t root[32];
        size_t generations = 0;
        bool present = false;
        struct zcl_result r = package_lifecycle_active(datadir, name, root,
                                                       &generations, &present);
        if (!r.ok) {
            char message[192];
            snprintf(message, sizeof(message),
                     "the install record of %.100s could not be read: %.50s",
                     name, r.message);
            lab_dep_refuse(reply, "LAB_DEP_INVALID", message, name);
            ok = false;
        } else if (!present) {
            char message[192];
            snprintf(message, sizeof(message),
                     "package %.100s is not installed under this datadir",
                     name);
            lab_dep_refuse(reply, "LAB_DEP_MISSING", message, name);
            ok = false;
        } else {
            ok = lab_dep_visit(&w, root, name, NULL, 0);
        }
    }
    if (!ok)
        lab_deps_free(d);
    else
        *out = d;
    return ok;
}

void lab_deps_hash(struct lab_hasher *h, const struct lab_deps *deps)
{
    if (!deps || deps->n == 0)
        return;
    lab_hasher_u64(h, "deps", deps->n);
    for (size_t i = 0; i < deps->n; i++) {
        lab_hasher_field(h, "dep_name", deps->items[i].name,
                         strlen(deps->items[i].name));
        lab_hasher_field(h, "dep_root", deps->items[i].root, 32);
        lab_hasher_field(h, "dep_receipt_id", deps->items[i].receipt_id, 32);
    }
}

bool lab_json_deps(struct json_value *out, const struct lab_deps *deps)
{
    if (!deps || deps->n == 0)
        return true;
    struct json_value rows;
    json_init(&rows);
    json_set_array(&rows);
    bool ok = true;
    for (size_t i = 0; ok && i < deps->n; i++) {
        struct json_value row;
        char receipt_hex[65];
        zcl_hex_encode(deps->items[i].receipt_id, 32, receipt_hex);
        json_init(&row);
        json_set_object(&row);
        ok = json_push_kv_str(&row, "name", deps->items[i].name) &&
             json_push_kv_str(&row, "root", deps->items[i].root_hex) &&
             json_push_kv_str(&row, "receipt_id", receipt_hex) &&
             json_push_back(&rows, &row);
        json_free(&row);
    }
    return lab_attach(out, "deps", &rows, ok);
}
