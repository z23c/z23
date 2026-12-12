/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * app_copy_build — the derivations app.build and the copy open
 * (app.run.copy) share, so a build and a later open name a copy and its
 * build record the same way:
 *   - which directory a `copy` input names (a name under <datadir>/copies,
 *     or an absolute directory);
 *   - the package root and dependency root of the copy's saved tree, as a
 *     publish would prepare them under the release's publisher key;
 *   - the copy's build store: <datadir>/app_build/{work/<fork>,images,
 *     records};
 *   - carrying a build record across a change that touches no build input
 *     (app.share's rename of the package), so the copy opens again without
 *     a rebuild;
 *   - the recipe half of app.build's build-form rule, so every leaf that
 *     names a copy's build form (app.share-copy, app.receive-copy,
 *     zcode.package.bundle.verify) answers exactly as the build routes it,
 *     and the copy's own mode classified from the tree a share signs
 *     (materialized when clean, staged from the tracked set when dirty);
 *     never from the live working directory's untracked strays.
 * Every refusal fails the reply with one named code. */

#ifndef ZCL_TOOLS_COMMAND_APP_COPY_BUILD_H
#define ZCL_TOOLS_COMMAND_APP_COPY_BUILD_H

#include "command/native_zcode_package_copy.h"

#include "vcs/package_recipe.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define APP_COPY_BUILD_PATH 4400

struct app_copy_build_store {
    char work[APP_COPY_BUILD_PATH];    /* this copy's build directory */
    char images[APP_COPY_BUILD_PATH];  /* content-addressed images */
    char records[APP_COPY_BUILD_PATH]; /* zcl.app_build.v1 records */
};

/* `copy` names <datadir>/copies/<copy> or is an absolute directory; out is
 * its canonical real path. BAD_COPY or COPY_MISSING otherwise. */
bool app_copy_build_dir(const char *datadir, const char *copy, char *out,
                        size_t cap, struct zcl_command_reply *reply);

/* The recipe half of app.build's build-form rule (native_app_build_command.c
 * zab_build_form), over a parsed recipe and the release name it belongs to:
 * true only when the recipe declares at least one program, the first
 * program's install output resolves (bin/<short name>, the part of
 * release_name after the publisher's slash), and the recipe root is
 * computable. The package short name is bounded by the release grammar
 * (VCS_PACKAGE_RELEASE_NAME_HALF_MAX). `program_out` and `root_out` are
 * optional and receive those two values. Pure: no filesystem, no
 * allocation, no trust decision. */
/* True only when `dir` holds a real, immediate regular file named exact
 * "Makefile" (byte-for-byte match on directory entry name, so case-insensitive
 * volumes agree with VCS manifests and app.build's exact-case rule). */
bool app_copy_build_has_root_makefile(const char *dir);

/* Classify the directory as it exists on disk: "makefile", "recipe" or
 * "none". Pure filesystem reads only; no temporary or persistent writes. */
const char *zcl_app_copy_build_classify_dir(const char *dir);

bool app_copy_build_recipe_form(const struct vcs_package_recipe *recipe,
                                const char *release_name,
                                char program_out[VCS_PACKAGE_PATH_MAX],
                                uint8_t root_out[32]);

/* Resolve the first recipe program and check the recipe commitment. */
bool app_copy_recipe_program(const char *datadir, const char *name,
    const uint8_t recipe_root[32], char program[VCS_PACKAGE_PATH_MAX]);

/* Build and preview confirm the same saved source, recipe and program. */
void app_copy_recipe_plan_id(const struct zcl_package_copy *copy,
    const uint8_t package_root[32], const uint8_t recipe_root[32],
    const uint8_t dependency_root[32], const char *program, uint8_t out[32]);

#if !defined(_WIN32)
struct package_resident_artifact;
/* 1 for the verified primary program, 0 when absent, -1 on refusal. */
int app_copy_installed_program(const char *datadir, const uint8_t root[32],
    struct package_resident_artifact *out, struct zcl_command_reply *reply);
#endif

/* The copy's build mode ("makefile", "recipe" or "none"), classified from
 * the tree the share actually signs, never the live working directory: a
 * clean copy is materialized from its saved selected tree (the same
 * readonly disposable materialization the bundle signer runs), a dirty one
 * is staged from its tracked worktree set (the same walk a save snapshots,
 * so an unrelated symlink or ignored file is skipped identically), and
 * vcs_package_prepare runs on that private scratch. The dirty staging is
 * descriptor-bound: both roots are opened once and every directory
 * component and leaf is opened with openat O_NOFOLLOW (the leaf
 * fstat-verified regular, the destination leaf created O_EXCL), so no
 * pathname step can be swapped for a symlink. "makefile" is an exact root
 * "Makefile" manifest entry; "recipe" is a recipe declaring buildable
 * programs; "none" is neither. Never fails and never touches persistent
 * state: on any refusal the mode is "none" and the scratch is removed.
 * Windows has no disposable scratch (zcl_tree_remove refuses there, so one
 * would leak): it classifies the copy directory itself without creating
 * one. No raw free. */
const char *app_copy_build_copy_mode(const char *datadir,
                                     const char *copy_dir,
                                     const struct zcl_package_copy *copy,
                                     bool dirty);

/* package_root and dependency_root of the open, clean copy's tree.
 * RELEASE_UNKNOWN or PACKAGE_INVALID otherwise. */
bool app_copy_build_roots(const char *datadir, const char *copy_dir,
                          const struct zcl_package_copy *copy,
                          uint8_t package_root[32],
                          uint8_t dependency_root[32],
                          struct zcl_command_reply *reply);

/* The build store paths for the copy whose fork record is `fork`.
 * PATH_TOO_LONG otherwise. */
bool app_copy_build_store(const char *datadir, const uint8_t fork[32],
                          struct app_copy_build_store *out,
                          struct zcl_command_reply *reply);

/* The keys app.build's plan derives for a copy as it stands, read from that
 * plan's reply: cache_hit says a record under them holds this closure and
 * its image is stored. */
struct app_copy_build_keys {
    bool hit;
    uint8_t package_root[32];
    uint8_t closure_root[32];
    uint8_t env_root[32];
    uint8_t dependency_root[32];
};

/* Run app.build's plan (it writes nothing) on copy_dir. False, with the
 * plan's refusal in `reply`, when the copy cannot be built as it stands. */
bool app_copy_build_keys(const char *datadir, const char *copy_dir,
                         struct app_copy_build_keys *out,
                         struct zcl_command_reply *reply);

/* Save `from`'s build record again under `to`'s package and dependency
 * roots, after a change to the copy that left every declared build input
 * byte-identical: `from` was a cache hit, and `to` has the same closure and
 * env and dependency roots. The image is the one already stored; nothing is rebuilt.
 * NOT_CARRIED when those do not hold, RECORD_INVALID or RECORD_SAVE_FAILED
 * otherwise. */
bool app_copy_build_carry(const char *datadir, const uint8_t fork[32],
                          const struct app_copy_build_keys *from,
                          const struct app_copy_build_keys *to,
                          struct zcl_command_reply *reply);

#endif /* ZCL_TOOLS_COMMAND_APP_COPY_BUILD_H */
