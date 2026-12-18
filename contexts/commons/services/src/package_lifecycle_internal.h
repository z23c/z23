/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Private contract shared by the four ZCODE install-lifecycle translation
 * units. NOT a public header — nothing outside engine/services/src includes it.
 *
 *   package_lifecycle.c            the state machine (plan / commit /
 *                                  rollback)
 *   package_lifecycle_store.c      the READ adapter over <datadir>/zcode: CAS
 *                                  bytes, release envelopes, manifests,
 *                                  recipes, declared dependencies, the
 *                                  re-hash verification, and source-tree
 *                                  re-materialization
 *   package_lifecycle_install.c    the WRITE adapter: the isolated build
 *                                  worker, output re-hashing, atomic install,
 *                                  generation log, atomic activation, pinning
 *   package_lifecycle_reproduce.c  the second-receipt adapter: a
 *                                  standard-profile rebuild of one installed
 *                                  root, compared byte-for-byte against the
 *                                  install receipt and filed under
 *                                  receipts/ only on a distinct-id MATCH
 *
 * Every function here returns struct zcl_result: a failure always carries a
 * message, and the caller copies the named rule into its report. */

#ifndef ZCL_SERVICES_PACKAGE_LIFECYCLE_INTERNAL_H
#define ZCL_SERVICES_PACKAGE_LIFECYCLE_INTERNAL_H

#include "services/package_lifecycle.h"
#include "platform/positioned_file.h"

#include "vcs/package_build.h"
#include "vcs/package_deps.h"
#include "vcs/package_manifest.h"
#include "vcs/package_recipe.h"
#include "vcs/package_release.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PKGL_LOG "zcode.lifecycle"
#define PKGL_PATH_MAX 4400u

/* A confined build of a v1-sized package (static archive, no network, no
 * generated build system) that has not finished in ten minutes is wedged.
 * Shared by the install and the reproduce worker spawns. */
#define PKGL_BUILD_TIMEOUT_MS 600000

/* A full context loads the persisted release envelopes once so a plan or
 * a commit sees one consistent view. Path-only reads leave the table empty. */
struct pkgl_ctx {
    char datadir[PKGL_PATH_MAX];
    char zcode_dir[PKGL_PATH_MAX];
    struct vcs_package_release *releases; /* heap, bounded */
    size_t release_count;
};

struct zcl_result pkgl_ctx_open(struct pkgl_ctx *ctx, const char *datadir);
/* For projections that require no release lookup. Close as for a full open. */
struct zcl_result pkgl_ctx_open_paths(struct pkgl_ctx *ctx, const char *datadir);
void pkgl_ctx_close(struct pkgl_ctx *ctx);

/* Join <zcode_dir>/<rel> into out; fails rather than truncating. */
struct zcl_result pkgl_join(const struct pkgl_ctx *ctx, const char *rel,
                            char *out, size_t cap);

/* Release lookup. `_for_root` is identity; `_for_name` merely SELECTS a
 * root (the highest semver published under that name), which is why it can
 * never be the identity anything is pinned to. NULL when absent. */
const struct vcs_package_release *pkgl_release_for_root(
    const struct pkgl_ctx *ctx, const uint8_t root[32]);
const struct vcs_package_release *pkgl_release_for_name(
    const struct pkgl_ctx *ctx, const char *name);

/* Loaders. The manifest/recipe outputs are initialized by these calls and
 * must be freed by the caller with their own *_free(). */
struct zcl_result pkgl_load_manifest(const struct pkgl_ctx *ctx,
                                     const uint8_t root[32],
                                     struct vcs_package_manifest *out);
struct zcl_result pkgl_load_recipe(const struct pkgl_ctx *ctx,
                                   const uint8_t recipe_root[32],
                                   struct vcs_package_recipe *out);

/* Parse the package's own zcode-package.json (a manifest member, so the
 * package root commits it) into a declared dependency list. A package with
 * no such file has no dependencies — not an error. */
struct zcl_result pkgl_load_declared_deps(const struct pkgl_ctx *ctx,
                                          const uint8_t root[32],
                                          struct vcs_package_deps *out);

/* CAS presence + byte accounting only (no bytes read, no hashing). */
struct zcl_result pkgl_survey_package(const struct pkgl_ctx *ctx,
                                      const uint8_t root[32],
                                      bool *complete_out,
                                      uint64_t *bytes_out,
                                      uint32_t *chunks_out);

/* Re-materialize a package's full source tree into `destination`: every
 * manifest member is reassembled from the CAS with each chunk re-verified
 * against the hash committed at its exact coordinate, and the manifest
 * itself must re-hash to `root` before anything is written. Files land
 * read-only. The caller owns the destination's lifecycle (creation and
 * removal). */
struct zcl_result pkgl_materialize_package(const struct pkgl_ctx *ctx,
                                           const uint8_t root[32],
                                           const char *destination);

/* Full VERIFIED gate for one root: the release envelope verifies, the
 * manifest re-hashes to the root, the recipe root matches the envelope and
 * every recipe path is a manifest member, and EVERY chunk in the CAS
 * re-hashes to the hash committed at its exact coordinates. A tampered CAS
 * object fails here and never reaches a build. */
struct zcl_result pkgl_verify_package(const struct pkgl_ctx *ctx,
                                      const uint8_t root[32],
                                      char *rule_out, size_t rule_cap);

/* An optional caller-owned destination is opened only after the release,
 * manifest and recipe verify. Its owner cleans up on success or failure. */
typedef struct zcl_result (*pkgl_stage_begin_fn)(
    const struct pkgl_ctx *ctx, void *owner, const char **destination);
struct zcl_result pkgl_verify_and_stage_package(
    const struct pkgl_ctx *ctx, const uint8_t root[32],
    pkgl_stage_begin_fn begin, void *owner, char *rule_out, size_t rule_cap);
struct zcl_result pkgl_verify_pq_release(const struct pkgl_ctx *ctx,
    const uint8_t root[32], char *rule, size_t rule_cap);
struct zcl_result pkgl_verify_pq_reproduction(const struct pkgl_ctx *ctx,
    const struct vcs_package_build_receipt *receipt, const char *name);

/* ── filesystem primitives (the only place this layer touches disk) ─── */

struct zcl_result pkgl_mkdir_p(const char *path);
struct zcl_result pkgl_rm_rf(const char *path);
struct zcl_result pkgl_read_file(const char *path, size_t cap, uint8_t **out,
                                 size_t *len_out);
struct zcl_result pkgl_write_atomic(const char *path, const uint8_t *data,
                                    size_t len);
struct zcl_result pkgl_sha3_file_beneath(const char *root,
                                         const char *relative,
                                         uint8_t out[32],
                                         uint64_t *bytes_out);
struct zcl_result pkgl_exists(const char *path, bool *out);

/* <zcode_dir>/installed/<root-hex> */
struct zcl_result pkgl_installed_dir(const struct pkgl_ctx *ctx,
                                     const uint8_t root[32], char *out,
                                     size_t cap);

/* <zcode_dir>/data/<publisher>/<package> — the ONE directory keyed on a
 * package's identity instead of on a root. Every install tree is content
 * addressed, so a new version lands beside the old one and a rollback
 * points back at the old one; anything the USER made has to sit outside
 * both or an update strands it and a rollback resurrects a stale copy.
 * Writing it into an install tree is not an option either: that tree's
 * bytes are re-hashed against the build receipt, so a user's file there
 * would fail the package's own identity check. */
struct zcl_result pkgl_data_dir(const struct pkgl_ctx *ctx, const char *name,
                                char *out, size_t cap);

/* The fixed package verifier, resolved from /proc/self/exe (never PATH),
 * with the build tree's own build/bin as the one fallback. Shared by the
 * install and reproduce spawns. */
struct zcl_result pkgl_worker_path(char *out, size_t cap);
/* Internal discovery seam; production supplies the kernel-reported self path. */
struct zcl_result pkgl_worker_path_for_executable(const char *executable,
                                                 char *out, size_t cap);

/* Resolve `name_or_root` (64-hex identity, "publisher/package@semver", or
 * "publisher/package" selecting the highest published semver) to the root
 * every later step pins. Defined by the state machine; the reproduce adapter
 * resolves through the exact same rule so a name can never select a
 * different root between plan, install, and reproduce. */
struct zcl_result pkgl_resolve_target(const struct pkgl_ctx *ctx,
                                      const char *name_or_root,
                                      uint8_t out_root[32]);

/* ── the write half ─────────────────────────────────────────────────── */

/* Build + test one already-VERIFIED root in the isolated worker, re-hash
 * every emitted artifact against the worker's receipt, persist the receipt,
 * and atomically install the result under installed/<root-hex>. `dep_roots`
 * (in lock build order) are already-installed dependencies whose include
 * dirs and archives the build may use. On any named rejection the step's
 * rule/detail are set and a non-ok result is returned; nothing is left
 * half-installed (staging is removed). */
struct zcl_result pkgl_build_and_install(
    const struct pkgl_ctx *ctx, const uint8_t root[32],
    const struct vcs_package_release *release, const uint8_t lock_root[32],
    const uint8_t (*dep_roots)[32], size_t dep_count,
    struct package_lifecycle_step *step);

/* Re-open an existing install's canonical receipt, verify its filed copy,
 * every bound package/recipe/dependency input and every installed output.
 * A receipt whose package-scoped lock root equals lock_root is marked reused;
 * a valid legacy receipt carrying a different enclosing lock remains evidence
 * of the installed artifact but is not represented as exact evidence reuse. */
/* Parse and bind installed/filed receipt evidence without reading outputs.
 * The caller verifies output bytes and chooses its dependency-lock policy. */
struct package_lifecycle_declared_output {
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot opened;
    uint8_t root[32], receipt_id[32], lock_root[32], digest[32];
    uint64_t bytes;
    char datadir[PKGL_PATH_MAX];
    char path[VCS_PACKAGE_BUILD_PATH_MAX + 1u];
};

/* Inert retained-output adapter; its private handle never escapes as a raw
 * descriptor. Lifecycle orchestration binds current receipt/lock evidence. */
struct zcl_result pkgl_declared_open_bytes(
    struct package_lifecycle_declared_output *handle,
    struct vcs_package_build_receipt *receipt, const char *path,
    uint64_t artifact_max, uint64_t verification_max, const char *installed);
struct zcl_result pkgl_declared_copy(
    struct package_lifecycle_declared_output *handle, void *buffer,
    size_t capacity, size_t *produced);
void pkgl_declared_copy_clear(void *buffer, size_t copied);
struct zcl_result pkgl_declared_host_executable(
    const struct package_lifecycle_declared_output *handle);

struct zcl_result pkgl_outputs_match(const char *directory,
    const struct vcs_package_build_receipt *receipt, bool installed);

struct zcl_result pkgl_installed_evidence(
    const struct pkgl_ctx *ctx, const uint8_t root[32],
    const struct vcs_package_release *release,
    const uint8_t (*dep_roots)[32], size_t dep_count,
    struct vcs_package_build_receipt *receipt_out, uint8_t receipt_id_out[32]);

struct zcl_result pkgl_verify_installed_receipt(
    const struct pkgl_ctx *ctx, const uint8_t root[32],
    const struct vcs_package_release *release, const uint8_t lock_root[32],
    const uint8_t (*dep_roots)[32], size_t dep_count,
    struct package_lifecycle_step *step,
    struct vcs_package_build_receipt *receipt_out);

struct zcl_result pkgl_resolve_install_dir(const char *installed,
                                           char *out, size_t cap);
struct zcl_result pkgl_installed_inspect_ctx(
    const struct pkgl_ctx *ctx, const uint8_t root[32],
    struct package_lifecycle_step *out, bool *installed_out,
    struct vcs_package_build_receipt *receipt_out,
    char *install_dir_out, size_t install_dir_cap);
struct zcl_result pkgl_active_ctx(
    const struct pkgl_ctx *ctx, const char *name, uint8_t out_root[32],
    size_t *generation_count_out, bool *present_out);

/* Atomic, rename-based activation of <name> -> installed/<root-hex>, plus
 * the generation-log append. The previous generation stays on disk. */
struct zcl_result pkgl_activate(const struct pkgl_ctx *ctx, const char *name,
                                const uint8_t root[32], int64_t now_unix,
                                uint8_t prev_root_out[32],
                                bool *had_previous_out);

struct zcl_result pkgl_generations_load(const struct pkgl_ctx *ctx,
                                        const char *name,
                                        struct vcs_package_generations *out);
/* Refuse an active pointer that disagrees with the durable generation log. */
struct zcl_result pkgl_active_pointer_matches(
    const struct pkgl_ctx *ctx, const char *name,
    const uint8_t expected_root[32], bool expected_present);

/* Retain the package in the local store so it can seed to peers (PINS pool,
 * never evicted). A pin refusal is reported, never silently swallowed. */
struct zcl_result pkgl_pin(const struct pkgl_ctx *ctx, const uint8_t root[32]);

#endif /* ZCL_SERVICES_PACKAGE_LIFECYCLE_INTERNAL_H */
