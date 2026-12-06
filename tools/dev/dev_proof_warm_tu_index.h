/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: Capture trusted compile recipes and index warm translation-unit hints. */
#ifndef ZCL_DEV_PROOF_WARM_TU_INDEX_H
#define ZCL_DEV_PROOF_WARM_TU_INDEX_H

#include "dev_proof_rootless_cache.h"
#include "base/frame.h"
#include <stdio.h>

#if defined(__linux__)
/* Return the physical cwd or the canonical map spelling for a relocatable
 * invocation. The spelling also domain-separates the signed cwd field. */
const char *zcl_dev_warm_tu_cwd_identity(const struct zcl_action_root_request *action);
bool zcl_dev_warm_tu_depfile_relocatable(FILE *file,
    const char *physical_root);
bool zcl_dev_warm_tu_source_relocatable(const char *bytes, size_t count,
    struct zcl_dev_warm_tu_lexer *directive, bool system_header);
#endif

/* The Linux index uses an existing absolute store and clean relative output
 * paths. A successful read supplies only a candidate for verified restore. */
bool zcl_dev_warm_tu_hint_write(const char *store, const uint8_t build_system_id[32],
    const char *output_rel, const uint8_t action_root[32]);
bool zcl_dev_warm_tu_hint_read(const char *store, const uint8_t build_system_id[32],
    const char *output_rel, uint8_t action_root_out[32]);

/* A successful seal keeps its status even if hint publication fails. */
enum zcl_dev_warm_tu_status zcl_dev_warm_tu_seal_indexed(const char *store,
    const uint8_t build_system_id[32], const struct zcl_compile_observation *observation,
    const struct zcl_action_root_result *compiled);

/* Restore before compiling; on a miss or refusal the caller owns the compile
 * fallback. Indexed actions use the observed split -o with a relative path. */
enum zcl_dev_warm_tu_status zcl_dev_warm_tu_restore_indexed(const char *store,
    const uint8_t build_system_id[32], const struct zcl_action_root_request *action,
    bool install_depfile);
struct zcl_dev_warm_tu_stats zcl_dev_warm_tu_restore_indexed_dir(const char *store,
    const uint8_t build_system_id[32], const struct zcl_action_root_request *actions,
    size_t count, bool install_depfile);

/* Validate one Make dependency rule and optional empty -MP rules. Paths
 * are relative to worktree or absolute within it. The stream is borrowed. */
bool zcl_dev_warm_tu_parse_depfile(FILE *file, const char *worktree,
    const char *object, const char *source);

/* Paths are relative to the canonical worktree (epoch, source) or to the
 * epoch (object, depfile). The caller owns stable input snapshots and
 * output directories, including their existing parent directories. */
struct zcl_dev_warm_tu_epoch_unit {
    const char *epoch;
    const char *object;
    const char *depfile;
    const char *source;
};

/* Harvest only a successful native -MD observation. Seed needs fresh
 * compile-only facts for the intended argv and environment. The signed
 * verifier binds literal output spellings and the physical cwd, or the
 * canonical map under the verified relocation policy. */
enum zcl_dev_warm_tu_status zcl_dev_warm_tu_harvest_epoch(const char *store,
    const uint8_t build_system_id[32], const struct zcl_dev_warm_tu_epoch_unit *unit,
    const struct zcl_compile_observation *observation,
    const struct zcl_action_root_result *compiled);
enum zcl_dev_warm_tu_status zcl_dev_warm_tu_seed_epoch(const char *store,
    const uint8_t build_system_id[32], const struct zcl_dev_warm_tu_epoch_unit *unit,
    const struct zcl_action_root_request *action);

/* One epoch's exact compile ledger. The caller supplies the intended actions
 * before Make and completed observations only after a successful build.
 * Replay facts must describe the current compiler, flags and child environment.
 * The canonical worktree and relative epoch spelling must match every row.
 * Call before any concurrent output writer starts. On any miss or refusal,
 * including unavailable platforms, the normal Make recipe owns the fallback.
 */
#define ZCL_DEV_WARM_TU_EPOCH_MAX_UNITS 32768u
struct zcl_dev_warm_tu_epoch_seed {
    struct zcl_dev_warm_tu_epoch_unit unit;
    const struct zcl_action_root_request *action;
};
struct zcl_dev_warm_tu_epoch_harvest {
    struct zcl_dev_warm_tu_epoch_unit unit;
    const struct zcl_compile_observation *observation;
    const struct zcl_action_root_result *compiled;
};

struct zcl_dev_warm_tu_stats zcl_dev_warm_tu_seed_epoch_dir(const char *store,
    const uint8_t build_system_id[32], const char *worktree, const char *epoch,
    const struct zcl_dev_warm_tu_epoch_seed *units, size_t count);
struct zcl_dev_warm_tu_stats zcl_dev_warm_tu_harvest_epoch_dir(const char *store,
    const uint8_t build_system_id[32], const char *worktree, const char *epoch,
    const struct zcl_dev_warm_tu_epoch_harvest *units, size_t count);

struct zcl_dev_warm_tu_ledger_entry {
    const char *cwd, *compiler, *object, *depfile, *source;
    const char *published_object, *published_depfile;
    bool keep_system_deps;
    const char **argv;
    size_t argc;
    /* Borrowed current compile-only facts supplied by the caller after load. */
    const struct zcl_action_root_request *replay;
    struct zcl_frame storage;
};

struct zcl_dev_warm_tu_ledger {
    struct zcl_dev_warm_tu_ledger_entry *entries;
    size_t count, skipped;
    struct zcl_frame storage;
};

/* Linux reader for a fresh output, capped at 64 MiB. A false return leaves it empty.
 * Skips incomplete, malformed, oversize and excess unique lines. The latest
 * valid record for each retained output wins. Free the result before reuse. */
bool zcl_dev_warm_tu_ledger_load(const char *path, struct zcl_dev_warm_tu_ledger *out);
void zcl_dev_warm_tu_ledger_free(struct zcl_dev_warm_tu_ledger *ledger);

/* The caller supplies current replay facts for each eligible entry, the
 * intended child environment, a stable source snapshot and exclusive output
 * ownership. Entries without matching current facts are refused. */
struct zcl_dev_warm_tu_stats zcl_dev_warm_tu_seed_epoch_from_ledger(
    const char *store, const uint8_t build_system_id[32], const char *worktree,
    const char *epoch, const char *const *envp, const struct zcl_dev_warm_tu_ledger *ledger);

/* Replay a trusted prior recipe ledger for the same build profile and epoch
 * spelling in a new worktree. The caller pins the compiler argv[0], owns a
 * stable source snapshot and exclusive output access, and ensures the recorded
 * recipes are still intended by Make. Missing output parents are created
 * without following symlinks. A malformed ledger is refused before any
 * objects are restored. Cache contents are independently verified. */
struct zcl_dev_warm_tu_stats zcl_dev_warm_tu_seed_epoch_from_ledger_replay(
    const char *store, const uint8_t build_system_id[32], const char *worktree,
    const char *epoch, const char *compiler, const char *ledger_path);

struct zcl_dev_proof_rootless_policy;

struct zcl_dev_warm_tu_producer {
    const char *store, *worktree, *epoch, *compiler;
    const uint8_t *build_system_id;
    const struct zcl_dev_proof_rootless_policy *candidate_policy;
};

struct zcl_dev_warm_tu_recipe {
    struct zcl_dev_warm_tu_epoch_unit unit;
    const char *const *argv;
    size_t argc;
};

/* Driver-only phase for intended recipes, before candidate code runs. The
 * driver pins the canonical compiler, owns stable snapshots and exclusively
 * owns the initially absent outputs. The subsequent candidate runs under the
 * supplied policy with stable, disjoint grants and no inherited store handles.
 * Publish one private recipe ledger per build identity and epoch only when all
 * rows harvest. A failure may leave earlier verified outputs/store objects.
 * A directory sync failure after rename reports uncertain durability. */
bool zcl_dev_warm_tu_produce(const struct zcl_dev_warm_tu_producer *producer,
    const struct zcl_dev_warm_tu_recipe *recipes, size_t count);

/* Incremental producer update: retain `kept[0..kept_count)` pre-verified rows
 * from the prior producer ledger for `(producer->build_system_id, producer->epoch)`,
 * capture and PQ-seal `delta[0..delta_count)` fresh recipes (up to `jobs`
 * concurrent compiles; jobs==0 defaults to 1, bounded safely), and atomically
 * replace `<tu-recipes>/<name>.jsonl` only if every kept row validates and
 * every delta row compiles, rederives v2 action root, and seals cleanly. */
bool zcl_dev_warm_tu_produce_merge(
    const struct zcl_dev_warm_tu_producer *producer,
    const struct zcl_dev_warm_tu_ledger_entry *kept, size_t kept_count,
    const struct zcl_dev_warm_tu_recipe *delta, size_t delta_count,
    unsigned jobs);

/* Prior producer ledger for (build, epoch); the caller frees the result.
 * False when the store is not canonical private, or the ledger is absent
 * or unreadable. */
bool zcl_dev_warm_tu_producer_ledger(const char *store, const uint8_t build[32],
    const char *epoch, struct zcl_dev_warm_tu_ledger *ledger);

/* Same driver ownership and recipe-identity requirements as ledger replay.
 * Reads only the private producer ledger for this build identity and epoch. */
struct zcl_dev_warm_tu_stats zcl_dev_warm_tu_seed_produced(
    const struct zcl_dev_warm_tu_producer *producer);

#endif
