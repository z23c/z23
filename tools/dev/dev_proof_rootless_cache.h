/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: Rootless verifier cache and checkpoint interface. */
#ifndef ZCL_DEV_PROOF_ROOTLESS_CACHE_H
#define ZCL_DEV_PROOF_ROOTLESS_CACHE_H

#include "dev_proof.h"
#include "dev_proof_verdict_mmr.h"
#include "dev_proof_warm_tree.h"
#include "devloop_action_root.h"

enum zcl_dev_warm_tu_status {
    ZCL_DEV_WARM_TU_MISS,
    ZCL_DEV_WARM_TU_HIT,
    ZCL_DEV_WARM_TU_REFUSED,
};

/* The caller owns a stable source snapshot and is the sole output writer.
 * Seal takes a successful native compile observation. Restore needs current
 * compile-only facts and a prior root as a lookup hint. Both require the
 * same cwd and split -o/-MF spellings. The -MD depfile supplies the action
 * closure even when it is omitted from restore. Restore never replaces
 * outputs. The Linux implementation uses a private local store. */
struct zcl_dev_warm_tu {
    const struct zcl_action_root_request *action;
    const uint8_t *prior_root; /* 32 bytes, restore only */
    bool install_depfile;
};

struct zcl_dev_warm_tu_stats {
    size_t hits, misses, refused;
};

#if defined(__linux__)
enum zcl_dev_warm_tu_lex_policy {
    ZCL_DEV_WARM_TU_LEX_SYSTEM = 1,
    ZCL_DEV_WARM_TU_LEX_RELOCATE = 2,
};

/* Zero-initialize once, scan complete chunks, then finish at end of input.
 * Keep the policy unchanged across all chunks of one source. */
struct zcl_dev_warm_tu_lexer {
    unsigned mode, escaped_mode, directive, include_form, policy;
    unsigned component, dots, percent_bol, continued_cr;
    size_t word_length, path_length;
    bool word_overflow, not_bol;
    char path_first;
    char word[14];
};

bool zcl_dev_warm_tu_lexer_scan(struct zcl_dev_warm_tu_lexer *state,
    const char *bytes, size_t count, unsigned policy);
bool zcl_dev_warm_tu_lexer_finish(struct zcl_dev_warm_tu_lexer *state);
#endif

enum zcl_dev_warm_tu_status zcl_dev_warm_tu_seal(const char *store,
    const uint8_t build_system_id[32], const struct zcl_compile_observation *observation,
    const struct zcl_action_root_result *compiled);
enum zcl_dev_warm_tu_status zcl_dev_warm_tu_restore(const char *store,
    const uint8_t build_system_id[32], const struct zcl_dev_warm_tu *tu);
struct zcl_dev_warm_tu_stats zcl_dev_warm_tu_restore_dir(const char *store,
    const uint8_t build_system_id[32], const struct zcl_dev_warm_tu *units, size_t count);

#define ZCL_DEV_WARM_TU_BATCH_MAX 256u

struct zcl_dev_warm_tu_seal_item {
    const struct zcl_compile_observation *observation;
    const struct zcl_action_root_result *compiled;
};

struct zcl_dev_warm_tu_seal_stats {
    size_t sealed;
    size_t skipped;
    size_t refused;
};

/* Seal up to ZCL_DEV_WARM_TU_BATCH_MAX compile observations in one pass,
 * validating store, build_system_id and disjointness once and recording
 * per-item status. Never overwrites or weakens per-TU cryptographic
 * action-root checks. Structural invalid-batch refusals (!items when
 * count > 0, count > ZCL_DEV_WARM_TU_BATCH_MAX, or invalid store/
 * build_system_id at count == 0) return refused = 1 without mutating
 * statuses_out or touching disk; bounded invalid-batch refusals return
 * refused = count without mutating statuses_out or touching disk. */
struct zcl_dev_warm_tu_seal_stats zcl_dev_warm_tu_seal_batch(
    const char *store, const uint8_t build_system_id[32],
    const struct zcl_dev_warm_tu_seal_item *items, size_t count,
    enum zcl_dev_warm_tu_status *statuses_out);

/* Same fail-closed restore semantics as zcl_dev_warm_tu_restore_dir, plus
 * optional per-TU status array and upfront refusal on invalid store,
 * build_system_id, cap, NULL units, or aliased statuses_out. Structural
 * invalid-batch refusals (!units when count > 0, count >
 * ZCL_DEV_WARM_TU_BATCH_MAX, or invalid store/build_system_id at
 * count == 0) return refused = 1 without mutating statuses_out or touching
 * disk; bounded invalid-batch refusals return refused = count without
 * mutating statuses_out or touching disk. */
struct zcl_dev_warm_tu_stats zcl_dev_warm_tu_restore_batch(
    const char *store, const uint8_t build_system_id[32],
    const struct zcl_dev_warm_tu *units, size_t count,
    enum zcl_dev_warm_tu_status *statuses_out);

struct zcl_dev_rootless_warm_epoch {
    struct zcl_dev_warm_tree_epoch tree;
    const char *id;
    const char *source_id;
    const char *source_tree;
    const struct zcl_dev_proof_build_identity_v1 *build;
};

bool zcl_dev_rootless_warm_seed(const struct zcl_dev_rootless_warm_epoch *epoch,
    const char *const *objects, size_t count, struct zcl_dev_warm_tree_stats *stats,
    char *why, size_t cap);
bool zcl_dev_rootless_warm_harvest(const struct zcl_dev_rootless_warm_epoch *epoch,
    bool accepted, struct zcl_dev_warm_tree_stats *stats, char *why, size_t cap);

struct zcl_dev_proof_rootless_policy;

/* Deterministic 32-byte per-TU warm identifier over the canonical roots of
 * a captured build identity (compiler, flags, environment, build graph).
 * The same identity yields the same value at any checkout path; a NULL
 * argument or an unsupported platform leaves the caller's buffer alone. */
bool zcl_dev_rootless_warm_build_system_id(
    const struct zcl_dev_proof_build_identity_v1 *build, uint8_t out[32]);

/* Driver-side per-TU warm seed bridge for one epoch. Derives the identifier
 * above and replays the private producer ledger recorded for `epoch_rel` in
 * `worktree` under the pinned canonical `compiler`. Fail-closed: a missing,
 * malformed or unsafe producer ledger returns zeroed stats without touching
 * any output, and a trusted ledger restores every unchanged object and
 * depfile. A TU miss is never an error: Make owns the compile fallback. */
struct zcl_dev_warm_tu_stats zcl_dev_rootless_warm_seed_tu(const char *store,
    const char *worktree, const char *epoch_rel, const char *compiler,
    const struct zcl_dev_proof_build_identity_v1 *build,
    const struct zcl_dev_proof_rootless_policy *candidate_policy);

struct dev_source_record;
struct zcl_dev_rootless_warm_proof {
    struct zcl_dev_proof_build_identity_v1 build;
    char epochs[2][65];
};

void zcl_dev_rootless_warm_bundle(struct zcl_dev_rootless_warm_proof *cache,
    const char *original, const char *generation, const struct dev_source_record *source,
    const char *phases, bool harvest);

#define ZCL_DEV_ROOTLESS_VMMR_PIN "expected-head"
struct zcl_dev_rootless_vmmr_pin {
    uint8_t root[32];
    uint32_t leaf_count;
};

bool zcl_dev_rootless_vmmr_pin_read(const char *dir, struct zcl_dev_rootless_vmmr_pin *pin,
    char *why, size_t cap);
bool zcl_dev_rootless_vmmr_pin_write(const char *dir,
    const struct zcl_dev_rootless_vmmr_pin *pin, char *why, size_t cap);
bool zcl_dev_rootless_vmmr_admit_group(const char *dir, const char *group,
    const uint8_t key[32], char *why, size_t cap);
bool zcl_dev_rootless_vmmr_record(const char *dir, const char *store, const char *log,
    size_t len, struct zcl_dev_vmmr_adopt *out, unsigned *admissible, char *why, size_t cap);

#endif
