/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: Post-land trusted warm-TU harvest on accepted origin/main tips. */
#ifndef ZCL_DEV_PROOF_WARM_TU_HARVEST_H
#define ZCL_DEV_PROOF_WARM_TU_HARVEST_H

#include "dev_proof_warm_tu_index.h"
#include <stddef.h>
#include <stdint.h>

struct zcl_dev_warm_tu_harvest_report {
    size_t epochs_harvested;
    size_t tu_retained;
    size_t tu_compiled;
    uint64_t elapsed_ms;
};

/* Trusted post-land warm-TU harvest on an accepted origin/main worktree.
 * Verifies `main_worktree` HEAD == `expected_origin_main_oid` with zero dirty
 * or untracked files, verifies candidate Landlock policy disjointness against
 * `<warm_store>` and canonical compiler, seeds prior verified TUs, observes
 * Make's delta via a private 0600 ZCC_OBSERVE_LEDGER inside `<warm_store>`,
 * and seals delta TUs via zcl_dev_warm_tu_produce_merge(). The caller pins
 * `store` (ZCL_DEV_PROOF_WARM_STORE, canonical private 0700) and `state_dir`
 * (the land state root whose logs the candidate policy would grant). The
 * driver itself must be unconfined. On any refusal `why` names the code and
 * nothing is published; a published harvest is complete for every epoch. */
bool zcl_dev_warm_tu_harvest_main(
    const char *store, const char *main_worktree, const char *state_dir,
    const char *expected_origin_main_oid, unsigned jobs,
    struct zcl_dev_warm_tu_harvest_report *out, char *why, size_t why_cap);

#endif
