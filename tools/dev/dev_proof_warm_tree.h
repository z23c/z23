/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: harvest and restore signed epoch object trees without hardlinks. */
#ifndef ZCL_DEV_PROOF_WARM_TREE_H
#define ZCL_DEV_PROOF_WARM_TREE_H

#include "dev_proof_warm_seal.h"

struct zcl_dev_warm_tree_stats {
    size_t harvested;
    size_t skipped;
    size_t restored;
    size_t missed;
};

struct zcl_dev_warm_tree_epoch {
    const char *dir;
    /* Make's repo-relative spelling, or NULL when Make uses dir verbatim. */
    const char *make_dir;
};

bool zcl_dev_warm_tree_compute_key(const char *epoch_id, const char *rel_obj_path,
                                  const uint8_t source_tree_sha3[32],
                                  struct zcl_dev_warm_key *out);

bool zcl_dev_warm_tree_harvest(const char *store_dir, const uint8_t sk[96],
                              struct zcl_dev_warm_tree_epoch epoch, const char *epoch_id,
                              const uint8_t source_tree_sha3[32],
                              struct zcl_dev_warm_tree_stats *stats,
                              char *why, size_t why_cap);

bool zcl_dev_warm_tree_seed(const char *store_dir, const uint8_t expected_pk[48],
                           struct zcl_dev_warm_tree_epoch epoch, const char *epoch_id,
                           const uint8_t source_tree_sha3[32],
                           const char *const *rel_obj_paths, size_t count,
                           struct zcl_dev_warm_tree_stats *stats,
                           char *why, size_t why_cap);

#endif
