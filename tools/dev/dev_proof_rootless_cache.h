/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: Rootless verifier cache and checkpoint interface. */
#ifndef ZCL_DEV_PROOF_ROOTLESS_CACHE_H
#define ZCL_DEV_PROOF_ROOTLESS_CACHE_H

#include "dev_proof.h"
#include "dev_proof_verdict_mmr.h"
#include "dev_proof_warm_tree.h"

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
