/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * purpose: Parent verifier issuance, admission, and cold-test accounting. */
#ifndef ZCL_DEV_PROOF_ROOTLESS_VMMR_SKIP_H
#define ZCL_DEV_PROOF_ROOTLESS_VMMR_SKIP_H

#include "dev_proof_rootless_cache.h"

#define ZCL_DEV_VMMR_SKIP_ENV "ZCL_DEV_PROOF_VMMR_SKIP"
#define ZCL_DEV_VMMR_PARENT_DIR "parent-verifier-v1"

struct zcl_dev_rootless_vmmr_group {
    char name[ZCL_DEV_VERDICT_LEAF_GROUP_BYTES];
    uint8_t key[32];
    bool skipped;
    bool cold_only;
};

bool zcl_dev_rootless_vmmr_issue_parent_leaves(
    const struct zcl_dev_rootless_vmmr_group *groups, size_t count, bool accepted,
    bool confined, struct zcl_dev_rootless_vmmr_pin *head, char *why, size_t cap);

size_t zcl_dev_rootless_vmmr_select_skips(
    const char *source_id, struct zcl_dev_rootless_vmmr_group *groups,
    size_t count, struct zcl_dev_rootless_vmmr_pin *head, char *why, size_t cap);

/* Use a stable, parent-owned build tree through test execution and issuance.
 * The manifest contains one linked .o path per line, with a sibling .d file.
 * Closure output is valid only on success. */
bool zcl_dev_vmmr_subsystem_closure(const char *root_dir, const char *binary_rel_path,
    const char *inputs_manifest_rel_path, const uint8_t build_system_id[32],
    const uint8_t impact_policy_root[32], uint8_t out_closure_sha3[32],
    char *why, size_t why_cap);

bool zcl_dev_vmmr_subsystem_key(const char *subsystem_name, const char *group_name,
    const uint8_t subsystem_closure_sha3[32], const uint8_t impact_policy_root[32],
    uint8_t out_key[32]);

/* Batch admission preserves one cold audit per block of up to 32 hits.
 * Pass the current verified closure. Populates group keys for parent issuance. */
size_t zcl_dev_vmmr_subsystem_can_skip(const char *source_id, const char *subsystem_name,
    const uint8_t subsystem_closure_sha3[32], const uint8_t impact_policy_root[32],
    struct zcl_dev_rootless_vmmr_group *groups, size_t count,
    struct zcl_dev_rootless_vmmr_pin *head, char *why, size_t cap);

/* Only groups with independently bound inputs are eligible for issuance and reuse. */
/* Parent-owned state, populated before the test launch and accounted only
 * after the watched, confined child exits successfully. */
struct zcl_dev_rootless_vmmr_run {
    struct zcl_dev_rootless_vmmr_group *groups;
    struct zcl_dev_rootless_vmmr_pin head;
    size_t count;
    size_t reused;
    bool cold_passed;
};

void zcl_dev_rootless_vmmr_prepare(struct zcl_dev_rootless_vmmr_run *run,
    const char *source_id, const struct zcl_dev_acceptance_receipt_v1 *receipt,
    const uint8_t helper_root[32], char *selector, struct zcl_dev_proof_dimension *test,
    const char *phases);
bool zcl_dev_rootless_vmmr_account(struct zcl_dev_rootless_vmmr_run *run,
    struct zcl_dev_proof_dimension *test, const char *log, char *why, size_t cap);
void zcl_dev_rootless_vmmr_finish(struct zcl_dev_rootless_vmmr_run *run,
    bool accepted, const char *phases);

#endif
