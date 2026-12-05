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
