/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Bounded, action-bound REVIEW output carried by content.v2. */
#ifndef ZCL_VCS_ZCODE_WORK_REVIEW_OUTPUT_H
#define ZCL_VCS_ZCODE_WORK_REVIEW_OUTPUT_H
#include "vcs/zcode_work_swarm.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define VCS_ZCODE_WORK_REVIEW_FINDINGS_MAX 4096u
struct vcs_package_store;
bool vcs_zcode_work_review_output_put(struct vcs_package_store *store,
    const uint8_t action_root[32], const struct vcs_zcode_review_v1 *review,
    const uint8_t *findings, size_t findings_len, uint8_t carrier_root[32]);
bool vcs_zcode_work_review_output_import(struct vcs_package_store *store,
    const char *workspace, const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_review_result_v1 *result,
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *candidate,
    const uint8_t expected_signer[32],
    const uint8_t expected_proof_set[32], int64_t now);
#endif
