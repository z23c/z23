/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Validate review and findings before importing action-bound output. */
#include "vcs/zcode_work_review_output.h"
#include "vcs/zcode_work_output.h"
#include "vcs/vcs_object.h"
#include "crypto/sha3.h"
#include <stdlib.h>
#include <string.h>

bool vcs_zcode_work_review_output_put(struct vcs_package_store *store,
    const uint8_t action_root[32], const struct vcs_zcode_review_v1 *review,
    const uint8_t *findings, size_t findings_len, uint8_t carrier_root[32])
{
    if (!store || !action_root || !review || !findings || !carrier_root ||
        findings_len == 0 || findings_len > VCS_ZCODE_WORK_REVIEW_FINDINGS_MAX)
        return false;
    uint8_t body[VCS_ZCODE_REVIEW_WIRE_BYTES + VCS_ZCODE_WORK_REVIEW_FINDINGS_MAX];
    uint8_t findings_root[32];
    sha3_256(findings, findings_len, findings_root);
    if (memcmp(findings_root, review->findings_root, 32) != 0 ||
        vcs_zcode_review_serialize(review, body) != VCS_ZCODE_DEV_OK)
        return false;
    memcpy(body + VCS_ZCODE_REVIEW_WIRE_BYTES, findings, findings_len);
    return vcs_zcode_work_output_put(store, action_root, body,
        VCS_ZCODE_REVIEW_WIRE_BYTES + findings_len, carrier_root) ==
        VCS_ZCODE_WORK_OUTPUT_OK;
}

static bool review_import_bound(const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_review_result_v1 *result,
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *candidate,
    const uint8_t signer[32], const uint8_t proof_set[32], int64_t now)
{
    return memcmp(result->result.receipt.evidence_root, proof_set, 32) == 0 &&
        vcs_zcode_work_review_result_verify(request, result, signer) &&
        vcs_zcode_work_receipt_validate_for_candidate(task, candidate,
            &result->result.receipt, now) == VCS_ZCODE_DEV_OK &&
        memcmp(candidate->author_pubkey, signer, 32) != 0;
}

static bool review_import_content(const uint8_t *body, size_t len,
    const struct vcs_zcode_work_review_result_v1 *result,
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *candidate,
    const uint8_t signer[32], int64_t now,
    uint8_t review_root[32], uint8_t findings_root[32])
{
    struct vcs_zcode_review_v1 review;
    sha3_256(body + VCS_ZCODE_REVIEW_WIRE_BYTES,
             len - VCS_ZCODE_REVIEW_WIRE_BYTES, findings_root);
    return vcs_zcode_review_parse(body, VCS_ZCODE_REVIEW_WIRE_BYTES,
                    &review) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_review_root(&review, review_root) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_review_validate_for_candidate(task, candidate, &review, now)
            == VCS_ZCODE_DEV_OK &&
        memcmp(review_root, result->result.receipt.output_root, 32) == 0 &&
        memcmp(review.findings_root, findings_root, 32) == 0 &&
        memcmp(review.proof_set_root, result->result.receipt.evidence_root, 32) == 0 &&
        memcmp(review.reviewer_pubkey, signer, 32) == 0;
}

bool vcs_zcode_work_review_output_import(struct vcs_package_store *store,
    const char *workspace, const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_review_result_v1 *result,
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *candidate,
    const uint8_t expected_signer[32],
    const uint8_t expected_proof_set[32], int64_t now)
{
    if (!store || !workspace || !request || !result || !task || !candidate ||
        !expected_signer || !expected_proof_set ||
        !review_import_bound(request, result, task, candidate, expected_signer,
                             expected_proof_set, now)) return false;
    uint8_t *body = NULL;
    size_t len = 0;
    if (vcs_zcode_work_output_get_bounded(store, result->carrier_root,
            request->action_root, VCS_ZCODE_REVIEW_WIRE_BYTES +
                VCS_ZCODE_WORK_REVIEW_FINDINGS_MAX, &body, &len) !=
            VCS_ZCODE_WORK_OUTPUT_OK || len <= VCS_ZCODE_REVIEW_WIRE_BYTES ||
        len > request->max_output_bytes) {
        free(body);
        return false;
    }
    uint8_t review_root[32], findings_root[32];
    const size_t findings_len = len - VCS_ZCODE_REVIEW_WIRE_BYTES;
    const uint8_t *findings = body + VCS_ZCODE_REVIEW_WIRE_BYTES;
    bool valid = review_import_content(body, len, result, task, candidate,
                                       expected_signer, now, review_root, findings_root);
    if (valid)
        valid = vcs_object_put_addressed(workspace, findings_root, findings,
                                        findings_len) &&
            vcs_object_put_addressed(workspace, review_root, body,
                                     VCS_ZCODE_REVIEW_WIRE_BYTES);
    free(body);
    return valid;
}
