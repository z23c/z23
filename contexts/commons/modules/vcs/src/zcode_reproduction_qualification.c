/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: policy-bound, read-only reproduction qualification. */
#include "vcs/zcode_reproduction_qualification.h"

#include "vcs/build_artifact_manifest.h"
#include "vcs/package_build.h"
#include "vcs/package_release.h"
#include "vcs/vcs_object.h"
#include "vcs/zcode_contributor_binding.h"
#include "vcs/zcode_dev.h"
#include "vcs/zcode_reproduction_request.h"
#include "vcs/zcode_score_receipt.h"
#include "vcs/zcode_shadow_policy.h"

#include <stdlib.h>
#include <string.h>

struct qualification_identity {
    uint8_t zid[32];
    uint8_t zcl[33];
};

static bool qualification_equal(const uint8_t a[32], const uint8_t b[32])
{
    return memcmp(a, b, 32) == 0;
}

static bool qualification_load(const char *workspace, const uint8_t root[32],
                               size_t maximum, uint8_t **wire,
                               size_t *wire_len)
{
    *wire = NULL;
    *wire_len = 0;
    return workspace && vcs_object_load_raw_bounded(
        workspace, root, maximum, wire, wire_len) == 0;
}

static const struct {
    enum vcs_zcode_reproduction_qualification verdict;
    const char *name;
} qualification_verdict_names[] = {
    { VCS_ZCODE_QUALIFICATION_READY, "ready_for_shadow_attribution" },
    { VCS_ZCODE_QUALIFICATION_NULL, "null" },
    { VCS_ZCODE_QUALIFICATION_CAS, "cas_object_invalid" },
    { VCS_ZCODE_QUALIFICATION_POLICY, "policy_invalid" },
    { VCS_ZCODE_QUALIFICATION_SCORE, "score_vertical_invalid" },
    { VCS_ZCODE_QUALIFICATION_REQUEST, "request_invalid" },
    { VCS_ZCODE_QUALIFICATION_NO_RECEIPT, "no_reproduction_receipt" },
    { VCS_ZCODE_QUALIFICATION_RECEIPT, "reproduction_receipt_invalid" },
    { VCS_ZCODE_QUALIFICATION_OUTPUT_MISMATCH,
      "reproduction_output_mismatch" },
    { VCS_ZCODE_QUALIFICATION_SIGNER_NOT_APPROVED, "signer_not_approved" },
    { VCS_ZCODE_QUALIFICATION_SIGNER_NOT_DISTINCT, "signer_not_distinct" },
    { VCS_ZCODE_QUALIFICATION_APPROVAL_NOT_VALID,
      "approval_not_valid_at_receipt_time" },
    { VCS_ZCODE_QUALIFICATION_CHALLENGE_EXPIRED, "challenge_expired" },
    { VCS_ZCODE_QUALIFICATION_CONFINEMENT_INSUFFICIENT,
      "confinement_insufficient" },
    { VCS_ZCODE_QUALIFICATION_DUPLICATE, "duplicate_reproduction" },
    { VCS_ZCODE_QUALIFICATION_CONTRADICTION,
      "contradictory_reproductions" },
};

const char *vcs_zcode_reproduction_qualification_string(
    enum vcs_zcode_reproduction_qualification verdict)
{
    for (size_t i = 0; i < sizeof(qualification_verdict_names) /
                           sizeof(qualification_verdict_names[0]); i++) {
        if (qualification_verdict_names[i].verdict == verdict)
            return qualification_verdict_names[i].name;
    }
    return "unknown";
}

static enum vcs_zcode_reproduction_qualification qualification_finish(
    struct vcs_zcode_reproduction_qualification_report *out,
    enum vcs_zcode_reproduction_qualification verdict)
{
    out->verdict = verdict;
    return verdict;
}

static bool qualification_load_binding(
    const char *workspace, const uint8_t root[32], const uint8_t network[32],
    int64_t at_unix, struct qualification_identity *identity)
{
    uint8_t *wire = NULL, observed[32];
    size_t wire_len = 0;
    memset(identity, 0, sizeof(*identity));
    if (!qualification_load(workspace, root,
                            VCS_ZCODE_CONTRIBUTOR_BINDING_V2_WIRE_BYTES,
                            &wire, &wire_len))
        return false;
    bool ok = false;
    if (wire_len == VCS_ZCODE_CONTRIBUTOR_BINDING_WIRE_BYTES) {
        struct vcs_zcode_contributor_binding_v1 binding;
        ok = vcs_zcode_contributor_binding_parse(wire, wire_len, &binding) ==
                 VCS_ZCODE_BINDING_OK &&
            vcs_zcode_contributor_binding_root(&binding, observed) ==
                 VCS_ZCODE_BINDING_OK &&
            qualification_equal(observed, root) &&
            vcs_zcode_contributor_binding_verify(
                &binding, network, binding.zid_pubkey, at_unix) ==
                 VCS_ZCODE_BINDING_OK;
        if (ok) {
            memcpy(identity->zid, binding.zid_pubkey, 32);
            memcpy(identity->zcl, binding.zcl_pubkey, 33);
        }
    } else if (wire_len == VCS_ZCODE_CONTRIBUTOR_BINDING_V2_WIRE_BYTES) {
        struct vcs_zcode_contributor_binding_v2 binding;
        ok = vcs_zcode_contributor_binding_parse_v2(wire, wire_len,
                                                     &binding) ==
                 VCS_ZCODE_BINDING_OK &&
            vcs_zcode_contributor_binding_root_v2(&binding, observed) ==
                 VCS_ZCODE_BINDING_OK &&
            qualification_equal(observed, root) &&
            vcs_zcode_contributor_binding_verify_v2(
                &binding, network, binding.zid_pubkey, at_unix) ==
                 VCS_ZCODE_BINDING_OK;
        if (ok) {
            memcpy(identity->zid, binding.zid_pubkey, 32);
            memcpy(identity->zcl, binding.zcl_pubkey, 33);
        }
    }
    free(wire);
    return ok;
}

static bool qualification_load_build(
    const char *workspace, const uint8_t root[32],
    struct vcs_package_build_receipt *build)
{
    uint8_t *wire = NULL, observed[32];
    size_t wire_len = 0;
    bool ok = qualification_load(workspace, root,
                                 VCS_PACKAGE_BUILD_MAX_WIRE_BYTES,
                                 &wire, &wire_len) &&
        vcs_package_build_parse(wire, wire_len, build) ==
            VCS_PACKAGE_BUILD_OK &&
        vcs_package_build_id(build, observed) == VCS_PACKAGE_BUILD_OK &&
        qualification_equal(observed, root);
    free(wire);
    return ok;
}

static bool qualification_load_manifest(
    const char *workspace, const uint8_t root[32],
    struct vcs_build_artifact_manifest_v1 *manifest)
{
    uint8_t *wire = NULL, observed[32];
    size_t wire_len = 0;
    bool ok = qualification_load(workspace, root,
                                 VCS_BUILD_ARTIFACT_WIRE_MAX,
                                 &wire, &wire_len) &&
        vcs_build_artifact_manifest_v1_parse(wire, wire_len, manifest) &&
        vcs_build_artifact_manifest_v1_root(manifest, observed) &&
        qualification_equal(observed, root);
    free(wire);
    return ok;
}

static bool qualification_load_release(
    const char *workspace, const uint8_t root[32],
    struct vcs_package_release *release)
{
    uint8_t *wire = NULL, observed[32];
    size_t wire_len = 0;
    bool ok = qualification_load(workspace, root,
                                 VCS_PACKAGE_RELEASE_MAX_WIRE_BYTES,
                                 &wire, &wire_len) &&
        vcs_package_release_parse(wire, wire_len, release) ==
            VCS_PACKAGE_RELEASE_OK &&
        vcs_package_release_id(release, observed) ==
            VCS_PACKAGE_RELEASE_OK &&
        qualification_equal(observed, root) &&
        vcs_package_release_verify(release) == VCS_PACKAGE_RELEASE_OK;
    free(wire);
    return ok;
}

static bool qualification_arguments_valid(
    const char *workspace, const uint8_t score_receipt_root[32],
    const uint8_t policy_candidate_root[32],
    const uint8_t reproduction_request_root[32],
    const uint8_t reproduction_proof_set_root[32],
    const struct vcs_zcode_reproduction_qualification_report *out,
    int64_t now_unix)
{
    return workspace && score_receipt_root && policy_candidate_root &&
        reproduction_request_root && reproduction_proof_set_root && out &&
        now_unix > 0;
}

static bool qualification_load_score_receipt(
    const char *workspace, const uint8_t root[32],
    struct vcs_zcode_score_receipt_v1 *score)
{
    uint8_t *wire = NULL, observed[32];
    size_t wire_len = 0;
    bool ok = qualification_load(workspace, root, VCS_ZCODE_SCORE_WIRE_BYTES,
                                 &wire, &wire_len) &&
        vcs_zcode_score_receipt_parse(wire, wire_len, score) ==
            VCS_ZCODE_SCORE_OK &&
        vcs_zcode_score_receipt_id(score, observed) == VCS_ZCODE_SCORE_OK &&
        qualification_equal(observed, root);
    free(wire);
    return ok && vcs_zcode_score_receipt_verify_cas(workspace, score) ==
        VCS_ZCODE_SCORE_OK;
}

static bool qualification_load_approved_set(
    const char *workspace, struct vcs_zcode_policy_candidate_v1 *policy,
    struct vcs_zcode_approved_reproducer_set_v1 *approved);

static bool qualification_load_policy_candidate(
    const char *workspace, const uint8_t root[32],
    struct vcs_zcode_policy_candidate_v1 *policy,
    struct vcs_zcode_approved_reproducer_set_v1 *approved)
{
    uint8_t *wire = NULL, observed[32];
    size_t wire_len = 0;
    bool ok = qualification_load(workspace, root,
                                 VCS_ZCODE_POLICY_CANDIDATE_WIRE_BYTES,
                                 &wire, &wire_len) &&
        vcs_zcode_policy_candidate_parse(wire, wire_len, policy) ==
            VCS_ZCODE_SHADOW_OK &&
        vcs_zcode_policy_candidate_root(policy, observed) ==
            VCS_ZCODE_SHADOW_OK &&
        qualification_equal(observed, root);
    free(wire);
    return ok && qualification_load_approved_set(workspace, policy, approved);
}

static bool qualification_load_approved_set(
    const char *workspace, struct vcs_zcode_policy_candidate_v1 *policy,
    struct vcs_zcode_approved_reproducer_set_v1 *approved)
{
    uint8_t *wire = NULL, observed[32];
    size_t wire_len = 0;
    bool ok = qualification_load(
        workspace, policy->approved_reproducer_set_root,
        VCS_ZCODE_APPROVED_REPRODUCER_SET_MAX_WIRE_BYTES, &wire, &wire_len) &&
        vcs_zcode_approved_reproducer_set_parse(wire, wire_len, approved) ==
            VCS_ZCODE_SHADOW_OK &&
        vcs_zcode_approved_reproducer_set_root(approved, observed) ==
            VCS_ZCODE_SHADOW_OK &&
        qualification_equal(observed, policy->approved_reproducer_set_root) &&
        vcs_zcode_policy_candidate_validate_set(policy, approved) ==
            VCS_ZCODE_SHADOW_OK;
    free(wire);
    return ok;
}

static bool qualification_load_request(
    const char *workspace, const uint8_t reproduction_request_root[32],
    const uint8_t policy_candidate_root[32],
    const struct vcs_zcode_policy_candidate_v1 *policy,
    const struct vcs_zcode_score_receipt_v1 *score,
    struct vcs_zcode_reproduction_request_v1 *request)
{
    uint8_t *wire = NULL, observed[32];
    size_t wire_len = 0;
    bool ok = qualification_load(workspace, reproduction_request_root,
                                 VCS_ZCODE_REPRODUCTION_REQUEST_WIRE_BYTES,
                                 &wire, &wire_len) &&
        vcs_zcode_reproduction_request_parse(wire, wire_len, request) ==
            VCS_ZCODE_REPRODUCTION_OK &&
        vcs_zcode_reproduction_request_root(request, observed) ==
            VCS_ZCODE_REPRODUCTION_OK &&
        qualification_equal(observed, reproduction_request_root) &&
        qualification_equal(request->zc23_policy_root,
                            policy_candidate_root) &&
        qualification_equal(request->network_genesis_root,
                            policy->network_genesis_root) &&
        qualification_equal(request->task_root, score->task_root) &&
        qualification_equal(request->candidate_root, score->candidate_root) &&
        qualification_equal(request->package_root, score->package_root) &&
        qualification_equal(request->release_root, score->release_root) &&
        qualification_equal(request->recipe_root, score->recipe_root) &&
        qualification_equal(request->dependency_lock_root,
                            score->dependency_lock_root) &&
        qualification_equal(request->toolchain_capsule_root,
                            score->api_capsule_root);
    free(wire);
    return ok;
}

static enum vcs_zcode_reproduction_qualification
qualification_load_score_policy_request(
    const char *workspace, const uint8_t score_receipt_root[32],
    const uint8_t policy_candidate_root[32],
    const uint8_t reproduction_request_root[32],
    struct vcs_zcode_score_receipt_v1 *score,
    struct vcs_zcode_policy_candidate_v1 *policy,
    struct vcs_zcode_approved_reproducer_set_v1 *approved,
    struct vcs_zcode_reproduction_request_v1 *request)
{
    if (!qualification_load_score_receipt(workspace, score_receipt_root,
                                          score))
        return VCS_ZCODE_QUALIFICATION_SCORE;
    if (!qualification_load_policy_candidate(workspace, policy_candidate_root,
                                             policy, approved))
        return VCS_ZCODE_QUALIFICATION_POLICY;
    if (!qualification_load_request(workspace, reproduction_request_root,
                                    policy_candidate_root, policy, score,
                                    request))
        return VCS_ZCODE_QUALIFICATION_REQUEST;
    return VCS_ZCODE_QUALIFICATION_READY;
}

static bool qualification_load_reference(
    const char *workspace,
    const struct vcs_zcode_reproduction_request_v1 *request,
    struct vcs_package_build_receipt *reference)
{
    struct vcs_build_artifact_manifest_v1 manifest;
    return qualification_load_build(workspace, request->reference_build_root,
                                    reference) &&
        qualification_load_manifest(workspace, request->output_manifest_root,
                                    &manifest) &&
        qualification_equal(reference->package_root, request->package_root) &&
        qualification_equal(reference->recipe_root, request->recipe_root) &&
        qualification_equal(reference->lock_root,
                            request->dependency_lock_root) &&
        qualification_equal(manifest.action_sha3, request->action_root);
}

static bool qualification_load_candidate(
    const char *workspace, const struct vcs_zcode_score_receipt_v1 *score,
    struct vcs_zcode_candidate_v1 *candidate)
{
    uint8_t *wire = NULL, observed[32];
    size_t wire_len = 0;
    bool ok = qualification_load(workspace, score->candidate_root,
                                 VCS_ZCODE_CANDIDATE_WIRE_BYTES,
                                 &wire, &wire_len) &&
        vcs_zcode_candidate_parse(wire, wire_len, candidate) ==
            VCS_ZCODE_DEV_OK &&
        vcs_zcode_candidate_root(candidate, observed) == VCS_ZCODE_DEV_OK &&
        qualification_equal(observed, score->candidate_root);
    free(wire);
    return ok;
}

static bool qualification_load_proof_set(
    const char *workspace, const uint8_t root[32],
    uint8_t proof_roots[][32], size_t *proof_count)
{
    uint8_t *wire = NULL, observed[32];
    size_t wire_len = 0;
    bool ok = qualification_load(workspace, root, VCS_ZCODE_PROOF_SET_WIRE_MAX,
                                 &wire, &wire_len) &&
        vcs_zcode_proof_set_parse(wire, wire_len, proof_roots,
            VCS_ZCODE_PROOF_SET_MAX_RECEIPTS, proof_count) ==
            VCS_ZCODE_DEV_OK &&
        vcs_zcode_proof_set_root(proof_roots, *proof_count, observed) ==
            VCS_ZCODE_DEV_OK &&
        qualification_equal(observed, root);
    free(wire);
    return ok;
}

static enum vcs_zcode_reproduction_qualification
qualification_load_reproduction_inputs(
    const char *workspace, const uint8_t reproduction_proof_set_root[32],
    struct vcs_zcode_reproduction_request_v1 *request,
    struct vcs_zcode_score_receipt_v1 *score,
    struct vcs_package_build_receipt *reference,
    struct vcs_zcode_candidate_v1 *candidate,
    uint8_t proof_roots[][32], size_t *proof_count)
{
    if (!qualification_load_reference(workspace, request, reference))
        return VCS_ZCODE_QUALIFICATION_REQUEST;
    if (!qualification_load_candidate(workspace, score, candidate))
        return VCS_ZCODE_QUALIFICATION_SCORE;
    if (!qualification_load_proof_set(workspace, reproduction_proof_set_root,
                                      proof_roots, proof_count))
        return VCS_ZCODE_QUALIFICATION_SCORE;
    return VCS_ZCODE_QUALIFICATION_READY;
}

static bool qualification_load_work_receipt(
    const char *workspace, const uint8_t root[32],
    struct vcs_zcode_work_receipt_v1 *work)
{
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    bool ok = qualification_load(workspace, root,
                                 VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES,
                                 &wire, &wire_len) &&
        vcs_zcode_work_receipt_parse(wire, wire_len, work) ==
            VCS_ZCODE_DEV_OK;
    free(wire);
    return ok;
}

static bool qualification_check_work_receipt(
    struct vcs_zcode_work_receipt_v1 *work, const uint8_t proof_root[32],
    const struct vcs_zcode_reproduction_request_v1 *request,
    const struct vcs_zcode_score_receipt_v1 *score,
    const uint8_t reproduction_request_root[32])
{
    uint8_t observed[32];
    return vcs_zcode_work_receipt_id(work, observed) == VCS_ZCODE_DEV_OK &&
        qualification_equal(observed, proof_root) &&
        vcs_zcode_work_receipt_verify(work, work->signer_pubkey) ==
            VCS_ZCODE_DEV_OK &&
        work->work_kind == VCS_ZCODE_WORK_REPRODUCE &&
        qualification_equal(work->action_root, request->action_root) &&
        work->status == VCS_ZCODE_WORK_PASS && work->exit_status == 0 &&
        qualification_equal(work->task_root, request->task_root) &&
        qualification_equal(work->candidate_root, request->candidate_root) &&
        qualification_equal(work->proof_policy_root,
                            score->proof_policy_root) &&
        qualification_equal(work->toolchain_capsule_root,
                            request->toolchain_capsule_root) &&
        qualification_equal(work->input_root, reproduction_request_root) &&
        qualification_equal(work->evidence_root, request->output_manifest_root);
}

static enum vcs_zcode_reproduction_qualification
qualification_collect_reproductions(
    const char *workspace, const uint8_t reproduction_request_root[32],
    const struct vcs_zcode_reproduction_request_v1 *request,
    const struct vcs_zcode_score_receipt_v1 *score,
    uint8_t proof_roots[][32], size_t proof_count,
    struct vcs_zcode_work_receipt_v1 *reproduction_works,
    uint8_t reproduction_roots[][32], size_t *reproduction_count,
    int64_t now_unix)
{
    bool saw_reproduce = false;

    for (size_t i = 0; i < proof_count; i++) {
        struct vcs_zcode_work_receipt_v1 work;
        if (!qualification_load_work_receipt(workspace, proof_roots[i],
                                             &work))
            return VCS_ZCODE_QUALIFICATION_SCORE;
        if (work.work_kind != VCS_ZCODE_WORK_REPRODUCE &&
            !qualification_equal(work.action_root, request->action_root))
            continue;
        saw_reproduce = true;
        if (!qualification_check_work_receipt(&work, proof_roots[i], request,
                                              score, reproduction_request_root))
            return VCS_ZCODE_QUALIFICATION_RECEIPT;
        if (work.started_unix < request->created_unix ||
            work.finished_unix > request->expires_unix)
            return VCS_ZCODE_QUALIFICATION_CHALLENGE_EXPIRED;
        reproduction_works[*reproduction_count] = work;
        memcpy(reproduction_roots[*reproduction_count], proof_roots[i], 32);
        (*reproduction_count)++;
    }
    if (*reproduction_count == 0) {
        if (!saw_reproduce && now_unix >= request->expires_unix)
            return VCS_ZCODE_QUALIFICATION_CHALLENGE_EXPIRED;
        return VCS_ZCODE_QUALIFICATION_NO_RECEIPT;
    }
    return VCS_ZCODE_QUALIFICATION_READY;
}

/* READY when no two reproductions conflict, else the first conflict. */
static enum vcs_zcode_reproduction_qualification
qualification_check_reproduction_pairs(
    const struct vcs_zcode_work_receipt_v1 *works, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        for (size_t j = i + 1u; j < count; j++) {
            if (!qualification_equal(works[i].output_root,
                                     works[j].output_root))
                return VCS_ZCODE_QUALIFICATION_CONTRADICTION;
            if (qualification_equal(works[i].signer_pubkey,
                                    works[j].signer_pubkey) ||
                qualification_equal(works[i].lease_id, works[j].lease_id))
                return VCS_ZCODE_QUALIFICATION_DUPLICATE;
        }
    }
    return VCS_ZCODE_QUALIFICATION_READY;
}

static enum vcs_zcode_reproduction_qualification
qualification_check_reproducer(
    const char *workspace, struct vcs_package_build_receipt *reference,
    struct vcs_zcode_approved_reproducer_set_v1 *approved,
    struct vcs_zcode_reproduction_request_v1 *request, uint64_t epoch,
    struct vcs_zcode_work_receipt_v1 *work,
    struct vcs_zcode_approved_reproducer_entry_v1 *entry,
    struct qualification_identity *reproducer_identity,
    struct vcs_zcode_reproduction_qualification_report *out)
{
    struct vcs_package_build_receipt rebuild;
    struct vcs_reproduce_verdict reproduction;
    if (!qualification_load_build(workspace, work->output_root, &rebuild))
        return VCS_ZCODE_QUALIFICATION_OUTPUT_MISMATCH;
    if (rebuild.isolation != VCS_PACKAGE_BUILD_ISOLATION_FULL)
        return VCS_ZCODE_QUALIFICATION_CONFINEMENT_INSUFFICIENT;
    vcs_package_reproduce_compare(reference, &rebuild, &reproduction);
    out->reproduce_rule = reproduction.rule;
    if (!reproduction.reproduced)
        return VCS_ZCODE_QUALIFICATION_OUTPUT_MISMATCH;

    enum vcs_zcode_shadow_error approval =
        vcs_zcode_approved_reproducer_set_find(
            approved, work->signer_pubkey, request->action_root, epoch,
            work->finished_unix, entry);
    if (approval == VCS_ZCODE_SHADOW_NOT_FOUND ||
        approval == VCS_ZCODE_SHADOW_ACTION)
        return VCS_ZCODE_QUALIFICATION_SIGNER_NOT_APPROVED;
    if (approval != VCS_ZCODE_SHADOW_OK)
        return VCS_ZCODE_QUALIFICATION_APPROVAL_NOT_VALID;
    if (!qualification_load_binding(
            workspace, entry->contributor_binding_root,
            request->network_genesis_root, work->finished_unix,
            reproducer_identity) ||
        !qualification_equal(reproducer_identity->zid, work->signer_pubkey))
        return VCS_ZCODE_QUALIFICATION_SIGNER_NOT_APPROVED;
    return VCS_ZCODE_QUALIFICATION_READY;
}

static bool qualification_check_reproducer_distinct(
    const struct vcs_zcode_candidate_v1 *candidate,
    const struct vcs_zcode_score_receipt_v1 *score,
    const struct vcs_zcode_work_receipt_v1 *work, bool requester_known,
    const struct qualification_identity *requester_identity)
{
    return !qualification_equal(work->signer_pubkey,
                                candidate->author_pubkey) &&
        !qualification_equal(work->signer_pubkey, score->lane_signer) &&
        !(requester_known &&
          qualification_equal(work->signer_pubkey, requester_identity->zid));
}

static bool qualification_check_publisher_distinct(
    const char *workspace, const uint8_t release_root[32],
    const struct qualification_identity *reproducer_identity,
    bool *publisher_known)
{
    struct vcs_package_release release;
    *publisher_known = qualification_load_release(workspace, release_root,
                                                  &release);
    return !(*publisher_known &&
             memcmp(reproducer_identity->zcl, release.publisher_pubkey, 33) ==
                 0);
}

enum vcs_zcode_reproduction_qualification
vcs_zcode_reproduction_qualify_cas(
    const char *workspace, const uint8_t score_receipt_root[32],
    const uint8_t policy_candidate_root[32],
    const uint8_t reproduction_request_root[32],
    const uint8_t reproduction_proof_set_root[32],
    uint64_t epoch, int64_t now_unix,
    struct vcs_zcode_reproduction_qualification_report *out)
{
    enum vcs_zcode_reproduction_qualification verdict;
    if (out) memset(out, 0, sizeof(*out));
    if (!qualification_arguments_valid(workspace, score_receipt_root,
                                       policy_candidate_root,
                                       reproduction_request_root,
                                       reproduction_proof_set_root, out,
                                       now_unix))
        return out ? qualification_finish(out, VCS_ZCODE_QUALIFICATION_NULL)
                   : VCS_ZCODE_QUALIFICATION_NULL;
    out->reproduce_rule = VCS_REPRODUCE_REFERENCE_INVALID;
    /* A canonical v1 object has no physical-location attestation. */
    out->physical_independence_proven = false;

    struct vcs_zcode_score_receipt_v1 score;
    struct vcs_zcode_policy_candidate_v1 policy;
    struct vcs_zcode_approved_reproducer_set_v1 approved;
    struct vcs_zcode_reproduction_request_v1 request;
    verdict = qualification_load_score_policy_request(
        workspace, score_receipt_root, policy_candidate_root,
        reproduction_request_root, &score, &policy, &approved, &request);
    if (verdict != VCS_ZCODE_QUALIFICATION_READY)
        return qualification_finish(out, verdict);

    struct vcs_package_build_receipt reference;
    struct vcs_zcode_candidate_v1 candidate;
    uint8_t proof_roots[VCS_ZCODE_PROOF_SET_MAX_RECEIPTS][32];
    size_t proof_count = 0;
    verdict = qualification_load_reproduction_inputs(
        workspace, reproduction_proof_set_root, &request, &score, &reference,
        &candidate, proof_roots, &proof_count);
    if (verdict != VCS_ZCODE_QUALIFICATION_READY)
        return qualification_finish(out, verdict);

    struct qualification_identity requester_identity;
    bool requester_known = qualification_load_binding(
        workspace, request.requester_contributor_binding_root,
        request.network_genesis_root, request.created_unix,
        &requester_identity);
    if (!requester_known)
        return qualification_finish(out, VCS_ZCODE_QUALIFICATION_REQUEST);
    struct vcs_zcode_work_receipt_v1
        reproduction_works[VCS_ZCODE_PROOF_SET_MAX_RECEIPTS];
    uint8_t reproduction_roots[VCS_ZCODE_PROOF_SET_MAX_RECEIPTS][32];
    size_t reproduction_count = 0;

    verdict = qualification_collect_reproductions(
        workspace, reproduction_request_root, &request, &score, proof_roots,
        proof_count, reproduction_works, reproduction_roots,
        &reproduction_count, now_unix);
    if (verdict != VCS_ZCODE_QUALIFICATION_READY)
        return qualification_finish(out, verdict);
    verdict = qualification_check_reproduction_pairs(reproduction_works,
                                                     reproduction_count);
    if (verdict != VCS_ZCODE_QUALIFICATION_READY)
        return qualification_finish(out, verdict);

    for (size_t i = 0; i < reproduction_count; i++) {
        struct vcs_zcode_work_receipt_v1 *work = &reproduction_works[i];
        struct vcs_zcode_approved_reproducer_entry_v1 entry;
        struct qualification_identity reproducer_identity;
        bool publisher_known = false;

        verdict = qualification_check_reproducer(
            workspace, &reference, &approved, &request, epoch, work, &entry,
            &reproducer_identity, out);
        if (verdict != VCS_ZCODE_QUALIFICATION_READY)
            return qualification_finish(out, verdict);
        if (!qualification_check_reproducer_distinct(
                &candidate, &score, work, requester_known,
                &requester_identity))
            return qualification_finish(out,
                VCS_ZCODE_QUALIFICATION_SIGNER_NOT_DISTINCT);
        if (!qualification_check_publisher_distinct(
                workspace, request.release_root, &reproducer_identity,
                &publisher_known))
            return qualification_finish(out,
                VCS_ZCODE_QUALIFICATION_SIGNER_NOT_DISTINCT);
        out->identity_linkage_complete = publisher_known;

        out->reproduction_receipts++;
        if (i == 0) {
            memcpy(out->reproduction_receipt_root, reproduction_roots[i], 32);
            memcpy(out->reproducer_signer, work->signer_pubkey, 32);
            memcpy(out->reproducer_contributor_binding_root,
                   entry.contributor_binding_root, 32);
            memcpy(out->operator_group_root, entry.operator_group_root, 32);
        }
    }
    out->exact_reproduction_match = true;
    out->distinct_signer = true;
    out->signer_policy_approved = true;
    /* No v1 authority declares the requester/candidate/lane operator group. */
    out->declared_operator_group_distinct = false;
    out->remote_transport_used = false;
    return qualification_finish(out, VCS_ZCODE_QUALIFICATION_READY);
}

static bool repro_pq_nonzero(const uint8_t *bytes, size_t len)
{
    uint8_t bits = 0;
    for (size_t i = 0; i < len; i++) bits |= bytes[i];
    return bits != 0;
}

static bool repro_pq_target_valid(const char target[64])
{
    size_t separators = 0, component = 0;
    for (size_t i = 0; i < 64; i++) {
        unsigned char c = (unsigned char)target[i];
        if (c == 0) return component > 0 && separators >= 2;
        if (c == '-') {
            if (component == 0) return false;
            separators++;
            component = 0;
        } else {
            bool letter = c >= 'a' && c <= 'z';
            bool digit = c >= '0' && c <= '9';
            if (!(letter || digit || c == '_' || c == '.')) return false;
            component++;
        }
    }
    return false;
}

static bool repro_pq_valid(const struct zcode_repro_pq_claim *claim,
                           const struct zcode_repro_pq_policy *policy)
{
    return qualification_equal(claim->source_root,
                               policy->expected_source_root) &&
        qualification_equal(claim->recipe_lock_root,
                            policy->expected_recipe_root) &&
        repro_pq_nonzero(claim->builder_pk, sizeof(claim->builder_pk)) &&
        repro_pq_nonzero(claim->artifact_sha3, sizeof(claim->artifact_sha3)) &&
        repro_pq_target_valid(claim->target_triple);
}

/* For each claim, find earlier identities and all conflicts. Scanning all
 * claims makes conflict counts independent of input order and repetition. */
static void repro_pq_observe(const struct zcode_repro_pq_claim *claims,
    size_t count, size_t index, const struct zcode_repro_pq_policy *policy,
    struct zcode_repro_pq_verdict *out)
{
    const struct zcode_repro_pq_claim *claim = &claims[index];
    bool prior_builder = false, prior_target = false;
    bool equivocation = false, divergence = false;
    for (size_t j = 0; j < count; j++) {
        const struct zcode_repro_pq_claim *other = &claims[j];
        if (!repro_pq_valid(other, policy)) continue;
        bool builder = memcmp(claim->builder_pk, other->builder_pk, 48) == 0;
        bool target = strcmp(claim->target_triple, other->target_triple) == 0;
        prior_builder |= j < index && builder;
        prior_target |= j < index && target;
        bool different = !qualification_equal(claim->artifact_sha3,
                                              other->artifact_sha3);
        equivocation |= builder && target && different;
        divergence |= target && different;
    }
    out->distinct_builders += !prior_builder;
    out->distinct_targets += !prior_target;
    /* Equivocation may occur on a later target of the same builder. */
    if (equivocation) out->equivocating_builders = 1;
    out->divergent_targets += !prior_target && divergence;
}

bool zcode_repro_pq_evaluate(const struct zcode_repro_pq_claim *claims,
    size_t count, const struct zcode_repro_pq_policy *policy,
    struct zcode_repro_pq_verdict *out)
{
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    if (!policy || (!claims && count != 0)) return false;
    if (policy->min_distinct_builders == 0 ||
        policy->min_distinct_targets == 0) return false;
    for (size_t i = 0; i < count; i++) {
        if (!repro_pq_valid(&claims[i], policy)) continue;
        repro_pq_observe(claims, count, i, policy, out);
        if (out->equivocating_builders != 0) return true;
    }
    out->qualified = (out->divergent_targets == 0 ||
                     policy->allow_divergent_artifacts) &&
        out->distinct_builders >= policy->min_distinct_builders &&
        out->distinct_targets >= policy->min_distinct_targets;
    return true;
}
