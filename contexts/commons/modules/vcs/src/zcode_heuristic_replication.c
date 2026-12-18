/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: bounded replication projection for heuristics, plus PQ receipts. */
#include "vcs/zcode_heuristic_replication.h"

#include "base/serialize_le.h"
#include "crypto/sha3.h"
#include "slhdsa/slhdsa.h"
#include "slhdsa/slhdsa_envelope.h"
#include "vcs/vcs_object.h"
#include "vcs/zcode_science.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static bool hr_root_nonzero(const uint8_t root[32])
{
    uint8_t any = 0;
    for (size_t i = 0; i < 32u; i++) any |= root[i];
    return any != 0;
}

static bool hr_overlaps(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (x > UINTPTR_MAX - an || y > UINTPTR_MAX - bn) return true;
    return x < y + bn && y < x + an;
}

static enum vcs_zcode_attention_error hr_snapshot_validate(
    const struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot)
{
    if (!snapshot) return VCS_ZCODE_ATTENTION_NULL;
    if (snapshot->schema_version !=
        VCS_ZCODE_HEURISTIC_REPLICATION_SNAPSHOT_VERSION)
        return VCS_ZCODE_ATTENTION_VERSION;
    if (snapshot->statement_count >
        VCS_ZCODE_HEURISTIC_REPLICATION_MAX_STATEMENTS)
        return VCS_ZCODE_ATTENTION_COUNT;
    if (!hr_root_nonzero(snapshot->local_policy_root) ||
        !hr_root_nonzero(snapshot->expected_evaluator_signer) ||
        !hr_root_nonzero(snapshot->heuristic_root) ||
        !hr_root_nonzero(snapshot->anchor_statement_root))
        return VCS_ZCODE_ATTENTION_ROOT;
    for (size_t i = 0;
         i < VCS_ZCODE_HEURISTIC_REPLICATION_MAX_STATEMENTS; i++) {
        bool active = i < snapshot->statement_count;
        if (active != hr_root_nonzero(snapshot->statement_roots[i]))
            return VCS_ZCODE_ATTENTION_ROOT;
        if (active && i != 0 &&
            memcmp(snapshot->statement_roots[i - 1u],
                   snapshot->statement_roots[i], 32) >= 0)
            return VCS_ZCODE_ATTENTION_ORDER;
    }
    return VCS_ZCODE_ATTENTION_OK;
}

static void hr_snapshot_root(
    const struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    uint8_t out[32])
{
    static const char domain[] =
        VCS_ZCODE_HEURISTIC_REPLICATION_SNAPSHOT_DOMAIN;
    uint8_t count[2];
    zcl_write_u16_le(count, snapshot->statement_count);
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, snapshot->local_policy_root, 32);
    sha3_256_write(&sha, snapshot->expected_evaluator_signer, 32);
    sha3_256_write(&sha, snapshot->heuristic_root, 32);
    sha3_256_write(&sha, snapshot->anchor_statement_root, 32);
    sha3_256_write(&sha, count, sizeof(count));
    for (size_t i = 0; i < snapshot->statement_count; i++)
        sha3_256_write(&sha, snapshot->statement_roots[i], 32);
    sha3_256_finalize(&sha, out);
}

static bool hr_load(const char *workspace, const uint8_t root[32],
                    size_t maximum, uint8_t **wire, size_t *wire_len)
{
    *wire = NULL;
    *wire_len = 0;
    return vcs_object_load_raw_readonly_bounded(
        workspace, root, maximum, wire, wire_len) == 0;
}

#define HR_LOADER(name_, type_, bytes_, parse_, root_)                       \
static bool name_(const char *workspace, const uint8_t expected[32],          \
                  struct type_ *out)                                         \
{                                                                            \
    uint8_t *wire = NULL, checked[32];                                        \
    size_t wire_len = 0;                                                      \
    bool ok = hr_load(workspace, expected, bytes_, &wire, &wire_len) &&       \
        wire_len == bytes_ &&                                                 \
        parse_(wire, wire_len, out) == 0 &&                                   \
        root_(out, checked) == 0 && memcmp(checked, expected, 32) == 0;       \
    free(wire);                                                               \
    if (!ok) memset(out, 0, sizeof(*out));                                    \
    return ok;                                                                \
}

HR_LOADER(hr_study_load, vcs_zcode_study_spec_v1,
          VCS_ZCODE_STUDY_SPEC_WIRE_BYTES, vcs_zcode_study_spec_parse,
          vcs_zcode_study_spec_root)
HR_LOADER(hr_task_load, vcs_zcode_task_v1, VCS_ZCODE_TASK_WIRE_BYTES,
          vcs_zcode_task_parse, vcs_zcode_task_root)
HR_LOADER(hr_candidate_load, vcs_zcode_candidate_v1,
          VCS_ZCODE_CANDIDATE_WIRE_BYTES, vcs_zcode_candidate_parse,
          vcs_zcode_candidate_root)
HR_LOADER(hr_result_load, vcs_zcode_benchmark_result_v1,
          VCS_ZCODE_BENCHMARK_RESULT_WIRE_BYTES,
          vcs_zcode_benchmark_result_parse, vcs_zcode_benchmark_result_root)
HR_LOADER(hr_reproduction_load, vcs_zcode_reproduction_v1,
          VCS_ZCODE_REPRODUCTION_WIRE_BYTES, vcs_zcode_reproduction_parse,
          vcs_zcode_reproduction_root)

static bool hr_statement_load(
    const char *workspace, const uint8_t expected[32],
    struct vcs_zcode_science_statement_v1 *out)
{
    uint8_t *wire = NULL, checked[32];
    size_t wire_len = 0;
    bool ok = hr_load(workspace, expected,
            VCS_ZCODE_SCIENCE_STATEMENT_WIRE_BYTES, &wire, &wire_len) &&
        wire_len == VCS_ZCODE_SCIENCE_STATEMENT_WIRE_BYTES &&
        vcs_zcode_science_statement_parse(wire, wire_len, out) ==
            VCS_ZCODE_SCIENCE_OK &&
        vcs_zcode_science_statement_root(out, checked) ==
            VCS_ZCODE_SCIENCE_OK &&
        memcmp(checked, expected, 32) == 0 &&
        vcs_zcode_science_statement_verify(out, out->signer_pubkey) ==
            VCS_ZCODE_SCIENCE_OK;
    free(wire);
    if (!ok) memset(out, 0, sizeof(*out));
    return ok;
}

static bool hr_relations_load(
    const char *workspace,
    const struct vcs_zcode_science_statement_v1 *statement,
    struct vcs_zcode_science_relation_set_v1 *out)
{
    uint8_t *wire = NULL, checked[32];
    size_t wire_len = 0;
    bool ok = hr_load(workspace, statement->relations_root,
            VCS_ZCODE_SCIENCE_RELATION_SET_MAX_WIRE_BYTES,
            &wire, &wire_len) &&
        vcs_zcode_science_relation_set_parse(wire, wire_len, out) ==
            VCS_ZCODE_SCIENCE_OK &&
        vcs_zcode_science_relation_set_root(out, checked) ==
            VCS_ZCODE_SCIENCE_OK &&
        memcmp(checked, statement->relations_root, 32) == 0 &&
        vcs_zcode_science_statement_validate_relations(statement, out) ==
            VCS_ZCODE_SCIENCE_OK;
    free(wire);
    if (!ok) memset(out, 0, sizeof(*out));
    return ok;
}

static bool hr_base_bindings(
    const struct vcs_zcode_heuristic_v1 *heuristic,
    const struct vcs_zcode_study_spec_v1 *study,
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_benchmark_result_v1 *original,
    const uint8_t study_root[32], const uint8_t task_root[32])
{
    return memcmp(original->study_root, study_root, 32) == 0 &&
        memcmp(original->task_root, task_root, 32) == 0 &&
        memcmp(task->goal_root, study_root, 32) == 0 &&
        memcmp(study->source_root, task->source_root, 32) == 0 &&
        memcmp(study->source_root, heuristic->source_root, 32) == 0 &&
        memcmp(study->dependency_lock_root,
               task->dependency_lock_root, 32) == 0 &&
        memcmp(study->toolchain_capsule_root,
               task->toolchain_capsule_root, 32) == 0 &&
        memcmp(study->preregistration_policy_root,
               heuristic->preregistration_root, 32) == 0;
}

static bool hr_seen(const uint8_t roots[][32], size_t count,
                    const uint8_t root[32])
{
    for (size_t i = 0; i < count; i++)
        if (memcmp(roots[i], root, 32) == 0) return true;
    return false;
}

static bool hr_replication_check_statement(
    const char *workspace, const uint8_t statement_root[32],
    const uint8_t heuristic_root[32], const uint8_t anchor_root[32],
    const uint8_t evaluator[32], const uint8_t original_root[32],
    struct vcs_zcode_science_statement_v1 *statement)
{
    struct vcs_zcode_science_relation_set_v1 relations;
    if (!hr_statement_load(workspace, statement_root, statement) ||
        !hr_relations_load(workspace, statement, &relations) ||
        statement->profile != VCS_ZCODE_SCIENCE_PROFILE_REPLICATION ||
        statement->relation_count != 1 || relations.row_count != 1 ||
        relations.rows[0].type != VCS_ZCODE_SCIENCE_RELATION_SUPPORT ||
        memcmp(relations.rows[0].statement_root, anchor_root, 32) != 0 ||
        memcmp(statement->subject_root, heuristic_root, 32) != 0 ||
        memcmp(statement->input_root, original_root, 32) != 0 ||
        memcmp(statement->signer_pubkey, evaluator, 32) == 0)
        return false;
    return true;
}

static bool hr_replication_load_unseen_evidence(
    const char *workspace,
    const struct vcs_zcode_science_statement_v1 *statement,
    uint8_t signers[][32], uint8_t reproduction_roots[][32],
    uint8_t result_roots[][32], size_t used,
    struct vcs_zcode_reproduction_v1 *reproduction,
    struct vcs_zcode_benchmark_result_v1 *reproduced)
{
    if (hr_seen(signers, used, statement->signer_pubkey) ||
        hr_seen(reproduction_roots, used, statement->predicate_body_root) ||
        hr_seen(result_roots, used, statement->provenance_root) ||
        !hr_reproduction_load(workspace, statement->predicate_body_root,
                              reproduction) ||
        !hr_result_load(workspace, statement->provenance_root, reproduced))
        return false;
    return true;
}

static bool hr_replication_check_reproduction(
    const struct vcs_zcode_science_statement_v1 *statement,
    const struct vcs_zcode_reproduction_v1 *reproduction,
    const uint8_t study_root[32], const uint8_t original_root[32],
    const uint8_t expected_comparison_policy_root[32])
{
    if (memcmp(reproduction->reproducer_pubkey,
               statement->signer_pubkey, 32) != 0 ||
        memcmp(reproduction->study_root, study_root, 32) != 0 ||
        memcmp(reproduction->original_result_root, original_root, 32) != 0 ||
        memcmp(reproduction->reproduced_result_root,
               statement->provenance_root, 32) != 0 ||
        memcmp(reproduction->comparison_policy_root,
               statement->activity_root, 32) != 0 ||
        memcmp(reproduction->comparison_policy_root,
               expected_comparison_policy_root, 32) != 0 ||
        reproduction->created_unix != statement->observed_unix)
        return false;
    return true;
}

static bool hr_replication_check_results(
    const struct vcs_zcode_study_spec_v1 *study,
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *candidate,
    const struct vcs_build_action_v1 *action,
    const struct vcs_zcode_benchmark_result_v1 *original,
    const struct vcs_zcode_benchmark_result_v1 *reproduced,
    const struct vcs_zcode_reproduction_v1 *reproduction, int64_t now_unix)
{
    if (vcs_zcode_benchmark_result_validate_for_study(
            study, task, candidate, action, reproduced, now_unix) !=
                VCS_ZCODE_SCIENCE_OK ||
        vcs_zcode_reproduction_validate_for_results(
            study, original, reproduced, reproduction, now_unix) !=
                VCS_ZCODE_SCIENCE_OK)
        return false;
    return true;
}

static bool hr_replication_check_verdict(
    const struct vcs_zcode_benchmark_result_v1 *reproduced,
    const struct vcs_zcode_reproduction_v1 *reproduction)
{
    if ((reproduced->status == VCS_ZCODE_BENCHMARK_NEGATIVE_RESULT &&
         reproduction->verdict != VCS_ZCODE_REPRODUCTION_CONTRADICTED) ||
        ((reproduced->status == VCS_ZCODE_BENCHMARK_NULL_RESULT ||
          reproduced->status == VCS_ZCODE_BENCHMARK_EXECUTION_FAILED) &&
         reproduction->verdict != VCS_ZCODE_REPRODUCTION_INCONCLUSIVE))
        return false;
    return true;
}

static bool hr_replication_record_row(
    const struct vcs_zcode_science_statement_v1 *statement,
    const struct vcs_zcode_reproduction_v1 *reproduction,
    uint8_t signers[][32], uint8_t reproduction_roots[][32],
    uint8_t result_roots[][32], size_t used, uint8_t *verdict)
{
    memcpy(signers[used], statement->signer_pubkey, 32);
    memcpy(reproduction_roots[used], statement->predicate_body_root, 32);
    memcpy(result_roots[used], statement->provenance_root, 32);
    *verdict = reproduction->verdict;
    return true;
}

static bool hr_replication_row(
    const char *workspace, const uint8_t statement_root[32],
    const uint8_t heuristic_root[32], const uint8_t anchor_root[32],
    const uint8_t evaluator[32], const uint8_t study_root[32],
    const uint8_t original_root[32],
    const uint8_t expected_comparison_policy_root[32],
    const struct vcs_zcode_study_spec_v1 *study,
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *candidate,
    const struct vcs_build_action_v1 *action,
    const struct vcs_zcode_benchmark_result_v1 *original,
    int64_t now_unix, uint8_t signers[][32],
    uint8_t reproduction_roots[][32], uint8_t result_roots[][32], size_t used,
    uint8_t *verdict)
{
    struct vcs_zcode_science_statement_v1 statement;
    struct vcs_zcode_reproduction_v1 reproduction;
    struct vcs_zcode_benchmark_result_v1 reproduced;
    return hr_replication_check_statement(
            workspace, statement_root, heuristic_root, anchor_root,
            evaluator, original_root, &statement) &&
        hr_replication_load_unseen_evidence(
            workspace, &statement, signers, reproduction_roots,
            result_roots, used, &reproduction, &reproduced) &&
        hr_replication_check_reproduction(
            &statement, &reproduction, study_root, original_root,
            expected_comparison_policy_root) &&
        hr_replication_check_results(
            study, task, candidate, action, original, &reproduced,
            &reproduction, now_unix) &&
        hr_replication_check_verdict(&reproduced, &reproduction) &&
        hr_replication_record_row(
            &statement, &reproduction, signers, reproduction_roots,
            result_roots, used, verdict);
}

static enum vcs_zcode_attention_error hr_replication_check_inputs(
    const char *workspace, const struct vcs_zcode_heuristic_v1 *heuristic,
    const struct vcs_build_action_v1 *action,
    const struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_replication_report *report)
{
    if (!workspace || !heuristic || !action || !snapshot || !report)
        return VCS_ZCODE_ATTENTION_NULL;
    size_t workspace_bytes = strlen(workspace) + 1u;
    if (hr_overlaps(report, sizeof(*report), workspace, workspace_bytes) ||
        hr_overlaps(report, sizeof(*report), heuristic, sizeof(*heuristic)) ||
        hr_overlaps(report, sizeof(*report), action, sizeof(*action)) ||
        hr_overlaps(report, sizeof(*report), snapshot, sizeof(*snapshot)))
        return VCS_ZCODE_ATTENTION_ALIAS;
    return hr_snapshot_validate(snapshot);
}

static enum vcs_zcode_attention_error hr_replication_load_anchor(
    const char *workspace,
    const struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    const uint8_t heuristic_root[32],
    struct vcs_zcode_science_statement_v1 *anchor)
{
    struct vcs_zcode_science_relation_set_v1 anchor_relations;
    if (!hr_statement_load(workspace, snapshot->anchor_statement_root,
                           anchor) ||
        memcmp(anchor->signer_pubkey,
               snapshot->expected_evaluator_signer, 32) != 0 ||
        anchor->profile != VCS_ZCODE_SCIENCE_PROFILE_RESULT ||
        memcmp(anchor->subject_root, heuristic_root, 32) != 0 ||
        !hr_relations_load(workspace, anchor, &anchor_relations) ||
        anchor_relations.row_count != 0)
        return VCS_ZCODE_ATTENTION_EVIDENCE;
    return VCS_ZCODE_ATTENTION_OK;
}

static enum vcs_zcode_attention_error hr_replication_load_original_evidence(
    const char *workspace, const struct vcs_zcode_heuristic_v1 *heuristic,
    const struct vcs_zcode_science_statement_v1 *anchor,
    const struct vcs_build_action_v1 *action, int64_t now_unix,
    struct vcs_zcode_study_spec_v1 *study, struct vcs_zcode_task_v1 *task,
    struct vcs_zcode_candidate_v1 *candidate,
    struct vcs_zcode_benchmark_result_v1 *original)
{
    if (!hr_study_load(workspace, heuristic->study_root, study) ||
        !hr_task_load(workspace, heuristic->task_root, task) ||
        !hr_result_load(workspace, anchor->provenance_root, original) ||
        !hr_candidate_load(workspace, original->candidate_root, candidate) ||
        !hr_base_bindings(heuristic, study, task, original,
                          heuristic->study_root, heuristic->task_root) ||
        vcs_zcode_benchmark_result_validate_for_study(
            study, task, candidate, action, original, now_unix) !=
                VCS_ZCODE_SCIENCE_OK ||
        original->status != VCS_ZCODE_BENCHMARK_OBSERVED)
        return VCS_ZCODE_ATTENTION_EVIDENCE;
    return VCS_ZCODE_ATTENTION_OK;
}

static enum vcs_zcode_attention_error hr_replication_count_verdict(
    struct vcs_zcode_heuristic_replication_report *result, uint8_t verdict)
{
    result->validated_count++;
    if (verdict == VCS_ZCODE_REPRODUCTION_REPLICATED)
        result->replicated_count++;
    else if (verdict == VCS_ZCODE_REPRODUCTION_CONTRADICTED)
        result->contradicted_count++;
    else if (verdict == VCS_ZCODE_REPRODUCTION_INCONCLUSIVE)
        result->inconclusive_count++;
    else
        return VCS_ZCODE_ATTENTION_EVIDENCE;
    return VCS_ZCODE_ATTENTION_OK;
}

static void hr_replication_set_reason(
    struct vcs_zcode_heuristic_replication_report *result)
{
    if (result->contradicted_count != 0)
        result->reason = VCS_ZCODE_HEURISTIC_REPLICATION_REASON_CONTRADICTED;
    else if (result->replicated_count >= result->required_reproductions) {
        result->qualified = true;
        result->reason = VCS_ZCODE_HEURISTIC_REPLICATION_REASON_NONE;
    } else if (result->inconclusive_count != 0)
        result->reason = VCS_ZCODE_HEURISTIC_REPLICATION_REASON_INCONCLUSIVE;
    else
        result->reason =
            VCS_ZCODE_HEURISTIC_REPLICATION_REASON_BELOW_THRESHOLD;
}

enum vcs_zcode_attention_error vcs_zcode_heuristic_replication_fold(
    const char *workspace, const struct vcs_zcode_heuristic_v1 *heuristic,
    const struct vcs_build_action_v1 *action,
    const struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    int64_t now_unix, struct vcs_zcode_heuristic_replication_report *report)
{
    enum vcs_zcode_attention_error error = hr_replication_check_inputs(
        workspace, heuristic, action, snapshot, report);
    if (error != VCS_ZCODE_ATTENTION_OK) return error;
    if (now_unix <= 0 ||
        vcs_zcode_heuristic_validate(heuristic) != VCS_ZCODE_ATTENTION_OK)
        return VCS_ZCODE_ATTENTION_EVIDENCE;

    uint8_t heuristic_root[32];
    if (vcs_zcode_heuristic_root(heuristic, heuristic_root) !=
            VCS_ZCODE_ATTENTION_OK ||
        memcmp(heuristic_root, snapshot->heuristic_root, 32) != 0)
        return VCS_ZCODE_ATTENTION_BINDING;

    struct vcs_zcode_science_statement_v1 anchor;
    struct vcs_zcode_study_spec_v1 study;
    struct vcs_zcode_task_v1 task;
    struct vcs_zcode_candidate_v1 candidate;
    struct vcs_zcode_benchmark_result_v1 original;
    error = hr_replication_load_anchor(workspace, snapshot, heuristic_root,
                                       &anchor);
    if (error != VCS_ZCODE_ATTENTION_OK) return error;
    error = hr_replication_load_original_evidence(
        workspace, heuristic, &anchor, action, now_unix, &study, &task,
        &candidate, &original);
    if (error != VCS_ZCODE_ATTENTION_OK) return error;

    struct vcs_zcode_heuristic_replication_report result = {0};
    result.complete = true;
    result.required_reproductions = study.required_reproductions;
    memcpy(result.study_root, heuristic->study_root, 32);
    memcpy(result.original_result_root, anchor.provenance_root, 32);
    hr_snapshot_root(snapshot, result.snapshot_root);

    uint8_t signers[VCS_ZCODE_HEURISTIC_REPLICATION_MAX_STATEMENTS][32] = {{0}};
    uint8_t reproduction_roots
        [VCS_ZCODE_HEURISTIC_REPLICATION_MAX_STATEMENTS][32] = {{0}};
    uint8_t result_roots
        [VCS_ZCODE_HEURISTIC_REPLICATION_MAX_STATEMENTS][32] = {{0}};
    for (size_t i = 0; i < snapshot->statement_count; i++) {
        uint8_t verdict = 0;
        if (!hr_replication_row(
                workspace, snapshot->statement_roots[i], heuristic_root,
                snapshot->anchor_statement_root,
                snapshot->expected_evaluator_signer, heuristic->study_root,
                anchor.provenance_root, heuristic->preregistration_root,
                &study, &task, &candidate, action, &original, now_unix,
                signers, reproduction_roots, result_roots, i, &verdict))
            return VCS_ZCODE_ATTENTION_EVIDENCE;
        error = hr_replication_count_verdict(&result, verdict);
        if (error != VCS_ZCODE_ATTENTION_OK) return error;
    }
    hr_replication_set_reason(&result);
    *report = result;
    return VCS_ZCODE_ATTENTION_OK;
}

/* ── Signed replication receipt, pq.v1 ───────────────────────────────── */

enum {
    HR_PQ_MAGIC = ZCODE_HEURISTIC_REPLICATION_PQ_MAGIC_BYTES,
    HR_PQ_ROOT = ZCODE_HEURISTIC_REPLICATION_PQ_ROOT_BYTES,
    HR_PQ_PK = ZCODE_HEURISTIC_REPLICATION_PQ_PK_BYTES,
    HR_PQ_SK = ZCODE_HEURISTIC_REPLICATION_PQ_SK_BYTES,
    HR_PQ_SIG = ZCODE_HEURISTIC_REPLICATION_PQ_SIG_BYTES,
    HR_PQ_TARGET = ZCODE_HEURISTIC_REPLICATION_PQ_TARGET_BYTES,
    HR_PQ_BODY = ZCODE_HEURISTIC_REPLICATION_PQ_BODY_BYTES,
    HR_PQ_WIRE = ZCODE_HEURISTIC_REPLICATION_PQ_WIRE_BYTES,
    HR_PQ_VERSION = HR_PQ_MAGIC,
    HR_PQ_ALG = HR_PQ_VERSION + 1u,
    HR_PQ_HEURISTIC_ROOT = HR_PQ_ALG + 1u,
    HR_PQ_BASELINE_ROOT = HR_PQ_HEURISTIC_ROOT + HR_PQ_ROOT,
    HR_PQ_DATASET_ROOT = HR_PQ_BASELINE_ROOT + HR_PQ_ROOT,
    HR_PQ_REPLICATOR_PK = HR_PQ_DATASET_ROOT + HR_PQ_ROOT,
    HR_PQ_AUTHOR_PK = HR_PQ_REPLICATOR_PK + HR_PQ_PK,
    HR_PQ_REPLICATED_AT = HR_PQ_AUTHOR_PK + HR_PQ_PK,
    HR_PQ_SAMPLE_COUNT = HR_PQ_REPLICATED_AT + 8u,
    HR_PQ_DELTA_BPS = HR_PQ_SAMPLE_COUNT + 8u,
    HR_PQ_FLAGS = HR_PQ_DELTA_BPS + 4u,
    HR_PQ_TARGET_TRIPLE = HR_PQ_FLAGS + 4u,
    HR_PQ_SIGNATURE = HR_PQ_TARGET_TRIPLE + HR_PQ_TARGET
};

_Static_assert(
    ZCODE_HEURISTIC_REPLICATION_PQ_PK_BYTES ==
        ZCL_SLHDSA_SHAKE_192S_PUBLIC_KEY_SIZE &&
    ZCODE_HEURISTIC_REPLICATION_PQ_SK_BYTES ==
        ZCL_SLHDSA_SHAKE_192S_SECRET_KEY_SIZE &&
    ZCODE_HEURISTIC_REPLICATION_PQ_SIG_BYTES ==
        ZCL_SLHDSA_SHAKE_192S_SIGNATURE_SIZE &&
    ZCODE_HEURISTIC_REPLICATION_PQ_ALG == ZCL_SLHDSA_ENV_SHAKE_192S,
    "heuristic replication pq.v1 sizes are SLH-DSA-SHAKE-192s");
_Static_assert(HR_PQ_BODY == 289u && HR_PQ_SIGNATURE == HR_PQ_BODY &&
                   HR_PQ_WIRE == 16513u,
               "heuristic replication pq.v1 wire offsets");
_Static_assert(
    offsetof(struct zcode_heuristic_replication_pq, signature) == 280u &&
        sizeof(struct zcode_heuristic_replication_pq) == 280u + HR_PQ_SIG,
    "heuristic replication pq.v1 struct layout");

static bool hr_pq_target_byte(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '_' || c == '-';
}

/* No leading, trailing or doubled hyphen, so no segment is empty. */
static bool hr_pq_segments_nonempty(const char *triple, const char *end)
{
    for (const char *p = triple; p < end; p++)
        if (*p == '-' && (p == triple || p + 1 == end || p[-1] == '-'))
            return false;
    return true;
}

/* 1..63 bytes of [a-z0-9_-], then NUL and a zero tail up to the end. */
static bool hr_pq_target_valid(const char triple[HR_PQ_TARGET])
{
    const char *end = memchr(triple, 0, HR_PQ_TARGET);
    if (!end || end == triple) return false;
    for (const char *p = triple; p < end; p++)
        if (!hr_pq_target_byte(*p)) return false;
    for (const char *p = end; p < triple + HR_PQ_TARGET; p++)
        if (*p != 0) return false;
    return hr_pq_segments_nonempty(triple, end);
}

/* Both keys non-zero, and a replicator who is somebody other than the
 * author: only an independent replay is evidence. */
static enum zcode_heuristic_replication_pq_error hr_pq_keys_check(
    const struct zcode_heuristic_replication_pq *receipt)
{
    uint8_t replicator = 0, author = 0;
    for (size_t i = 0; i < HR_PQ_PK; i++) {
        replicator |= receipt->replicator_pk[i];
        author |= receipt->author_pk[i];
    }
    if (replicator == 0 || author == 0)
        return ZCODE_HEURISTIC_REPLICATION_PQ_KEY_ERROR;
    return memcmp(receipt->replicator_pk, receipt->author_pk, HR_PQ_PK) == 0
        ? ZCODE_HEURISTIC_REPLICATION_PQ_SELF_REPLICATION_ERROR
        : ZCODE_HEURISTIC_REPLICATION_PQ_OK;
}

/* One rule set serves both directions: sign never emits a receipt that
 * verify refuses, and verify accepts nothing sign would refuse. */
static enum zcode_heuristic_replication_pq_error hr_pq_fields_check(
    const struct zcode_heuristic_replication_pq *receipt)
{
    if (!hr_root_nonzero(receipt->heuristic_root) ||
        !hr_root_nonzero(receipt->baseline_root) ||
        !hr_root_nonzero(receipt->dataset_root))
        return ZCODE_HEURISTIC_REPLICATION_PQ_ROOT_ERROR;
    enum zcode_heuristic_replication_pq_error error =
        hr_pq_keys_check(receipt);
    if (error != ZCODE_HEURISTIC_REPLICATION_PQ_OK) return error;
    if (receipt->replicated_at_unix <= 0)
        return ZCODE_HEURISTIC_REPLICATION_PQ_TIME_ERROR;
    if (receipt->sample_count == 0)
        return ZCODE_HEURISTIC_REPLICATION_PQ_SAMPLE_ERROR;
    if (receipt->delta_bps < ZCODE_HEURISTIC_REPLICATION_PQ_DELTA_BPS_MIN ||
        receipt->delta_bps > ZCODE_HEURISTIC_REPLICATION_PQ_DELTA_BPS_MAX)
        return ZCODE_HEURISTIC_REPLICATION_PQ_DELTA_ERROR;
    if (receipt->replication_flags &
        ~(uint32_t)ZCODE_HEURISTIC_REPLICATION_PQ_KNOWN_FLAGS)
        return ZCODE_HEURISTIC_REPLICATION_PQ_FLAG_ERROR;
    return hr_pq_target_valid(receipt->target_triple)
        ? ZCODE_HEURISTIC_REPLICATION_PQ_OK
        : ZCODE_HEURISTIC_REPLICATION_PQ_TARGET_ERROR;
}

static void hr_pq_body_encode(uint8_t body[HR_PQ_BODY],
    const struct zcode_heuristic_replication_pq *receipt)
{
    memset(body, 0, HR_PQ_BODY);
    memcpy(body, ZCODE_HEURISTIC_REPLICATION_PQ_MAGIC, HR_PQ_MAGIC);
    body[HR_PQ_VERSION] = ZCODE_HEURISTIC_REPLICATION_PQ_VERSION;
    body[HR_PQ_ALG] = ZCODE_HEURISTIC_REPLICATION_PQ_ALG;
    memcpy(body + HR_PQ_HEURISTIC_ROOT, receipt->heuristic_root, HR_PQ_ROOT);
    memcpy(body + HR_PQ_BASELINE_ROOT, receipt->baseline_root, HR_PQ_ROOT);
    memcpy(body + HR_PQ_DATASET_ROOT, receipt->dataset_root, HR_PQ_ROOT);
    memcpy(body + HR_PQ_REPLICATOR_PK, receipt->replicator_pk, HR_PQ_PK);
    memcpy(body + HR_PQ_AUTHOR_PK, receipt->author_pk, HR_PQ_PK);
    zcl_write_i64_le(body + HR_PQ_REPLICATED_AT, receipt->replicated_at_unix);
    zcl_write_u64_le(body + HR_PQ_SAMPLE_COUNT, receipt->sample_count);
    zcl_write_i32_le(body + HR_PQ_DELTA_BPS, receipt->delta_bps);
    zcl_write_u32_le(body + HR_PQ_FLAGS, receipt->replication_flags);
    memcpy(body + HR_PQ_TARGET_TRIPLE, receipt->target_triple, HR_PQ_TARGET);
}

/* The caller zeroed receipt; its signature is copied only once it verifies. */
static void hr_pq_body_decode(struct zcode_heuristic_replication_pq *receipt,
                              const uint8_t *body)
{
    memcpy(receipt->heuristic_root, body + HR_PQ_HEURISTIC_ROOT, HR_PQ_ROOT);
    memcpy(receipt->baseline_root, body + HR_PQ_BASELINE_ROOT, HR_PQ_ROOT);
    memcpy(receipt->dataset_root, body + HR_PQ_DATASET_ROOT, HR_PQ_ROOT);
    memcpy(receipt->replicator_pk, body + HR_PQ_REPLICATOR_PK, HR_PQ_PK);
    memcpy(receipt->author_pk, body + HR_PQ_AUTHOR_PK, HR_PQ_PK);
    receipt->replicated_at_unix =
        zcl_read_i64_le(body + HR_PQ_REPLICATED_AT);
    receipt->sample_count = zcl_read_u64_le(body + HR_PQ_SAMPLE_COUNT);
    receipt->delta_bps = zcl_read_i32_le(body + HR_PQ_DELTA_BPS);
    receipt->replication_flags = zcl_read_u32_le(body + HR_PQ_FLAGS);
    memcpy(receipt->target_triple, body + HR_PQ_TARGET_TRIPLE, HR_PQ_TARGET);
}

static enum zcode_heuristic_replication_pq_error hr_pq_header_check(
    const uint8_t *wire, size_t wire_len)
{
    if (wire_len != HR_PQ_WIRE ||
        memcmp(wire, ZCODE_HEURISTIC_REPLICATION_PQ_MAGIC, HR_PQ_MAGIC) != 0)
        return ZCODE_HEURISTIC_REPLICATION_PQ_WIRE_ERROR;
    if (wire[HR_PQ_VERSION] != ZCODE_HEURISTIC_REPLICATION_PQ_VERSION)
        return ZCODE_HEURISTIC_REPLICATION_PQ_VERSION_ERROR;
    return wire[HR_PQ_ALG] == ZCODE_HEURISTIC_REPLICATION_PQ_ALG
        ? ZCODE_HEURISTIC_REPLICATION_PQ_OK
        : ZCODE_HEURISTIC_REPLICATION_PQ_ALG_ERROR;
}

/* Every pair among the five sign spans, over the whole of out_cap. */
static bool hr_pq_sign_aliases(
    const struct zcode_heuristic_replication_pq *receipt,
    const uint8_t *replicator_pk, const uint8_t *replicator_sk,
    const uint8_t *out, size_t out_cap, const size_t *out_len)
{
    return hr_overlaps(receipt, sizeof *receipt, replicator_pk, HR_PQ_PK) ||
           hr_overlaps(receipt, sizeof *receipt, replicator_sk, HR_PQ_SK) ||
           hr_overlaps(receipt, sizeof *receipt, out, out_cap) ||
           hr_overlaps(receipt, sizeof *receipt, out_len, sizeof *out_len) ||
           hr_overlaps(replicator_pk, HR_PQ_PK, replicator_sk, HR_PQ_SK) ||
           hr_overlaps(replicator_pk, HR_PQ_PK, out, out_cap) ||
           hr_overlaps(replicator_pk, HR_PQ_PK, out_len, sizeof *out_len) ||
           hr_overlaps(replicator_sk, HR_PQ_SK, out, out_cap) ||
           hr_overlaps(replicator_sk, HR_PQ_SK, out_len, sizeof *out_len) ||
           hr_overlaps(out, out_cap, out_len, sizeof *out_len);
}

/* A NULL pin and a NULL out are empty spans and share nothing. */
static bool hr_pq_verify_aliases(const uint8_t *wire, size_t wire_len,
    const uint8_t *pinned,
    const struct zcode_heuristic_replication_pq *out)
{
    return hr_overlaps(wire, wire_len, pinned, pinned ? HR_PQ_PK : 0u) ||
           hr_overlaps(wire, wire_len, out, out ? sizeof *out : 0u) ||
           hr_overlaps(pinned, pinned ? HR_PQ_PK : 0u, out,
                       out ? sizeof *out : 0u);
}

/* Everything that must hold before a byte of the receipt is read. */
static enum zcode_heuristic_replication_pq_error hr_pq_sign_inputs_check(
    const struct zcode_heuristic_replication_pq *receipt,
    const uint8_t *replicator_pk, const uint8_t *replicator_sk,
    const uint8_t *out, size_t out_cap, const size_t *out_len)
{
    if (!receipt || !replicator_pk || !replicator_sk || !out || !out_len)
        return ZCODE_HEURISTIC_REPLICATION_PQ_ARGUMENT_ERROR;
    if (hr_pq_sign_aliases(receipt, replicator_pk, replicator_sk, out,
                           out_cap, out_len))
        return ZCODE_HEURISTIC_REPLICATION_PQ_OVERLAP_ERROR;
    return out_cap < HR_PQ_WIRE
        ? ZCODE_HEURISTIC_REPLICATION_PQ_CAPACITY_ERROR
        : ZCODE_HEURISTIC_REPLICATION_PQ_OK;
}

[[nodiscard]] enum zcode_heuristic_replication_pq_error
zcode_heuristic_replication_pq_sign(
    const struct zcode_heuristic_replication_pq *receipt,
    const uint8_t replicator_pk[HR_PQ_PK],
    const uint8_t replicator_sk[HR_PQ_SK],
    uint8_t *out, size_t out_cap, size_t *out_len)
{
    enum zcode_heuristic_replication_pq_error error =
        hr_pq_sign_inputs_check(receipt, replicator_pk, replicator_sk, out,
                                out_cap, out_len);
    if (error != ZCODE_HEURISTIC_REPLICATION_PQ_OK) return error;
    error = hr_pq_fields_check(receipt);
    if (error != ZCODE_HEURISTIC_REPLICATION_PQ_OK) return error;
    if (memcmp(receipt->replicator_pk, replicator_pk, HR_PQ_PK) != 0 ||
        memcmp(replicator_sk + HR_PQ_SK - HR_PQ_PK, replicator_pk,
               HR_PQ_PK) != 0)
        return ZCODE_HEURISTIC_REPLICATION_PQ_KEY_ERROR;

    uint8_t wire[HR_PQ_WIRE];
    size_t signature_len = 0;
    hr_pq_body_encode(wire, receipt);
    bool complete =
        zcl_slhdsa_envelope_sign(
            ZCODE_HEURISTIC_REPLICATION_PQ_ALG,
            ZCODE_HEURISTIC_REPLICATION_PQ_DOMAIN, wire, HR_PQ_BODY,
            replicator_sk, HR_PQ_SK, wire + HR_PQ_BODY, HR_PQ_SIG,
            &signature_len) &&
        signature_len == HR_PQ_SIG &&
        zcl_slhdsa_envelope_verify(
            ZCODE_HEURISTIC_REPLICATION_PQ_ALG,
            ZCODE_HEURISTIC_REPLICATION_PQ_DOMAIN, wire, HR_PQ_BODY,
            replicator_pk, HR_PQ_PK, wire + HR_PQ_BODY, HR_PQ_SIG);
    if (!complete)
        return ZCODE_HEURISTIC_REPLICATION_PQ_SIGNATURE_ERROR;
    memcpy(out, wire, HR_PQ_WIRE);
    *out_len = HR_PQ_WIRE;
    return ZCODE_HEURISTIC_REPLICATION_PQ_OK;
}

[[nodiscard]] enum zcode_heuristic_replication_pq_error
zcode_heuristic_replication_pq_verify(
    const uint8_t *wire, size_t wire_len,
    const uint8_t pinned_replicator_pk_opt[HR_PQ_PK],
    struct zcode_heuristic_replication_pq *out)
{
    if (!wire)
        return ZCODE_HEURISTIC_REPLICATION_PQ_ARGUMENT_ERROR;
    if (hr_pq_verify_aliases(wire, wire_len, pinned_replicator_pk_opt, out))
        return ZCODE_HEURISTIC_REPLICATION_PQ_OVERLAP_ERROR;
    enum zcode_heuristic_replication_pq_error error =
        hr_pq_header_check(wire, wire_len);
    if (error != ZCODE_HEURISTIC_REPLICATION_PQ_OK) return error;

    struct zcode_heuristic_replication_pq receipt;
    memset(&receipt, 0, sizeof receipt);
    hr_pq_body_decode(&receipt, wire);
    error = hr_pq_fields_check(&receipt);
    if (error != ZCODE_HEURISTIC_REPLICATION_PQ_OK) return error;
    if (pinned_replicator_pk_opt &&
        memcmp(pinned_replicator_pk_opt, receipt.replicator_pk,
               HR_PQ_PK) != 0)
        return ZCODE_HEURISTIC_REPLICATION_PQ_PIN_ERROR;
    if (!zcl_slhdsa_envelope_verify(
            ZCODE_HEURISTIC_REPLICATION_PQ_ALG,
            ZCODE_HEURISTIC_REPLICATION_PQ_DOMAIN, wire, HR_PQ_BODY,
            receipt.replicator_pk, HR_PQ_PK, wire + HR_PQ_BODY, HR_PQ_SIG))
        return ZCODE_HEURISTIC_REPLICATION_PQ_SIGNATURE_ERROR;
    memcpy(receipt.signature, wire + HR_PQ_BODY, HR_PQ_SIG);
    if (out) *out = receipt;
    return ZCODE_HEURISTIC_REPLICATION_PQ_OK;
}

[[nodiscard]] bool zcode_heuristic_replication_pq_matches(
    const struct zcode_heuristic_replication_pq *receipt,
    const uint8_t expected_heuristic_root[HR_PQ_ROOT],
    const uint8_t expected_baseline_root[HR_PQ_ROOT])
{
    return receipt && expected_heuristic_root && expected_baseline_root &&
           hr_root_nonzero(expected_heuristic_root) &&
           hr_root_nonzero(expected_baseline_root) &&
           memcmp(receipt->heuristic_root, expected_heuristic_root,
                  HR_PQ_ROOT) == 0 &&
           memcmp(receipt->baseline_root, expected_baseline_root,
                  HR_PQ_ROOT) == 0;
}
