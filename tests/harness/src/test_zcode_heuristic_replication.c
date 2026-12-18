/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: signed independent-replication qualification adversarial tests. */
#include "test/test_core.h"

#include "base/cleanse.h"
#include "base/hex.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"
#include "services/experience_compilation_service.h"
#include "slhdsa/slhdsa.h"
#include "slhdsa/slhdsa_envelope.h"
#include "vcs/vcs_object.h"
#include "vcs/zcode_attention_verified.h"
#include "vcs/zcode_heuristic_replication.h"
#include "vcs/zcode_science.h"

#include <dirent.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define HR_CHECK(name_, expression_) do {                                  \
    if (expression_) printf("  zcode_heuristic_replication: %s... OK\n",   \
                            (name_));                                      \
    else {                                                                 \
        printf("  zcode_heuristic_replication: %s... FAIL\n", (name_));   \
        failures++;                                                        \
    }                                                                      \
} while (0)

struct hr_fixture {
    struct vcs_zcode_study_spec_v1 study;
    struct vcs_zcode_task_v1 task;
    struct vcs_zcode_candidate_v1 candidate;
    struct vcs_build_action_v1 action;
    struct vcs_zcode_heuristic_v1 heuristic;
    struct vcs_zcode_focus_v1 focus;
    struct vcs_zcode_attention_bid_v1 bid;
    struct vcs_zcode_benchmark_result_v1 original;
    struct vcs_zcode_benchmark_result_v1 reproduced[4];
    struct vcs_zcode_reproduction_v1 reproduction[4];
    struct vcs_zcode_science_statement_v1 anchor;
    struct vcs_zcode_science_statement_v1 statement[4];
    uint8_t evaluator_secret[32], evaluator_pubkey[32];
    uint8_t secret[4][32], pubkey[4][32];
    uint8_t study_root[32], task_root[32], heuristic_root[32];
    uint8_t candidate_root[32];
    uint8_t original_root[32], anchor_root[32];
    uint8_t reproduced_root[4][32], reproduction_root[4][32];
    uint8_t statement_root[4][32];
};

struct hr_experience_fixture {
    struct vcs_zcode_agent_context_v1 context;
    struct zcl_story_event_v1 story_event;
    struct zcl_story_graph_v1 story;
    struct zcl_ontology_predicate_v1 predicate;
    uint8_t claim_roots[1][32];
    struct vcs_zcode_focus_v1 focus;
    struct vcs_zcode_work_receipt_v1 receipt;
    struct vcs_zcode_specialist_report_v1 report;
    struct vcs_zcode_heuristic_v1 heuristic;
    struct vcs_zcode_attention_bid_v1 bid;
    struct vcs_zcode_science_relation_set_v1 anchor_relations;
    struct vcs_zcode_science_statement_v1 anchor;
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 lifecycle;
    struct vcs_zcode_heuristic_replication_snapshot_v1 replication;
    struct zcl_experience_episode_v1 episode;
    uint8_t focus_root[32];
    uint8_t receipt_root[32];
    uint8_t heuristic_root[32];
    uint8_t anchor_root[32];
    uint8_t replication_statement_roots[4][32];
};

static void hr_root(uint8_t out[32], uint8_t tag)
{
    memset(out, tag, 32);
}

static bool hr_store(const char *workspace, const uint8_t root[32],
                     const uint8_t *wire, size_t wire_len)
{
    return vcs_object_put_addressed(workspace, root, wire, wire_len);
}

static bool hr_store_study(const char *workspace,
                           const struct vcs_zcode_study_spec_v1 *value,
                           uint8_t root[32])
{
    uint8_t wire[VCS_ZCODE_STUDY_SPEC_WIRE_BYTES];
    return vcs_zcode_study_spec_serialize(value, wire) ==
            VCS_ZCODE_SCIENCE_OK &&
        vcs_zcode_study_spec_root(value, root) == VCS_ZCODE_SCIENCE_OK &&
        hr_store(workspace, root, wire, sizeof(wire));
}

static bool hr_store_task(const char *workspace,
                          const struct vcs_zcode_task_v1 *value,
                          uint8_t root[32])
{
    uint8_t wire[VCS_ZCODE_TASK_WIRE_BYTES];
    return vcs_zcode_task_serialize(value, wire) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_task_root(value, root) == VCS_ZCODE_DEV_OK &&
        hr_store(workspace, root, wire, sizeof(wire));
}

static bool hr_store_candidate(const char *workspace,
                               const struct vcs_zcode_candidate_v1 *value,
                               uint8_t root[32])
{
    uint8_t wire[VCS_ZCODE_CANDIDATE_WIRE_BYTES];
    return vcs_zcode_candidate_serialize(value, wire) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_candidate_root(value, root) == VCS_ZCODE_DEV_OK &&
        hr_store(workspace, root, wire, sizeof(wire));
}

static bool hr_store_result(
    const char *workspace, const struct vcs_zcode_benchmark_result_v1 *value,
    uint8_t root[32])
{
    uint8_t wire[VCS_ZCODE_BENCHMARK_RESULT_WIRE_BYTES];
    return vcs_zcode_benchmark_result_serialize(value, wire) ==
            VCS_ZCODE_SCIENCE_OK &&
        vcs_zcode_benchmark_result_root(value, root) ==
            VCS_ZCODE_SCIENCE_OK &&
        hr_store(workspace, root, wire, sizeof(wire));
}

static bool hr_store_reproduction(
    const char *workspace, const struct vcs_zcode_reproduction_v1 *value,
    uint8_t root[32])
{
    uint8_t wire[VCS_ZCODE_REPRODUCTION_WIRE_BYTES];
    return vcs_zcode_reproduction_serialize(value, wire) ==
            VCS_ZCODE_SCIENCE_OK &&
        vcs_zcode_reproduction_root(value, root) == VCS_ZCODE_SCIENCE_OK &&
        hr_store(workspace, root, wire, sizeof(wire));
}

static bool hr_store_statement(
    const char *workspace, const struct vcs_zcode_science_statement_v1 *value,
    const struct vcs_zcode_science_relation_set_v1 *relations,
    uint8_t root[32])
{
    uint8_t relation_wire[VCS_ZCODE_SCIENCE_RELATION_SET_MAX_WIRE_BYTES];
    uint8_t statement_wire[VCS_ZCODE_SCIENCE_STATEMENT_WIRE_BYTES];
    uint8_t relation_root[32];
    size_t relation_len = 0;
    return vcs_zcode_science_relation_set_serialize(
               relations, relation_wire, &relation_len) ==
               VCS_ZCODE_SCIENCE_OK &&
        vcs_zcode_science_relation_set_root(relations, relation_root) ==
               VCS_ZCODE_SCIENCE_OK &&
        vcs_zcode_science_statement_serialize(value, statement_wire) ==
               VCS_ZCODE_SCIENCE_OK &&
        vcs_zcode_science_statement_root(value, root) ==
               VCS_ZCODE_SCIENCE_OK &&
        hr_store(workspace, relation_root, relation_wire, relation_len) &&
        hr_store(workspace, root, statement_wire, sizeof(statement_wire));
}

static void hr_statement_base(
    struct vcs_zcode_science_statement_v1 *statement, uint8_t profile,
    const uint8_t subject[32],
    const struct vcs_zcode_science_relation_set_v1 *relations, uint8_t tag)
{
    memset(statement, 0, sizeof(*statement));
    statement->schema_version = VCS_ZCODE_SCIENCE_STATEMENT_VERSION;
    statement->profile = profile;
    statement->access = VCS_ZCODE_SCIENCE_ACCESS_PUBLIC;
    statement->privacy = VCS_ZCODE_SCIENCE_PRIVACY_PUBLIC;
    statement->redistribution = VCS_ZCODE_SCIENCE_REDISTRIBUTION_PERMITTED;
    statement->authorship = VCS_ZCODE_SCIENCE_AUTHORSHIP_SIGNED;
    statement->relation_count = relations->row_count;
    statement->relation_types = relations->row_count == 0 ? 0 :
        VCS_ZCODE_SCIENCE_RELATION_MASK(relations->rows[0].type);
    memcpy(statement->subject_root, subject, 32);
    hr_root(statement->predicate_body_root, tag);
    hr_root(statement->profile_schema_root, (uint8_t)(tag + 1u));
    hr_root(statement->provenance_root, (uint8_t)(tag + 2u));
    hr_root(statement->activity_root, (uint8_t)(tag + 3u));
    hr_root(statement->input_root, (uint8_t)(tag + 4u));
    hr_root(statement->authorship_assertion_root, (uint8_t)(tag + 5u));
    hr_root(statement->license_root, (uint8_t)(tag + 6u));
    hr_root(statement->access_policy_root, (uint8_t)(tag + 7u));
    hr_root(statement->privacy_policy_root, (uint8_t)(tag + 8u));
    hr_root(statement->external_identifiers_root, (uint8_t)(tag + 9u));
    hr_root(statement->citations_root, (uint8_t)(tag + 10u));
    (void)vcs_zcode_science_relation_set_root(
        relations, statement->relations_root);
}

static void hr_study_task_heuristic(struct hr_fixture *f)
{
    memset(&f->study, 0, sizeof(f->study));
    f->study.schema_version = VCS_ZCODE_SCIENCE_VERSION;
    hr_root(f->study.hypothesis_root, 1);
    hr_root(f->study.null_hypothesis_root, 2);
    hr_root(f->study.source_root, 3);
    hr_root(f->study.dependency_lock_root, 4);
    hr_root(f->study.toolchain_capsule_root, 5);
    hr_root(f->study.protocol_root, 6);
    hr_root(f->study.workloads_root, 7);
    hr_root(f->study.metrics_root, 8);
    hr_root(f->study.estimator_tolerance_root, 9);
    hr_root(f->study.environment_policy_root, 10);
    hr_root(f->study.citations_root, 11);
    hr_root(f->study.preregistration_policy_root, 12);
    f->study.required_reproductions = 2;
    f->study.required_reviews = 1;
    f->study.sequence = 1;
    f->study.created_unix = 1000;
    f->study.expires_unix = 5000;
    (void)vcs_zcode_study_spec_root(&f->study, f->study_root);

    memset(&f->task, 0, sizeof(f->task));
    f->task.schema_version = VCS_ZCODE_DEV_VERSION;
    memcpy(f->task.source_root, f->study.source_root, 32);
    memcpy(f->task.dependency_lock_root, f->study.dependency_lock_root, 32);
    memcpy(f->task.toolchain_capsule_root,
           f->study.toolchain_capsule_root, 32);
    hr_root(f->task.write_scope_root, 20);
    hr_root(f->task.acceptance_tests_root, 21);
    hr_root(f->task.proof_policy_root, 22);
    hr_root(f->task.model_policy_root, 23);
    memcpy(f->task.goal_root, f->study_root, 32);
    f->task.capabilities = VCS_ZCODE_TASK_CAP_V1_MASK;
    f->task.max_changed_files = 8;
    f->task.max_patch_bytes = 65536;
    f->task.max_context_bytes = 65536;
    f->task.max_cpu_seconds = 60;
    f->task.max_memory_bytes = 16u * 1024u * 1024u;
    f->task.max_output_bytes = 1024u * 1024u;
    f->task.expires_unix = 5000;
    (void)vcs_zcode_task_root(&f->task, f->task_root);

    memset(&f->candidate, 0, sizeof(f->candidate));
    f->candidate.schema_version = VCS_ZCODE_DEV_VERSION;
    memcpy(f->candidate.task_root, f->task_root, 32);
    memcpy(f->candidate.base_source_root, f->task.source_root, 32);
    hr_root(f->candidate.patch_root, 24);
    hr_root(f->candidate.candidate_source_root, 25);
    hr_root(f->candidate.adapter_policy_root, 26);
    hr_root(f->candidate.author_pubkey, 27);
    f->candidate.sequence = 1;
    f->candidate.created_unix = 1100;
    (void)vcs_zcode_candidate_root(&f->candidate, f->candidate_root);

    const char *workdir = NULL, *output = NULL, *resource = NULL;
    memset(&f->action, 0, sizeof(f->action));
    hr_root(f->action.source_sha256, 40);
    hr_root(f->action.source_cas_sha3, 41);
    hr_root(f->action.input_root_sha3, 42);
    hr_root(f->action.toolchain_capsule_sha3, 43);
    (void)vcs_build_action_v1_fixed_flags_root_for_kind(
        VCS_BUILD_ACTION_KIND_BENCHMARK_V1, f->action.flags_sha3);
    (void)vcs_build_action_v1_fixed_environment_root_for_kind(
        VCS_BUILD_ACTION_KIND_BENCHMARK_V1, f->action.environment_sha3);
    (void)vcs_build_action_v1_descriptors(
        VCS_BUILD_ACTION_KIND_BENCHMARK_V1,
        &workdir, &output, &resource);
    (void)snprintf(f->action.target, sizeof(f->action.target), "%s",
                   VCS_BUILD_TARGET_V1);
    (void)snprintf(f->action.profile, sizeof(f->action.profile), "science");
    (void)snprintf(f->action.virtual_workdir,
                   sizeof(f->action.virtual_workdir), "%s", workdir);
    (void)snprintf(f->action.declared_outputs,
                   sizeof(f->action.declared_outputs), "%s", output);
    (void)snprintf(f->action.resource_policy,
                   sizeof(f->action.resource_policy), "%s", resource);
    f->action.sequence = 1;

    vcs_zcode_heuristic_init(&f->heuristic);
    f->heuristic.evaluator_count = 2;
    memcpy(f->heuristic.task_root, f->task_root, 32);
    memcpy(f->heuristic.source_root, f->study.source_root, 32);
    hr_root(f->heuristic.agent_context_root, 30);
    hr_root(f->heuristic.ontology_context_root, 31);
    hr_root(f->heuristic.applicability_root, 32);
    hr_root(f->heuristic.observed_features_root, 33);
    hr_root(f->heuristic.proposed_rule_root, 34);
    hr_root(f->heuristic.expected_effect_root, 35);
    hr_root(f->heuristic.proposal_input_root, 36);
    memcpy(f->heuristic.study_root, f->study_root, 32);
    memcpy(f->heuristic.preregistration_root,
           f->study.preregistration_policy_root, 32);
    hr_root(f->heuristic.provenance_root, 37);
    hr_root(f->heuristic.evaluator_roots[0], 38);
    hr_root(f->heuristic.evaluator_roots[1], 39);
    f->heuristic.requested_cpu_seconds = 30;
    f->heuristic.requested_processes = 1;
    f->heuristic.requested_memory_bytes = 1024u * 1024u;
    f->heuristic.requested_context_bytes = 4096;
    f->heuristic.requested_output_bytes = 4096;
    (void)vcs_zcode_heuristic_root(&f->heuristic, f->heuristic_root);
}

static void hr_result(struct vcs_zcode_benchmark_result_v1 *result,
                      const struct hr_fixture *f, uint8_t tag,
                      int64_t finished_unix)
{
    memset(result, 0, sizeof(*result));
    result->schema_version = VCS_ZCODE_SCIENCE_VERSION;
    memcpy(result->study_root, f->study_root, 32);
    memcpy(result->task_root, f->task_root, 32);
    memcpy(result->candidate_root, f->candidate_root, 32);
    (void)vcs_build_action_v1_root_for_kind(
        VCS_BUILD_ACTION_KIND_BENCHMARK_V1, &f->action,
        result->action_root);
    hr_root(result->achieved_environment_root, tag);
    hr_root(result->raw_sample_root, (uint8_t)(tag + 1u));
    hr_root(result->evidence_root, (uint8_t)(tag + 2u));
    result->status = VCS_ZCODE_BENCHMARK_OBSERVED;
    result->challenge_block_height = 1;
    hr_root(result->challenge_block_hash, 52);
    result->sequence = tag;
    result->started_unix = finished_unix - 10;
    result->finished_unix = finished_unix;
}

static bool hr_attention(struct hr_fixture *f)
{
    memset(&f->focus, 0, sizeof(f->focus));
    f->focus.schema_version = VCS_ZCODE_FOCUS_VERSION;
    f->focus.status = ZCL_ONTOLOGY_PROVED;
    f->focus.capabilities = VCS_ZCODE_TASK_CAP_SOURCE_READ |
                            VCS_ZCODE_TASK_CAP_CANDIDATE_WRITE;
    f->focus.max_changed_files = 8;
    f->focus.max_patch_bytes = 65536;
    f->focus.max_context_bytes = 65536;
    f->focus.max_cpu_seconds = 60;
    f->focus.max_memory_bytes = 16u * 1024u * 1024u;
    f->focus.max_output_bytes = 1024u * 1024u;
    memcpy(f->focus.task_root, f->task_root, 32);
    memcpy(f->focus.goal_root, f->study_root, 32);
    memcpy(f->focus.source_universe_root, f->study.source_root, 32);
    memcpy(f->focus.context_root, f->heuristic.agent_context_root, 32);
    memcpy(f->focus.story_graph_root,
           f->heuristic.ontology_context_root, 32);
    if (vcs_zcode_focus_claim_set_root(
            NULL, 0, f->focus.claim_set_root) != VCS_ZCODE_FOCUS_OK)
        return false;
    memcpy(f->focus.required_evidence_root,
           f->heuristic.preregistration_root, 32);
    hr_root(f->focus.authority_limits_root, 199);

    vcs_zcode_attention_bid_init(&f->bid);
    f->bid.priority_class = VCS_ZCODE_ATTENTION_P2_PRODUCTIVITY;
    if (vcs_zcode_focus_root(&f->focus, f->bid.focus_root) !=
            VCS_ZCODE_FOCUS_OK)
        return false;
    memcpy(f->bid.task_root, f->task_root, 32);
    memcpy(f->bid.source_root, f->study.source_root, 32);
    memcpy(f->bid.heuristic_root, f->heuristic_root, 32);
    hr_root(f->bid.priority_policy_root, 198);
    memcpy(f->bid.bid_evaluator_root,
           f->heuristic.evaluator_roots[0], 32);
    memcpy(f->bid.evidence_root, f->original_root, 32);
    f->bid.expected_user_value_bp = 7000;
    f->bid.information_gain_bp = 8000;
    f->bid.blocker_relief_bp = 6000;
    f->bid.reuse_potential_bp = 7000;
    f->bid.evidence_strength_bp = 9000;
    f->bid.risk_bp = 1000;
    f->bid.overlap_bp = 500;
    f->bid.observed_metrics = VCS_ZCODE_ATTENTION_METRIC_REQUIRED;
    f->bid.expected_latency_us = UINT64_C(1000000);
    f->bid.expected_cost_milliunits = 10;
    return vcs_zcode_attention_bid_validate_for_focus(
        &f->bid, &f->heuristic, &f->focus) == VCS_ZCODE_ATTENTION_OK;
}

static void hr_fixture_keypairs(struct hr_fixture *f)
{
    uint8_t seed[32];
    hr_root(seed, 80);
    ed25519_keypair(f->evaluator_pubkey, f->evaluator_secret, seed);
    for (size_t i = 0; i < 4; i++) {
        hr_root(seed, (uint8_t)(81u + i));
        ed25519_keypair(f->pubkey[i], f->secret[i], seed);
    }
}

static bool hr_fixture_build(const char *workspace, struct hr_fixture *f)
{
    memset(f, 0, sizeof(*f));
    hr_study_task_heuristic(f);
    hr_fixture_keypairs(f);
    hr_result(&f->original, f, 60, 1300);
    if (!hr_store_study(workspace, &f->study, f->study_root) ||
        !hr_store_task(workspace, &f->task, f->task_root) ||
        !hr_store_candidate(workspace, &f->candidate, f->candidate_root) ||
        !hr_store_result(workspace, &f->original, f->original_root) ||
        !hr_attention(f))
        return false;

    struct vcs_zcode_science_relation_set_v1 empty = {
        .schema_version = VCS_ZCODE_SCIENCE_RELATION_SET_VERSION,
    };
    hr_statement_base(&f->anchor, VCS_ZCODE_SCIENCE_PROFILE_RESULT,
                      f->heuristic_root, &empty, 90);
    (void)vcs_zcode_attention_bid_root(
        &f->bid, f->anchor.predicate_body_root);
    memcpy(f->anchor.provenance_root, f->original_root, 32);
    memcpy(f->anchor.activity_root, f->bid.bid_evaluator_root, 32);
    memcpy(f->anchor.input_root, f->bid.focus_root, 32);
    f->anchor.observed_unix = f->original.finished_unix;
    if (vcs_zcode_science_statement_seal(
            &f->anchor, f->evaluator_secret, f->evaluator_pubkey) !=
            VCS_ZCODE_SCIENCE_OK ||
        !hr_store_statement(workspace, &f->anchor, &empty, f->anchor_root))
        return false;

    for (size_t i = 0; i < 4; i++) {
        hr_result(&f->reproduced[i], f, (uint8_t)(100u + i * 3u),
                  (int64_t)(1400u + i));
        if (!hr_store_result(workspace, &f->reproduced[i],
                             f->reproduced_root[i]))
            return false;
        struct vcs_zcode_reproduction_v1 *r = &f->reproduction[i];
        memset(r, 0, sizeof(*r));
        r->schema_version = VCS_ZCODE_SCIENCE_VERSION;
        memcpy(r->study_root, f->study_root, 32);
        memcpy(r->original_result_root, f->original_root, 32);
        memcpy(r->reproduced_result_root, f->reproduced_root[i], 32);
        memcpy(r->comparison_policy_root,
               f->study.preregistration_policy_root, 32);
        memcpy(r->original_environment_root,
               f->original.achieved_environment_root, 32);
        memcpy(r->reproduced_environment_root,
               f->reproduced[i].achieved_environment_root, 32);
        memcpy(r->reproducer_pubkey, f->pubkey[i], 32);
        r->verdict = i < 2 ? VCS_ZCODE_REPRODUCTION_REPLICATED :
            (i == 2 ? VCS_ZCODE_REPRODUCTION_INCONCLUSIVE :
                      VCS_ZCODE_REPRODUCTION_CONTRADICTED);
        r->sequence = i + 1u;
        r->created_unix = 1500 + (int64_t)i;
        if (!hr_store_reproduction(workspace, r, f->reproduction_root[i]))
            return false;

        struct vcs_zcode_science_relation_set_v1 support = {
            .schema_version = VCS_ZCODE_SCIENCE_RELATION_SET_VERSION,
            .row_count = 1,
            .rows = {{
                .type = VCS_ZCODE_SCIENCE_RELATION_SUPPORT,
            }},
        };
        memcpy(support.rows[0].statement_root, f->anchor_root, 32);
        hr_statement_base(&f->statement[i],
            VCS_ZCODE_SCIENCE_PROFILE_REPLICATION, f->heuristic_root,
            &support, (uint8_t)(130u + i * 11u));
        memcpy(f->statement[i].predicate_body_root,
               f->reproduction_root[i], 32);
        memcpy(f->statement[i].provenance_root, f->reproduced_root[i], 32);
        memcpy(f->statement[i].activity_root,
               r->comparison_policy_root, 32);
        memcpy(f->statement[i].input_root, f->original_root, 32);
        f->statement[i].observed_unix = r->created_unix;
        if (vcs_zcode_science_statement_seal(
                &f->statement[i], f->secret[i], f->pubkey[i]) !=
                VCS_ZCODE_SCIENCE_OK ||
            !hr_store_statement(workspace, &f->statement[i], &support,
                                f->statement_root[i]))
            return false;
    }
    return true;
}

static bool hr_rewrite_anchor_status(
    const char *workspace, struct hr_fixture *f, uint8_t status)
{
    struct vcs_zcode_science_relation_set_v1 empty = {
        .schema_version = VCS_ZCODE_SCIENCE_RELATION_SET_VERSION,
    };
    f->original.status = status;
    if (!hr_store_result(workspace, &f->original, f->original_root))
        return false;
    memcpy(f->anchor.provenance_root, f->original_root, 32);
    memset(f->anchor.signature, 0, sizeof(f->anchor.signature));
    return vcs_zcode_science_statement_seal(
               &f->anchor, f->evaluator_secret, f->evaluator_pubkey) ==
               VCS_ZCODE_SCIENCE_OK &&
        hr_store_statement(
            workspace, &f->anchor, &empty, f->anchor_root);
}

static bool hr_rewrite_reproduced_status(
    const char *workspace, struct hr_fixture *f, size_t row,
    uint8_t status, uint8_t verdict)
{
    if (row >= 4u) return false;
    f->reproduced[row].status = status;
    if (!hr_store_result(
            workspace, &f->reproduced[row], f->reproduced_root[row]))
        return false;
    memcpy(f->reproduction[row].reproduced_result_root,
           f->reproduced_root[row], 32);
    memcpy(f->reproduction[row].reproduced_environment_root,
           f->reproduced[row].achieved_environment_root, 32);
    f->reproduction[row].verdict = verdict;
    if (!hr_store_reproduction(
            workspace, &f->reproduction[row], f->reproduction_root[row]))
        return false;
    memcpy(f->statement[row].predicate_body_root,
           f->reproduction_root[row], 32);
    memcpy(f->statement[row].provenance_root,
           f->reproduced_root[row], 32);
    memset(f->statement[row].signature, 0,
           sizeof(f->statement[row].signature));
    if (vcs_zcode_science_statement_seal(
            &f->statement[row], f->secret[row], f->pubkey[row]) !=
            VCS_ZCODE_SCIENCE_OK)
        return false;
    struct vcs_zcode_science_relation_set_v1 support = {
        .schema_version = VCS_ZCODE_SCIENCE_RELATION_SET_VERSION,
        .row_count = 1,
        .rows = {{.type = VCS_ZCODE_SCIENCE_RELATION_SUPPORT}},
    };
    memcpy(support.rows[0].statement_root, f->anchor_root, 32);
    return hr_store_statement(
        workspace, &f->statement[row], &support, f->statement_root[row]);
}

static void hr_sort(uint8_t roots[][32], size_t count)
{
    for (size_t i = 1; i < count; i++) {
        uint8_t value[32];
        memcpy(value, roots[i], 32);
        size_t at = i;
        while (at != 0 && memcmp(roots[at - 1u], value, 32) > 0) {
            memcpy(roots[at], roots[at - 1u], 32);
            at--;
        }
        memcpy(roots[at], value, 32);
    }
}

static void hr_snapshot(
    struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    const struct hr_fixture *f, const size_t rows[], size_t count)
{
    memset(snapshot, 0, sizeof(*snapshot));
    snapshot->schema_version =
        VCS_ZCODE_HEURISTIC_REPLICATION_SNAPSHOT_VERSION;
    snapshot->statement_count = (uint16_t)count;
    hr_root(snapshot->local_policy_root, 200);
    memcpy(snapshot->expected_evaluator_signer, f->evaluator_pubkey, 32);
    memcpy(snapshot->heuristic_root, f->heuristic_root, 32);
    memcpy(snapshot->anchor_statement_root, f->anchor_root, 32);
    for (size_t i = 0; i < count; i++)
        memcpy(snapshot->statement_roots[i], f->statement_root[rows[i]], 32);
    hr_sort(snapshot->statement_roots, count);
}

static void hr_lifecycle_snapshot(
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot,
    const struct hr_fixture *f)
{
    memset(snapshot, 0, sizeof(*snapshot));
    snapshot->schema_version =
        VCS_ZCODE_HEURISTIC_LIFECYCLE_SNAPSHOT_VERSION;
    snapshot->statement_count = 1;
    hr_root(snapshot->local_policy_root, 201);
    memcpy(snapshot->expected_signer, f->evaluator_pubkey, 32);
    memcpy(snapshot->heuristic_root, f->heuristic_root, 32);
    memcpy(snapshot->anchor_statement_root, f->anchor_root, 32);
    memcpy(snapshot->statement_roots[0], f->anchor_root, 32);
}

static bool hr_experience_build(
    const char *workspace, const struct hr_fixture *f,
    struct hr_experience_fixture *x)
{
#define HR_EXPERIENCE_FAIL(stage_) do {                                 \
    printf("  zcode_heuristic_replication: experience fixture %s failed\n", \
           (stage_));                                                    \
    return false;                                                        \
} while (0)
    static uint8_t source_excerpt[] =
        "experience compiler replication-qualified source excerpt";
    memset(x, 0, sizeof(*x));

    x->predicate.schema_version = ZCL_ONTOLOGY_OBJECT_VERSION;
    x->predicate.arity = 1;
    x->predicate.world = ZCL_ONTOLOGY_OPEN_WORLD;
    x->predicate.execution_tier = ZCL_ONTOLOGY_TIER_EXACT;
    x->predicate.explicit_negation = 1;
    hr_root(x->predicate.term_root, 210);
    hr_root(x->predicate.argument_type_roots[0], 211);
    if (!zcl_ontology_predicate_v1_root(
            &x->predicate, x->claim_roots[0]))
        HR_EXPERIENCE_FAIL("predicate");

    vcs_zcode_agent_context_init(&x->context);
    memcpy(x->context.task_root, f->task_root, 32);
    memcpy(x->context.source_root, f->task.source_root, 32);
    memcpy(x->context.goal_root, f->task.goal_root, 32);
    memcpy(x->context.source_tree_root, f->task.source_root, 32);
    (void)snprintf(x->context.query, sizeof(x->context.query),
                   "compile one independently reproduced experience");
    x->context.file_count = 1;
    (void)snprintf(x->context.files[0].path,
                   sizeof(x->context.files[0].path),
                   "cognition/services/src/experience_compilation_service.c");
    x->context.files[0].start_line = 1;
    x->context.files[0].full_file_bytes = sizeof(source_excerpt) - 1u;
    x->context.files[0].content = source_excerpt;
    x->context.files[0].content_len = sizeof(source_excerpt) - 1u;
    sha3_256(source_excerpt, sizeof(source_excerpt) - 1u,
             x->context.files[0].content_root);
    uint8_t context_root[32];
    if (vcs_zcode_agent_context_root(
            &x->context, f->task.max_context_bytes, context_root) !=
            VCS_ZCODE_AGENT_CONTEXT_OK)
        HR_EXPERIENCE_FAIL("context");

    x->story_event.schema_version = ZCL_STORY_GRAPH_VERSION;
    x->story_event.kind = ZCL_STORY_EVENT_USER_ASKS;
    x->story_event.status = ZCL_ONTOLOGY_PROVED;
    memcpy(x->story_event.universe_root, f->task.source_root, 32);
    memcpy(x->story_event.context_root, context_root, 32);
    memcpy(x->story_event.scene_root, f->task_root, 32);
    memcpy(x->story_event.entity_root, f->evaluator_pubkey, 32);
    (void)vcs_build_action_v1_root_for_kind(
        VCS_BUILD_ACTION_KIND_BENCHMARK_V1, &f->action,
        x->story_event.action_root);
    hr_root(x->story_event.event_root, 212);
    memcpy(x->story_event.evidence_root, f->original_root, 32);
    x->story = (struct zcl_story_graph_v1) {
        .schema_version = ZCL_STORY_GRAPH_VERSION,
        .event_count = 1,
        .events = &x->story_event,
    };
    uint8_t story_root[32];
    if (!zcl_story_graph_v1_root(&x->story, story_root) ||
        vcs_zcode_focus_compose(
            &f->task, f->task_root, context_root, story_root,
            ZCL_ONTOLOGY_PROVED, 0, x->claim_roots, 1, &x->focus) !=
            VCS_ZCODE_FOCUS_OK ||
        vcs_zcode_focus_root(&x->focus, x->focus_root) !=
            VCS_ZCODE_FOCUS_OK)
        HR_EXPERIENCE_FAIL("story-focus");

    x->receipt.schema_version = VCS_ZCODE_DEV_VERSION;
    memcpy(x->receipt.task_root, f->task_root, 32);
    memcpy(x->receipt.candidate_root, f->candidate_root, 32);
    memcpy(x->receipt.action_root, x->story_event.action_root, 32);
    memcpy(x->receipt.input_root, x->focus_root, 32);
    memcpy(x->receipt.output_root, f->original_root, 32);
    memcpy(x->receipt.proof_policy_root, f->task.proof_policy_root, 32);
    memcpy(x->receipt.toolchain_capsule_root,
           f->task.toolchain_capsule_root, 32);
    hr_root(x->receipt.lease_id, 213);
    memcpy(x->receipt.evidence_root, f->original.evidence_root, 32);
    memcpy(x->receipt.confinement_root, x->focus.authority_limits_root, 32);
    x->receipt.work_kind = VCS_ZCODE_WORK_TEST;
    x->receipt.status = VCS_ZCODE_WORK_PASS;
    x->receipt.started_unix = 1200;
    x->receipt.finished_unix = 1300;
    if (vcs_zcode_work_receipt_seal(
            &x->receipt, f->evaluator_secret, f->evaluator_pubkey) !=
            VCS_ZCODE_DEV_OK ||
        vcs_zcode_work_receipt_id(&x->receipt, x->receipt_root) !=
            VCS_ZCODE_DEV_OK)
        HR_EXPERIENCE_FAIL("receipt");

    x->report.schema_version = VCS_ZCODE_FOCUS_VERSION;
    x->report.role = VCS_ZCODE_SPECIALIST_CODE;
    x->report.status = ZCL_ONTOLOGY_PROVED;
    x->report.context_bytes = sizeof(source_excerpt) - 1u;
    x->report.latency_us = 1000;
    x->report.files_opened = 1;
    x->report.tool_calls = 1;
    x->report.proof_reuse_count = 1;
    memcpy(x->report.focus_root, x->focus_root, 32);
    memcpy(x->report.claim_root, x->claim_roots[0], 32);
    memcpy(x->report.specialist_root, f->evaluator_pubkey, 32);
    memcpy(x->report.evidence_root, x->receipt_root, 32);
    memcpy(x->report.result_root, f->original_root, 32);
    memcpy(x->report.next_experiment_root, f->study_root, 32);
    memcpy(x->report.evaluator_root, f->bid.bid_evaluator_root, 32);

    x->heuristic = f->heuristic;
    memcpy(x->heuristic.agent_context_root, context_root, 32);
    memcpy(x->heuristic.ontology_context_root, story_root, 32);
    memcpy(x->heuristic.applicability_root, x->claim_roots[0], 32);
    memcpy(x->heuristic.provenance_root, x->receipt_root, 32);
    if (vcs_zcode_heuristic_root(
            &x->heuristic, x->heuristic_root) != VCS_ZCODE_ATTENTION_OK)
        HR_EXPERIENCE_FAIL("heuristic");

    x->bid = f->bid;
    memcpy(x->bid.focus_root, x->focus_root, 32);
    memcpy(x->bid.heuristic_root, x->heuristic_root, 32);
    memcpy(x->bid.evidence_root, f->original_root, 32);
    if (vcs_zcode_attention_bid_validate_for_focus(
            &x->bid, &x->heuristic, &x->focus) != VCS_ZCODE_ATTENTION_OK)
        HR_EXPERIENCE_FAIL("attention-bid");

    x->anchor_relations.schema_version =
        VCS_ZCODE_SCIENCE_RELATION_SET_VERSION;
    x->anchor = f->anchor;
    memcpy(x->anchor.subject_root, x->heuristic_root, 32);
    (void)vcs_zcode_attention_bid_root(
        &x->bid, x->anchor.predicate_body_root);
    memcpy(x->anchor.input_root, x->focus_root, 32);
    memset(x->anchor.signature, 0, sizeof(x->anchor.signature));
    if (vcs_zcode_science_statement_seal(
            &x->anchor, f->evaluator_secret, f->evaluator_pubkey) !=
            VCS_ZCODE_SCIENCE_OK ||
        !hr_store_statement(workspace, &x->anchor, &x->anchor_relations,
                            x->anchor_root))
        HR_EXPERIENCE_FAIL("anchor");

    for (size_t i = 0; i < 4; i++) {
        struct vcs_zcode_science_relation_set_v1 support = {
            .schema_version = VCS_ZCODE_SCIENCE_RELATION_SET_VERSION,
            .row_count = 1,
            .rows = {{.type = VCS_ZCODE_SCIENCE_RELATION_SUPPORT}},
        };
        memcpy(support.rows[0].statement_root, x->anchor_root, 32);
        struct vcs_zcode_science_statement_v1 statement = f->statement[i];
        memcpy(statement.subject_root, x->heuristic_root, 32);
        statement.relation_count = 1;
        statement.relation_types = VCS_ZCODE_SCIENCE_RELATION_MASK(
            VCS_ZCODE_SCIENCE_RELATION_SUPPORT);
        (void)vcs_zcode_science_relation_set_root(
            &support, statement.relations_root);
        memset(statement.signature, 0, sizeof(statement.signature));
        if (vcs_zcode_science_statement_seal(
                &statement, f->secret[i], f->pubkey[i]) !=
                VCS_ZCODE_SCIENCE_OK ||
            !hr_store_statement(workspace, &statement, &support,
                                x->replication_statement_roots[i]))
            HR_EXPERIENCE_FAIL("replication-statement");
    }

    x->lifecycle.schema_version =
        VCS_ZCODE_HEURISTIC_LIFECYCLE_SNAPSHOT_VERSION;
    x->lifecycle.statement_count = 1;
    hr_root(x->lifecycle.local_policy_root, 201);
    memcpy(x->lifecycle.expected_signer, f->evaluator_pubkey, 32);
    memcpy(x->lifecycle.heuristic_root, x->heuristic_root, 32);
    memcpy(x->lifecycle.anchor_statement_root, x->anchor_root, 32);
    memcpy(x->lifecycle.statement_roots[0], x->anchor_root, 32);
    x->replication.schema_version =
        VCS_ZCODE_HEURISTIC_REPLICATION_SNAPSHOT_VERSION;
    x->replication.statement_count = 2;
    hr_root(x->replication.local_policy_root, 200);
    memcpy(x->replication.expected_evaluator_signer,
           f->evaluator_pubkey, 32);
    memcpy(x->replication.heuristic_root, x->heuristic_root, 32);
    memcpy(x->replication.anchor_statement_root, x->anchor_root, 32);
    memcpy(x->replication.statement_roots,
           x->replication_statement_roots, 2u * 32u);
    hr_sort(x->replication.statement_roots, 2);

    x->episode = (struct zcl_experience_episode_v1) {
        .workspace = workspace,
        .story = &x->story,
        .task = &f->task,
        .agent_context = &x->context,
        .focus = &x->focus,
        .claim_roots = x->claim_roots,
        .claim_count = 1,
        .work_receipt = &x->receipt,
        .specialist_report = &x->report,
        .heuristic = &x->heuristic,
        .attention_bid = &x->bid,
        .relations = &x->anchor_relations,
        .statement = &x->anchor,
        .local_acceptance = &x->lifecycle,
        .outcome_predicate = &x->predicate,
        .benchmark_action = &f->action,
        .replication_acceptance = &x->replication,
        .observed_at_unix = 6000,
    };
    return true;
#undef HR_EXPERIENCE_FAIL
}

static enum vcs_zcode_attention_error hr_select(
    const char *workspace, const struct hr_fixture *f,
    const struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *lifecycle,
    const struct vcs_zcode_heuristic_replication_snapshot_v1 *replication,
    size_t *selected, struct vcs_zcode_attention_qualified_report *report)
{
    return vcs_zcode_attention_frontier_next_verified_with_lifecycle_and_replication(
        workspace, &f->bid, 1, &f->heuristic, NULL, 0, &f->anchor,
        lifecycle, &f->action, replication, &f->focus,
        f->bid.priority_policy_root, lifecycle->local_policy_root,
        replication->local_policy_root, f->bid.bid_evaluator_root,
        f->evaluator_pubkey, 6000, selected, 1, report);
}

static bool hr_report_unchanged(
    const struct vcs_zcode_heuristic_replication_report *report,
    const struct vcs_zcode_heuristic_replication_report *sentinel)
{
    return memcmp(report, sentinel, sizeof(*report)) == 0;
}

static int hr_check_empty_policy_set(
    const char *workspace,
    struct hr_fixture *f,
    struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_replication_report *report)
{
    int failures = 0;
    hr_snapshot(snapshot, f, NULL, 0);
    HR_CHECK("empty-policy-set-is-complete-below-threshold",
        vcs_zcode_heuristic_replication_fold(
            workspace, &f->heuristic, &f->action, snapshot, 6000, report) ==
            VCS_ZCODE_ATTENTION_OK && report->complete && !report->qualified &&
        report->reason ==
            VCS_ZCODE_HEURISTIC_REPLICATION_REASON_BELOW_THRESHOLD &&
        report->required_reproductions == 2 && report->validated_count == 0);
    return failures;
}

static int hr_check_single_signer_threshold(
    const char *workspace,
    struct hr_fixture *f,
    struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_replication_report *report,
    const size_t *one)
{
    int failures = 0;
    hr_snapshot(snapshot, f, one, 1);
    HR_CHECK("threshold-minus-one-remains-undetermined",
        vcs_zcode_heuristic_replication_fold(
            workspace, &f->heuristic, &f->action, snapshot, 6000, report) ==
            VCS_ZCODE_ATTENTION_OK && !report->qualified &&
        report->replicated_count == 1 &&
        report->reason ==
            VCS_ZCODE_HEURISTIC_REPLICATION_REASON_BELOW_THRESHOLD);
    return failures;
}

static int hr_check_exact_signers_qualify(
    const char *workspace,
    struct hr_fixture *f,
    struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_replication_report *report,
    const size_t *exact)
{
    int failures = 0;
    hr_snapshot(snapshot, f, exact, 2);
    HR_CHECK("exact-distinct-signer-threshold-qualifies-after-expiry",
        vcs_zcode_heuristic_replication_fold(
            workspace, &f->heuristic, &f->action, snapshot, 6000, report) ==
            VCS_ZCODE_ATTENTION_OK && report->qualified &&
        report->replicated_count == 2 &&
        report->reason == VCS_ZCODE_HEURISTIC_REPLICATION_REASON_NONE &&
        memcmp(report->study_root, f->study_root, 32) == 0 &&
        memcmp(report->original_result_root, f->original_root, 32) == 0);
    return failures;
}

static int hr_check_inconclusive_not_counted(
    const char *workspace,
    struct hr_fixture *f,
    struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_replication_report *report)
{
    int failures = 0;
    const size_t inconclusive[] = {0, 2};
    hr_snapshot(snapshot, f, inconclusive, 2);
    HR_CHECK("inconclusive-is-valid-but-does-not-count",
        vcs_zcode_heuristic_replication_fold(
            workspace, &f->heuristic, &f->action, snapshot, 6000, report) ==
            VCS_ZCODE_ATTENTION_OK && !report->qualified &&
        report->replicated_count == 1 && report->inconclusive_count == 1 &&
        report->reason ==
            VCS_ZCODE_HEURISTIC_REPLICATION_REASON_INCONCLUSIVE);
    return failures;
}

static int hr_check_contradiction_blocks(
    const char *workspace,
    struct hr_fixture *f,
    struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_replication_report *report,
    const size_t *contradicted)
{
    int failures = 0;
    hr_snapshot(snapshot, f, contradicted, 3);
    HR_CHECK("contradiction-blocks-without-synthetic-retirement",
        vcs_zcode_heuristic_replication_fold(
            workspace, &f->heuristic, &f->action, snapshot, 6000, report) ==
            VCS_ZCODE_ATTENTION_OK && !report->qualified &&
        report->replicated_count == 2 && report->contradicted_count == 1 &&
        report->reason ==
            VCS_ZCODE_HEURISTIC_REPLICATION_REASON_CONTRADICTED);
    return failures;
}

static int hr_check_accepted_root_refusals(
    const char *workspace,
    struct hr_fixture *f,
    struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_replication_report *report,
    struct vcs_zcode_heuristic_replication_report *sentinel,
    const size_t *exact,
    uint8_t *missing)
{
    int failures = 0;
    hr_snapshot(snapshot, f, exact, 2);
    memcpy(snapshot->statement_roots[1], snapshot->statement_roots[0], 32);
    *report = *sentinel;
    HR_CHECK("duplicate-accepted-root-refuses-atomically",
        vcs_zcode_heuristic_replication_fold(
            workspace, &f->heuristic, &f->action, snapshot, 6000, report) ==
            VCS_ZCODE_ATTENTION_ORDER && hr_report_unchanged(report, sentinel));

    hr_snapshot(snapshot, f, exact, 2);
    snapshot->statement_roots[2][0] = 1;
    *report = *sentinel;
    HR_CHECK("inactive-root-and-output-alias-refuse",
        vcs_zcode_heuristic_replication_fold(
            workspace, &f->heuristic, &f->action, snapshot, 6000, report) ==
            VCS_ZCODE_ATTENTION_ROOT && hr_report_unchanged(report, sentinel) &&
        vcs_zcode_heuristic_replication_fold(
            workspace, &f->heuristic, &f->action, snapshot, 6000,
            (struct vcs_zcode_heuristic_replication_report *)snapshot) ==
            VCS_ZCODE_ATTENTION_ALIAS);

    hr_snapshot(snapshot, f, exact, 2);
    hr_root(missing, 250);
    memcpy(snapshot->statement_roots[0], missing, 32);
    hr_sort(snapshot->statement_roots, 2);
    *report = *sentinel;
    HR_CHECK("missing-policy-accepted-evidence-poisons-fold",
        vcs_zcode_heuristic_replication_fold(
            workspace, &f->heuristic, &f->action, snapshot, 6000, report) ==
            VCS_ZCODE_ATTENTION_EVIDENCE &&
        hr_report_unchanged(report, sentinel));
    return failures;
}

static int hr_check_duplicate_signer_refusal(
    const char *workspace,
    struct hr_fixture *f,
    struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_replication_report *report,
    struct vcs_zcode_heuristic_replication_report *sentinel,
    const size_t *exact,
    struct vcs_zcode_science_relation_set_v1 *support)
{
    int failures = 0;
    struct hr_fixture duplicate_signer = *f;
    duplicate_signer.statement[1] = f->statement[1];
    memcpy(duplicate_signer.reproduction[1].reproducer_pubkey,
           f->pubkey[0], 32);
    bool replay_built = hr_store_reproduction(
        workspace, &duplicate_signer.reproduction[1],
        duplicate_signer.reproduction_root[1]);
    memcpy(duplicate_signer.statement[1].predicate_body_root,
           duplicate_signer.reproduction_root[1], 32);
    memcpy(duplicate_signer.statement[1].signer_pubkey, f->pubkey[0], 32);
    memset(duplicate_signer.statement[1].signature, 0, 64);
    replay_built = replay_built &&
        vcs_zcode_science_statement_seal(
            &duplicate_signer.statement[1], f->secret[0], f->pubkey[0]) ==
            VCS_ZCODE_SCIENCE_OK;
    memcpy(support->rows[0].statement_root, f->anchor_root, 32);
    replay_built = replay_built && hr_store_statement(
        workspace, &duplicate_signer.statement[1], support,
        duplicate_signer.statement_root[1]);
    HR_CHECK("duplicate-signer-fixture-builds", replay_built);
    hr_snapshot(snapshot, &duplicate_signer, exact, 2);
    *report = *sentinel;
    HR_CHECK("same-signer-cannot-satisfy-independence",
        vcs_zcode_heuristic_replication_fold(
            workspace, &f->heuristic, &f->action, snapshot, 6000, report) ==
            VCS_ZCODE_ATTENTION_EVIDENCE &&
        hr_report_unchanged(report, sentinel));
    return failures;
}

static int hr_check_signer_identity_refusals(
    const char *workspace,
    struct hr_fixture *f,
    struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_replication_report *report,
    struct vcs_zcode_heuristic_replication_report *sentinel,
    const size_t *one,
    struct vcs_zcode_science_relation_set_v1 *support)
{
    int failures = 0;
    struct hr_fixture self_signed = *f;
    self_signed.statement[0] = f->statement[0];
    memcpy(self_signed.reproduction[0].reproducer_pubkey,
           f->evaluator_pubkey, 32);
    bool self_built = hr_store_reproduction(
        workspace, &self_signed.reproduction[0],
        self_signed.reproduction_root[0]);
    memcpy(self_signed.statement[0].predicate_body_root,
           self_signed.reproduction_root[0], 32);
    memcpy(self_signed.statement[0].signer_pubkey, f->evaluator_pubkey, 32);
    memset(self_signed.statement[0].signature, 0, 64);
    self_built = self_built && vcs_zcode_science_statement_seal(
        &self_signed.statement[0], f->evaluator_secret, f->evaluator_pubkey) ==
        VCS_ZCODE_SCIENCE_OK && hr_store_statement(
            workspace, &self_signed.statement[0], support,
            self_signed.statement_root[0]);
    HR_CHECK("evaluator-reproduction-fixture-builds", self_built);
    hr_snapshot(snapshot, &self_signed, one, 1);
    *report = *sentinel;
    HR_CHECK("evaluator-cannot-reproduce-own-result",
        vcs_zcode_heuristic_replication_fold(
            workspace, &f->heuristic, &f->action, snapshot, 6000, report) ==
            VCS_ZCODE_ATTENTION_EVIDENCE &&
        hr_report_unchanged(report, sentinel));

    struct hr_fixture mismatched_key = *f;
    mismatched_key.statement[0] = f->statement[0];
    memcpy(mismatched_key.reproduction[0].reproducer_pubkey,
           f->pubkey[1], 32);
    bool mismatch_built = hr_store_reproduction(
        workspace, &mismatched_key.reproduction[0],
        mismatched_key.reproduction_root[0]);
    memcpy(mismatched_key.statement[0].predicate_body_root,
           mismatched_key.reproduction_root[0], 32);
    memset(mismatched_key.statement[0].signature, 0, 64);
    mismatch_built = mismatch_built && vcs_zcode_science_statement_seal(
        &mismatched_key.statement[0], f->secret[0], f->pubkey[0]) ==
        VCS_ZCODE_SCIENCE_OK && hr_store_statement(
            workspace, &mismatched_key.statement[0], support,
            mismatched_key.statement_root[0]);
    HR_CHECK("declared-key-mismatch-fixture-builds", mismatch_built);
    hr_snapshot(snapshot, &mismatched_key, one, 1);
    *report = *sentinel;
    HR_CHECK("signed-envelope-authenticates-declared-reproducer",
        vcs_zcode_heuristic_replication_fold(
            workspace, &f->heuristic, &f->action, snapshot, 6000, report) ==
            VCS_ZCODE_ATTENTION_EVIDENCE &&
        hr_report_unchanged(report, sentinel));

    struct hr_fixture post_hoc_policy = *f;
    post_hoc_policy.statement[0] = f->statement[0];
    hr_root(post_hoc_policy.reproduction[0].comparison_policy_root, 251);
    bool post_hoc_policy_built = hr_store_reproduction(
        workspace, &post_hoc_policy.reproduction[0],
        post_hoc_policy.reproduction_root[0]);
    memcpy(post_hoc_policy.statement[0].predicate_body_root,
           post_hoc_policy.reproduction_root[0], 32);
    memcpy(post_hoc_policy.statement[0].activity_root,
           post_hoc_policy.reproduction[0].comparison_policy_root, 32);
    memset(post_hoc_policy.statement[0].signature, 0, 64);
    post_hoc_policy_built = post_hoc_policy_built &&
        vcs_zcode_science_statement_seal(
            &post_hoc_policy.statement[0], f->secret[0], f->pubkey[0]) ==
            VCS_ZCODE_SCIENCE_OK && hr_store_statement(
                workspace, &post_hoc_policy.statement[0], support,
                post_hoc_policy.statement_root[0]);
    HR_CHECK("post-hoc-comparison-policy-fixture-builds",
             post_hoc_policy_built);
    hr_snapshot(snapshot, &post_hoc_policy, one, 1);
    *report = *sentinel;
    HR_CHECK("signed-post-hoc-comparison-policy-refuses-atomically",
        vcs_zcode_heuristic_replication_fold(
            workspace, &f->heuristic, &f->action, snapshot, 6000, report) ==
            VCS_ZCODE_ATTENTION_EVIDENCE &&
        hr_report_unchanged(report, sentinel));
    return failures;
}

static int hr_check_ineligible_anchor_refusals(
    const char *workspace,
    struct hr_fixture *f,
    struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_replication_report *report,
    struct vcs_zcode_heuristic_replication_report *sentinel)
{
    int failures = 0;
    const struct {
        uint8_t status;
        const char *fixture_name;
        const char *refusal_name;
    } ineligible_anchors[] = {
        {VCS_ZCODE_BENCHMARK_NEGATIVE_RESULT,
         "negative-anchor-fixture-builds",
         "negative-anchor-cannot-qualify"},
        {VCS_ZCODE_BENCHMARK_NULL_RESULT,
         "null-anchor-fixture-builds",
         "null-anchor-cannot-qualify"},
        {VCS_ZCODE_BENCHMARK_EXECUTION_FAILED,
         "failed-anchor-fixture-builds",
         "failed-anchor-cannot-qualify"},
    };
    for (size_t i = 0;
         i < sizeof(ineligible_anchors) / sizeof(ineligible_anchors[0]); i++) {
        struct hr_fixture ineligible_anchor = *f;
        bool ineligible_anchor_built = hr_rewrite_anchor_status(
            workspace, &ineligible_anchor, ineligible_anchors[i].status);
        HR_CHECK(ineligible_anchors[i].fixture_name,
                 ineligible_anchor_built);
        hr_snapshot(snapshot, &ineligible_anchor, NULL, 0);
        *report = *sentinel;
        HR_CHECK(ineligible_anchors[i].refusal_name,
            vcs_zcode_heuristic_replication_fold(
                workspace, &f->heuristic, &f->action, snapshot, 6000,
                report) == VCS_ZCODE_ATTENTION_EVIDENCE &&
            hr_report_unchanged(report, sentinel));
    }
    return failures;
}

static int hr_check_inconsistent_row_refusals(
    const char *workspace,
    struct hr_fixture *f,
    struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_replication_report *report,
    struct vcs_zcode_heuristic_replication_report *sentinel,
    const size_t *one)
{
    int failures = 0;
    const struct {
        uint8_t status;
        uint8_t verdict;
        const char *fixture_name;
        const char *refusal_name;
    } inconsistent_rows[] = {
        {VCS_ZCODE_BENCHMARK_NEGATIVE_RESULT,
         VCS_ZCODE_REPRODUCTION_REPLICATED,
         "negative-replicated-fixture-builds",
         "negative-result-cannot-be-declared-replicated"},
        {VCS_ZCODE_BENCHMARK_NULL_RESULT,
         VCS_ZCODE_REPRODUCTION_REPLICATED,
         "null-replicated-fixture-builds",
         "null-result-cannot-be-declared-replicated"},
        {VCS_ZCODE_BENCHMARK_EXECUTION_FAILED,
         VCS_ZCODE_REPRODUCTION_REPLICATED,
         "failed-replicated-fixture-builds",
         "failed-result-cannot-be-declared-replicated"},
        {VCS_ZCODE_BENCHMARK_NULL_RESULT,
         VCS_ZCODE_REPRODUCTION_CONTRADICTED,
         "null-contradicted-fixture-builds",
         "null-result-cannot-be-declared-contradicted"},
        {VCS_ZCODE_BENCHMARK_EXECUTION_FAILED,
         VCS_ZCODE_REPRODUCTION_CONTRADICTED,
         "failed-contradicted-fixture-builds",
         "failed-result-cannot-be-declared-contradicted"},
    };
    for (size_t i = 0;
         i < sizeof(inconsistent_rows) / sizeof(inconsistent_rows[0]); i++) {
        struct hr_fixture inconsistent = *f;
        bool inconsistent_built = hr_rewrite_reproduced_status(
            workspace, &inconsistent, 0, inconsistent_rows[i].status,
            inconsistent_rows[i].verdict);
        HR_CHECK(inconsistent_rows[i].fixture_name, inconsistent_built);
        hr_snapshot(snapshot, &inconsistent, one, 1);
        *report = *sentinel;
        HR_CHECK(inconsistent_rows[i].refusal_name,
            vcs_zcode_heuristic_replication_fold(
                workspace, &f->heuristic, &f->action, snapshot, 6000,
                report) == VCS_ZCODE_ATTENTION_EVIDENCE &&
            hr_report_unchanged(report, sentinel));
    }
    return failures;
}

static int hr_check_negative_contradiction(
    const char *workspace,
    struct hr_fixture *f,
    struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_replication_report *report,
    const size_t *exact)
{
    int failures = 0;
    struct hr_fixture negative_contradiction = *f;
    bool negative_contradiction_built = hr_rewrite_reproduced_status(
        workspace, &negative_contradiction, 1,
        VCS_ZCODE_BENCHMARK_NEGATIVE_RESULT,
        VCS_ZCODE_REPRODUCTION_CONTRADICTED);
    HR_CHECK("negative-contradiction-fixture-builds",
             negative_contradiction_built);
    hr_snapshot(snapshot, &negative_contradiction, exact, 2);
    HR_CHECK("negative-result-is-an-honest-contradiction",
        vcs_zcode_heuristic_replication_fold(
            workspace, &f->heuristic, &f->action, snapshot, 6000, report) ==
            VCS_ZCODE_ATTENTION_OK && !report->qualified &&
        report->replicated_count == 1 && report->contradicted_count == 1 &&
        report->reason ==
            VCS_ZCODE_HEURISTIC_REPLICATION_REASON_CONTRADICTED);
    return failures;
}

static int hr_check_replayed_result_refusal(
    const char *workspace,
    struct hr_fixture *f,
    struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_replication_report *report,
    struct vcs_zcode_heuristic_replication_report *sentinel,
    const size_t *exact,
    struct vcs_zcode_science_relation_set_v1 *support)
{
    int failures = 0;
    struct hr_fixture replayed_result = *f;
    replayed_result.statement[1] = f->statement[1];
    memcpy(replayed_result.reproduction[1].reproduced_result_root,
           f->reproduced_root[0], 32);
    memcpy(replayed_result.reproduction[1].reproduced_environment_root,
           f->reproduced[0].achieved_environment_root, 32);
    bool result_replay_built = hr_store_reproduction(
        workspace, &replayed_result.reproduction[1],
        replayed_result.reproduction_root[1]);
    memcpy(replayed_result.statement[1].predicate_body_root,
           replayed_result.reproduction_root[1], 32);
    memcpy(replayed_result.statement[1].provenance_root,
           f->reproduced_root[0], 32);
    memset(replayed_result.statement[1].signature, 0, 64);
    result_replay_built = result_replay_built &&
        vcs_zcode_science_statement_seal(
            &replayed_result.statement[1], f->secret[1], f->pubkey[1]) ==
            VCS_ZCODE_SCIENCE_OK && hr_store_statement(
                workspace, &replayed_result.statement[1], support,
                replayed_result.statement_root[1]);
    HR_CHECK("replayed-result-fixture-builds", result_replay_built);
    hr_snapshot(snapshot, &replayed_result, exact, 2);
    *report = *sentinel;
    HR_CHECK("one-result-cannot-be-counted-by-two-signers",
        vcs_zcode_heuristic_replication_fold(
            workspace, &f->heuristic, &f->action, snapshot, 6000, report) ==
            VCS_ZCODE_ATTENTION_EVIDENCE &&
        hr_report_unchanged(report, sentinel));
    return failures;
}

static int hr_check_pre_study_refusal(
    const char *workspace,
    struct hr_fixture *f,
    struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_replication_report *report,
    struct vcs_zcode_heuristic_replication_report *sentinel)
{
    int failures = 0;
    struct hr_fixture pre_study = *f;
    pre_study.original.started_unix = 900;
    bool pre_study_built = hr_store_result(
        workspace, &pre_study.original, pre_study.original_root);
    struct vcs_zcode_science_relation_set_v1 empty = {
        .schema_version = VCS_ZCODE_SCIENCE_RELATION_SET_VERSION,
    };
    pre_study.anchor = f->anchor;
    memcpy(pre_study.anchor.provenance_root, pre_study.original_root, 32);
    memset(pre_study.anchor.signature, 0, 64);
    pre_study_built = pre_study_built &&
        vcs_zcode_science_statement_seal(
            &pre_study.anchor, f->evaluator_secret, f->evaluator_pubkey) ==
            VCS_ZCODE_SCIENCE_OK && hr_store_statement(
                workspace, &pre_study.anchor, &empty, pre_study.anchor_root);
    HR_CHECK("pre-study-result-fixture-builds", pre_study_built);
    hr_snapshot(snapshot, &pre_study, NULL, 0);
    *report = *sentinel;
    HR_CHECK("pre-study-benchmark-cannot-qualify",
        vcs_zcode_heuristic_replication_fold(
            workspace, &f->heuristic, &f->action, snapshot, 6000, report) ==
            VCS_ZCODE_ATTENTION_EVIDENCE &&
        hr_report_unchanged(report, sentinel));
    return failures;
}

static int hr_check_action_and_cutoff_refusals(
    const char *workspace,
    struct hr_fixture *f,
    struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_replication_report *report,
    struct vcs_zcode_heuristic_replication_report *sentinel,
    const size_t *one)
{
    int failures = 0;
    struct vcs_build_action_v1 noncanonical_action = f->action;
    noncanonical_action.flags_sha3[0] ^= 1u;
    hr_snapshot(snapshot, f, NULL, 0);
    *report = *sentinel;
    HR_CHECK("noncanonical-action-cannot-qualify",
        vcs_zcode_heuristic_replication_fold(
            workspace, &f->heuristic, &noncanonical_action,
            snapshot, 6000, report) == VCS_ZCODE_ATTENTION_EVIDENCE &&
        hr_report_unchanged(report, sentinel));

    hr_snapshot(snapshot, f, one, 1);
    *report = *sentinel;
    HR_CHECK("future-cutoff-refuses-atomically",
        vcs_zcode_heuristic_replication_fold(
            workspace, &f->heuristic, &f->action, snapshot, 1499, report) ==
            VCS_ZCODE_ATTENTION_EVIDENCE &&
        hr_report_unchanged(report, sentinel));
    return failures;
}

static int hr_check_retained_frontier_states(
    const char *workspace,
    struct hr_fixture *f,
    struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *lifecycle,
    struct vcs_zcode_attention_qualified_report *qualified,
    size_t *selected,
    const size_t *exact)
{
    int failures = 0;
    hr_lifecycle_snapshot(lifecycle, f);
    hr_snapshot(snapshot, f, exact, 2);
    HR_CHECK("retained-and-replicated-enters-attention-frontier",
        hr_select(workspace, f, lifecycle, snapshot, selected,
                  qualified) == VCS_ZCODE_ATTENTION_OK && *selected == 0 &&
        qualified->verified_count == 1 && qualified->retained_count == 1 &&
        qualified->qualified_count == 1 &&
        qualified->choice.frontier.input_count == 1);
    return failures;
}

static int hr_check_retained_below_threshold(
    const char *workspace,
    struct hr_fixture *f,
    struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *lifecycle,
    struct vcs_zcode_attention_qualified_report *qualified,
    size_t *selected,
    const size_t *one,
    const size_t *contradicted)
{
    int failures = 0;
    hr_snapshot(snapshot, f, one, 1);
    *selected = SIZE_MAX;
    HR_CHECK("retained-below-threshold-is-ineligible-not-retired",
        hr_select(workspace, f, lifecycle, snapshot, selected,
                  qualified) == VCS_ZCODE_ATTENTION_OK &&
        *selected == SIZE_MAX &&
        qualified->retained_count == 1 && qualified->qualified_count == 0 &&
        qualified->retained_unqualified_count == 1 &&
        qualified->retired_count == 0);

    hr_snapshot(snapshot, f, contradicted, 3);
    *selected = SIZE_MAX;
    HR_CHECK("contradiction-blocks-attention-without-retirement",
        hr_select(workspace, f, lifecycle, snapshot, selected,
                  qualified) == VCS_ZCODE_ATTENTION_OK &&
        *selected == SIZE_MAX &&
        qualified->retained_unqualified_count == 1 &&
        qualified->retired_count == 0);
    return failures;
}

static int hr_check_retracted_row_ineligible(
    const char *workspace,
    struct hr_fixture *f,
    struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *lifecycle,
    struct vcs_zcode_attention_qualified_report *qualified,
    struct vcs_zcode_attention_qualified_report *qualified_before,
    size_t *selected,
    const size_t *exact,
    uint8_t *missing)
{
    int failures = 0;
    struct vcs_zcode_science_relation_set_v1 retract_relations = {
        .schema_version = VCS_ZCODE_SCIENCE_RELATION_SET_VERSION,
        .row_count = 1,
        .rows = {{.type = VCS_ZCODE_SCIENCE_RELATION_RETRACTION}},
    };
    memcpy(retract_relations.rows[0].statement_root, f->anchor_root, 32);
    struct vcs_zcode_science_statement_v1 retraction = f->anchor;
    retraction.profile = VCS_ZCODE_SCIENCE_PROFILE_RETRACTION;
    retraction.relation_count = 1;
    retraction.relation_types = VCS_ZCODE_SCIENCE_RELATION_MASK(
        VCS_ZCODE_SCIENCE_RELATION_RETRACTION);
    (void)vcs_zcode_science_relation_set_root(
        &retract_relations, retraction.relations_root);
    retraction.observed_unix = 1600;
    memset(retraction.signature, 0, sizeof(retraction.signature));
    uint8_t retraction_root[32];
    bool retraction_built = vcs_zcode_science_statement_seal(
            &retraction, f->evaluator_secret, f->evaluator_pubkey) ==
            VCS_ZCODE_SCIENCE_OK &&
        hr_store_statement(workspace, &retraction, &retract_relations,
                           retraction_root);
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 retired = *lifecycle;
    retired.statement_count = 2;
    memcpy(retired.statement_roots[1], retraction_root, 32);
    hr_sort(retired.statement_roots, 2);
    hr_snapshot(snapshot, f, exact, 2);
    *selected = SIZE_MAX;
    HR_CHECK("qualified-retracted-row-remains-ineligible",
        retraction_built &&
        hr_select(workspace, f, &retired, snapshot, selected,
                  qualified) == VCS_ZCODE_ATTENTION_OK &&
        *selected == SIZE_MAX && qualified->retained_count == 0 &&
        qualified->qualified_count == 0 && qualified->retired_count == 1);
    memcpy(snapshot->statement_roots[0], missing, 32);
    hr_sort(snapshot->statement_roots, 2);
    memset(qualified, 0x7b, sizeof(*qualified));
    *qualified_before = *qualified;
    HR_CHECK("malformed-replication-in-retired-row-poisons-batch",
        hr_select(workspace, f, &retired, snapshot, selected,
                  qualified) == VCS_ZCODE_ATTENTION_EVIDENCE &&
        memcmp(qualified, qualified_before, sizeof(*qualified)) == 0);
    return failures;
}

static int hr_check_generation_duplicate_refusal(
    const char *workspace,
    struct hr_fixture *f,
    struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *lifecycle,
    struct vcs_zcode_attention_qualified_report *qualified,
    struct vcs_zcode_attention_qualified_report *qualified_before,
    size_t *selected,
    const size_t *exact)
{
    int failures = 0;
    struct vcs_zcode_attention_bid_v1 generation_bids[2] = {f->bid, f->bid};
    struct vcs_zcode_heuristic_v1 generation_heuristics[2] = {
        f->heuristic, f->heuristic
    };
    struct vcs_zcode_science_statement_v1 generation_anchors[2] = {
        f->anchor, f->anchor
    };
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 generation_lifecycle[2];
    struct vcs_build_action_v1 generation_actions[2] = {f->action, f->action};
    struct vcs_zcode_heuristic_replication_snapshot_v1 generation_replication[2];
    generation_bids[1].expected_user_value_bp++;
    (void)vcs_zcode_attention_bid_root(
        &generation_bids[1], generation_anchors[1].predicate_body_root);
    memset(generation_anchors[1].signature, 0,
           sizeof(generation_anchors[1].signature));
    struct vcs_zcode_science_relation_set_v1 no_relations = {
        .schema_version = VCS_ZCODE_SCIENCE_RELATION_SET_VERSION,
    };
    bool generation_built = vcs_zcode_science_statement_seal(
            &generation_anchors[1], f->evaluator_secret,
            f->evaluator_pubkey) == VCS_ZCODE_SCIENCE_OK;
    uint8_t second_anchor_root[32];
    generation_built = generation_built && hr_store_statement(
        workspace, &generation_anchors[1], &no_relations,
        second_anchor_root);
    hr_lifecycle_snapshot(&generation_lifecycle[0], f);
    generation_lifecycle[1] = generation_lifecycle[0];
    memcpy(generation_lifecycle[1].anchor_statement_root,
           second_anchor_root, 32);
    memcpy(generation_lifecycle[1].statement_roots[0],
           second_anchor_root, 32);
    hr_snapshot(&generation_replication[0], f, exact, 2);
    hr_snapshot(&generation_replication[1], f, NULL, 0);
    memcpy(generation_replication[1].anchor_statement_root,
           second_anchor_root, 32);
    memset(qualified, 0x7b, sizeof(*qualified));
    *qualified_before = *qualified;
    *selected = SIZE_MAX;
    HR_CHECK("unqualified-generation-cannot-hide-retained-duplicate",
        generation_built &&
        vcs_zcode_attention_frontier_next_verified_with_lifecycle_and_replication(
            workspace, generation_bids, 2, generation_heuristics, NULL, 0,
            generation_anchors, generation_lifecycle, generation_actions,
            generation_replication, &f->focus, f->bid.priority_policy_root,
            lifecycle->local_policy_root, snapshot->local_policy_root,
            f->bid.bid_evaluator_root, f->evaluator_pubkey, 6000,
            selected, 1, qualified) == VCS_ZCODE_ATTENTION_DUPLICATE &&
        *selected == SIZE_MAX &&
        memcmp(qualified, qualified_before, sizeof(*qualified)) == 0);
    return failures;
}

static int hr_check_accepted_replication_poison(
    const char *workspace,
    struct hr_fixture *f,
    struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *lifecycle,
    struct vcs_zcode_attention_qualified_report *qualified,
    struct vcs_zcode_attention_qualified_report *qualified_before,
    size_t *selected,
    const size_t *exact,
    uint8_t *missing)
{
    int failures = 0;
    hr_snapshot(snapshot, f, exact, 2);
    memcpy(snapshot->statement_roots[0], missing, 32);
    hr_sort(snapshot->statement_roots, 2);
    memset(qualified, 0x7b, sizeof(*qualified));
    *qualified_before = *qualified;
    *selected = SIZE_MAX;
    HR_CHECK("malformed-accepted-replication-poisons-attention-atomically",
        hr_select(workspace, f, lifecycle, snapshot, selected,
                  qualified) == VCS_ZCODE_ATTENTION_EVIDENCE &&
        *selected == SIZE_MAX &&
        memcmp(qualified, qualified_before, sizeof(*qualified)) == 0);
    return failures;
}

static int hr_check_experience_compiler_replicated(
    const char *workspace,
    struct hr_fixture *f,
    struct hr_experience_fixture *experience,
    struct zcl_experience_compilation_v1 *compiled)
{
    int failures = 0;
    bool experience_built = hr_experience_build(
        workspace, f, experience);
    struct vcs_zcode_heuristic_replication_report experience_replication;
    HR_CHECK("experience-compiler-returns-only-replicated-predicate-lesson",
        experience_built && vcs_zcode_heuristic_replication_fold(
            workspace, &experience->heuristic, &f->action,
            &experience->replication, 6000, &experience_replication) ==
                VCS_ZCODE_ATTENTION_OK &&
        zcl_experience_compile(
            &experience->episode, compiled) ==
                ZCL_EXPERIENCE_COMPILATION_OK &&
        compiled->captured && compiled->lesson_relevant &&
        compiled->replication_qualified &&
        compiled->replication_reason ==
            VCS_ZCODE_HEURISTIC_REPLICATION_REASON_NONE &&
        compiled->replicated_count == 2 &&
        compiled->required_reproductions == 2 &&
        memcmp(compiled->outcome_predicate_root,
               experience->claim_roots[0], 32) == 0 &&
        memcmp(compiled->benchmark_action_root,
               experience->story_event.action_root, 32) == 0 &&
        memcmp(compiled->study_root, f->study_root, 32) == 0 &&
        memcmp(compiled->original_result_root, f->original_root, 32) == 0 &&
        memcmp(compiled->replication_snapshot_root,
               experience_replication.snapshot_root, 32) == 0);
    return failures;
}

static int hr_check_experience_below_threshold(
    struct hr_experience_fixture *experience,
    const struct zcl_experience_compilation_v1 *zero_compilation)
{
    int failures = 0;
    struct vcs_zcode_heuristic_replication_snapshot_v1 below =
        experience->replication;
    below.statement_count = 1;
    memset(below.statement_roots[1], 0, 32);
    struct zcl_experience_episode_v1 below_episode = experience->episode;
    below_episode.replication_acceptance = &below;
    struct zcl_experience_compilation_v1 below_compilation;
    HR_CHECK("experience-below-replication-threshold-captures-no-lesson",
        zcl_experience_compile(&below_episode, &below_compilation) ==
            ZCL_EXPERIENCE_COMPILATION_OK &&
        below_compilation.captured && !below_compilation.lesson_relevant &&
        !below_compilation.replication_qualified &&
        below_compilation.replication_reason ==
            VCS_ZCODE_HEURISTIC_REPLICATION_REASON_BELOW_THRESHOLD &&
        below_compilation.replicated_count == 1 &&
        below_compilation.required_reproductions == 2 &&
        memcmp(below_compilation.derived_rule_root,
               zero_compilation->derived_rule_root, 32) == 0);
    return failures;
}

static int hr_check_experience_contradiction(
    struct hr_experience_fixture *experience)
{
    int failures = 0;
    struct vcs_zcode_heuristic_replication_snapshot_v1
        contradicted_experience =
        experience->replication;
    memcpy(contradicted_experience.statement_roots[0],
           experience->replication_statement_roots[0], 32);
    memcpy(contradicted_experience.statement_roots[1],
           experience->replication_statement_roots[3], 32);
    hr_sort(contradicted_experience.statement_roots, 2);
    struct zcl_experience_episode_v1 contradicted_episode =
        experience->episode;
    contradicted_episode.replication_acceptance =
        &contradicted_experience;
    struct zcl_experience_compilation_v1 contradicted_compilation;
    HR_CHECK("experience-contradiction-captures-but-never-grants-lesson",
        zcl_experience_compile(
            &contradicted_episode, &contradicted_compilation) ==
                ZCL_EXPERIENCE_COMPILATION_OK &&
        contradicted_compilation.captured &&
        !contradicted_compilation.lesson_relevant &&
        !contradicted_compilation.replication_qualified &&
        contradicted_compilation.replication_reason ==
            VCS_ZCODE_HEURISTIC_REPLICATION_REASON_CONTRADICTED &&
        contradicted_compilation.replicated_count == 1);
    return failures;
}

static int hr_check_experience_predicate_mutations(
    struct hr_experience_fixture *experience,
    const struct zcl_experience_compilation_v1 *zero_compilation)
{
    int failures = 0;
    bool predicate_mutations_refused = true;
    for (size_t i = 0; i < 32; i++) {
        struct zcl_ontology_predicate_v1 predicate = experience->predicate;
        predicate.term_root[i] ^= (uint8_t)(i + 1u);
        struct zcl_experience_episode_v1 episode = experience->episode;
        episode.outcome_predicate = &predicate;
        struct zcl_experience_compilation_v1 refused;
        memset(&refused, 0x5a, sizeof(refused));
        predicate_mutations_refused = predicate_mutations_refused &&
            zcl_experience_compile(&episode, &refused) ==
                ZCL_EXPERIENCE_COMPILATION_REPORT &&
            memcmp(&refused, zero_compilation, sizeof(refused)) == 0;
    }
    HR_CHECK("experience-predicate-byte-mutation-property-refuses-all",
             predicate_mutations_refused);
    return failures;
}

static int hr_check_experience_refusals(
    struct hr_fixture *f,
    struct hr_experience_fixture *experience,
    const struct zcl_experience_compilation_v1 *zero_compilation)
{
    int failures = 0;
    struct vcs_build_action_v1 wrong_action = f->action;
    wrong_action.source_sha256[0] ^= 1u;
    struct zcl_experience_episode_v1 wrong_action_episode =
        experience->episode;
    wrong_action_episode.benchmark_action = &wrong_action;
    struct zcl_experience_compilation_v1 refused_compilation;
    memset(&refused_compilation, 0x5a, sizeof(refused_compilation));
    HR_CHECK("experience-wrong-benchmark-generation-refuses-atomically",
        zcl_experience_compile(
            &wrong_action_episode, &refused_compilation) ==
                ZCL_EXPERIENCE_COMPILATION_REPLICATION &&
        memcmp(&refused_compilation, zero_compilation,
               sizeof(refused_compilation)) == 0);

    struct vcs_zcode_attention_bid_v1 wrong_evidence_bid = experience->bid;
    wrong_evidence_bid.evidence_root[0] ^= 1u;
    struct zcl_experience_episode_v1 wrong_evidence_episode =
        experience->episode;
    wrong_evidence_episode.attention_bid = &wrong_evidence_bid;
    memset(&refused_compilation, 0x5a, sizeof(refused_compilation));
    HR_CHECK("experience-stale-original-result-bid-refuses-atomically",
        zcl_experience_compile(
            &wrong_evidence_episode, &refused_compilation) ==
                ZCL_EXPERIENCE_COMPILATION_REPLICATION &&
        memcmp(&refused_compilation, zero_compilation,
               sizeof(refused_compilation)) == 0);

    struct zcl_experience_episode_v1 stale_cutoff_episode =
        experience->episode;
    stale_cutoff_episode.observed_at_unix = 1400;
    memset(&refused_compilation, 0x5a, sizeof(refused_compilation));
    HR_CHECK("experience-future-reproduction-at-stale-cutoff-refuses",
        zcl_experience_compile(
            &stale_cutoff_episode, &refused_compilation) ==
                ZCL_EXPERIENCE_COMPILATION_REPLICATION &&
        memcmp(&refused_compilation, zero_compilation,
               sizeof(refused_compilation)) == 0);

    struct vcs_zcode_heuristic_replication_snapshot_v1 wrong_replication =
        experience->replication;
    wrong_replication.statement_roots[0][0] ^= 1u;
    struct zcl_experience_episode_v1 wrong_replication_episode =
        experience->episode;
    wrong_replication_episode.replication_acceptance = &wrong_replication;
    memset(&refused_compilation, 0x5a, sizeof(refused_compilation));
    HR_CHECK("experience-missing-accepted-reproduction-refuses-atomically",
        zcl_experience_compile(
            &wrong_replication_episode, &refused_compilation) ==
                ZCL_EXPERIENCE_COMPILATION_REPLICATION &&
        memcmp(&refused_compilation, zero_compilation,
               sizeof(refused_compilation)) == 0);

    struct zcl_experience_episode_v1 incomplete_episode = experience->episode;
    incomplete_episode.outcome_predicate = NULL;
    memset(&refused_compilation, 0x5a, sizeof(refused_compilation));
    HR_CHECK("experience-partial-scientific-bundle-fails-closed",
        zcl_experience_compile(&incomplete_episode, &refused_compilation) ==
            ZCL_EXPERIENCE_COMPILATION_NULL &&
        memcmp(&refused_compilation, zero_compilation,
               sizeof(refused_compilation)) == 0);

    union {
        struct zcl_ontology_predicate_v1 predicate;
        struct zcl_experience_compilation_v1 output;
    } optional_alias;
    optional_alias.predicate = experience->predicate;
    struct zcl_ontology_predicate_v1 optional_alias_before =
        optional_alias.predicate;
    struct zcl_experience_episode_v1 optional_alias_episode =
        experience->episode;
    optional_alias_episode.outcome_predicate = &optional_alias.predicate;
    HR_CHECK("experience-optional-evidence-alias-refuses-without-write",
        zcl_experience_compile(
            &optional_alias_episode, &optional_alias.output) ==
                ZCL_EXPERIENCE_COMPILATION_ALIAS &&
        memcmp(&optional_alias.predicate, &optional_alias_before,
               sizeof(optional_alias_before)) == 0);
    return failures;
}

static int hr_check_experience_replica(
    const char *workspace,
    struct zcl_experience_compilation_v1 *compiled)
{
    int failures = 0;
    char experience_replica[192];
    int experience_replica_n = snprintf(
        experience_replica, sizeof(experience_replica), "%s.experience",
        workspace);
    test_cleanup_tmpdir(experience_replica);
    struct hr_fixture replica_fixture;
    struct hr_experience_fixture replica_experience;
    struct zcl_experience_compilation_v1 replica_compiled;
    bool experience_reproduced = experience_replica_n > 0 &&
        (size_t)experience_replica_n < sizeof(experience_replica) &&
        mkdir(experience_replica, 0700) == 0 &&
        vcs_object_store_init(experience_replica) &&
        hr_fixture_build(experience_replica, &replica_fixture) &&
        hr_experience_build(
            experience_replica, &replica_fixture, &replica_experience) &&
        zcl_experience_compile(&replica_experience.episode,
                               &replica_compiled) ==
            ZCL_EXPERIENCE_COMPILATION_OK &&
        replica_compiled.lesson_relevant &&
        memcmp(&replica_compiled, compiled, sizeof(*compiled)) == 0;
    HR_CHECK("experience-independent-workspace-reproduces-exact-view",
             experience_reproduced);
    test_cleanup_tmpdir(experience_replica);
    return failures;
}

static int hr_check_empty_scientific_frontier(
    const char *workspace,
    struct hr_fixture *f,
    struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *lifecycle,
    struct vcs_zcode_attention_qualified_report *qualified)
{
    int failures = 0;
    memset(qualified, 0x7b, sizeof(*qualified));
    HR_CHECK("empty-scientific-frontier-has-exact-zero-counts",
        vcs_zcode_attention_frontier_next_verified_with_lifecycle_and_replication(
            workspace, NULL, 0, NULL, NULL, 0, NULL, NULL, NULL, NULL,
            &f->focus, f->bid.priority_policy_root,
            lifecycle->local_policy_root, snapshot->local_policy_root,
            f->bid.bid_evaluator_root, f->evaluator_pubkey, 6000,
            NULL, 0, qualified) == VCS_ZCODE_ATTENTION_OK &&
        qualified->verified_count == 0 && qualified->retained_count == 0 &&
        qualified->qualified_count == 0 &&
        qualified->retained_unqualified_count == 0 &&
        qualified->retired_count == 0 &&
        qualified->choice.frontier.input_count == 0);
    return failures;
}

/* ── SLH-DSA-SHAKE-192s signed replication receipts, pq.v1 ───────────── */

#define HRPQ_WIRE ZCODE_HEURISTIC_REPLICATION_PQ_WIRE_BYTES
#define HRPQ_BODY ZCODE_HEURISTIC_REPLICATION_PQ_BODY_BYTES
#define HRPQ_SIG ZCODE_HEURISTIC_REPLICATION_PQ_SIG_BYTES
#define HRPQ_PK ZCODE_HEURISTIC_REPLICATION_PQ_PK_BYTES
#define HRPQ_SK ZCODE_HEURISTIC_REPLICATION_PQ_SK_BYTES
#define HRPQ_DOMAIN ZCODE_HEURISTIC_REPLICATION_PQ_DOMAIN
#define HRPQ_OK ZCODE_HEURISTIC_REPLICATION_PQ_OK
#define HRPQ_ERROR(name_) ZCODE_HEURISTIC_REPLICATION_PQ_##name_##_ERROR

_Static_assert(HRPQ_WIRE == 16513u && HRPQ_BODY == 289u &&
                   HRPQ_SIG == 16224u,
               "heuristic replication pq.v1 is a 289-byte body and a "
               "16224-byte SLH-DSA-SHAKE-192s signature");

struct hr_pq_fixture {
    struct zcode_heuristic_replication_pq receipt;
    uint8_t replicator_pk[HRPQ_PK];
    uint8_t replicator_sk[HRPQ_SK];
    /* The author is named, never asked to sign or verify: bytes suffice. */
    uint8_t author_pk[HRPQ_PK];
};

/* Full-sized alias buffers: the byte view of each union covers its widest
 * member, so no alias case reads or writes outside the union. Every view of
 * hr_pq_alias starts at the same address; each hr_pq_out_then_* puts one
 * more span just past a wire-sized output. */
union hr_pq_alias {
    struct zcode_heuristic_replication_pq receipt;
    uint8_t wire[HRPQ_WIRE];
    uint8_t secret[HRPQ_SK];
    struct {
        uint8_t seed[HRPQ_SK - HRPQ_PK];
        uint8_t public_key[HRPQ_PK];
    } halves;
    uint8_t public_key[HRPQ_PK];
    size_t length;
};

union hr_pq_out_then_length {
    struct {
        uint8_t wire[HRPQ_WIRE];
        size_t length;
    } spans;
    uint8_t flat[HRPQ_WIRE + 16u];
};

union hr_pq_out_then_public_key {
    struct {
        uint8_t wire[HRPQ_WIRE];
        uint8_t public_key[HRPQ_PK];
    } spans;
    uint8_t flat[HRPQ_WIRE + HRPQ_PK];
};

union hr_pq_out_then_secret {
    struct {
        uint8_t wire[HRPQ_WIRE];
        uint8_t secret[HRPQ_SK];
    } spans;
    uint8_t flat[HRPQ_WIRE + HRPQ_SK];
};

union hr_pq_out_then_receipt {
    struct {
        uint8_t wire[HRPQ_WIRE];
        struct zcode_heuristic_replication_pq receipt;
    } spans;
    uint8_t flat[HRPQ_WIRE + 16u +
                 sizeof(struct zcode_heuristic_replication_pq)];
};

_Static_assert(offsetof(union hr_pq_out_then_length, spans.length) <
                   HRPQ_WIRE + 16u,
               "the declared capacity reaches the length output");
_Static_assert(offsetof(union hr_pq_out_then_public_key, spans.public_key) ==
                   HRPQ_WIRE,
               "the public key follows the wire-sized output directly");
_Static_assert(offsetof(union hr_pq_out_then_secret, spans.secret) ==
                   HRPQ_WIRE,
               "the secret key follows the wire-sized output directly");
_Static_assert(offsetof(union hr_pq_out_then_receipt, spans.receipt) <
                   HRPQ_WIRE + 16u,
               "the declared capacity reaches the receipt");

static bool hr_pq_all_bytes(const uint8_t *bytes, size_t len, uint8_t value)
{
    for (size_t i = 0; i < len; i++)
        if (bytes[i] != value) return false;
    return true;
}

/* Arm the sentinel outputs, then report whether a refusal left them so. */
static void hr_pq_arm(uint8_t out[HRPQ_WIRE], size_t *out_len)
{
    memset(out, 0xa5, HRPQ_WIRE);
    *out_len = SIZE_MAX;
}

static bool hr_pq_out_kept(const uint8_t out[HRPQ_WIRE], size_t out_len)
{
    return out_len == SIZE_MAX && hr_pq_all_bytes(out, HRPQ_WIRE, 0xa5);
}

static bool hr_pq_hash_is(const uint8_t *bytes, const char *hex)
{
    uint8_t expected[32];
    return zcl_hex_decode_lower(hex, expected, sizeof(expected)) &&
           memcmp(bytes, expected, sizeof(expected)) == 0;
}

static bool hr_pq_fixture_build(struct hr_pq_fixture *f)
{
    /* Public test material from ACVP keyGen SHAKE-192s tcId 51, the key
     * test_appb_bundle.c pins too. A secret key ends in its public key. */
    memset(f, 0, sizeof(*f));
    f->receipt = (struct zcode_heuristic_replication_pq){
        .replicated_at_unix = INT64_C(0x0102030405060708),
        .sample_count = UINT64_C(0x1122334455667788),
        .delta_bps = 0,
        .target_triple = "x86_64-unknown-linux-gnu",
    };
    hr_root(f->receipt.heuristic_root, 0x11);
    hr_root(f->receipt.baseline_root, 0x22);
    hr_root(f->receipt.dataset_root, 0x33);
    if (!zcl_hex_decode_lower(
            "8732621860e9a6e1887be55f7af692b98eb4c10b2599f94a"
            "d5cc9d6470d8b21136158e8b1710f1fbe03eced37ed4ac68"
            "53fc64d46d7e1653ebbb36ed5fbc12c6e7cef3cb756482c8"
            "c620452e864e8497e1b38a7b04449219acd9e4393f9c88ef",
            f->replicator_sk, sizeof(f->replicator_sk)))
        return false;
    memcpy(f->replicator_pk, f->replicator_sk + HRPQ_SK - HRPQ_PK, HRPQ_PK);
    for (size_t i = 0; i < HRPQ_PK; i++)
        f->author_pk[i] = (uint8_t)(0xa0u + i);
    memcpy(f->receipt.replicator_pk, f->replicator_pk, HRPQ_PK);
    memcpy(f->receipt.author_pk, f->author_pk, HRPQ_PK);
    return true;
}

/* Every signed field of a equals the field of b; the signature is not
 * compared. */
static bool hr_pq_same_fields(const struct zcode_heuristic_replication_pq *a,
    const struct zcode_heuristic_replication_pq *b)
{
    return memcmp(a->heuristic_root, b->heuristic_root, 32) == 0 &&
           memcmp(a->baseline_root, b->baseline_root, 32) == 0 &&
           memcmp(a->dataset_root, b->dataset_root, 32) == 0 &&
           memcmp(a->replicator_pk, b->replicator_pk, HRPQ_PK) == 0 &&
           memcmp(a->author_pk, b->author_pk, HRPQ_PK) == 0 &&
           a->replicated_at_unix == b->replicated_at_unix &&
           a->sample_count == b->sample_count &&
           a->delta_bps == b->delta_bps &&
           a->replication_flags == b->replication_flags &&
           memcmp(a->target_triple, b->target_triple,
                  ZCODE_HEURISTIC_REPLICATION_PQ_TARGET_BYTES) == 0;
}

/* Sign a copy of the fixture receipt, then verify the wire back. */
static bool hr_pq_roundtrip(const struct hr_pq_fixture *f,
    const struct zcode_heuristic_replication_pq *receipt,
    uint8_t wire[HRPQ_WIRE],
    struct zcode_heuristic_replication_pq *decoded)
{
    size_t wire_len = 0;
    memset(decoded, 0, sizeof(*decoded));
    return zcode_heuristic_replication_pq_sign(receipt, f->replicator_pk,
               f->replicator_sk, wire, HRPQ_WIRE, &wire_len) == HRPQ_OK &&
           wire_len == HRPQ_WIRE &&
           zcode_heuristic_replication_pq_verify(wire, HRPQ_WIRE,
               f->replicator_pk, decoded) == HRPQ_OK;
}

static int hr_check_pq_wire(const struct hr_pq_fixture *f,
                            uint8_t wire[HRPQ_WIRE])
{
    /* 0x0102030405060708 and 0x1122334455667788 with the least significant
     * byte first, as the wire comment in the header describes them. The
     * delta is zero: an exact replay. */
    static const uint8_t at_unix[8] = {8, 7, 6, 5, 4, 3, 2, 1};
    static const uint8_t samples[8] = {0x88, 0x77, 0x66, 0x55,
                                       0x44, 0x33, 0x22, 0x11};
    uint8_t expected[HRPQ_BODY], roomy[HRPQ_WIRE + 16u];
    size_t wire_len = 0;
    int failures = 0;
    memset(wire, 0, HRPQ_WIRE);
    memset(roomy, 0xa5, sizeof(roomy));
    /* One SLH-DSA-SHAKE-192s sign costs about a second, so each sign in this
     * file carries every check that can share it. */
    enum zcode_heuristic_replication_pq_error error =
        zcode_heuristic_replication_pq_sign(&f->receipt, f->replicator_pk,
            f->replicator_sk, roomy, sizeof(roomy), &wire_len);
    memcpy(wire, roomy, HRPQ_WIRE);
    HR_CHECK("pq-sign-writes-the-exact-wire-length",
             error == HRPQ_OK && wire_len == HRPQ_WIRE);
    HR_CHECK("pq-sign-leaves-bytes-past-the-wire-untouched",
             error == HRPQ_OK &&
                 hr_pq_all_bytes(roomy + HRPQ_WIRE,
                                 sizeof(roomy) - HRPQ_WIRE, 0xa5));
    HR_CHECK("pq-wire-header-is-magic-version-and-algorithm",
             error == HRPQ_OK && memcmp(wire, "Z23HRPQ", 7) == 0 &&
                 wire[7] == 1 && wire[8] == 1);

    /* The canonical encoding, written here by hand from that comment. The
     * zero delta and the zero flags stay zero. */
    memset(expected, 0, sizeof(expected));
    memcpy(expected, "Z23HRPQ", 7);
    expected[7] = 1;
    expected[8] = 1;
    memset(expected + 9, 0x11, 32);
    memset(expected + 41, 0x22, 32);
    memset(expected + 73, 0x33, 32);
    memcpy(expected + 105, f->replicator_pk, HRPQ_PK);
    memcpy(expected + 153, f->author_pk, HRPQ_PK);
    memcpy(expected + 201, at_unix, 8);
    memcpy(expected + 209, samples, 8);
    memcpy(expected + 225, "x86_64-unknown-linux-gnu", 24);
    HR_CHECK("pq-wire-body-is-the-canonical-little-endian-encoding",
             error == HRPQ_OK && memcmp(wire, expected, HRPQ_BODY) == 0);
    return failures;
}

static int hr_check_pq_verify(const struct hr_pq_fixture *f,
                              const uint8_t wire[HRPQ_WIRE])
{
    struct zcode_heuristic_replication_pq decoded;
    uint8_t digest[32], signature_hash[32];
    int failures = 0;
    memset(&decoded, 0x5a, sizeof(decoded));
    enum zcode_heuristic_replication_pq_error error =
        zcode_heuristic_replication_pq_verify(wire, HRPQ_WIRE,
                                              f->replicator_pk, &decoded);
    HR_CHECK("pq-verify-accepts-a-well-formed-receipt-under-its-pin",
             error == HRPQ_OK);
    /* The wire was built by hand in hr_check_pq_wire; decoding it must give
     * back exactly the fixture's ten signed fields and the wire's signature. */
    HR_CHECK("pq-verify-decodes-every-signed-field",
             error == HRPQ_OK && hr_pq_same_fields(&decoded, &f->receipt));
    HR_CHECK("pq-verify-fills-the-signature-from-the-wire",
             error == HRPQ_OK &&
                 memcmp(decoded.signature, wire + HRPQ_BODY, HRPQ_SIG) == 0);
    /* An exact replay: a zero delta is a result, not a missing one. */
    HR_CHECK("pq-an-exact-replay-with-a-zero-delta-is-carried",
             error == HRPQ_OK && f->receipt.delta_bps == 0 &&
                 decoded.delta_bps == 0);
    error = zcode_heuristic_replication_pq_verify(wire, HRPQ_WIRE, NULL,
                                                  NULL);
    HR_CHECK("pq-verify-alone-needs-neither-a-pin-nor-an-output",
             error == HRPQ_OK);
    error = zcode_heuristic_replication_pq_verify(wire, HRPQ_WIRE,
                                                  f->author_pk, NULL);
    HR_CHECK("pq-verify-refuses-a-foreign-pin",
             error == HRPQ_ERROR(PIN));
    /* The pin is compared over all 48 bytes, the last one included. */
    uint8_t near_pin[HRPQ_PK];
    memcpy(near_pin, f->replicator_pk, HRPQ_PK);
    near_pin[HRPQ_PK - 1u] ^= 1u;
    error = zcode_heuristic_replication_pq_verify(wire, HRPQ_WIRE, near_pin,
                                                  NULL);
    HR_CHECK("pq-verify-refuses-a-pin-differing-in-its-last-byte",
             error == HRPQ_ERROR(PIN));

    /* An independent SHA3-256 of the envelope frame, derived with OpenSSL
     * from the pinned body: "z23.slhdsa.env.v1" NUL, alg 1, domain length
     * 37, the domain, le64(289) and SHA3-256(body). */
    HR_CHECK("pq-envelope-digest-matches-an-independent-sha3-kat",
             zcl_slhdsa_envelope_digest(ZCL_SLHDSA_ENV_SHAKE_192S,
                                        HRPQ_DOMAIN, wire, HRPQ_BODY,
                                        digest) &&
                 hr_pq_hash_is(digest,
                     "5b6ede5bf09b5007d0b1a1e99a8f7ab9"
                     "7a5587389ae8d1a9a25cb8aaae726e13"));
    /* Nothing but that digest is signed: an empty context, no framing. */
    HR_CHECK("pq-signature-is-a-pure-fips-205-signature-over-that-digest",
             zcl_slhdsa_verify(ZCL_SLHDSA_SHAKE_192S, f->replicator_pk,
                               HRPQ_PK, digest, sizeof(digest), NULL, 0,
                               wire + HRPQ_BODY, HRPQ_SIG) ==
                 ZCL_SLHDSA_OK);
    /* Deterministic signing: this key and body give exactly these bytes, in
     * every build, which is also the witness that signing is deterministic. */
    sha3_256(wire + HRPQ_BODY, HRPQ_SIG, signature_hash);
    HR_CHECK("pq-signature-bytes-are-the-pinned-deterministic-signature",
             hr_pq_hash_is(signature_hash,
                 "3c84d49e821011eb9074986863e912e3"
                 "e6242256ed2892fb27f186cae928695d"));
    return failures;
}

static bool hr_pq_sign_refuses(
    const struct hr_pq_fixture *f,
    const struct zcode_heuristic_replication_pq *receipt,
    enum zcode_heuristic_replication_pq_error expected)
{
    uint8_t out[HRPQ_WIRE];
    size_t out_len = SIZE_MAX;
    memset(out, 0xa5, sizeof(out));
    return zcode_heuristic_replication_pq_sign(receipt, f->replicator_pk,
               f->replicator_sk, out, sizeof(out), &out_len) == expected &&
           out_len == SIZE_MAX &&
           hr_pq_all_bytes(out, sizeof(out), 0xa5);
}

static int hr_check_pq_sign_refusals(const struct hr_pq_fixture *f)
{
    struct zcode_heuristic_replication_pq copy;
    int failures = 0;
#define HR_PQ_SIGN_REFUSES(name_, statement_, error_) do {                    \
        copy = f->receipt;                                                    \
        statement_;                                                           \
        HR_CHECK(name_, hr_pq_sign_refuses(f, &copy, error_));                \
    } while (0)
    HR_PQ_SIGN_REFUSES("pq-sign-refuses-a-zero-heuristic-root",
        memset(copy.heuristic_root, 0, 32), HRPQ_ERROR(ROOT));
    HR_PQ_SIGN_REFUSES("pq-sign-refuses-a-zero-baseline-root",
        memset(copy.baseline_root, 0, 32), HRPQ_ERROR(ROOT));
    HR_PQ_SIGN_REFUSES("pq-sign-refuses-a-zero-dataset-root",
        memset(copy.dataset_root, 0, 32), HRPQ_ERROR(ROOT));
    HR_PQ_SIGN_REFUSES("pq-sign-refuses-a-zero-replicator-key",
        memset(copy.replicator_pk, 0, HRPQ_PK), HRPQ_ERROR(KEY));
    HR_PQ_SIGN_REFUSES("pq-sign-refuses-a-zero-author-key",
        memset(copy.author_pk, 0, HRPQ_PK), HRPQ_ERROR(KEY));
    HR_PQ_SIGN_REFUSES("pq-sign-refuses-the-author-replicating-itself",
        memcpy(copy.author_pk, copy.replicator_pk, HRPQ_PK),
        HRPQ_ERROR(SELF_REPLICATION));
    HR_PQ_SIGN_REFUSES("pq-sign-refuses-a-zero-replication-time",
        copy.replicated_at_unix = 0, HRPQ_ERROR(TIME));
    HR_PQ_SIGN_REFUSES("pq-sign-refuses-a-negative-replication-time",
        copy.replicated_at_unix = -1, HRPQ_ERROR(TIME));
    HR_PQ_SIGN_REFUSES("pq-sign-refuses-a-zero-sample-count",
        copy.sample_count = 0, HRPQ_ERROR(SAMPLE));
    HR_PQ_SIGN_REFUSES("pq-sign-refuses-a-delta-below-minus-10000-bps",
        copy.delta_bps = -10001, HRPQ_ERROR(DELTA));
    HR_PQ_SIGN_REFUSES("pq-sign-refuses-a-delta-above-10000-bps",
        copy.delta_bps = 10001, HRPQ_ERROR(DELTA));
    HR_PQ_SIGN_REFUSES("pq-sign-refuses-an-unknown-low-flag-bit",
        copy.replication_flags = 4u, HRPQ_ERROR(FLAG));
    HR_PQ_SIGN_REFUSES("pq-sign-refuses-an-unknown-high-flag-bit",
        copy.replication_flags = 0x80000000u, HRPQ_ERROR(FLAG));
    HR_PQ_SIGN_REFUSES("pq-sign-refuses-an-empty-target-triple",
        memset(copy.target_triple, 0, sizeof(copy.target_triple)),
        HRPQ_ERROR(TARGET));
    HR_PQ_SIGN_REFUSES("pq-sign-refuses-an-uppercase-target-triple",
        copy.target_triple[0] = 'X', HRPQ_ERROR(TARGET));
    HR_PQ_SIGN_REFUSES("pq-sign-refuses-a-target-with-a-nonzero-tail",
        copy.target_triple[63] = 'a', HRPQ_ERROR(TARGET));
    HR_PQ_SIGN_REFUSES("pq-sign-refuses-a-target-with-a-leading-hyphen",
        copy.target_triple[0] = '-', HRPQ_ERROR(TARGET));
    HR_PQ_SIGN_REFUSES("pq-sign-refuses-a-target-with-a-trailing-hyphen",
        copy.target_triple[24] = '-', HRPQ_ERROR(TARGET));
    HR_PQ_SIGN_REFUSES("pq-sign-refuses-a-target-with-a-doubled-hyphen",
        copy.target_triple[7] = '-', HRPQ_ERROR(TARGET));
    HR_PQ_SIGN_REFUSES("pq-sign-refuses-a-target-with-a-dot",
        copy.target_triple[6] = '.', HRPQ_ERROR(TARGET));
    HR_PQ_SIGN_REFUSES("pq-sign-refuses-a-target-with-a-space",
        copy.target_triple[6] = ' ', HRPQ_ERROR(TARGET));
    HR_PQ_SIGN_REFUSES("pq-sign-refuses-a-target-with-a-high-byte",
        copy.target_triple[0] = (char)0x80, HRPQ_ERROR(TARGET));
    HR_PQ_SIGN_REFUSES("pq-sign-refuses-an-unterminated-64-byte-target",
        memset(copy.target_triple, 'a', sizeof(copy.target_triple)),
        HRPQ_ERROR(TARGET));
#undef HR_PQ_SIGN_REFUSES
    return failures;
}

static int hr_check_pq_sign_arguments(const struct hr_pq_fixture *f)
{
    uint8_t out[HRPQ_WIRE], corrupt_sk[HRPQ_SK];
    size_t out_len = SIZE_MAX;
    int failures = 0;
    /* Every case starts from armed sentinels, so one failure cannot carry
     * into the next through a shared output. */
#define HR_PQ_SIGN_CHECK(name_, call_, error_) do {                            \
        hr_pq_arm(out, &out_len);                                              \
        HR_CHECK(name_,                                                        \
                 (call_) == error_ && hr_pq_out_kept(out, out_len));           \
    } while (0)
    HR_PQ_SIGN_CHECK("pq-sign-refuses-a-null-receipt",
        zcode_heuristic_replication_pq_sign(NULL, f->replicator_pk,
            f->replicator_sk, out, HRPQ_WIRE, &out_len),
        HRPQ_ERROR(ARGUMENT));
    HR_PQ_SIGN_CHECK("pq-sign-refuses-a-null-public-key",
        zcode_heuristic_replication_pq_sign(&f->receipt, NULL,
            f->replicator_sk, out, HRPQ_WIRE, &out_len),
        HRPQ_ERROR(ARGUMENT));
    HR_PQ_SIGN_CHECK("pq-sign-refuses-a-null-secret-key",
        zcode_heuristic_replication_pq_sign(&f->receipt, f->replicator_pk,
            NULL, out, HRPQ_WIRE, &out_len),
        HRPQ_ERROR(ARGUMENT));
    HR_PQ_SIGN_CHECK("pq-sign-refuses-a-null-output-buffer",
        zcode_heuristic_replication_pq_sign(&f->receipt, f->replicator_pk,
            f->replicator_sk, NULL, 0, &out_len),
        HRPQ_ERROR(ARGUMENT));
    HR_PQ_SIGN_CHECK("pq-sign-refuses-a-null-length-output",
        zcode_heuristic_replication_pq_sign(&f->receipt, f->replicator_pk,
            f->replicator_sk, out, HRPQ_WIRE, NULL),
        HRPQ_ERROR(ARGUMENT));
    HR_PQ_SIGN_CHECK("pq-sign-refuses-a-capacity-below-the-wire",
        zcode_heuristic_replication_pq_sign(&f->receipt, f->replicator_pk,
            f->replicator_sk, out, HRPQ_WIRE - 1u, &out_len),
        HRPQ_ERROR(CAPACITY));
    HR_PQ_SIGN_CHECK("pq-sign-refuses-a-public-key-other-than-the-receipts",
        zcode_heuristic_replication_pq_sign(&f->receipt, f->author_pk,
            f->replicator_sk, out, HRPQ_WIRE, &out_len),
        HRPQ_ERROR(KEY));
    /* Both key comparisons cover all 48 bytes, the last one included. */
    struct zcode_heuristic_replication_pq other = f->receipt;
    uint8_t near_sk[HRPQ_SK];
    other.replicator_pk[HRPQ_PK - 1u] ^= 1u;
    HR_PQ_SIGN_CHECK("pq-sign-refuses-a-receipt-key-differing-in-its-last-byte",
        zcode_heuristic_replication_pq_sign(&other, f->replicator_pk,
            f->replicator_sk, out, HRPQ_WIRE, &out_len),
        HRPQ_ERROR(KEY));
    memcpy(near_sk, f->replicator_sk, HRPQ_SK);
    near_sk[HRPQ_SK - 1u] ^= 1u;
    HR_PQ_SIGN_CHECK("pq-sign-refuses-a-secret-key-embedding-another-key",
        zcode_heuristic_replication_pq_sign(&f->receipt, f->replicator_pk,
            near_sk, out, HRPQ_WIRE, &out_len),
        HRPQ_ERROR(KEY));
    memory_cleanse(near_sk, sizeof(near_sk));
#undef HR_PQ_SIGN_CHECK

    /* The replicator's own consistent key pair is still the wrong one for a
     * receipt that names somebody else. */
    other = f->receipt;
    memcpy(other.replicator_pk, f->author_pk, HRPQ_PK);
    memcpy(other.author_pk, f->replicator_pk, HRPQ_PK);
    hr_pq_arm(out, &out_len);
    HR_CHECK("pq-sign-refuses-a-key-pair-the-receipt-does-not-name",
             zcode_heuristic_replication_pq_sign(&other, f->replicator_pk,
                 f->replicator_sk, out, HRPQ_WIRE, &out_len) ==
                     HRPQ_ERROR(KEY) && hr_pq_out_kept(out, out_len));

    /* This secret key still ends in the right public key, but its seed is
     * corrupt, so the signature it gives cannot verify. */
    hr_pq_arm(out, &out_len);
    memcpy(corrupt_sk, f->replicator_sk, HRPQ_SK);
    corrupt_sk[0] ^= 1u;
    HR_CHECK("pq-sign-writes-nothing-unless-its-own-signature-verifies",
             zcode_heuristic_replication_pq_sign(&f->receipt,
                 f->replicator_pk, corrupt_sk, out, HRPQ_WIRE, &out_len) ==
                     HRPQ_ERROR(SIGNATURE) &&
                 hr_pq_out_kept(out, out_len));
    memory_cleanse(corrupt_sk, sizeof(corrupt_sk));
    return failures;
}

static int hr_check_pq_sign_aliases(const struct hr_pq_fixture *f)
{
    /* Every one of the ten pairs among receipt, replicator_pk,
     * replicator_sk, out and out_len. Each case arms the separate output,
     * snapshots the aliased object and expects a refusal that wrote
     * nowhere. The keys in the buffers are the real ones, so nothing but
     * the sharing of a byte can cause the refusal. */
    union hr_pq_alias a, b, before;
    uint8_t out[HRPQ_WIRE];
    size_t out_len = SIZE_MAX;
    int failures = 0;
#define HR_PQ_ALIAS(name_, object_, call_) do {                                \
        hr_pq_arm(out, &out_len);                                              \
        before = object_;                                                      \
        HR_CHECK(name_, (call_) == HRPQ_ERROR(OVERLAP) &&                      \
                 hr_pq_out_kept(out, out_len) &&                               \
                 memcmp(object_.wire, before.wire, HRPQ_WIRE) == 0);           \
    } while (0)
    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    a.receipt = f->receipt;
    memcpy(b.secret, f->replicator_sk, HRPQ_SK);

    /* The receipt against each of the other four spans. */
    HR_PQ_ALIAS("pq-sign-refuses-an-output-aliasing-the-receipt", a,
        zcode_heuristic_replication_pq_sign(&a.receipt, f->replicator_pk,
            f->replicator_sk, a.wire, HRPQ_WIRE, &out_len));
    HR_PQ_ALIAS("pq-sign-refuses-a-public-key-aliased-into-the-receipt", a,
        zcode_heuristic_replication_pq_sign(&a.receipt,
            a.receipt.replicator_pk, f->replicator_sk, out, HRPQ_WIRE,
            &out_len));
    /* The receipt's three roots are where a secret key would sit; the real
     * key's first 96 bytes serve as non-zero roots, so it stays signable. */
    memcpy(a.secret, f->replicator_sk, HRPQ_SK);
    HR_PQ_ALIAS("pq-sign-refuses-a-secret-key-aliased-into-the-receipt", a,
        zcode_heuristic_replication_pq_sign(&a.receipt, f->replicator_pk,
            a.secret, out, HRPQ_WIRE, &out_len));
    HR_PQ_ALIAS("pq-sign-refuses-a-length-output-aliased-into-the-receipt",
        a,
        zcode_heuristic_replication_pq_sign(&a.receipt, f->replicator_pk,
            f->replicator_sk, out, HRPQ_WIRE, &a.length));

    /* The public key against each of the other three spans. */
    HR_PQ_ALIAS("pq-sign-refuses-a-public-key-aliased-into-the-secret-key",
        b,
        zcode_heuristic_replication_pq_sign(&f->receipt,
            b.halves.public_key, b.secret, out, HRPQ_WIRE, &out_len));
    HR_PQ_ALIAS("pq-sign-refuses-an-output-aliasing-the-public-key", b,
        zcode_heuristic_replication_pq_sign(&f->receipt, b.public_key,
            f->replicator_sk, b.wire, HRPQ_WIRE, &out_len));
    HR_PQ_ALIAS("pq-sign-refuses-a-length-output-aliased-into-the-public-key",
        b,
        zcode_heuristic_replication_pq_sign(&f->receipt, b.public_key,
            f->replicator_sk, out, HRPQ_WIRE, &b.length));

    /* The secret key against each of the other two spans. */
    HR_PQ_ALIAS("pq-sign-refuses-an-output-aliasing-the-secret-key", b,
        zcode_heuristic_replication_pq_sign(&f->receipt, f->replicator_pk,
            b.secret, b.wire, HRPQ_WIRE, &out_len));
    HR_PQ_ALIAS("pq-sign-refuses-a-length-output-aliased-into-the-secret-key",
        b,
        zcode_heuristic_replication_pq_sign(&f->receipt, f->replicator_pk,
            b.secret, out, HRPQ_WIRE, &b.length));

    /* The output against its own length. */
    HR_PQ_ALIAS("pq-sign-refuses-a-length-output-aliasing-the-output", b,
        zcode_heuristic_replication_pq_sign(&f->receipt, f->replicator_pk,
            f->replicator_sk, b.wire, HRPQ_WIRE, &b.length));
#undef HR_PQ_ALIAS

    memory_cleanse(&a, sizeof(a));
    memory_cleanse(&b, sizeof(b));
    memory_cleanse(&before, sizeof(before));
    return failures;
}

static int hr_check_pq_sign_capacity(const struct hr_pq_fixture *f)
{
    /* A wire-sized output followed by one more span, all inside one object.
     * A wire-sized write would stop short of that span; only the declared
     * capacity reaches it. */
    union hr_pq_out_then_length after_length;
    union hr_pq_out_then_public_key after_public_key;
    union hr_pq_out_then_secret after_secret;
    union hr_pq_out_then_receipt after_receipt;
    uint8_t out[HRPQ_WIRE];
    size_t out_len = SIZE_MAX;
    int failures = 0;
#define HR_PQ_REACHES(name_, wire_, call_, trailing_intact_) do {              \
        hr_pq_arm(out, &out_len);                                              \
        HR_CHECK(name_, (call_) == HRPQ_ERROR(OVERLAP) &&                      \
                 hr_pq_out_kept(out, out_len) &&                               \
                 hr_pq_all_bytes(wire_, HRPQ_WIRE, 0) &&                       \
                 (trailing_intact_));                                          \
    } while (0)
    memset(&after_length, 0, sizeof(after_length));
    memset(&after_public_key, 0, sizeof(after_public_key));
    memset(&after_secret, 0, sizeof(after_secret));
    memset(&after_receipt, 0, sizeof(after_receipt));
    after_length.spans.length = SIZE_MAX;
    memcpy(after_public_key.spans.public_key, f->replicator_pk, HRPQ_PK);
    memcpy(after_secret.spans.secret, f->replicator_sk, HRPQ_SK);
    after_receipt.spans.receipt = f->receipt;

    HR_PQ_REACHES("pq-capacity-reaches-the-length-output",
        after_length.spans.wire,
        zcode_heuristic_replication_pq_sign(&f->receipt, f->replicator_pk,
            f->replicator_sk, after_length.spans.wire,
            sizeof(after_length.flat), &after_length.spans.length),
        after_length.spans.length == SIZE_MAX &&
            hr_pq_all_bytes(after_length.flat + HRPQ_WIRE,
                offsetof(union hr_pq_out_then_length, spans.length) -
                    HRPQ_WIRE, 0));
    HR_PQ_REACHES("pq-capacity-reaches-the-public-key",
        after_public_key.spans.wire,
        zcode_heuristic_replication_pq_sign(&f->receipt,
            after_public_key.spans.public_key, f->replicator_sk,
            after_public_key.spans.wire, sizeof(after_public_key.flat),
            &out_len),
        memcmp(after_public_key.spans.public_key, f->replicator_pk,
               HRPQ_PK) == 0);
    HR_PQ_REACHES("pq-capacity-reaches-the-secret-key",
        after_secret.spans.wire,
        zcode_heuristic_replication_pq_sign(&f->receipt, f->replicator_pk,
            after_secret.spans.secret, after_secret.spans.wire,
            sizeof(after_secret.flat), &out_len),
        memcmp(after_secret.spans.secret, f->replicator_sk, HRPQ_SK) == 0);
    HR_PQ_REACHES("pq-capacity-reaches-the-receipt",
        after_receipt.spans.wire,
        zcode_heuristic_replication_pq_sign(&after_receipt.spans.receipt,
            f->replicator_pk, f->replicator_sk, after_receipt.spans.wire,
            sizeof(after_receipt.flat), &out_len),
        memcmp(&after_receipt.spans.receipt, &f->receipt,
               sizeof(f->receipt)) == 0 &&
            hr_pq_all_bytes(after_receipt.flat + HRPQ_WIRE,
                offsetof(union hr_pq_out_then_receipt, spans.receipt) -
                    HRPQ_WIRE, 0));
#undef HR_PQ_REACHES

    /* A capacity that runs past the top of the address space is refused
     * before any byte of the output is read. */
    hr_pq_arm(out, &out_len);
    HR_CHECK("pq-sign-refuses-a-capacity-wrapping-the-address-space",
             zcode_heuristic_replication_pq_sign(&f->receipt,
                 f->replicator_pk, f->replicator_sk, out, SIZE_MAX,
                 &out_len) == HRPQ_ERROR(OVERLAP) &&
                 hr_pq_out_kept(out, out_len));
    HR_CHECK("pq-sign-refuses-a-span-wrapping-the-address-space",
             zcode_heuristic_replication_pq_sign(&f->receipt,
                 f->replicator_pk, f->replicator_sk,
                 (uint8_t *)(uintptr_t)(UINTPTR_MAX - 4u), 16u,
                 &out_len) == HRPQ_ERROR(OVERLAP) &&
                 hr_pq_out_kept(out, out_len));

    memory_cleanse(&after_secret, sizeof(after_secret));
    return failures;
}

static bool hr_pq_verify_refuses(
    const uint8_t *wire, size_t wire_len, const uint8_t *pin,
    enum zcode_heuristic_replication_pq_error expected)
{
    struct zcode_heuristic_replication_pq out;
    memset(&out, 0x5a, sizeof(out));
    return zcode_heuristic_replication_pq_verify(wire, wire_len, pin,
                                                 &out) == expected &&
           hr_pq_all_bytes((const uint8_t *)&out, sizeof(out), 0x5a);
}

static int hr_check_pq_verify_refusals(const struct hr_pq_fixture *f,
                                       const uint8_t wire[HRPQ_WIRE])
{
    static const size_t signed_offsets[] = {9, 41, 73, 105, 153, 201, 209,
                                            225};
    uint8_t mutated[HRPQ_WIRE], crafted[HRPQ_WIRE];
    size_t signature_len = 0;
    bool bound = true;
    int failures = 0;
#define HR_PQ_WIRE_REFUSES(name_, statement_, error_) do {                    \
        memcpy(mutated, wire, HRPQ_WIRE);                                     \
        statement_;                                                           \
        HR_CHECK(name_,                                                      \
                 hr_pq_verify_refuses(mutated, HRPQ_WIRE, NULL, error_));     \
    } while (0)
    HR_CHECK("pq-verify-refuses-a-truncated-wire",
             hr_pq_verify_refuses(wire, HRPQ_WIRE - 1u, NULL,
                                  HRPQ_ERROR(WIRE)));
    HR_CHECK("pq-verify-refuses-a-longer-wire",
             hr_pq_verify_refuses(wire, HRPQ_WIRE + 1u, NULL,
                                  HRPQ_ERROR(WIRE)));
    HR_CHECK("pq-verify-refuses-a-bare-body",
             hr_pq_verify_refuses(wire, HRPQ_BODY, NULL, HRPQ_ERROR(WIRE)));
    HR_CHECK("pq-verify-refuses-an-empty-wire",
             hr_pq_verify_refuses(wire, 0, NULL, HRPQ_ERROR(WIRE)));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-a-flipped-magic-byte",
        mutated[0] ^= 1u, HRPQ_ERROR(WIRE));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-a-flipped-last-magic-byte",
        mutated[6] ^= 0x80u, HRPQ_ERROR(WIRE));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-a-newer-version",
        mutated[7] = 2u, HRPQ_ERROR(VERSION));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-a-zero-version",
        mutated[7] = 0u, HRPQ_ERROR(VERSION));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-a-shake-256s-algorithm",
        mutated[8] = 2u, HRPQ_ERROR(ALG));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-a-zero-algorithm",
        mutated[8] = 0u, HRPQ_ERROR(ALG));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-an-algorithm-of-255",
        mutated[8] = 255u, HRPQ_ERROR(ALG));
    /* The header comes first: an unknown algorithm outranks a zero root. */
    HR_PQ_WIRE_REFUSES("pq-verify-judges-the-header-before-the-fields",
        (mutated[8] = 255u, memset(mutated + 9, 0, 32)),
        HRPQ_ERROR(ALG));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-a-zero-heuristic-root",
        memset(mutated + 9, 0, 32), HRPQ_ERROR(ROOT));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-a-zero-baseline-root",
        memset(mutated + 41, 0, 32), HRPQ_ERROR(ROOT));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-a-zero-dataset-root",
        memset(mutated + 73, 0, 32), HRPQ_ERROR(ROOT));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-a-zero-replicator-key",
        memset(mutated + 105, 0, HRPQ_PK), HRPQ_ERROR(KEY));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-a-zero-author-key",
        memset(mutated + 153, 0, HRPQ_PK), HRPQ_ERROR(KEY));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-the-author-replicating-itself",
        memcpy(mutated + 153, mutated + 105, HRPQ_PK),
        HRPQ_ERROR(SELF_REPLICATION));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-a-zero-replication-time",
        memset(mutated + 201, 0, 8), HRPQ_ERROR(TIME));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-a-negative-replication-time",
        mutated[208] = 0x80u, HRPQ_ERROR(TIME));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-a-zero-sample-count",
        memset(mutated + 209, 0, 8), HRPQ_ERROR(SAMPLE));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-a-delta-below-minus-10000-bps",
        (memset(mutated + 217, 0xff, 4), mutated[217] = 0xef,
         mutated[218] = 0xd8),
        HRPQ_ERROR(DELTA));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-a-delta-above-10000-bps",
        (memset(mutated + 217, 0, 4), mutated[217] = 0x11,
         mutated[218] = 0x27),
        HRPQ_ERROR(DELTA));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-an-unknown-low-flag-bit",
        mutated[221] = 4u, HRPQ_ERROR(FLAG));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-an-unknown-high-flag-bit",
        mutated[224] = 0x80u, HRPQ_ERROR(FLAG));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-an-empty-target-triple",
        memset(mutated + 225, 0, 64), HRPQ_ERROR(TARGET));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-an-uppercase-target-triple",
        mutated[225] = 'X', HRPQ_ERROR(TARGET));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-a-target-with-a-nonzero-tail",
        mutated[288] = 'a', HRPQ_ERROR(TARGET));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-a-target-with-a-leading-hyphen",
        mutated[225] = '-', HRPQ_ERROR(TARGET));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-a-target-with-a-trailing-hyphen",
        mutated[249] = '-', HRPQ_ERROR(TARGET));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-a-target-with-a-doubled-hyphen",
        mutated[232] = '-', HRPQ_ERROR(TARGET));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-an-unterminated-64-byte-target",
        memset(mutated + 225, 'a', 64), HRPQ_ERROR(TARGET));

    HR_PQ_WIRE_REFUSES("pq-verify-refuses-a-flipped-first-signature-byte",
        mutated[HRPQ_BODY] ^= 1u, HRPQ_ERROR(SIGNATURE));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-a-flipped-middle-signature-byte",
        mutated[HRPQ_BODY + HRPQ_SIG / 2u] ^= 0x80u,
        HRPQ_ERROR(SIGNATURE));
    HR_PQ_WIRE_REFUSES("pq-verify-refuses-a-flipped-last-signature-byte",
        mutated[HRPQ_WIRE - 1u] ^= 1u, HRPQ_ERROR(SIGNATURE));
    for (size_t i = 0; i < sizeof(signed_offsets) / sizeof(signed_offsets[0]);
         i++) {
        memcpy(mutated, wire, HRPQ_WIRE);
        mutated[signed_offsets[i]] ^= 1u;
        bound = bound && hr_pq_verify_refuses(mutated, HRPQ_WIRE, NULL,
                                              HRPQ_ERROR(SIGNATURE));
    }
    HR_CHECK("pq-verify-refuses-a-flipped-byte-under-every-signed-field",
             bound);

    /* The pin is judged before the signature: a broken signature never
     * turns a foreign pin into a signature error, or the reverse. */
    memcpy(mutated, wire, HRPQ_WIRE);
    memset(mutated + HRPQ_BODY, 0, HRPQ_SIG);
    HR_CHECK("pq-verify-judges-a-foreign-pin-before-the-signature",
             hr_pq_verify_refuses(mutated, HRPQ_WIRE, f->author_pk,
                                  HRPQ_ERROR(PIN)));
    HR_CHECK("pq-verify-refuses-an-all-zero-signature-under-the-right-pin",
             hr_pq_verify_refuses(mutated, HRPQ_WIRE, f->replicator_pk,
                                  HRPQ_ERROR(SIGNATURE)));

    /* sign never builds this wire, so seal the body with the envelope
     * itself: a self-replication whose signature is valid. */
    memcpy(crafted, wire, HRPQ_WIRE);
    memcpy(crafted + 153, crafted + 105, HRPQ_PK);
    bool sealed = zcl_slhdsa_envelope_sign(
                      ZCL_SLHDSA_ENV_SHAKE_192S, HRPQ_DOMAIN, crafted,
                      HRPQ_BODY, f->replicator_sk, HRPQ_SK,
                      crafted + HRPQ_BODY, HRPQ_SIG, &signature_len) &&
                  signature_len == HRPQ_SIG &&
                  zcl_slhdsa_envelope_verify(
                      ZCL_SLHDSA_ENV_SHAKE_192S, HRPQ_DOMAIN, crafted,
                      HRPQ_BODY, f->replicator_pk, HRPQ_PK,
                      crafted + HRPQ_BODY, HRPQ_SIG);
    HR_CHECK("pq-a-self-replication-seals-and-verifies-at-the-envelope",
             sealed);
    HR_CHECK("pq-verify-refuses-a-validly-signed-self-replication",
             hr_pq_verify_refuses(crafted, HRPQ_WIRE, f->replicator_pk,
                                  HRPQ_ERROR(SELF_REPLICATION)));
    HR_CHECK("pq-verify-refuses-a-self-replication-without-a-pin",
             hr_pq_verify_refuses(crafted, HRPQ_WIRE, NULL,
                                  HRPQ_ERROR(SELF_REPLICATION)));
    HR_CHECK("pq-verify-judges-independence-before-the-pin",
             hr_pq_verify_refuses(crafted, HRPQ_WIRE, f->author_pk,
                                  HRPQ_ERROR(SELF_REPLICATION)));
#undef HR_PQ_WIRE_REFUSES
    return failures;
}

static int hr_check_pq_verify_aliases(const struct hr_pq_fixture *f,
                                      const uint8_t wire[HRPQ_WIRE])
{
    /* All three pairs among wire, the pin and out, each with a sentinel
     * output of its own and a snapshot of the aliased object. */
    union hr_pq_alias twin, before;
    union hr_pq_out_then_receipt after;
    struct zcode_heuristic_replication_pq out;
    int failures = 0;
#define HR_PQ_VERIFY_CHECK(name_, call_, error_) do {                          \
        memset(&out, 0x5a, sizeof(out));                                       \
        HR_CHECK(name_, (call_) == error_ &&                                   \
                 hr_pq_all_bytes((const uint8_t *)&out, sizeof(out), 0x5a) &&  \
                 memcmp(twin.wire, before.wire, HRPQ_WIRE) == 0);              \
    } while (0)
    memset(&twin, 0, sizeof(twin));
    memcpy(twin.wire, wire, HRPQ_WIRE);
    /* The receipt view names the real replicator, so only the sharing of
     * a byte can cause a refusal. */
    memcpy(twin.receipt.replicator_pk, f->replicator_pk, HRPQ_PK);
    before = twin;

    HR_PQ_VERIFY_CHECK("pq-verify-refuses-an-output-aliasing-the-wire",
        zcode_heuristic_replication_pq_verify(twin.wire, HRPQ_WIRE, NULL,
                                              &twin.receipt),
        HRPQ_ERROR(OVERLAP));
    HR_PQ_VERIFY_CHECK("pq-verify-refuses-a-pin-aliased-into-the-output",
        zcode_heuristic_replication_pq_verify(wire, HRPQ_WIRE,
            twin.receipt.replicator_pk, &twin.receipt),
        HRPQ_ERROR(OVERLAP));
    HR_PQ_VERIFY_CHECK("pq-verify-refuses-a-pin-aliased-into-the-wire",
        zcode_heuristic_replication_pq_verify(wire, HRPQ_WIRE,
                                              wire + 105, &out),
        HRPQ_ERROR(OVERLAP));
    HR_PQ_VERIFY_CHECK("pq-verify-refuses-a-pin-aliased-without-an-output",
        zcode_heuristic_replication_pq_verify(wire, HRPQ_WIRE,
                                              wire + 105, NULL),
        HRPQ_ERROR(OVERLAP));
    HR_PQ_VERIFY_CHECK(
        "pq-verify-refuses-a-length-wrapping-the-address-space",
        zcode_heuristic_replication_pq_verify(wire, SIZE_MAX, NULL, &out),
        HRPQ_ERROR(OVERLAP));
    HR_PQ_VERIFY_CHECK("pq-verify-refuses-a-null-wire",
        zcode_heuristic_replication_pq_verify(NULL, 0, NULL, &out),
        HRPQ_ERROR(ARGUMENT));
    HR_PQ_VERIFY_CHECK(
        "pq-verify-refuses-a-wire-span-wrapping-the-address-space",
        zcode_heuristic_replication_pq_verify(
            (const uint8_t *)(uintptr_t)(UINTPTR_MAX - 4u), 16u, NULL, &out),
        HRPQ_ERROR(OVERLAP));
#undef HR_PQ_VERIFY_CHECK

    /* A wire followed by its output inside one object: a wire-sized read
     * would stop short of the output; only the declared length reaches it. */
    memset(&after, 0, sizeof(after));
    memcpy(after.spans.wire, wire, HRPQ_WIRE);
    HR_CHECK("pq-verify-judges-aliasing-over-the-whole-declared-length",
             zcode_heuristic_replication_pq_verify(after.spans.wire,
                 sizeof(after.flat), NULL, &after.spans.receipt) ==
                     HRPQ_ERROR(OVERLAP) &&
                 hr_pq_all_bytes((const uint8_t *)&after.spans.receipt,
                                 sizeof(after.spans.receipt), 0) &&
                 memcmp(after.spans.wire, wire, HRPQ_WIRE) == 0);
    return failures;
}

static int hr_check_pq_matches(const struct hr_pq_fixture *f)
{
    struct zcode_heuristic_replication_pq other = f->receipt;
    uint8_t changed[32];
    int failures = 0;
    memcpy(changed, f->receipt.heuristic_root, 32);
    changed[31] ^= 1u;
    HR_CHECK("pq-matches-the-replayed-heuristic-against-its-baseline",
             zcode_heuristic_replication_pq_matches(&f->receipt,
                 f->receipt.heuristic_root, f->receipt.baseline_root));
    HR_CHECK("pq-matches-no-other-heuristic",
             !zcode_heuristic_replication_pq_matches(&f->receipt, changed,
                     f->receipt.baseline_root) &&
                 !zcode_heuristic_replication_pq_matches(&f->receipt,
                     f->receipt.heuristic_root, changed));
    /* The dataset, the keys and the outcome are free to differ. */
    hr_root(other.dataset_root, 0x44);
    hr_root(other.replicator_pk, 0x55);
    hr_root(other.author_pk, 0x66);
    other.replicated_at_unix += 1;
    other.sample_count = 1;
    other.delta_bps = 10000;
    other.replication_flags = ZCODE_HEURISTIC_REPLICATION_PQ_KNOWN_FLAGS;
    memset(other.target_triple, 0, sizeof(other.target_triple));
    other.target_triple[0] = 'a';
    HR_CHECK("pq-matches-regardless-of-dataset-keys-and-outcome",
             zcode_heuristic_replication_pq_matches(&other,
                 f->receipt.heuristic_root, f->receipt.baseline_root));
    hr_root(changed, 0);
    HR_CHECK("pq-matches-refuses-null-arguments",
             !zcode_heuristic_replication_pq_matches(NULL,
                 f->receipt.heuristic_root, f->receipt.baseline_root) &&
                 !zcode_heuristic_replication_pq_matches(&f->receipt, NULL,
                         f->receipt.baseline_root) &&
                 !zcode_heuristic_replication_pq_matches(&f->receipt,
                         f->receipt.heuristic_root, NULL));
    /* An all-zero expected root is no wildcard, not even for a receipt that
     * was never valid and carries that zero root itself. */
    other = f->receipt;
    hr_root(other.heuristic_root, 0);
    HR_CHECK("pq-matches-never-accepts-a-zero-expected-heuristic-root",
             !zcode_heuristic_replication_pq_matches(&f->receipt, changed,
                     f->receipt.baseline_root) &&
                 !zcode_heuristic_replication_pq_matches(&other, changed,
                         f->receipt.baseline_root));
    other = f->receipt;
    hr_root(other.baseline_root, 0);
    HR_CHECK("pq-matches-never-accepts-a-zero-expected-baseline-root",
             !zcode_heuristic_replication_pq_matches(&f->receipt,
                     f->receipt.heuristic_root, changed) &&
             !zcode_heuristic_replication_pq_matches(&other,
                     f->receipt.heuristic_root, changed));
    return failures;
}

static int hr_check_pq_boundaries(const struct hr_pq_fixture *f)
{
    /* 63 bytes of [a-z0-9_-]: the longest triple that keeps its NUL. */
    static const char longest[] = "0123456789" "0123456789" "0123456789"
        "0123456789" "0123456789" "0123456789" "abc";
    union hr_pq_out_then_public_key after;
    struct zcode_heuristic_replication_pq receipt = f->receipt, decoded;
    uint8_t wire[HRPQ_WIRE];
    size_t wire_len = 0;
    int failures = 0;
    _Static_assert(sizeof(longest) == 64u, "63 characters and a NUL");
    /* One sign for four properties: the low edge of every range; a dirty
     * signature slot does not stop a sign or change a field; two keys that
     * differ in one byte are still two keys; an output of exactly the wire
     * size is no alias of the key that follows it. */
    memset(&after, 0, sizeof(after));
    memcpy(after.spans.public_key, f->replicator_pk, HRPQ_PK);
    receipt.delta_bps = -10000;
    receipt.sample_count = UINT64_MAX;
    receipt.replicated_at_unix = INT64_MAX;
    receipt.replication_flags = ZCODE_HEURISTIC_REPLICATION_PQ_KNOWN_FLAGS;
    memcpy(receipt.target_triple, longest, sizeof(longest));
    memcpy(receipt.author_pk, f->replicator_pk, HRPQ_PK);
    receipt.author_pk[HRPQ_PK - 1u] ^= 1u;
    memset(receipt.signature, 0xa5, sizeof(receipt.signature));
    memset(&decoded, 0, sizeof(decoded));
    bool carried =
        zcode_heuristic_replication_pq_sign(&receipt, after.spans.public_key,
            f->replicator_sk, after.spans.wire, HRPQ_WIRE, &wire_len) ==
            HRPQ_OK &&
        wire_len == HRPQ_WIRE &&
        zcode_heuristic_replication_pq_verify(after.spans.wire, HRPQ_WIRE,
            f->replicator_pk, &decoded) == HRPQ_OK;
    HR_CHECK("pq-sign-and-verify-carry-the-greatest-valid-values",
             carried && hr_pq_same_fields(&decoded, &receipt));
    HR_CHECK("pq-exact-capacity-leaves-the-following-key-alone",
             memcmp(after.spans.public_key, f->replicator_pk, HRPQ_PK) == 0);

    receipt = f->receipt;
    receipt.delta_bps = 10000;
    receipt.sample_count = 1;
    receipt.replicated_at_unix = 1;
    receipt.replication_flags =
        ZCODE_HEURISTIC_REPLICATION_PQ_FLAG_HELD_OUT_DATASET;
    memset(receipt.target_triple, 0, sizeof(receipt.target_triple));
    receipt.target_triple[0] = 'a';
    receipt.target_triple[1] = '-';
    receipt.target_triple[2] = '0';
    HR_CHECK("pq-sign-and-verify-carry-the-least-valid-values",
             hr_pq_roundtrip(f, &receipt, wire, &decoded) &&
                 hr_pq_same_fields(&decoded, &receipt));
    return failures;
}

static int hr_check_pq_receipts(void)
{
    struct hr_pq_fixture f;
    uint8_t wire[HRPQ_WIRE];
    int failures = 0;
    memset(wire, 0, sizeof(wire));
    bool built = hr_pq_fixture_build(&f);
    HR_CHECK("pq-fixture-holds-two-distinct-slh-dsa-shake-192s-keys", built &&
                 memcmp(f.replicator_pk, f.author_pk, HRPQ_PK) != 0);
    if (built) {
        failures += hr_check_pq_wire(&f, wire);
        failures += hr_check_pq_verify(&f, wire);
        failures += hr_check_pq_boundaries(&f);
        failures += hr_check_pq_sign_refusals(&f);
        failures += hr_check_pq_sign_arguments(&f);
        failures += hr_check_pq_sign_aliases(&f);
        failures += hr_check_pq_sign_capacity(&f);
        failures += hr_check_pq_verify_refusals(&f, wire);
        failures += hr_check_pq_verify_aliases(&f, wire);
        failures += hr_check_pq_matches(&f);
    }
    memory_cleanse(&f, sizeof(f));
    return failures;
}

static bool hr_store_focus(const char *workspace,
                           const struct vcs_zcode_focus_v1 *focus,
                           uint8_t root[32])
{
    uint8_t wire[VCS_ZCODE_FOCUS_WIRE_BYTES];
    return vcs_zcode_focus_serialize(focus, wire) == VCS_ZCODE_FOCUS_OK &&
        vcs_zcode_focus_root(focus, root) == VCS_ZCODE_FOCUS_OK &&
        vcs_object_put_addressed(workspace, root, wire, sizeof(wire));
}

static bool hr_store_heuristic_and_bid(
    const char *workspace, const struct vcs_zcode_heuristic_v1 *h,
    const struct vcs_zcode_attention_bid_v1 *b,
    uint8_t h_root[32], uint8_t b_root[32])
{
    return vcs_zcode_attention_store_pair(workspace, h, b, h_root, b_root) ==
        VCS_ZCODE_ATTENTION_OK;
}

static bool hr_reuse_build_bound(
    const char *workspace, const struct hr_fixture *base,
    const char *rule, const char *const *applies, size_t napplies,
    struct hr_fixture *rf, struct zcl_experience_reuse_qualification_v1 *qual)
{
    *rf = *base;
    if (!zcl_experience_rule_root(rule, strlen(rule),
                                  rf->heuristic.proposed_rule_root) ||
        !zcl_experience_applicability_root(applies, napplies,
                                           rf->heuristic.applicability_root) ||
        vcs_zcode_heuristic_root(&rf->heuristic, rf->heuristic_root) !=
            VCS_ZCODE_ATTENTION_OK)
        return false;
    memcpy(rf->bid.heuristic_root, rf->heuristic_root, 32);

    uint8_t bid_root[32], focus_root[32];
    struct vcs_zcode_science_relation_set_v1 empty = {
        .schema_version = VCS_ZCODE_SCIENCE_RELATION_SET_VERSION,
    };
    if (!hr_store_focus(workspace, &rf->focus, focus_root) ||
        !hr_store_heuristic_and_bid(workspace, &rf->heuristic, &rf->bid,
                                    rf->heuristic_root, bid_root))
        return false;

    hr_statement_base(&rf->anchor, VCS_ZCODE_SCIENCE_PROFILE_RESULT,
                      rf->heuristic_root, &empty, 91);
    memcpy(rf->anchor.predicate_body_root, bid_root, 32);
    memcpy(rf->anchor.provenance_root, rf->original_root, 32);
    memcpy(rf->anchor.activity_root, rf->bid.bid_evaluator_root, 32);
    memcpy(rf->anchor.input_root, focus_root, 32);
    rf->anchor.observed_unix = rf->original.finished_unix;
    if (vcs_zcode_science_statement_seal(&rf->anchor, rf->evaluator_secret,
                                         rf->evaluator_pubkey) !=
            VCS_ZCODE_SCIENCE_OK ||
        !hr_store_statement(workspace, &rf->anchor, &empty, rf->anchor_root))
        return false;

    for (size_t i = 0; i < 4; i++) {
        struct vcs_zcode_science_relation_set_v1 sup = {
            .schema_version = VCS_ZCODE_SCIENCE_RELATION_SET_VERSION,
            .row_count = 1,
            .rows = {{.type = VCS_ZCODE_SCIENCE_RELATION_SUPPORT}},
        };
        memcpy(sup.rows[0].statement_root, rf->anchor_root, 32);
        hr_statement_base(&rf->statement[i],
            VCS_ZCODE_SCIENCE_PROFILE_REPLICATION, rf->heuristic_root,
            &sup, (uint8_t)(170u + i * 7u));
        memcpy(rf->statement[i].predicate_body_root,
               rf->reproduction_root[i], 32);
        memcpy(rf->statement[i].provenance_root, rf->reproduced_root[i], 32);
        memcpy(rf->statement[i].activity_root,
               rf->reproduction[i].comparison_policy_root, 32);
        memcpy(rf->statement[i].input_root, rf->original_root, 32);
        rf->statement[i].observed_unix = rf->reproduction[i].created_unix;
        if (vcs_zcode_science_statement_seal(
                    &rf->statement[i], rf->secret[i], rf->pubkey[i]) !=
                    VCS_ZCODE_SCIENCE_OK ||
            !hr_store_statement(workspace, &rf->statement[i], &sup,
                                rf->statement_root[i]))
            return false;
    }

    memset(qual, 0, sizeof(*qual));
    memcpy(qual->heuristic_root, rf->heuristic_root, 32);
    memcpy(qual->bid_root, bid_root, 32);
    memcpy(qual->focus_root, focus_root, 32);
    memcpy(qual->result_root, rf->anchor_root, 32);
    qual->benchmark_action = rf->action;
    hr_lifecycle_snapshot(&qual->lifecycle_snapshot, rf);
    const size_t two[] = {0, 1};
    hr_snapshot(&qual->replication_snapshot, rf, two, 2);
    return true;
}

static int hr_reuse_check_mutations(
    const char *workspace, const struct hr_fixture *rf,
    const struct zcl_experience_reuse_qualification_v1 *qual,
    const char *rule, const char *const *applies)
{
    int failures = 0;
    struct zcl_experience_reuse_view_v1 view, zero = {0};

    struct zcl_experience_reuse_qualification_v1 one_sup = *qual;
    const size_t one_idx[] = {0};
    hr_snapshot(&one_sup.replication_snapshot, rf, one_idx, 1);
    memset(&view, 0xa5, sizeof(view));
    HR_CHECK("reuse-read-refuses-missing-support",
        zcl_experience_reuse_read(workspace, rule, applies, 2,
                                  rf->evaluator_pubkey, &one_sup, 6000, &view) ==
            ZCL_EXPERIENCE_REUSE_INELIGIBLE &&
        memcmp(&view, &zero, sizeof(view)) == 0);

    struct zcl_experience_reuse_qualification_v1 contra = *qual;
    const size_t contra_idx[] = {0, 1, 3};
    hr_snapshot(&contra.replication_snapshot, rf, contra_idx, 3);
    memset(&view, 0xa5, sizeof(view));
    HR_CHECK("reuse-read-refuses-contradicted",
        zcl_experience_reuse_read(workspace, rule, applies, 2,
                                  rf->evaluator_pubkey, &contra, 6000, &view) ==
            ZCL_EXPERIENCE_REUSE_INELIGIBLE &&
        memcmp(&view, &zero, sizeof(view)) == 0);

    struct vcs_zcode_science_relation_set_v1 ret_rel = {
        .schema_version = VCS_ZCODE_SCIENCE_RELATION_SET_VERSION,
        .row_count = 1,
        .rows = {{.type = VCS_ZCODE_SCIENCE_RELATION_RETRACTION}},
    };
    memcpy(ret_rel.rows[0].statement_root, rf->anchor_root, 32);
    struct vcs_zcode_science_statement_v1 ret_stmt = rf->anchor;
    ret_stmt.profile = VCS_ZCODE_SCIENCE_PROFILE_RETRACTION;
    ret_stmt.relation_count = 1;
    ret_stmt.relation_types = VCS_ZCODE_SCIENCE_RELATION_MASK(
        VCS_ZCODE_SCIENCE_RELATION_RETRACTION);
    (void)vcs_zcode_science_relation_set_root(&ret_rel, ret_stmt.relations_root);
    ret_stmt.observed_unix = 1650;
    memset(ret_stmt.signature, 0, sizeof(ret_stmt.signature));
    uint8_t ret_root[32];
    bool ret_ok =
        vcs_zcode_science_statement_seal(&ret_stmt, rf->evaluator_secret,
                                         rf->evaluator_pubkey) ==
            VCS_ZCODE_SCIENCE_OK &&
        hr_store_statement(workspace, &ret_stmt, &ret_rel, ret_root);
    struct zcl_experience_reuse_qualification_v1 retired = *qual;
    retired.lifecycle_snapshot.statement_count = 2;
    memcpy(retired.lifecycle_snapshot.statement_roots[1], ret_root, 32);
    hr_sort(retired.lifecycle_snapshot.statement_roots, 2);
    memset(&view, 0xa5, sizeof(view));
    HR_CHECK("reuse-read-refuses-retired",
        ret_ok &&
        zcl_experience_reuse_read(workspace, rule, applies, 2,
                                  rf->evaluator_pubkey, &retired, 6000, &view) ==
            ZCL_EXPERIENCE_REUSE_INELIGIBLE &&
        memcmp(&view, &zero, sizeof(view)) == 0);
    return failures;
}

static int hr_reuse_check_hardlink(
    const char *workspace, const struct hr_fixture *rf,
    const struct zcl_experience_reuse_qualification_v1 *qual,
    const char *rule, const char *const *applies)
{
    int failures = 0;
    struct zcl_experience_reuse_view_v1 view, zero = {0};
    char hex[65], obj_path[512], alias_path[512];
    zcl_hex_encode(rf->anchor_root, 32, hex);
    (void)snprintf(obj_path, sizeof(obj_path), "%s/.zvcs/objects/%c%c/%s",
                   workspace, hex[0], hex[1], hex + 2);
    (void)snprintf(alias_path, sizeof(alias_path), "%s/legacy_alias_probe",
                   workspace);
    struct stat st_before, st_after;
    bool linked = link(obj_path, alias_path) == 0 &&
        stat(obj_path, &st_before) == 0 && st_before.st_nlink == 2;
    struct vcs_zcode_heuristic_lifecycle_report lc_rep = {0};
    struct vcs_zcode_heuristic_replication_report rep_rep = {0};
    memset(&view, 0xa5, sizeof(view));
    HR_CHECK("lifecycle-replication-reuse-refuse-hardlink-alias-without-write",
        linked &&
        vcs_zcode_heuristic_lifecycle_fold(
            workspace, &qual->lifecycle_snapshot, &lc_rep) ==
            VCS_ZCODE_ATTENTION_EVIDENCE &&
        vcs_zcode_heuristic_replication_fold(
            workspace, &rf->heuristic, &rf->action, &qual->replication_snapshot,
            6000, &rep_rep) == VCS_ZCODE_ATTENTION_EVIDENCE &&
        zcl_experience_reuse_read(workspace, rule, applies, 2,
                                  rf->evaluator_pubkey, qual, 6000, &view) ==
            ZCL_EXPERIENCE_REUSE_UNAVAILABLE &&
        memcmp(&view, &zero, sizeof(view)) == 0 &&
        stat(obj_path, &st_after) == 0 && st_after.st_nlink == 2);
    (void)unlink(alias_path);
    return failures;
}

static int hr_reuse_check_bindings_and_hardlink(
    const char *workspace, const struct hr_fixture *rf,
    const struct zcl_experience_reuse_qualification_v1 *qual,
    const char *rule, const char *const *applies)
{
    int failures = 0;
    struct zcl_experience_reuse_view_v1 view, zero = {0};

    memset(&view, 0xa5, sizeof(view));
    HR_CHECK("reuse-read-refuses-wrong-signer",
        zcl_experience_reuse_read(workspace, rule, applies, 2,
                                  rf->pubkey[0], qual, 6000, &view) ==
            ZCL_EXPERIENCE_REUSE_INELIGIBLE &&
        memcmp(&view, &zero, sizeof(view)) == 0);
    memset(&view, 0xa5, sizeof(view));
    HR_CHECK("reuse-read-refuses-rule-mismatch",
        zcl_experience_reuse_read(workspace, "Different rule text.", applies, 2,
                                  rf->evaluator_pubkey, qual, 6000, &view) ==
            ZCL_EXPERIENCE_REUSE_INELIGIBLE &&
        memcmp(&view, &zero, sizeof(view)) == 0);
    const char *wrong_applies[1] = {"tools/command/native_code_brief.c"};
    memset(&view, 0xa5, sizeof(view));
    HR_CHECK("reuse-read-refuses-applicability-mismatch",
        zcl_experience_reuse_read(workspace, rule, wrong_applies, 1,
                                  rf->evaluator_pubkey, qual, 6000, &view) ==
            ZCL_EXPERIENCE_REUSE_INELIGIBLE &&
        memcmp(&view, &zero, sizeof(view)) == 0);

    char empty_ws[256], zvcs_probe[320];
    bool empty_ok = test_mkdtemp(empty_ws, sizeof(empty_ws), "reuse_empty");
    (void)snprintf(zvcs_probe, sizeof(zvcs_probe), "%s/.zvcs", empty_ws);
    struct stat st_probe;
    memset(&view, 0xa5, sizeof(view));
    HR_CHECK("reuse-read-missing-cas-unavailable-without-datadir-write",
        empty_ok &&
        zcl_experience_reuse_read(empty_ws, rule, applies, 2,
                                  rf->evaluator_pubkey, qual, 6000, &view) ==
            ZCL_EXPERIENCE_REUSE_UNAVAILABLE &&
        memcmp(&view, &zero, sizeof(view)) == 0 &&
        stat(zvcs_probe, &st_probe) != 0);
    if (empty_ok) test_cleanup_tmpdir(empty_ws);
    failures += hr_reuse_check_hardlink(workspace, rf, qual, rule, applies);
    return failures;
}

static int hr_check_experience_reuse_and_readonly(
    const char *workspace, const struct hr_fixture *base)
{
    int failures = 0;
    const char *rule = "Read CAS strictly read-only during heuristic reuse.";
    const char *applies[2] = {
        "cognition/services/src/experience_compilation_service.c",
        "tools/command/native_code_brief.c",
    };
    struct hr_fixture rf;
    struct zcl_experience_reuse_qualification_v1 qual;
    bool built = hr_reuse_build_bound(workspace, base, rule, applies, 2,
                                      &rf, &qual);
    struct zcl_experience_reuse_view_v1 view;
    HR_CHECK("reuse-read-accepts-two-independent-support",
        built &&
        zcl_experience_reuse_read(workspace, rule, applies, 2,
                                  rf.evaluator_pubkey, &qual, 6000, &view) ==
            ZCL_EXPERIENCE_REUSE_OK &&
        memcmp(view.applicability_root, rf.heuristic.applicability_root, 32) == 0 &&
        memcmp(view.supporting_evidence_root, rf.bid.evidence_root, 32) == 0 &&
        strcmp(view.lifecycle_status, "RETAINED") == 0 &&
        strcmp(view.support_relation, "SUPPORT") == 0 &&
        strcmp(view.invalidation_status, "not_invalidated") == 0);
    failures += hr_reuse_check_mutations(workspace, &rf, &qual, rule, applies);
    failures += hr_reuse_check_bindings_and_hardlink(workspace, &rf, &qual,
                                                     rule, applies);
    return failures;
}

static size_t hr_count_cas_objects(const char *workspace)
{
    char obj_dir[256];
    int n = snprintf(obj_dir, sizeof(obj_dir), "%s/.zvcs/objects", workspace);
    if (n <= 0 || (size_t)n >= sizeof(obj_dir)) return 0;
    DIR *top = opendir(obj_dir);
    if (!top) return 0;
    size_t total = 0;
    struct dirent *e;
    while ((e = readdir(top)) != NULL) {
        if (e->d_name[0] == '.') continue;
        char shard[320];
        int sn = snprintf(shard, sizeof(shard), "%s/%s", obj_dir, e->d_name);
        if (sn <= 0 || (size_t)sn >= sizeof(shard)) continue;
        DIR *sub = opendir(shard);
        if (!sub) continue;
        struct dirent *se;
        while ((se = readdir(sub)) != NULL) {
            if (se->d_name[0] != '.') total++;
        }
        closedir(sub);
    }
    closedir(top);
    return total;
}

static void hr_pilot_fill_fc(
    struct vcs_zcode_forecast_ensemble_item_v1 *it,
    const struct zcl_experience_compilation_v1 *compiled,
    const uint8_t subject[32], const uint8_t basis[32],
    uint16_t prob_bp, int64_t created_unix, const char *pid,
    uint8_t lin_tag, uint8_t ctx_tag, uint8_t host_tag, const char *family)
{
    memset(it, 0, sizeof(*it));
    vcs_zcode_forecast_init(&it->forecast);
    it->forecast.subject_kind = VCS_ZCODE_FORECAST_SUBJECT_CANDIDATE;
    it->forecast.forecast_kind = VCS_ZCODE_FORECAST_BINARY_OUTCOME;
    it->forecast.prob_bp = prob_bp;
    it->forecast.created_unix = created_unix;
    it->forecast.horizon_unix = 2500;
    memcpy(it->forecast.subject_root, subject, 32);
    memcpy(it->forecast.resolved_basis_root, basis, 32);
    memcpy(it->forecast.focus_root, compiled->focus_root, 32);
    memcpy(it->forecast.story_graph_root, compiled->story_root, 32);
    memcpy(it->forecast.attention_bid_root, compiled->bid_root, 32);
    snprintf(it->forecast.predictor_id, sizeof(it->forecast.predictor_id),
             "%s", pid);
    (void)vcs_zcode_forecast_set_rationale(&it->forecast, "real-pilot");
    it->has_provenance = true;
    vcs_zcode_forecast_provenance_init(&it->provenance);
    (void)vcs_zcode_forecast_root(&it->forecast, it->provenance.forecast_root);
    memset(it->provenance.parent_lineage_id, lin_tag, 32);
    memset(it->provenance.context_digest, ctx_tag, 32);
    memset(it->provenance.host_id, host_tag, 32);
    snprintf(it->provenance.model_family, sizeof(it->provenance.model_family),
             "%s", family);
}

static bool hr_pilot_report_arms_ok(
    const struct vcs_zcode_forecast_pilot_report_v1 *rep)
{
    const struct vcs_zcode_forecast_pilot_arm_report_v1 *ret =
        &rep->arms[VCS_ZCODE_FORECAST_PILOT_ARM_RETRIEVAL];
    const struct vcs_zcode_forecast_pilot_arm_report_v1 *sng =
        &rep->arms[VCS_ZCODE_FORECAST_PILOT_ARM_SINGLE_MODEL];
    const struct vcs_zcode_forecast_pilot_arm_report_v1 *mul =
        &rep->arms[VCS_ZCODE_FORECAST_PILOT_ARM_MULTI_MODEL];
    return ret->complete && ret->total.gain_mnat == 693 &&
        !ret->total.has_gain_per_micro_usd_e6 &&
        sng->total.has_gain_per_micro_usd_e6 &&
        sng->total.gain_per_micro_usd_e6 == 346500 &&
        mul->total.gain_per_micro_usd_e6 == 231000;
}

static bool hr_pilot_report_golden_ok(
    const struct vcs_zcode_forecast_pilot_report_v1 *rep,
    const struct hr_experience_fixture *experience)
{
    bool flags_ok = rep->advisory_only && !rep->may_execute &&
        !rep->may_accept && !rep->may_schedule &&
        rep->complete && rep->question_count == 1u;
    bool elim_ok = rep->has_eliminated_inference &&
        rep->eliminated_inference_count == 1u &&
        rep->has_eliminated_inference_cost &&
        rep->eliminated_inference_micro_usd == 2000u &&
        rep->has_avoided_recomputation &&
        rep->avoided_recomputation_count ==
            experience->report.proof_reuse_count &&
        rep->duplicate_actions_count == experience->report.duplicate_actions;
    return flags_ok && hr_pilot_report_arms_ok(rep) && elim_ok;
}

static int hr_pilot_check_negatives(
    struct zcl_experience_pilot_v1 *pilot,
    struct zcl_experience_pilot_question_v1 *q,
    struct vcs_zcode_forecast_ensemble_item_v1 *ret_fc,
    const struct hr_experience_fixture *experience,
    const struct zcl_experience_compilation_v1 *compiled,
    const struct vcs_zcode_forecast_pilot_usage_binding_v1 *binding)
{
    int failures = 0;
    struct vcs_zcode_forecast_pilot_report_v1 rep, zero = {0};
    struct vcs_zcode_forecast_pilot_usage_binding_v1 bad_binding = *binding;
    bad_binding.task_root[0] ^= 0xffu;
    q->arms[VCS_ZCODE_FORECAST_PILOT_ARM_SINGLE_MODEL].usage.binding =
        &bad_binding;
    const struct vcs_zcode_forecast_pilot_arm_report_v1 *sng =
        &rep.arms[VCS_ZCODE_FORECAST_PILOT_ARM_SINGLE_MODEL];
    HR_CHECK("pilot-misbound-usage-telemetry-becomes-unknown-not-zero",
        zcl_experience_pilot_measure(pilot, &rep) ==
            ZCL_EXPERIENCE_COMPILATION_OK &&
        !sng->total.has_cost_total && !sng->total.has_gain_per_micro_usd_e6 &&
        !rep.has_eliminated_inference && !rep.has_eliminated_inference_cost);
    q->arms[VCS_ZCODE_FORECAST_PILOT_ARM_SINGLE_MODEL].usage.binding = binding;

    hr_pilot_fill_fc(ret_fc, compiled, q->subject_root, q->resolved_basis_root,
                     10000u, experience->receipt.finished_unix,
                     "ret-posthoc", 0x11, 0x21, 0x31, "retrieval-v1");
    const struct vcs_zcode_forecast_pilot_arm_report_v1 *ret =
        &rep.arms[VCS_ZCODE_FORECAST_PILOT_ARM_RETRIEVAL];
    HR_CHECK("pilot-posthoc-real-retrieval-receipt-excluded",
        zcl_experience_pilot_measure(pilot, &rep) ==
            ZCL_EXPERIENCE_COMPILATION_OK && !rep.complete &&
        ret->excluded_post_hoc_count == 1u && !ret->total.available);

    char empty_ws[256], zvcs_probe[320];
    bool empty_ok = test_mkdtemp(empty_ws, sizeof(empty_ws), "pilot_readonly");
    (void)snprintf(zvcs_probe, sizeof(zvcs_probe), "%s/.zvcs", empty_ws);
    struct zcl_experience_episode_v1 ro_ep = experience->episode;
    ro_ep.workspace = empty_ws;
    q->episode = &ro_ep;
    struct stat st_probe;
    memset(&rep, 0xa5, sizeof(rep));
    HR_CHECK("pilot-empty-workspace-fails-readonly-without-creating-cas",
        empty_ok &&
        zcl_experience_pilot_measure(pilot, &rep) !=
            ZCL_EXPERIENCE_COMPILATION_OK &&
        memcmp(&rep, &zero, sizeof(rep)) == 0 &&
        stat(zvcs_probe, &st_probe) != 0);
    if (empty_ok) test_cleanup_tmpdir(empty_ws);
    return failures;
}

static int hr_check_pilot_qualified_retrieval_binding(
    const char *workspace, const struct hr_experience_fixture *experience,
    const struct zcl_experience_compilation_v1 *compiled)
{
    int failures = 0;
    struct vcs_zcode_forecast_history_point_v1 hist[20];
    for (size_t h = 0; h < 20u; h++) {
        hist[h] = (struct vcs_zcode_forecast_history_point_v1){
            .event_end_unix = 1000 + (int64_t)h * 10,
            .outcome_true = (h % 2u) == 0u,
            .valid = true,
        };
    }
    uint8_t subject[32], basis[32], task_root[32], cost_receipt[32];
    hr_root(subject, 0x51);
    hr_root(basis, 0x62);
    hr_root(cost_receipt, 0x73);
    (void)vcs_zcode_task_root(experience->episode.task, task_root);

    struct vcs_zcode_forecast_ensemble_item_v1 ret_fc, sng_fc, mul_fc[2];
    hr_pilot_fill_fc(&ret_fc, compiled, subject, basis, 10000u, 2000,
                     "ret-real", 0x11, 0x21, 0x31, "retrieval-v1");
    hr_pilot_fill_fc(&sng_fc, compiled, subject, basis, 10000u, 2000,
                     "sng-real", 0x12, 0x22, 0x32, "single-v1");
    hr_pilot_fill_fc(&mul_fc[0], compiled, subject, basis, 10000u, 2000,
                     "mul-real-a", 0x13, 0x23, 0x33, "model-a");
    hr_pilot_fill_fc(&mul_fc[1], compiled, subject, basis, 10000u, 2000,
                     "mul-real-b", 0x14, 0x24, 0x34, "model-b");

    struct vcs_zcode_forecast_pilot_usage_binding_v1 binding = {
        .attempt_id = 7u,
    };
    memcpy(binding.task_root, task_root, 32);
    memcpy(binding.fleet_cost_receipt_root, cost_receipt, 32);

    struct zcl_experience_pilot_question_v1 q = {
        .episode = &experience->episode,
        .event_start_unix = 2100,
        .h0_cutoff_unix = 1900,
        .outcome = {
            .resolved_unix = 2200,
            .outcome = VCS_ZCODE_FORECAST_OUTCOME_TRUE,
        },
        .history = hist,
        .history_count = 20u,
    };
    memcpy(q.subject_root, subject, 32);
    memcpy(q.resolved_basis_root, basis, 32);
    memcpy(q.outcome.subject_root, subject, 32);
    memcpy(q.outcome.resolved_basis_root, basis, 32);
    memcpy(q.outcome.evidence_root, compiled->receipt_root, 32);
    q.arms[VCS_ZCODE_FORECAST_PILOT_ARM_DETERMINISTIC] =
        (struct zcl_experience_pilot_arm_v1){
            .present = true,
            .usage = {.has_cost = true, .cost_micro_usd = 0,
                      .has_invocations = true, .invocation_count = 0,
                      .binding = &binding},
        };
    q.arms[VCS_ZCODE_FORECAST_PILOT_ARM_RETRIEVAL] =
        (struct zcl_experience_pilot_arm_v1){
            .present = true, .verified_reuse = true,
            .forecasts = &ret_fc, .forecast_count = 1u,
            .usage = {.has_cost = true, .cost_micro_usd = 0,
                      .has_invocations = true, .invocation_count = 0,
                      .binding = &binding},
        };
    q.arms[VCS_ZCODE_FORECAST_PILOT_ARM_SINGLE_MODEL] =
        (struct zcl_experience_pilot_arm_v1){
            .present = true,
            .forecasts = &sng_fc, .forecast_count = 1u,
            .usage = {.has_cost = true, .cost_micro_usd = 2000u,
                      .has_invocations = true, .invocation_count = 1u,
                      .binding = &binding},
        };
    q.arms[VCS_ZCODE_FORECAST_PILOT_ARM_MULTI_MODEL] =
        (struct zcl_experience_pilot_arm_v1){
            .present = true,
            .forecasts = mul_fc, .forecast_count = 2u,
            .usage = {.has_cost = true, .cost_micro_usd = 3000u,
                      .has_invocations = true, .invocation_count = 2u,
                      .binding = &binding},
        };

    struct zcl_experience_pilot_v1 pilot = {
        .questions = &q,
        .question_count = 1u,
        .h0_window_n = 20u,
        .h0_min_samples = 20u,
    };
    memcpy(pilot.preregistration_root,
           experience->heuristic.preregistration_root, 32);

    size_t cas_before = hr_count_cas_objects(workspace);
    struct vcs_zcode_forecast_pilot_report_v1 rep;
    enum zcl_experience_compilation_error err =
        zcl_experience_pilot_measure(&pilot, &rep);
    size_t cas_after = hr_count_cas_objects(workspace);
    HR_CHECK("pilot-real-qualified-retrieval-binds-readonly-without-cas-writes",
        err == ZCL_EXPERIENCE_COMPILATION_OK && cas_before == cas_after &&
        hr_pilot_report_golden_ok(&rep, experience));

    failures += hr_pilot_check_negatives(&pilot, &q, &ret_fc, experience,
                                         compiled, &binding);
    return failures;
}

int test_zcode_heuristic_replication(void)
{
    int failures = 0;
    char workspace[160];
    int n = snprintf(workspace, sizeof(workspace),
        "test-tmp/zcode_heuristic_replication_%d", (int)getpid());
    test_cleanup_tmpdir(workspace);
    bool setup = n > 0 && (size_t)n < sizeof(workspace) &&
        (mkdir("test-tmp", 0700) == 0 || access("test-tmp", F_OK) == 0) &&
        mkdir(workspace, 0700) == 0 && vcs_object_store_init(workspace);
    HR_CHECK("workspace-initializes", setup);
    if (!setup) return failures + 1;

    struct hr_fixture f;
    bool built = hr_fixture_build(workspace, &f);
    HR_CHECK("signed-science-fixture-builds", built);
    if (!built) {
        test_cleanup_tmpdir(workspace);
        return failures + 1;
    }

    struct vcs_zcode_heuristic_replication_snapshot_v1 snapshot;
    struct vcs_zcode_heuristic_replication_report report, sentinel;
    memset(&sentinel, 0x6d, sizeof(sentinel));
    const size_t one[] = {0};
    const size_t exact[] = {0, 1};
    const size_t contradicted[] = {0, 1, 3};
    uint8_t missing[32];
    struct vcs_zcode_science_relation_set_v1 support = {
        .schema_version = VCS_ZCODE_SCIENCE_RELATION_SET_VERSION,
        .row_count = 1,
        .rows = {{.type = VCS_ZCODE_SCIENCE_RELATION_SUPPORT}},
    };

    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 lifecycle;
    struct vcs_zcode_attention_qualified_report qualified, qualified_before;
    size_t selected = SIZE_MAX;

    struct hr_experience_fixture experience;
    struct zcl_experience_compilation_v1 compiled;
    struct zcl_experience_compilation_v1 zero_compilation = {0};

    failures += hr_check_empty_policy_set(workspace, &f, &snapshot, &report);
    failures += hr_check_single_signer_threshold(workspace, &f, &snapshot,
        &report, one);
    failures += hr_check_exact_signers_qualify(workspace, &f, &snapshot,
        &report, exact);
    failures += hr_check_inconclusive_not_counted(workspace, &f, &snapshot,
        &report);
    failures += hr_check_contradiction_blocks(workspace, &f, &snapshot,
        &report, contradicted);
    failures += hr_check_accepted_root_refusals(workspace, &f, &snapshot,
        &report, &sentinel, exact, missing);
    failures += hr_check_duplicate_signer_refusal(workspace, &f, &snapshot,
        &report, &sentinel, exact, &support);
    failures += hr_check_signer_identity_refusals(workspace, &f, &snapshot,
        &report, &sentinel, one, &support);
    failures += hr_check_ineligible_anchor_refusals(workspace, &f, &snapshot,
        &report, &sentinel);
    failures += hr_check_inconsistent_row_refusals(workspace, &f, &snapshot,
        &report, &sentinel, one);
    failures += hr_check_negative_contradiction(workspace, &f, &snapshot,
        &report, exact);
    failures += hr_check_replayed_result_refusal(workspace, &f, &snapshot,
        &report, &sentinel, exact, &support);
    failures += hr_check_pre_study_refusal(workspace, &f, &snapshot,
        &report, &sentinel);
    failures += hr_check_action_and_cutoff_refusals(workspace, &f, &snapshot,
        &report, &sentinel, one);
    failures += hr_check_retained_frontier_states(workspace, &f, &snapshot,
        &lifecycle, &qualified, &selected, exact);
    failures += hr_check_retained_below_threshold(workspace, &f, &snapshot,
        &lifecycle, &qualified, &selected, one, contradicted);
    failures += hr_check_retracted_row_ineligible(workspace, &f, &snapshot,
        &lifecycle, &qualified, &qualified_before, &selected, exact, missing);
    failures += hr_check_generation_duplicate_refusal(workspace, &f,
        &snapshot, &lifecycle, &qualified, &qualified_before, &selected,
        exact);
    failures += hr_check_accepted_replication_poison(workspace, &f, &snapshot,
        &lifecycle, &qualified, &qualified_before, &selected, exact, missing);
    failures += hr_check_experience_compiler_replicated(workspace, &f,
        &experience, &compiled);
    failures += hr_check_experience_below_threshold(&experience,
        &zero_compilation);
    failures += hr_check_experience_contradiction(&experience);
    failures += hr_check_experience_predicate_mutations(&experience,
        &zero_compilation);
    failures += hr_check_experience_refusals(&f, &experience,
        &zero_compilation);
    failures += hr_check_experience_replica(workspace, &compiled);
    failures += hr_check_empty_scientific_frontier(workspace, &f, &snapshot,
        &lifecycle, &qualified);
    failures += hr_check_experience_reuse_and_readonly(workspace, &f);
    failures += hr_check_pilot_qualified_retrieval_binding(
        workspace, &experience, &compiled);
    failures += hr_check_pq_receipts();

    test_cleanup_tmpdir(workspace);
    return failures;
}
